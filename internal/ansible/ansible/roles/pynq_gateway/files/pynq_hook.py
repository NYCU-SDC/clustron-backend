#!/usr/bin/python3 -I
"""Slurm prolog and epilog for the PYNQ gateway.

Point both Prolog= and Epilog= at this file; slurmd says which one it wants in
SLURM_SCRIPT_CONTEXT. It is one file on purpose: a hook that cannot import a
shared module would exit non-zero.

Prolog: binds a job in the PYNQ partition to the board Slurm assigned it (GRES index),
records the binding for the epilog, and disables the board if it is unreachable.

    <state_dir>/jobs/<jobid>     "<idx> <name>"; at epilog time `scontrol show
                                 job -d` no longer lists the GRES index
                                 (measured on Slurm 25.11), so the epilog reads this.
    <state_dir>/disabled/<idx>.unreachable
                                 board failed its last probe; removed when it passes.

Epilog: has the board end the job's processes and remove its files (see
pynq_board_agent.py), then deletes jobs/<jobid>.

    <state_dir>/disabled/<idx>.dirty
                                 "<jobid> <reason>"; that job could not be cleaned up.
                                 The next prolog on the board tries again and removes
                                 the marker once it succeeds.

A jobs/<jobid> record that outlives its job means the epilog did not finish
(slurmd died, the config was broken). The next prolog on the board turns it
into a dirty marker.

The program that starts jobs on the boards must not use a board without a
jobs/<jobid> record or with any disabled/<idx>.* marker. The epilog relies on
this: such a job left nothing behind.

Always exits 0: a failing hook makes slurmd drain the gateway, which would
take every board offline, not just the broken one.

Standard library only.
"""
import datetime as dt
import json
import math
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass

CONFIG_PATH = "/etc/pynq/pynq.conf"
PROLOG_LOG_PATH = "/var/log/slurm/pynq-prolog.log"
EPILOG_LOG_PATH = "/var/log/slurm/pynq-epilog.log"
SCONTROL_TIMEOUT_S = 10
BOARD_HOST = "127.0.0.1"
REQUIRED_KEYS = ("partition", "state_dir", "probe_timeout_s", "ssh_key", "known_hosts", "clean_timeout_s")
# ASCII only: str.isdigit() also accepts e.g. "²", which int() then rejects.
_NUMBER_RE = re.compile(r"[0-9]+")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Board:
    name: str
    port: int


@dataclass(frozen=True)
class Config:
    partition: str
    state_dir: str
    probe_timeout_s: float
    boards: dict
    ssh_key: str
    known_hosts: str
    clean_timeout_s: float


def _parse_board(path, lineno, value):
    parts = value.split()
    if len(parts) != 2:
        raise ConfigError("{}:{}: expected '<name> <port>'".format(path, lineno))
    name, port = parts
    if not _NUMBER_RE.fullmatch(port) or not 1 <= int(port) <= 65535:
        raise ConfigError("{}:{}: bad port {!r}".format(path, lineno, port))
    return Board(name, int(port))


def _parse_timeout(path, values, key):
    try:
        timeout = float(values[key])
    except ValueError:
        timeout = 0.0
    if not 0 < timeout < math.inf:
        raise ConfigError("{}: {} must be a positive number".format(path, key))
    return timeout


def load_config(path):
    """Parse the key=value file rendered from templates/pynq.conf.j2."""
    values, boards = {}, {}
    with open(path) as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, sep, value = line.partition("=")
            if not sep:
                raise ConfigError("{}:{}: expected key=value".format(path, lineno))
            if key in values:
                raise ConfigError("{}:{}: duplicate {}".format(path, lineno, key))
            if key not in REQUIRED_KEYS and not key.startswith("board."):
                raise ConfigError("{}:{}: unknown key {}".format(path, lineno, key))
            values[key] = value
            if key.startswith("board."):
                idx = key[len("board."):]
                if not _NUMBER_RE.fullmatch(idx):
                    raise ConfigError("{}:{}: bad board index in {}".format(path, lineno, key))
                boards[int(idx)] = _parse_board(path, lineno, value)
    missing = [k for k in REQUIRED_KEYS if k not in values]
    if missing:
        raise ConfigError("{}: missing {}".format(path, ", ".join(missing)))
    return Config(values["partition"], values["state_dir"], _parse_timeout(path, values, "probe_timeout_s"), boards,
                  values["ssh_key"], values["known_hosts"], _parse_timeout(path, values, "clean_timeout_s"))


# One GRES entry list, e.g. gpu:1(IDX:0),pynq:z2:1(IDX:0-1,3)
_PYNQ_IDX_RE = re.compile(r"(?:^|,)pynq(?::[^,(]*)?\(IDX:([0-9,-]*)\)")


def _expand_idx(text):
    result = []
    for part in filter(None, text.split(",")):
        lo, _, hi = part.partition("-")
        result.extend(range(int(lo), int(hi or lo) + 1))
    return result


def parse_gres_idx(text, job_id):
    """pynq GRES indices of job_id from `scontrol show job -d --json` output.

    JSON, not the text output: user-controlled fields (JobName, WorkDir, ...) can
    contain newlines, so a job could fake text lines. Selecting by job_id matters
    for job arrays: asking for the array's own id returns every task.
    """
    jobs = [j for j in json.loads(text)["jobs"] if j["job_id"] == int(job_id)]
    if len(jobs) != 1:
        raise ValueError("expected one job {}, got {}".format(job_id, len(jobs)))
    idx = []
    for gres in jobs[0]["gres_detail"]:
        for entry in _PYNQ_IDX_RE.findall(gres):
            idx.extend(_expand_idx(entry))
    return idx


def probe_board(port, timeout, host=BOARD_HOST):
    """None if an SSH server answers on host:port within timeout, else the reason.

    Reading the banner, not just connecting, matters: the reverse tunnel's
    listener accepts connections even when the board behind it is down.
    """
    deadline = time.monotonic() + timeout
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            data = b""
            while len(data) < 4:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return "no SSH banner within {}s".format(timeout)
                s.settimeout(remaining)
                chunk = s.recv(256)
                if not chunk:
                    break
                data += chunk
    except socket.timeout:
        return "no SSH banner within {}s".format(timeout)
    except OSError as e:
        return "connect failed: {}".format(e.strerror or e)
    if not data.startswith(b"SSH-"):
        return "no SSH banner (got {!r})".format(data[:32])
    return None


# Exit codes of pynq_board_agent.py.
_AGENT_ERRORS = {
    1: "board could not end the job's processes",
    2: "board could not remove the job's directory",
    3: "board could not load the blank bitstream",
    4: "an earlier cleanup is still running on the board",
    64: "board agent refused the command or its options",
}


def clean_board(board, job_id, conf, ssh="ssh"):
    """Have the board clean up after job_id. None if it reports success, else the reason.

    The board's own output is discarded: students are root there, so it could
    be forged or endless. ssh's messages go to a file with -E instead.
    """
    with tempfile.NamedTemporaryFile("r", errors="replace") as ssh_log:
        options = ["BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes", "LogLevel=ERROR",
                   "UserKnownHostsFile=" + conf.known_hosts, "GlobalKnownHostsFile=/dev/null",
                   # Every board has the same address, so known_hosts lists them by name.
                   "HostKeyAlias=" + board.name]
        cmd = [ssh, "-F", "/dev/null", "-T", "-E", ssh_log.name, "-i", conf.ssh_key, "-p", str(board.port)]
        for option in options:
            cmd += ["-o", option]
        try:
            code = subprocess.run(cmd + ["root@" + BOARD_HOST, "clean " + job_id], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=conf.clean_timeout_s).returncode
        except subprocess.TimeoutExpired:
            return "timed out after {}s".format(conf.clean_timeout_s)
        except OSError as e:
            return "cannot run ssh: {}".format(e)
        if code == 0:
            return None
        if code == 255:
            lines = [line.strip() for line in ssh_log.read(4096).split("\n") if line.strip()]
            return "ssh failed: {}".format(lines[-1][:200] if lines else "no error message")
        return _AGENT_ERRORS.get(code, "exit code {}".format(code))


def _logfmt_value(value):
    text = str(value)
    if text and not re.search(r'[\s"=]', text):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return '"{}"'.format(escaped)


def log_event(path, level, msg, **fields):
    """Append one logfmt line; fall back to stderr if the log cannot be written.

    O_NOFOLLOW: the log directory belongs to the slurm user, and this runs as root.
    """
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    pairs = [("ts", ts), ("level", level), ("msg", msg)] + list(fields.items())
    line = " ".join("{}={}".format(k, v if k == "ts" else _logfmt_value(v)) for k, v in pairs)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "a") as f:
            f.write(line + "\n")
    except OSError:
        sys.stderr.write(line + "\n")


def _write_atomic(path, text):
    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _record(conf, job_id):
    return os.path.join(conf.state_dir, "jobs", job_id)


def _marker(conf, idx, why):
    return os.path.join(conf.state_dir, "disabled", "{}.{}".format(idx, why))


def _uncleaned_jobs(job_id, idx, board, conf):
    """Other jobs with a record for this board. Slurm gives a board to a new job only
    after the old one's epilog, so that epilog did not finish."""
    jobs = []
    for name in os.listdir(os.path.dirname(_record(conf, job_id))):
        if name == job_id or not _NUMBER_RE.fullmatch(name):
            continue
        with open(_record(conf, name)) as f:
            fields = f.read().split()
        if len(fields) == 2 and (fields[0] == str(idx) or fields[1] == board.name):
            jobs.append(name)
    return sorted(jobs, key=int)


def _clean_leftovers(job_id, idx, board, conf, clean, log):
    """Clean up after every earlier job that was not cleaned. Stops at the first failure."""
    marker = _marker(conf, idx, "dirty")
    _retry_clean(idx, board, conf, clean, log)
    for old_job in _uncleaned_jobs(job_id, idx, board, conf):
        if os.path.exists(marker):
            return
        _write_atomic(marker, "{} epilog did not finish\n".format(old_job))
        os.unlink(_record(conf, old_job))
        _retry_clean(idx, board, conf, clean, log)


def _retry_clean(idx, board, conf, clean, log):
    """Clean up after the job named in the dirty marker, if there is one."""
    marker = _marker(conf, idx, "dirty")
    try:
        with open(marker) as f:
            old_job = f.read().partition(" ")[0]
    except FileNotFoundError:
        return
    if not _NUMBER_RE.fullmatch(old_job):
        log("error", "dirty marker names no job, board stays disabled", board=board.name, idx=idx)
        return
    reason = clean(board, old_job, conf)
    if reason is None:
        os.unlink(marker)
        log("info", "board cleaned, re-enabled", board=board.name, idx=idx, cleaned_job=old_job)
    else:
        log("warn", "clean failed again, board stays disabled", board=board.name, idx=idx, cleaned_job=old_job,
            reason=reason)


def run_prolog(job_id, partition, conf, scontrol, probe, clean, log):
    """Bind job_id to its board; see the module docstring for the files written.

    partition must come from slurmd (SLURM_JOB_PARTITION), not from scontrol
    output, where a JobName like "x Partition=normal" could fake it.
    """
    if partition != conf.partition:
        return
    if not _NUMBER_RE.fullmatch(job_id):
        log("error", "SLURM_JOB_ID is not a number")
        return
    gres_idx = parse_gres_idx(scontrol(job_id), job_id)
    if len(gres_idx) != 1:
        log("error", "expected exactly one pynq board", gres_idx=gres_idx)
        return
    idx = gres_idx[0]
    board = conf.boards.get(idx)
    if board is None:
        log("error", "GRES index has no board in the config", idx=idx)
        return
    _write_atomic(_record(conf, job_id), "{} {}\n".format(idx, board.name))
    marker = _marker(conf, idx, "unreachable")
    reason = probe(board.port, conf.probe_timeout_s)
    if reason is None:
        if os.path.exists(marker):
            os.unlink(marker)
            log("info", "board reachable again, re-enabled", board=board.name, idx=idx)
        else:
            log("info", "board reachable", board=board.name, idx=idx)
        _clean_leftovers(job_id, idx, board, conf, clean, log)
    else:
        _write_atomic(marker, reason + "\n")
        log("warn", "board unreachable, disabled", board=board.name, idx=idx, reason=reason)


def _read_record(conf, job_id):
    """(idx, board) from jobs/<jobid>, or None if the prolog wrote no record."""
    try:
        with open(_record(conf, job_id)) as f:
            fields = f.read().split()
    except FileNotFoundError:
        return None
    if len(fields) == 2 and _NUMBER_RE.fullmatch(fields[0]):
        board = conf.boards.get(int(fields[0]))
        if board is not None and board.name == fields[1]:
            return int(fields[0]), board
    raise ValueError("board record {} does not match the config".format(fields))


def run_epilog(job_id, partition, conf, clean, log):
    """Clean the job's board; see the module docstring for the files used."""
    if partition != conf.partition:
        return
    if not _NUMBER_RE.fullmatch(job_id):
        log("error", "SLURM_JOB_ID is not a number")
        return
    record = _read_record(conf, job_id)
    if record is None:
        log("warn", "no board record, nothing to clean")
        return
    idx, board = record
    dirty = _marker(conf, idx, "dirty")
    if os.path.exists(dirty) or os.path.exists(_marker(conf, idx, "unreachable")):
        log("info", "board was disabled, nothing to clean", board=board.name, idx=idx)
    else:
        try:
            reason = clean(board, job_id, conf)
        except Exception as e:
            reason = "{}: {}".format(type(e).__name__, e)
        if reason is None:
            log("info", "board cleaned", board=board.name, idx=idx)
        else:
            _write_atomic(dirty, "{} {}\n".format(job_id, reason))
            log("error", "clean failed, board disabled", board=board.name, idx=idx, reason=reason)
    os.unlink(_record(conf, job_id))


def _scontrol(job_id):
    return subprocess.run(["scontrol", "show", "job", "-d", "--json", job_id], capture_output=True, text=True,
                          timeout=SCONTROL_TIMEOUT_S, check=True).stdout


def main(environ=os.environ, scontrol=_scontrol, probe=probe_board, clean=clean_board,
         prolog_log=PROLOG_LOG_PATH, epilog_log=EPILOG_LOG_PATH, config_path=CONFIG_PATH):
    """Entry point. Returns 0 whatever happens (see module docstring)."""
    job_id = environ.get("SLURM_JOB_ID", "")
    partition = environ.get("SLURM_JOB_PARTITION", "")
    context = environ.get("SLURM_SCRIPT_CONTEXT", "")

    def log(level, msg, **fields):
        log_event(epilog_log if context == "epilog_slurmd" else prolog_log, level, msg, job=job_id, **fields)

    try:
        if context not in ("prolog_slurmd", "epilog_slurmd"):
            log("error", "unexpected SLURM_SCRIPT_CONTEXT", context=context)
            return 0
        if not job_id or not partition:
            log("error", "SLURM_JOB_ID or SLURM_JOB_PARTITION is not set")
            return 0
        conf = load_config(config_path)
        if context == "epilog_slurmd":
            run_epilog(job_id, partition, conf, clean, log)
        else:
            run_prolog(job_id, partition, conf, scontrol, probe, clean, log)
    except Exception as e:
        error = "{}: {}".format(type(e).__name__, e)
        if isinstance(e, subprocess.CalledProcessError) and e.stderr:
            error += ": " + e.stderr.strip()
        log("error", "hook failed", error=error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
