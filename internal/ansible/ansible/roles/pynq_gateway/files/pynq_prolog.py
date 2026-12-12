"""Slurm prolog for the PYNQ gateway.

Binds a job in the PYNQ partition to the board Slurm assigned it (GRES index),
records the binding for the epilog, and disables the board if it is unreachable.

Standard library only.
"""
import re
import socket
import time
from dataclasses import dataclass

CONFIG_PATH = "/etc/pynq/pynq.conf"
PROBE_HOST = "127.0.0.1"
REQUIRED_KEYS = ("partition", "state_dir", "probe_timeout_s")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Board:
    name: str
    port: int


@dataclass(frozen=True)
class Job:
    partition: str
    gres_idx: list


@dataclass(frozen=True)
class Config:
    partition: str
    state_dir: str
    probe_timeout_s: float
    boards: dict


def _parse_board(path, lineno, value):
    parts = value.split()
    if len(parts) != 2:
        raise ConfigError("{}:{}: expected '<name> <port>'".format(path, lineno))
    name, port = parts
    if not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ConfigError("{}:{}: bad port {!r}".format(path, lineno, port))
    return Board(name, int(port))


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
            values[key] = value
            if key.startswith("board."):
                idx = key[len("board."):]
                if not idx.isdigit():
                    raise ConfigError("{}:{}: bad board index in {}".format(path, lineno, key))
                boards[int(idx)] = _parse_board(path, lineno, value)
    missing = [k for k in REQUIRED_KEYS if k not in values]
    if missing:
        raise ConfigError("{}: missing {}".format(path, ", ".join(missing)))
    try:
        timeout = float(values["probe_timeout_s"])
    except ValueError:
        timeout = 0.0
    if timeout <= 0:
        raise ConfigError("{}: probe_timeout_s must be a positive number".format(path))
    return Config(values["partition"], values["state_dir"], timeout, boards)


_PARTITION_RE = re.compile(r"(?:^|\s)Partition=(\S+)", re.M)
# GRES= on the per-node detail lines of `scontrol show job -d`; the \b keeps
# JOB_GRES= (no index) out. Value example: gpu:1(IDX:0),pynq:z2:1(IDX:0-1,3)
_GRES_RE = re.compile(r"\bGRES=(\S*)")
_PYNQ_IDX_RE = re.compile(r"(?:^|,)pynq(?::[^,(]*)?\(IDX:([0-9,-]*)\)")


def _expand_idx(text):
    result = []
    for part in filter(None, text.split(",")):
        lo, _, hi = part.partition("-")
        result.extend(range(int(lo), int(hi or lo) + 1))
    return result


def parse_job(text):
    """Partition and assigned pynq GRES indices from `scontrol show job -d` output."""
    m = _PARTITION_RE.search(text)
    if not m:
        raise ValueError("no Partition= in scontrol output")
    idx = []
    for gres in _GRES_RE.findall(text):
        for entry in _PYNQ_IDX_RE.findall(gres):
            idx.extend(_expand_idx(entry))
    return Job(m.group(1), idx)


def probe_board(port, timeout, host=PROBE_HOST):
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
