#!/usr/bin/python3 -I
"""Forced command of the gateway's SSH key on a PYNQ board.

    authorized_keys: restrict,command="/usr/local/sbin/pynq-board-agent" ssh-ed25519 ...
    ssh root@board "clean <jobid>"

clean ends everything the job left in its own unit and directory:
    pynq-job-<jobid>.service   blocked from starting again, then killed
    /run/pynq/jobs/<jobid>/    removed; nothing outside it is touched
and, with --blank-firmware NAME in the forced command, replaces the job's FPGA
design with /lib/firmware/NAME. NAME is a full, empty XC7Z020 bitstream as a .bin
made with Vivado; it is not part of this repository. Without the option the
job's design stays loaded and a warning is logged.

Exit codes: 0 clean (also if there was nothing to do), 1 the job's processes
could not be ended, 2 its directory could not be removed, 3 the blank bitstream
could not be loaded, 4 an earlier clean is still running, 64 command or options refused.

What the program that starts jobs on the board must do:
  - Run the student's program with `systemd-run --unit=pynq-job-<jobid>`, and
    keep its files, HOME and TMPDIR in /run/pynq/jobs/<jobid>/. Set PrivateTmp=yes.
  - A cancelled job can be cleaned before its program has started. clean masks the
    unit, so systemd-run then fails with "already exists". Treat that as "job
    ended": remove the job directory and do not retry under another name.
  - The mask lasts until the board reboots, so a job id runs at most once:
    submit jobs with requeue disabled.

Limits: students are root here, so this guards against leftovers, not against
sabotage. Other units, cron entries, processes moved to another cgroup and
files elsewhere survive.

Standard library only; Python 3.8 compatible.
"""
import argparse
import fcntl
import os
import re
import signal
import subprocess
import sys
import syslog
import time

LOCK_PATH = "/run/pynq-board-agent.lock"
JOBS_DIR = "/run/pynq/jobs"
FPGA_DIR = "/sys/class/fpga_manager/fpga0"
RUNTIME_UNIT_DIR = "/run/systemd/system"
STEP_TIMEOUT_S = 3
# Job ids come from Slurm; [0-9] because \d also accepts non-ASCII digits.
_CLEAN_RE = re.compile(r"clean ([0-9]{1,10})")


def log(priority, msg):
    syslog.syslog(priority, msg)


def block_unit(unit):
    """Mask the unit, so that systemd refuses to start it from now on."""
    os.makedirs(RUNTIME_UNIT_DIR, exist_ok=True)
    link = os.path.join(RUNTIME_UNIT_DIR, unit)
    if os.path.lexists(link):
        if os.path.islink(link) and os.readlink(link) == "/dev/null":
            return
        os.unlink(link)
    os.symlink("/dev/null", link)


def job_pids(unit, proc="/proc"):
    """Pids of the live processes in the unit's cgroup or below it (cgroup v1 and v2)."""
    pids = []
    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        try:
            with open(os.path.join(proc, entry, "cgroup"), errors="replace") as f:
                in_unit = any(unit in line.rstrip("\n").split(":", 2)[2].split("/") for line in f)
            with open(os.path.join(proc, entry, "stat"), errors="replace") as f:
                state = f.read().rsplit(")", 1)[1].split()[0]
        except (OSError, IndexError):
            continue  # the process has exited
        if in_unit and state != "Z":
            pids.append(int(entry))
    return pids


def stop_unit(unit):
    """SIGKILL the whole unit. Raises OSError if some of its processes survive."""
    # Both fail if the unit is not loaded, which is fine: job_pids has the last word.
    for args in (["kill", "--kill-who=all", "--signal=SIGKILL", unit], ["stop", unit], ["reset-failed", unit]):
        subprocess.run(["systemctl"] + args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=STEP_TIMEOUT_S)
    deadline = time.monotonic() + STEP_TIMEOUT_S
    while True:
        pids = job_pids(unit)
        if not pids:
            return
        if time.monotonic() > deadline:
            raise OSError("processes survived SIGKILL: {}".format(pids[:10]))
        for pid in pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.05)


def mounts_below(path, mountinfo="/proc/self/mountinfo"):
    """Mount points at or below path, deepest first."""
    found = []
    with open(mountinfo, errors="surrogateescape") as f:
        for line in f:
            point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), line.split(" ")[4])
            if point == path or point.startswith(path + "/"):
                found.append(point)
    return sorted(found, key=len, reverse=True)


def unmount_below(path):
    """Unmount everything at or below path. Raises OSError if a mount stays."""
    mounts = mounts_below(path)
    while mounts:
        for point in mounts:
            # May fail: with shared propagation, an earlier umount can have removed this one too.
            subprocess.run(["umount", "--lazy", "--", point], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=STEP_TIMEOUT_S)
        remaining = mounts_below(path)
        if len(remaining) >= len(mounts):
            raise OSError("cannot unmount {}".format(remaining))
        mounts = remaining


def remove_job_dir(jobs_dir, job_id):
    """Remove jobs_dir/job_id without following symlinks or entering mounts."""
    if os.path.realpath(jobs_dir) != jobs_dir:
        raise OSError("{} is reached through a symlink".format(jobs_dir))
    path = os.path.join(jobs_dir, job_id)
    # A bind mount of the same filesystem would get past --one-file-system.
    unmount_below(path)
    subprocess.run(["rm", "-rf", "--one-file-system", "--", path], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=STEP_TIMEOUT_S, check=True)


def load_firmware(fpga_dir, name):
    """Load a full bitstream from /lib/firmware through the Linux fpga_manager (linux-xlnx sysfs files)."""
    for attribute, value in (("flags", "0"), ("firmware", name)):
        with open(os.path.join(fpga_dir, attribute), "w") as f:
            f.write(value)
    with open(os.path.join(fpga_dir, "state")) as f:
        state = f.read().strip()
    if state != "operating":
        raise OSError("fpga_manager state is {!r}".format(state))


def clean(job_id, blank_firmware, fpga_dir):
    """Run every step even if one fails; the first failure decides the exit code."""
    unit = "pynq-job-{}.service".format(job_id)
    steps = [
        (1, "block unit", lambda: block_unit(unit)),
        (1, "stop processes", lambda: stop_unit(unit)),
    ]
    if blank_firmware:
        steps.append((3, "load blank bitstream", lambda: load_firmware(fpga_dir, blank_firmware)))
    else:
        log(syslog.LOG_WARNING, "job {}: no --blank-firmware, its FPGA design stays loaded".format(job_id))
    steps.append((2, "remove directory", lambda: remove_job_dir(JOBS_DIR, job_id)))
    code = 0
    for failure_code, name, step in steps:
        try:
            step()
        except Exception as e:
            log(syslog.LOG_ERR, "job {}: {} failed: {!r}".format(job_id, name, e))
            code = code or failure_code
    if code == 0:
        log(syslog.LOG_INFO, "job {}: clean".format(job_id))
    return code


def main(argv=None, environ=os.environ):
    ap = argparse.ArgumentParser(prog="pynq-board-agent")
    ap.add_argument("--blank-firmware", metavar="NAME")
    ap.add_argument("--fpga-dir", default=FPGA_DIR)
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:  # argparse exits 2, which would read as "directory not removed"
        return 64 if e.code else 0
    syslog.openlog("pynq-board-agent", syslog.LOG_PID | syslog.LOG_PERROR, syslog.LOG_DAEMON)
    command = environ.get("SSH_ORIGINAL_COMMAND", "")
    match = _CLEAN_RE.fullmatch(command)
    if not match:
        log(syslog.LOG_ERR, "refused command {!r}".format(command))
        return 64
    # The gateway stops waiting after a while, but that does not end this program. Without the lock, a retry
    # could succeed first and this one would then blank the FPGA under the next job. Do not wait for the
    # lock: a waiting clean would have the same problem.
    with open(LOCK_PATH, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log(syslog.LOG_ERR, "job {}: an earlier clean is still running".format(match.group(1)))
            return 4
        return clean(match.group(1), args.blank_firmware, args.fpga_dir)


if __name__ == "__main__":
    sys.exit(main())
