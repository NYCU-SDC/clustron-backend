import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
from pynq_prolog import Board, Config, log_event, main, run  # noqa: E402
from test_job import JOB_25_11, with_gres  # noqa: E402

JOB_ON_BOARD1 = with_gres("pynq:1(IDX:1)")


class Recorder:
    """Fake probe and log that remember their calls."""

    def __init__(self, probe_result=None):
        self.probe_result = probe_result
        self.probes = []
        self.events = []

    def probe(self, port, timeout):
        self.probes.append((port, timeout))
        return self.probe_result

    def log(self, level, msg, **fields):
        self.events.append((level, msg, fields))

    def levels(self):
        return [e[0] for e in self.events]


class RunTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = os.path.join(tmp.name, "state")
        self.conf = Config("pynq", self.state, 5.0, {0: Board("board01", 22101), 1: Board("board02", 22102)})

    def run_job(self, rec, job_text=JOB_ON_BOARD1, job_id="4242"):
        run(job_id, self.conf, lambda _id: job_text, rec.probe, rec.log)

    def path(self, *parts):
        return os.path.join(self.state, *parts)

    def read(self, *parts):
        with open(self.path(*parts)) as f:
            return f.read()

    def test_records_board_and_clears_marker(self):
        os.makedirs(self.path("disabled"))
        open(self.path("disabled", "1"), "w").close()
        rec = Recorder(probe_result=None)
        self.run_job(rec)
        self.assertEqual(self.read("jobs", "4242"), "1 board02\n")
        self.assertFalse(os.path.exists(self.path("disabled", "1")))
        self.assertEqual(rec.probes, [(22102, 5.0)])

    def test_probe_failure_disables_board(self):
        rec = Recorder(probe_result="no SSH banner")
        self.run_job(rec)
        self.assertIn("no SSH banner", self.read("disabled", "1"))
        self.assertEqual(self.read("jobs", "4242"), "1 board02\n")
        self.assertIn("warn", rec.levels())

    def test_other_partition_does_nothing(self):
        rec = Recorder()
        self.run_job(rec, job_text=JOB_25_11.replace("Partition=pynq ", "Partition=normal "))
        self.assertFalse(os.path.exists(self.state))
        self.assertEqual(rec.probes, [])

    def test_unknown_index_logs_error(self):
        rec = Recorder()
        self.run_job(rec, job_text=with_gres("pynq:1(IDX:7)"))
        self.assertFalse(os.path.exists(self.path("jobs")))
        self.assertIn("error", rec.levels())

    def test_no_board_assigned_logs_error(self):
        rec = Recorder()
        self.run_job(rec, job_text=with_gres(""))
        self.assertFalse(os.path.exists(self.path("jobs")))
        self.assertIn("error", rec.levels())


class MainTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.state = os.path.join(self.dir, "state")
        self.config = os.path.join(self.dir, "pynq.conf")
        with open(self.config, "w") as f:
            f.write("partition=pynq\nstate_dir={}\nprobe_timeout_s=5\nboard.1=board02 22102\n".format(self.state))
        self.log = os.path.join(self.dir, "prolog.log")

    def call(self, environ, scontrol=lambda _id: JOB_ON_BOARD1, config=None, log=None):
        return main(environ=environ, scontrol=scontrol, probe=lambda port, timeout: None,
                    log_path=log or self.log, config_path=config or self.config)

    def test_success_writes_record(self):
        self.assertEqual(self.call({"SLURM_JOB_ID": "4242"}), 0)
        with open(os.path.join(self.state, "jobs", "4242")) as f:
            self.assertEqual(f.read(), "1 board02\n")

    def test_always_returns_zero_and_writes_no_state(self):
        def hang(_id):
            raise subprocess.TimeoutExpired("scontrol", 10)

        cases = {
            "config missing": dict(environ={"SLURM_JOB_ID": "4242"}, config=os.path.join(self.dir, "nope")),
            "job id unset": dict(environ={}),
            "job id not a number": dict(environ={"SLURM_JOB_ID": "../x"}),
            "scontrol hangs": dict(environ={"SLURM_JOB_ID": "4242"}, scontrol=hang),
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                self.assertEqual(self.call(**kwargs), 0)
                self.assertFalse(os.path.exists(self.state))
                with open(self.log) as f:
                    self.assertIn("level=error", f.read().splitlines()[-1])

    def test_unwritable_log_goes_to_stderr(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = self.call({}, log=os.path.join(self.dir, "missing-dir", "prolog.log"))
        self.assertEqual(rc, 0)
        self.assertIn("level=error", err.getvalue())


class LogEventTest(unittest.TestCase):
    def test_log_event_format(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "prolog.log")
            log_event(path, "warn", "probe failed", job="4242", reason='no "SSH" banner')
            log_event(path, "info", "ok")
            with open(path) as f:
                lines = f.read().splitlines()
        ts = r"ts=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z"
        self.assertRegex(lines[0], "^" + ts + re.escape(
            ' level=warn msg="probe failed" job=4242 reason="no \\"SSH\\" banner"') + "$")
        self.assertRegex(lines[1], "^" + ts + " level=info msg=ok$")


if __name__ == "__main__":
    unittest.main()
