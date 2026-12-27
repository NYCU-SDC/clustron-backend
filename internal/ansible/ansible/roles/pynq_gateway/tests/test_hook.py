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
from pynq_hook import Board, Config, log_event, main, run_prolog  # noqa: E402
from test_job import ARRAY_2, FORGED, job, output  # noqa: E402

JOB_ON_BOARD1 = output(job(gres_detail=["pynq:1(IDX:1)"]))


def make_config(state, boards):
    return Config("pynq", state, 5.0, boards, "/etc/pynq/id_ed25519", "/etc/pynq/known_hosts", 10.0)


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


class PrologTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = os.path.join(tmp.name, "state")
        self.conf = make_config(self.state, {0: Board("board01", 22101), 1: Board("board02", 22102)})

    def run_job(self, rec, job_text=JOB_ON_BOARD1, job_id="4242", partition="pynq"):
        def scontrol(_id):
            rec.scontrol_calls += 1
            return job_text

        rec.scontrol_calls = 0
        run_prolog(job_id, partition, self.conf, scontrol, rec.probe, rec.log)

    def path(self, *parts):
        return os.path.join(self.state, *parts)

    def read(self, *parts):
        with open(self.path(*parts)) as f:
            return f.read()

    def test_records_board_and_clears_marker(self):
        os.makedirs(self.path("disabled"))
        open(self.path("disabled", "1.unreachable"), "w").close()
        rec = Recorder(probe_result=None)
        self.run_job(rec)
        self.assertEqual(self.read("jobs", "4242"), "1 board02\n")
        self.assertFalse(os.path.exists(self.path("disabled", "1.unreachable")))
        self.assertEqual(rec.probes, [(22102, 5.0)])

    def test_probe_failure_disables_board(self):
        rec = Recorder(probe_result="no SSH banner")
        self.run_job(rec)
        self.assertIn("no SSH banner", self.read("disabled", "1.unreachable"))
        self.assertEqual(self.read("jobs", "4242"), "1 board02\n")
        self.assertIn("warn", rec.levels())

    def test_other_partition_does_nothing(self):
        rec = Recorder()
        self.run_job(rec, partition="normal")
        self.assertFalse(os.path.exists(self.state))
        self.assertEqual(rec.probes, [])
        self.assertEqual(rec.scontrol_calls, 0)

    def test_partition_comes_from_slurm_env_not_scontrol(self):
        rec = Recorder()
        self.run_job(rec, job_text=output(job(gres_detail=["pynq:1(IDX:1)"], partition="normal")))
        self.assertEqual(self.read("jobs", "4242"), "1 board02\n")

    def test_forged_fields_do_not_change_or_suppress_the_record(self):
        text = output(job(gres_detail=["pynq:1(IDX:1)"], name=FORGED, comment=FORGED,
                          current_working_directory=FORGED))
        rec = Recorder()
        self.run_job(rec, job_text=text)
        self.assertEqual(self.read("jobs", "4242"), "1 board02\n")
        self.assertEqual(rec.probes, [(22102, 5.0)])

    def test_each_array_task_records_its_own_board(self):
        self.conf = make_config(self.state, {1: Board("board02", 22102), 2: Board("board03", 22103)})
        for job_id in ("2", "3"):
            self.run_job(Recorder(), job_text=ARRAY_2, job_id=job_id)
        self.assertEqual(self.read("jobs", "2"), "2 board03\n")
        self.assertEqual(self.read("jobs", "3"), "1 board02\n")

    def test_unknown_index_logs_error(self):
        rec = Recorder()
        self.run_job(rec, job_text=output(job(gres_detail=["pynq:1(IDX:7)"])))
        self.assertFalse(os.path.exists(self.path("jobs")))
        self.assertIn("error", rec.levels())

    def test_no_board_assigned_logs_error(self):
        rec = Recorder()
        self.run_job(rec, job_text=output(job(gres_detail=[])))
        self.assertFalse(os.path.exists(self.path("jobs")))
        self.assertIn("error", rec.levels())

    def test_two_boards_logs_error(self):
        rec = Recorder()
        self.run_job(rec, job_text=output(job(gres_detail=["pynq:2(IDX:0-1)"])))
        self.assertFalse(os.path.exists(self.path("jobs")))
        self.assertEqual(rec.probes, [])
        self.assertIn("error", rec.levels())


class MainTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.state = os.path.join(self.dir, "state")
        self.config = os.path.join(self.dir, "pynq.conf")
        with open(self.config, "w") as f:
            f.write("partition=pynq\nstate_dir={}\nprobe_timeout_s=5\nssh_key=/k\nknown_hosts=/h\n"
                    "clean_timeout_s=10\nboard.1=board02 22102\n".format(self.state))
        self.log = os.path.join(self.dir, "prolog.log")

    def call(self, environ, scontrol=lambda _id: JOB_ON_BOARD1, config=None, log=None):
        environ = dict({"SLURM_SCRIPT_CONTEXT": "prolog_slurmd"}, **environ)
        return main(environ=environ, scontrol=scontrol, probe=lambda port, timeout: None,
                    prolog_log=log or self.log, config_path=config or self.config)

    def test_success_writes_record(self):
        self.assertEqual(self.call({"SLURM_JOB_ID": "4242", "SLURM_JOB_PARTITION": "pynq"}), 0)
        with open(os.path.join(self.state, "jobs", "4242")) as f:
            self.assertEqual(f.read(), "1 board02\n")

    def test_always_returns_zero_and_writes_no_state(self):
        def hang(_id):
            raise subprocess.TimeoutExpired("scontrol", 10)

        env = {"SLURM_JOB_PARTITION": "pynq"}

        cases = {
            "config missing": dict(environ=dict(env, SLURM_JOB_ID="4242"), config=os.path.join(self.dir, "nope")),
            "job id unset": dict(environ=env),
            "job id not a number": dict(environ=dict(env, SLURM_JOB_ID="../x")),
            "job id with non-ASCII digit": dict(environ=dict(env, SLURM_JOB_ID="4\u00b2")),
            "unknown context": dict(environ=dict(env, SLURM_JOB_ID="4242", SLURM_SCRIPT_CONTEXT="x")),
            "partition unset": dict(environ={"SLURM_JOB_ID": "4242"}),
            "scontrol hangs": dict(environ=dict(env, SLURM_JOB_ID="4242"), scontrol=hang),
        }
        bad_output = {
            "empty output": "",
            "not JSON": "JobId=4242 JobName=wrap\n",
            "truncated JSON": JOB_ON_BOARD1[:-20],
            "no jobs key": "{}",
            "not an object": "[]",
            "job without gres_detail": '{"jobs": [{"job_id": 4242}]}',
            "job not listed": output(),
        }
        for name, text in bad_output.items():
            cases[name] = dict(environ=dict(env, SLURM_JOB_ID="4242"), scontrol=lambda _id, text=text: text)
        for name, kwargs in cases.items():
            with self.subTest(name):
                self.assertEqual(self.call(**kwargs), 0)
                self.assertFalse(os.path.exists(self.state))
                with open(self.log) as f:
                    self.assertIn("level=error", f.read().splitlines()[-1])

    def test_scontrol_error_message_is_logged(self):
        def fail(_id):
            raise subprocess.CalledProcessError(1, ["scontrol"], output="",
                                                stderr="slurm_load_jobs error: Invalid job id specified\n")

        self.assertEqual(self.call({"SLURM_JOB_ID": "4242", "SLURM_JOB_PARTITION": "pynq"}, scontrol=fail), 0)
        with open(self.log) as f:
            self.assertIn("Invalid job id specified", f.read())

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

    def test_carriage_return_is_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "prolog.log")
            log_event(path, "warn", "x", reason="a\r\nb")
            with open(path, newline="") as f:
                self.assertIn('reason="a\\r\\nb"\n', f.read())

    def test_does_not_follow_symlinked_log(self):
        # /var/log/slurm is owned by the slurm user; root must not append through its symlinks.
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "root-owned")
            with open(target, "w") as f:
                f.write("keep\n")
            link = os.path.join(d, "prolog.log")
            os.symlink(target, link)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                log_event(link, "info", "hello")
            with open(target) as f:
                self.assertEqual(f.read(), "keep\n")
            self.assertIn("msg=hello", err.getvalue())


if __name__ == "__main__":
    unittest.main()
