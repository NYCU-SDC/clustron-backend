import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
from pynq_hook import Board, Config, clean_board, log_event, main, run_epilog, run_prolog  # noqa: E402
from test_job import ARRAY_2, FORGED, job, output  # noqa: E402

JOB_ON_BOARD1 = output(job(gres_detail=["pynq:1(IDX:1)"]))


def make_config(state, boards):
    return Config("pynq", state, 5.0, boards, "/etc/pynq/id_ed25519", "/etc/pynq/known_hosts", 10.0)


class Recorder:
    """Fake probe, clean and log that remember their calls."""

    def __init__(self, probe_result=None, clean_result=None):
        self.probe_result = probe_result
        self.clean_result = clean_result
        self.cleans = []
        self.probes = []
        self.events = []

    def probe(self, port, timeout):
        self.probes.append((port, timeout))
        return self.probe_result

    def clean(self, board, job_id, conf):
        self.cleans.append((board.name, job_id))
        return self.clean_result

    def log(self, level, msg, **fields):
        self.events.append((level, msg, fields))

    def levels(self):
        return [e[0] for e in self.events]


class StateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = os.path.join(tmp.name, "state")
        self.conf = make_config(self.state, {0: Board("board01", 22101), 1: Board("board02", 22102)})

    def write(self, *parts, text):
        os.makedirs(os.path.dirname(self.path(*parts)), exist_ok=True)
        with open(self.path(*parts), "w") as f:
            f.write(text)

    def files(self):
        return sorted(os.path.relpath(os.path.join(d, name), self.state)
                      for d, _, names in os.walk(self.state) for name in names)

    def path(self, *parts):
        return os.path.join(self.state, *parts)

    def read(self, *parts):
        with open(self.path(*parts)) as f:
            return f.read()


class PrologTest(StateTest):
    def run_job(self, rec, job_text=JOB_ON_BOARD1, job_id="4242", partition="pynq"):
        def scontrol(_id):
            rec.scontrol_calls += 1
            return job_text

        rec.scontrol_calls = 0
        run_prolog(job_id, partition, self.conf, scontrol, rec.probe, rec.clean, rec.log)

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

    def test_dirty_board_is_cleaned_for_the_old_job(self):
        self.write("disabled", "1.dirty", text="41 timed out after 10.0s\n")
        rec = Recorder()
        self.run_job(rec)
        self.assertEqual(rec.cleans, [("board02", "41")])
        self.assertEqual(self.files(), ["jobs/4242"])

    def test_board_stays_dirty_if_the_retry_fails(self):
        self.write("disabled", "1.dirty", text="41 timed out after 10.0s\n")
        rec = Recorder(clean_result="ssh failed: x")
        self.run_job(rec)
        self.assertEqual(self.read("disabled", "1.dirty"), "41 timed out after 10.0s\n")
        self.assertIn("warn", rec.levels())

    def test_answering_board_stays_dirty_until_cleaned(self):
        self.write("disabled", "1.unreachable", text="x\n")
        self.write("disabled", "1.dirty", text="41 x\n")
        self.run_job(Recorder(clean_result="x"))
        self.assertEqual(self.files(), ["disabled/1.dirty", "jobs/4242"])

    def test_unreachable_dirty_board_is_not_retried(self):
        self.write("disabled", "1.dirty", text="41 x\n")
        rec = Recorder(probe_result="no banner")
        self.run_job(rec)
        self.assertEqual(rec.cleans, [])
        self.assertEqual(self.files(), ["disabled/1.dirty", "disabled/1.unreachable", "jobs/4242"])

    def test_unreadable_dirty_marker_is_kept(self):
        for text in ("", "../x y\n"):
            with self.subTest(text):
                self.write("disabled", "1.dirty", text=text)
                rec = Recorder()
                self.run_job(rec)
                self.assertEqual(rec.cleans, [])
                self.assertIn("error", rec.levels())
                self.assertTrue(os.path.exists(self.path("disabled", "1.dirty")))

    def test_job_whose_epilog_did_not_finish_is_cleaned_first(self):
        # Its record is still there. Match by name too: the board may have moved in the config.
        for record in ("1 board02\n", "1 old-name\n", "5 board02\n"):
            with self.subTest(record):
                self.write("jobs", "41", text=record)
                rec = Recorder()
                self.run_job(rec)
                self.assertEqual(rec.cleans, [("board02", "41")])
                self.assertEqual(self.files(), ["jobs/4242"])

    def test_failed_clean_of_an_unfinished_job_disables_the_board(self):
        self.write("jobs", "41", text="1 board02\n")
        self.write("jobs", "40", text="1 board02\n")
        rec = Recorder(clean_result="x")
        self.run_job(rec)
        self.assertEqual(rec.cleans, [("board02", "40")])
        self.assertEqual(self.files(), ["disabled/1.dirty", "jobs/41", "jobs/4242"])
        rec = Recorder()
        self.run_job(rec)
        self.assertEqual(rec.cleans, [("board02", "40"), ("board02", "41")])
        self.assertEqual(self.files(), ["jobs/4242"])

    def test_records_of_other_boards_are_left_alone(self):
        self.write("jobs", "41", text="0 board01\n")
        rec = Recorder()
        self.run_job(rec)
        self.assertEqual(rec.cleans, [])
        self.assertEqual(self.files(), ["jobs/41", "jobs/4242"])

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


class EpilogTest(StateTest):
    def run_epilog(self, rec, job_id="4242", partition="pynq"):
        run_epilog(job_id, partition, self.conf, rec.clean, rec.log)

    def test_cleans_the_recorded_board(self):
        self.write("jobs", "4242", text="1 board02\n")
        rec = Recorder()
        self.run_epilog(rec)
        self.assertEqual(rec.cleans, [("board02", "4242")])
        self.assertEqual(rec.levels(), ["info"])
        self.assertEqual(self.files(), [])

    def test_failed_clean_disables_the_board(self):
        self.write("jobs", "4242", text="1 board02\n")
        rec = Recorder(clean_result="timed out")
        self.run_epilog(rec)
        self.assertEqual(self.files(), ["disabled/1.dirty"])
        self.assertEqual(self.read("disabled", "1.dirty"), "4242 timed out\n")
        self.assertEqual(rec.levels(), ["error"])

    def test_exception_while_cleaning_disables_the_board(self):
        def broken(board, job_id, conf):
            raise OSError("no space left")

        self.write("jobs", "4242", text="1 board02\n")
        rec = Recorder()
        rec.clean = broken
        self.run_epilog(rec)
        self.assertEqual(self.files(), ["disabled/1.dirty"])
        self.assertIn("no space left", self.read("disabled", "1.dirty"))

    def test_job_that_never_reached_its_board_is_not_cleaned(self):
        # The board was already disabled, so nothing of this job ran there. An
        # existing dirty marker names the job that still has to be cleaned.
        for marker, text in (("1.dirty", "41 timed out\n"), ("1.unreachable", "no banner\n")):
            with self.subTest(marker):
                self.write("jobs", "4242", text="1 board02\n")
                self.write("disabled", marker, text=text)
                rec = Recorder(clean_result="x")
                self.run_epilog(rec)
                self.assertEqual(rec.cleans, [])
                self.assertEqual(self.files(), ["disabled/" + marker])
                self.assertEqual(self.read("disabled", marker), text)
                os.unlink(self.path("disabled", marker))

    def test_no_record(self):
        rec = Recorder()
        self.run_epilog(rec)
        self.assertEqual(rec.cleans, [])
        self.assertEqual(rec.levels(), ["warn"])

    def test_bad_record_raises_and_is_kept(self):
        for text in ("", "x board02\n", "7 board08\n", "0 board02\n"):
            with self.subTest(text):
                self.write("jobs", "4242", text=text)
                rec = Recorder()
                with self.assertRaises(ValueError):
                    self.run_epilog(rec)
                self.assertEqual(rec.cleans, [])
                self.assertEqual(self.files(), ["jobs/4242"])

    def test_other_partition_and_bad_job_id(self):
        rec = Recorder()
        self.run_epilog(rec, partition="normal")
        self.assertEqual(rec.events, [])
        self.run_epilog(rec, job_id="../x")
        self.assertEqual(rec.levels(), ["error"])
        self.assertEqual(rec.cleans, [])


class CleanBoardTest(unittest.TestCase):
    """Runs clean_board against a fake ssh that records its arguments."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.conf = make_config(self.dir, {})

    def clean(self, script, timeout=5.0):
        ssh = os.path.join(self.dir, "ssh")
        with open(ssh, "w") as f:
            f.write("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}/args\n{}\n".format(self.dir, script))
        os.chmod(ssh, 0o755)
        conf = Config(**dict(vars(self.conf), clean_timeout_s=timeout))
        return clean_board(Board("board02", 22102), "42", conf, ssh=ssh)

    def test_success_and_command_line(self):
        self.assertIsNone(self.clean("exit 0"))
        with open(os.path.join(self.dir, "args")) as f:
            args = f.read().splitlines()
        self.assertEqual(args[-2:], ["root@127.0.0.1", "clean 42"])
        self.assertEqual(args[args.index("-p") + 1], "22102")
        self.assertEqual(args[args.index("-i") + 1], "/etc/pynq/id_ed25519")
        for option in ("StrictHostKeyChecking=yes", "HostKeyAlias=board02", "BatchMode=yes",
                       "UserKnownHostsFile=/etc/pynq/known_hosts"):
            self.assertIn(option, args)

    def test_agent_exit_codes(self):
        for code, reason in ((1, "processes"), (2, "directory"), (3, "bitstream"), (4, "still running"),
                             (64, "refused"), (9, "exit code 9")):
            with self.subTest(code):
                self.assertIn(reason, self.clean("exit {}".format(code)))

    def test_ssh_error_message_is_reported_but_not_board_output(self):
        reason = self.clean('echo forged >&2; echo forged; while [ "$1" != -E ]; do shift; done; '
                            'echo "Host key verification failed." > "$2"; exit 255')
        self.assertIn("Host key verification failed.", reason)
        self.assertNotIn("forged", reason)

    def test_only_the_last_line_of_ssh_errors_is_reported(self):
        # A changed host key prints a 12-line banner; the marker file holds one line.
        script = 'while [ "$1" != -E ]; do shift; done; cat {}/message > "$2"; exit 255'.format(self.dir)
        for message, expected in (("@@@@\nWARNING\r\nHost key verification failed.\r\n",
                                   "ssh failed: Host key verification failed."),
                                  ("", "ssh failed: no error message")):
            with open(os.path.join(self.dir, "message"), "w") as f:
                f.write(message)
            self.assertEqual(self.clean(script), expected)

    def test_timeout(self):
        start = time.monotonic()
        self.assertIn("timed out", self.clean("exec sleep 20", timeout=0.3))
        self.assertLess(time.monotonic() - start, 3)

    def test_ssh_missing(self):
        self.assertIn("cannot run ssh", clean_board(Board("b", 1), "42", self.conf, ssh=self.dir + "/nope"))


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
        self.epilog_log = os.path.join(self.dir, "epilog.log")

    def call(self, environ, scontrol=lambda _id: JOB_ON_BOARD1, config=None, log=None,
             clean=lambda board, job_id, conf: None):
        environ = dict({"SLURM_SCRIPT_CONTEXT": "prolog_slurmd"}, **environ)
        return main(environ=environ, scontrol=scontrol, probe=lambda port, timeout: None, clean=clean,
                    epilog_log=self.epilog_log,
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

    def test_epilog(self):
        env = {"SLURM_JOB_ID": "4242", "SLURM_JOB_PARTITION": "pynq"}
        self.call(env)
        self.assertEqual(self.call(dict(env, SLURM_SCRIPT_CONTEXT="epilog_slurmd")), 0)
        self.assertEqual(os.listdir(os.path.join(self.state, "jobs")), [])
        with open(self.epilog_log) as f:
            self.assertIn('level=info msg="board cleaned" job=4242 board=board02 idx=1', f.read())

    def test_epilog_returns_zero_on_errors(self):
        def broken(board, job_id, conf):
            raise RuntimeError("bug")

        env = {"SLURM_JOB_ID": "4242", "SLURM_JOB_PARTITION": "pynq"}
        self.call(env)
        self.assertEqual(self.call(dict(env, SLURM_SCRIPT_CONTEXT="epilog_slurmd"), clean=broken), 0)
        with open(self.epilog_log) as f:
            self.assertIn("RuntimeError: bug", f.read())
        self.assertEqual(os.listdir(os.path.join(self.state, "disabled")), ["1.dirty"])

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
