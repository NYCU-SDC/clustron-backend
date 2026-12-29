import contextlib
import fcntl
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
import pynq_board_agent as agent  # noqa: E402


class TempDirTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)

    def write(self, *parts, text=""):
        path = os.path.join(self.dir, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        return path

    def patch(self, name, value):
        p = mock.patch.object(agent, name, value)
        self.addCleanup(p.stop)
        return p.start()


class MainTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.clean = self.patch("clean", mock.Mock(return_value=0))
        self.patch("log", mock.Mock())
        self.lock = self.patch("LOCK_PATH", os.path.join(self.dir, "lock"))

    def call(self, command, argv=()):
        return agent.main(list(argv), {} if command is None else {"SSH_ORIGINAL_COMMAND": command})

    def test_clean_command(self):
        self.assertEqual(self.call("clean 42"), 0)
        self.assertEqual(self.clean.call_args[0], ("42", None, "/sys/class/fpga_manager/fpga0"))

    def test_options_come_from_the_forced_command(self):
        self.call("clean 42", ["--blank-firmware", "blank.bin", "--fpga-dir", "/f"])
        self.assertEqual(self.clean.call_args[0], ("42", "blank.bin", "/f"))

    def test_bad_option_is_not_reported_as_a_failed_step(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.call("clean 42", ["--blank-frimware", "x"]), 64)
        self.clean.assert_not_called()

    def test_only_one_clean_at_a_time(self):
        with open(self.lock, "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertEqual(self.call("clean 42"), 4)
        self.clean.assert_not_called()
        self.assertEqual(self.call("clean 42"), 0)

    def test_exit_code_is_passed_on(self):
        self.clean.return_value = 2
        self.assertEqual(self.call("clean 42"), 2)

    def test_other_commands_are_refused(self):
        for command in (None, "", "clean", "clean ../x", "clean 42 43", "clean 42\n", "clean 4\u00b2", "clean -1",
                        "clean 42;id", "reset", "bash"):
            with self.subTest(command):
                self.assertEqual(self.call(command), 64)
        self.clean.assert_not_called()


class BlockUnitTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.units = self.patch("RUNTIME_UNIT_DIR", os.path.join(self.dir, "units"))
        self.link = os.path.join(self.units, "pynq-job-42.service")

    def test_masks_the_unit_and_can_repeat(self):
        for _ in range(2):
            agent.block_unit("pynq-job-42.service")
            self.assertEqual(os.readlink(self.link), "/dev/null")

    def test_replaces_a_unit_file_left_by_the_job(self):
        self.write("units", "pynq-job-42.service", text="[Service]\n")
        agent.block_unit("pynq-job-42.service")
        self.assertEqual(os.readlink(self.link), "/dev/null")


class JobPidsTest(TempDirTest):
    def proc(self, pid, cgroup, state="S"):
        self.write(str(pid), "cgroup", text=cgroup)
        self.write(str(pid), "stat", text="{} (a) b) {} 1 1".format(pid, state))

    def test_process_name_cut_inside_a_character(self):
        # The kernel cuts names at 15 bytes, which can split a multibyte character.
        self.proc(10, "0::/system.slice/pynq-job-42.service\n")
        with open(os.path.join(self.dir, "10", "stat"), "wb") as f:
            f.write(b"10 (" + "a影像處理程式".encode()[:15] + b") S 1 1")
        self.assertEqual(agent.job_pids("pynq-job-42.service", proc=self.dir), [10])

    def test_finds_only_live_processes_of_the_unit(self):
        self.proc(10, "0::/system.slice/pynq-job-42.service\n")
        self.proc(11, "0::/system.slice/pynq-job-42.service/child\n")
        self.proc(12, "4:pids:/system.slice/pynq-job-42.service\n1:name=systemd:/system.slice/pynq-job-42.service\n")
        self.proc(13, "0::/system.slice/pynq-job-42.service\n", state="Z")
        self.proc(14, "0::/system.slice/pynq-job-421.service\n")
        self.proc(15, "0::/system.slice/ssh.service\n")
        self.write("self", "cgroup", text="0::/system.slice/pynq-job-42.service\n")
        os.makedirs(os.path.join(self.dir, "16"))  # exited while we were reading
        self.assertEqual(sorted(agent.job_pids("pynq-job-42.service", proc=self.dir)), [10, 11, 12])


class RemoveJobDirTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.jobs = os.path.join(self.dir, "jobs")
        self.outside = self.write("outside", "keep", text="keep\n")

    def assert_outside_kept(self):
        with open(self.outside) as f:
            self.assertEqual(f.read(), "keep\n")

    def test_removes_only_this_job(self):
        self.write("jobs", "42", "sub", "design.bit")
        other = self.write("jobs", "43", "design.bit")
        agent.remove_job_dir(self.jobs, "42")
        self.assertEqual(os.listdir(self.jobs), ["43"])
        self.assertTrue(os.path.exists(other))

    def test_nothing_to_remove(self):
        agent.remove_job_dir(self.jobs, "42")

    def test_symlinks_are_not_followed(self):
        self.write("jobs", "42", "x")
        os.symlink(os.path.dirname(self.outside), os.path.join(self.jobs, "42", "dir"))
        os.symlink(self.outside, os.path.join(self.jobs, "42", "file"))
        agent.remove_job_dir(self.jobs, "42")
        self.assert_outside_kept()
        os.symlink(os.path.dirname(self.outside), os.path.join(self.jobs, "42"))
        agent.remove_job_dir(self.jobs, "42")
        self.assertEqual(os.listdir(self.jobs), [])
        self.assert_outside_kept()

    def test_symlinked_jobs_dir_is_refused(self):
        self.write("outside", "42", "keep")
        os.symlink(os.path.dirname(self.outside), self.jobs)
        with self.assertRaises(OSError):
            agent.remove_job_dir(self.jobs, "42")
        self.assertTrue(os.path.exists(os.path.join(self.dir, "outside", "42", "keep")))

    def test_mounts_below(self):
        mountinfo = self.write("mountinfo", text=(
            "1 0 0:1 / / rw - ext4 /dev/a rw\n"
            "2 1 0:2 / /run/pynq/jobs/42/a rw - tmpfs t rw\n"
            "3 2 0:2 / /run/pynq/jobs/42/a/b\\040c rw - tmpfs t rw\n"
            "4 1 0:2 / /run/pynq/jobs/421 rw - tmpfs t rw\n"))
        self.assertEqual(agent.mounts_below("/run/pynq/jobs/42", mountinfo),
                         ["/run/pynq/jobs/42/a/b c", "/run/pynq/jobs/42/a"])


class LoadFirmwareTest(TempDirTest):
    def test_loads_a_full_bitstream(self):
        self.write("state", text="operating\n")
        self.write("flags", text="1\n")
        self.write("firmware")
        agent.load_firmware(self.dir, "blank.bin")
        for name, expected in (("flags", "0"), ("firmware", "blank.bin")):
            with open(os.path.join(self.dir, name)) as f:
                self.assertEqual(f.read(), expected)

    def test_state_after_loading_is_checked(self):
        self.write("state", text="write error\n")
        with self.assertRaisesRegex(OSError, "write error"):
            agent.load_firmware(self.dir, "blank.bin")

    def test_no_fpga_manager(self):
        with self.assertRaises(OSError):
            agent.load_firmware(os.path.join(self.dir, "missing"), "blank.bin")


class UnmountTest(TempDirTest):
    """Fakes umount and the mount table; the real ones need root."""

    def unmount(self, mounts, effects):
        def run(cmd, **_):
            for point in effects.get(cmd[-1], ()):
                if point in mounts:
                    mounts.remove(point)

        self.patch("mounts_below", lambda path: list(mounts))
        self.patch("subprocess", mock.Mock(run=run, DEVNULL=None))
        agent.unmount_below("/j/42")

    def test_unmounting_one_can_remove_others(self):
        mounts = ["/j/42/a/b", "/j/42/b", "/j/42/a"]
        self.unmount(mounts, {"/j/42/a/b": ["/j/42/a/b", "/j/42/b"], "/j/42/a": ["/j/42/a"]})
        self.assertEqual(mounts, [])

    def test_stacked_mounts(self):
        mounts = ["/j/42/a", "/j/42/a"]
        self.unmount(mounts, {"/j/42/a": ["/j/42/a"]})
        self.assertEqual(mounts, [])

    def test_stuck_mount_raises(self):
        with self.assertRaisesRegex(OSError, "/j/42/a"):
            self.unmount(["/j/42/a"], {})


class CleanTest(TempDirTest):
    def setUp(self):
        super().setUp()
        self.log = self.patch("log", mock.Mock())
        self.steps = []
        self.fail = {}
        for name in ("block_unit", "stop_unit", "load_firmware", "remove_job_dir"):
            self.patch(name, self.step(name))

    def step(self, name):
        def call(*args):
            self.steps.append(name)
            if name in self.fail:
                raise self.fail[name]
        return call

    def clean(self, blank="blank.bin"):
        return agent.clean("42", blank, "/f")

    def test_order_of_steps(self):
        self.assertEqual(self.clean(), 0)
        self.assertEqual(self.steps, ["block_unit", "stop_unit", "load_firmware", "remove_job_dir"])

    def test_without_blank_bitstream_warns_and_succeeds(self):
        self.assertEqual(self.clean(blank=None), 0)
        self.assertEqual(self.steps, ["block_unit", "stop_unit", "remove_job_dir"])
        self.assertIn(agent.syslog.LOG_WARNING, [c[0][0] for c in self.log.call_args_list])

    def test_exit_codes(self):
        for name, code in (("block_unit", 1), ("stop_unit", 1), ("remove_job_dir", 2), ("load_firmware", 3)):
            with self.subTest(name):
                self.steps.clear()
                self.fail = {name: OSError("x")}
                self.assertEqual(self.clean(), code)
                self.assertEqual(len(self.steps), 4, "a failed step must not skip the others")

    def test_first_failure_decides_the_exit_code(self):
        self.fail = {"stop_unit": OSError("x"), "remove_job_dir": ValueError("x")}
        self.assertEqual(self.clean(), 1)


if __name__ == "__main__":
    unittest.main()
