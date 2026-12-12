import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
from pynq_prolog import parse_gres_idx  # noqa: E402

# Captured on the PYNQ test cluster: Slurm 25.11.4, `scontrol show job -d 1`, 2026-11-18.
JOB_25_11 = """\
JobId=1 JobName=wrap
   SLUID=sF65M7PJFFWJ00
   UserId=alice(2001) GroupId=pynq-users(2000) MCS_label=N/A
   Priority=1 Nice=0 Account=pynq-course QOS=normal
   JobState=RUNNING Reason=None Dependency=(null)
   Requeue=1 Restarts=0 BatchFlag=1 Reboot=0 ExitCode=0:0
   DerivedExitCode=0:0
   RunTime=00:00:07 TimeLimit=00:02:00 TimeMin=N/A
   SubmitTime=2026-11-18T05:35:30 EligibleTime=2026-11-18T05:35:30
   AccrueTime=2026-11-18T05:35:30
   StartTime=2026-11-18T05:35:31 EndTime=2026-11-18T05:37:31 Deadline=N/A
   SuspendTime=None SecsPreSuspend=0 LastSchedEval=2026-11-18T05:35:31 Scheduler=Main
   Partition=pynq AllocNode:Sid=localhost:31826
   ReqNodeList=(null) ExcNodeList=(null)
   NodeList=gateway
   BatchHost=gateway
   NumNodes=1 NumCPUs=1 NumTasks=1 CPUs/Task=1 ReqB:S:C:T=0:0:*:*
   ReqTRES=cpu=1,mem=1800M,node=1,billing=1,gres/pynq=1
   AllocTRES=cpu=1,node=1,billing=1,gres/pynq=1
   Socks/Node=* NtasksPerN:B:S:C=0:0:*:* CoreSpec=*
   JOB_GRES=pynq:1
     Nodes=gateway CPU_IDs=0 Mem=0 GRES=pynq:1(IDX:0)
"""

GRES_LINE = "     Nodes=gateway CPU_IDs=0 Mem=0 GRES=pynq:1(IDX:0)"


def with_gres(gres):
    return JOB_25_11.replace(GRES_LINE, "     Nodes=gateway CPU_IDs=0 Mem=0 GRES=" + gres)


class ParseGresIdxTest(unittest.TestCase):
    def test_captured_25_11_output(self):
        self.assertEqual(parse_gres_idx(JOB_25_11), [0])

    def test_typed_gres(self):
        self.assertEqual(parse_gres_idx(with_gres("pynq:z2:1(IDX:3)")), [3])

    def test_index_ranges_and_lists(self):
        self.assertEqual(parse_gres_idx(with_gres("pynq:3(IDX:0-1,3)")), [0, 1, 3])

    def test_no_gres(self):
        self.assertEqual(parse_gres_idx(with_gres("")), [])

    def test_other_gres_ignored(self):
        self.assertEqual(parse_gres_idx(with_gres("gpu:1(IDX:0)")), [])

    def test_gres_in_user_fields_ignored(self):
        # JobName, WorkDir etc. are user-controlled and printed unescaped.
        forged = JOB_25_11.replace("JobName=wrap", "JobName=x GRES=pynq:1(IDX:1)")
        forged = forged.replace("   NodeList=gateway", "   WorkDir=/home/a/GRES=pynq:1(IDX:2)\n   NodeList=gateway")
        self.assertEqual(parse_gres_idx(forged), [0])
        self.assertEqual(parse_gres_idx(forged.replace(GRES_LINE, GRES_LINE[:GRES_LINE.index("GRES=") + 5])), [])

    def test_second_detail_line_raises(self):
        with self.assertRaises(ValueError):
            parse_gres_idx(JOB_25_11 + GRES_LINE.replace("IDX:0", "IDX:1") + "\n")


if __name__ == "__main__":
    unittest.main()
