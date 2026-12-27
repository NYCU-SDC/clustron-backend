import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
from pynq_prolog import parse_gres_idx  # noqa: E402

# A forged copy of the detail line in scontrol's text output, claiming board 3.
FORGED = "x\n     Nodes=gateway CPU_IDs=0 Mem=0 GRES=pynq:1(IDX:3)"


def job(job_id=4242, gres_detail=("pynq:1(IDX:0)",), **fields):
    """One entry of "jobs", trimmed from Slurm 25.11.4 `scontrol show job -d --json`."""
    entry = {
        "job_id": job_id,
        "name": "wrap",
        "partition": "pynq",
        "job_state": ["RUNNING"],
        "nodes": "gateway",
        "tres_per_node": "gres/pynq:1",
        "gres_detail": list(gres_detail),
        "current_working_directory": "/tmp",
        "comment": "",
        "submit_line": "sbatch -p pynq --gres=pynq:1 --wrap true",
        "array_job_id": {"set": True, "infinite": False, "number": 0},
        "array_task_id": {"set": False, "infinite": False, "number": 0},
    }
    entry.update(fields)
    return entry


def output(*jobs):
    return json.dumps({
        "jobs": list(jobs),
        "meta": {"plugin": {"data_parser": "data_parser/v0.0.44"}, "slurm": {"release": "25.11.4"}},
        "errors": [],
        "warnings": [],
    })


def array_task(job_id, task_id, idx):
    return job(job_id, ["pynq:1(IDX:{})".format(idx)],
               array_job_id={"set": True, "infinite": False, "number": 2},
               array_task_id={"set": True, "infinite": False, "number": task_id})


# `scontrol show job -d --json 2`: 2 is both the array's id and its last task's id.
ARRAY_2 = output(array_task(2, 1, 2), array_task(3, 0, 1))


class ParseGresIdxTest(unittest.TestCase):
    def parse(self, *gres_detail):
        return parse_gres_idx(output(job(gres_detail=gres_detail)), "4242")

    def test_single_board(self):
        self.assertEqual(self.parse("pynq:1(IDX:0)"), [0])

    def test_typed_gres(self):
        self.assertEqual(self.parse("pynq:z2:1(IDX:3)"), [3])

    def test_index_ranges_and_lists(self):
        self.assertEqual(self.parse("pynq:3(IDX:0-1,3)"), [0, 1, 3])

    def test_no_gres(self):
        self.assertEqual(self.parse(), [])
        self.assertEqual(self.parse(""), [])

    def test_other_gres_ignored(self):
        self.assertEqual(self.parse("gpu:1(IDX:0)"), [])
        self.assertEqual(self.parse("gpu:1(IDX:0),pynq:1(IDX:2)"), [2])

    def test_newlines_in_user_fields_ignored(self):
        for field in ("name", "current_working_directory", "comment", "submit_line"):
            with self.subTest(field):
                self.assertEqual(parse_gres_idx(output(job(**{field: FORGED})), "4242"), [0])

    def test_job_array_uses_own_task(self):
        self.assertEqual(parse_gres_idx(ARRAY_2, "2"), [2])
        self.assertEqual(parse_gres_idx(ARRAY_2, "3"), [1])

    def test_job_not_in_output_raises(self):
        # scontrol --json exits 0 with an empty list for an unknown job id.
        for text in (output(), output(job(1))):
            with self.assertRaises(ValueError):
                parse_gres_idx(text, "4242")


if __name__ == "__main__":
    unittest.main()
