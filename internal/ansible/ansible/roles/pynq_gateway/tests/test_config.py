import os
import sys
import tempfile
import unittest

ROLE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROLE_DIR, "files"))
from pynq_hook import Board, Config, ConfigError, load_config  # noqa: E402

try:
    import jinja2
    import yaml
except ImportError:
    jinja2 = yaml = None

SAMPLE = """\
# Managed by Ansible (role pynq_gateway). Do not edit.
partition=pynq
state_dir=/var/lib/pynq
probe_timeout_s=5
ssh_key=/etc/pynq/id_ed25519
known_hosts=/etc/pynq/known_hosts
clean_timeout_s=10

board.0=board01 22101
board.1=board02 22102
"""

EXPECTED = Config("pynq", "/var/lib/pynq", 5.0,
                  {0: Board("board01", 22101), 1: Board("board02", 22102)},
                  "/etc/pynq/id_ed25519", "/etc/pynq/known_hosts", 10.0)


class ConfigTest(unittest.TestCase):
    def load_text(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write(text)
        self.addCleanup(os.unlink, f.name)
        return load_config(f.name)

    def test_load_config_parses_all_keys(self):
        self.assertEqual(self.load_text(SAMPLE), EXPECTED)

    def test_load_config_rejects_bad_input(self):
        cases = {
            "missing partition": SAMPLE.replace("partition=pynq\n", ""),
            "non-numeric index": SAMPLE.replace("board.0=", "board.x="),
            "non-numeric port": SAMPLE.replace("22101", "abc"),
            "port zero": SAMPLE.replace("22101", "0"),
            "port too large": SAMPLE.replace("22101", "65536"),
            "board without port": SAMPLE.replace("board01 22101", "board01"),
            "duplicate key": SAMPLE + "partition=other\n",
            "line without =": SAMPLE + "garbage\n",
            "zero timeout": SAMPLE.replace("probe_timeout_s=5", "probe_timeout_s=0"),
            "zero clean timeout": SAMPLE.replace("clean_timeout_s=10", "clean_timeout_s=0"),
            "endless clean timeout": SAMPLE.replace("clean_timeout_s=10", "clean_timeout_s=inf"),
            "timeout is not a number": SAMPLE.replace("clean_timeout_s=10", "clean_timeout_s=nan"),
            "missing ssh_key": SAMPLE.replace("ssh_key=/etc/pynq/id_ed25519\n", ""),
            "unknown key": SAMPLE + "probe_timeout=3\n",
            "non-ASCII digit index": SAMPLE.replace("board.0=", "board.\u00b2="),
            "non-ASCII digit port": SAMPLE.replace("22101", "2210\u00b9"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaises(ConfigError):
                    self.load_text(text)

    @unittest.skipUnless(jinja2 and yaml, "needs jinja2 and PyYAML")
    def test_template_renders_loadable_config(self):
        with open(os.path.join(ROLE_DIR, "defaults", "main.yaml")) as f:
            variables = yaml.safe_load(f)
        variables["pynq_boards"] = [{"name": "board01", "port": 22101},
                                    {"name": "board02", "port": 22102}]
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(ROLE_DIR, "templates")),
                                 undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
        rendered = env.get_template("pynq.conf.j2").render(**variables)
        self.assertEqual(self.load_text(rendered), EXPECTED)


if __name__ == "__main__":
    unittest.main()
