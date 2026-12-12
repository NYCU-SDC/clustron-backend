import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "files"))
from pynq_prolog import probe_board  # noqa: E402


class FakeBoard:
    """One-connection TCP listener on 127.0.0.1 that sends `greeting`, then
    closes, or stays silent until the test ends when greeting is None."""

    def __init__(self, greeting):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._serve, args=(greeting,), daemon=True)
        self.thread.start()

    def _serve(self, greeting):
        conn, _ = self.sock.accept()
        with conn:
            if greeting is None:
                self.done.wait(5)
            else:
                conn.sendall(greeting)

    def close(self):
        self.done.set()
        self.sock.close()
        self.thread.join(5)


class ProbeBoardTest(unittest.TestCase):
    def board(self, greeting):
        b = FakeBoard(greeting)
        self.addCleanup(b.close)
        return b

    def test_ssh_banner_is_reachable(self):
        self.assertIsNone(probe_board(self.board(b"SSH-2.0-OpenSSH_8.2p1\r\n").port, 2.0))

    def test_tunnel_up_board_down(self):
        # ssh -R accepts the connection, then closes it when the board does not answer.
        reason = probe_board(self.board(b"").port, 2.0)
        self.assertIn("banner", reason)

    def test_non_ssh_service(self):
        reason = probe_board(self.board(b"HTTP/1.1 400 Bad Request\r\n").port, 2.0)
        self.assertIn("banner", reason)

    def test_nothing_listening(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.assertIsNotNone(probe_board(port, 2.0))

    def test_silent_board_times_out(self):
        port = self.board(None).port
        start = time.monotonic()
        reason = probe_board(port, 0.3)
        self.assertIsNotNone(reason)
        self.assertLess(time.monotonic() - start, 1.0)


if __name__ == "__main__":
    unittest.main()
