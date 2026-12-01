"""Tests for opt/acp/acp_socket_shim.py.  Run:  python3 -m unittest discover -s tests -v"""
import os
import socket
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = os.path.join(HERE, "..", "opt", "acp", "acp_socket_shim.py")
AGENT = [sys.executable, os.path.join(HERE, "fake_agent.py")]


class Shim:
    def __init__(self, *flags):
        self.proc = subprocess.Popen(
            [sys.executable, SHIM, *flags, "--", *AGENT],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.socks = []
        self.port = int(self.proc.stdout.readline())

    def connect(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.socks.append(s)
        return s

    def attach(self, deadline=5.0):
        """Connect, retrying while the shim still refuses (previous client not
        yet detached). Returns (sock, bytes already received)."""
        end = time.monotonic() + deadline
        while True:
            s = self.connect()
            s.settimeout(0.3)
            try:
                first = s.recv(65536)
            except socket.timeout:
                first = b""
                s.settimeout(5)
                return s, first
            except ConnectionResetError:
                first = None
            if first:
                s.settimeout(5)
                return s, first
            s.close()
            if time.monotonic() > end:
                raise AssertionError("shim never accepted a client")
            time.sleep(0.05)

    def finish(self, timeout=10):
        try:
            rc = self.proc.wait(timeout=timeout)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
        for s in self.socks:
            s.close()
        err = self.proc.stderr.read().decode()
        self.proc.stdout.close()
        self.proc.stderr.close()
        return rc, err

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
        return self.finish()


def read_lines(sock, count, buf=b""):
    while buf.count(b"\n") < count:
        b = sock.recv(65536)
        if not b:
            break
        buf += b
    return buf.decode().splitlines()


def exchange(sock, line, prefix=b""):
    sock.sendall(line.encode() + b"\n")
    return read_lines(sock, 1, prefix)[-1]


class PersistentTest(unittest.TestCase):
    def setUp(self):
        self.shim = None

    def tearDown(self):
        if self.shim:
            self.shim.kill()

    def start(self, *flags):
        self.shim = Shim("--persistent", *flags)
        return self.shim

    def test_reconnect_keeps_same_agent(self):
        shim = self.start()
        a, _ = shim.attach()
        self.assertEqual(exchange(a, "hello"), "1 hello")
        self.assertEqual(exchange(a, "again"), "2 again")
        a.close()
        b, _ = shim.attach()
        self.assertEqual(exchange(b, "steer"), "3 steer")  # counter survived
        b.close()

    def test_second_concurrent_client_refused(self):
        shim = self.start()
        a, _ = shim.attach()
        self.assertEqual(exchange(a, "one"), "1 one")
        b = shim.connect()
        try:
            got = b.recv(100)
        except ConnectionResetError:
            got = b""
        self.assertEqual(got, b"")  # closed immediately
        b.close()
        self.assertEqual(exchange(a, "two"), "2 two")  # first client unaffected
        a.sendall(b"exit 0\n")
        rc, err = shim.finish()
        self.shim = None
        self.assertIn("refused", err)

    def test_detach_then_reattach_replays_buffered_output(self):
        shim = self.start()
        a, _ = shim.attach()
        a.sendall(b"later x\n")  # reply arrives after we detach
        a.close()
        time.sleep(1.0)
        b, first = shim.attach()
        self.assertEqual(read_lines(b, 1, first), ["1 x"])
        self.assertEqual(exchange(b, "y"), "2 y")

    def test_replay_buffer_is_bounded_and_line_aligned(self):
        shim = self.start("--buffer-bytes", "100")
        a, _ = shim.attach()
        self.assertEqual(exchange(a, "ping"), "1 ping")
        a.sendall(b"burst 200\n")  # ~2 KB of output, all while detached
        a.close()
        time.sleep(0.5)
        d, first = shim.attach()
        d.sendall(b"mark\n")
        buf = first
        while b"mark" not in buf:
            more = d.recv(65536)
            self.assertTrue(more)
            buf += more
        before, _, _ = buf.partition(b"3 mark")
        self.assertLessEqual(len(before), 100)
        lines = before.decode().splitlines()
        self.assertTrue(lines)
        for ln in lines:
            self.assertRegex(ln, r"^burst \d+$")
        self.assertEqual(lines[-1], "burst 199")  # newest kept, oldest dropped
        d.sendall(b"exit 0\n")
        rc, err = shim.finish()
        self.shim = None
        self.assertIn("dropped", err)

    def test_stalled_client_does_not_wedge_agent(self):
        shim = self.start("--buffer-bytes", "65536", "--send-timeout", "1")
        a, _ = shim.attach()
        a.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        a.sendall(b"burst 300000\n")  # ~4 MB; we never read it
        b = None
        end = time.monotonic() + 10
        while time.monotonic() < end:  # the shim must drop the stalled client
            time.sleep(0.2)
            try:
                b, first = shim.attach(deadline=0.5)
                break
            except AssertionError:
                pass
        self.assertIsNotNone(b, "stalled client was never disconnected")
        b.sendall(b"alive\n")
        buf = first
        while b"alive" not in buf:
            more = b.recv(65536)
            self.assertTrue(more)
            buf += more
        self.assertIn(b"2 alive\n", buf)  # agent still responsive, same agent
        for ln in buf.decode().splitlines():
            self.assertRegex(ln, r"^(burst \d+|2 alive)$")  # only whole lines

    def test_partial_line_on_drop_is_discarded(self):
        shim = self.start()
        a, _ = shim.attach()
        a.sendall(b'{"half a frame')
        time.sleep(0.2)
        a.close()
        b, _ = shim.attach()
        self.assertEqual(exchange(b, "clean"), "1 clean")  # no merged garbage

    def test_agent_exit_ends_shim_with_rc(self):
        shim = self.start()
        a, _ = shim.attach()
        self.assertEqual(exchange(a, "hi"), "1 hi")
        a.sendall(b"exit 7\n")
        self.assertEqual(a.recv(100), b"")  # client closed
        rc, _ = shim.finish()
        self.shim = None
        self.assertEqual(rc, 7)

    def test_agent_exit_while_detached(self):
        shim = self.start()
        a, _ = shim.attach()
        a.sendall(b"exit 3\n")
        a.close()
        rc, _ = shim.finish()
        self.shim = None
        self.assertEqual(rc, 3)


class LegacyModesTest(unittest.TestCase):
    def test_serve_forever_spawns_fresh_agent_per_connection(self):
        shim = Shim("--serve-forever")
        try:
            for _ in range(2):
                s = shim.connect()
                self.assertEqual(exchange(s, "x"), "1 x")  # fresh counter
                s.shutdown(socket.SHUT_WR)
                s.recv(100)
                s.close()
        finally:
            shim.kill()

    def test_single_shot_serves_one_then_exits_zero(self):
        shim = Shim()
        s = shim.connect()
        self.assertEqual(exchange(s, "x"), "1 x")
        s.shutdown(socket.SHUT_WR)
        s.close()
        rc, _ = shim.finish()
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
