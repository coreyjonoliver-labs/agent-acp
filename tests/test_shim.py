"""Tests for opt/acp/acp_socket_shim.py.  Run:  python3 -m unittest discover -s tests -v"""
import os
import signal
import socket
import subprocess
import sys
import time
import importlib.util
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SHIM = os.path.join(HERE, "..", "opt", "acp", "acp_socket_shim.py")
AGENT = [sys.executable, os.path.join(HERE, "fake_agent.py")]


_spec = importlib.util.spec_from_file_location("acp_socket_shim", SHIM)
shim_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(shim_mod)


class FakeConn:
    def shutdown(self, how):
        pass


class HubTest(unittest.TestCase):
    """Deterministic checks of the replay buffer's alignment rules."""

    def client(self, hub):
        c = shim_mod.Client(FakeConn(), "test")
        self.assertTrue(hub.attach(c))
        return c

    def test_detach_mid_line_drops_rest_of_that_line(self):
        hub = shim_mod.Hub(1024)
        c = self.client(hub)
        hub.append(b"aaa\nbbbb")
        pos, data = hub.take(c)
        hub.sent(pos, data, 6)  # client got "aaa\nbb"
        hub.detach(c)
        self.assertEqual(bytes(hub.buf), b"")
        hub.append(b"bb\nccc\n")  # the line's tail arrives later
        self.assertEqual(bytes(hub.buf), b"ccc\n")

    def test_detach_mid_line_with_tail_already_buffered(self):
        hub = shim_mod.Hub(1024)
        c = self.client(hub)
        hub.append(b"x1\nx2-long\nx3\n")
        pos, data = hub.take(c)
        hub.sent(pos, data, 5)  # "x1\nx2"
        hub.detach(c)
        self.assertEqual(bytes(hub.buf), b"x3\n")

    def test_overflow_while_chunk_in_flight(self):
        hub = shim_mod.Hub(10)
        c = self.client(hub)
        hub.append(b"11\n22\n33\n")
        pos, data = hub.take(c)
        hub.append(b"44\n55\n")  # overflow drops "11\n22\n" mid-send
        self.assertTrue(c.dead)  # a client a full buffer behind is dropped
        self.assertEqual(bytes(hub.buf), b"33\n44\n55\n")
        hub.sent(pos, data, len(data))
        self.assertEqual(bytes(hub.buf), b"44\n55\n")
        hub.detach(c)
        self.assertEqual(bytes(hub.buf), b"44\n55\n")  # already aligned

    def test_line_longer_than_buffer_is_skipped_whole(self):
        hub = shim_mod.Hub(5)
        hub.append(b"abcdefgh")
        self.assertEqual(bytes(hub.buf), b"")
        hub.append(b"ij\nk\n")
        self.assertEqual(bytes(hub.buf), b"k\n")

    def test_overflow_keeps_newest_whole_lines(self):
        hub = shim_mod.Hub(8)
        hub.append(b"l1\nl2\nl3\nl4\n")
        self.assertEqual(bytes(hub.buf), b"l3\nl4\n")
        self.assertEqual(hub.dropped, 6)


class PendingAuthTest(unittest.TestCase):
    def mk(self, ip):
        return shim_mod.Client(FakeConn(), (ip, 1))

    def test_evicts_oldest_per_ip_and_caps_threads(self):
        pa = shim_mod.PendingAuth()
        first = self.mk("10.0.0.1")
        self.assertTrue(pa.add(first))
        for _ in range(shim_mod.MAX_PENDING_PER_IP):
            self.assertTrue(pa.add(self.mk("10.0.0.1")))
        self.assertTrue(first.dead)                 # evicted, still counted
        self.assertFalse(pa.finish_read(first))     # can't proceed to attach
        n = pa.live
        while pa.live < shim_mod.MAX_AUTH_THREADS:
            self.assertTrue(pa.add(self.mk(f"10.1.0.{pa.live}")))
        self.assertFalse(pa.add(self.mk("10.2.0.1")))  # hard cap: refused
        pa.release()
        self.assertTrue(pa.add(self.mk("10.2.0.1")))
        self.assertGreater(pa.live, n)


class Shim:
    def __init__(self, *flags):
        self.proc = subprocess.Popen(
            [sys.executable, SHIM, *flags, "--", *AGENT],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)  # so kill() reaches the agent too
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
        if self.proc.stderr.closed:
            return self.proc.returncode, ""
        try:
            rc = self.proc.wait(timeout=timeout)
        finally:
            self._killpg()
            self.proc.wait()
        for s in self.socks:
            s.close()
        err = self.proc.stderr.read().decode()
        self.proc.stdout.close()
        self.proc.stderr.close()
        return rc, err

    def _killpg(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def kill(self):
        self._killpg()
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

    def test_agent_not_reading_stdin_does_not_hold_the_slot(self):
        shim = self.start("--stdin-queue-bytes", "65536", "--send-timeout", "1")
        a, _ = shim.attach()
        a.sendall(b"deaf\n")
        line = b"x" * 1000 + b"\n"
        a.settimeout(1)
        try:
            for _ in range(2000):  # ~2 MB: fills pipe + queue + socket buffers
                a.sendall(line)
        except (socket.timeout, OSError):
            pass
        a.close()
        b, _ = shim.attach(deadline=10)  # must not be refused forever
        b.close()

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

    def test_agent_last_output_reaches_client_on_exit(self):
        shim = self.start()
        a, _ = shim.attach()
        a.sendall(b"burst 3\nexit 5\n")
        lines = read_lines(a, 4)
        self.assertEqual(lines, ["burst 0", "burst 1", "burst 2"])  # then EOF
        rc, _ = shim.finish()
        self.shim = None
        self.assertEqual(rc, 5)

    def test_oversized_partial_line_disconnects_client(self):
        shim = self.start("--max-line-bytes", "1000")
        a, _ = shim.attach()
        a.sendall(b"z" * 2000)
        self.assertEqual(a.recv(100), b"")  # dropped, nothing forwarded
        b, _ = shim.attach()
        self.assertEqual(exchange(b, "ok"), "1 ok")

    def test_agent_exit_while_detached(self):
        shim = self.start()
        a, _ = shim.attach()
        a.sendall(b"exit 3\n")
        a.close()
        rc, _ = shim.finish()
        self.shim = None
        self.assertEqual(rc, 3)


class TokenAuthTest(unittest.TestCase):
    TOKEN = b"s3cret-token-value-0123456789abcdef"  # >= 32 bytes

    def setUp(self):
        import tempfile
        fd, self.token_path = tempfile.mkstemp()
        with os.fdopen(fd, "wb") as f:
            f.write(self.TOKEN + b"\n")  # trailing newline, like a mounted secret
        self.shim = Shim("--persistent", "--token-file", self.token_path,
                         "--auth-timeout", "1")

    def tearDown(self):
        self.shim.kill()
        os.unlink(self.token_path)

    def login(self, extra=b""):
        s = self.shim.connect()
        s.sendall(self.TOKEN + b"\n" + extra)
        return s

    def assert_closed(self, s):
        try:
            self.assertEqual(s.recv(100), b"")
        except ConnectionResetError:
            pass

    def test_token_line_is_consumed_not_forwarded(self):
        a = self.login()
        self.assertEqual(exchange(a, "hi"), "1 hi")

    def test_token_and_first_message_in_one_packet(self):
        a = self.login(b"hi\n")
        self.assertEqual(read_lines(a, 1), ["1 hi"])

    def test_wrong_token_is_closed_without_replay(self):
        a = self.login()
        a.sendall(b"later x\n")  # reply lands in the replay buffer after a leaves
        a.close()
        bad = self.shim.connect()
        bad.sendall(b"not-the-token\n")
        self.assert_closed(bad)  # nothing replayed to it
        good = self.login()
        self.assertEqual(read_lines(good, 1), ["1 x"])  # replay kept for good

    def test_leftover_bytes_keep_frame_integrity(self):
        a = self.login(b"one\ntwo\nthr")
        self.assertEqual(read_lines(a, 2), ["1 one", "2 two"])
        a.sendall(b"ee\n")
        self.assertEqual(read_lines(a, 1), ["3 three"])

    def test_crlf_and_split_token(self):
        s = self.shim.connect()
        s.sendall(self.TOKEN[:5])
        time.sleep(0.1)
        s.sendall(self.TOKEN[5:] + b"\r")
        time.sleep(0.1)
        s.sendall(b"\nhi\n")
        self.assertEqual(read_lines(s, 1), ["1 hi"])

    def test_oversized_first_line_is_closed(self):
        s = self.shim.connect()
        try:
            s.sendall(b"a" * 10000)
        except OSError:
            pass
        self.assert_closed(s)

    def test_silent_connections_cannot_lock_out_the_orchestrator(self):
        silent = [self.shim.connect() for _ in range(20)]
        time.sleep(0.2)
        a = self.login()  # evicts the oldest pending handshake
        self.assertEqual(exchange(a, "in"), "1 in")
        for s in silent:
            s.close()

    def test_missing_token_times_out(self):
        s = self.shim.connect()
        start = time.monotonic()
        self.assert_closed(s)
        self.assertLess(time.monotonic() - start, 4)

    def test_authenticated_client_takes_over(self):
        a = self.login()
        self.assertEqual(exchange(a, "one"), "1 one")
        b = self.login()
        self.assertEqual(exchange(b, "two"), "2 two")  # same agent
        self.assert_closed(a)
        rc, err = self.shim.kill()
        self.assertIn("takeover", err)
        self.assertNotIn(self.TOKEN.decode(), err)  # never logged

    def test_short_token_rejected(self):
        with open(self.token_path, "wb") as f:
            f.write(b"short\n")
        p = subprocess.run([sys.executable, SHIM, "--persistent", "--token-file",
                            self.token_path, "--", *AGENT], capture_output=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(b"32", p.stderr)

    def test_token_file_requires_persistent(self):
        p = subprocess.run([sys.executable, SHIM, "--token-file", self.token_path,
                            "--", *AGENT], capture_output=True)
        self.assertEqual(p.returncode, 2)


class SignalTest(unittest.TestCase):
    """SIGTERM to the shim alone (not its process group) must end the agent."""

    def term(self, shim):
        shim.proc.send_signal(signal.SIGTERM)
        return shim.finish(timeout=10)

    def test_persistent_forwards_sigterm_and_exits_with_agent_rc(self):
        shim = Shim("--persistent")
        a, _ = shim.attach()
        self.assertEqual(exchange(a, "hi"), "1 hi")
        rc, err = self.term(shim)
        self.assertEqual(rc, 128 + signal.SIGTERM)  # agent died of SIGTERM

    def test_serve_forever_sigterm_with_active_connection(self):
        shim = Shim("--serve-forever")
        s = shim.connect()
        self.assertEqual(exchange(s, "x"), "1 x")
        rc, _ = self.term(shim)
        self.assertEqual(rc, 128 + signal.SIGTERM)

    def test_idle_listener_exits_on_sigterm(self):
        shim = Shim("--serve-forever")
        time.sleep(0.2)
        rc, _ = self.term(shim)
        self.assertEqual(rc, 128 + signal.SIGTERM)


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
