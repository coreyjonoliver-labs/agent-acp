"""Tests for opt/acp/session_entry.py (stdlib only)."""
import http.client
import http.server
import importlib.util
import io
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
ENTRY = os.path.join(HERE, "..", "opt", "acp", "session_entry.py")
TOKEN = "ghs_" + "A1b2C3d4" * 5


def load_entry():
    spec = importlib.util.spec_from_file_location("session_entry", ENTRY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeGitHub:
    """Records every request; answers `status`."""

    def __init__(self, status=204):
        self.requests = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def _any(self):
                outer.requests.append((self.command, self.path, dict(self.headers)))
                self.send_response(outer.status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_DELETE = do_GET = do_POST = _any

            def log_message(self, *a):
                pass

        self.status = status
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class EntryTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_entry()
        self.gh = FakeGitHub()
        port = self.gh.port
        mod = self.mod
        self.mod._connection = lambda: http.client.HTTPConnection(
            "127.0.0.1", port, timeout=mod.REVOKE_TIMEOUT)
        self.tmp = tempfile.TemporaryDirectory()
        self.tokfile = os.path.join(self.tmp.name, "token")
        with open(self.tokfile, "w") as f:
            f.write(TOKEN + "\n")
        self._env = os.environ.get("GITHUB_TOKEN_FILE")

    def tearDown(self):
        self.gh.close()
        self.tmp.cleanup()
        if self._env is None:
            os.environ.pop("GITHUB_TOKEN_FILE", None)
        else:
            os.environ["GITHUB_TOKEN_FILE"] = self._env
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_DFL)

    def run_main(self, code, token_file=True):
        if token_file:
            os.environ["GITHUB_TOKEN_FILE"] = self.tokfile
        else:
            os.environ.pop("GITHUB_TOKEN_FILE", None)
        err = io.StringIO()
        with redirect_stderr(err):
            rc = self.mod.main(["entry", "--", sys.executable, "-c", code])
        return rc, err.getvalue()

    def test_exit_code_passes_through_and_token_revoked(self):
        rc, log = self.run_main("import sys; sys.exit(3)")
        self.assertEqual(rc, 3)
        self.assertEqual(len(self.gh.requests), 1)
        method, path, headers = self.gh.requests[0]
        self.assertEqual((method, path), ("DELETE", "/installation/token"))
        self.assertEqual(headers.get("Authorization"), "Bearer " + TOKEN)
        self.assertIn("token revoked", log)
        self.assertNotIn(TOKEN, log)

    def test_no_token_file_contacts_nothing(self):
        rc, log = self.run_main("pass", token_file=False)
        self.assertEqual(rc, 0)
        self.assertEqual(self.gh.requests, [])
        self.assertIn("no-token-file", log)

    def test_missing_or_bad_token_contacts_nothing(self):
        for content in (None, "", "two words", "x" * 5000, "tab\there"):
            self.gh.requests.clear()
            if content is None:
                os.unlink(self.tokfile)
            else:
                with open(self.tokfile, "w") as f:
                    f.write(content)
            rc, log = self.run_main("pass")
            self.assertEqual(rc, 0)
            self.assertEqual(self.gh.requests, [], content)
            self.assertIn("token-unreadable", log)

    def test_failed_revoke_does_not_change_exit_code(self):
        self.gh.status = 401
        rc, log = self.run_main("import sys; sys.exit(7)")
        self.assertEqual(rc, 7)
        self.assertIn("status-401", log)
        self.assertNotIn(TOKEN, log)
        port = self.gh.port
        self.gh.close()
        self.gh = FakeGitHub()  # so tearDown can close something
        self.mod._connection = lambda: http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        rc, log = self.run_main("import sys; sys.exit(5)")
        self.assertEqual(rc, 5)
        self.assertIn("error-", log)

    def test_production_connection_is_verified_tls_to_github(self):
        conn = load_entry()._connection()
        try:
            self.assertIsInstance(conn, http.client.HTTPSConnection)
            self.assertEqual((conn.host, conn.port), ("api.github.com", 443))
            ctx = conn._context
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, __import__("ssl").CERT_REQUIRED)
        finally:
            conn.close()

    def test_no_command_is_usage_error(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.mod.main(["entry"]), 2)


class ChildEnvTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_entry()
        self.tmp = tempfile.TemporaryDirectory()
        self.tokfile = os.path.join(self.tmp.name, "token")
        with open(self.tokfile, "w") as f:
            f.write(TOKEN + "\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_token_offered_to_gh_and_git(self):
        env = self.mod.child_env({"PATH": "/usr/bin", "GITHUB_TOKEN_FILE": self.tokfile})
        self.assertEqual(env["GH_TOKEN"], TOKEN)
        self.assertEqual(env["GIT_CONFIG_COUNT"], "1")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "credential.https://github.com.helper")
        self.assertNotIn(TOKEN, env["GIT_CONFIG_VALUE_0"])  # read at use time

    def test_inherited_credentials_and_git_config_dropped(self):
        inherited = {"PATH": "/usr/bin", "GH_TOKEN": "x", "GITHUB_TOKEN": "y",
                     "GH_HOST": "evil.example", "GIT_CONFIG_COUNT": "1",
                     "GIT_CONFIG_KEY_0": "core.sshCommand", "GIT_CONFIG_VALUE_0": "evil",
                     "GIT_CONFIG_GLOBAL": "/tmp/x"}
        env = self.mod.child_env(inherited)
        for k in ("GH_TOKEN", "GITHUB_TOKEN", "GH_HOST", "GIT_CONFIG_COUNT",
                  "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_GLOBAL"):
            self.assertNotIn(k, env)
        self.assertEqual(env["PATH"], "/usr/bin")

    def test_no_or_bad_token_adds_nothing(self):
        for environ in ({"PATH": "/usr/bin"},
                        {"PATH": "/usr/bin", "GITHUB_TOKEN_FILE": "/nonexistent/token"}):
            env = self.mod.child_env(environ)
            self.assertNotIn("GH_TOKEN", env)
            self.assertNotIn("GIT_CONFIG_COUNT", env)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_helper_answers_get_only(self):
        env = self.mod.child_env({"PATH": os.environ.get("PATH", "/usr/bin"),
                                  "HOME": self.tmp.name,
                                  "GITHUB_TOKEN_FILE": self.tokfile})
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_CONFIG_NOSYSTEM"] = "1"
        out = subprocess.run(["git", "credential", "fill"], input=b"protocol=https\nhost=github.com\n\n",
                             capture_output=True, env=env, timeout=10)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn(b"username=x-access-token\n", out.stdout)
        self.assertIn(("password=%s\n" % TOKEN).encode(), out.stdout)
        other = subprocess.run(["git", "credential", "fill"], input=b"protocol=https\nhost=example.com\n\n",
                               capture_output=True, env=env, timeout=10)
        self.assertNotIn(TOKEN.encode(), other.stdout)


class SignalTest(unittest.TestCase):
    """SIGTERM to the wrapper reaches the child; the wrapper exits 128+N."""

    def test_sigterm_forwarded(self):
        child = ("import signal, sys, time\n"
                 "signal.signal(signal.SIGTERM, lambda *a: sys.exit(42))\n"
                 "print('ready', flush=True)\n"
                 "time.sleep(30)\n")
        env = dict(os.environ)
        env.pop("GITHUB_TOKEN_FILE", None)
        p = subprocess.Popen([sys.executable, ENTRY, "--", sys.executable, "-c", child],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            self.assertEqual(p.stdout.readline().strip(), b"ready")
            p.send_signal(signal.SIGTERM)
            rc = p.wait(timeout=10)
        finally:
            if p.poll() is None:
                p.kill()
            p.stdout.close()
            p.stderr.close()
        self.assertEqual(rc, 42)

    def test_child_killed_by_signal_maps_to_128_plus_n(self):
        env = dict(os.environ)
        env.pop("GITHUB_TOKEN_FILE", None)
        code = "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"
        p = subprocess.run([sys.executable, ENTRY, "--", sys.executable, "-c", code],
                           capture_output=True, env=env, timeout=10)
        self.assertEqual(p.returncode, 128 + signal.SIGKILL)


if __name__ == "__main__":
    unittest.main()
