#!/usr/bin/env python3
"""Session entrypoint: run the unit's main process, then clean up its credential.

A disposable session unit may be handed a short-lived GitHub App installation
token (a file, path in GITHUB_TOKEN_FILE). Such a token stays valid until it
expires (about an hour) even after the session ends, so a token copied out of a
compromised session would outlive it. This wrapper runs the real process (the
ACP socket shim) as a child, forwards SIGTERM/SIGINT to it, and when it exits
makes ONE best-effort call to revoke the token:

    DELETE https://api.github.com/installation/token   (Authorization: Bearer <token>)

then exits with the child's return code (128+N if the child died of signal N).

A unit is usually stopped with SIGTERM and then, after a grace period, SIGKILL.
If the child is slow to exit, SIGKILL could land before the revoke runs, and the
token would silently outlive the session. So once SIGTERM/SIGINT has arrived,
the wrapper waits at most REVOKE_AFTER_SIGNAL seconds for the child, then
revokes anyway (once if it succeeds; a failed attempt is retried when the child
exits) and keeps waiting for the child. From SIGTERM to a finished revoke takes
REVOKE_AFTER_SIGNAL plus the revoke itself, whose REVOKE_TIMEOUT bounds each
socket operation (connect, handshake, read), not DNS resolution: the bound only
stretches when the network is already failing, and then the revoke fails anyway.

The wrapper is often the container's PID 1, which inherits orphaned processes;
it reaps every exited process, not only its child, so orphans do not linger as
zombies. On Linux, when it is not PID 1, it registers as a child subreaper so
the same holds.

While the child runs, a usable token is offered to the agent's tools: GH_TOKEN
for the gh CLI and a git credential helper for https://github.com (see
child_env). This adds nothing the agent could not already read from the file; it
only spares each agent image its own credential wiring.

Revocation is best effort, never a gate: a missing file, a network error, a
timeout (REVOKE_TIMEOUT seconds) or a non-204 answer is logged in one line and
ignored. The token is never logged. TLS is verified; redirects are not
followed; only api.github.com is contacted, and only when the file exists.

Usage: session_entry.py -- <command...>
"""
import http.client
import os
import signal
import ssl
import subprocess
import sys
import time

API_HOST = "api.github.com"       # a constant: no environment variable moves it
REVOKE_PATH = "/installation/token"
REVOKE_TIMEOUT = 5.0
REVOKE_AFTER_SIGNAL = 5.0         # + REVOKE_TIMEOUT stays well inside a 30 s grace
POLL_INTERVAL = 0.1
MAX_TOKEN_BYTES = 4096
PR_SET_CHILD_SUBREAPER = 36

CHILD = [None]
TERMINATING = []


def log(msg):
    print(f"[entry] {msg}", file=sys.stderr, flush=True)


def on_signal(signum, frame):
    if not TERMINATING:
        TERMINATING.append(signum)
    child = CHILD[0]
    if child is not None and child.poll() is None:
        try:
            child.send_signal(signum)
        except OSError:
            pass


def read_token(path):
    """The token, or None. Never raises, never logs the value."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_TOKEN_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_TOKEN_BYTES:
        return None
    tok = raw.strip()
    if not tok or any(c < 0x21 or c > 0x7e for c in tok):
        return None
    return tok.decode("ascii")


def _connection():
    """Seam for tests: the production connection is always verified TLS to
    API_HOST:443. Tests replace this function in-process; no environment
    variable or argument selects anything else."""
    return http.client.HTTPSConnection(API_HOST, 443, timeout=REVOKE_TIMEOUT,
                                       context=ssl.create_default_context())


def revoke(path):
    """Best-effort revoke. Returns a short status word for the log line."""
    if not path:
        return "no-token-file"
    tok = read_token(path)
    if tok is None:
        return "token-unreadable"
    conn = None
    try:
        conn = _connection()
        conn.request("DELETE", REVOKE_PATH, headers={
            "Authorization": "Bearer " + tok,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "agent-acp-session-entry",
        })
        resp = conn.getresponse()
        resp.read(4096)
        return "revoked" if resp.status == 204 else f"status-{resp.status}"
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        return f"error-{type(e).__name__}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def child_env(environ):
    """The child's environment. When GITHUB_TOKEN_FILE holds a usable token, the
    agent's tools get it the way they expect: GH_TOKEN for the gh CLI, and a git
    credential helper for https://github.com that reads the file at use time (so
    the token is not copied into git's config). Nothing is added otherwise, and
    any inherited GH_TOKEN/GITHUB_TOKEN/GIT_CONFIG_* is dropped either way so the
    pod spec cannot smuggle a different credential or git config past this."""
    env = {k: v for k, v in environ.items()
           if k not in ("GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN",
                        "GITHUB_ENTERPRISE_TOKEN", "GH_HOST")
           and not k.startswith("GIT_CONFIG")}
    path = environ.get("GITHUB_TOKEN_FILE")
    tok = read_token(path) if path else None
    if tok is not None:
        env["GH_TOKEN"] = tok
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "credential.https://github.com.helper"
        env["GIT_CONFIG_VALUE_0"] = GIT_HELPER
    return env


# git runs this as `sh -c '<helper> get'` (the leading "!"); it answers only the
# "get" action and only from the mounted file.
GIT_HELPER = ('!f() { test "$1" = get || exit 0; '
              'echo username=x-access-token; '
              'printf "password=%s\\n" "$(cat "$GITHUB_TOKEN_FILE")"; }; f')


def become_subreaper():
    """On Linux, adopt orphaned descendants even when not PID 1. Best effort."""
    if not sys.platform.startswith("linux") or os.getpid() == 1:
        return
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except Exception:
        pass


def reap(child):
    """Reap every exited process without blocking. Returns the child's raw
    exit code (negative for a signal) if it was among them, else None."""
    rc = None
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            # Nothing left to wait for. If that includes the child, its status
            # was collected elsewhere; do not spin.
            if rc is None and child.returncode is None:
                log("child status lost")
                rc = 255
            return rc if rc is not None else child.returncode
        if pid == 0:
            # The child may already have been collected by Popen itself (the
            # signal handler's poll()/send_signal() call waitpid on its pid), so
            # trust its returncode rather than waiting on remaining orphans.
            return rc if rc is not None else child.returncode
        if pid == child.pid:
            rc = os.waitstatus_to_exitcode(status)
            child.returncode = rc


def wait_child(child, token_path):
    """Wait for the child, reaping orphans. If a termination signal arrived and
    the child is still running REVOKE_AFTER_SIGNAL seconds later, revoke then.
    Returns (raw exit code, status word of an early revoke or None)."""
    signalled_at = None
    early = None
    while True:
        rc = reap(child)
        if rc is not None:
            return rc, early
        if TERMINATING and signalled_at is None:
            signalled_at = time.monotonic()
        if (early is None and signalled_at is not None
                and time.monotonic() - signalled_at >= REVOKE_AFTER_SIGNAL):
            early = revoke(token_path)
            log(f"child still running {REVOKE_AFTER_SIGNAL:g}s after the signal; token {early}")
        time.sleep(POLL_INTERVAL)


def main(argv):
    cmd = argv[1:]
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        log("no command given")
        return 2
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, on_signal)
    become_subreaper()
    token_path = os.environ.get("GITHUB_TOKEN_FILE")
    early = None
    try:
        CHILD[0] = subprocess.Popen(cmd, env=child_env(os.environ))
    except OSError as e:
        log(f"cannot start command: {e.strerror}")
        rc = 127
    else:
        if TERMINATING:  # a signal landed before the child existed
            CHILD[0].send_signal(TERMINATING[0])
        rc, early = wait_child(CHILD[0], token_path)
        if rc < 0:
            rc = 128 - rc
    # Never revoke twice after a SUCCESSFUL revoke; a failed early attempt is
    # retried here (a second DELETE on a revoked token is a harmless 401).
    status = "already revoked" if early == "revoked" else revoke(token_path)
    log(f"child exited rc={rc}; token {status}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
