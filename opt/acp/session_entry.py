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

API_HOST = "api.github.com"       # a constant: no environment variable moves it
REVOKE_PATH = "/installation/token"
REVOKE_TIMEOUT = 5.0
MAX_TOKEN_BYTES = 4096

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


def main(argv):
    cmd = argv[1:]
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        log("no command given")
        return 2
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, on_signal)
    try:
        CHILD[0] = subprocess.Popen(cmd, env=child_env(os.environ))
    except OSError as e:
        log(f"cannot start command: {e.strerror}")
        rc = 127
    else:
        if TERMINATING:  # a signal landed before the child existed
            CHILD[0].send_signal(TERMINATING[0])
        while True:
            try:
                rc = CHILD[0].wait()
                break
            except InterruptedError:
                continue
        if rc < 0:
            rc = 128 - rc
    log(f"child exited rc={rc}; token {revoke(os.environ.get('GITHUB_TOKEN_FILE'))}")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
