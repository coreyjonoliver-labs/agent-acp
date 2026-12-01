#!/usr/bin/env python3
"""In-unit stdio<->socket shim: the socat-level piece for a sandboxed agent.

It runs INSIDE the session pod: it listens on a TCP port and bridges a client
connection to the agent process's stdin/stdout, BYTE-TRANSPARENTLY (it never
parses or reframes the ndjson). The orchestrator reaches it over ordinary pod
networking (a Service / ClusterIP), not an exec channel -- which is reliable on a
sandboxed runtime, where attaching to stdio over the control channel is not.

Modes (pick at most one flag):

  (default)        serve ONE connection with a fresh agent, then exit 0.
  --serve-forever  keep the listener up and spawn a FRESH agent per connection.
  --persistent     start the agent ONCE; it lives as long as the shim. One client
                   is attached at a time; when it disconnects the agent keeps
                   running and the next client continues the SAME agent, so an ACP
                   sessionId from an earlier connection stays valid.

--persistent details:

  * A second concurrent connection is refused: closed immediately, with a stderr
    line. It never takes over from the attached client.
  * Agent output written while no client is attached goes to a bounded replay
    buffer (--buffer-bytes) and is sent to the next client first. When it is full
    the OLDEST WHOLE LINES are dropped (logged on stderr), so a client always
    starts at a line boundary and memory stays bounded. The agent's stdout pipe is
    always drained into this buffer, so a slow or stuck client cannot block the
    agent: a client that makes no send progress for --send-timeout seconds, or
    lets the buffer overflow while attached, is disconnected.
  * Client->agent bytes are forwarded only up to the last newline seen; a trailing
    partial line is held back and DISCARDED if the client drops mid-line, so it
    can never corrupt the next client's first message. The shim looks only at
    newline bytes (the ndjson frame boundary); it still never parses the JSON. A
    partial line longer than --max-line-bytes disconnects the client. Whole
    lines go through a bounded queue (--stdin-queue-bytes) drained by one
    writer thread, so an agent that stops reading its stdin applies TCP
    backpressure to the client; if it makes no stdin progress for
    --send-timeout the client is disconnected, so it never pins the slot.
  * --token-file F: the client's first line must equal F's contents (compared in
    constant time, within --auth-timeout seconds) before it can attach or see
    any replayed output; the line is consumed, never forwarded. A failed or
    slow handshake is closed. With a token, an AUTHENTICATED client may take
    over from the attached one (which is disconnected), so a stuck or leaked
    connection can't lock the orchestrator out. At most 16 handshakes (4 per
    source address) are pending; the oldest is evicted for a newcomer, and
    handshake threads are hard-capped at 32. The token must be 32..4096
    bytes, so online guessing is hopeless. It travels in cleartext (this guards a private network; it is not
    TLS), and the agent runs as the same uid, so it can read the token file.
    Without --token-file the shim does not authenticate and never allows
    takeover. Either way, keep the port reachable only by the orchestrator.
  * When the agent exits, the shim closes any client and exits with the agent's
    return code (128+N if it was killed by signal N), so the pod ends and the
    death is detectable.

In every mode SIGTERM/SIGINT are forwarded to the running agent (the shim is
often PID 1, which otherwise ignores SIGTERM). --persistent then exits with the
agent's return code as usual; the other modes exit 128+N. With no agent running
the shim exits 128+N at once.

It prints the bound port on its own stdout (one line); the agent's own stdout goes
to the SOCKET, never to the shim's stdout.

Usage: acp_socket_shim.py [--host H] [--port N] [--serve-forever | --persistent]
                          [--buffer-bytes N] [--max-line-bytes N]
                          [--stdin-queue-bytes N] [--send-timeout S]
                          [--token-file F] [--auth-timeout S]
                          -- <agent cmd...>
"""
import argparse
import collections
import hmac
import os
import select
import signal
import socket
import subprocess
import sys
import threading
import time

CHUNK = 65536


def log(msg):
    print(f"[shim] {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Signals: the shim is often PID 1 in its container, and PID 1 ignores SIGTERM
# unless it installs a handler. Forward SIGTERM/SIGINT to the running agent so a
# pod deletion ends the agent promptly instead of waiting out the grace period.
# --------------------------------------------------------------------------

AGENTS = set()       # running agent processes
SPAWNING = [0]       # agents being spawned (a signal may land inside Popen)
TERMINATING = []     # [signum] once a terminating signal arrived


def spawn_agent(agent_cmd):
    SPAWNING[0] += 1
    try:
        proc = subprocess.Popen(agent_cmd, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE)
        AGENTS.add(proc)
    finally:
        SPAWNING[0] -= 1
    if TERMINATING:  # the signal landed while we were spawning: pass it on
        proc.send_signal(TERMINATING[0])
    return proc


def on_terminate(signum, frame):
    """Forward to the agent(s); the normal exit path then runs. Only the agent's
    own pid is signalled: when the shim is PID 1, the PID-namespace teardown
    (and the kubelet's SIGKILL after the grace period) ends everything else."""
    if not TERMINATING:
        TERMINATING.append(signum)
    procs = [p for p in list(AGENTS) if p.poll() is None]
    if not procs and not SPAWNING[0]:  # nothing to wait for: exit now
        for f in (sys.stdout, sys.stderr):
            try:
                f.flush()
            except Exception:  # e.g. reentrant flush: exit code matters more
                pass
        os._exit(128 + signum)
    for p in procs:
        try:
            p.send_signal(signum)
        except OSError:
            pass


def serve_one(conn, agent_cmd):
    proc = spawn_agent(agent_cmd)

    def sock_to_agent():
        try:
            while True:
                b = conn.recv(65536)
                if not b:
                    break
                proc.stdin.write(b)
                proc.stdin.flush()
        except Exception as e:
            print(f"[shim] sock->agent ended: {e}", file=sys.stderr, flush=True)
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass

    def agent_to_sock():
        try:
            while True:
                b = proc.stdout.read1(65536)
                if not b:
                    break
                conn.sendall(b)
        except Exception as e:
            print(f"[shim] agent->sock ended: {e}", file=sys.stderr, flush=True)

    t1 = threading.Thread(target=sock_to_agent, daemon=True)
    t2 = threading.Thread(target=agent_to_sock, daemon=True)
    t1.start()
    t2.start()
    rc = proc.wait()
    AGENTS.discard(proc)
    t2.join(timeout=2)
    try:
        conn.shutdown(socket.SHUT_WR)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass
    return rc


# --------------------------------------------------------------------------
# --persistent mode
# --------------------------------------------------------------------------

class Client:
    """One attached connection. `dead` is set (under the hub lock) once the
    connection must receive nothing more."""

    def __init__(self, conn, peer):
        self.conn = conn
        self.peer = peer
        self.dead = False
        self.initial = b""                  # bytes read past the token line
        self.detached = threading.Event()   # set once the slot is released

    def kill(self):
        self.dead = True
        try:
            self.conn.shutdown(socket.SHUT_RDWR)  # wakes a blocked recv/select
        except OSError:
            pass


class Hub:
    """Agent stdout -> (bounded, line-aligned buffer) -> the attached client.

    The agent reader only ever appends here and never blocks on a socket, so the
    agent's stdout pipe is always drained. All state is guarded by `cond`.
    """

    def __init__(self, cap):
        self.cond = threading.Condition()
        self.cap = cap
        self.buf = bytearray()
        self.start = 0              # stream position of buf[0]
        self.skip_partial = False   # discard incoming bytes through the next b"\n"
        self.sent_mid_line = False  # last byte a client got was not b"\n"
        self.client = None          # the attached Client, or None
        self.agent_eof = False
        self.dropped = 0

    # -- called with cond held --------------------------------------------
    def _drop_through_newline(self, start):
        """Drop buf[:k] where k is just past the first b"\\n" at index >= start
        (or everything, then skip the rest of that line as it arrives)."""
        i = self.buf.find(b"\n", start)
        if i < 0:
            cut = len(self.buf)
            self.skip_partial = True
        else:
            cut = i + 1
        del self.buf[:cut]
        self.start += cut
        self.dropped += cut
        return cut

    # -- agent reader -------------------------------------------------------
    def append(self, data):
        with self.cond:
            if self.skip_partial:
                i = data.find(b"\n")
                if i < 0:
                    self.dropped += len(data)
                    return
                self.dropped += i + 1
                data = data[i + 1:]
                self.skip_partial = False
            self.buf += data
            if len(self.buf) > self.cap:
                cut = self._drop_through_newline(len(self.buf) - self.cap - 1)
                # Whatever continued a line the client was mid-way through is gone.
                self.sent_mid_line = False
                log(f"replay buffer full: dropped {cut} bytes of agent output "
                    f"({self.dropped} total)")
                if self.client is not None and not self.client.dead:
                    log(f"client {self.client.peer} not keeping up; disconnecting")
                    self.client.kill()
            self.cond.notify_all()

    def eof(self):
        with self.cond:
            self.agent_eof = True
            self.cond.notify_all()

    # -- attach / detach ------------------------------------------------------
    def attach(self, client):
        with self.cond:
            if self.client is not None or self.agent_eof or client.dead:
                return False
            self.client = client
            return True

    def detach(self, client):
        with self.cond:
            if self.client is not client:
                return
            client.dead = True
            self.client = None
            if self.sent_mid_line:
                # The old client got the head of a line; the next client must
                # start at a line boundary, so drop that line's remainder.
                self._drop_through_newline(0)
                self.sent_mid_line = False
            self.cond.notify_all()

    # -- client writer --------------------------------------------------------
    def take(self, client):
        """Block until there is data for `client`; return (pos, bytes) or None
        to stop. Bytes stay in the buffer until `sent` confirms delivery."""
        with self.cond:
            while not self.buf and not client.dead and not self.agent_eof:
                self.cond.wait()
            if client.dead or not self.buf:
                return None
            return self.start, bytes(self.buf[:CHUNK])

    def sent(self, pos, data, n):
        """Record that data[:n] (taken at stream position pos) reached the
        client. An overflow may have dropped some of it meanwhile; only what is
        still at the front of the buffer is removed."""
        with self.cond:
            end = pos + n
            if end > self.start:
                k = min(end - self.start, len(self.buf))
                del self.buf[:k]
                self.start += k
                self.sent_mid_line = data[n - 1:n] != b"\n"
            self.cond.notify_all()

    def wait_drained(self, timeout):
        with self.cond:
            self.cond.wait_for(
                lambda: not self.buf or self.client is None or self.client.dead,
                timeout)


def send_with_progress_timeout(conn, data, timeout):
    """Send data; return bytes sent. Stops early if no progress for `timeout`
    seconds or on a socket error (never blocks indefinitely)."""
    n = 0
    poller = select.poll()  # not select(): no FD_SETSIZE limit
    poller.register(conn, select.POLLOUT)
    while n < len(data):
        try:
            ready = poller.poll(timeout * 1000)
        except (OSError, ValueError):
            return n
        if not ready:
            return n
        try:
            n += conn.send(data[n:], socket.MSG_DONTWAIT)
        except (BlockingIOError, InterruptedError):
            continue
        except OSError:
            return n
    return n


def client_writer(hub, client, send_timeout):
    while True:
        got = hub.take(client)
        if got is None:
            return
        pos, data = got
        n = send_with_progress_timeout(client.conn, data, send_timeout)
        hub.sent(pos, data, n)
        if n < len(data):
            with hub.cond:
                if not client.dead:
                    log(f"client {client.peer} send stalled/failed; disconnecting")
                    client.kill()
            return


class StdinPump:
    """The only writer of the agent's stdin. Client readers hand it WHOLE lines;
    a thread here does the (possibly blocking) pipe writes, so a client handler
    never blocks on the pipe and can always be torn down. Bounded: `put` waits
    while more than `cap` bytes are queued (one item is always accepted)."""

    def __init__(self, proc, cap, stall_timeout):
        self.proc = proc
        self.cap = cap
        self.stall_timeout = stall_timeout
        self.writes = 0  # completed pipe writes: the progress signal
        self.cond = threading.Condition()
        self.items = []
        self.size = 0
        self.broken = False
        threading.Thread(target=self._run, daemon=True).start()

    def put(self, data, client):
        """Queue data; False if the client died, the pipe broke, or the agent
        made no stdin progress for stall_timeout (the client is then dropped:
        a peer's EOF sits behind unread data, so it can't be seen while we
        wait, and the slot must not stay pinned)."""
        with self.cond:
            seen = self.writes
            deadline = time.monotonic() + self.stall_timeout
            while self.size and self.size + len(data) > self.cap:
                if client.dead or self.broken:
                    return False
                if self.writes != seen:
                    seen = self.writes
                    deadline = time.monotonic() + self.stall_timeout
                elif time.monotonic() >= deadline:
                    log(f"agent stdin stalled {self.stall_timeout}s; "
                        f"disconnecting client {client.peer}")
                    return False
                self.cond.wait(0.2)
            if client.dead or self.broken:
                return False
            self.items.append(data)
            self.size += len(data)
            self.cond.notify_all()
            return True

    def _run(self):
        while True:
            with self.cond:
                while not self.items:
                    self.cond.wait()
                data = self.items.pop(0)
            try:
                self.proc.stdin.write(data)
                self.proc.stdin.flush()
            except (OSError, ValueError) as e:
                log(f"agent stdin write failed: {e}")
                with self.cond:
                    self.broken = True
                    self.items.clear()
                    self.size = 0
                    self.cond.notify_all()
                return
            with self.cond:
                self.size -= len(data)
                self.writes += 1
                self.cond.notify_all()


def client_reader(client, pump, max_line):
    """Forward whole lines only; hold back and discard a trailing partial line."""
    pending = bytearray()
    first = client.initial
    try:
        while True:
            if first:
                b, first = first, b""
            else:
                b = client.conn.recv(CHUNK)
            if not b:
                break
            base = len(pending)
            pending += b
            i = b.rfind(b"\n")
            if i >= 0:
                cut = base + i + 1
                if not pump.put(bytes(pending[:cut]), client):
                    break
                del pending[:cut]
            if len(pending) > max_line:
                log(f"client {client.peer} sent a line over {max_line} bytes; "
                    "disconnecting")
                break
    except (OSError, ValueError) as e:
        log(f"client {client.peer} sock->agent ended: {e}")
    if pending:
        log(f"discarded {len(pending)}-byte partial line from {client.peer}")


def set_keepalive(conn):
    """Detect a peer that vanished without FIN/RST, so it can't hold the slot."""
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for name, val in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10),
                          ("TCP_KEEPCNT", 3), ("TCP_USER_TIMEOUT", 60000)):
            opt = getattr(socket, name, None)
            if opt is not None:
                conn.setsockopt(socket.IPPROTO_TCP, opt, val)
    except OSError as e:
        log(f"could not enable keepalive: {e}")


def serve_client(hub, client, pump, args):
    writer = threading.Thread(target=client_writer,
                              args=(hub, client, args.send_timeout), daemon=True)
    try:
        writer.start()
        client_reader(client, pump, args.max_line_bytes)
    except BaseException as e:  # never leave the single slot held
        log(f"client {client.peer} handler failed: {e!r}")
    finally:
        with hub.cond:
            client.kill()
            hub.cond.notify_all()
        if writer.is_alive():
            writer.join()
        hub.detach(client)
        try:
            client.conn.close()
        except OSError:
            pass
        client.detached.set()
        log(f"client {client.peer} detached; agent keeps running")


MAX_PENDING_AUTH = 16   # handshakes still reading their token line
MAX_PENDING_PER_IP = 4  # of those, from a single source address
MAX_AUTH_THREADS = 32   # hard cap on handshake threads alive at once (incl.
                        # evicted ones winding down and ones awaiting attach)
MAX_TOKEN_LINE = 4098   # fixed cap (not the token's length: no length oracle)
MIN_TOKEN_BYTES = 32    # long enough that online guessing is hopeless
TAKEOVER_WAIT = 5.0     # seconds to wait for a replaced client to let go


class RateLimitedLog:
    """At most one line per `interval` per key; counts what it suppressed, so a
    connection flood can't flood the log pipeline."""

    def __init__(self, interval=1.0):
        self.interval = interval
        self.lock = threading.Lock()
        self.last = {}
        self.suppressed = collections.Counter()

    def __call__(self, key, msg):
        now = time.monotonic()
        with self.lock:
            if now - self.last.get(key, -1e9) < self.interval:
                self.suppressed[key] += 1
                return
            self.last[key] = now
            n = self.suppressed.pop(key, 0)
        log(msg + (f" (+{n} similar suppressed)" if n else ""))


noisy_log = RateLimitedLog()


class PendingAuth:
    """Bounds the handshake threads. `queue` holds handshakes still reading
    their token line; when full, the OLDEST (per source address first, then
    overall) is evicted rather than refusing the newcomer, so a few silent
    connections can't lock the orchestrator out. `live` counts every handshake
    thread until it ends, evicted ones included, and is hard-capped, so eviction
    churn can never grow threads or sockets without bound."""

    def __init__(self):
        self.lock = threading.Lock()
        self.queue = collections.deque()
        self.live = 0

    def add(self, client):
        """Admit a handshake (False: at the hard cap, refuse it)."""
        ip = client.peer[0] if isinstance(client.peer, tuple) else client.peer
        with self.lock:
            if self.live >= MAX_AUTH_THREADS:
                return False
            same = [c for c in self.queue if c.peer[0] == ip]
            if len(same) >= MAX_PENDING_PER_IP:
                victim = same[0]
            elif len(self.queue) >= MAX_PENDING_AUTH:
                victim = self.queue[0]
            else:
                victim = None
            if victim is not None:
                self.queue.remove(victim)
                victim.kill()  # its read fails at once and its thread ends
                noisy_log("evict", f"evicted pending handshake from {victim.peer}")
            self.queue.append(client)
            self.live += 1
            return True

    def finish_read(self, client):
        """Leave the queue; False if the client was evicted meanwhile."""
        with self.lock:
            try:
                self.queue.remove(client)
                return True
            except ValueError:
                return False

    def release(self):
        with self.lock:
            self.live -= 1


def close_quietly(conn):
    try:
        conn.close()
    except OSError:
        pass


def start_session(hub, client, pump, args):
    """Serve an already-attached client; release the slot if that fails."""
    try:
        set_keepalive(client.conn)
        log(f"client {client.peer} attached")
        threading.Thread(target=serve_client,
                         args=(hub, client, pump, args),
                         daemon=True).start()
    except Exception as e:  # e.g. can't start thread: release the slot
        log(f"could not serve {client.peer}: {e!r}")
        hub.detach(client)
        close_quietly(client.conn)
        client.detached.set()
        time.sleep(0.5)


def read_token_line(conn, token, timeout):
    """Read the first line within `timeout` and compare it to the token in
    constant time. Returns the bytes received after that line, or None."""
    deadline = time.monotonic() + timeout
    buf = b""
    try:
        while b"\n" not in buf:
            if len(buf) > MAX_TOKEN_LINE:
                return None
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            conn.settimeout(left)
            b = conn.recv(4096)
            if not b:
                return None
            buf += b
        conn.settimeout(None)
    except OSError:
        return None
    line, _, rest = buf.partition(b"\n")
    if line.endswith(b"\r"):
        line = line[:-1]
    return rest if hmac.compare_digest(line, token) else None


def authenticate_then_attach(client, hub, pump, args, pending, attach_lock):
    try:
        _authenticate_then_attach(client, hub, pump, args, pending, attach_lock)
    finally:
        pending.release()


def _authenticate_then_attach(client, hub, pump, args, pending, attach_lock):
    rest = read_token_line(client.conn, args.token, args.auth_timeout)
    still_pending = pending.finish_read(client)
    if rest is None or not still_pending or client.dead:
        if rest is None and still_pending:
            noisy_log("authfail", f"auth failed from {client.peer}; closing")
        close_quietly(client.conn)
        return
    with attach_lock:  # one takeover/attach at a time
        if client.dead:  # evicted/closed while waiting for the lock
            close_quietly(client.conn)
            return
        with hub.cond:
            old = hub.client
            if old is not None:
                log(f"takeover: {client.peer} (authenticated) replaces {old.peer}")
                old.kill()
                hub.cond.notify_all()
        if old is not None and not old.detached.wait(TAKEOVER_WAIT):
            log(f"refused {client.peer}: {old.peer} did not let go in time")
            close_quietly(client.conn)
            return
        if not hub.attach(client):
            log(f"refused {client.peer}: agent is gone or slot busy")
            close_quietly(client.conn)
            return
        client.initial = rest
        start_session(hub, client, pump, args)


def accept_loop(srv, hub, pump, args):
    pending = PendingAuth()
    attach_lock = threading.Lock()
    while True:
        try:
            conn, peer = srv.accept()
        except OSError as e:
            if srv.fileno() == -1:
                return
            # e.g. EMFILE/ENOBUFS: transient; never leave the agent unreachable.
            log(f"accept failed: {e}; retrying")
            time.sleep(0.5)
            continue
        client = Client(conn, peer)
        if args.token is None:
            if not hub.attach(client):
                noisy_log("refused",
                          f"refused {peer}: a client is already attached")
                close_quietly(conn)
                continue
            start_session(hub, client, pump, args)
            continue
        if not pending.add(client):
            noisy_log("authcap", f"refused {peer}: too many handshakes in flight")
            close_quietly(conn)
            continue
        try:
            threading.Thread(target=authenticate_then_attach,
                             args=(client, hub, pump, args, pending,
                                   attach_lock),
                             daemon=True).start()
        except Exception as e:
            pending.finish_read(client)
            pending.release()
            log(f"could not authenticate {peer}: {e!r}")
            close_quietly(conn)
            time.sleep(0.5)


def run_persistent(srv, agent_cmd, args):
    proc = spawn_agent(agent_cmd)
    log(f"agent started pid={proc.pid}")
    hub = Hub(args.buffer_bytes)
    pump = StdinPump(proc, args.stdin_queue_bytes, args.send_timeout)

    def agent_reader():
        try:
            while True:
                b = proc.stdout.read1(CHUNK)
                if not b:
                    break
                hub.append(b)
        except (OSError, ValueError) as e:
            log(f"agent stdout read ended: {e}")
        hub.eof()

    reader = threading.Thread(target=agent_reader, daemon=True)
    reader.start()
    threading.Thread(target=accept_loop, args=(srv, hub, pump, args),
                     daemon=True).start()

    rc = proc.wait()
    reader.join(timeout=2)
    hub.eof()
    # Best effort: let the attached client receive the agent's last words.
    hub.wait_drained(timeout=min(args.send_timeout, 5))
    with hub.cond:
        if hub.client is not None:
            hub.client.kill()
    log(f"agent exited rc={rc}; shim exiting")
    try:
        srv.close()
    except OSError:
        pass
    return 128 - rc if rc < 0 else rc


def load_token(path):
    """The shared secret: the file's contents with surrounding whitespace
    stripped (a mounted secret often ends in a newline). Read once at start."""
    try:
        with open(path, "rb") as f:
            raw = f.read(4098)
    except OSError as e:
        sys.exit(f"[shim] cannot read --token-file: {e.strerror}")
    tok = raw.strip()
    if (len(raw) > 4097 or len(tok) < MIN_TOKEN_BYTES or b"\n" in tok
            or b"\r" in tok):
        sys.exit(f"[shim] --token-file must hold one line of {MIN_TOKEN_BYTES}"
                 "..4096 bytes")
    return tok


def positive_int(s):
    v = int(s)
    if v <= 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return v


def positive_float(s):
    v = float(s)
    if not v > 0:
        raise argparse.ArgumentTypeError("must be > 0")
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--serve-forever", action="store_true")
    mode.add_argument("--persistent", action="store_true")
    ap.add_argument("--buffer-bytes", type=positive_int, default=8 * 1024 * 1024,
                    help="--persistent: replay buffer cap for agent output")
    ap.add_argument("--max-line-bytes", type=positive_int, default=64 * 1024 * 1024,
                    help="--persistent: longest client->agent line held back")
    ap.add_argument("--stdin-queue-bytes", type=positive_int, default=1024 * 1024,
                    help="--persistent: whole lines queued for the agent's stdin "
                         "before the client is no longer read")
    ap.add_argument("--send-timeout", type=positive_float, default=30.0,
                    help="--persistent: seconds without progress (to the client, "
                         "or into the agent's stdin) before a client is "
                         "disconnected")
    ap.add_argument("--token-file",
                    help="--persistent: require the client's first line to be "
                         "this file's contents; an authenticated client may "
                         "take over from the attached one")
    ap.add_argument("--auth-timeout", type=positive_float, default=3.0,
                    help="--persistent: seconds to send the token line")
    ap.add_argument("agent", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    if args.token_file and not args.persistent:
        ap.error("--token-file requires --persistent")
    args.token = load_token(args.token_file) if args.token_file else None
    agent_cmd = args.agent[1:] if args.agent and args.agent[0] == "--" else args.agent
    if not agent_cmd:
        print("[shim] no agent command given", file=sys.stderr)
        sys.exit(2)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(1)
    bound = srv.getsockname()[1]
    print(f"[shim] listening {args.host}:{bound} serve_forever={args.serve_forever}"
          f" persistent={args.persistent}", file=sys.stderr, flush=True)
    print(bound, flush=True)  # the one line on stdout: the bound port

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, on_terminate)

    if args.persistent:
        rc = run_persistent(srv, agent_cmd, args)
        sys.stdout.flush()
        sys.stderr.flush()
        # os._exit: daemon threads may still be blocked in pipe/socket calls.
        os._exit(rc)

    while True:
        conn, peer = srv.accept()
        print(f"[shim] client connected {peer}", file=sys.stderr, flush=True)
        rc = serve_one(conn, agent_cmd)
        print(f"[shim] connection closed, agent rc={rc}", file=sys.stderr, flush=True)
        if TERMINATING:
            sys.exit(128 + TERMINATING[0])
        if not args.serve_forever:
            break
    sys.exit(0)


if __name__ == "__main__":
    main()
