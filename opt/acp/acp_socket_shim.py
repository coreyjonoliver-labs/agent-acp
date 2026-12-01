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
    partial line longer than --max-line-bytes disconnects the client.
  * When the agent exits, the shim closes any client and exits with the agent's
    return code (128+N if it was killed by signal N), so the pod ends and the
    death is detectable.

It prints the bound port on its own stdout (one line); the agent's own stdout goes
to the SOCKET, never to the shim's stdout.

Usage: acp_socket_shim.py [--host H] [--port N] [--serve-forever | --persistent]
                          [--buffer-bytes N] [--max-line-bytes N]
                          [--send-timeout S] -- <agent cmd...>
"""
import argparse
import os
import select
import socket
import subprocess
import sys
import threading

CHUNK = 65536


def log(msg):
    print(f"[shim] {msg}", file=sys.stderr, flush=True)


def serve_one(conn, agent_cmd):
    proc = subprocess.Popen(agent_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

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
            if self.client is not None or self.agent_eof:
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
    while n < len(data):
        try:
            _, w, _ = select.select([], [conn], [], timeout)
        except (OSError, ValueError):
            return n
        if not w:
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


def client_reader(client, proc, stdin_lock, max_line):
    """Forward whole lines only; hold back and discard a trailing partial line."""
    pending = bytearray()
    try:
        while True:
            b = client.conn.recv(CHUNK)
            if not b:
                break
            base = len(pending)
            pending += b
            i = b.rfind(b"\n")
            if i >= 0:
                cut = base + i + 1
                with stdin_lock:
                    proc.stdin.write(pending[:cut])
                    proc.stdin.flush()
                del pending[:cut]
            if len(pending) > max_line:
                log(f"client {client.peer} sent a line over {max_line} bytes; "
                    "disconnecting")
                break
    except (OSError, ValueError) as e:
        log(f"client {client.peer} sock->agent ended: {e}")
    if pending:
        log(f"discarded {len(pending)}-byte partial line from {client.peer}")


def serve_client(hub, client, proc, stdin_lock, args):
    writer = threading.Thread(target=client_writer,
                              args=(hub, client, args.send_timeout), daemon=True)
    writer.start()
    client_reader(client, proc, stdin_lock, args.max_line_bytes)
    with hub.cond:
        client.kill()
        hub.cond.notify_all()
    writer.join()
    hub.detach(client)
    try:
        client.conn.close()
    except OSError:
        pass
    log(f"client {client.peer} detached; agent keeps running")


def accept_loop(srv, hub, proc, stdin_lock, args):
    while True:
        try:
            conn, peer = srv.accept()
        except OSError as e:
            log(f"accept failed: {e}")
            return
        client = Client(conn, peer)
        if not hub.attach(client):
            log(f"refused {peer}: a client is already attached")
            try:
                conn.close()
            except OSError:
                pass
            continue
        log(f"client {peer} attached")
        threading.Thread(target=serve_client,
                         args=(hub, client, proc, stdin_lock, args),
                         daemon=True).start()


def run_persistent(srv, agent_cmd, args):
    proc = subprocess.Popen(agent_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    log(f"agent started pid={proc.pid}")
    hub = Hub(args.buffer_bytes)
    stdin_lock = threading.Lock()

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
    threading.Thread(target=accept_loop, args=(srv, hub, proc, stdin_lock, args),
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
    ap.add_argument("--send-timeout", type=positive_float, default=30.0,
                    help="--persistent: seconds without send progress before a "
                         "client is disconnected")
    ap.add_argument("agent", nargs=argparse.REMAINDER)
    args = ap.parse_args()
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
        if not args.serve_forever:
            break
    sys.exit(0)


if __name__ == "__main__":
    main()
