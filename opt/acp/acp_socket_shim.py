#!/usr/bin/env python3
"""In-unit stdio<->socket shim: the socat-level piece for a sandboxed agent.

It runs INSIDE the session pod: it listens on a TCP port and bridges a client
connection to the agent process's stdin/stdout, BYTE-TRANSPARENTLY (it never
parses or reframes the ndjson). The orchestrator reaches it over ordinary pod
networking (a Service / ClusterIP), not an exec channel -- which is reliable on a
sandboxed runtime, where attaching to stdio over the control channel is not.

--serve-forever keeps the listener up and spawns a FRESH agent per connection, so
one pod can serve more than one connection in its lifetime. Without it, it serves
one connection and exits.

It prints the bound port on its own stdout (one line); the agent's own stdout goes
to the SOCKET, never to the shim's stdout.

Usage: acp_socket_shim.py [--host H] [--port N] [--serve-forever] -- <agent cmd...>
"""
import argparse
import socket
import subprocess
import sys
import threading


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--serve-forever", action="store_true")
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
    print(f"[shim] listening {args.host}:{bound} serve_forever={args.serve_forever}",
          file=sys.stderr, flush=True)
    print(bound, flush=True)  # the one line on stdout: the bound port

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
