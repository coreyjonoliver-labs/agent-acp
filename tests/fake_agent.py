#!/usr/bin/env python3
"""A stand-in agent for the shim tests: line-oriented, stateful, stdlib only.

For every stdin line it increments a counter (the state that must survive a
reconnect) and acts on the line:

  exit N     -> exit with return code N
  later X    -> reply "<n> X" after 0.5 s (lets the client detach first)
  burst K    -> write K lines "burst <i>" at once
  deaf       -> stop reading stdin for good (sleeps until killed)
  anything   -> reply "<n> <line>"
"""
import sys
import time

n = 0
out = sys.stdout.buffer
for raw in sys.stdin.buffer:
    n += 1
    line = raw.rstrip(b"\n").decode()
    cmd, _, arg = line.partition(" ")
    if cmd == "exit":
        sys.exit(int(arg))
    if cmd == "deaf":
        while True:
            time.sleep(60)
    if cmd == "later":
        time.sleep(0.5)
        out.write(f"{n} {arg}\n".encode())
    elif cmd == "burst":
        out.write(b"".join(f"burst {i}\n".encode() for i in range(int(arg))))
    else:
        out.write(f"{n} {line}\n".encode())
    out.flush()
