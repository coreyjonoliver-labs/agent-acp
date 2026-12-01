# agent-acp

An LLM-agnostic container image for running a coding agent as a **disposable,
sandboxed session** behind the [Agent Client Protocol (ACP)](https://agentclientprotocol.com).

The image bakes three things and **no credentials**:

- an agent CLI — [Claude Code](https://www.npmjs.com/package/@anthropic-ai/claude-code) first;
- that agent's **ACP bridge**, exposed under the stable, agent-neutral name `agent-acp`;
- a tiny, byte-transparent **stdio↔socket shim** at `/opt/acp/acp_socket_shim.py`.

It is built for an orchestrator that creates one throwaway, network-isolated unit
per session, connects to it over a socket, and speaks ACP. The agent's file I/O
stays inside the unit (the workspace lives in the pod); nothing is mounted back to
the orchestrator.

## Why a shim?

In a microVM/sandboxed runtime, attaching to a container's stdio over the
orchestrator's control channel is unreliable (streamed stdin tails can be dropped).
The shim sidesteps that: it listens on a TCP port, accepts one connection at a time,
and bridges it to a freshly-spawned `agent-acp` process's stdin/stdout **without
parsing or reframing** the ndjson. The orchestrator reaches it over ordinary pod
networking (a headless Service / ClusterIP), not an exec channel.

## Running

The image has no `ENTRYPOINT`; the consumer drives the shim explicitly:

```
python3 /opt/acp/acp_socket_shim.py --host 0.0.0.0 --port 8089 --serve-forever -- agent-acp
```

- `--serve-forever` keeps the listener up and spawns a fresh agent per connection.
- `--persistent` instead starts the agent **once** for the life of the shim, so a
  client can disconnect and reconnect (for example to steer a running session)
  without losing the conversation: an ACP `sessionId` from an earlier connection
  stays valid. See [Persistent mode](#persistent-mode).
- With neither flag, the shim serves one connection and exits.
- `SIGTERM`/`SIGINT` are forwarded to the running agent. The shim is often the
  container's PID 1, which would otherwise ignore `SIGTERM`, so a pod deletion
  would wait out its whole grace period. `--persistent` then exits with the
  agent's return code; the other modes exit `128+N`; an idle listener exits
  `128+N` at once.
- The agent authenticates from its runtime environment (e.g. `CLAUDE_CODE_OAUTH_TOKEN`
  or `ANTHROPIC_API_KEY`), injected by the consumer — **never baked into the image**.

## Persistent mode

```
python3 /opt/acp/acp_socket_shim.py --host 0.0.0.0 --port 8089 --persistent -- agent-acp
```

- **One client at a time.** A second concurrent connection is closed immediately
  (logged on stderr); it never takes over from the attached client.
- **Detach keeps the agent.** When the client disconnects, the agent keeps running
  and the next client continues the same process.
- **Output while detached is buffered, bounded, and replayed.** Agent output with
  no client attached goes to a replay buffer (`--buffer-bytes`, default 8 MiB) that
  is sent to the next client first, so a turn that finishes while the client is
  away is not lost. When full, the oldest *whole lines* are dropped (logged), so the
  next client always starts on a frame boundary. The agent's stdout is always
  drained into this buffer, so a slow or stuck client can never block the agent: a
  client that makes no send progress for `--send-timeout` seconds (default 30), or
  falls a full buffer behind, is disconnected and can reconnect.
- **Delivery is at-most-once per byte.** Bytes handed to a client's socket are not
  replayed to the next client, so output in flight when a connection breaks can be
  lost. A client that half-closes (`shutdown(SHUT_WR)`) counts as detached; its
  pending replies go to the replay buffer. A peer that vanishes without closing is
  detected by TCP keepalive, and until then a reconnect is refused.
- **The stream belongs to the session, not the connection.** Replies to an earlier
  client's requests, and agent requests (such as permission prompts) issued while
  detached, are delivered to whichever client attaches next, so a client should
  ignore response ids it did not issue. If the replay buffer overflows, dropped
  lines can include such messages; size `--buffer-bytes` accordingly.
- **Network isolation is required.** The shim does not authenticate clients, and
  in this mode whoever attaches gets the live session and its replay buffer.
  Restrict ingress to the port (for example with a NetworkPolicy that admits only
  the orchestrator).
- **No partial frames.** Client bytes reach the agent only up to the last newline;
  a partial line left when a client drops is discarded, so it cannot corrupt the
  next client's first message. The shim only looks for newline bytes (the ndjson
  frame boundary) and never parses the JSON. A single line over
  `--max-line-bytes` (default 64 MiB) disconnects the client. Whole lines wait in
  a bounded queue (`--stdin-queue-bytes`, default 1 MiB) for the agent's stdin; if
  the agent makes no stdin progress for `--send-timeout`, the client is
  disconnected so a non-reading agent can never pin the client slot.
- **Agent death ends the shim.** When the agent exits, the shim closes any client
  and exits with the agent's return code (128+N if killed by signal N), so the pod
  ends and the failure is visible.

## Security posture

- Runs as the non-root `node` user (UID 1000); compatible with a read-only root
  filesystem (writes go to `$HOME=/workspace` and `/tmp`, which the consumer mounts
  as writable scratch).
- Holds no credentials, keys, or tokens.
- Published images carry **SLSA build provenance**, attested keyless via GitHub OIDC
  and logged to the Sigstore transparency log, so a consumer can verify the image
  was built by this repository's `build` workflow on `main` before admitting it.

## Building

```
docker build \
  --build-arg CLAUDE_CODE_VERSION=<x> \
  --build-arg CLAUDE_AGENT_ACP_VERSION=<x> \
  -t agent-acp:dev .
```

CI (`.github/workflows/build.yml`) builds, pushes to GHCR, and attests provenance
on every push to `main`. Pin the base image digest and the agent versions; keep them
current via Renovate.

## Tests

The shim's tests use only the Python standard library and a small fake agent:

```
python3 -m unittest discover -s tests -v
```

## Adding another agent

`agent-acp` is a name, not a product. A second agent ships its own image that
installs that agent's CLI and ACP bridge and symlinks it to `/usr/local/bin/agent-acp`
— the launch command above is then identical, so the orchestrator needs no
per-agent logic.
