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
python3 /opt/acp/acp_socket_shim.py --host 0.0.0.0 --port 8089 --persistent \
  --token-file /run/secrets/shim-token -- agent-acp
```

The client then sends the token as its first line, followed by ordinary ACP
traffic:

```
<token>\n
{"jsonrpc":"2.0","id":0,"method":"initialize",...}\n
```

- **One client at a time.** Without `--token-file`, a second concurrent connection
  is closed immediately (logged on stderr) and never takes over. With a token, see
  below.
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
- **Authenticate with `--token-file` (recommended).** The client's first line must
  equal the file's contents (a mounted secret of 32 to 4096 bytes; surrounding
  whitespace is stripped; use random bytes). It is checked in constant time within
  `--auth-timeout` seconds (default 3), consumed, and never forwarded; nothing is
  attached or replayed before it passes. With a token, an authenticated client **takes over** from the attached
  one, so a stuck or leaked connection cannot lock the orchestrator out. At most 16
  handshakes (4 per source address) are pending at once; a new connection evicts
  the oldest pending one rather than being refused, and handshake threads are
  hard-capped at 32. The token is read once at
  start and never logged.
- **Limits of the token.** It travels in cleartext, so it protects a private
  network path, not an open one (it is not TLS). The agent runs as the same user
  and can read the token file, so treat a compromised agent as able to take over
  its own session.
- **Network isolation is still required.** Without `--token-file` the shim does not
  authenticate, and whoever attaches gets the live session and its replay buffer.
  Either way, restrict ingress to the port (for example with a NetworkPolicy that
  admits only the orchestrator). Handshake eviction stops a single source from
  locking the orchestrator out, but many sources (or a shared NAT address) can
  still churn the handshake slots; the orchestrator should send the token in its
  first packet.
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

## Session entrypoint (repo token for gh and git, revoked on exit)

`/opt/acp/session_entry.py` is an optional wrapper for the unit's main process:

```
python3 /opt/acp/session_entry.py -- \
  python3 /opt/acp/acp_socket_shim.py --host 0.0.0.0 --port 8089 --persistent -- agent-acp
```

When `GITHUB_TOKEN_FILE` names a readable file holding a GitHub App installation
token, the wrapper:

- offers it to the agent's tools: `GH_TOKEN` for the bundled `gh` CLI, and a git
  credential helper for `https://github.com` that reads the file at use time
  (the token is never written into git's config);
- drops any inherited `GH_TOKEN`, `GITHUB_TOKEN`, `GH_HOST` and `GIT_CONFIG_*`,
  so the pod spec cannot smuggle in a different credential or git config;
- forwards `SIGTERM`/`SIGINT` to the child and exits with its return code
  (`128+N` if the child died of signal N);
- when the child exits, makes one best-effort
  `DELETE https://api.github.com/installation/token` so a copied token does not
  outlive the session. A failure is logged as one status word and never changes
  the exit code; the token is never logged;
- does not let a slow child delay that revoke past a termination grace period:
  once `SIGTERM`/`SIGINT` has arrived, if the child is still running 5 s later
  it revokes then and keeps waiting for the child (a successful revoke is never
  repeated; a failed one is retried when the child exits). From the signal to a
  finished revoke takes about 10 s on a working network (5 s plus the revoke's
  5 s per-operation timeout), inside the common 30 s grace.

It also reaps every exited process, not only its child, so orphaned processes do
not pile up as zombies while it runs as the container's PID 1 (on Linux, when it
is not PID 1, it registers as a child subreaper so the same holds).

Without `GITHUB_TOKEN_FILE` it adds nothing and contacts nothing.

The image also bundles the GitHub CLI (`gh`), installed from its release tarball
and verified against the sha256 in that release's checksums file.
