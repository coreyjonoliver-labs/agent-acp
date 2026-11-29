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
- The agent authenticates from its runtime environment (e.g. `CLAUDE_CODE_OAUTH_TOKEN`
  or `ANTHROPIC_API_KEY`), injected by the consumer — **never baked into the image**.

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

## Adding another agent

`agent-acp` is a name, not a product. A second agent ships its own image that
installs that agent's CLI and ACP bridge and symlinks it to `/usr/local/bin/agent-acp`
— the launch command above is then identical, so the orchestrator needs no
per-agent logic.
