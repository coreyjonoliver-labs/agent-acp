# agent-acp: an LLM-agnostic ACP agent image for disposable, sandboxed sessions.
#
# It bakes an agent CLI (Claude Code first), that agent's ACP (Agent Client
# Protocol) bridge, and a byte-transparent stdio<->socket transport shim. The
# image holds NO credentials: the inference token and any scoped repo token arrive
# at RUNTIME (env / file mount) from outside the unit.
#
# A disposable session pod runs, as its command (set by the consumer, not here):
#   python3 /opt/acp/acp_socket_shim.py --host 0.0.0.0 --port 8089 --serve-forever -- agent-acp
# The shim listens on 8089, accepts one control-plane connection at a time, and
# bridges it to a freshly-spawned `agent-acp` process's stdin/stdout.
#
# Pins to resolve before the first real build (all managed by Renovate after that):
#   - the base image DIGEST (replace the :tag below with tag@sha256:...)
#   - CLAUDE_CODE_VERSION / CLAUDE_AGENT_ACP_VERSION (exact; the ACP SDK is 0.x and
#     breaking, so pinning is load-bearing)
# Keep the versions >= 5 days old (a supply-chain cooldown).

# TODO(pin): replace with  node:22-bookworm-slim@sha256:<digest>  (Renovate pins it).
FROM node:22-bookworm-slim

# Tools the agent + the shim need. python3 runs the shim (this exact byte-transparent
# Python bridge is the measured one; do not swap it for a Node rewrite without re-proving).
# git + ca-certificates for the agent's repo/TLS work. Nothing else, to keep the
# attack surface small and the read-only-rootfs runtime happy.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 \
      git \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The agent CLI and its ACP bridge. EXACT versions, chosen >=5 days old (a
# supply-chain cooldown) as of 2026-11-28; overridable at build time, and the line
# Renovate bumps. The ACP SDK is 0.x and breaking, so this pin is load-bearing.
ARG CLAUDE_CODE_VERSION=2.1.330
ARG CLAUDE_AGENT_ACP_VERSION=0.109.1
RUN npm install -g --no-fund --no-audit \
      "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
      "@agentclientprotocol/claude-agent-acp@${CLAUDE_AGENT_ACP_VERSION}" \
 && npm cache clean --force

# A stable, agent-NEUTRAL entrypoint name. The session template invokes `agent-acp`,
# never a Claude-specific binary, so a second agent's image provides the same name
# over its own ACP bridge and the launch contract stays agnostic.
RUN ln -s "$(command -v claude-agent-acp)" /usr/local/bin/agent-acp

# The byte-transparent stdio<->socket transport shim.
COPY opt/acp/acp_socket_shim.py /opt/acp/acp_socket_shim.py
RUN chmod 0555 /opt/acp/acp_socket_shim.py

# node:22 already ships a non-root `node` user at UID 1000 -- REUSE it. Do NOT
# `useradd -u 1000` (it fails "UID not unique").
# $HOME and the workdir are an emptyDir the consumer mounts at runtime, so the
# image runs cleanly under readOnlyRootFilesystem: true (writes go to /workspace
# and /tmp, both runtime emptyDirs).
ENV HOME=/workspace
WORKDIR /workspace
USER node

# No ENTRYPOINT/CMD on purpose: the per-session template drives the shim explicitly
# (see the command at the top of this file), so the image is a toolbox, not a daemon.
