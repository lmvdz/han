# The image every HAN instance on Agent37 runs: a person's node, an agent session, an executor (docs/cloud.md).
# Build context: this folder plus a Linux x86-64 `han` binary copied in as ./han. `deploy/agent37/build.sh <han>`
# assembles the context and registers it as the workspace template `han` through the template-build API.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git openssh-client python3 xz-utils procps sudo \
 && rm -rf /var/lib/apt/lists/*

# Agent37 mounts the instance's persistent volume on /home/node, so everything baked in lives outside it.
RUN useradd --create-home --uid 1000 --shell /bin/bash node
COPY han /usr/local/bin/han
COPY han-instance /usr/local/bin/han-instance
RUN chmod 755 /usr/local/bin/han /usr/local/bin/han-instance

# The person's front door (the gatekeeper) runs its pi as the OS user han-gate, which cannot enter ~/.han (0700):
# pi-acp starts han-gate-pi as the node's user, and that hands pi over through the one sudo rule below, to gate-pi,
# which root owns and which starts pi with HAN's front-door tools only (docs/cloud.md, "The front door").
RUN useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin han-gate
COPY han-gate-pi /usr/local/bin/han-gate-pi
COPY gate-pi /usr/local/lib/han/gate-pi
COPY sudoers-han-gate /etc/sudoers.d/han-gate
RUN chown root:root /usr/local/bin/han-gate-pi /usr/local/lib/han/gate-pi /etc/sudoers.d/han-gate \
 && chmod 755 /usr/local/bin/han-gate-pi /usr/local/lib/han /usr/local/lib/han/gate-pi \
 && chmod 440 /etc/sudoers.d/han-gate \
 && visudo -cf /etc/sudoers.d/han-gate

# The session harness: the pi ACP adapter at the version and npm integrity the built-in driver pins, on the
# checksum-verified Node 22 that `han agent setup-harness` downloads, and the pi CLI it drives. Node and pi are put
# on /usr/local/bin, the PATH an agent gets.
# pi-acp 0.0.34 asks pi for `get_available_thinking_levels`; @mariozechner/pi-coding-agent 0.73.1 answers that
# without the request id, so session/new never returned. HAN's tools reach a pi agent through pi's own `mcp.json`
# (the driver's `pi_mcp_json` mode), which pi reads from 0.99.0 on: 0.87.1 started, but its agents had no HAN tools
# (round-1 journey log, attempts 2 and 5). 1.2.0 is the release the M4 spike ran with pi-acp 0.0.34.
ARG PI_VERSION=1.2.0
RUN han agent setup-harness pi --data /tmp/han-setup --dir /opt/han/pi \
 && NODE_DIR=$(ls -d /opt/han/pi/runtime/node-v22*) \
 && ln -s "$NODE_DIR/bin/node" /usr/local/bin/node \
 && PATH="$NODE_DIR/bin:$PATH" npm install -g --no-audit --no-fund --prefix /opt/han/pi-cli "@earendil-works/pi-coding-agent@$PI_VERSION" \
 && ln -s /opt/han/pi-cli/bin/pi /usr/local/bin/pi \
 && rm -rf /tmp/han-setup /root/.npm \
 && chmod -R a+rX /opt/han

USER node
WORKDIR /home/node
ENTRYPOINT ["/usr/local/bin/han-instance"]
