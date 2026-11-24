# The image every HAN instance on Agent37 runs: a person's node, their front door, an agent session, an executor.
# Build context: this folder plus a Linux `han` binary copied in as ./han (see docs/cloud.md). Registered as the
# workspace template `han` with `npx agent37 templates build deploy/agent37 --name han`.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git openssh-client python3 \
 && rm -rf /var/lib/apt/lists/*

# Agent37 mounts the instance's persistent volume on /home/node, so everything baked in lives outside it.
RUN useradd --create-home --uid 1000 --shell /bin/bash node
COPY han /usr/local/bin/han
COPY han-instance /usr/local/bin/han-instance
RUN chmod 755 /usr/local/bin/han /usr/local/bin/han-instance

USER node
WORKDIR /home/node
ENTRYPOINT ["/usr/local/bin/han-instance"]
