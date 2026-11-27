#!/usr/bin/env bash
# Prepares a Linux x86-64 host for han-cloud's `SshHost` compute provider (docs/cloud.md, "Your own host"): rootful
# podman with gVisor (`runsc`) as the container runtime, nftables for the egress rules, and the images instances are
# made from. Run once, as a user with sudo, on the host:
#
#   deploy/ssh-host/setup.sh [linux x86-64 han binary]
#
# With a `han` binary it also builds the HAN template `localhost/han` from deploy/agent37 (the image every role
# runs). Re-running upgrades nothing that is already at the pinned version and rebuilds the images.
#
# What it installs, all pinned and verified:
# * podman-static (podman, conmon, netavark, aardvark-dns, catatonit) into /usr/local, signature checked with its
#   maintainer's key;
# * gVisor's runsc into /usr/local/bin, sha512 checked, and `han-runsc`, the runtime podman is given: runsc with
#   the root overlay off, so what an instance writes lands in its container layer (what `fork` copies and a restart
#   keeps);
# * nftables, and `han-egress.service`, which restores the instances' egress table at boot before podman restarts
#   them.
set -euo pipefail

PODMAN_VERSION=v6.2.0
PODMAN_KEY=0CCF102C4F95D89E583FF1D4F8B5AF50344BB503
GVISOR_RELEASE=20261123.0
HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${1:-}

[[ $(uname -m) == x86_64 ]] || { echo "an x86-64 host is needed" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

if ! /usr/local/bin/podman --version 2>/dev/null | grep -q "${PODMAN_VERSION#v}"; then
  base=https://github.com/mgoltzsche/podman-static/releases/download/$PODMAN_VERSION
  curl -fsSLo podman.tgz "$base/podman-linux-amd64.tar.gz"
  curl -fsSLo podman.tgz.asc "$base/podman-linux-amd64.tar.gz.asc"
  # checked against the maintainer's key alone, as a keyring file (no import, no agent)
  curl -fsSL "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$PODMAN_KEY" | gpg --dearmor > podman-key.gpg
  gpg --batch --no-default-keyring --keyring "$work/podman-key.gpg" --verify podman.tgz.asc podman.tgz
  tar xzf podman.tgz
  sudo cp -r podman-linux-amd64/usr podman-linux-amd64/etc /
fi

if ! { /usr/local/bin/runsc --version 2>/dev/null | grep -q "release-$GVISOR_RELEASE" && [ -x /usr/local/bin/gvisor-bin/gvisor_sentry ]; }; then
  url=https://storage.googleapis.com/gvisor/releases/release/$GVISOR_RELEASE/x86_64/gvisor.tar.bz2
  curl -fsSLo gvisor.tar.bz2 "$url"
  curl -fsSLo gvisor.tar.bz2.sha512 "$url.sha512"
  sha512sum -c gvisor.tar.bz2.sha512
  mkdir gvisor && tar xjf gvisor.tar.bz2 -C gvisor
  # runsc runs its sentry and gofers from gvisor-bin/ beside itself
  sudo install -m 755 gvisor/runsc /usr/local/bin/runsc
  sudo rm -rf /usr/local/bin/gvisor-bin
  sudo cp -r gvisor/gvisor-bin /usr/local/bin/gvisor-bin
  sudo chmod -R a+rX /usr/local/bin/gvisor-bin
fi

sudo tee /usr/local/bin/han-runsc > /dev/null <<'EOF'
#!/bin/sh
# gVisor for han-cloud instances: writes go to the container layer, so a restart keeps them and a fork copies them.
exec /usr/local/bin/runsc --overlay2=none "$@"
EOF
sudo chmod 755 /usr/local/bin/han-runsc

command -v nft > /dev/null || sudo dnf install -y nftables || sudo apt-get install -y nftables
sudo mkdir -p /etc/containers/containers.conf.d /var/lib/han-ssh-host
sudo chmod 700 /var/lib/han-ssh-host
sudo tee /etc/containers/containers.conf.d/50-han.conf > /dev/null <<'EOF'
# han-cloud SshHost (deploy/ssh-host/setup.sh). gVisor takes no SELinux process label: the sandbox is the
# isolation, so podman gives containers none.
[containers]
label = false
[engine]
runtime = "han-runsc"
[engine.runtimes]
han-runsc = ["/usr/local/bin/han-runsc"]
[network]
firewall_driver = "nftables"
EOF

# The provider writes the egress rules as nft fragments (base.nft, then one <instance>/egress.nft each) and applies
# them at every change; this unit loads them at boot, before podman restarts the instances, so no instance runs
# without its rules.
sudo tee /etc/systemd/system/han-egress.service > /dev/null <<'EOF'
[Unit]
Description=han-cloud instance egress rules
Before=podman-restart.service
After=network-pre.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'cd /var/lib/han-ssh-host && test ! -s base.nft || cat base.nft $(ls */egress.nft 2>/dev/null) | /usr/sbin/nft -f -'
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable han-egress.service podman-restart.service

# The default image: what `InstanceSpec::image = None` makes (a shell, curl, git, the user `node`).
mkdir base
cat > base/Containerfile <<'EOF'
FROM docker.io/library/debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git procps \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 --shell /bin/bash node
USER node
WORKDIR /home/node
ENTRYPOINT ["/bin/sh", "-c", "exec sleep infinity"]
EOF
sudo podman build --runtime runc -t localhost/han-base:latest base

if [[ -n $BIN ]]; then
  mkdir han
  cp "$HERE/../agent37/Dockerfile" "$HERE/../agent37/han-instance" han/
  cp "$BIN" han/han
  chmod 755 han/han han/han-instance
  sudo podman build --runtime runc -t localhost/han:latest han
fi

sudo podman --version
/usr/local/bin/runsc --version | head -1
echo "ready: instances run as gVisor containers; set HAN_SSH_HOST to this host's ssh name where han cloud runs"
