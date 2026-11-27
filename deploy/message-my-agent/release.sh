#!/usr/bin/env bash
# Releases Message My Agent on its host (run as a sudo-capable user on the host).
#
#   release.sh <app.tar> <linux han binary> <release name>
#
# <app.tar> is `git archive HEAD:apps/message-my-agent`. The app goes into a fresh directory under
# /opt/han/apps, its dependencies are installed there, the han binary replaces /opt/han/bin/han (the old one is
# kept as han.prev), and the service is pointed at the new directory with the GitHub App key as a systemd
# credential. If the service does not come back healthy, the previous directory and binary are restored.
set -euo pipefail
tar_file=$1 bin=$2 name=$3
[[ $name =~ ^[a-z0-9-]+$ ]] || { echo "bad release name" >&2; exit 2; }
apps=/opt/han/apps dest=/opt/han/apps/message-my-agent-$name
node=/opt/message-my-agent-node/node_modules/.bin/node
dropin=/etc/systemd/system/message-my-agent.service.d/release.conf
unit=message-my-agent.service
previous=$(systemctl show -p WorkingDirectory --value "$unit")
[[ ! -e $dest ]] || { echo "$dest exists" >&2; exit 2; }

sudo install -d -m 0755 "$dest"
sudo tar -x -C "$dest" -f "$tar_file"
sudo chown -R root:root "$dest"
( cd "$dest" && sudo env PATH="$(dirname "$node"):/usr/bin:/bin" "$node" "$(readlink -f /usr/bin/npm)" ci \
    --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null )
sudo "$node" --check "$dest/server.mjs"

sudo install -m 0755 "$bin" /opt/han/bin/han.new
"/opt/han/bin/han.new" --version >/dev/null
[[ -e /opt/han/bin/han ]] && sudo cp -p /opt/han/bin/han /opt/han/bin/han.prev
sudo mv /opt/han/bin/han.new /opt/han/bin/han

cred=""
[[ -e /etc/message-my-agent/github-app.pem ]] && cred="LoadCredential=github-app.pem:/etc/message-my-agent/github-app.pem"
old_dropin=$(mktemp)
sudo cat "$dropin" >"$old_dropin" 2>/dev/null || true
printf '[Service]\nWorkingDirectory=%s\n%s\n' "$dest" "$cred" | sudo install -m 0644 /dev/stdin "$dropin"
# an older release pin would override this one
sudo rm -f /etc/systemd/system/message-my-agent.service.d/mcp-release.conf

rollback() {
  echo "release failed; restoring $previous" >&2
  if [[ -s $old_dropin ]]; then sudo install -m 0644 "$old_dropin" "$dropin"; else
    printf '[Service]\nWorkingDirectory=%s\n' "$previous" | sudo install -m 0644 /dev/stdin "$dropin"; fi
  [[ -e /opt/han/bin/han.prev ]] && sudo cp -p /opt/han/bin/han.prev /opt/han/bin/han
  sudo systemctl daemon-reload
  sudo systemctl restart "$unit"
  sudo journalctl -u "$unit" -n 30 --no-pager | grep -vE 'sk_|whsec_|ghs_|BEGIN' >&2 || true
  exit 1
}
sudo systemctl daemon-reload
sudo systemctl restart "$unit" || rollback
for _ in $(seq 1 20); do
  curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:8787/api/me && break
  sleep 1
done
curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:8787/api/me || rollback
systemctl is-active --quiet "$unit" || rollback
rm -f "$old_dropin"
echo "released $dest (previous: $previous)"
