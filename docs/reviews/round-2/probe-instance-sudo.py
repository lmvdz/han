#!/usr/bin/env python3
"""Whether a setuid-root sudo works for the `node` user inside a HAN template instance on Agent37 (gVisor), so the
node can start the gatekeeper's pi as another OS user through one fixed sudoers rule. Makes one instance, runs the
probes, records them, deletes it.

    AGENT37_API_KEY=... python docs/reviews/round-2/probe-instance-sudo.py
"""

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "deploy" / "journey"))
from journey import Agent37  # noqa: E402

POOL = "https://deb.debian.org/debian/pool/main"
PROBES = [
    # apt reaches its mirrors over HTTP on 80, which an instance's allow-list never opens: the packages come over HTTPS
    ("root", f"cd /tmp && curl -fsSLO {POOL}/a/apparmor/libapparmor1_3.0.8-3_amd64.deb && curl -fsSLO {POOL}/s/sudo/sudo_1.9.13p3-1+deb12u4_amd64.deb"
             " && dpkg -i libapparmor1_3.0.8-3_amd64.deb sudo_1.9.13p3-1+deb12u4_amd64.deb 2>&1 | tail -2; ls -l /usr/bin/sudo"),
    ("root", "useradd --system --no-create-home --shell /usr/sbin/nologin han-gate && usermod -aG han-gate node && "
             "printf '#!/bin/sh\\nid; umask; echo \"dir=$PI_CODING_AGENT_DIR\"; cat /home/node/.han/person/keys/device.key 2>&1; ls /home/node/.han 2>&1; cat /home/node/.han/gate/ok 2>&1\\n' > /usr/local/lib/gate-probe && chmod 755 /usr/local/lib/gate-probe && "
             "printf 'Defaults!/usr/local/lib/gate-probe env_keep += \"PI_CODING_AGENT_DIR\"\\nnode ALL=(han-gate) NOPASSWD: /usr/local/lib/gate-probe\\n' > /etc/sudoers.d/han-gate && chmod 440 /etc/sudoers.d/han-gate && visudo -c 2>&1"),
    ("node", "umask 007; mkdir -p /home/node/.han/person/keys && chmod 700 /home/node/.han/person/keys && echo secret > /home/node/.han/person/keys/device.key && "
             "chmod 711 /home/node/.han /home/node/.han/person && mkdir -p /home/node/.han/gate && chgrp han-gate /home/node/.han/gate && chmod 2770 /home/node/.han/gate && "
             "echo gate-file > /home/node/.han/gate/ok && ls -la /home/node/.han /home/node/.han/gate; id"),
    ("node", "PI_CODING_AGENT_DIR=/home/node/.han/gate sudo -n -u han-gate /usr/local/lib/gate-probe 2>&1; echo exit=$?"),
    ("node", "sudo -n -u han-gate /bin/sh -c id 2>&1; echo other_command_exit=$?"),
    ("node", "sudo -n -u root /usr/local/lib/gate-probe 2>&1; echo as_root_exit=$?"),
]


def main() -> int:
    a = Agent37()
    body = {
        "name": "han-probe-sudo",
        "region": "us",
        "resources": {"cpu": 2, "memory": 4},
        "env": {},
        "network": {"allow": ["deb.debian.org"]},
        "template": "han",
    }
    made = a.api("POST", "/instances", body)
    iid = made["id"]
    out = {"instance": iid, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "probes": []}
    try:
        deadline = time.time() + 300
        while a.get(iid)["status"] != "running":
            if time.time() > deadline:
                raise SystemExit("not running")
            time.sleep(3)
        for user, cmd in PROBES:
            r = a.exec(iid, cmd, root=user == "root", timeout=180)
            rec = {"user": user, "command": cmd, "exit_code": r.get("exit_code"),
                   "stdout": r.get("stdout", "")[-1500:], "stderr": r.get("stderr", "")[-800:]}
            out["probes"].append(rec)
            print(json.dumps(rec, indent=1))
    finally:
        a.delete(iid)
        out["deleted"] = iid
        out["left"] = [i["id"] for i in a.list()]
        path = Path(__file__).with_name("probe-instance-sudo.json")
        path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print("evidence", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
