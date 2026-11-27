#!/usr/bin/env python3
"""What a HAN template instance on Agent37 lets a process do to isolate another: user namespaces, bubblewrap,
switching uid as root. Makes one instance, runs the probes, records them, deletes it.

    AGENT37_API_KEY=... python docs/reviews/round-2/probe-instance-isolation.py
"""

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "deploy" / "journey"))
from journey import Agent37  # noqa: E402

PROBES = [
    ("node", "id; uname -a; cat /proc/version"),
    ("node", "ls -l /usr/bin/sudo /usr/bin/setpriv /usr/sbin/runuser /usr/bin/su /usr/bin/bwrap /usr/bin/unshare 2>&1"),
    ("node", "cat /proc/sys/kernel/unprivileged_userns_clone /proc/sys/user/max_user_namespaces 2>&1"),
    ("node", "unshare -U -r id 2>&1; echo exit=$?"),
    ("node", "unshare -U -r -m sh -c 'mount -t tmpfs none /home/node && ls -la /home/node' 2>&1; echo exit=$?"),
    ("root", "id; useradd --system --no-create-home --shell /usr/sbin/nologin han-probe && id han-probe"),
    ("root", "setpriv --reuid=han-probe --regid=han-probe --init-groups id 2>&1; echo exit=$?"),
    ("root", "runuser -u han-probe -- id 2>&1; echo exit=$?"),
    ("node", "chmod 700 /home/node/.han 2>/dev/null; mkdir -p /home/node/.han && chmod 700 /home/node/.han && echo secret > /home/node/.han/k && chmod 600 /home/node/.han/k && ls -ld /home/node /home/node/.han"),
    ("root", "setpriv --reuid=han-probe --regid=han-probe --init-groups cat /home/node/.han/k 2>&1; echo exit=$?"),
    # apt reaches its mirrors over HTTP on 80, which an instance's allow-list never opens: the package comes over HTTPS
    ("root", "cd /tmp && curl -fsSLO https://deb.debian.org/debian/pool/main/b/bubblewrap/bubblewrap_0.8.0-2+deb12u1_amd64.deb"
             " && dpkg -i bubblewrap_0.8.0-2+deb12u1_amd64.deb 2>&1 | tail -2; bwrap --version 2>&1"),
    ("node", "bwrap --unshare-all --unshare-user --disable-userns --die-with-parent --new-session --clearenv --cap-drop ALL"
             " --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind /etc /etc"
             " --ro-bind /opt /opt --proc /proc --dev /dev --tmpfs /tmp -- sh -c 'id; ls -la /home/node 2>&1; cat /home/node/.han/k 2>&1;"
             " ls /sys 2>&1 | head -3; ip link 2>/dev/null || cat /proc/net/dev' 2>&1; echo exit=$?"),
    ("node", "bwrap --unshare-all --unshare-user --disable-userns --die-with-parent --cap-drop ALL --ro-bind /usr /usr"
             " --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind /etc /etc --proc /proc --dev /dev"
             " -- unshare -U true 2>&1; echo nested_userns_exit=$?"),
]


def main() -> int:
    a = Agent37()
    body = {
        "name": "han-probe-isolation",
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
        path = Path(__file__).with_name("probe-instance-isolation.json")
        path.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
        print("evidence", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
