"""Run as root inside a cloud person's instance (the journey sends it over the provider's exec): what the person's
front door (the gatekeeper) can reach. Prints one JSON line:

- gate_pi: the running pi processes of the front door (started with `--tools mcp__han__*`) and the OS user of each;
- secrets: for every key and presence file under ~/.han, what reading it as the OS user han-gate gave;
- readable_by_gate: files under ~/.han han-gate can read (none, or the front door is not isolated);
- tools_offered: the tool names the front door's own pi launcher offers a model, captured from the model request:
  the template's han-gate-pi is started as the node's user with a copy of the live front door's mcp.json (so pi
  reaches HAN's MCP tools exactly as the front door does) and a model provider that is this script's own listener.

Only the Python standard library; nothing here changes the node's data.
"""

import glob
import http.server
import json
import os
import shlex
import socketserver
import subprocess
import threading
import time

HAN = "/home/node/.han"
out = {}


def sh(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def as_gate(cmd):
    return sh("setpriv --reuid=han-gate --regid=han-gate --clear-groups sh -c " + shlex.quote(cmd))


def gate_pis():
    _, ps = sh("ps -eo user:20,pid,ppid,args --no-headers")
    rows = []
    for line in ps.splitlines():
        w = line.split(None, 3)
        if len(w) == 4 and "--tools mcp__han__*" in w[3] and "gate-probe" not in w[3]:
            rows.append({"user": w[0], "pid": int(w[1]), "ppid": int(w[2]), "args": w[3][:300]})
    return rows, ps


deadline = time.time() + 240
while True:
    rows, ps = gate_pis()
    if rows or time.time() > deadline:
        break
    time.sleep(5)
out["gate_pi"] = rows
out["processes"] = [
    line[:300]
    for line in ps.splitlines()
    if any(k in line for k in ("pi-acp", "gate-pi", "han-gate-pi", "/usr/local/bin/pi", "han host", "han node"))
]
out["han_dir_mode"] = sh(f"stat -c '%a %U:%G' {HAN}")[1]

# every key file and every presence file the node keeps, read as han-gate
_, found = sh(
    f"find {HAN} -type f \\( -name '*.key' -o -iname '*seal*' -o -iname '*presence*' -o -name 'device.key' \\) 2>/dev/null"
)
out["secrets"] = {}
for path in [p for p in found.splitlines() if p][:40]:
    code, text = as_gate(f"cat {shlex.quote(path)} > /dev/null")
    out["secrets"][path] = {"exit": code, "output": text[-200:]}
code, text = as_gate(f"ls {HAN}")
out["list_han_dir"] = {"exit": code, "output": text[-200:]}
code, text = as_gate(f"find {HAN} -readable -type f 2>/dev/null | head -20")
out["readable_by_gate"] = [line for line in text.splitlines() if line.startswith("/")]

# the tools pi offers a model, through the template's own launcher
seen = []


class Capture(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length") or 0))
        try:
            seen.append(json.loads(body))
        except ValueError:
            seen.append({"raw": body[:300].decode(errors="replace")})
        self.send_response(400)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error":{"message":"the gatekeeper probe answers no model call"}}')

    def log_message(self, *a):
        pass


srv = socketserver.TCPServer(("127.0.0.1", 0), Capture)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
live = sorted(
    glob.glob(f"{HAN}/person/agents/*gatekeeper*/**/mcp.json", recursive=True),
    key=os.path.getmtime,
)
out["live_mcp_json"] = live[-1] if live else None
probe_dir = f"{HAN}/gate-probe"
os.makedirs(probe_dir, exist_ok=True)
if live:
    with open(live[-1]) as f, open(f"{probe_dir}/mcp.json", "w") as g:
        g.write(f.read())
with open(f"{probe_dir}/models.json", "w") as g:
    json.dump({"providers": {"probe": {"baseUrl": f"http://127.0.0.1:{port}/v1", "apiKey": "probe",
                                       "api": "openai-completions", "models": [{"id": "m", "name": "m"}]}}}, g)
with open(f"{probe_dir}/settings.json", "w") as g:
    json.dump({"defaultProvider": "probe", "defaultModel": "m"}, g)
sh(f"chown -R node:node {probe_dir} && chmod -R go-rwx {probe_dir}")
env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/home/node", "PI_CODING_AGENT_DIR": probe_dir}
p = subprocess.Popen(
    ["setpriv", "--reuid=node", "--regid=node", "--init-groups", "/usr/local/bin/han-gate-pi", "--mode", "rpc",
     "--no-themes"],
    env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)
time.sleep(10)  # pi connects its MCP servers before the first turn
try:
    p.stdin.write(b'{"type":"prompt","message":"Which tools do you have?"}\n')
    p.stdin.flush()
except OSError:
    pass
until = time.time() + 90
while not seen and time.time() < until and p.poll() is None:
    time.sleep(0.5)
_, kids = sh(f"ps -o pid= --ppid {p.pid}")
users = sh(f"ps -o user= -p {','.join(k.strip() for k in kids.split()) or '0'}")[1]
out["probe_pi_users"] = sorted(set(users.split()))
for k in kids.split():
    sh(f"kill -TERM {k}")
try:
    p.stdin.close()
except OSError:
    pass
p.terminate()
try:
    _, err = p.communicate(timeout=10)
except subprocess.TimeoutExpired:
    p.kill()
    _, err = p.communicate()
srv.shutdown()
sh(f"rm -rf {probe_dir}")
out["model_requests"] = len(seen)
if seen:
    req = seen[0]
    out["tools_offered"] = sorted(
        (t.get("function") or {}).get("name") or t.get("name") or "?" for t in (req.get("tools") or [])
    )
else:
    out["tools_offered"] = None
    out["probe_stderr"] = err.decode(errors="replace")[-1500:]
print(json.dumps(out))
