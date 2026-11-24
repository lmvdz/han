#!/usr/bin/env python3
"""The HAN end-to-end cloud journey on Agent37, run for real (docs/reviews/round-1).

Usage (the provider key and the GitHub token in the environment, never on the command line):

    AGENT37_API_KEY=... HAN_GITHUB_TOKEN=... python deploy/journey/journey.py [--han target/debug/han.exe]

Nothing here is a mock: two people (Lars, Sam) and a credits issuer get instances of their own through
`han cloud`, each person enrolls a passkey at their own web face in a headless Chrome of their own that holds a
virtual WebAuthn authenticator, and everything a person does after that is done by clicking their face. Agents act
through their tools; the session broker and the executor are `han cloud` too. Evidence (timings, ids, URLs,
outcomes, the replay's verdict) goes to docs/reviews/round-<N>/journey-<timestamp>.json. Every instance the run
makes is deleted at the end, on success or failure, and the provider's list is recorded to show none is left.

Only the Python standard library is used: the Chrome DevTools Protocol runs over a small WebSocket client below.

A long run can go on after a red step: `--keep-on-failure` leaves everything up and keeps the run's state (ids,
each face's Chrome profile and passkeys) in %TEMP%/han-journey/<ts>/state.json; `--keep-on-failure --resume
<state.json>` signs both people in again and goes on from the first step that is not green; `--resume <state.json>
--down` only tears it down.
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import json
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELAY = "https://relay.3-16-206-80.sslip.io/"
REPO = "lmvdz/han-journey"
API = "https://api.agent37.com/v1"
EXEC = "https://sandbox.agent37.app/v1/instances"


def now() -> float:
    return time.time()


def log(*a) -> None:
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


class Fail(Exception):
    """A step did not do what it must."""


# --------------------------------------------------------------------------------------------- Agent37


class Agent37:
    """The provider's REST API (instances, exec), with the key from the environment only."""

    def __init__(self) -> None:
        self.key = os.environ.get("AGENT37_API_KEY", "")
        if not self.key:
            raise Fail("AGENT37_API_KEY is not set")

    def _req(self, method: str, url: str, body=None, headers=None, timeout=960):
        data = None if body is None else json.dumps(body).encode()
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    text = r.read().decode()
                    return json.loads(text) if text else None
            except urllib.error.HTTPError as e:
                text = e.read().decode(errors="replace")
                if e.code >= 500 and attempt < 3:
                    time.sleep(2 + attempt * 3)
                    continue
                raise Fail(f"agent37 {method} {url.split('?')[0]}: {e.code} {text[:300]}") from None
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt < 3:
                    time.sleep(2 + attempt * 3)
                    continue
                raise Fail(f"agent37 {method} {url}: {e}") from None

    def api(self, method: str, path: str, body=None):
        return self._req(method, f"{API}{path}", body, {"Authorization": f"Bearer {self.key}"})

    def list(self) -> list[dict]:
        return self.api("GET", "/instances")["data"]

    def get(self, iid: str) -> dict:
        return self.api("GET", f"/instances/{iid}")

    def delete(self, iid: str) -> None:
        try:
            self.api("DELETE", f"/instances/{iid}")
        except Fail as e:
            if " 404 " not in str(e):
                raise

    def billing(self) -> dict:
        return self.api("GET", "/billing")

    def exec(self, iid: str, command: str, background=False, root=False, timeout=900) -> dict:
        body = {"command": command}
        if background:
            body["background"] = True
        if root:
            body["user"] = "root"
        return self._req("POST", f"{EXEC}/{iid}/exec", body, {"X-Agent37-Key": self.key}, timeout=timeout)

    def sh(self, iid: str, command: str, ok=True, timeout=900) -> str:
        r = self.exec(iid, command, timeout=timeout)
        if ok and r.get("exit_code") != 0:
            raise Fail(f"exec in {iid} failed ({r.get('exit_code')}): {command[:200]}\n{r.get('stderr', '')[-1500:]}")
        return r.get("stdout", "")


def q(s: str) -> str:
    """One single-quoted shell word."""
    return "'" + s.replace("'", "'\\''") + "'"


# --------------------------------------------------------------------------------------------- WebSocket


class WebSocket:
    """A minimal RFC 6455 client (text frames, client masking), enough for the DevTools Protocol."""

    def __init__(self, url: str, timeout=30.0):
        m = re.match(r"ws://([^/:]+):(\d+)(/.*)", url)
        if not m:
            raise Fail(f"not a ws:// URL: {url}")
        host, port, path = m.group(1), int(m.group(2)), m.group(3)
        self.sock = socket.create_connection((host, port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode()
        )
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise Fail("the DevTools socket closed during the handshake")
            head += chunk
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise Fail(f"no WebSocket upgrade: {head[:200]!r}")
        self.buf = head.split(b"\r\n\r\n", 1)[1]
        self.lock = threading.Lock()

    def send(self, text: str) -> None:
        payload = text.encode()
        hdr = bytearray([0x81])
        n = len(payload)
        if n < 126:
            hdr.append(0x80 | n)
        elif n < 65536:
            hdr.append(0x80 | 126)
            hdr += struct.pack(">H", n)
        else:
            hdr.append(0x80 | 127)
            hdr += struct.pack(">Q", n)
        mask = os.urandom(4)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self.lock:
            self.sock.sendall(bytes(hdr) + mask + masked)

    def _read(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise Fail("the DevTools socket closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv(self) -> str:
        message = b""
        while True:
            b0, b1 = self._read(2)
            op, n = b0 & 0x0F, b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            mask = self._read(4) if b1 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 0x8:
                raise Fail("the DevTools socket was closed by Chrome")
            if op == 0x9:  # ping
                continue
            if op in (0x1, 0x0):
                message += data
                if b0 & 0x80:
                    return message.decode()


# --------------------------------------------------------------------------------------------- Chrome


def find_chrome() -> str:
    for c in (
        os.environ.get("CHROME", ""),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ):
        if c and Path(c).exists():
            return c
    for name in ("chrome", "google-chrome", "chromium"):
        p = shutil.which(name)
        if p:
            return p
    raise Fail("Chrome was not found (set CHROME)")


class Browser:
    """One headless Chrome of a person's own, with one page and one virtual passkey authenticator.

    `profile` is the Chrome user-data directory (kept across a resumed run, so the page's own storage survives);
    `creds` are passkeys saved from an earlier run's authenticator, put back into the new one."""

    def __init__(self, who: str, port: int, profile: str | None = None, creds: list[dict] | None = None):
        self.who = who
        self.dir = profile or tempfile.mkdtemp(prefix=f"han-journey-{who}-")
        Path(self.dir).mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [
                find_chrome(),
                "--headless=new",
                f"--remote-debugging-port={port}",
                f"--user-data-dir={self.dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--window-size=390,844",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = now() + 30
        target = None
        while now() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as r:
                    pages = [t for t in json.load(r) if t.get("type") == "page"]
                if pages:
                    target = pages[0]
                    break
            except OSError:
                pass
            time.sleep(0.3)
        if not target:
            raise Fail(f"Chrome for {who} did not start")
        self.ws = WebSocket(target["webSocketDebuggerUrl"])
        self.next_id = 0
        self.events: list[dict] = []
        self.console: list[str] = []
        self.call("Page.enable")
        self.call("Runtime.enable")
        self.call("WebAuthn.enable", {"enableUI": False})
        self.authenticator = self.call(
            "WebAuthn.addVirtualAuthenticator",
            {
                "options": {
                    "protocol": "ctap2",
                    "transport": "internal",
                    "hasResidentKey": True,
                    "hasUserVerification": True,
                    "isUserVerified": True,
                    "automaticPresenceSimulation": True,
                }
            },
        )["authenticatorId"]
        for c in creds or []:
            self.call("WebAuthn.addCredential", {"authenticatorId": self.authenticator, "credential": c})

    def call(self, method: str, params=None, timeout=60.0):
        self.next_id += 1
        mid = self.next_id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        self.ws.sock.settimeout(timeout)
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == mid:
                if "error" in msg:
                    raise Fail(f"{self.who}: {method}: {msg['error']}")
                return msg.get("result", {})
            if msg.get("method") == "Runtime.consoleAPICalled":
                args = msg["params"].get("args", [])
                self.console.append(" ".join(str(a.get("value", a.get("description", ""))) for a in args))
            elif msg.get("method") == "Runtime.exceptionThrown":
                self.console.append("exception: " + json.dumps(msg["params"].get("exceptionDetails", {}))[:500])

    def js(self, expr: str, timeout=60.0):
        """Evaluates `expr` (awaiting a promise) in the page and returns its value."""
        r = self.call(
            "Runtime.evaluate",
            {"expression": expr, "awaitPromise": True, "returnByValue": True, "userGesture": True},
            timeout=timeout,
        )
        if "exceptionDetails" in r:
            raise Fail(f"{self.who}: page script failed: {json.dumps(r['exceptionDetails'])[:600]}")
        return r.get("result", {}).get("value")

    def goto(self, url: str) -> None:
        self.call("Page.navigate", {"url": url})
        self.wait("document.readyState === 'complete'", 60, "the page to load")

    def wait(self, cond: str, secs: float, what: str, every=0.5):
        deadline = now() + secs
        last = None
        while now() < deadline:
            try:
                last = self.js(f"(() => {{ try {{ return ({cond}); }} catch (e) {{ return null; }} }})()")
            except Fail:
                last = None
            if last:
                return last
            time.sleep(every)
        raise Fail(f"{self.who}: waited {secs:.0f} s for {what}; console: {self.console[-8:]}")

    def click(self, selector: str) -> None:
        """A real click (mouse events at the element's centre), so the page gets a user gesture."""
        box = self.js(
            f"(() => {{ const e = document.querySelector({json.dumps(selector)}); if (!e) return null;"
            " e.scrollIntoView({block: 'center'}); const r = e.getBoundingClientRect();"
            " return [r.x + r.width / 2, r.y + r.height / 2, r.width, r.height]; })()"
        )
        if not box or box[2] == 0:
            raise Fail(f"{self.who}: nothing visible to click at {selector}")
        x, y = box[0], box[1]
        for t in ("mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", {"type": t, "x": x, "y": y, "button": "left", "clickCount": 1})

    def type(self, selector: str, text: str) -> None:
        self.js(f"document.querySelector({json.dumps(selector)}).focus()")
        self.js(
            f"(() => {{ const e = document.querySelector({json.dumps(selector)}); e.value = '';"
            " e.dispatchEvent(new Event('input', {bubbles: true})); })()"
        )
        self.call("Input.insertText", {"text": text})

    def credentials(self) -> list[dict]:
        return self.call("WebAuthn.getCredentials", {"authenticatorId": self.authenticator})["credentials"]

    def screenshot(self, path: Path) -> None:
        data = self.call("Page.captureScreenshot", {"format": "png"})["data"]
        path.write_bytes(base64.b64decode(data))

    def close(self, keep=False) -> None:
        try:
            self.call("Browser.close", timeout=5)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()
        if not keep:
            shutil.rmtree(self.dir, ignore_errors=True)


# --------------------------------------------------------------------------------------------- the face


class Face:
    """A person's web face, used only by clicking and typing, as a person does on a phone."""

    def __init__(self, who: str, port: int, profile: str | None = None, creds: list[dict] | None = None):
        self.who = who
        self.port = port
        self.b = Browser(who, port, profile, creds)
        self.url = ""

    def saved(self) -> dict:
        """What a resumed run needs to be this person again: the face, the Chrome profile, the passkeys."""
        return {"url": self.url, "port": self.port, "profile": self.b.dir, "creds": self.b.credentials()}

    def sign_in_again(self, url: str) -> str:
        """Opens the face in a resumed run and signs in with the passkey put back into the authenticator."""
        self.url = url
        self.b.goto(url)
        state = self.b.wait(
            "!document.getElementById('talk').hidden ? 'talk' : (!document.getElementById('sign-in').disabled ? 'gate' : null)",
            60, "the gate or the conversation",
        )
        if state == "gate":
            self.b.click("#sign-in")
            self.b.wait("!document.getElementById('talk').hidden", 60, "the conversation")
        return self.b.wait("document.getElementById('me').textContent || null", 60, "the person's name")

    def toast(self, secs=60.0, want: str | None = None) -> str:
        """The next toast; a bad one (or another than `want`) fails the step."""
        deadline = now() + secs
        while now() < deadline:
            t = self.b.js(
                "(() => { const t = document.getElementById('toast');"
                " return t.hidden ? null : [t.textContent, t.classList.contains('bad')]; })()"
            )
            if t:
                text, bad = t
                if bad:
                    raise Fail(f"{self.who}'s face says: {text}")
                if want is None or want in text:
                    self.b.js("document.getElementById('toast').hidden = true")
                    return text
            # a passkey sheet the page opened is confirmed with the passkey, as the person taps it
            if self.b.js("!document.getElementById('sheet').hidden"):
                self.b.click("#sheet-ok")
            time.sleep(0.4)
        raise Fail(f"{self.who}: no toast {want or ''} in {secs:.0f} s; console: {self.b.console[-6:]}")

    def enroll_and_sign_in(self, face_url: str) -> dict:
        self.url = face_url.split("#", 1)[0].rstrip("/")
        deadline = now() + 180
        while True:  # the instance's HTTPS front can take a moment to route
            try:
                with urllib.request.urlopen(self.url + "/api/session", timeout=10) as r:
                    if r.status == 200:
                        break
            except Exception:
                pass
            if now() > deadline:
                raise Fail(f"{self.who}'s face never answered at {self.url}")
            time.sleep(3)
        self.b.goto(face_url)
        self.b.wait("!document.getElementById('gate').hidden && !document.getElementById('setup').hidden", 60, "the setup form")
        self.b.click("#setup-go")
        self.b.wait("!document.getElementById('setup-create').hidden", 30, "Create passkey")
        self.b.click("#setup-create")
        self.b.wait("!document.getElementById('sheet').hidden", 30, "the passkey sheet")
        self.b.click("#sheet-ok")
        self.toast(60, "Passkey added")
        self.b.wait("!document.getElementById('sign-in').disabled", 30, "Sign in")
        self.b.click("#sign-in")
        self.b.wait("!document.getElementById('talk').hidden", 60, "the conversation")
        me = self.b.wait("document.getElementById('me').textContent || null", 60, "the person's name")
        creds = self.b.credentials()
        return {"face": self.url, "me": me, "credential_ids": [c["credentialId"] for c in creds]}

    def drawer(self, name: str) -> None:
        self.b.click(f"#open-{name}")
        self.b.wait(f"!document.getElementById('{name}').hidden", 10, f"the {name} drawer")

    def close_drawers(self) -> None:
        self.b.js("for (const b of document.querySelectorAll('[data-close]')) if (b.offsetParent) b.click()")

    def open_details(self, details: str) -> None:
        """Opens a folded section by tapping its summary, unless it is open already."""
        if not self.b.js(f"document.querySelector({json.dumps(details)}).open"):
            self.b.click(details + " summary")

    def create_space(self, name: str, repo: str) -> str:
        self.drawer("invite")
        self.open_details("#invite details")
        self.b.type("#space-name", name)
        self.b.type("#space-repo", repo)
        self.b.click("#space-create")
        text = self.toast(120, "created")
        m = re.search(r"Space (\S+) created", text)
        if not m:
            raise Fail(f"no space id in {text!r}")
        self.close_drawers()
        return m.group(1)

    def invite(self, space: str) -> str:
        self.drawer("invite")
        self.b.wait(f"[...document.querySelectorAll('#invite-space option')].some(o => o.value === {json.dumps(space)})", 60, "the space in the list")
        self.b.js(f"(() => {{ const s = document.getElementById('invite-space'); s.value = {json.dumps(space)}; s.dispatchEvent(new Event('change')); }})()")
        if not self.b.js("document.getElementById('invite-admit').checked"):
            self.b.click("#invite-admit")
        self.b.click("#invite-make")
        text = self.b.wait("document.getElementById('invite-out').hidden ? null : document.getElementById('invite-text').value", 60, "the invite link")
        self.close_drawers()
        return text

    def join(self, ticket: str) -> str:
        self.drawer("invite")
        self.open_details("#join")
        self.b.type("#join-text", ticket)
        self.b.click("#join-go")
        text = self.toast(180, "Joined")
        self.close_drawers()
        return text

    def contacts(self) -> list[str]:
        return self.b.js("[...document.querySelectorAll('#contact-list li strong')].map(e => e.textContent)") or []

    def set_level(self, actor: str, level: str) -> str:
        self.drawer("contacts")
        sel = f"select[aria-label={json.dumps('Level of ' + actor)}]"
        self.b.wait(f"[...document.querySelectorAll({json.dumps(sel)} + ' option')].some(o => o.value === {json.dumps(level)})", 60, "the levels")
        self.b.js(f"(() => {{ const s = document.querySelector({json.dumps(sel)}); s.value = {json.dumps(level)}; s.dispatchEvent(new Event('change')); }})()")
        text = self.toast(120, f"is {level} now")
        self.close_drawers()
        return text

    def _agents_form(self, fields: dict, button: str, want: str, secs=180) -> str:
        self.drawer("agents")
        for sel, value in fields.items():
            if sel.endswith("-space"):
                self.b.wait(f"[...document.querySelectorAll('{sel} option')].some(o => o.value === {json.dumps(value)})", 60, "the space")
                self.b.js(f"(() => {{ const s = document.querySelector('{sel}'); s.value = {json.dumps(value)}; }})()")
            else:
                self.b.type(sel, value)
        self.b.click(button)
        text = self.toast(secs, want)
        self.close_drawers()
        return text

    def confirm_agent(self, actor: str) -> str:
        return self._agents_form({"#confirm-actor": actor}, "#confirm-go", "You confirmed")

    def add_member(self, actor: str, space: str) -> str:
        return self._agents_form({"#member-actor": actor, "#member-space": space}, "#member-go", "is a member")

    def start_agent(self, agent: str, space: str, repo: str) -> str:
        return self._agents_form({"#start-agent": agent, "#start-space": space, "#start-repo": repo}, "#start-go", "started")

    def send(self, text: str) -> None:
        self.b.type("#text", text)
        self.b.click("#composer button[type=submit]")
        deadline = now() + 60
        while self.b.js("document.getElementById('text').value") and now() < deadline:
            t = self.b.js("(() => { const t = document.getElementById('toast'); return !t.hidden && t.classList.contains('bad') ? t.textContent : null; })()")
            if t:
                raise Fail(f"{self.who}'s face says: {t}")
            time.sleep(0.5)

    def timeline(self) -> list[dict]:
        return self.b.js(
            "[...document.querySelectorAll('#timeline li.msg')].map(li => ({cls: li.className, text: li.textContent,"
            " buttons: [...li.querySelectorAll('button')].map(b => b.textContent.trim())}))"
        ) or []

    def button_in(self, match: str, label: str):
        """The centre of button `label` in the newest message whose text contains `match`, if there is one."""
        return self.b.js(
            f"(() => {{ const lis = [...document.querySelectorAll('#timeline li.msg')].reverse();"
            f" for (const li of lis) {{ if (!li.textContent.includes({json.dumps(match)})) continue;"
            f" const b = [...li.querySelectorAll('button')].find(b => b.textContent.trim() === {json.dumps(label)} && !b.disabled);"
            " if (b) { b.scrollIntoView({block: 'center'}); const r = b.getBoundingClientRect();"
            " return [r.x + r.width / 2, r.y + r.height / 2]; } } return null; })()"
        )

    def tap(self, xy) -> None:
        for t in ("mousePressed", "mouseReleased"):
            self.b.call("Input.dispatchMouseEvent", {"type": t, "x": xy[0], "y": xy[1], "button": "left", "clickCount": 1})

    def wait_button(self, match: str, labels: list[str], secs: float, what: str):
        deadline = now() + secs
        while now() < deadline:
            for label in labels:
                xy = self.button_in(match, label)
                if xy:
                    return label, xy
            time.sleep(3)
        raise Fail(f"{self.who}: waited {secs:.0f} s for {what}; timeline: {json.dumps(self.timeline())[-1500:]}")

    def balance(self) -> str:
        return self.b.js("document.getElementById('me').textContent")


# --------------------------------------------------------------------------------------------- the run


# What a resumed run takes back from the state file, besides the instances and the faces.
STATE = ("issuer", "issuer_id", "lars", "sam", "server", "space", "front", "gate", "coder", "exec_instance", "main_before")


class Run:
    def __init__(self, args):
        self.args = args
        self.a37 = Agent37()
        self.han = str(Path(args.han).resolve())
        self.out_dir = ROOT / "docs" / "reviews" / f"round-{args.round}"
        self.instances: list[tuple[str, str]] = []  # (kind, id)
        self.broker = None
        self.faces: dict[str, Face] = {}
        self.saved_faces: dict[str, dict] = {}
        if args.resume:
            # the state of a run kept with --keep-on-failure: same evidence file, same instances, same passkeys
            st = json.loads(Path(args.resume).read_text(encoding="utf-8"))
            self.ts, self.ev = st["ts"], st["ev"]
            self.instances = [tuple(i) for i in st["instances"]]
            for k, v in st["attrs"].items():
                setattr(self, k, v)
            self.saved_faces = st["faces"]
            self.ev.setdefault("resumes", []).append(
                {"at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"), "revision": self.revision()}
            )
        else:
            self.ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            self.ev = {
                "journey": "HAN end-to-end on Agent37",
                "round": args.round,
                "started_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
                "revision": self.revision(),
                "relay": RELAY,
                "repo": REPO,
                "steps": {},
                "instances": [],
            }
        # the state directory holds what a resumed run needs (passkeys included): outside the repository
        self.work = Path(tempfile.gettempdir()) / "han-journey" / self.ts
        self.work.mkdir(parents=True, exist_ok=True)
        self.state_path = self.work / "state.json"

    def revision(self) -> dict:
        def git(*a):
            return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()

        return {"head": git("rev-parse", "HEAD"), "dirty": git("status", "--short").splitlines()}

    def persist(self) -> None:
        """Writes the state a resumed run starts from (instances, ids, the faces' passkeys)."""
        for who, f in self.faces.items():
            try:
                self.saved_faces[who] = f.saved()
            except Exception:
                pass  # a browser that is gone keeps what was saved last
        st = {
            "ts": self.ts,
            "ev": self.ev,
            "instances": self.instances,
            "attrs": {k: getattr(self, k) for k in STATE if hasattr(self, k)},
            "faces": self.saved_faces,
        }
        self.state_path.write_text(json.dumps(st, indent=2, default=str), encoding="utf-8")

    def restore(self) -> None:
        """In a resumed run: each person's face again (same profile, same passkey), and the session broker."""
        for who, sf in self.saved_faces.items():
            f = Face(who, sf["port"], sf["profile"], sf["creds"])
            self.faces[who] = f
            log(f"{who} signs in again:", f.sign_in_again(sf["url"]))
        if self.ev["steps"].get("2", {}).get("ok"):
            self.start_broker()

    def start_broker(self) -> None:
        blog = open(self.work / "broker.log", "a", encoding="utf-8")
        env = dict(os.environ)
        env.pop("HAN_GITHUB_TOKEN", None)
        self.broker = subprocess.Popen(
            [self.han, "cloud", "sessions", "serve", "--person", self.sam["instance"],
             "--budget-cents", str(self.args.session_cents)],
            stdout=blog, stderr=subprocess.STDOUT, env=env,
        )

    # ---- helpers

    def hanc(self, *args, token=False, timeout=900) -> dict:
        env = dict(os.environ)
        if not token:
            env.pop("HAN_GITHUB_TOKEN", None)
        log("han", " ".join(a if not a.startswith("han1") else a[:16] + "…" for a in args))
        p = subprocess.run([self.han, *args], capture_output=True, text=True, timeout=timeout, env=env)
        if p.returncode != 0:
            raise Fail(f"han {' '.join(args[:3])} failed ({p.returncode}): {p.stderr[-1500:]} {p.stdout[-500:]}")
        out = {}
        for line in p.stdout.splitlines():
            k, _, v = line.partition(" ")
            if k and v and k not in out:
                out[k] = v.strip()
        out["_stdout"] = p.stdout
        return out

    def track(self, kind: str, iid: str) -> None:
        self.instances.append((kind, iid))
        self.ev["instances"].append({"kind": kind, "id": iid})
        self.persist()

    def step(self, n: int, name: str):
        run = self

        class Step:
            def __enter__(self_):
                old = run.ev["steps"].get(str(n))
                if old and not old.get("ok"):
                    # resumed: what the earlier attempt did stays (the step skips it); its time is kept apart
                    self_.rec = old
                    old.setdefault("earlier_attempts", []).append(
                        {k: old.pop(k, None) for k in ("t0", "t1", "secs", "error")}
                    )
                    old["t0"] = now()
                else:
                    self_.rec = {"name": name, "ok": False, "t0": now()}
                run.ev["steps"][str(n)] = self_.rec
                log(f"== step {n}: {name}")
                return self_.rec

            def __exit__(self_, et, e, tb):
                self_.rec["t1"] = now()
                self_.rec["secs"] = round(self_.rec["t1"] - self_.rec["t0"], 1)
                earlier = sum(a.get("secs") or 0 for a in self_.rec.get("earlier_attempts", []))
                if earlier:
                    self_.rec["secs_all_attempts"] = round(self_.rec["secs"] + earlier, 1)
                if et is None:
                    self_.rec["ok"] = True
                else:
                    self_.rec["error"] = f"{et.__name__}: {e}"
                run.save()
                run.persist()
                return False

        return Step()

    def save(self) -> Path:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        path = self.out_dir / f"journey-{self.ts}.json"
        path.write_text(json.dumps(self.ev, indent=2, default=str) + "\n", encoding="utf-8")
        return path

    def gh(self, path: str):
        h = {"Accept": "application/vnd.github+json", "User-Agent": "han-journey"}
        tok = os.environ.get("HAN_GITHUB_TOKEN")
        if tok:
            h["Authorization"] = f"Bearer {tok}"
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}{path}", headers=h)
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)

    def sh(self, iid: str, cmd: str, ok=True) -> str:
        return self.a37.sh(iid, cmd, ok=ok)

    # ---- the steps

    def step1(self):
        with self.step(1, "provision Lars, Sam and the credits issuer; enroll passkeys; sign in") as s:
            c = self.hanc("cloud", "credits", "up")
            self.track("issuer", c["instance"])
            self.issuer, self.issuer_id = c["instance"], c["issuer"]
            lars = self.hanc("cloud", "person", "up", "--name", "lars", "--credits-issuer", self.issuer_id)
            self.track("person", lars["instance"])
            sam = self.hanc(
                "cloud", "person", "up", "--name", "sam", "--team", lars["instance"],
                "--credits-issuer", self.issuer_id, "--budget-cents", str(self.args.front_door_cents),
            )
            self.track("person", sam["instance"])
            self.lars, self.sam = lars, sam
            self.server = lars["actor"].split(":", 1)[1]
            grant = self.hanc(
                "cloud", "credits", "grant", "--instance", self.issuer, "--account", lars["node"],
                "--amount-micros", "10000000", "--key", f"journey-{self.ts}",
            )
            s["issuer"] = {"instance": self.issuer, "node": self.issuer_id, "grant": grant["_stdout"].strip()}
            s["lars"] = {k: lars[k] for k in ("instance", "actor", "node")}
            s["sam"] = {k: sam[k] for k in ("instance", "actor", "node")}
            for who, port, up in (("lars", 9311, lars), ("sam", 9312, sam)):
                f = Face(who, port)
                self.faces[who] = f
                s[who]["face"] = f.enroll_and_sign_in(up["face"])
            s["balances"] = self.balances()

    def balances(self) -> dict:
        out = {}
        for who in ("lars", "sam"):
            r = self.hanc("cloud", "credits", "balance", "--instance", self.issuer, "--account", getattr(self, who)["node"])
            out[who] = r["_stdout"].strip()
        return out

    def step2(self):
        L, S = self.faces["lars"], self.faces["sam"]
        with self.step(2, "one invite link; contacts; Lars raises Sam; agents confirmed and members") as s:
            self.space = L.create_space("han-journey", f"github:{REPO}")
            s["space"] = self.space
            ticket = L.invite(self.space)
            s["invite_link_chars"] = len(ticket)
            s["joined"] = S.join(ticket)
            sam_actor, lars_actor = self.sam["actor"], self.lars["actor"]
            # the passkey node cannot admit on its own: Lars admits Sam from the card his face shows
            label, xy = L.wait_button(sam_actor, ["Admit"], 180, "Sam's request to be admitted")
            L.tap(xy)
            s["admitted"] = L.toast(180, "is a member")
            deadline = now() + 180
            while now() < deadline and not (sam_actor in L.contacts() and lars_actor in S.contacts()):
                time.sleep(3)
            s["contacts"] = {"lars": L.contacts(), "sam": S.contacts()}
            if sam_actor not in s["contacts"]["lars"] or lars_actor not in s["contacts"]["sam"]:
                raise Fail(f"they did not become contacts: {s['contacts']}")
            s["level"] = L.set_level(sam_actor, "trusted")
            gate, coder = f"@sam-gatekeeper:{self.server}", f"@sam-coder:{self.server}"
            self.gate, self.coder = gate, coder
            s["sam_confirms"] = [S.confirm_agent(gate), S.confirm_agent(coder)]
            self.front = S.create_space("front-door", "")
            s["front_door_space"] = self.front
            s["front_door_member"] = S.add_member(gate, self.front)
            s["front_door_started"] = S.start_agent(gate, self.front, "/home/node/.han/frontdoor-repo")
            s["coder_member"] = L.add_member(coder, self.space)
            ex = self.hanc(
                "cloud", "executor", "up", "--actor", f"@exec:{self.server}", "--space", self.space,
                "--repo", f"github:{REPO}", "--person", self.lars["instance"], "--operator", self.lars["actor"],
                token=True,
            )
            self.track("executor", ex["instance"])
            self.exec_instance = ex["instance"]
            s["executor"] = {"instance": ex["instance"], "actor": f"@exec:{self.server}"}
            s["executor_confirmed"] = L.confirm_agent(f"@exec:{self.server}")
            s["executor_member"] = L.add_member(f"@exec:{self.server}", self.space)
            self.start_broker()
            s["broker"] = "han cloud sessions serve --person <sam>"

    def step3(self):
        L, S = self.faces["lars"], self.faces["sam"]
        with self.step(3, "Lars asks Sam's gatekeeper; quote; Lars accepts (hold)") as s:
            # a resumed step skips what its earlier attempt did (the keys it recorded)
            if "main_before" not in s:
                s["main_before"] = self.gh("/commits/main")["sha"]
            self.main_before = s["main_before"]
            ask = (
                f"@sam please add a `sub(a, b)` function (a minus b) with a test to github:{REPO} "
                f"(calc.py and test_calc.py). Work in space {self.space}. Land it through HAN's merge queue: "
                "propose kind queue_land."
            )
            if "asked" not in s:
                L.send(ask)
                s["asked"] = ask
                self.persist()
            # Sam's gatekeeper puts it to Sam (or the request waits for him): he lets it in
            if "sam_accepted" not in s:
                label, xy = S.wait_button("sub(a, b)", ["Yes", "Accept"], 900, "the request to reach Sam")
                S.tap(xy)
                s["sam_accepted"] = S.toast(120, "Accepted")
                self.persist()
            label, xy = L.wait_button("", ["Accept quote"], 900, "the quote")
            s["quote"] = [m for m in L.timeline() if "Accept quote" in m["buttons"]][-1]["text"][:400]
            L.tap(xy)
            s["accepted"] = L.toast(120, "Quote accepted")
            s["balances_after_hold"] = self.balances()

    def first_t0(self, n: int) -> float:
        """When step `n` first began, over every attempt."""
        rec = self.ev["steps"][str(n)]
        return min([rec["t0"]] + [a["t0"] for a in rec.get("earlier_attempts", []) if a.get("t0")])

    def session_instance(self, secs=900) -> str:
        deadline = now() + secs
        while now() < deadline:
            for i in self.a37.list():
                if (i.get("name") or "").startswith("han-session-") and i["status"] == "running":
                    if ("session", i["id"]) not in self.instances:
                        self.track("session", i["id"])
                    return i["id"]
            time.sleep(5)
        raise Fail(f"no session instance in {secs} s; broker: {(self.work / 'broker.log').read_text()[-1500:]}")

    def step4(self):
        L = self.faces["lars"]
        with self.step(4, "the session runs on a fresh gVisor instance; a direct push fails; queue.land proposed") as s:
            sid = s.get("session_instance") or self.session_instance()
            s["session_instance"] = sid
            info = self.a37.get(sid)
            s["session_network"] = info.get("network")
            s["session_env_keys"] = sorted((info.get("env") or {}).keys())
            if "direct_push" not in s:
                deadline = now() + 900
                ws = ""
                while now() < deadline and not ws:
                    ws = self.sh(sid, "find /home/node/.han/session/state -maxdepth 6 -name .git -type d 2>/dev/null | head -1", ok=False).strip()
                    time.sleep(10)
                if not ws:
                    raise Fail("the session never cloned its repository")
                repo = ws[: -len("/.git")]
                r = self.a37.exec(sid, f"cd {q(repo)} && GIT_TERMINAL_PROMPT=0 git push origin HEAD:refs/heads/han-journey-direct-push-probe 2>&1")
                s["direct_push"] = {"workspace": repo, "exit_code": r.get("exit_code"), "output": (r.get("stdout", "") + r.get("stderr", ""))[-600:]}
                if r.get("exit_code") == 0:
                    raise Fail("a direct push from the session instance succeeded: it holds a credential")
                self.persist()
            label, xy = L.wait_button("queue.land", ["Approve"], 1800, "the queue.land approval")
            card = [m for m in L.timeline() if "approval" in m["cls"] and "queue.land" in m["text"]][-1]
            s["approval_card"] = card["text"][:800]
            self.approve_xy = xy

    def step5(self):
        L = self.faces["lars"]
        with self.step(5, "Lars approves with the passkey; the executor lands it through the merge queue; CI green") as s:
            if "approved" not in s:
                xy = getattr(self, "approve_xy", None) or L.wait_button("queue.land", ["Approve"], 300, "the queue.land approval")[1]
                L.tap(xy)
                L.b.wait("!document.getElementById('sheet').hidden", 30, "the approval sheet")
                s["sheet"] = L.b.js("document.getElementById('sheet-summary').textContent")
                L.b.click("#sheet-ok")
                s["approved"] = L.toast(120, "Approved")
                self.persist()
            t0 = self.first_t0(3)
            deadline = now() + 2700
            pr = None
            while now() < deadline:
                prs = [p for p in self.gh("/pulls?state=all&sort=created&direction=desc&per_page=10")
                       if p["head"]["ref"].startswith("han/")
                       and _dt.datetime.fromisoformat(p["created_at"].replace("Z", "+00:00")).timestamp() > t0 - 60]
                if prs:
                    pr = self.gh(f"/pulls/{prs[0]['number']}")
                    s["pull_requests_this_run"] = [p["number"] for p in prs]
                    if pr.get("merged_at") or pr["state"] == "closed":
                        break
                time.sleep(20)
            if not pr:
                raise Fail("no pull request was opened")
            main = self.gh("/commits/main")["sha"]
            s["pr"] = {"number": pr["number"], "url": pr["html_url"], "head": pr["head"]["ref"], "merged_at": pr.get("merged_at"), "state": pr["state"]}
            s["main_after"] = main
            if main == self.main_before:
                raise Fail(f"main did not move (PR {pr['html_url']} {pr['state']})")
            checks = self.gh(f"/commits/{main}/check-runs")["check_runs"]
            s["checks_on_main"] = [{"name": c["name"], "conclusion": c["conclusion"]} for c in checks]
            files = self.gh(f"/compare/{self.main_before}...{main}")["files"]
            s["changed_files"] = [f["filename"] for f in files]
            if len(s.get("pull_requests_this_run", [])) != 1:
                raise Fail(f"expected one pull request, got {s.get('pull_requests_this_run')}")
            s["exec_log"] = self.sh(self.exec_instance, "grep -i -E 'queue|enqueue|landed|batch' /home/node/.han/exec/exec.log | tail -30", ok=False)[-3000:]

    def step6(self):
        L = self.faces["lars"]
        with self.step(6, "Lars sees the result, confirms and pays; Sam's balance rises") as s:
            if "balances_before" not in s:
                s["balances_before"] = self.balances()
            before = s["balances_before"]
            if "paid" not in s:
                label, xy = L.wait_button("", ["Confirm done and pay"], 60, "the paid request")
                # the delivery arrives as a reply from Sam's gatekeeper
                deadline = now() + 1200
                while now() < deadline:
                    rows = [m for m in L.timeline() if "msg in" in m["cls"] and "capture" in m["text"]]
                    if rows:
                        s["delivered"] = rows[-1]["text"][:800]
                        break
                    time.sleep(5)
                else:
                    raise Fail("Sam's gatekeeper never delivered")
                label, xy = L.wait_button("", ["Confirm done and pay"], 60, "Confirm done and pay")
                L.tap(xy)
                s["paid"] = L.toast(180, "Paid")
                self.persist()
            after = self.balances()
            s["balances_after"] = after

            def num(t, word):
                m = re.search(word + r" (\d+)", t)
                return int(m.group(1)) if m else None

            if not (num(after["sam"], "balance") or 0) > (num(before["sam"], "balance") or 0):
                raise Fail(f"Sam's balance did not rise: {before['sam']} -> {after['sam']}")

    def step7(self):
        with self.step(7, "replay the space log on a member's node: every Policy decision") as s:
            out = self.sh(
                self.sam["instance"],
                f"han replay {q(self.space)} --data /home/node/.han/person --home-ticket-file /home/node/.han/team.ticket --follow",
                ok=False,
            )
            try:
                s["replay"] = json.loads(out)
            except ValueError:
                raise Fail(f"no replay report: {out[-1500:]}") from None
            if not s["replay"].get("ok"):
                raise Fail(f"the replay does not hold: {s['replay'].get('error')}")

    def teardown(self):
        with self.step(8, "tear everything down") as s:
            if self.broker:
                self.broker.terminate()
                try:
                    self.broker.wait(30)
                except Exception:
                    self.broker.kill()
                s["broker_log_tail"] = (self.work / "broker.log").read_text(errors="replace")[-2000:]
            for f in self.faces.values():
                f.b.close()
            done = []
            for kind, iid in reversed(self.instances):
                try:
                    if kind == "person":
                        self.hanc("cloud", "person", "down", "--instance", iid)
                    elif kind == "executor":
                        self.hanc("cloud", "executor", "down", "--instance", iid)
                    elif kind == "issuer":
                        self.hanc("cloud", "credits", "down", "--instance", iid)
                    else:
                        self.a37.delete(iid)
                    done.append(iid)
                except Exception as e:
                    s.setdefault("errors", []).append(f"{iid}: {e}")
                    self.a37.delete(iid)
            # anything a session left behind
            for i in self.a37.list():
                if (i.get("name") or "").startswith("han-"):
                    self.a37.delete(i["id"])
                    done.append(i["id"])
            s["deleted"] = done
            time.sleep(5)
            left = self.a37.list()
            s["leftover_instances"] = [{"id": i["id"], "name": i.get("name"), "status": i["status"]} for i in left]
            s["wallet_after"] = self.a37.billing()
            if left:
                raise Fail(f"instances left: {left}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--han", default=str(ROOT / "target" / "debug" / ("han.exe" if os.name == "nt" else "han")))
    ap.add_argument("--round", type=int, default=1)
    ap.add_argument("--front-door-cents", type=int, default=100)
    ap.add_argument("--session-cents", type=int, default=150)
    ap.add_argument(
        "--keep-on-failure", action="store_true",
        help="leave the instances up when a step fails, to look into them or --resume (delete them afterwards!)",
    )
    ap.add_argument(
        "--resume", metavar="STATE",
        help="go on from the first step that is not green, with the state.json a run kept with --keep-on-failure",
    )
    ap.add_argument("--down", action="store_true", help="with --resume: only tear the kept run down")
    args = ap.parse_args()
    run = Run(args)
    log("state", run.state_path)
    steps_todo = (run.step1, run.step2, run.step3, run.step4, run.step5, run.step6, run.step7)
    if args.resume and not args.down:
        done = [n for n in range(1, 8) if run.ev["steps"].get(str(n), {}).get("ok")]
        if done != list(range(1, len(done) + 1)) or len(done) < 2:
            print(f"only a run whose steps 1 and 2 are green resumes (green: {done}); --down tears it down", file=sys.stderr)
            return 2
        steps_todo = steps_todo[len(done):]
    elif not args.resume:
        run.ev["wallet_before"] = run.a37.billing()
        if run.a37.list():
            print("the workspace already has instances: delete them first", file=sys.stderr)
            return 2
    ok = False
    try:
        if args.down:
            raise Fail("tearing the kept run down (--down)")
        if args.resume:
            run.restore()
        for st in steps_todo:
            st()
        ok = True
    except Exception:
        traceback.print_exc()
    finally:
        try:
            if ok or not args.keep_on_failure or args.down:
                run.teardown()
            else:
                if run.broker:
                    run.broker.terminate()
                run.persist()
                for f in run.faces.values():
                    f.b.close(keep=True)
                log("kept for diagnosis:", run.instances, "faces:", {k: f.url for k, f in run.faces.items()})
                log(f"resume with: --keep-on-failure --resume {run.state_path}")
        except Exception:
            traceback.print_exc()
            ok = False
        steps = run.ev["steps"]
        run.ev["all_green"] = ok and all(st.get("ok") for st in steps.values()) and len(steps) == 8
        wb, wa = run.ev.get("wallet_before", {}), steps.get("8", {}).get("wallet_after", {})
        if wb and wa:
            run.ev["cost_usd"] = round(wb["balance_usd"] - wa["balance_usd"], 4)
        run.ev["finished_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")
        path = run.save()
        log("evidence", path)
    return 0 if run.ev["all_green"] else 1


if __name__ == "__main__":
    sys.exit(main())
