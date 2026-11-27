// HAN web face: the conversation. Every node call goes over the session's WebSocket (/api/ws); the server
// holds the node connection the passkey unlocked. Text from other people and agents is only ever set as text.

import {
  Mirror,
  acceptQuoteCommand,
  actionsFor,
  approvalPlan,
  assertionJson,
  awaitSpace,
  b64uEncode,
  buildTimeline,
  formatDue,
  formatPrice,
  getOptions,
  isNodeID,
  newKeyId,
  p256PointFromSpki,
  parseComposer,
  pickOption,
  qrEncode,
  qrPath,
  senderOf,
  sentActions,
} from "/lib.mjs";

// ---------------------------------------------------------------- DOM

const $ = (id) => document.getElementById(id);

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
  return el;
}

let toastTimer = 0;
function toast(text, bad = false) {
  const t = $("toast");
  t.textContent = text;
  t.classList.toggle("bad", bad);
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), bad ? 8000 : 3000);
}

const problem = (e) => (e && (e.message || e.code)) || String(e);
const fail = (e) => toast(problem(e), true);

// ---------------------------------------------------------------- local memory

const store = {
  get(key, fallback) {
    try {
      return JSON.parse(localStorage.getItem("han." + key)) ?? fallback;
    } catch {
      return fallback;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem("han." + key, JSON.stringify(value));
    } catch {
      // storage full or off: the page works without it
    }
  },
};

const S = {
  me: null,
  talk: new Mirror(),
  contacts: new Mirror(),
  approvals: new Mirror(),
  spaces: new Mirror(),
  levels: [],
  sent: store.get("sent", []),
  seen: store.get("seen", {}),
  creds: store.get("creds", []),
  replyTo: null,
};

function remember(sent) {
  S.sent.push(sent);
  S.sent = S.sent.slice(-500);
  store.set("sent", S.sent);
}

function rememberCred(id) {
  if (!S.creds.includes(id)) {
    S.creds.push(id);
    store.set("creds", S.creds);
  }
}

// ---------------------------------------------------------------- HTTP

async function post(path, body = {}) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    credentials: "same-origin",
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw j.error || { message: `${r.status} ${r.statusText}` };
  return j;
}

// ---------------------------------------------------------------- passkeys

/** Asks the authenticator for an assertion of `request`; must run in a click handler (Safari). */
async function sign(request) {
  const option = pickOption(request, S.creds);
  if (!option) throw { message: "your profile has no passkey for this site" };
  const cred = await navigator.credentials.get({ publicKey: getOptions(request, option) });
  if (!cred) throw { message: "no passkey answered" };
  rememberCred(b64uEncode(cred.rawId));
  return assertionJson(request.pending, option.key_id, cred.response);
}

/** Shows what the passkey confirms; resolves with the assertion when the person taps Confirm. */
function passkeySheet(request, title, detail) {
  return new Promise((resolve, reject) => {
    $("sheet-title").textContent = title;
    $("sheet-summary").textContent = request.summary;
    $("sheet-detail").hidden = !detail;
    $("sheet-detail").textContent = detail || "";
    $("sheet").hidden = false;
    const done = () => {
      $("sheet").hidden = true;
      $("sheet-ok").onclick = null;
      $("sheet-cancel").onclick = null;
    };
    $("sheet-ok").onclick = () => {
      sign(request).then(
        (a) => (done(), resolve(a)),
        (e) => (done(), reject(e)),
      );
    };
    $("sheet-cancel").onclick = () => (done(), reject({ message: "cancelled" }));
  });
}

// ---------------------------------------------------------------- the link to the node

class Link {
  constructor() {
    this.next = 1;
    this.waiting = new Map();
    this.views = new Map();
    this.watches = [];
    this.ws = null;
    this.retry = 1000;
  }

  open() {
    const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/api/ws");
    this.ws = ws;
    ws.onopen = () => {
      this.retry = 1000;
      for (const w of this.watches) w.start();
    };
    ws.onmessage = (e) => this.receive(JSON.parse(e.data));
    ws.onclose = () => this.closed(ws);
  }

  closed(ws) {
    if (this.ws !== ws) return;
    this.ws = null;
    for (const [, p] of this.waiting) p.reject({ code: "unavailable", message: "the connection closed" });
    this.waiting.clear();
    this.views.clear();
    if (this.bye) return;
    // Signed out elsewhere, or the sign-in ran out: back to the gate. Else try again, more slowly each time.
    fetch("/api/session", { credentials: "same-origin" })
      .then((r) => r.json())
      .then((s) => (s.signed_in ? setTimeout(() => this.open(), (this.retry = Math.min(this.retry * 2, 30000))) : showGate(s)))
      .catch(() => setTimeout(() => this.open(), (this.retry = Math.min(this.retry * 2, 30000))));
  }

  receive(m) {
    if (m.bye) {
      this.bye = true;
      toast(m.bye, true);
      showGate();
      return;
    }
    if (m.sub != null) {
      const v = this.views.get(m.sub);
      if (v) v(m.event);
      return;
    }
    const p = this.waiting.get(m.id);
    if (!p) {
      if (m.err) fail(m.err);
      return;
    }
    this.waiting.delete(m.id);
    if (m.err) p.reject(m.err);
    else p.resolve(m.ok);
  }

  request(op, extra) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject({ code: "unavailable", message: "not connected to your node yet" });
    }
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, op, ...extra }));
    });
  }

  call(cmd) {
    return this.request("call", { cmd });
  }

  unlock(passkey) {
    return this.request("unlock", passkey ? { passkey } : {});
  }

  view(query, onEvent) {
    const id = this.next++;
    this.views.set(id, onEvent);
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ id, op: "view", query }));
    return id;
  }

  unview(id) {
    this.views.delete(id);
    if (this.ws && this.ws.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ op: "unview", sub: id }));
  }

  /** Keeps `mirror` in step with `query` for as long as the page lives, across reconnects and resyncs. */
  watch(query, mirror, changed) {
    const w = {
      id: null,
      start: () => {
        if (w.id != null) this.unview(w.id);
        w.id = this.view(query(), (ev) => {
          if (mirror.apply(ev)) return changed();
          if (ev.type === "failed") {
            setTimeout(w.start, 3000);
            return;
          }
          w.start();
        });
      },
    };
    this.watches.push(w);
    if (this.ws && this.ws.readyState === WebSocket.OPEN) w.start();
    return w;
  }
}

const link = new Link();

/** Unlocks the connection with the passkey (the node asks for it again after the unlock window). */
async function unlock() {
  const r = await link.unlock();
  if (r.window_ms) return;
  const a = await passkeySheet(r.passkey, "Confirm it is you", null);
  await link.unlock(a);
}

/**
 * Runs `cmd` as the person: unlocks the connection when the node asks, and answers a passkey request with the
 * passkey after showing what it confirms (`detail`: the plan, for an approval).
 */
async function act(cmd, detail) {
  for (let step = 0; ; step++) {
    try {
      return await link.call(cmd);
    } catch (e) {
      if (step >= 2 || e.code !== "presence_required") throw e;
      if (!e.passkey) {
        await unlock();
        continue;
      }
      const a = await passkeySheet(e.passkey, "Confirm with your passkey", detail);
      return await link.call({ type: "presence_answer", ...a });
    }
  }
}

// ---------------------------------------------------------------- sign-in and enrollment

let login = null;
let loginError = null;
let loginTimer = 0;

/**
 * Fetches what the passkey must sign before the tap; again before the server lets it run out (2 min). A
 * failure (no passkey yet, on a first run) is said only when the person taps Sign in.
 */
async function prepareLogin() {
  login = null;
  loginError = null;
  clearTimeout(loginTimer);
  try {
    login = await post("/api/login");
    loginTimer = setTimeout(() => {
      if (!$("gate").hidden) prepareLogin();
    }, 100000);
  } catch (e) {
    loginError = e;
  } finally {
    $("sign-in").disabled = false;
  }
}

async function signIn() {
  // The request was fetched before the tap, so the authenticator runs in the tap's own handler.
  if (!login) await prepareLogin();
  if (!login) return fail(loginError);
  const { login: token, request } = login;
  login = null;
  try {
    const assertion = await sign(request);
    await post("/api/login/finish", { login: token, assertion });
    clearTimeout(loginTimer);
    showTalk();
  } catch (e) {
    fail(e);
    prepareLogin();
  }
}

let setup = null;

async function setupBegin() {
  try {
    setup = await post("/api/setup", { code: $("setup-code").value.trim() });
    history.replaceState(null, "", location.pathname);
    $("setup-go").hidden = true;
    $("setup-code").disabled = true;
    $("setup-create").hidden = false;
  } catch (e) {
    fail(e);
  }
}

async function setupCreate() {
  try {
    const name = setup.actor || "han";
    const cred = await navigator.credentials.create({
      publicKey: {
        rp: { id: setup.rp_id, name: "HAN" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name, displayName: name },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "preferred", userVerification: "required" },
        attestation: "none",
        timeout: 120000,
      },
    });
    const point = p256PointFromSpki(cred.response.getPublicKey());
    if (!point) throw { message: "this authenticator made a key that is not P-256 (ES256)" };
    const credentialId = b64uEncode(cred.rawId);
    rememberCred(credentialId);
    const { request } = await post("/api/setup/add", {
      setup: setup.setup,
      key_id: newKeyId(crypto.getRandomValues(new Uint8Array(4))),
      public_key: b64uEncode(point),
      credential_id: credentialId,
    });
    const assertion = await passkeySheet(request, "Add this passkey to your profile", null);
    await post("/api/setup/answer", { setup: setup.setup, assertion });
    setup = null;
    $("setup").hidden = true;
    toast("Passkey added. Sign in with it now.");
    prepareLogin();
  } catch (e) {
    fail(e);
  }
}

// ---------------------------------------------------------------- screens

async function showGate(session) {
  const s = session || (await fetch("/api/session", { credentials: "same-origin" }).then((r) => r.json()));
  $("talk").hidden = true;
  $("nav").hidden = true;
  $("gate").hidden = false;
  const code = new URLSearchParams(location.hash.slice(1)).get("setup");
  $("setup").hidden = !s.setup_open;
  if (code) $("setup-code").value = code;
  if (!window.PublicKeyCredential) {
    toast("This browser has no passkeys (WebAuthn).", true);
    return;
  }
  $("sign-in").disabled = true;
  prepareLogin();
}

let started = false;

function showTalk() {
  $("gate").hidden = true;
  $("talk").hidden = false;
  $("nav").hidden = false;
  link.bye = false;
  if (!link.ws) link.open();
  const to = new URLSearchParams(location.hash.slice(1)).get("to");
  if (to && isNodeID(to)) {
    history.replaceState(null, "", location.pathname + location.search);
    stopReply();
    $("text").value = `node:${to} `;
    $("text").focus();
  }
  if (started) return;
  started = true;
  const status = new Mirror();
  link.watch(
    () => ({ type: "node_status" }),
    status,
    () => {
      const s = status.of("node_status")[0];
      if (s && (!S.me || S.me.actor !== s.actor)) {
        S.me = s;
        $("me").textContent = s.actor;
        watchApprovals();
        loadLevels();
        loadBalance();
      }
    },
  );
  link.watch(() => ({ type: "talk", window: { limit: 1000, from_end: true } }), S.talk, render);
  link.watch(() => ({ type: "contacts", window: { limit: 1000 } }), S.contacts, renderContacts);
  link.watch(() => ({ type: "spaces", window: { limit: 1000 } }), S.spaces, renderSpaces);
}

let approvalsWatch = null;

function watchApprovals() {
  if (approvalsWatch) return;
  approvalsWatch = link.watch(
    () => ({ type: "approvals", actor: S.me.actor, window: { limit: 1000 } }),
    S.approvals,
    () => {
      const now = new Date().toISOString();
      let changed = false;
      for (const r of S.approvals.of("approval")) {
        if (!S.seen[r.key]) {
          S.seen[r.key] = now;
          changed = true;
        }
      }
      if (changed) store.set("seen", S.seen);
      render();
    },
  );
}

async function loadLevels() {
  try {
    const r = await link.call({ type: "trust_book_get" });
    S.levels = Object.keys(r.book.levels).sort();
    renderContacts();
  } catch (e) {
    // the book needs the person (an unlock): the levels come when the contacts drawer asks again
    if (e.code !== "presence_required") fail(e);
  }
}

// ---------------------------------------------------------------- the timeline

function who(actorOrNode) {
  if (!actorOrNode) return "?";
  return actorOrNode.startsWith("@") ? actorOrNode : actorOrNode.slice(0, 10) + "…";
}

function when(at) {
  const t = Date.parse(at);
  return Number.isNaN(t) ? "" : new Date(t).toLocaleString([], { dateStyle: "short", timeStyle: "short" });
}

function termsBox(terms) {
  return h(
    "div",
    { class: "terms" },
    h("strong", {}, formatPrice(terms.price_micros, terms.currency)),
    terms.due != null ? h("span", {}, " · due " + formatDue(terms.due)) : null,
    h("p", {}, terms.criteria),
  );
}

function quoted(id) {
  const s = S.sent.find((m) => m.id === id);
  if (s) return h("p", { class: "re" }, "re: " + s.text.slice(0, 80));
  const t = S.talk.of("talk").find((r) => r.id === id);
  return t ? h("p", { class: "re" }, "re: " + t.text.slice(0, 80)) : null;
}

function button(label, onclick, cls) {
  const b = h("button", { type: "button", class: cls }, label);
  b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      await onclick();
    } catch (e) {
      fail(e);
    } finally {
      b.disabled = false;
    }
  });
  return b;
}

function incoming(row) {
  const about = row.state === "ask" && row.in_reply_to ? S.talk.of("talk").find((r) => r.id === row.in_reply_to) : null;
  const acts = actionsFor(row, about).map((a) => {
    switch (a) {
      case "accept":
        return button("Accept", () => act({ type: "talk_accept", id: row.id }).then(() => toast("Accepted")), "primary");
      case "decline":
        return button("Decline", () => act({ type: "talk_decline", id: row.id }).then(() => toast("Declined")));
      case "accept_about":
        return button("Yes", () => act({ type: "talk_accept", id: about.id }).then(() => toast("Accepted")), "primary");
      case "decline_about":
        return button("No", () => act({ type: "talk_decline", id: about.id }).then(() => toast("Declined")));
      case "accept_quote":
        return button(
          "Accept quote",
          async () => {
            const cmd = acceptQuoteCommand(row, S.sent);
            const r = await act(cmd);
            remember({ ...cmd, id: r.id, held: r.held, hold: r.hold, at: new Date().toISOString() });
            render();
            loadBalance();
            toast(r.hold ? "Quote accepted: the price is held from your credits" : "Quote accepted");
          },
          "primary",
        );
      default:
        return button("Reply", () => startReply(row), "quiet");
    }
  });
  const badge = row.state === "reply" && row.terms ? "quote" : row.state === "ask" ? "question" : row.state;
  return h(
    "li",
    { class: `msg in ${row.state}` },
    h(
      "div",
      { class: "meta" },
      h("span", { class: "from" }, row.state === "ask" ? "your gatekeeper" : who(senderOf(row))),
      row.to ? h("span", {}, " → " + row.to) : null,
      h("span", { class: "badge" }, badge),
      row.started ? h("span", { class: "badge" }, "started") : null,
      h("time", {}, when(row.at)),
    ),
    row.in_reply_to ? quoted(row.in_reply_to) : null,
    h("p", { class: "text" }, row.text),
    row.terms ? termsBox(row.terms) : null,
    acts.length ? h("div", { class: "actions" }, acts) : null,
  );
}

/** Marks the hold of an own message closed (paid or released), so the card stops offering it. */
function holdClosed(msg, how) {
  msg.hold_closed = how;
  store.set("sent", S.sent);
  render();
  loadBalance();
}

function outgoing(msg) {
  const acts = sentActions(msg).map((a) =>
    a === "capture"
      ? button(
          "Confirm done and pay",
          async () => {
            const r = await act({ type: "pay_capture", hold_id: msg.hold });
            holdClosed(msg, "paid");
            toast(`Paid ${formatPrice(r.receipt.amount_micros, r.receipt.currency)}`);
          },
          "primary",
        )
      : button("Release hold", async () => {
          await act({ type: "pay_release", hold_id: msg.hold });
          holdClosed(msg, "released");
          toast("The hold was released");
        }),
  );
  return h(
    "li",
    { class: "msg out" },
    h(
      "div",
      { class: "meta" },
      h("span", {}, "to " + who(msg.to) + (msg.agent ? "/" + msg.agent : "")),
      msg.held ? h("span", { class: "badge" }, "waiting for them") : null,
      msg.hold_closed ? h("span", { class: "badge" }, msg.hold_closed) : msg.hold ? h("span", { class: "badge" }, "credits held") : null,
      h("time", {}, when(msg.at)),
    ),
    msg.reply_to || msg.in_reply_to ? quoted(msg.reply_to || msg.in_reply_to) : null,
    h("p", { class: "text" }, msg.text),
    msg.terms ? termsBox(msg.terms) : null,
    acts.length ? h("div", { class: "actions" }, acts) : null,
  );
}

/** The person's credits, beside their name; nothing when the node has no payment rail. */
async function loadBalance() {
  try {
    const r = await link.call({ type: "pay_balance" });
    const b = r.balance;
    $("me").textContent = `${S.me.actor} · ${formatPrice(b.available_micros, b.currency)}`;
  } catch {
    $("me").textContent = S.me ? S.me.actor : "";
  }
}

function approval(row) {
  const plan = approvalPlan(row);
  const fields = row.summary.map(([k, v]) => h("li", {}, h("span", { class: "k" }, k + ": "), v));
  const canSign = row.can_approve && plan !== null;
  return h(
    "li",
    { class: "msg approval" },
    h("div", { class: "meta" }, h("span", { class: "from" }, who(row.proposer)), h("span", { class: "badge" }, "approval")),
    h("p", { class: "text" }, `wants to ${row.action}` + (row.target ? ` on ${row.target}` : "")),
    fields.length ? h("ul", { class: "fields" }, fields) : null,
    row.agent_text.map((t) => h("blockquote", {}, `${t.author}: ${t.text}`)),
    plan ? h("details", {}, h("summary", {}, "Plan"), h("pre", {}, plan)) : h("p", { class: "warn" }, "The plan is not verified: it cannot be approved here."),
    h("p", { class: "why" }, row.why_gated + (row.approvals.length ? ` · approved by ${row.approvals.join(", ")}` : "")),
    canSign
      ? h(
          "div",
          { class: "actions" },
          button(
            "Approve",
            async () => {
              await act({ type: "effect_approve", space: row.space, proposal: row.proposal }, plan);
              toast("Approved");
            },
            "primary",
          ),
        )
      : null,
  );
}

/**
 * Someone who joined a space of the person's by an invite and waits to be admitted: the node admits on its own
 * only where it may sign a membership without the person; where the passkey is required, the person admits here.
 */
function admission(row) {
  const who = row.kind === "human" ? "a person" : row.operator_confirmed ? `an ${row.kind} confirmed by ${row.operator}` : `an ${row.kind} not confirmed by its operator`;
  return h(
    "li",
    { class: "msg admission" },
    h("div", { class: "meta" }, h("span", { class: "from" }, row.actor), h("span", { class: "badge" }, "wants in")),
    h("p", { class: "text" }, `${row.actor} (${who}) joined ${row.space} with your invite and waits to be admitted.`),
    h(
      "div",
      { class: "actions" },
      button(
        "Admit",
        async () => {
          await act({ type: "member_set", space: row.space, actor: row.actor, role: "member" });
          toast(`${row.actor} is a member of ${row.space}`);
        },
        "primary",
      ),
    ),
  );
}

function render() {
  const list = $("timeline");
  const atEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  const items = buildTimeline({
    talk: S.talk.of("talk"),
    sent: S.sent,
    approvals: S.approvals.of("approval"),
    seen: S.seen,
  });
  const dropped = S.talk.of("talk_dropped")[0];
  const kids = [
    dropped ? h("li", { class: "note" }, `${dropped.dropped} older messages were let go`) : null,
    items.length === 0 ? h("li", { class: "note" }, "No messages yet. Write @contact/agent and what you need.") : null,
    ...items.map((it) => (it.kind === "in" ? incoming(it.row) : it.kind === "out" ? outgoing(it.msg) : approval(it.row))),
  ];
  list.replaceChildren(...kids.filter(Boolean), ...S.approvals.of("admission").map(admission));
  if (atEnd) list.scrollTop = list.scrollHeight;
}

// ---------------------------------------------------------------- composing

function startReply(row) {
  S.replyTo = row;
  $("replying").hidden = false;
  $("replying-text").textContent = `Replying to ${who(senderOf(row))}: ${row.text.slice(0, 60)}`;
  $("text").placeholder = "Your reply";
  $("text").focus();
}

function stopReply() {
  S.replyTo = null;
  $("replying").hidden = true;
  $("text").placeholder = "@contact/agent what you need";
}

async function send(ev) {
  ev.preventDefault();
  const text = $("text").value;
  if (!text.trim()) return;
  try {
    if (S.replyTo) {
      const row = S.replyTo;
      const r = await act({ type: "talk_reply", id: row.id, text: text.trim() });
      remember({ id: r.id, to: senderOf(row), text: text.trim(), reply_to: row.id, at: new Date().toISOString() });
      stopReply();
    } else {
      const parsed = parseComposer(text, S.contacts.of("contact"));
      if (parsed.error) return toast(parsed.error, true);
      const r = await act(parsed.cmd);
      remember({ ...parsed.cmd, id: r.id, held: r.held, at: new Date().toISOString() });
    }
    $("text").value = "";
    render();
  } catch (e) {
    fail(e);
  }
}

// ---------------------------------------------------------------- contacts

function renderContacts() {
  const rows = S.contacts.of("contact");
  $("contact-list").replaceChildren(
    ...(rows.length ? [] : [h("li", { class: "note" }, "No contacts yet: send an invite link.")]),
    ...rows.map((c) => {
      const levels = S.levels.includes(c.level) ? S.levels : [c.level, ...S.levels];
      const select = h("select", { "aria-label": "Level of " + c.actor }, ...levels.map((l) => h("option", { value: l, selected: l === c.level }, l)));
      select.addEventListener("change", async () => {
        try {
          await act({ type: "contact_set", actor: c.actor, level: select.value });
          toast(`${c.actor} is ${select.value} now`);
        } catch (e) {
          select.value = c.level;
          fail(e);
        }
      });
      return h(
        "li",
        {},
        h("div", {}, h("strong", {}, c.actor), h("small", {}, ` · ${c.nodes.length} device${c.nodes.length === 1 ? "" : "s"}`)),
        h("div", { class: "row" }, select, button("Message", () => {
          $("text").value = c.actor + " ";
          closeDrawers();
          $("text").focus();
        })),
      );
    }),
  );
}

// ---------------------------------------------------------------- invites

function renderSpaces() {
  // a profile space is a person's or agent's own record, not a place to invite anyone to
  const spaces = S.spaces
    .of("space_status")
    .map((r) => r.space)
    .filter((s) => !s.startsWith("profile:"));
  for (const id of ["invite-space", "member-space", "start-space"]) {
    const sel = $(id);
    const current = sel.value;
    sel.replaceChildren(...spaces.map((s) => h("option", { value: s, selected: s === current }, s)));
  }
  $("invite-make").disabled = spaces.length === 0;
}

function showQr(text) {
  const qr = qrEncode(text);
  const n = qr.size + 8;
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${n} ${n}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "QR code of the invite link");
  const bg = document.createElementNS(ns, "rect");
  bg.setAttribute("width", n);
  bg.setAttribute("height", n);
  bg.setAttribute("fill", "#fff");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", qrPath(qr));
  path.setAttribute("fill", "#000");
  svg.append(bg, path);
  $("invite-qr").replaceChildren(svg);
}

async function makeInvite() {
  const space = $("invite-space").value;
  if (!space) return toast("Create a space first", true);
  const r = await act({ type: "invite", space, auto_admit: $("invite-admit").checked });
  $("invite-text").value = r.text;
  $("invite-out").hidden = false;
  try {
    showQr(r.text);
  } catch (e) {
    $("invite-qr").replaceChildren(h("p", { class: "note" }, "Too long for a QR code: copy the text."));
  }
}

async function createSpace() {
  const name = $("space-name").value.trim();
  if (!name) return;
  const repo = $("space-repo").value.trim();
  // with a repository: the Trusted team preset (routine landings on it after checks; every other effect asks
  // an owner, a person)
  const cmd = repo
    ? { type: "space_create_trusted", name, repos: [repo] }
    : { type: "space_create", name, visibility: "members", join: "invite" };
  const r = await act(cmd);
  toast(`Space ${r.space} created`);
}

async function joinSpace() {
  const ticket = $("join-text").value.trim();
  if (!ticket) return;
  const r = await act({ type: "space_join", ticket });
  $("join-text").value = "";
  toast(`Joined ${r.space || "the space"}`);
}

/** The longest the face waits for an agent's profile to arrive from its home before it gives up. */
const PROFILE_WAIT_MS = 5 * 60 * 1000;

/** The operator's confirmation: `member.set {you: owner}` in the agent's profile space, signed by the passkey. */
async function confirmAgent() {
  const actor = $("confirm-actor").value.trim();
  if (!actor) return;
  const profile = "profile:" + actor;
  // following it again is no fault: confirming twice, or after a refusal, starts from the same place
  await act({ type: "space_follow", space: profile }).catch((e) => {
    if (!/already followed/.test(problem(e))) throw e;
  });
  // a profile registered a moment ago is still on its way: wait for it, and say so
  await awaitSpace(act, profile, PROFILE_WAIT_MS, (ms) =>
    toast(`Waiting for ${actor}'s profile to arrive from its home (${Math.round(ms / 1000)} s)…`),
  );
  await act({ type: "member_set", space: profile, actor: S.me.actor, role: "owner" });
  $("confirm-actor").value = "";
  toast(`You confirmed ${actor}`);
}

async function addMember() {
  const actor = $("member-actor").value.trim();
  const space = $("member-space").value;
  if (!actor || !space) return;
  await act({ type: "member_set", space, actor, role: "member" });
  $("member-actor").value = "";
  toast(`${actor} is a member of ${space}`);
}

async function startAgent() {
  const agent = $("start-agent").value.trim();
  const space = $("start-space").value;
  const repo = $("start-repo").value.trim();
  if (!agent || !space) return;
  await act({ type: "agent_start", space, agent, ...(repo ? { repo } : {}) });
  toast(`${agent} started`);
}

// ---------------------------------------------------------------- drawers and wiring

function closeDrawers() {
  $("contacts").hidden = true;
  $("invite").hidden = true;
  $("agents").hidden = true;
}

function openDrawer(id) {
  closeDrawers();
  $(id).hidden = false;
  if (id === "contacts" && S.levels.length === 0) loadLevels();
}

async function signOut() {
  link.bye = true;
  try {
    await post("/api/logout");
  } catch (e) {
    fail(e);
  }
  if (link.ws) link.ws.close();
  S.sent = [];
  store.set("sent", []);
  location.reload();
}

function wire() {
  $("sign-in").addEventListener("click", signIn);
  $("setup-go").addEventListener("click", setupBegin);
  $("setup-create").addEventListener("click", setupCreate);
  $("composer").addEventListener("submit", send);
  $("text").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
      e.preventDefault();
      $("composer").requestSubmit();
    }
  });
  $("replying-cancel").addEventListener("click", stopReply);
  $("open-contacts").addEventListener("click", () => openDrawer("contacts"));
  $("open-invite").addEventListener("click", () => openDrawer("invite"));
  $("open-agents").addEventListener("click", () => openDrawer("agents"));
  for (const b of document.querySelectorAll("[data-close]")) b.addEventListener("click", closeDrawers);
  $("invite-make").addEventListener("click", () => makeInvite().catch(fail));
  $("invite-copy").addEventListener("click", () =>
    navigator.clipboard.writeText($("invite-text").value).then(() => toast("Copied"), fail),
  );
  $("space-create").addEventListener("click", () => createSpace().catch(fail));
  $("join-go").addEventListener("click", () => joinSpace().catch(fail));
  $("confirm-go").addEventListener("click", () => confirmAgent().catch(fail));
  $("member-go").addEventListener("click", () => addMember().catch(fail));
  $("start-go").addEventListener("click", () => startAgent().catch(fail));
  $("sign-out").addEventListener("click", signOut);
}

async function boot() {
  wire();
  const s = await fetch("/api/session", { credentials: "same-origin" }).then((r) => r.json());
  if (s.signed_in) showTalk();
  else showGate(s);
}

boot().catch(fail);
