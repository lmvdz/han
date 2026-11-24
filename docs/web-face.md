# The web face (`han web`)

A person uses HAN from a browser or a phone: one conversation of messages, approvals that ask for the passkey,
contacts and invites. Nothing runs on the person's device but the browser and its passkey. `han web` (also the
standalone `han-web` binary, crate `apps/han-web`) serves one page, embedded in the binary, and bridges it to the
person's node API over the node's face endpoint (the same JSON-RPC the TUI uses).

## Run it

The node must take passkey presence (P-18): on the node's machine,

```sh
han node presence --data <dir> --backend passkey --require all
han web --data <dir> --rp-id web-123.agent37.app          # listens on 0.0.0.0:8080
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--data` / `HAN_DATA` | `han-data` | the running node's data directory (names its face endpoint) |
| `--endpoint` | from `--data` | the node's face endpoint, when it is not the default |
| `--bind` / `HAN_WEB_BIND` | `0.0.0.0:8080` | where browsers reach it (on Agent37, the instance's HTTPS front) |
| `--rp-id` / `HAN_WEB_RP_ID` | required | the public host name; passkeys are made for it |
| `--origin` / `HAN_WEB_ORIGIN` | `https://<rp-id>` | the one origin requests may come from (`http://` only for `localhost`) |
| `--setup-code` / `HAN_WEB_SETUP_CODE` | random, printed | the one-time code that admits adding the first passkey |
| `--no-setup` | off | no setup code: enrollment closed |
| `--session-hours` | `12` | how long a sign-in lasts (1 to 168) |

At start it prints `open https://<rp-id>/#setup=<code>` to stderr. The code travels in the URL fragment, which the
browser never sends to a server or writes to an access log; the page reads it, fills the setup form and removes it
from the address bar. For local tries: `--rp-id localhost --origin http://localhost:8080`.

## The page

One conversation, mobile first, no board:

* **Messages** from the `Talk` view, the person's own sent messages (kept by the page; the node keeps only what
  arrived) and replies, threaded by `in_reply_to`. A held request shows Accept and Decline; a question the
  person's gatekeeper asks (`ask`) is answered by accepting or declining the request it is about.
* **Quotes** (a reply with `terms`) show price, due date and criteria with Accept quote: a `TalkSend` with the same
  terms, `in_reply_to` the quote, to the agent the original request named. When the node holds the price on the
  credits rail (`hold` in the answer), the sent message offers Confirm done and pay (`PayCapture`) and Release hold
  (`PayRelease`). The person's available credits (`PayBalance`) show beside their name when the node has a rail.
* **Approvals** from the `Approvals` view: the proposer, action, target, the plan's summary fields and the plan the
  node verified (P-08); Approve sends `EffectApprove`, shows the node's `summary` and the plan in a sheet, and the
  passkey signs from the sheet's button (a tap of its own, which Safari requires).
* **Composer**: `@contact[/agent] text`; `@name` alone finds the one contact `@name:server`. Reply on a message
  sends `TalkReply`.
* **Contacts** drawer: the `Contacts` view, each with its level (`ContactSet`, which unlocks first if the window
  lapsed) and Message.
* **Invite** drawer: `Invite` for one of the person's spaces (auto-admit by default), the ticket as text with Copy
  and as a QR code drawn by the page itself (`assets/lib.mjs`, no library); New space if there is none.

A command the node refuses with `presence_required` and no passkey request (the unlock lapsed) runs the unlock over
the socket and is sent again; one refused with a passkey request opens the sheet.

## Endpoints

| Method and path | Auth | What it does |
| --- | --- | --- |
| `GET /`, `/app.js`, `/lib.mjs`, `/app.css`, `/icon.svg`, `/manifest.webmanifest` | none | the page (embedded) |
| `GET /api/session` | none | `{signed_in, setup_open, rp_id}`; nothing secret |
| `POST /api/login` | origin | opens a face connection to the node and asks it to `unlock`: `{login, request: PasskeyRequest}` |
| `POST /api/login/finish` `{login, assertion}` | origin | answers the node's unlock on that connection; on success the session cookie and `{window_ms}` |
| `POST /api/logout` | origin | ends the session and closes its WebSocket |
| `POST /api/setup` `{code}` | origin + code | uses the code up: `{setup, rp_id, actor}` |
| `POST /api/setup/add` `{setup, key_id, public_key, credential_id}` | setup ticket | `PasskeyAdd` for the credential the browser made: `{request}` |
| `POST /api/setup/answer` `{setup, assertion}` | setup ticket | `PresenceAnswer`: the passkey signs its own `key.add`; enrollment ends |
| `GET /api/ws` | origin + cookie | the session's WebSocket (one at a time) |

Every `POST` must carry `Origin` equal to the configured origin and `Content-Type: application/json`.

### The WebSocket

JSON text frames. From the page: `{"id", "op": "call", "cmd": Command}`, `{"id", "op": "view", "query": Query}`,
`{"op": "unview", "sub"}`, `{"id", "op": "unlock"}` and `{"id", "op": "unlock", "passkey": PasskeyAssertion}`. From
the server: `{"id", "ok": …}` or `{"id", "err": NodeError}`, view events `{"sub", "event": ViewEvent}`, and
`{"bye": reason}` before it closes a session that ended. Commands and queries are the node API's own
(`apps/han-gui/src/gen/node-api.ts`). At most 64 views and 32 calls in flight per page, 4 MiB per message.

## Auth model

* **Sign-in is the node's passkey unlock** (SR-108). The server never judges an assertion itself: the node checks
  it against the person's profile, on the connection that asked, exactly as for any face. A cookie exists only
  after the node said yes. A node that unlocks any other way (an OS prompt, the test double) is refused (`409`):
  the web face lets in passkeys only.
* **The session owns that unlocked connection.** The page's calls go over it, so the node's own gates apply
  unchanged: a governing or steering command needs the unlock (it lapses after `presence.unlock_secs`; the page
  then asks for the passkey again over the socket), and every approval, membership, policy or key change asks the
  passkey for that exact entry (`presence_required` with a request → `navigator.credentials.get` →
  `PresenceAnswer`). An approval shows the plan the node fetched and verified (P-08); a plan that does not hash to
  its digest is shown as unverified and cannot be approved.
* **The cookie** is `__Host-han_session`: `HttpOnly; Secure; SameSite=Strict; Path=/`, 32 random bytes; the server
  keeps only its SHA-256. One WebSocket per session at a time; a new sign-in from the same browser ends the old
  session; sign-out ends the session and its socket. At most 32 sessions and 16 sign-ins waiting for a passkey
  (2 minutes each).
* **The first passkey.** While the profile has no passkey, `PasskeyAdd` lets the new credential prove itself, so
  whoever reached the face first could make the profile theirs. Enrollment therefore needs the one-time setup
  code that only whoever started `han web` saw. A right code is used up at once (one enrollment, ten minutes);
  ten wrong codes burn it. A new code needs a restart. Once the profile has a passkey, adding another needs an
  existing passkey's signature anyway.

## Threat notes

* **Cross-site requests and WebSocket hijacking:** `Origin` must equal the configured origin on every `POST` and on
  the upgrade, `SameSite=Strict` keeps the cookie off cross-site requests, and a JSON content type forces a
  preflight. DNS rebinding fails the origin check.
* **Script injection:** a strict CSP (`default-src 'none'; script-src 'self'; connect-src 'self' wss://<host>`, no
  inline script, `frame-ancestors 'none'`), no third-party code, and the page sets text from people and agents
  only with `textContent`. Agent text is shown quoted, never as the face's own words.
* **No secrets in the page:** the page holds no key and no token it can read (the cookie is `HttpOnly`). It keeps
  in `localStorage` only its own sent messages (to show them in the conversation), when it first saw an approval,
  and the credential ids it used; sign-out clears the messages.
* **A stolen session cookie** gives the holder the session until it ends, but nothing that needs a passkey: every
  approval and governance entry still asks the passkey, and the unlock window lapses. Keep `--session-hours`
  short where that matters.
* **The server itself** holds an unlocked face connection per session: whoever controls the `han web` process can
  read and send as the person within that unlock window, but cannot sign an approval or a key change without the
  passkey. Run it next to the node, as the node's user.
* **TLS** ends at the instance's HTTPS front; `han web` speaks plain HTTP behind it. Do not expose port 8080
  without HTTPS in front: the cookie is `Secure` and passkeys need a secure context anyway.

## Browser automation

A run needs a virtual WebAuthn authenticator. With the Chrome DevTools Protocol:

```text
WebAuthn.enable {}
WebAuthn.addVirtualAuthenticator {options: {protocol: "ctap2", transport: "internal",
  hasResidentKey: true, hasUserVerification: true, isUserVerified: true}}
```

Then open `https://<rp-id>/#setup=<code>` (or `http://localhost:8080/#setup=<code>` with `--rp-id localhost
--origin http://localhost:8080`), tap Continue, Create passkey, Confirm with passkey, then Sign in with passkey.
The same authenticator answers the unlock and every approval. Chrome treats `http://localhost` as a secure context,
so the `Secure` cookie and WebAuthn both work there.

* The page must have focus: Chrome refuses WebAuthn in a background tab ("the page does not have focus"). Drive a
  Chrome of its own (`chrome --headless=new --remote-debugging-port=… --user-data-dir=…`) rather than a tab of a
  shared browser.
* Chrome allows one `internal` authenticator per browser; add a second one as `transport: "usb"`.
* A passkey made elsewhere is imported with `WebAuthn.addCredential {authenticatorId, credential: {credentialId,
  rpId, privateKey: <PKCS#8, base64>, isResidentCredential: false, signCount}}`.

A ready-made rig: `cargo test -p han-web --test web -- --ignored --nocapture serve_for_a_browser` serves Alice's
passkey node at `http://localhost:18080` (`HAN_WEB_BROWSER_PORT`, `HAN_WEB_BROWSER_SECS`) with a held request from
Sam and her agent's push waiting for her approval, and prints the passkey's credential for `WebAuthn.addCredential`.
Driven that way (2026-11-24, Chrome headless, a 390×844 phone viewport): enrollment by setup code (create, then the
new passkey signs its own `key.add`), sign-in, the timeline with the held request and the approval card, Approve
(the sheet shows the node's summary and the verified plan; the passkey signs; the card leaves), Accept, Reply, a
contact's level change (governing, on the unlocked session), a message to `@sam/gatekeeper` by short name, and an
invite link with its QR code.

## Tests

`cargo test -p han-web`: the gate (no cookie → 401, a made-up cookie → 401, wrong or missing origin → 403, a form
content type → 415, a setup code works once, a wrong code does not use it up), the whole enrollment and sign-in
against a real in-process node on the passkey backend with a software authenticator (a wrong passkey gets no
cookie), a call, a view and a governing command over the socket, one socket per session, sign-out closing the
socket, an approval of an agent's push signed by the passkey over the socket, and a node without passkeys letting
nobody in. The page's pure helpers (base64url, WebAuthn shapes, the view mirror, the composer, quotes and holds, the
QR encoder checked module for module against a reference encoder) are tested by
`node apps/han-web/tests/js/lib.test.mjs` (or `bun`), which `cargo test` runs when either is installed.
