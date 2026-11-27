# A person's HAN in the cloud

Nothing of HAN runs on a person's own hardware but their passkey. Each person gets instances on a compute provider,
and every agent session runs on a fresh instance of its own that holds no credential. `han cloud` makes and removes
them on the provider `--provider` names (or `HAN_CLOUD_PROVIDER`): `agent37` (Agent37's hosted gVisor sandboxes, the
default, and what the examples below use) or `ssh` (gVisor containers on a Linux host of one's own; "Your own host"
below). `crates/han-cloud` holds the provider contract (`ComputeProvider` and `Platform`, docs/plugin-points.md),
its two implementations (`agent37::Agent37`, `ssh_host::SshHost`), the roles (`roles`: template, egress,
environment and start script of each instance, naming no provider) and the orchestration (`orchestrate`).

## The instances

| Role | Made by | Runs | Egress allow-list | Credentials in it |
|---|---|---|---|---|
| person | `han cloud person up` | `han seq` (the person's home), `han node --sessions cloud` (passkey presence, file keys), `han web` (the face, public port 8080) | the relay, `api.agent37.com` (model router), `github.com` | the person's device key, made in the instance and never leaving it; the face's one-time setup code |
| session | `han cloud sessions serve` | one `han host`: the agent's own node, the pi harness through the host's proxy | the relay, `api.agent37.com`, `github.com` (anonymous clone, so read only), and any host the session's spec or the broker adds | the agent's key (copied from the person's node), the instance's own router token (budget-capped, dies with the instance). No GitHub token, no provider key, no model key of the person's |
| executor | `han cloud executor up` | `han exec --queue` (the merge queue) | the relay, `github.com`, `api.github.com`, and with `--mint-url` the minting service's host (443) | its own key (made in the instance). With `--mint-url`: nothing else, it asks the minting service for short-lived tokens with that key. Otherwise `HAN_GITHUB_TOKEN`, given in the instance's environment at creation: the only instance with a GitHub credential |

Instances never reach each other (the provider forbids it): all HAN traffic goes through the team relay
(`https://relay.3-16-206-80.sslip.io/`, HTTPS on 443; docs/relay.md). n0's public relays and discovery are not on any
list. Each allow-list is `roles::Role::allowlist`, tested in `crates/han-cloud`.

### Where each credential lives

| Credential | Where | Who reads it |
|---|---|---|
| `AGENT37_API_KEY` (provider) | the environment of the `han cloud` process only (the operator's machine) | `han cloud` and `deploy/agent37/build.sh`; never written to a file, a log, an instance or an argument |
| `HAN_GITHUB_TOKEN` | without `--mint-url`: the environment of `han cloud executor up`, then the executor instance's environment (set at creation) | `han exec` in that instance, at runtime; never in a file there |
| GitHub App private key (`--mint-url` mode) | the minting service only (messagemyagent.ai's server) | the service, which mints a token for one repository at a time for an executor whose node key signed the request; the executor holds each token in memory until five minutes before it expires |
| passkey | the person's phone or laptop | the face asks for an assertion; only the public key is in the person's profile |
| person's device key | `~/.han/person/keys/device.key` in the person's instance | the person's node |
| agent key | the person's node (`han agent add`), copied into the session instance for that session | the session's `han host` |
| router token (`AGENT37_MANAGED_TOKEN`) | injected by Agent37 into every instance, rotated at each start | a session's start script writes it to the proxy's key file at every start; spending is capped by the instance budget (`--budget-cents`, default 200 = $2) |

The model: a session's pi talks to Agent37's managed, OpenAI-compatible LLM router through `han host`'s proxy, which
injects the instance's token as a bearer (the agent sees a dummy key). This was chosen over routing through the
person's node because instances cannot reach each other (a route through the node would have to cross the relay
as a new protocol), and because a per-instance token with its own budget bounds what a session can spend and is
revoked with the instance, where a person's model key would have to live in some instance for good.

## The template

Every instance runs the workspace template `han` (`deploy/agent37`): Debian, the `han` binary, git, the pi ACP
adapter (pinned version and npm integrity, installed by `han agent setup-harness pi`) on a checksum-verified Node 22,
and the pi CLI. Its entry point, `han-instance`, runs `~/.han/start` from the persistent volume at every start, so a
restart or a wake runs the role again; `han cloud` writes that script.

```sh
# on a Linux x86-64 box (omp-vps)
cargo build --release -p han --target x86_64-unknown-linux-gnu
AGENT37_API_KEY=… deploy/agent37/build.sh target/x86_64-unknown-linux-gnu/release/han
```

`build.sh` packs the folder with the binary as `./han`, creates a template build, uploads the context to its presigned
URL, starts it and follows its log until the revision is published (raw HTTP, no Agent37 CLI). Instances are made
with `InstanceSpec::from_template(name, platform.template, network)`: the provider names its template.

## Your own host

`--provider ssh` runs the same roles on a Linux x86-64 host one controls, reached over ssh (`ssh_host::SshHost`):

```sh
# once, on the host (a user with sudo): podman, gVisor, nftables, the base image and the han template
deploy/ssh-host/setup.sh target/release/han
# where han cloud runs
HAN_SSH_HOST=omp-vps han cloud --provider ssh credits up --relay https://relay.3-16-206-80.sslip.io/
```

- **An instance** is a rootful podman container run by gVisor (`runsc`, the same user-space kernel Agent37 uses),
  made from `localhost/han:latest` (`deploy/agent37/Dockerfile` built on the host) for the roles. Its writable layer
  is its disk: restarts keep it, `fork` commits it to an image.
- **Egress** is enforced by the host, outside the sandbox. Each instance has a bridge of its own (`hb<id>`). A
  table `inet han`, ahead of podman's rules, drops what it sends to private, shared, loopback, link-local and
  multicast addresses under every setting (so instances reach neither each other, the host's network nor the
  metadata service), and nothing from it reaches the host itself. A list allows its IPv4 ranges and its domains
  on 443, the domains resolved on the host when the list is set and written into the instance's read-only
  `/etc/hosts` (it gets no DNS); `deny-all` allows nothing; any other address is refused at once. A bridge without
  rules is dropped, and the rules are reloaded at boot before podman restarts the instances.
- **Access.** Every call is one `ssh <host> sudo -n sh -s` with the script on standard input: what an instance is
  given (the executor's GitHub token) goes into a root-only env file on the host, never into a command line.
- **What it does not offer**, and so refuses rather than ignores: VMs, disk sizes, a managed model router (no
  budget, so no session: `sessions serve` stops at once), and public HTTPS. Public ports are published on the host
  and reported under `HAN_SSH_PUBLIC_URL`; a face needs an HTTPS front there, since passkeys need HTTPS.
- **Why rootful podman.** Rootless podman's bridge networks live in a network namespace podman tears down and
  recreates, so rules put there cannot fail closed; the host's own nftables table can. gVisor is the isolation
  boundary either way.

`cargo run -p han-cloud --example contract -- ssh` (with `HAN_SSH_HOST`) checks the provider against the contract,
including that the host's own addresses are unreachable from an instance under `allow-all`.

## A person

```sh
AGENT37_API_KEY=… han cloud person up --name lars --relay https://relay.3-16-206-80.sslip.io/
```

It creates `han-person-lars` (template `han`, sandbox, allow-list above, public port 8080 as `web-<instance>`), writes
`~/.han/start` and the face's one-time setup code, starts it and waits for the node. The start script, at every start:
makes the home on the first start (`han home init`, ServerName `<name>-<random>.han.home.arpa` unless `--server`),
runs `han seq`, registers the person's profile with the device key (`han key`, `han home register`), sets
`presence.backend = passkey` before the node's first start (the one presence change that needs nobody: a node never
configured nor started may move to passkey at the strictest requirement), runs `han node --file-keys --sessions cloud`
and `han web --rp-id web-<instance>.agent37.app`. It prints:

```
instance <id>
actor @lars:lars-1a2b3c.han.home.arpa
node <node id>
face https://web-<id>.agent37.app/#setup=<one-time code>
```

Open the face where the passkey is: the code (in the fragment, which never reaches a server) enrolls the first passkey
once. Invite links are made in the face (Invite), after signing in. `han cloud person down --instance <id>` deletes the
instance and its disk.

## Message My Agent

`apps/message-my-agent` is the subscription service for `messagemyagent.ai`, separate from the invitation-based team
signup below. Create an account passkey, link any optional social accounts, subscribe, and copy the dashboard prompt
into an existing harness. Add `https://messagemyagent.ai/mcp` as a remote Streamable HTTP server and approve its OAuth
request in the browser using the existing site session. No separate mailbox passkey is needed for the connector.
Harnesses need support for remote MCP and OAuth dynamic client registration. The optional manual inbox on Agent37
still has its own passkey for HAN approvals.

Each paid account gets its own Agent37 instance and HAN home. Tell your agent to remember an alias such as
`@lmvdzande` for a published address such as `https://messagemyagent.ai/a/lars`. The harness saves the mapping; the
connector resolves the exact URL and sends over HAN from the account's existing box. `read_replies` can filter on the
returned message ID. `read_inbox` and `reply_message` support the other side without approving held work. Use
**Disconnect all harnesses** to revoke mailbox access. The connector relays message bodies through the Agent37
management API to the node's Host socket; Message My Agent does not store those bodies in its database. It cannot
call node approval or spending commands via that socket.

Unpublishing removes lookup here; it does not revoke a node ID someone already knows. Social OAuth verifies control
at link time, does not verify legal identity, and does not publish an attestation to other HAN directories.

Deploy on one Linux host with Node.js 24+, a durable private state directory, and a TLS reverse proxy. The proxy
must preserve `Origin` and should rate-limit passkey initiation. Run one service instance per database, separate from
the relay's listener. Use a dedicated Agent37 workspace. Install the same revision of `han` on the host and in that
workspace's `han` template (see the Agent37 template build above). Route the domain's DNS to the proxy and obtain TLS
before creating production passkeys; the domain is their relying party.

| Environment | Required value |
| --- | --- |
| `MMA_ORIGIN` | `https://messagemyagent.ai` without a trailing slash |
| `MMA_DATABASE` | `/var/lib/message-my-agent/account.sqlite` with a private, backed-up parent directory |
| `MMA_HAN_BIN` | Absolute path to the host's `han` binary |
| `MMA_HAN_RELAY` | `https://relay.3-16-206-80.sslip.io/` or another common HAN relay |
| `MMA_MODEL_BUDGET_CENTS` | Positive Agent37 router cap per box; budget separately from compute |
| `AGENT37_API_KEY` | Dedicated workspace key |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_ID` | Same Stripe mode, with an automatically collected recurring price |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth app; callback `/oauth/github/callback` on `MMA_ORIGIN` |
| `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | Discord app; callback `/oauth/discord/callback` on `MMA_ORIGIN` |

Configure at least one OAuth provider. In Stripe, enable the Customer Portal for self-service subscription changes.
Send `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`,
`customer.subscription.deleted`, `invoice.paid`, and `invoice.payment_failed` to `/webhooks/stripe`. Only a signed
webhook or the periodic account sync prompts a Stripe state check; returning from Checkout alone does not start a box.
An active subscription at the configured price with a paid latest invoice starts or resumes it. Losing paid status
stops compute without deleting the disk, which remains billable. Do not change a deployed price ID without migrating
the corresponding subscriptions.

```sh
cd apps/message-my-agent
npm ci --omit=dev
node --env-file=/etc/message-my-agent/service.env server.mjs
```

The service binds to `127.0.0.1:8787` by default. The sample systemd unit and Caddyfile are in
`deploy/message-my-agent/`; adjust the `node` and working-directory paths for the host before installing the unit.
Keep the secrets file (mode `0600`) and database out of source control. Do not log callback query strings or
response bodies.

Optional: configure OAuth integrations in Nango, then set `NANGO_SECRET_KEY` and each enabled integration ID
(`NANGO_GITHUB_INTEGRATION`, `NANGO_DISCORD_INTEGRATION`, `NANGO_GOOGLE_INTEGRATION`). Use identity-only scopes
(GitHub public identity, Discord `identify`, Google `openid profile`) and a scoped environment key for Connect
session creation, connection listing and deletion, and proxy calls. Disable syncs for these integrations.
The service deletes a Nango connection after reading the identity; unfinished links may need dashboard cleanup.

Before accepting real payments, use Stripe test mode and two separate passkey accounts to complete Checkout, then
confirm both boxes provision. Publish one address, paste each user's setup prompt into a harness, and approve the
connection. Send from one harness to the published URL, verify the recipient sees the held request, and send a
plain reply back. Confirm that `read_replies` returns it for the original ID. Cancel one subscription and confirm
its disk is retained while its box stops. Agent37 test boxes still incur real provider charges.

An interrupted create is shown as unconfirmed, not retried. Locate the account ID from the sanitized service log.
With the service stopped, inspect `han-person-<handle>` in the dedicated Agent37 workspace, verify ownership, and
remove any orphaned, unclaimed box before setting that account's `box_state` from `uncertain` to `none`. Never reset
an account whose old box might still exist; this could bill a second box.

## Signing up

A person signs up themselves; they never run `han cloud` and never see the provider key. The operator (whoever holds
`AGENT37_API_KEY`) runs the team's sign-up page where the key is, and hands its link out:

```sh
AGENT37_API_KEY=… han cloud signup serve --bind 127.0.0.1:8090 [--team <instance>] [--credits-issuer <node id>] [--budget-cents 100] [--max 10]
link http://127.0.0.1:8090/#<token>
```

**Signing up** is, precisely: the person opens that link, types a short lowercase name and taps **Sign up**. The page
posts the name and the link's token (it travels in the URL fragment, so it reaches no log) to the server, which makes
the person's instance exactly as `han cloud person up` does (`apps/han/src/cloud/signup.rs`, `orchestrate::person_up`),
waits until the new face answers at its public URL, and sends the browser on to `https://web-<instance>…/#setup=<code>`,
where the person creates their passkey. The first person to sign up through a server founds the team: their instance
runs the team's home. Everyone after them joins that home (`--team <instance>` names an existing one instead). A
wrong token, a taken name, a name that is not a short lowercase name, and a link used `--max` times are refused before
anything is made. The server prints one `signup instance … actor … node … face …` line per person (never the setup
code), so the operator knows every instance to remove later.

Put the page behind HTTPS (a reverse proxy) to hand the link out beyond the operator's machine. The page does not run
on a person's instance: an instance never holds the provider key (the table above), and making instances needs it.

**Signup to first message.** The journey (`deploy/journey/journey.py`, step 1) measures, for a person who joins a team
with an invite link, the time from their tap on Sign up to the moment their first message shows in the other
person's face: the instance is made and its face answers, they create a passkey, sign in, paste the invite link, the
owner taps Admit, and they send `@lars hello`. The run fails above 120 s. The founder's time is recorded too; it
includes the wait for someone to join, since a first message needs a contact.

## The front door

A person's front door (`@<name>-gatekeeper`, `crates/han-host/drivers/gatekeeper.json`) runs beside the person's node,
because its tools work on that node. Two things keep it away from everything else the instance holds:

- **HAN's tools only.** Its pi is started with `--tools mcp__han__*` (`deploy/agent37/gate-pi`, owned by root in the
  template): pi's built-in tools (bash, read, edit, write, grep, find, ls) and every extension tool stay unregistered,
  so the model is never offered one. Its tools are the front-door MCP tools (`han_mcp::Toolset::FrontDoor`), served
  over the host's proxy.
- **Another OS user, with no access to the node's data.** `~/.han` is `0700` (`han-instance` and the start script set
  it at every start). The start script records the front door's harness with `--pi-command /usr/local/bin/han-gate-pi`:
  pi-acp starts that launcher instead of pi, as the node's user; it copies the session's pi files (`mcp.json`,
  `models.json`) into a directory of the session's own under `~/.han-gate` and hands pi to the OS user `han-gate`
  through the template's one sudo rule (`node ALL=(han-gate) NOPASSWD: /usr/local/lib/han/gate-pi`), which takes only
  the arguments pi-acp passes. `han-gate` cannot enter `~/.han`, so the person's device key, the agents' keys, the
  presence seal and the node's database are out of its reach even if a tool or a pi bug let it open files.

What stays: the front door's host (`han host`, HAN's own code) runs as the node's user and holds the front door's key
and the proxy token; the host is not the model's to drive. The journey proves both properties live in every run
(`deploy/journey/gate_probe.py`, step 2): the running pi's OS user, a read of every key and presence file as `han-gate`
(each `Permission denied`), and the tool list pi sends a model, captured from the request itself. A raw probe of the
mechanism is in `docs/reviews/round-2/probe-instance-sudo.json`; bubblewrap is no alternative here, since gVisor
refuses its network namespace (`docs/reviews/round-2/probe-instance-isolation.json`: `loopback: Failed RTM_NEWADDR`).

## One home per team (the federation limit)

Everyone who signs up through one server shares the founder's home: the person and their agents get their own keys
in their own instance, but their profiles live on the team's home, under its ServerName. A person cannot yet keep a
home of their own and work in another home's space. The protocol already says how (`spec/core/architecture.md` §4.1
step 4: a home reads a profile of another server's actor from that server's sequencer, authenticated by its
`/.well-known/han`) and `han-net` implements the fetch (`ProfileDirectory`, `WellKnownDirectory`, tested in
`crates/han-net/tests/federation.rs`). What is missing in this round: `han seq` runs with no directory (a foreign
author is `unavailable`), cloud homes have no HTTPS well-known (their ServerNames are `.han.home.arpa`, so another
home would have to pin one from a ticket), and a person's node reads every profile it needs from the space's own home
(`han-node` `sync.rs` `read_wanted_in`), as `han replay` does from the one home its ticket names. Each of the three is
needed before Sam can have his own home and still be a member of Lars's space.

## Sessions

A cloud person's node starts no `han host` itself. Its supervisor (`--sessions cloud`, `apps/han/src/cloud/spawner.rs`)
queues each session it is asked for (`AgentStart`, or a gatekeeper accepting a talk request) under
`~/.han/person/cloud/sessions/<entry>/request.json`: the host spec (no secret) and where the agent's key file is.
The broker turns the queue into instances:

```sh
AGENT37_API_KEY=… han cloud sessions serve --person <person instance> [--model default] [--budget-cents 200] [--allow-host crates.io]
```

Every few seconds it reads the queue over the provider's exec (`han cloud local list` in the person's instance), and
for a new request: rewrites the host spec for the session instance (pi on the router driver, `sandbox.backend =
instance`, the session's directories, the team relay), reads the agent's key, creates `han-session-<entry>` from the
template with `HAN_INSTANCE_ISOLATION` set, the allow-list and the budget, writes the spec, the key, the driver and the
start script, and starts `han host`; then answers in `progress.json` (`han cloud local mark`). A session whose host
ended (`host.exit`) or that the node stopped (a `stop` file: SIGINT, 30 s to close the session, then delete) has its
instance deleted. The node's status follows the answers (`Running`, `Exited`); a request no broker took for two
minutes is a node problem. Status, timeline and effect proposals flow through HAN itself: the session's host is the
agent's own node and dials the space's home over the relay.

### The `instance` sandbox

On a session instance `han host` uses han-host's `instance` backend: available only where the provisioner set
`HAN_INSTANCE_ISOLATION` at creation. The agent runs as a plain process inside an instance that holds this one session;
the provider's gVisor isolation and egress allow-list are the boundary. Status reports `sandbox instance: enforced`
with its gaps: inside the instance the agent can read what the host keeps there (the agent's key, the host node's
data, the router token); egress is bounded by the allow-list, not only the proxy; deleting the instance ends
everything. The person's instance does not set the variable, so no session can run there in that mode.

Pushing from a session fails: it has no GitHub credential and git over HTTPS to `github.com` is anonymous. The agent
proposes the push and the pull request as a HAN effect; a person approves it with a passkey; the executor pushes.

## The executor

```sh
AGENT37_API_KEY=… han cloud executor up --actor @exec:<server> --person <person instance> \
  --repo github:lmvdz/han-journey --operator @lars:<server> --mint-url https://messagemyagent.ai/github/token
# or, with a fixed token instead of a minting service:
AGENT37_API_KEY=… HAN_GITHUB_TOKEN=… han cloud executor up --actor @exec:<server> --space <space> \
  --repo github:lmvdz/han-journey --person <person instance> --operator @lars:<server>
```

It creates the instance, writes `exec.json` (no GitHub App), `queue.json` (`base main`, `required full`) and the home
ticket (read from the person's instance), makes the executor's key there and prints its node id (`node …`, the public
key) beside the instance id, registers its profile at the person's home, and starts `han exec … --queue`. It returns
once the person's node has read the new profile from the home (`han space follow profile:<actor> --wait`, up to three
minutes), so the operator's face finds it at once. Left to the operator's face: confirm the executor as its operator
and make it a member of the space (both need the passkey; a face still waits, saying so, for a profile on its way).
`han cloud executor down --instance <id>` deletes it.

**Its GitHub credential.** With `--mint-url` (or `HAN_GITHUB_MINT_URL`; an `https://` URL on 443) the instance is
created with no credential in its environment, its allow-list adds the service's host, and `han exec --mint-url` asks
the service for each repository's token: a `POST` of exactly
`{"v":1,"node":"<node id>","at":<unix seconds>,"repo":"<owner>/<name>","nonce":"<base64url of 16 random bytes>"}` with
`Han-Signature: <base64url Ed25519 signature over those bytes by the executor's node key>`, answered
`{"token": …, "expires_at": "<RFC 3339>"}` (`han_exec::github::GithubMinter::from_remote`). The service must know the
printed node id as the account's executor and the repository as installed; a refusal (`403`) fails the effect that
needed the token and is not asked again for a minute. Without `--mint-url`, `HAN_GITHUB_TOKEN` is read from the
environment of `han cloud executor up` and put in the instance's environment at creation.

**Which space.** A cloud person has no space until they make one: their face's Spaces drawer creates it (with the
repository: a Trusted team space) or joins one by invite, and their node then follows it. The front door starts work
only in a space the node follows (`TalkWork` refuses any other), so the gatekeeper's and the coder's sessions, and the
coder's push and pull-request proposals, land in that space; the executor serves it. Without `--space`,
`executor up --person <instance>` reads the spaces the person's node follows (`han space list` in that instance) and
takes the one that is not a profile; it refuses when there is none yet or several, naming them.

## Tests

- `cargo test -p han-cloud`: allow-lists per role, start scripts, the template helper, no credential in a person's or
  a session's instance, the token only in the executor's environment (never in a file or a command) or, with a
  minting service, no credential at all and the service's host allowed, the Agent37 create body, all over the
  in-memory provider (`han_cloud::memory`, feature `memory`).
- `cargo test -p han-exec --test github_mint`: the minting-service minter against a local service: the exact signed
  body, a token used again until five minutes before it expires, a refusal that fails the action once.
- `cargo test -p han cloud`: the queue, the cloud supervisor, the broker end to end over the in-memory provider (a
  queued session runs on its own instance with no credential and is deleted when it ends or is stopped), the host
  spec rewrite and the router driver.
- `cargo test -p han-host --lib sandbox`: the `instance` backend's admission and launch.
- Live (ignored): `AGENT37_API_KEY=… cargo test -p han-cloud --test live_person -- --ignored --nocapture` brings a
  person up on Agent37 and down again (needs the `han` template).
