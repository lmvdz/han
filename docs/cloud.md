# A person's HAN in the cloud

Nothing of HAN runs on a person's own hardware but their passkey. Each person gets instances on a compute provider
(Agent37: gVisor sandboxes with an egress allow-list), and every agent session runs on a fresh instance of its own
that holds no credential. `han cloud` makes and removes them; `crates/han-cloud` holds the provider contract
(`ComputeProvider`, `agent37::Agent37`), the roles (`roles`: template, egress, environment and start script of each
instance) and the orchestration (`orchestrate`).

## The instances

| Role | Made by | Runs | Egress allow-list | Credentials in it |
|---|---|---|---|---|
| person | `han cloud person up` | `han seq` (the person's home), `han node --sessions cloud` (passkey presence, file keys), `han web` (the face, public port 8080) | the relay, `api.agent37.com` (model router), `github.com` | the person's device key, made in the instance and never leaving it; the face's one-time setup code |
| session | `han cloud sessions serve` | one `han host`: the agent's own node, the pi harness through the host's proxy | the relay, `api.agent37.com`, `github.com` (anonymous clone, so read only), and any host the session's spec or the broker adds | the agent's key (copied from the person's node), the instance's own router token (budget-capped, dies with the instance). No GitHub token, no provider key, no model key of the person's |
| executor | `han cloud executor up` | `han exec --queue` (the merge queue) | the relay, `github.com`, `api.github.com` | its own key (made in the instance) and `HAN_GITHUB_TOKEN`, given in the instance's environment at creation: the only instance with a GitHub credential |

Instances never reach each other (the provider forbids it): all HAN traffic goes through the team relay
(`https://relay.3-16-206-80.sslip.io/`, HTTPS on 443; docs/relay.md). n0's public relays and discovery are not on any
list. Each allow-list is `roles::Role::allowlist`, tested in `crates/han-cloud`.

### Where each credential lives

| Credential | Where | Who reads it |
|---|---|---|
| `AGENT37_API_KEY` (provider) | the environment of the `han cloud` process only (the operator's machine) | `han cloud` and `deploy/agent37/build.sh`; never written to a file, a log, an instance or an argument |
| `HAN_GITHUB_TOKEN` | the environment of `han cloud executor up`, then the executor instance's environment (set at creation) | `han exec` in that instance, at runtime; never in a file there |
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
with `InstanceSpec::from_template(name, "han", network)`.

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
AGENT37_API_KEY=… HAN_GITHUB_TOKEN=… han cloud executor up --actor @exec:<server> --space <space> \
  --repo github:lmvdz/han-journey --person <person instance> --operator @lars:<server>
```

It creates the instance with `HAN_GITHUB_TOKEN` in its environment, writes `exec.json` (token mode: no GitHub App),
`queue.json` (`base main`, `required full`) and the home ticket (read from the person's instance), makes the executor's
key there and prints its public key, registers its profile at the person's home, and starts `han exec … --queue`. Left
to the operator's face: confirm the executor as its operator and make it a member of the space (both need the
passkey). `han cloud executor down --instance <id>` deletes it.

## Tests

- `cargo test -p han-cloud`: allow-lists per role, start scripts, the template helper, no credential in a person's or
  a session's instance, the token only in the executor's environment (never in a file or a command), the Agent37
  create body, all over the in-memory provider (`han_cloud::memory`, feature `memory`).
- `cargo test -p han cloud`: the queue, the cloud supervisor, the broker end to end over the in-memory provider (a
  queued session runs on its own instance with no credential and is deleted when it ends or is stopped), the host
  spec rewrite and the router driver.
- `cargo test -p han-host --lib sandbox`: the `instance` backend's admission and launch.
- Live (ignored): `AGENT37_API_KEY=… cargo test -p han-cloud --test live_person -- --ignored --nocapture` brings a
  person up on Agent37 and down again (needs the `han` template).
