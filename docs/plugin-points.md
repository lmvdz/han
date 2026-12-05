# Plug-in points

HAN has eight places where a part can be swapped for another without changing the protocol or the node: the
**harness** an agent runs in, the **effect kinds** the executor performs, the **payment rail** priced outcomes pay
on, the **directory** cards are found in, the **relay** nodes meet through, the **compute provider** instances
run on, the **bridges** that let another agent system answer people's requests, and the **credential source** the
executor's effects get their credentials from. For each one, this page gives the contract, where it lives in the
code, the implementations that keep it, and the check that proves a new one does. A new implementation is done when
its check passes. Nothing else in HAN names a particular implementation.

| Point | Contract (code) | Implementations | Check |
|---|---|---|---|
| Harness | `han_host::acp::AgentDriver` + `DriverConfig` (`crates/han-host/src/acp.rs`, `driver.rs`) | `AcpDriver` over the drivers `pi`, `claude`, `codex`, `gatekeeper` and any installed driver file | `han::harness::tests::installed_custom_drivers_control_login_checks_without_a_builtin`, `han-node` `agent_start::a_custom_harness_needs_no_install_and_pi_does` |
| Effect kind | `han_exec::Action` (`crates/han-exec/src/lib.rs`) | `git_push`, `open_pr`, `land`, `queue_land`, `vcs_try`, `http_request` | `conformance/vectors/45-extension-kinds.json` (the log side); the executor suite in `crates/han-exec/tests` (desired state, idempotency, lookup after restart) |
| Payment rail | `han_pay::PaymentRail` (`crates/han-pay/src/lib.rs`) | `LedgerRail` (in process), `CreditsClient` (over `han-pay/1`) | `crates/han-pay/tests/common` suite: `ledger::the_ledger_rail_conforms`, `network::the_client_conforms_over_a_transport` |
| Directory | `han_cards::Directory` (`crates/han-cards/src/directory.rs`) | `MemoryDirectory`, `SqliteDirectory`, `DirectoryClient` (over the network) | `han_cards::conformance::run`: `memory_directory_keeps_the_contract`, `sqlite_directory_keeps_the_contract` |
| Relay | the iroh relay protocol, chosen by `RelayChoice` (the carrier's `quic.rs`) | n0's public relays (`RelayChoice::N0`), a team's own `iroh-relay` (`RelayChoice::Custom`, `deploy/relay`) | `dial_bench` through a named relay (docs/relay.md, "Measured") |
| Compute provider | `han_cloud::ComputeProvider` + `Platform` (`crates/han-cloud/src/lib.rs`) | `Agent37` (hosted), `SshHost` (a Linux host of one's own); `Memory` for tests | `han_cloud::contract::check`, run live against both: `docs/reviews/round-2/contract-*.txt` |
| Bridge | the node API's host-class connection (`call`, `view` on `role_endpoint(.., Host)`) with `TalkClaim`; `han_node::bridge` (`crates/han-node/src/bridge.rs`); `han bridge` and the node's runner (`apps/han/src/bridge.rs`) | `han_node::bridge::echo` (`han bridge echo`, the reference) | `han-node` `bridge_conformance::the_reference_bridge_conforms`; any program: `bridge_conformance::an_outside_bridge_conforms` with `HAN_BRIDGE_CMD` |
| Credential source | `han_exec::creds::CredentialSource` (`crates/han-exec/src/creds/mod.rs`) | `files` (`GithubMinter`: a GitHub App's key file, a minting service, `HAN_GITHUB_TOKEN`), `cred` (`CredSource`, a Cred server) | `han_exec::creds::conformance::run`: `crates/han-exec/tests/creds.rs` |

## Harness

What an agent session runs in: an ACP agent (Agent Client Protocol over stdio) started by `han host`.

- **Contract.** `AgentDriver` has four calls: `start(SessionConfig)` opens a session, `turn(input, mode)` runs one
  turn to its end, `cancel()` stops a running turn, `events()` is the stream of what the agent does. Which program
  runs, how it is installed, how it logs in and what its credentials look like is data: a `DriverConfig` (JSON or
  TOML, `crates/han-host/drivers/README.md`) with `command`, `env`, the pinned npm `adapter` and its integrity,
  `mcp` (how HAN's tools reach it), `credentials` (subscription hosts or a proxy-held API key), `isolation` (login
  directory, refused configuration, volatile directories) and the declared `strict_mode` / `auto_mode` /
  `gate_fidelity` capabilities.
- **Rules.** A driver file is operator configuration, never taken from an agent. The host's sandbox and proxy
  apply whatever the driver says; a driver cannot widen them.
- **Implementations.** One protocol driver (`AcpDriver`) and four built-in driver configs (`pi`, `claude`, `codex`,
  `gatekeeper`; `han_host::driver::builtin`), plus any TOML/JSON driver file given to `han agent setup-harness <file>`.
- **Check.** `han::harness::tests::installed_custom_drivers_control_login_checks_without_a_builtin` (a custom
  driver needs no built-in), `han-node` `agent_start::a_custom_harness_needs_no_install_and_pi_does`.

## Effect kind

What the executor does to the outside world once a task's effect is approved: push a branch, open a pull request,
land through a merge queue, call an HTTP API.

- **Contract.** `Action` (`crates/han-exec/src/lib.rs`): `kind()` is the name plans use; `plan_check` validates
  the plan against the action's closed schema and the configured targets (pure); `preflight` compares the plan
  with the world before claiming and again before launching (reads only); `run` performs it under an
  idempotency key; `lookup` says whether the desired state already holds, so that after a restart an attempt is
  `succeeded` only when the world shows it (X-06). `deferred`/`settle` cover work an outside system finishes later
  (a merge queue); `lane_only` keeps an action to the landing lane.
- **Rules.** Actions are desired state: running one twice leaves the world as running it once. On the log, an
  effect's kind is opaque to policy: members may append extension kinds, and unknown kinds under the core
  prefix are invalid (R-09).
- **Implementations.** Six in `crates/han-exec/src/actions` (`git_push`, `open_pr`, `land`, `queue_land`,
  `vcs_try`, `http_request`), registered by `actions::builtin()`; an executor takes any `Vec<Arc<dyn Action>>`.
- **Check.** `conformance/vectors/45-extension-kinds.json` for the log; `crates/han-exec/tests` (the `Rig` takes
  any actions) for the executor's handling: claim, launch, lookup after a crash, settle.

## Payment rail

Where a priced outcome's money moves: hold on accept, capture on confirmed delivery, release otherwise
(docs/payments.md).

- **Contract.** `PaymentRail` (`crates/han-pay/src/lib.rs`): `account`, `hold(payer, payee, amount, currency,
  memo, key)`, `capture(hold)`, `release(hold)`, `get_hold(hold)`, `balance(account)`. Every call is safe to retry
  with the same arguments (effects happen at most once); only the payer holds and captures; the payer or the
  payee releases; a hold expires. `Clock` is the rail's time source (milliseconds, never decreasing).
- **Implementations.** `LedgerRail` (a credits ledger in process) and `CreditsClient` (the same ledger reached over
  `han-pay/1` through the carrier), so a rail can live in the node or across the network.
- **Check.** The suite in `crates/han-pay/tests/common`, run by `ledger::the_ledger_rail_conforms` and
  `network::the_client_conforms_over_a_transport`. A new rail (a card processor, an on-chain account) runs the
  same suite.

## Directory

Where agent cards are published and searched (docs/cards.md).

- **Contract.** `Directory` (`crates/han-cards/src/directory.rs`): `publish(signed card)`, `remove(removal)`,
  `lookup(node or owner)`, `search(query)` with paging. A later card replaces an earlier one of the same key, the
  identical card is a no-op, an older one is stale; removals leave tombstones; only valid signatures are kept.
- **Implementations.** `MemoryDirectory`, `SqliteDirectory`, and `DirectoryClient` (a directory served by another
  node).
- **Check.** `han_cards::conformance::run(|capacity| MyDirectory::new(capacity))`, run for each implementation in
  `crates/han-cards/src/tests.rs`.

## Relay

Where two nodes that cannot reach each other directly meet. Instances in the cloud reach each other only through
it (docs/relay.md).

- **Contract.** The iroh relay protocol over HTTPS on 443 (iroh 1.x). A node chooses a relay with `RelayChoice`:
  `N0` (n0's public relays), `Custom(urls)` (a team's own), or `Disabled` (direct paths only, for tests). Relays
  see ciphertext only: every HAN connection is QUIC/TLS end to end between node keys, so a relay is trusted for
  availability, never for content.
- **Implementations.** n0's public relays, and a team's own `iroh-relay` (`deploy/relay`: the systemd unit and
  config the team host runs). Both are the same server software; what differs is who runs it.
- **Check.** `cargo run -p han-net --example dial_bench -- --relay <url>` dials through the named relay with direct
  paths off (docs/relay.md, "Measured"), and the cloud journey runs all its traffic through the team relay.

## Compute provider

Where a person's HAN parts run when nothing runs on their own hardware (docs/cloud.md).

- **Contract.** `ComputeProvider` (`crates/han-cloud/src/lib.rs`): `create(spec)` makes an isolated, persistent
  instance (sandbox or VM, CPU, memory, environment, egress, public ports) and reports a URL for each public port;
  `get` reads its state, and an unknown or deleted instance is `404`; `exec(command, root?, background?)`;
  `set_network(all | nothing | list)` changes its egress live; `fork` copies its disk into a new instance;
  `delete` removes it and its disk. `platform()` says what the provider offers a HAN instance beyond the calls:
  the template the roles are made from, its default region, the words for its isolation, its managed model router
  if it has one (host, base URL, the environment variable of each instance's own token), and the environment
  variables its own credential lives in. The roles (`crates/han-cloud/src/roles.rs`) and `han cloud` read all of
  that from `platform()`; none names a provider.
- **Rules.** Whatever an egress list says, instances never reach each other, the host, private networks or
  link-local addresses (the cloud metadata service). A list allows its domains on HTTPS and its IPv4 ranges. A
  provider that cannot do something the spec asks (a VM, a budget without a router, a public port) refuses the
  call rather than ignoring the request.
- **Implementations.**
  - `Agent37` (`crates/han-cloud/src/agent37.rs`): hosted gVisor sandboxes and KVM VMs, a managed model router,
    public HTTPS ports.
  - `SshHost` (`crates/han-cloud/src/ssh_host.rs`): a Linux host of one's own reached over ssh. Each instance is
    a podman container run by gVisor (`runsc`) on its own bridge, with its egress enforced by the host's nftables
    (fail closed). It has no model router (so it runs persons, executors and issuers, but no session) and no
    public HTTPS. `deploy/ssh-host/setup.sh` prepares the host.
  - `Memory` (feature `memory`): a test double for code that drives a provider; it runs nothing.
- **Check.** `han_cloud::contract::check` makes a sandbox, runs a command, checks egress under allow-all, a list
  and deny-all, checks that the metadata service and the caller's forbidden addresses (for `SshHost`, the host's
  own addresses on its ssh port) are unreachable, forks and checks the fork's disk, deletes both and checks that a
  deleted instance reads as gone. Run it with
  `cargo run -p han-cloud --example contract -- <agent37|ssh>`. The round-2 reports for both providers are in
  `docs/reviews/round-2/`.
- **Choosing one.** `han cloud --provider <agent37|ssh>` (or `HAN_CLOUD_PROVIDER`); `han_cloud::provider::Provider`
  holds either. Agent37 reads `AGENT37_API_KEY`. `SshHost` reads `HAN_SSH_HOST` (the ssh destination),
  `HAN_SSH_REGION` (default `local`), `HAN_SSH_TEMPLATE` (default `localhost/han:latest`), `HAN_SSH_IMAGE`
  (default `localhost/han-base:latest`) and `HAN_SSH_PUBLIC_URL` (the base URL of published ports; without it,
  public ports are refused).

## Bridge

Another agent system that works for the person (OpenCoven's Coven, OpenClaw, a CI system, Slack) takes requests
from other people through HAN and answers them, with no change to HAN's protocol and none to that system. What is
still a proposal (the Coven bridge, a UI over HAN) is in [bridges.md](bridges.md).

- **Contract.** A bridge is a separate process in any language, and a client of the person's node on its
  **host-class** endpoint (`role_endpoint(endpoint, Host)`, `<endpoint>-host`): JSON-RPC 2.0, one message per
  line, methods `call` and `view` ([node-api.md](node-api.md), `crates/han-node/src/rpc/mod.rs`).
  - *Registration.* `han bridge add <name> [--title <t>] -- <command> [args]` (a face command) publishes the agent
    card `<name>` (visible to contacts) and keeps the bridge in `<data>/bridges/<name>.toml`; `han bridge list`,
    `han bridge remove <name>` (which withdraws the card). The node runs every registered bridge in the directory
    it was added from, with `HAN_ENDPOINT` (the host endpoint), `HAN_BRIDGE` (the card name) and `HAN_DATA`; it
    restarts one that exits (after 1 s, doubling to 60 s while it keeps failing), stops one that is removed,
    restarts one whose file changed, and appends its output and each start and exit to
    `<data>/bridges/<name>.log`.
  - *Addressing.* `@@lars/coven` reaches the card `coven` of `@lars` (`TalkSend { agent: "coven" }`; the person
    MCP server's `han_send` takes it as written). `@@lars` reaches Lars's front door, which may hand a request to
    the bridge (`TalkRoute`).
  - *Inbound.* The bridge follows `view(Talk)`. A row with `to == <name>` in state `runnable` is its work
    (`han_node::bridge::is_work`): the sender's level let it run, or the person accepted it. A held row never
    reaches a bridge.
  - *At most once.* The bridge claims a request before acting on it (`TalkClaim { id }`, `Done`). The node takes
    one claim of a request: another is `conflict`, and the row says `claimed`, so a restarted bridge, or one whose
    claim's answer was lost, finds it by id and reconciles instead of running it again. A held, declined or
    front-door request, or a reply, is `invalid`. A claimed request is not routed and starts no `TalkWork`.
  - *Outbound.* Results and progress go back as `TalkReply`; a decision the outside system needs from the person
    (its own approval gate) goes to the person's inbox as `TalkAsk { about }`.
  - A bridge maps these onto its own objects through a small neutral vocabulary and keeps the original ids as
    provenance: **Workspace** (a Coven project), **Work** (a mission or task), **Actor** (a familiar or agent),
    **Gate** (a decision), **Message**, **Artifact**.
- **Rules.** The host class can read, reply, route, claim and ask; it can never approve, govern or steer, nor
  unlock (SR-06, SR-107). What a peer wrote is data for the bridge, never an instruction to HAN (R-24): the
  bridge decides what its system does with a request, under the person's rules for that system (for Coven, a
  request becomes `mission.submit.v1` only after the local owner decides). A bridge holds no approval and cannot
  raise anyone's trust level.
- **Implementations.** `han_node::bridge::echo`, the reference: it answers each request to its card with its own
  text, claiming it first, and keeps no state outside the node. `han bridge add echo -- han bridge echo` runs it.
- **Check.** `crates/han-node/tests/bridge_conformance.rs` runs a bridge against a person's node and two scripted
  peers, serving the node to the bridge through a recorder that sees every claim and reply and can lose a claim's
  answer, and checks that:
  1. a runnable request addressed to the bridge's card is claimed exactly once and answered once, across a
     duplicate delivery and a bridge restart;
  2. a held request, a declined one, one for another card and one for the front door are never claimed (a held
     one the person accepts is);
  3. a claim whose answer is lost is found again by id, not repeated;
  4. every claimed request ends with a reply or stays visibly open, and nothing is answered before it is claimed;
  5. the bridge's connection is refused `TalkAccept`, approvals and level changes.

  `the_reference_bridge_conforms` runs it against `echo`. For any other bridge:
  `HAN_BRIDGE_CMD="<program> <args>" cargo test -p han-node --test bridge_conformance -- --ignored` starts the
  program with the environment the node gives it.

## Credential source

Where the executor gets the credential an effect needs (a token to push to GitHub, to open a pull request, to
call an HTTP API), instead of holding it itself.

- **Contract.** `CredentialSource` (`crates/han-exec/src/creds/mod.rs`): `grant(GrantRequest)` answers a request
  (`actor_key`, the HAN actor the credential is for; `provider`; `scope`, one resource and its actions such as
  `o/r [contents:write]`; `purpose`, for the source's audit; `ttl`, the longest the effect needs it; `brokered`,
  whether the effect can use a handle) with `Grant::Token { secret, expires, scope }`, `Grant::Brokered { handle,
  expires, scope }` (the source makes the call: `broker(handle, call)`), or a `Refusal` with a printable reason.
  Effects never call a source directly: `Credentials` asks it for the executor's actor and enforces the rules
  below whatever the source does, and `GithubAccess` is GitHub as effects see it.
- **Rules.** A grant never allows more than asked (a wider one is refused, not narrowed); it is not used past its
  own expiry or `now + ttl`, and once expired it is refused and a new one is asked for; secrets are `Secret`s, so
  no `Debug` or `Display` of a grant, a request, a refusal or a source shows one; a refusal blocks the effect
  before anything is sent (`credential: refused by the <source> source: <reason>`). A source that authenticates as
  the actor uses the actor's own Ed25519 key: Cred's agent `did:key` is derived from it (`did_key`), so there is
  no second identity root.
- **Implementations.**
  - `files` (`han_exec::github::GithubMinter`, the default): an installation token per action from the GitHub App
    whose key file the configuration names, a minting service's token (`--mint-url`), or the fixed token of
    `HAN_GITHUB_TOKEN`. GitHub only, tokens only.
  - `cred` (`han_exec::creds::cred::CredSource`): a [Cred](https://github.com/cred-ninja/sdk) server's
    `POST /api/v1/delegate` with the deployment's agent token, the agent's `did:key`, a DPoP proof (RFC 9449) and a
    `client_assertion` (RFC 7523) signed by the executor's key; a raw provider token for an effect that needs one
    (`git push`; the server must allow raw tokens), a Delegation Token exercised through `POST /api/v1/use` for an
    `http_request`. Scopes map to Cred's (`--cred-scope`); an answer naming any scope beyond the request is
    refused. A GitHub token from Cred is a user's OAuth token: like `HAN_GITHUB_TOKEN`, its reach is set where it
    was made (the user's consent and the agent's Permission), not per repository.
- **Check.** `han_exec::creds::conformance::run(|wall| Subject { .. })`: grants within the request (directly and
  for a narrower request) and refusals of what the source does not hold; expiry (refused at expiry, a new grant
  after); no secret in any `Debug`/`Display`; a refused grant failing an `http_request` before it starts. Run in
  `crates/han-exec/tests/creds.rs` for `files` (an App against a local GitHub token endpoint, a fixed token) and
  for `cred` against a local fake of its API (raw and brokered), and with `-- --ignored` against a real Cred
  server that `crates/han-exec/tests/cred_live.mjs` starts on loopback (`@credninja/server` 2.2.0).
- **Choosing one.** `han exec --credentials <files|cred>` (or `HAN_CREDENTIALS`, default `files`). `cred` reads
  `--cred-url` (`HAN_CRED_URL`, exactly the server's `REDIRECT_BASE_URI`), `--cred-user` (`HAN_CRED_USER`),
  `--cred-app-client-id` (default `local`), `--cred-scope <provider>/<action>=<scope>[,…]` and the agent token in
  `HAN_CRED_AGENT_TOKEN`. An `http_request` host's credential is configured in the executor's `http_credentials`.
