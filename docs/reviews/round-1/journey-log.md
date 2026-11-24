# Round 1: the cloud journey, a running log

The gate is `deploy/journey/journey.py`: the whole journey on Agent37 through the product's own surfaces. This log
keeps each attempt's failures and fixes. Nothing here claims a green run that did not happen.

## Attempt 0 (2026-11-24): exploration and fixes before the first full run

Live, at HEAD b08dd60 plus the uncommitted changes below:

- `han cloud person up --name lars` took 15.8 s (instance `myop09rp0t`). The face enrolled a passkey with its
  setup link, and sign-in worked, from a headless Chrome holding a virtual CTAP2 authenticator (internal, UV)
  driven over CDP by `journey.py`'s stdlib WebSocket client. The instance was deleted afterwards, and the
  provider's instance list was empty. Wallet $4.989719 before, $4.987545 after.
- Running `han agent setup-harness pi --dir /opt/han/pi` in the instance failed with "npm not found next to node".
  The template's adapter could not be recorded without npm and network, so no agent could start on a cloud
  person's node.

Found by reading the code against the journey (none of these could have passed live):

| # | Gap | Fix | Test |
|---|---|---|---|
| 1 | `setup-harness` reinstalls an adapter that is already at the pinned version and integrity. It needs npm and the network, which the template does not have | `apps/han/src/harness.rs` `pinned_install`: an installation at the pinned version and integrity is recorded as it is. The driver snapshot goes under the data directory | `harness::tests::an_install_at_the_pinned_version_and_integrity_is_reused` |
| 2 | A cloud person has no agents. Nothing makes the gatekeeper or a worker, registers it, or records its harness. The front door's cards file is never written | `crates/han-cloud/src/roles.rs` `person_agent_lines`: at every start the script makes `@gatekeeper` and `@coder` (keys in the instance, profiles at the person's home with the person as operator, harness settings) and the gatekeeper's `cards.json` naming the worker and its price | `roles::tests::a_person_gets_a_front_door_and_a_worker_before_the_node_starts`, `cloud::tests::the_cloud_names_agree_with_the_host_and_the_node` |
| 3 | The front door launched by the node would dial n0's relays, because `HAN_RELAY` was unset. Those relays are not on the instance's allow-list | `export HAN_RELAY="$RELAY"` in the person's start script | same test |
| 4 | There is no place for the credits issuer to run | `han cloud credits up/grant/balance/down`, role `Issuer` (egress: the relay only) | `roles::tests::the_issuer_reaches_only_the_relay_and_grants_by_node_id`, `orchestrate::tests::the_credits_issuer_comes_up_and_names_itself` |
| 5 | An agent cannot propose `queue.land`. The host knows only git_push/open_pr/land/try/http_request | `crates/han-host/src/host.rs` kind `queue_land` (`queue_land_plan`), and the propose tool's schema and description (`crates/han-mcp/src/tools.rs`) | `host::tests::a_queue_land_plan_carries_only_what_the_merge_queue_takes` |
| 6 | The gatekeeper never learns that started work ended, so it cannot deliver | `han_mcp::{Work, work_query, work_by_task}`. `talk_inbox` shows each request's `work` and `work_ended` and lists ended work as pending. The front-door host also watches the `Effects` view, so a change in the work is a turn. The prompt has a deliver step | `front_door::tests::the_work_on_a_request_ending_is_news_about_it` |
| 7 | The face cannot join with an invite link, confirm an agent as its operator, add a member, start an agent or create a Trusted team space. A plain space has no approval rule, so nobody could approve `queue.land` | `apps/han-web/assets/{index.html,app.js}`: Join, Agents drawer, Repository field on New space (→ `space_create_trusted`) | not yet run (`cargo test -p han-web`, `node apps/han-web/tests/js/lib.test.mjs`) |

Still open:

- **Replay (step 7)**: no verifier exists (`crates/han-seq/src/verify.rs` says replaying Policy is "the verifier's
  job (M4)"). A member's `node.db` has the records, but not always the pinned profiles of other actors' homes.
  The verifier still has to be written.
- **The gatekeeper takes the space and repository from the requester's text** (as values; the node checks that the
  space is followed). The prompt now says so. A tool that lists the spaces shared with the sender would remove
  this.
- **The gatekeeper runs with `--sandbox none --allow-advisory` beside the person's node**: the instance has no
  bwrap.
- The template has not been republished with these changes. The release build on omp-vps (`~/han-src`, with the
  changed files synced) finished in 4 m 37 s; publishing it with `deploy/agent37/build.sh` is the next step.

## Between attempts 0 and 1: what the run needs that was missing

- **Cross-home membership has no federation.** `han seq` installs no profile directory, and `.han.home.arpa` servers
  have no well-known, so a home never learns the profile of an actor from another server. G1's invite link enrolls
  same-server actors only. Decision: a team shares one home. `han cloud person up --team <instance>` makes a
  member's instance with no home of its own: the person's and their agents' keys are made in the instance, and
  their profiles are registered at the team home by the orchestrator
  (`crates/han-cloud/src/orchestrate.rs` `person_up`, `roles::team_profiles`; tests
  `a_team_member_runs_no_home_and_is_registered_at_the_teams`, `a_team_members_server_is_the_one_its_home_json_names`).
- **Replay (step 7).** Written: `han_net::replay_space` (`crates/han-net/src/replay.rs`) and `han replay <space>`
  (`apps/han/src/replay.rs`). For every record it checks the chain, rebuilds each pinned profile view from the profile
  space's verified chain at exactly the pinned seq, checks the entry's signature under the pinned key, asks Policy
  `decide` (it must be `allow`) and folds. `--follow` asks the node to follow profile spaces it lacks. Tests
  (`crates/han-net/tests/replay.rs`, against a real in-process home): a member's copy replays to the home's exact
  state; a copy with a record cut out, or short of a pinned profile, is refused; a claim forged by a dishonest home
  (its receipt signed with the home's key) is refused at that record with Policy's verdict.

## Attempt 1 (19:05 UTC): step 1 green, step 2 red

Step 1 (issuer, Lars, Sam on Lars's team home, grant, both passkeys enrolled and signed in) took 85 s. Step 2 failed:
Sam never got Lars as a contact. Cause: Sam was never admitted. The invite's auto-admit is a `member.set` the
node signs alone, but a passkey node needs the person's passkey for every membership. The refusal was dropped
silently (`crates/han-node/src/sync.rs` `auto_admit`).

Fixes:
- The face shows the owner's `Admission` rows (already in the `Approvals` view, never drawn) with **Admit**, signed with
  the passkey (`apps/han-web/assets/app.js` `admission`). `auto_admit` now logs why it could not admit.
- Exploring by hand also showed:
  - **Agent name collision on a team home.** Every person's agents were `@gatekeeper:<server>` and
    `@coder:<server>`. Lars's start script registered them first, so Sam's registration silently "succeeded" with
    Lars as operator, and Sam's confirmation was then refused ("not a member's device").
  - Fixes: agents are `@<person>-gatekeeper` and `@<person>-coder` (`PersonPlan::agent_actor`), and
    `Home::register` refuses to register a taken actor again with another key, kind or operator
    (`crates/han-seq/src/home.rs`; test `registering_a_taken_actor_with_another_operator_or_key_is_refused`).
  - The face's Confirm no longer fails when the profile is already followed.
  - The script opened folded sections by toggling them, and so closed them the second time (script fix).
- **han-talk between cloud nodes failed**: "dial: No addressing information available". A contact is known by its
  node id only, and n0 discovery is outside every instance's allow-list. Fix: a target with no address and no relay
  is looked for on the node's own relays, the team relay (`crates/han-node/src/talk.rs` `with_own_relays`; test
  `a_peer_known_by_its_id_alone_is_looked_for_on_our_relays`).
- Template republished as revision 3 with all of the above.

## Attempt 2 (19:36 UTC): steps 1 and 2 green, step 3 red

Step 2 went through: one invite link, Lars admits Sam from the face, they are contacts, Lars raises Sam to
`trusted`, Sam confirms his two agents, Sam's front door is started in his own space, `@sam-coder` becomes a member
of Lars's space, `han cloud executor up`, Lars confirms the executor and makes it a member, and the broker runs.
Step 3: Sam accepted the held request from his face, but no quote arrived in 15 minutes.

Cause, found by probing the instance:
- The front door's session was `stale`. pi-acp 0.0.34 hangs in `session/new`: it asks pi for
  `get_available_thinking_levels`.
- The template's pi CLI (`@mariozechner/pi-coding-agent@0.73.1`) does not know that command, and its "Unknown
  command" answer carries no request id, so the adapter waits forever.
- `pi -p` and `get_state` work, and the model router answers with the instance's token.
- `@earendil-works/pi-coding-agent@0.87.1` (two days before pi-acp 0.0.34) has the command and answers unknown
  commands with their id.
- The same hang would stop every cloud worker session.

Fix: `deploy/agent37/Dockerfile` pins `@earendil-works/pi-coding-agent@0.87.1`. **Not yet built or run.**

While diagnosing, a probe with `NODE_DEBUG=child_process` printed one session instance's own router token
(`AGENT37_MANAGED_TOKEN`) into the operator's tool output. It is budget-capped and died with the instance
(deleted). No provider key or GitHub token was printed.

Spend so far: wallet $4.989719 → $4.970697 (about $0.02). After attempt 2 every instance was deleted, including
those kept for diagnosis, and the provider's list is empty.
