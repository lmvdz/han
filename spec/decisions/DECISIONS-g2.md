# Decisions G2: passkey presence (round 33 track, cloud end state)

Input: blocker B1 of the cloud end state. A human's presence was an operating-system prompt on the node's machine
(`han-presence`: Windows Hello, Touch ID, polkit `pkcheck`; SR-106, SR-108). In the cloud nobody sits at the node, so
approvals and every locked command failed (`not unlocked: cannot run pkcheck`). Worse, an OS prompt proves presence only
to the node itself: nothing in the log shows a person approved, so a member replaying the space must trust the node.

Goal: a human approval is bound to the exact plan, signed by a WebAuthn **passkey** that never leaves the person's phone or
laptop, recorded in the space's signed log, and checked by every member on replay (R-14). A node holding only its device
key cannot produce one.

## Identity and Policy (§2, §4.3, P-18)

| # | Topic | Decision |
|---|---|---|
| G2.1 | **Passkey keys** | A human's profile may hold **passkey keys**: `key.add {keyId, publicKey, alg: "webauthn-es256", credentialId, rpId, presence}`. `publicKey` is the credential's P-256 point, uncompressed SEC1 (`04‖x‖y`, 65 bytes) in base64url; `credentialId` is the WebAuthn credential id (base64url, at most 1,366 characters); `rpId` is the relying party id (a ServerName). `alg`, `credentialId` and `rpId` come together or not at all. Ed25519 stays the default and the only entry-signing key: **a passkey key never signs an entry** (R-12: an entry whose `keyId` names one is `denied`), is never a node id (N-01) and passes no peer filter (N-02). Only a human's profile holds one (`invalid` otherwise). The profile view of a passkey key carries `alg`, `credentialId` and `rpId`. |
| G2.2 | **The passkey signs a presence attestation, not the entry** | The entry stays Ed25519-signed by the device (identity from the transport and signing key, safety floor 1). Its body carries `presence: {keyId, authenticatorData, clientDataJSON, signature}`: a WebAuthn assertion by the passkey `keyId` of the author's own profile. This keeps Policy pure (the assertion is in the body, which Policy reads) and makes "approval keys never leave the passkey" true: the node can compute the challenge but cannot sign it. Making the passkey sign the entry itself was rejected: Policy never reads `sig` (R-25), so a member could not tell a passkey approval from a device one without a second, Log-only signature scheme, and every Ed25519 path (outbox, ids, R-01) would fork. |
| G2.3 | **The challenge is the whole entry** | `challenge = sha256("han-presence-v1\n" ‖ JCS(entry minus sig, with body.presence replaced by {keyId: presence.keyId}))` (vectors' `id` is left out as for ids). It binds the space, kind, author, device `keyId`, the body (for an approval: the proposal, the `planDigest`, `expiresAt`, `evidence`), `contentHash` (the note), `refs`, `seen`, `nonce` and `time`, and which passkey signs. So an assertion fits exactly one entry, and that entry's id is fixed: replaying it is R-01's dedupe, and moving it to another plan, proposal, space, approver or expiry changes the challenge. Policy reads `nonce`, the header `time` and `contentHash` **only** to compute this hash (R-25 amended); it never judges them. |
| G2.4 | **Verification (pure, P-18)** | With `k` the passkey `keyId` names: (1) `k` is a passkey key of the author's pinned profile with status `valid` (for a first passkey, below, the key in the body); (2) `authenticatorData` is at least 37 bytes, its first 32 are `sha256(k.rpId)`, and its flags have **UP** (0x01) and **UV** (0x04) set; (3) `clientDataJSON` begins with exactly the bytes `{"type":"webauthn.get","challenge":"` ‖ base64url(challenge) ‖ `"` (the WebAuthn serialization of CollectedClientData, which Level 3 §5.8.1.2 lets a verifier check by prefix; no JSON parser, so no parser can disagree); (4) `signature` is strict DER (`30 L 02 Lr r 02 Ls s`, short lengths, minimal integers, nothing after), `1 ≤ r, s < n` and **low-S** (`s ≤ (n−1)/2`); (5) ECDSA P-256 over SHA-256 verifies `signature` on `authenticatorData ‖ sha256(clientDataJSON)`. The three byte strings are canonical base64url of at most 1,024, 1,024 and 72 bytes (`invalid` otherwise, a shape check); any failure of (1)–(5) is `denied`. The origin and the signature counter are not checked: the rpId hash binds the assertion to the relying party, and synced passkeys report a counter of 0. Authenticators emit high-S half the time: the node normalizes `s` to `n − s` before it embeds the assertion, which keeps the encoding unique (no malleated replay) without a second touch. |
| G2.5 | **Passkey-bound humans (P-18)** | A human is **passkey-bound** when its pinned profile holds a passkey key, valid or revoked (a ratchet: revoking the last one does not bring device approvals back). A passkey-bound author's entry of these kinds needs a valid `presence`, else `denied`: `effect.approve` (a guard's too), `policy.set`, `space.move`, `agent.unguard`, `member.set` except leaving (`{actor: author, role: "none"}`, which only gives up authority), and in a profile space `key.add`, `key.revoke` and the operator's `member.set`. A `key.add` of a passkey by the actor needs `presence` even before the profile is bound: by a valid passkey of the profile, or, when the profile has no valid one, by the new key itself (proof of possession and of its `rpId`). `@:S` (account recovery) needs none (§7.5 unchanged). `presence` on any other kind is `invalid` (closed bodies); on a listed kind it must verify even where it is not required. |
| G2.6 | **Where in the order** | Common step 3a, right after the author's key (step 3): the author's key is not a passkey (`denied`), then G2.5 and G2.4. It reads only the entry and `ctx.profiles[author]`. |
| G2.7 | **Claims (E3)** | An approval in the state records `presence: <passkey keyId>` when it carried one. A candidate (and a guard's approval) is **usable** only if its signing key is valid and, in the profile pinned for the claim: it recorded a presence key that is still `valid`, or its author is not passkey-bound. So revoking a passkey withdraws the open approvals it signed, as revoking a device key does (R-12), and an approval made before its author bound a passkey no longer counts. P-01 pins candidates up to the *n*-th usable one by this same test. |
| G2.8 | **What needs no presence** | `space.create` (P-03: it makes the author owner of a new space and gives no authority over anything that exists; every approval and governance entry in it then needs the passkey), proposals, claims, outcomes, tasks, messages, sessions, cancels, redactions, checkpoints. Agents and services never need presence: their approvals count only where P-17 lets a machine count. |

## Interactions

- **Guarded agents (P-15).** A guard is an operator, a human: its approvals need presence like any other. A guarded agent
  still may not approve (step 8 is unchanged and comes after 3a).
- **Separation of duties.** `separateApprover`, `needs` and tier 3's two distinct humans count authors, and each author's
  approval now needs that author's own passkey; two approvals by one person's two devices are still one author.
- **Revocation.** A passkey is revoked with `key.revoke`, which for a bound human needs presence of a valid passkey (it may
  be the one revoked). A node holding only device keys therefore can neither add its own "passkey" (needs an existing
  one's assertion) nor remove the person's (needs one too) nor approve. Revoking the last valid passkey leaves approvals
  impossible until a new one is added by proof of possession: that re-opens first use, and only the person (with a
  passkey) or `@:S` can cause it.
- **Replay.** By construction (G2.3): an assertion fits one entry id; R-01 answers a resend with the stored receipt; low-S,
  strict DER and canonical base64url leave no second encoding. An approval consumed by a claim cannot be re-armed with its
  old assertion. A repeatable effect's next attempt needs a fresh approval and so a fresh touch.
- **Replay by any member (R-14).** Verification needs only the entry and the pinned profile view, so a verifier replaying
  Policy re-checks every assertion; the profile space records each passkey's `publicKey`, `credentialId` and `rpId`.

## Node (SR-106, SR-108)

Built: `han-presence::passkey` (pure) and the `han-node` wiring below (`crates/han-node/src/passkey_flow.rs`).

- `han-presence` gains a **passkey backend** (`presence.backend = passkey`): no operating-system prompt. For an approval the
  node builds the unsigned entry, computes its challenge (one per valid passkey: the challenge binds which passkey signs)
  and answers `presence_required` carrying a **passkey request** `{pending, rpId, options: [{keyId, credentialId,
  challenge}], summary}`; the face runs `navigator.credentials.get` (`userVerification: "required"`) and sends the
  assertion with `pending`; the node checks it against its own actor's profile (the same pure function as Policy),
  normalizes S, embeds it, signs with the device key and appends. A pending request is held in memory for the prompt
  timeout and used once. A passkey is registered the same way (`key.add` with its own assertion). A face unlock (SR-108) on
  this backend is a passkey assertion over `sha256("han-unlock-v1\n" ‖ node id ‖ "\n" ‖ connection nonce)`.
- A node with no backend, or one whose backend cannot run, refuses: never allows by default (the `passkey` backend's OS
  check is a `DenyAll`). OS backends stay as optional local backends for a node on the person's own machine.
- `han space create` with no ticket was never locked (SR-108 lists governance, trust in a home and steering) and needs no
  presence in the log (G2.8), so it needs no person. With a home ticket it pins trust in a home, which SR-108 locks: on a
  cloud node it is to be unlocked by the passkey path above, not by `pkcheck`.

## Changes

- Spec: `architecture.md` §2, §4.3 (N-01, R-12), §4.2 (R-25), §5, §6.1 (common step 3a), P-08, P-07 E3, new P-18, §10;
  `han.ts` (`Presence`, `ProfileKey`, `key.add`, the presence kinds' bodies, `ProfileView.keys`, approvals' `presence`).
- `ref/p256.py` (P-256, strict DER, low-S, RFC 6979 signing for generators), `ref/policy.py` (P-18, E3), `ref/wire.py`
  (Log: a passkey `publicKey` is a curve point; a passkey `keyId` signs nothing, `denied`), `ref/make_vectors.py` (vectors
  `passkey-*`), `ref/mutate_vectors.py` (18 P-18 mutations).
- Witnesses: `witnesses/cleanroom-ts/presence.ts` and `policy.ts`; `witnesses/impl-py` imports `ref/` unchanged.
- Rust: `crates/han-core` (`policy::presence`, `p256` 0.14; Log: passkey keys in `Entry::validate`),
  `crates/han-seq` (pinned views carry passkey fields; a passkey is no node id and signs no entry),
  `crates/han-presence` (`passkey`: challenge, embed with low-S normalization, unlock challenge, pending store;
  `BackendChoice::Passkey`), `crates/han-node` (`passkey_flow.rs`; `NodeError::PresenceRequired.passkey`,
  `PasskeyRequest`, `PasskeyOption`, `PasskeyAssertion`; commands `PresenceAnswer` and `PasskeyAdd`;
  `NodeApi::passkey_presence`/`passkey_unlock`; `unlock {passkey}` in `rpc/server.rs`;
  `RpcClient::unlock_with_passkey`; `tests/passkey.rs`).

## The node API for a web face

1. A command that needs the person (on a `passkey` node: `EffectApprove`, `MemberSet` except leaving, `PolicySet`, device
   and key changes, `PasskeyAdd`) fails with `presence_required` whose `passkey` member is a `PasskeyRequest`
   `{pending, rp_id, options: [{key_id, credential_id, challenge}], summary}` (byte strings base64url; `challenge` is
   32 bytes). Nothing is signed yet.
2. The face shows `summary` (and the plan it fetched, P-08) and calls `navigator.credentials.get({publicKey: {challenge:
   b64u(option.challenge), rpId: rp_id, allowCredentials: [{type: "public-key", id: b64u(option.credential_id)}],
   userVerification: "required"}})` for the option of a passkey it holds.
3. It sends `call(PresenceAnswer {pending, key_id, authenticator_data, client_data_json, signature})` with the
   response's three byte strings base64url (signature as given, DER; the node makes it low-S). The answer is the
   entry's (`Receipt`, `Queued`, or the home's refusal). A request is answered once, within the presence timeout.
4. `PasskeyAdd {key_id, public_key, credential_id, rp_id}` registers a credential from `navigator.credentials.create`
   (`public_key`: the uncompressed P-256 point, 65 bytes); its request is signed by the new credential itself while the
   profile has no valid passkey, else by an existing one.
5. Face unlock (SR-108): JSON-RPC `unlock` with no params returns `{passkey: PasskeyRequest}`; the face answers on the
   **same connection** with `unlock {passkey: PasskeyAssertion}` and gets `{window_ms}`.

## Status

Open: a web face that drives these calls; `han node presence --backend passkey` needs no code beyond the parsed
setting. On the passkey backend a governing face command is unlocked by one passkey touch and its log entry asks for a
second (per entry); merging the two is left for later.
