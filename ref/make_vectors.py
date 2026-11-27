"""Writes conformance/vectors/*.json. Expectations below are hand-written from spec/core/architecture.md, NOT computed by policy.py.
Each vector is fully expanded (every entry field, every profile, the full policy), so a stranger needs no macros.
"""
import copy, hashlib, json, os
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "conformance", "vectors")
BASE = datetime(2026, 10, 10, 12, 0, 0, tzinfo=timezone.utc)
S = "s1:a.example"
O, M, P, X, G, Z, BOT, OP = "@o:a.example", "@m:a.example", "@p:b.example", "@x:c.example", "@g:a.example", "@z:d.example", "@bot:b.example", "@op:b.example"

def policy(**kw):
    p = {"visibility": "members", "join": "invite", "membersMayInvite": False, "allowAgents": "any", "approvals": [],
         "separateApprover": False, "budget": None, "maxDelegationDepth": 4, "minDurability": "local", "launchWindow": 30, "extensionsMinRole": "member", "sessions": {"watch": "member", "read": "member", "steer": "owner", "modes": ["auto", "guarded"]},
         "servers": {"deny": []}}
    p.update(kw); return p

def human(keys=None):
    return {"actorKind": "human", "operatorConfirmed": False, "keys": keys or {"k1": {"publicKey": "pk", "status": "valid"}}}

def E(id, kind, author, body, *, key="k1", refs=None, space=S):
    return {"id": id, "v": 1, "space": space, "kind": kind, "author": author, "keyId": key, "body": body,
            "contentHash": "", "refs": refs or [], "seen": 0, "nonce": "n-" + id, "time": "2026-10-10T12:00:00Z"}

def own_guards(actor, expect):
    return expect if "guards" in expect else dict(expect, guards=[actor] if expect["guarded"] else [])

class V:
    def __init__(self, name, rules, desc):
        self.v = {"name": name, "rules": rules, "description": desc, "profiles": {}, "steps": []}
        self.t = 0
        self.heads = {}                  # space → seq of its last allowed entry (for `seen`)
    def prof(self, actor, view):
        self.v["profiles"][actor] = view; return self
    def step(self, entry, expect, *, dt=1, at=None, check=None, profiles=None, predecessor=None, note=None):
        self.t = at if at is not None else self.t + dt
        st = {"entry": entry, "time": (BASE + timedelta(seconds=self.t)).strftime("%Y-%m-%dT%H:%M:%SZ"), "expect": expect}
        if check: st["check"] = check
        if profiles: st["profiles"] = profiles
        if predecessor: st["predecessor"] = predecessor
        if note: st["note"] = note
        if expect == "allow": self.heads[entry["space"]] = self.heads.get(entry["space"], 0) + 1
        self.v["steps"].append(st); return self
    def ung(self, id, author, agent, space=S):
        """A guard's `agent.unguard {agent}`: it ends the agent's own guarded choice (P-15)."""
        return E(id, "agent.unguard", author, {"agent": agent}, space=space)
    def read(self, actor, seq, expect, space=S):
        self.v["steps"].append({"read": {"space": space, "actor": actor, "seq": seq}, "expect": expect}); return self
    def access(self, actor, session, expect, space=S):
        self.v["steps"].append({"sessionAccess": {"space": space, "actor": actor, "session": session}, "expect": expect}); return self
    def guard(self, actor, expect, space=S):
        """guardStatus; `guards` (round 32, Z1), when the expectation leaves it out, is the actor alone if guarded: no carrying."""
        self.v["steps"].append({"guardStatus": {"space": space, "actor": actor}, "expect": own_guards(actor, expect)}); return self
    def actors(self, entry, expect, pinned=None):
        """relevantActors at the current time; `pinned`: only these actors' profiles are known yet (the sequencer's first rounds, P-01)."""
        st = {"relevantActors": entry, "time": (BASE + timedelta(seconds=self.t)).strftime("%Y-%m-%dT%H:%M:%SZ"), "expect": expect}
        if pinned is not None: st["pinned"] = pinned
        self.v["steps"].append(st); return self
    def guard_view(self, actor, view, expect):
        """guardStatus on a `state {agent}` reply as is (GuardInput is `{policy, guarded, tasks}`, which both the state and the reply satisfy)."""
        self.v["steps"].append({"guardStatus": {"view": view, "actor": actor}, "expect": own_guards(actor, expect)}); return self
    def done(self):
        names = set()
        for st in self.v["steps"]:
            e = st.get("entry") or st.get("relevantActors")
            if e:
                names.add(e["author"])
                b = e["body"]
                for f in ("actor", "executor"):
                    if f in b: names.add(b[f])
                for a in b.get("to", []): names.add(a)
            if "read" in st: names.add(st["read"]["actor"])
        for n in sorted(names):
            if n not in self.v["profiles"]:
                self.v["profiles"][n] = human() if not n.startswith("@x") else dict(human(), actorKind="service")
        kinds = {a: p["actorKind"] for a, p in self.v["profiles"].items()}
        def kind_of_approvals(x):
            """An approval in the state records its author's actorKind (P-08, round 30): it is copied from the author's profile, an
            input of the vector, so the checks below need not repeat it."""
            if isinstance(x, list): return [kind_of_approvals(y) for y in x]
            if isinstance(x, dict) and {"id", "author", "keyId"} <= set(x) and "actorKind" not in x:
                return dict(x, actorKind=kinds.get(x["author"], "human"))
            return x
        for st in self.v["steps"]:
            if "check" in st: st["check"] = {k: kind_of_approvals(x) for k, x in st["check"].items()}
        return hexify(self.v)

def create(pol=None, author=O, id="C"):
    return E(id, "space.create", author, {"policy": pol or policy()})

def ms(id, author, actor, role): return E(id, "member.set", author, {"actor": actor, "role": role})

def team(v, pol=None):
    """owner O; members M, P; executor X as member."""
    v.step(create(pol), "allow")
    v.step(ms("m1", O, M, "member"), "allow").step(ms("m2", O, P, "member"), "allow").step(ms("m3", O, X, "member"), "allow")
    return v

def prop(id, author=P, action="git.push", cost=None, repeatable=False, task=None, executor=X):
    b = {"executor": executor, "action": action, "planDigest": digest_of(id), "repeatable": repeatable}
    if cost: b["cost"] = cost
    if task: b["task"] = task
    return E(id, "effect.propose", author, b)

def claim(id, pr, attempt=1, author=X, instance="k1", key="k1", window=30):
    return E(id, "effect.claim", author, {"proposal": pr, "attempt": attempt, "instance": instance, "window": window}, key=key)

def outc(id, cl, result, started, author=X, cost=None, key="k1"):
    b = {"claim": cl, "result": result, "started": started}
    if cost: b["cost"] = cost
    return E(id, "effect.outcome", author, b, key=key)

def appr(id, pr, author=O, digest=None, expires=None):
    b = {"proposal": pr, "planDigest": digest_of(digest or pr)}
    if expires: b["expiresAt"] = expires
    return E(id, "effect.approve", author, b)

USD = lambda n: {"unit": "USD-cent", "amount": n}
ACCEPT = {"keyId": "h1", "sig": "signature-checked-by-Log-and-mirrors"}   # Policy checks only its shape (§7.3)

def NEST(n):
    """n nested objects around 1: {"a": {"a": … 1}} (n = 0 gives 1)."""
    v = 1
    for _ in range(n): v = {"a": v}
    return v

def digest_of(label):
    return hashlib.sha256(("plan:" + label).encode()).hexdigest()

def receipt(space, seq, label):
    """A structurally complete Receipt (signatures are not checked by Policy; see ref/wire.py)."""
    return {"space": space, "seq": seq, "id": label, "prev": "0" * 64, "home": space.split(":")[1], "homeKey": "h1",
            "time": "2026-10-10T12:00:00Z", "durability": "local", "profiles": {}, "homeSig": "sig"}

ID_FIELDS = ("proposal", "claim", "task", "parent", "target", "session")

def hexify(vec):
    """Replace symbolic entry labels by 64-hex ids everywhere; keep the mapping in vec['ids'] for readers."""
    labels = set()
    for st in vec.get("steps", []):
        e = st.get("entry") or st.get("relevantActors")
        if e: labels.add(e["id"])
    h = {l: hashlib.sha256(("id:" + l).encode()).hexdigest() for l in sorted(labels)}
    def fix_entry(e):
        e["id"] = h[e["id"]]
        e["refs"] = [h.get(r, r) for r in e["refs"]]
        for f in ID_FIELDS:
            if f in e["body"] and e["body"][f] in h: e["body"][f] = h[e["body"][f]]
        ch = e["body"].get("change")
        if isinstance(ch, dict) and ch.get("revertOf") in h: ch["revertOf"] = h[ch["revertOf"]]    # A2: a revert names a proposal
        if "succeeds" in e["body"]:
            t = e["body"]["succeeds"]["through"]
            t["id"] = h.get(t["id"], t["id"])
    def fix_val(v):
        if isinstance(v, str): return h.get(v, v)
        if isinstance(v, dict): return {h.get(k, k): fix_val(x) for k, x in v.items()}
        if isinstance(v, list): return [fix_val(x) for x in v]
        return v
    for st in vec.get("steps", []):
        if "entry" in st: fix_entry(st["entry"])
        if "relevantActors" in st: fix_entry(st["relevantActors"])
        if "sessionAccess" in st: st["sessionAccess"]["session"] = h.get(st["sessionAccess"]["session"], st["sessionAccess"]["session"])
        if "check" in st:
            st["check"] = {".".join(h.get(seg, seg) for seg in k.split(".")): fix_val(v) for k, v in st["check"].items()}
    vec["ids"] = {l: h[l] for l in sorted(labels)}
    return vec
VECTORS = []
add = VECTORS.append

# ── R-09 / R-05 / P-11 basics ──
v = V("create-once", ["P-11", "R-09"], "space.create only at seq 1; creator becomes owner")
v.step(create(), "allow", check={"roles.@o:a.example": "owner", "head": 1})
v.step(E("C2", "space.create", O, {"policy": policy()}), "invalid")
add(v.done())

v = V("closed-bodies", ["R-09"], "unknown, missing or ill-typed body fields are invalid")
team(v)
v.step(E("bad1", "message", M, {"to": [], "extra": 1}), "invalid", note="unknown field")
v.step(E("bad2", "task", M, {"budget": USD(5)}), "invalid", note="missing to")
v.step(E("bad3", "effect.propose", P, {"executor": X, "action": "a", "planDigest": "d", "repeatable": "yes"}), "invalid", note="repeatable not boolean")
v.step(E("bad4", "task", O, {"to": [M], "budget": {"unit": "USD-cent", "amount": 1.5}}), "invalid", note="non-integer amount")
v.step(E("bad5", "member.set", O, {"actor": "not-an-actor", "role": "member"}), "invalid")
add(v.done())

v = V("refs-and-seen", ["R-05"], "refs must resolve in this space; seen must not exceed head")
team(v)
v.step(E("r1", "message", M, {}, refs=[hashlib.sha256(b"absent").hexdigest()]), "invalid", note="well-formed id not in this space")
e = E("r2", "message", M, {}); e["seen"] = 99
v.step(e, "invalid")
v.step(E("r3", "message", M, {}, refs=["C"]), "allow")
add(v.done())

v = V("revoked-author-key", ["R-12"], "an entry signed by a revoked key is denied")
team(v)
v.step(E("k", "message", M, {}), "denied", profiles={M: human({"k1": {"publicKey": "pk", "status": "revoked"}})})
add(v.done())

# ── P-03 membership ──
v = V("membership-rules", ["P-03", "P-04"], "invites, demotion, last owner, self-leave")
v.step(create(), "allow").step(ms("a", O, M, "member"), "allow")
v.step(ms("b", M, G, "guest"), "denied", note="membersMayInvite is false")
v.step(E("pol", "policy.set", O, {"policy": policy(membersMayInvite=True)}), "allow")
v.step(ms("c", M, G, "guest"), "allow", note="invite target with no role")
v.step(ms("d", M, O, "guest"), "denied", note="member may not demote owner")
v.step(ms("e", M, G, "member"), "denied", note="invite only when target has no role")
v.step(ms("f", O, O, "none"), "denied", note="last owner cannot leave")
v.step(ms("g", G, G, "none"), "allow", check={"roles": {O: "owner", M: "member"}}, note="self-leave")
add(v.done())

v = V("open-join-and-ban", ["P-03"], "open join; banned actors cannot rejoin or self-unban")
v.step(create(policy(join="open")), "allow")
v.step(ms("j", Z, Z, "member"), "allow")
v.step(ms("j2", Z, Z, "owner"), "denied", note="open join is member only")
v.step(ms("b", O, Z, "banned"), "allow")
v.step(ms("u", Z, Z, "none"), "denied", note="banned cannot self-leave to escape ban")
v.step(ms("j3", Z, Z, "member"), "denied")
add(v.done())

v = V("agents-need-operator", ["P-03", "R-12"], "allowAgents with-operator requires a confirmed operator")
v.prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": False, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.step(create(policy(allowAgents="with-operator")), "allow")
v.step(ms("a", O, BOT, "member"), "denied")
v.step(ms("b", O, BOT, "member"), "allow", profiles={BOT: {"actorKind": "agent", "operator": OP, "operatorConfirmed": True,
                                                           "keys": {"k1": {"publicKey": "pk", "status": "valid"}}}})
add(v.done())

v = V("agents-none", ["P-03"], "allowAgents none refuses agents")
v.prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.step(create(policy(allowAgents="none")), "allow").step(ms("a", O, BOT, "member"), "denied")
add(v.done())

v = V("server-deny", ["P-03", "P-02"], "denied servers can neither join nor author")
v.step(create(policy(servers={"deny": ["d.example"]})), "allow")
v.step(ms("a", O, Z, "member"), "denied")
v.step(E("m", "message", Z, {}), "denied")
add(v.done())

# ── P-02 read ──
v = V("read-rights", ["P-02"], "members read; former members read up to removal; servers read via their members")
team(v)
v.step(ms("rm", O, M, "none"), "allow")
v.read(M, 3, True).read(M, 6, False).read(Z, 1, False).read(P, 6, True)
v.read("@:b.example", 6, True).read("@:d.example", 2, False)
add(v.done())

v = V("role-history-is-capped", ["P-02"], "roleHistory keeps the 64 most recent intervals per actor; a seq in a dropped interval is no longer readable (fails closed)")
team(v)                                           # M holds a role from seq 2
v.step(ms("r0", O, M, "none"), "allow")           # interval [2,5)
for k in range(1, 71):                            # interval k is [4+2k, 5+2k)
    v.step(ms(f"a{k}", O, M, "member"), "allow").step(ms(f"r{k}", O, M, "none"), "allow")
v.read(M, 2, False).read(M, 16, False).read(M, 18, True).read(M, 17, False).read(M, 144, True).read(M, 145, False)
add(v.done())

v = V("read-public", ["P-02"], "public spaces are readable by anyone")
v.step(create(policy(visibility="public")), "allow").read(Z, 1, True)
add(v.done())

# ── P-05 tasks & P-06 budgets ──
v = V("tasks-and-delegation", ["P-05", "P-04"], "who may create, update, cancel and delegate tasks")
team(v, policy(maxDelegationDepth=1))
v.step(ms("g", O, G, "guest"), "allow")
v.step(E("t0", "task", G, {"to": [M]}), "denied", note="guests cannot create tasks")
v.step(E("t1", "task", M, {"to": [Z]}), "denied", note="assignee holds no role")
v.step(E("t2", "task", M, {"to": [P]}), "allow")
v.step(E("t3", "task", M, {"to": [X], "parent": "t2"}), "denied", note="only an assignee delegates")
v.step(E("t4", "task", P, {"to": [X], "parent": "t2"}), "allow", check={"tasks.t2.depth": 0, "tasks.t4.depth": 1})
v.step(E("t5", "task", X, {"to": [M], "parent": "t4"}), "denied", note="depth 2 > maxDelegationDepth 1")
v.step(E("u1", "task.update", M, {"task": "t2", "state": "progress"}), "denied", note="not an assignee")
v.step(E("c1", "task.cancel", X, {"task": "t2"}), "denied", note="not asker or owner")
v.step(E("c2", "task.cancel", M, {"task": "t2"}), "allow", check={"tasks.t2.cancelRequested": True, "tasks.t2.open": True})
v.step(E("u2", "task.update", P, {"task": "t2", "state": "cancelled"}), "allow", check={"tasks.t2.open": False, "tasks.t2.state": "cancelled"})
v.step(E("u3", "task.update", P, {"task": "t2", "state": "progress"}), "denied", note="closed")
add(v.done())

v = V("task-budgets", ["P-05", "P-06"], "reservation from space and parent; refund on close")
team(v, policy(budget=USD(1000)))
v.step(E("t1", "task", O, {"to": [P], "budget": USD(600)}), "allow", check={"budgetLeft": USD(400)})
v.step(E("t2", "task", O, {"to": [P], "budget": USD(600)}), "denied", note="exceeds space remainder")
v.step(E("t3", "task", O, {"to": [P], "budget": {"unit": "EUR-cent", "amount": 1}}), "denied", note="unit must be the space's unit")
v.step(E("c1", "task", P, {"to": [X], "parent": "t1"}), "denied", note="child of budgeted task needs budget")
v.step(E("c2", "task", P, {"to": [X], "parent": "t1", "budget": USD(700)}), "denied", note="exceeds parent remainder")
v.step(E("c3", "task", P, {"to": [X], "parent": "t1", "budget": USD(200)}), "allow", check={"tasks.t1.left": USD(400)})
v.step(E("c4", "task", P, {"to": [X], "parent": "t1", "budget": USD(200)}), "allow", check={"tasks.t1.left": USD(200)})
v.step(E("d3", "task.update", X, {"task": "c3", "state": "done"}), "allow", check={"tasks.t1.left": USD(400)})
v.step(E("d1", "task.update", P, {"task": "t1", "state": "done"}), "allow", check={"budgetLeft": USD(800)},
       note="unspent 400 of t1 refunded; c4's 200 stays reserved inside closed t1")
add(v.done())

# ── effects ──
v = V("effect-happy-path", ["P-07", "P-09", "X-05"], "propose → claim → outcome succeeded without approval")
team(v)
v.step(prop("pr"), "allow", check={"effects.pr.phase": "open"})
v.step(claim("cl", "pr"), "allow", check={"effects.pr.phase": "claimed"})
v.step(outc("o", "cl", "succeeded", "yes"), "allow", check={"effects.pr.phase": "succeeded"})
v.step(claim("cl2", "pr", attempt=2), "denied", note="final")
add(v.done())

v = V("E1-executor-instance", ["P-07"], "only the named executor, with the instance key that signs, may claim")
team(v)
v.step(prop("pr"), "allow")
v.step(claim("a", "pr", author=M), "denied")
v.step(claim("b", "pr", instance="k2"), "denied", note="instance must equal signing keyId")
v.step(claim("c", "pr", instance="k2", key="k2"), "allow",
       profiles={X: dict(human({"k1": {"publicKey": "pk", "status": "valid"}, "k2": {"publicKey": "pk2", "status": "valid"}}), actorKind="service")})
v.step(outc("o", "c", "succeeded", "yes", key="k1"), "denied", note="other instance of same actor may not report")
v.step(outc("o2", "c", "succeeded", "yes", key="k2"), "allow")
add(v.done())

v = V("E2-proposer-revoked", ["P-07", "R-12"], "removing the proposer, or revoking the proposal's key, blocks the claim")
team(v)
v.step(prop("pr"), "allow")
v.step(claim("c1", "pr"), "denied", profiles={P: human({"k1": {"publicKey": "pk", "status": "revoked"}})}, note="stolen key revoked")
v.step(claim("c2", "pr"), "allow", profiles={P: human()}, note="key restored by recovery (new pin)")
v2 = V("E2-proposer-removed", ["P-07"], "a proposer removed before the claim cannot have it run")
team(v2)
v2.step(prop("pr"), "allow").step(ms("rm", O, P, "none"), "allow").step(claim("c", "pr"), "denied")
add(v.done()); add(v2.done())

v = V("E3-approvals", ["P-07", "P-08"], "approval required, matching digest, right approver, single use")
team(v, policy(approvals=[{"action": "git.push", "approvers": ["owner"]}], separateApprover=True))
v.step(prop("pr"), "allow", check={"effects.pr.phase": "open"})
v.step(claim("c0", "pr"), "denied", note="no approval")
v.step(appr("a0", "pr", author=M), "denied", note="members are not approvers")
v.step(appr("a1", "pr", digest="other"), "invalid", note="wrong digest")
v.step(appr("a2", "pr"), "allow", check={"effects.pr.phase": "open"})
v.step(claim("c1", "pr"), "allow", check={"effects.pr.approvals.0.consumedBy": "c1"})
v.step(outc("o1", "c1", "failed", "no"), "allow", check={"effects.pr.phase": "open"}, note="not started → approval returned")
v.step(claim("c2", "pr", attempt=2), "allow")
v.step(outc("o2", "c2", "failed", "yes"), "allow", check={"effects.pr.phase": "failed"})
add(v.done())

v = V("E3-separate-approver", ["P-08"], "with separateApprover, an owner-proposer cannot approve their own proposal")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}], separateApprover=True))
v.step(prop("pr", author=O), "allow").step(appr("a", "pr", author=O), "denied")
add(v.done())

v = V("E3-expiry-and-demotion", ["P-07", "P-08"], "expired approvals and approvers who lost the role don't count")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", M]}]))
v.step(prop("pr"), "allow")
v.step(appr("a1", "pr", expires="2026-10-10T12:00:08Z"), "allow")
v.step(claim("c1", "pr"), "denied", dt=10, note="approval expired")
v.step(ms("up", O, Z, "owner"), "allow")
v.step(appr("a2", "pr", author=Z), "allow")
v.step(ms("dn", O, Z, "member"), "allow")
v.step(claim("c2", "pr"), "denied", note="approver no longer owner")
v.step(appr("a3", "pr", author=M), "allow", note="named actor approver")
v.step(claim("c3", "pr"), "allow")
add(v.done())

v = V("E3-approver-key-revoked", ["P-07", "R-12"], "an approval signed by a since-revoked key doesn't count")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("pr"), "allow").step(appr("a", "pr"), "allow")
v.step(claim("c", "pr"), "denied", profiles={O: human({"k1": {"publicKey": "pk", "status": "revoked"}})})
add(v.done())

v = V("E4-cancel", ["P-07", "§6.4"], "cancel before claim is final; cancel after claim is only a request")
team(v)
v.step(prop("p1"), "allow").step(E("x1", "effect.cancel", P, {"proposal": "p1"}), "allow", check={"effects.p1.phase": "cancelled"})
v.step(claim("c1", "p1"), "denied")
v.step(prop("p2"), "allow").step(claim("c2", "p2"), "allow")
v.step(E("x2", "effect.cancel", M, {"proposal": "p2"}), "denied", note="not proposer/approver/owner")
v.step(E("x3", "effect.cancel", O, {"proposal": "p2"}), "allow", check={"effects.p2.phase": "claimed", "effects.p2.cancelRequested": True})
v.step(outc("o2", "c2", "succeeded", "yes"), "allow", check={"effects.p2.phase": "succeeded"}, note="honest: it already ran")
v.step(prop("p3"), "allow").step(claim("c3", "p3"), "allow").step(E("x4", "effect.cancel", O, {"proposal": "p3"}), "allow")
v.step(outc("o3", "c3", "cancelled", "no"), "allow", check={"effects.p3.phase": "cancelled"})
add(v.done())

v = V("E5-attempts-and-repeatable", ["P-07", "P-09"], "attempt numbering; failed-after-start is final unless repeatable")
team(v)
v.step(prop("p1"), "allow").step(claim("c0", "p1", attempt=2), "denied", note="wrong attempt number")
v.step(claim("c1", "p1"), "allow").step(claim("c1b", "p1", attempt=2), "denied", note="already claimed")
v.step(outc("o1", "c1", "failed", "yes"), "allow", check={"effects.p1.phase": "failed"})
v.step(claim("c2", "p1", attempt=2), "denied")
v.step(prop("p2", repeatable=True), "allow").step(claim("d1", "p2"), "allow")
v.step(outc("q1", "d1", "unknown", "unknown"), "allow", check={"effects.p2.phase": "open"})
v.step(claim("d2", "p2", attempt=2), "allow")
add(v.done())

v = V("E6-budget-reserve-settle", ["P-06", "P-07", "P-09"], "cost reserved at claim, settled at outcome")
team(v, policy(budget=USD(1000)))
v.step(prop("p1", cost=USD(600)), "allow").step(prop("p2", cost=USD(600)), "allow")
v.step(claim("c1", "p1"), "allow", check={"budgetLeft": USD(400)})
v.step(claim("c2", "p2"), "denied", note="600 > 400 left")
v.step(outc("o1", "c1", "succeeded", "yes", cost=USD(700)), "invalid", note="cost above reservation")
v.step(outc("o2", "c1", "succeeded", "yes", cost=USD(200)), "allow", check={"budgetLeft": USD(800)})
v.step(claim("c3", "p2"), "allow", check={"budgetLeft": USD(200)})
v.step(outc("o3", "c3", "failed", "no"), "allow", check={"budgetLeft": USD(800)}, note="not started → full refund")
add(v.done())

v = V("E6-task-budget", ["P-06"], "an effect in a budgeted task charges the task")
team(v, policy(budget=USD(1000)))
v.step(E("t", "task", O, {"to": [P], "budget": USD(300)}), "allow")
v.step(prop("p1", cost=USD(250), task="t"), "allow").step(claim("c1", "p1"), "allow", check={"tasks.t.left": USD(50), "budgetLeft": USD(700)})
v.step(prop("p2", cost=USD(100), task="t"), "allow").step(claim("c2", "p2"), "denied")
add(v.done())

v = V("outcome-rules", ["P-09", "X-03"], "consistency, abandon after 40 s, resolve")
team(v)
v.step(prop("p"), "allow").step(claim("c", "p"), "allow", at=100)
v.step(outc("bad", "c", "succeeded", "no"), "invalid", at=101)
v.step(outc("bad2", "c", "failed", "unknown"), "invalid", at=101)
v.step(outc("ab0", "c", "unknown", "unknown", author=O), "denied", at=132, note="32 s < abandon_after(30) = 33 s")
v.step(outc("ab1", "c", "unknown", "unknown", author=M), "denied", at=133, note="only owners abandon")
v.step(outc("ab2", "c", "unknown", "unknown", author=O), "allow", at=133, check={"effects.p.phase": "unknown"})
v.step(outc("late", "c", "succeeded", "yes"), "denied", at=142, note="claim already has an outcome")
v.step(claim("c2", "p", attempt=2), "denied", at=143, note="unknown blocks retry")
v.step(E("r0", "effect.resolve", M, {"proposal": "p", "result": "failed"}), "denied", at=144)
v.step(E("r1", "effect.resolve", X, {"proposal": "p", "result": "failed"}), "allow", at=145, check={"effects.p.phase": "open"})
v.step(claim("c3", "p", attempt=2), "allow", at=146)
add(v.done())

# ── P-12 redact, P-11 checkpoint, move, policy ──
v = V("redact", ["P-12", "R-04"], "author or owner may redact; redact cannot be redacted; policy state unchanged")
team(v)
v.step(E("msg", "message", M, {}), "allow")
v.step(E("r0", "redact", P, {"target": "msg"}), "denied")
v.step(E("r1", "redact", M, {"target": "msg"}), "allow")
v.step(E("r2", "redact", O, {"target": "r1"}), "denied")
v.step(E("r3", "redact", O, {"target": "m1"}), "allow", check={"roles.@m:a.example": "member"}, note="header kept: role unchanged")
add(v.done())

v = V("checkpoint-move-policy", ["P-11", "P-04"], "checkpoint bounds; only owners move or set policy")
team(v)
v.step(E("ck0", "checkpoint", M, {"through": 99}), "invalid")
v.step(E("ck1", "checkpoint", M, {"through": 4}), "allow")
v.step(E("mv0", "space.move", M, {"to": "b.example", "accept": ACCEPT}), "denied")
v.step(E("ps0", "policy.set", M, {"policy": policy()}), "denied")
v.step(E("mvx", "space.move", O, {"to": "b.example"}), "invalid", note="no acceptance from the target")
v.step(E("mv1", "space.move", O, {"to": "host.example", "accept": ACCEPT}), "allow", check={"home": "host.example"})
v.read("@:host.example", 9, True).read("@:other.example", 9, False)
add(v.done())

v = V("policy-budget-change", ["P-06"], "raising a budget keeps what was spent")
team(v, policy(budget=USD(1000)))
v.step(E("t", "task", O, {"to": [P], "budget": USD(300)}), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(budget=USD(2000))}), "allow", check={"budgetLeft": USD(1700)})
add(v.done())

# ── P-13 forks, P-14 successors ──
v = V("fork-fresh-authority", ["P-13"], "a fork carries no members, approvals or effects")
team(v)
v.step(prop("pr"), "allow")
F = "f1:b.example"
v.step(E("FC", "space.create", P, {"policy": policy(), "forkOf": {"space": S, "through": 5}}, space=F), "allow",
       check={"roles": {P: "owner"}, "effects": {}}, note="new space; check applies to it")
v.step(E("fx", "effect.claim", X, {"proposal": "pr", "attempt": 1, "instance": "k1", "window": 30}, space=F), "invalid", note="parent proposal not in fork")
add(v.done())



# ── profile spaces (§4.3) ──
PS = "profile:@bot:b.example"
v = V("profile-space", ["§4.3", "R-12"], "server creates; actor or server manages keys; operator confirms")
v.prof("@:b.example", human()).prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": False, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.step(E("PC0", "space.create", BOT, {"policy": policy(), "profile": {"actorKind": "agent", "operator": OP, "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PS), "denied")
v.step(E("PC", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": OP, "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PS), "allow")
v.step(E("ka", "key.add", BOT, {"keyId": "k2", "publicKey": "pk2"}, space=PS), "allow")
v.step(E("kz", "key.add", Z, {"keyId": "k3", "publicKey": "pk3"}, space=PS), "denied")
v.step(E("kr", "key.revoke", "@:b.example", {"keyId": "k1"}, space=PS), "allow", check={"profile.keys.k1.status": "revoked"})
v.step(E("oc0", "member.set", Z, {"actor": Z, "role": "owner"}, space=PS), "denied")
v.step(E("oc", "member.set", OP, {"actor": OP, "role": "owner"}, space=PS), "allow", check={"profile.operatorConfirmed": True})
v.step(E("msg", "message", BOT, {}, space=PS), "denied")
add(v.done())

# ── P-01 relevant actors ──
v = V("relevant-actors", ["P-01"], "the receipt must pin profiles for these actors: with nothing pinned yet every approval candidate, with the profiles pinned the candidates up to the first valid key")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", M]}]))
v.step(prop("pr"), "allow").step(appr("a1", "pr"), "allow").step(appr("a2", "pr", author=M), "allow")
v.actors(claim("c", "pr"), [X, P, O, M], pinned=[])
v.actors(claim("c", "pr"), [X, P, O])
v.actors(ms("z", O, Z, "member"), [O, Z])
add(v.done())

# ── round-3 vectors: attacks found by review round 2 ──
v = V("budget-cannot-be-bypassed", ["P-06", "P-07 E6", "P-09"], "in a budgeted space every effect must carry a cost in a budgeted unit")
team(v, policy(budget=USD(100)))
v.step(prop("p0"), "denied", note="no cost")
v.step(prop("p1", cost={"unit": "USD2", "amount": 1}), "denied", note="unbudgeted unit")
v.step(prop("p2", cost=USD(40)), "allow").step(claim("c2", "p2"), "allow", check={"budgetLeft": USD(60)})
v.step(outc("o2", "c2", "succeeded", "yes", cost=USD(99999)), "invalid", note="cost above reservation")
v.step(outc("o3", "c2", "succeeded", "yes", cost=USD(40)), "allow", check={"budgetLeft": USD(60)})
add(v.done())

v = V("budget-added-later", ["P-06", "P-07 E6", "P-09"], "an effect proposed before budgets existed can't claim, or report an unreserved cost, once they do")
team(v)
v.step(prop("p"), "allow").step(claim("c", "p"), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(budget=USD(100))}), "allow")
v.step(outc("o0", "c", "succeeded", "yes", cost=USD(50)), "invalid", note="unreserved cost in a budgeted unit")
v.step(outc("o1", "c", "succeeded", "yes"), "allow", check={"budgetLeft": USD(100)})
v.step(prop("q"), "denied", note="now needs a cost")
add(v.done())

v = V("agent-must-charge-its-task", ["P-06"], "an agent assigned a budgeted task can't spend from the space budget instead")
v.prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
team(v, policy(budget=USD(1000)))
v.step(ms("b", O, BOT, "member"), "allow")
v.step(E("t", "task", O, {"to": [BOT], "budget": USD(100)}), "allow")
v.step(prop("p1", author=BOT, cost=USD(50)), "denied", note="must name its budgeted task")
v.step(prop("p2", author=BOT, cost=USD(50), task="t"), "allow")
v.step(prop("p3", author=M, cost=USD(50), task="t"), "denied", note="non-assignee can't charge someone else's task")
add(v.done())

v = V("banned-loses-task-authority", ["P-04", "P-05"], "removing or banning an actor removes its task and cancel authority")
team(v, policy(budget=USD(100)))
v.step(E("t", "task", O, {"to": [M], "budget": USD(50)}), "allow")
v.step(E("t2", "task", M, {"to": [P]}), "allow")
v.step(prop("p", author=M, cost=USD(10)), "allow")
v.step(ms("ban", O, M, "banned"), "allow")
v.step(E("u", "task.update", M, {"task": "t", "state": "progress"}), "denied")
v.step(E("d", "task", M, {"to": [P], "parent": "t", "budget": USD(50)}), "denied", note="can't drain parent budget")
v.step(E("c", "task.cancel", M, {"task": "t2"}), "denied")
v.step(E("x", "effect.cancel", M, {"proposal": "p"}), "denied")
v.step(claim("cl", "p"), "denied", note="E2: proposer banned")
add(v.done())

v = V("banned-executor", ["P-07 E1", "P-09"], "a removed executor can't claim, but may still report the truth about a claim it already made")
team(v)
v.step(prop("p1"), "allow").step(prop("p2"), "allow").step(claim("c1", "p1"), "allow")
v.step(ms("ban", O, X, "banned"), "allow")
v.step(claim("c2", "p2"), "denied")
v.step(outc("o1", "c1", "succeeded", "yes"), "allow", note="outcomes are facts; reporting stays allowed")
add(v.done())


v = V("keyid-single-use", ["§4.3", "R-12"], "a revoked keyId can never become valid again")
v.prof("@:b.example", human()).prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": False, "keys": {"k1": {"publicKey": "pk", "status": "valid"}, "k2": {"publicKey": "pk2", "status": "valid"}}})
v.step(E("PC", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": OP, "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PS), "allow")
v.step(E("ka", "key.add", BOT, {"keyId": "k2", "publicKey": "pk2"}, space=PS), "allow")
v.step(E("kr", "key.revoke", BOT, {"keyId": "k1"}, space=PS, key="k2"), "allow")
v.step(E("kb", "key.add", "@:b.example", {"keyId": "k1", "publicKey": "pk-new"}, space=PS), "invalid")
v.step(E("kc", "key.revoke", BOT, {"keyId": "k1"}, space=PS, key="k2"), "invalid", note="already revoked")
add(v.done())

v = V("repeatable-unknown-settles", ["P-09"], "a repeatable effect's unknown attempt is charged in full before the retry")
team(v, policy(budget=USD(100)))
v.step(prop("p", cost=USD(40), repeatable=True), "allow").step(claim("c1", "p"), "allow")
v.step(outc("o1", "c1", "unknown", "unknown"), "allow", check={"effects.p.phase": "open", "budgetLeft": USD(60)})
v.step(claim("c2", "p", attempt=2), "allow", check={"budgetLeft": USD(20)})
v.step(outc("o2", "c2", "succeeded", "yes", cost=USD(10)), "allow", check={"budgetLeft": USD(50)})
add(v.done())

v = V("approval-rule-removed", ["P-08", "P-11"], "removing the approval rule releases effects waiting for approval")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("p"), "allow", check={"effects.p.phase": "open"})
v.step(E("ps", "policy.set", O, {"policy": policy()}), "allow", check={"effects.p.phase": "open"})
v.step(claim("c", "p"), "allow")
add(v.done())

v = V("no-move-while-claimed", ["P-11", "§7.3"], "a space can't move while an effect is claimed (its abandon clock would change homes)")
team(v)
v.step(prop("p"), "allow").step(claim("c", "p"), "allow")
v.step(E("mv0", "space.move", O, {"to": "b.example", "accept": ACCEPT}), "denied")
v.step(outc("o", "c", "succeeded", "yes"), "allow")
v.step(E("mv1", "space.move", O, {"to": "b.example", "accept": ACCEPT}), "allow")
add(v.done())

v = V("cancel-request-once", ["§6.4"], "a cancel request on a claimed effect is recorded once; a second is denied")
team(v)
v.step(prop("p"), "allow").step(claim("c", "p"), "allow")
v.step(E("x1", "effect.cancel", O, {"proposal": "p"}), "allow").step(E("x2", "effect.cancel", P, {"proposal": "p"}), "denied")
add(v.done())

v = V("result-started-table", ["P-09"], "only the listed (result, started) pairs are valid")
team(v)
v.step(prop("p"), "allow").step(claim("c", "p"), "allow")
for i, (r, st_, exp) in enumerate([("succeeded", "no", "invalid"), ("succeeded", "unknown", "invalid"), ("unknown", "no", "invalid"),
                                   ("failed", "unknown", "invalid"), ("cancelled", "unknown", "invalid")]):
    v.step(outc(f"bad{i}", "c", r, st_), exp)
v.step(outc("ok", "c", "unknown", "yes"), "allow", check={"effects.p.phase": "unknown"}, note="launched, result lost")
add(v.done())

v = V("extension-kinds", ["§5", "R-09"], "extension kinds are opaque to Policy: members may append them; unknown core-prefixed kinds are invalid")
team(v)
v.step(E("d1", "doc.version", M, {"base": "anything", "n": 1}), "allow")
v.step(E("d2", "doc.version", Z, {}), "denied", note="not a member")
v.step(E("d3", "task.bogus", M, {}), "invalid", note="core prefix: unknown kind")
v.step(E("d4", "doc.version", M, {"n": -1}), "invalid", note="opaque Json: no negative numbers")
v.step(E("d5", "doc.version", M, {"x": 1.5}), "invalid", note="opaque Json: no fractions")
add(v.done())

v = V("worked-example-1.1", ["§1.1", "P-03", "P-05", "P-06", "P-07", "P-08", "P-09"], "the architecture's worked example, step by step")
LARS, FIX, GIT = "@ada:a.example", "@fixer:b.example", "@git:c.example"
v.prof(FIX, {"actorKind": "agent", "operator": "@ana:b.example", "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.prof(GIT, {"actorKind": "service", "operator": "@ops:c.example", "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.step(create(policy(allowAgents="with-operator", approvals=[{"action": "git.push", "approvers": ["owner"]}], budget=USD(500)), author=LARS), "allow")
v.step(ms("j1", LARS, FIX, "member"), "allow").step(ms("j2", LARS, GIT, "member"), "allow")
v.step(E("t", "task", LARS, {"to": [FIX], "budget": USD(300)}), "allow", check={"budgetLeft": USD(200)})
v.step(E("acc", "task.update", FIX, {"task": "t", "state": "accepted"}), "allow")
v.step(prop("push", author=FIX, executor=GIT, cost=USD(50), task="t"), "allow", check={"effects.push.phase": "open"})
v.step(appr("ok", "push", author=LARS), "allow", check={"effects.push.phase": "open"})
v.step(claim("cl", "push", author=GIT), "allow", check={"tasks.t.left": USD(250)})
v.step(outc("out", "cl", "succeeded", "yes", author=GIT, cost=USD(0)), "allow", check={"tasks.t.left": USD(300), "effects.push.phase": "succeeded"})
v.step(E("done", "task.update", FIX, {"task": "t", "state": "done"}), "allow", check={"budgetLeft": USD(500)})
add(v.done())

# ── round-4 vectors: findings of review round 3 ──
v = V("budgeted-child-of-unbudgeted-task", ["P-05"], "a budgeted subtask under an unbudgeted parent reserves from the space")
team(v, policy(budget=USD(100)))
v.step(E("t", "task", O, {"to": [P]}), "allow")
v.step(E("c", "task", P, {"to": [X], "parent": "t", "budget": USD(30)}), "allow", check={"budgetLeft": USD(70), "tasks.c.left": USD(30)})
v.step(E("d", "task.update", X, {"task": "c", "state": "done"}), "allow", check={"budgetLeft": USD(100)})
add(v.done())

v = V("owner-force-closes-task", ["P-05"], "an owner may close any open task with a final update; its budget is refunded")
team(v, policy(budget=USD(100)))
v.step(E("t", "task", O, {"to": [M], "budget": USD(60)}), "allow", check={"budgetLeft": USD(40)})
v.step(ms("ban", O, M, "banned"), "allow")
v.step(E("u0", "task.update", O, {"task": "t", "state": "progress"}), "denied", note="owners may only close, not report progress")
v.step(E("u1", "task.update", O, {"task": "t", "state": "cancelled"}), "allow", check={"budgetLeft": USD(100), "tasks.t.open": False})
add(v.done())

v = V("operator-must-be-another-human", ["§4.3"], "an agent can't operate itself, and operators must be human; operators can withdraw")
PS2 = "profile:@bot2:b.example"
v.prof("@:b.example", human()).prof("@bot2:b.example", {"actorKind": "agent", "operatorConfirmed": False, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
v.step(E("P0", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": "@bot2:b.example", "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PS2), "invalid", note="its own operator")
v.step(E("P1", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": BOT, "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PS2), "allow")
v.step(E("c0", "member.set", BOT, {"actor": BOT, "role": "owner"}, space=PS2), "denied", note="an agent can't be an operator")
v.step(E("P2", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": OP, "key": {"keyId": "k1", "publicKey": "pk"}}}, space="profile:@bot3:b.example"), "allow")
v.step(E("c1", "member.set", OP, {"actor": OP, "role": "owner"}, space="profile:@bot3:b.example"), "allow", check={"profile.operatorConfirmed": True})
v.step(E("c2", "member.set", OP, {"actor": OP, "role": "none"}, space="profile:@bot3:b.example"), "allow", check={"profile.operatorConfirmed": False})
add(v.done())

v = V("resolve-cost-rules", ["P-06", "P-10"], "resolve can't report a cost the claim didn't reserve")
team(v, policy(budget=USD(100)))
v.step(prop("p", cost=USD(40)), "allow").step(claim("c", "p"), "allow", at=100)
v.step(outc("ab", "c", "unknown", "unknown", author=O), "allow", at=133)
v.step(E("r0", "effect.resolve", O, {"proposal": "p", "result": "succeeded", "cost": USD(50)}), "invalid", note="more than reserved")
v.step(E("r1", "effect.resolve", O, {"proposal": "p", "result": "succeeded", "cost": USD(25)}), "allow", check={"budgetLeft": USD(75)})
add(v.done())



v = V("budget-unit-locked-while-reserved", ["P-06", "P-11"], "the budget unit can't change while anything is reserved")
team(v, policy(budget=USD(100)))
v.step(E("t", "task", O, {"to": [P], "budget": USD(10)}), "allow")
v.step(E("ps0", "policy.set", O, {"policy": policy(budget={"unit": "EUR-cent", "amount": 100})}), "denied")
v.step(E("ps1", "policy.set", O, {"policy": policy(budget=USD(200))}), "allow", check={"budgetLeft": USD(190)})
v.step(E("d", "task.update", P, {"task": "t", "state": "done"}), "allow")
v.step(E("ps2", "policy.set", O, {"policy": policy(budget={"unit": "EUR-cent", "amount": 100})}), "allow", check={"budgetLeft": {"unit": "EUR-cent", "amount": 100}})
add(v.done())

v = V("no-redacting-live-plans", ["P-12"], "the plan of an unfinished effect can't be redacted")
team(v)
v.step(prop("p"), "allow").step(E("r0", "redact", P, {"target": "p"}), "denied")
v.step(E("x", "effect.cancel", P, {"proposal": "p"}), "allow").step(E("r1", "redact", P, {"target": "p"}), "allow")
add(v.done())

v = V("launch-window-is-policy", ["P-09", "X-04"], "the abandon threshold follows policy.launchWindow")
team(v, policy(launchWindow=120))
v.step(prop("p"), "allow").step(claim("cw", "p", window=30), "denied", at=99, note="the claim must state the space's window")
v.step(claim("c", "p", window=120), "allow", at=100)
v.step(outc("a0", "c", "unknown", "unknown", author=O), "denied", at=224, note="abandon_after(120) = ⌈120·1.01/0.99⌉ + 2 = 125 s")
v.step(outc("a1", "c", "unknown", "unknown", author=O), "allow", at=225)
add(v.done())

v = V("budget-cut-below-committed", ["P-06", "P-11"], "cutting a budget below what is committed leaves a negative remainder; nothing new reserves until refunds")
team(v, policy(budget=USD(100)))
v.step(E("t", "task", O, {"to": [P], "budget": USD(60)}), "allow", check={"budgetLeft": USD(40)})
v.step(E("ps", "policy.set", O, {"policy": policy(budget=USD(50))}), "allow", check={"budgetLeft": {"unit": "USD-cent", "amount": -10}})
v.step(E("t2", "task", O, {"to": [P], "budget": USD(1)}), "denied", note="nothing left")
v.step(E("d", "task.update", P, {"task": "t", "state": "done"}), "allow", check={"budgetLeft": USD(50)})
add(v.done())

# ── round-5 vectors: findings of review round 4 ──
v = V("window-pinned-in-claim", ["P-09", "X-04"], "shortening launchWindow after a claim doesn't shorten that claim's abandon wait")
team(v, policy(launchWindow=3600))
v.step(prop("p"), "allow").step(claim("c", "p", window=3600), "allow", at=100, check={"effects.p.claims.0.window": 3600})
v.step(E("ps", "policy.set", O, {"policy": policy(launchWindow=15)}), "allow", at=101)
v.step(outc("a0", "c", "unknown", "unknown", author=O), "denied", at=117, note="the claim was made under a 3600 s window")
v.step(outc("a0b", "c", "unknown", "unknown", author=O), "denied", at=100 + 3674, note="abandon_after(3600) = 3675 s")
v.step(outc("a1", "c", "unknown", "unknown", author=O), "allow", at=100 + 3675)
add(v.done())

v = V("proposal-expiry", ["P-07 E5"], "a proposal with expiresAt can't be claimed after it")
team(v)
p_ = prop("p"); p_["body"]["expiresAt"] = "2026-10-10T12:01:00Z"
v.step(p_, "allow").step(claim("c0", "p"), "denied", at=60, note="at expiry").step(claim("c1", "p"), "allow", at=59)
add(v.done())

v = V("denied-server-users-can-be-removed", ["P-03", "P-04"], "denying a server never blocks removing its users, or its executor's fact reports")
v.prof("@x:d.example", dict(human(), actorKind="service", operatorConfirmed=True))
team(v)
v.step(ms("j", O, Z, "member"), "allow").step(ms("jx", O, "@x:d.example", "member"), "allow")
v.step(prop("p", executor="@x:d.example"), "allow").step(claim("c", "p", author="@x:d.example"), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(servers={"deny": ["d.example"]})}), "allow")
v.step(ms("b", O, Z, "banned"), "allow", check={"roles.@z:d.example": "banned"})
v.step(ms("b2", O, Z, "member"), "denied", note="can't be re-granted a role")
v.step(outc("o", "c", "succeeded", "yes", author="@x:d.example"), "allow", note="facts are still reported")
v.step(E("m", "message", "@x:d.example", {}), "denied", note="but nothing else")
add(v.done())

v = V("agent-cannot-self-fund", ["P-05", "P-06"], "an agent with a budgeted task can't open a new top-level budgeted task for itself")
v.prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
team(v, policy(budget=USD(500)))
v.step(ms("b", O, BOT, "member"), "allow")
v.step(E("t", "task", O, {"to": [BOT], "budget": USD(300)}), "allow")
v.step(E("t2", "task", BOT, {"to": [BOT], "budget": USD(200)}), "denied", note="would escape its 300")
v.step(E("t3", "task", BOT, {"to": [BOT], "budget": USD(100), "parent": "t"}), "allow", note="beneath its own task is fine")
add(v.done())

v = V("operator-withdrawal-stops-agent", ["P-03", "P-07 E1"], "under with-operator, an agent whose confirmation is withdrawn can't propose or claim")
CONF = {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}}
v.prof(BOT, CONF).prof(X, dict(human(), actorKind="service", operatorConfirmed=True))
team(v, policy(allowAgents="with-operator"))
v.step(ms("b", O, BOT, "member"), "allow")
v.step(prop("p1", author=BOT), "allow")
v.step(prop("p2", author=BOT), "denied", profiles={BOT: dict(CONF, operatorConfirmed=False)})
add(v.done())

v = V("impossible-dates", ["R-09"], "times must be real dates")
team(v)
a_ = appr("a", "x"); a_["body"]["expiresAt"] = "2026-13-45T99:99:99Z"
v.step(prop("x"), "allow").step(a_, "invalid")
v.step(E("t", "task", O, {"to": [M], "deadline": "2026-02-30T00:00:00Z"}), "invalid")
v.step(E("t2", "task", O, {"to": [M], "deadline": "2028-02-29T23:59:59Z"}), "allow", note="a real leap day")
add(v.done())

v = V("agent-cannot-close-its-way-out", ["P-06"], "an agent that closes its own budgeted task still can't spend from the space budget")
v.prof(BOT, {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}})
team(v, policy(budget=USD(500)))
v.step(ms("b", O, BOT, "member"), "allow")
v.step(E("t", "task", O, {"to": [BOT], "budget": USD(100)}), "allow")
v.step(prop("p1", author=BOT, cost=USD(450), task="t"), "allow", note="proposing is fine; the claim would exceed the task")
v.step(E("d", "task.update", BOT, {"task": "t", "state": "done"}), "allow")
v.step(prop("p2", author=BOT, cost=USD(450)), "denied", note="agents spend only from a budgeted task assigned to them")
add(v.done())

v = V("extension-role", ["§5", "P-04"], "policy.extensionsMinRole limits who may append extension kinds")
team(v)
v.step(ms("g", O, G, "guest"), "allow")
v.step(E("x1", "doc.version", G, {}), "denied", note="default minimum role is member")
v.step(E("ps", "policy.set", O, {"policy": policy(extensionsMinRole="guest")}), "allow")
v.step(E("x2", "doc.version", G, {}), "allow")
add(v.done())

# ── round-7 vectors: findings of review round 6 ──
AG = {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}}
XS = dict(human(), actorKind="service", operatorConfirmed=True, operator=OP)

v = V("operator-withdrawn-before-claim", ["P-07 E2", "P-03"], "if an agent's operator withdraws between its proposal and the claim, the claim is denied")
v.prof(BOT, AG).prof(X, XS)
team(v, policy(allowAgents="with-operator"))
v.step(ms("b", O, BOT, "member"), "allow").step(prop("p", author=BOT), "allow")
v.step(claim("c", "p"), "denied", profiles={BOT: dict(AG, operatorConfirmed=False)})
add(v.done())

v = V("owners-are-human", ["P-03"], "an agent or service can't be made an owner")
v.prof(BOT, AG)
team(v)
v.step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT, "owner"), "denied")
add(v.done())

v = V("no-closing-over-running-effects", ["P-05"], "an assignee can't close a task while an effect charged to it is claimed or unknown; an owner can force-close")
team(v)
v.step(E("t", "task", O, {"to": [P]}), "allow").step(prop("p", task="t"), "allow").step(claim("c", "p"), "allow")
v.step(E("d0", "task.update", P, {"task": "t", "state": "done"}), "denied")
v.step(outc("o", "c", "succeeded", "yes"), "allow").step(E("d1", "task.update", P, {"task": "t", "state": "done"}), "allow")
add(v.done())

v = V("agents-off-stops-agents", ["P-03"], "switching allowAgents to none stops agents already in the space from proposing")
v.prof(BOT, AG)
team(v)
v.step(ms("b", O, BOT, "member"), "allow").step(prop("p1", author=BOT), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(allowAgents="none")}), "allow").step(prop("p2", author=BOT), "denied")
add(v.done())

v = V("cant-deny-own-home", ["P-11"], "a policy.set can't deny the home's own server or every owner's server")
team(v)
v.step(E("ps0", "policy.set", O, {"policy": policy(servers={"deny": ["a.example"]})}), "denied")
v.step(E("ps1", "policy.set", O, {"policy": policy(servers={"deny": ["d.example"]})}), "allow")
v.step(E("mv", "space.move", O, {"to": "host.example", "accept": ACCEPT}), "allow")
v.step(E("ps2", "policy.set", O, {"policy": policy(servers={"deny": ["host.example"]})}), "denied", note="the home is host.example, which no owner is on")
add(v.done())

v = V("abandon-never-rereadies", ["P-09"], "an owner's abandon leaves even a repeatable effect unknown; only the executor's own unknown re-readies it")
team(v)
v.step(prop("p", repeatable=True), "allow").step(claim("c", "p"), "allow", at=100)
v.step(outc("ab", "c", "unknown", "unknown", author=O), "allow", at=133, check={"effects.p.phase": "unknown"})
add(v.done())


v = V("missing-references-invalid", ["R-05", "P-05"], "a body reference to an entry that isn't in the space is invalid, not denied")
team(v)
v.step(E("t", "task", M, {"to": [P], "parent": hashlib.sha256(b"nope-task").hexdigest()}), "invalid")
v.step(prop("p", task=hashlib.sha256(b"nope-task2").hexdigest()), "invalid")
add(v.done())

v = V("repeatable-cancelled-started", ["P-09"], "a repeatable effect stopped partway (cancelled, started:yes) with no cancel requested goes back to open")
team(v)
v.step(prop("p", repeatable=True), "allow").step(claim("c", "p"), "allow")
v.step(outc("o", "c", "cancelled", "yes"), "allow", check={"effects.p.phase": "open"})
add(v.done())

# ── round-8/9 vectors: live sessions, steering and taint ──
ALL = {"watch": True, "read": True, "steer": True}
NONE = {"watch": False, "read": False, "steer": False}
MODES = ["auto", "guarded"]
def sess(w, r, st, modes=MODES, force=None): return dict({"watch": w, "read": r, "steer": st, "modes": list(modes)}, **({} if force is None else {"forceGuarded": force}))
BOT2 = "@bot2:b.example"

v = V("session-rights", ["P-15"], "watch/read/steer follow policy.sessions; the actor has all three; a session whose actor lost its role is dead")
team(v, policy(sessions=sess("guest", "member", "owner")))
v.step(ms("g", O, G, "guest"), "allow")
v.step(E("s", "session.open", M, {"steerMode": "auto"}), "allow")
v.access(M, "s", ALL).access(O, "s", ALL).access(P, "s", {"watch": True, "read": True, "steer": False})
v.access(G, "s", {"watch": True, "read": False, "steer": False}).access(Z, "s", NONE)
v.step(E("i0", "session.input", P, {"session": "s"}), "denied", note="members may not steer here")
v.step(E("i1", "session.input", O, {"session": "s"}), "allow", check={"sessions.s.steers": 1})
v.step(ms("rm", O, M, "none"), "allow")
v.access(O, "s", NONE).step(E("i2", "session.input", O, {"session": "s"}), "denied", note="its actor lost its role: dead")
v.step(E("c0", "session.close", P, {"session": "s"}), "denied").step(E("c1", "session.close", O, {"session": "s"}), "allow")
add(v.done())

v = V("sessions-nobody", ["P-15"], "a right set to nobody is granted to no one but the session's actor")
team(v, policy(sessions=sess("nobody", "nobody", "nobody")))
v.step(E("s", "session.open", M, {"steerMode": "auto"}), "allow").access(O, "s", NONE).access(M, "s", ALL)
add(v.done())

v = V("session-policy-shape", ["P-15", "P-11"], "read and steer can't be wider than watch; modes is a non-empty set; only allowed modes open")
team(v)
v.step(E("p1", "policy.set", O, {"policy": policy(sessions=sess("member", "guest", "owner"))}), "invalid", note="read wider than watch")
v.step(E("p2", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", []))}), "invalid", note="no modes")
v.step(E("p3", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", ["guarded"]))}), "allow")
v.step(E("s1", "session.open", M, {"steerMode": "auto"}), "denied", note="owners require guarded")
v.step(E("s2", "session.open", M, {"steerMode": "guarded"}), "allow", check={"guarded": {}}, note="a human's guarded session guards no one: humans are never guarded")
add(v.done())

def agents(v, pol):
    """team plus OP (human member) operating BOT and BOT2 (agents, members)."""
    v.prof(BOT, AG).prof(BOT2, AG).prof(X, XS)
    team(v, pol)
    v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow")

def nxt(v): return v.heads[S] + 1          # the seq the next allowed step gets
MEMBERS3 = sess("member", "member", "member")
OP2 = "@op2:b.example"
AG2 = dict(AG, operator=OP2)

# ── P-15: guarding is a fact about the work, recorded on it when it is created (round 27) ──
ABSENT_SESSION = hashlib.sha256(b"absent session").hexdigest()
BOT3 = "@bot3:b.example"

v = V("guarded-effects-need-the-guard", ["P-15", "P-07 E3"], "an effect whose proposer or executor is guarded needs that agent's guard at claim, its own operator's proposal included; work created after an unguard needs no one")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("q", author=OP, executor=BOT), "allow", check={"effects.q.guardedFor": [BOT]}, note="its operator's own proposal")
v.step(claim("c0", "q", author=BOT), "denied", note="the executor is guarded: OP must approve, even its own proposal")
v.step(appr("a0", "q", author=M), "denied", note="not the guard and no approval rule")
v.step(appr("aq", "q", author=OP), "allow").step(claim("cq", "q", author=BOT), "allow")
v.step(prop("h", author=M), "allow", check={"effects.h.guardedFor": []}).step(claim("ch", "h"), "allow", note="neither proposer nor executor is guarded")
v.step(v.ung("u", OP, BOT), "allow", check={"guarded": {}})
v.step(prop("d", author=P, executor=BOT), "allow", check={"effects.d.guardedFor": []})
v.step(claim("c2", "d", author=BOT), "allow", note="created after the unguard: no guard")
add(v.done())




v = V("modes-restrict-opening-only", ["P-15"], "policy.sessions.modes only limits which modes session.open may use: open sessions keep their mode, and guarding comes from the agent's choice alone")
v.prof(BOT, AG).prof(BOT2, dict(AG, operatorConfirmed=False))
team(v, policy(sessions=MEMBERS3))
v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s2", "session.open", BOT2, {"steerMode": "auto"}), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", ["auto"]))}), "allow", check={"guarded": {BOT: True}})
v.step(E("o1", "session.open", BOT2, {"steerMode": "guarded"}), "denied", note="no longer an allowed mode")
v.access(M, "s", ALL).step(E("in", "session.input", M, {"session": "s"}), "allow", check={"sessions.s.steerMode": "guarded"}, note="its guarded session stays live and guarded")
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": [BOT]}, note="and the agent stays guarded")
v.step(E("ps2", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", ["guarded"]))}), "allow")
v.access(M, "s2", ALL).step(E("in2", "session.input", M, {"session": "s2"}), "allow", check={"sessions.s2.steerMode": "auto", "guarded": {BOT: True}}, note="an auto session stays live and auto; BOT2 chose nothing")
v.step(E("o2", "session.open", BOT2, {"steerMode": "auto"}), "denied")
add(v.done())

v = V("two-operators", ["P-15"], "each agent is guarded for its own operator; another operator can neither unguard nor approve for it")
v.prof(BOT, AG).prof(BOT2, AG2).prof(X, XS)
team(v, policy(sessions=MEMBERS3))
v.step(ms("op", O, OP, "member"), "allow").step(ms("op2", O, OP2, "member"), "allow")
v.step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s2", "session.open", BOT2, {"steerMode": "guarded"}), "allow")
v.step(E("in", "session.input", OP2, {"session": "s"}), "allow", note="OP2 is an outsider to BOT: allowed, and inert")
v.step(v.ung("r", OP2, BOT), "denied")
v.step(prop("p", author=BOT, executor=BOT), "allow").step(appr("a2", "p", author=OP2), "denied", note="not BOT's guard, no rule")
v.step(appr("a1", "p", author=OP), "allow").step(claim("c", "p", author=BOT), "allow")
v.step(prop("q", author=BOT, executor=BOT2), "allow", check={"effects.q.guardedFor": [BOT, BOT2]})
v.step(appr("b1", "q", author=OP), "allow").step(claim("cq0", "q", author=BOT2), "denied", note="BOT2's guard OP2 hasn't approved")
v.step(appr("b2", "q", author=OP2), "allow").step(claim("cq", "q", author=BOT2), "allow", check={"effects.q.claims.0.guardApprovals": ["b1", "b2"]})
add(v.done())

v = V("guards-are-checked", ["P-15", "P-04", "R-12", "P-07 E3"], "a guard's approval needs a role, a valid key and no expiry, like any approval; guards may refuse")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow").step(appr("a1", "p", author=OP), "allow")
v.step(claim("c0", "p", author=BOT), "denied", profiles={OP: human({"k1": {"publicKey": "pk", "status": "revoked"}})}, note="guard's key revoked")
v.step(ms("ban", O, OP, "none"), "allow")
v.step(claim("c1", "p", author=BOT), "denied", profiles={OP: human()}, note="guard lost its role")
v.step(prop("p2", author=BOT, executor=BOT), "allow")
v.step(appr("a2", "p2", author=OP), "denied", note="a guard with no role can't approve")
v.step(ms("back", O, OP, "member"), "allow")
v.step(E("x", "effect.cancel", OP, {"proposal": "p2"}), "allow", profiles={OP: human()}, check={"effects.p2.phase": "cancelled"}, note="a guard may refuse")
add(v.done())

v = V("guarded-needs-an-operator", ["P-15"], "an agent may open a guarded session only if its confirmed operator holds a role")
v.prof(BOT, AG)
team(v, policy(sessions=MEMBERS3))
v.step(ms("b", O, BOT, "member"), "allow")
v.step(E("s1", "session.open", BOT, {"steerMode": "guarded"}), "denied", note="OP isn't in the space")
v.step(E("s2", "session.open", BOT, {"steerMode": "auto"}), "allow")
v.step(E("t", "task", O, {"to": [M]}), "allow").step(E("s3", "session.open", BOT, {"steerMode": "auto", "task": "t"}), "denied", note="not its task")
add(v.done())


v = V("open-approvals-capped", ["P-08", "P-01"], "an author's new approval supersedes its old one; at most 16 open approvals by other authors per proposal, guards' not counted (R3); expired ones don't count")
v.prof(BOT, AG)
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", "member"]}], sessions=MEMBERS3))
v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("in", "session.input", M, {"session": "s"}), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow")
v.step(appr("a0", "p", author=M), "allow").step(appr("a0b", "p", author=M), "allow", check={"effects.p.approvals": [{"id": "a0b", "author": M, "keyId": "k1"}]}, note="a new approval supersedes M's own, and the old one is removed")
v.step(appr("gok", "p", author=OP), "allow", note="the guard's approval is open, and never counted toward the cap")
MEMBERS = [f"@m{i}:a.example" for i in range(1, 16)]
for i, a_ in enumerate(MEMBERS):
    v.step(ms(f"mm{i}", O, a_, "member"), "allow").step(appr(f"a{i + 1}", "p", author=a_, expires="2026-10-10T13:00:00Z"), "allow")
v.step(appr("a16", "p", author=O), "denied", note="16 others that aren't guards are open: the cap")
v.step(appr("a17", "p", author=O), "allow", at=4000, check={"effects.p.approvals": [{"id": "a0b", "author": M, "keyId": "k1"}, {"id": "gok", "author": OP, "keyId": "k1"}, {"id": "a17", "author": O, "keyId": "k1"}]}, note="15 of them expired: they no longer count, and the touch dropped them")
add(v.done())

v = V("approvals-stay-bounded", ["P-08"], "any entry touching an effect drops its expired approvals: however many approvers come and go, the state holds only the live ones")
team(v, policy(join="open", approvals=[{"action": "pay", "approvers": ["member"]}]))
v.step(prop("p", action="pay"), "allow")
for i in range(20):
    a_ = f"@w{i}:a.example"
    v.step(ms(f"j{i}", a_, a_, "member"), "allow")
    live = [{"id": f"w{i}", "author": a_, "keyId": "k1", "expiresAt": (BASE + timedelta(seconds=v.t + 13)).strftime("%Y-%m-%dT%H:%M:%SZ")}]
    v.step(appr(f"w{i}", "p", author=a_, expires=live[0]["expiresAt"]), "allow", dt=10, check={"effects.p.approvals": live}, note="the earlier ones expired and were dropped")
v.step(E("x", "effect.cancel", "@w0:a.example", {"proposal": "p"}), "denied", note="the cancel right lapsed with the approval")
v.step(E("x2", "effect.cancel", P, {"proposal": "p"}), "allow", dt=10, check={"effects.p.approvals": []}, note="a touch drops the last expired approval")
add(v.done())

v = V("departed-guard", ["P-15", "P-02"], "while a guard holds no role nobody stands in for it: its agent's effects can be cancelled but not approved or claimed, and the guard can't unguard")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow")
v.step(ms("gone", O, OP, "none"), "allow")
v.step(appr("a1", "p", author=O), "denied", note="owners don't stand in")
v.step(v.ung("r", O, BOT), "denied")
v.step(v.ung("r1", OP, BOT), "denied", profiles={OP: human()}, note="the guard itself holds no role")
v.step(claim("c0", "p", author=BOT), "denied")
v.step(E("x", "effect.cancel", O, {"proposal": "p"}), "allow", check={"effects.p.phase": "cancelled"}, note="owners may always cancel")
v.step(ms("back", O, OP, "member"), "allow").step(v.ung("r2", OP, BOT), "allow", check={"guarded": {}})
add(v.done())


v = V("expired-approvals-are-gone", ["P-08", "P-04"], "an already-expired approval is refused; an approval expires out of the state with its cancel right on the next entry that touches the effect")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", "member"]}]))
v.step(prop("p"), "allow")
v.step(appr("a0", "p", author=M, expires="2000-01-01T00:00:00Z"), "denied", note="already expired")
v.step(appr("a1", "p", author=M, expires="2026-10-10T12:00:20Z"), "allow")
v.step(E("x0", "effect.cancel", M, {"proposal": "p"}), "denied", at=30, note="a1 expired: M's cancel right lapsed with it")
v.step(appr("a2", "p", author=O), "allow", check={"effects.p.approvals": [{"id": "a2", "author": O, "keyId": "k1"}]}, note="a1 is dropped by this touch")
add(v.done())




v = V("guarded-is-sticky", ["P-15"], "owners can't un-guard an agent: closing its session, evicting its guard or toggling modes leaves it guarded")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s1", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"guarded": {BOT: True}})
v.step(E("s3", "session.open", BOT, {"steerMode": "auto"}), "allow")
v.step(E("c", "session.close", O, {"session": "s1"}), "allow", check={"guarded": {BOT: True}}, note="an owner closing it doesn't un-guard")
v.step(ms("ev", O, OP, "none"), "allow", check={"guarded": {BOT: True}}, note="nor does evicting its guard")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", ["auto"]))}), "allow", check={"guarded": {BOT: True}}, note="nor do the modes")
v.step(prop("p", author=BOT), "allow", check={"effects.p.guardedFor": [BOT]})
v.step(appr("a", "p", author=O), "denied", note="nobody stands in")
v.step(claim("c0", "p"), "denied")
add(v.done())

v = V("modes-toggle-cannot-unguard", ["P-15"], "switching modes to auto-only and back doesn't unguard an agent")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s1", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s3", "session.open", BOT, {"steerMode": "auto"}), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", ["auto"]))}), "allow")
v.step(E("ps2", "policy.set", O, {"policy": policy(sessions=MEMBERS3)}), "allow", check={"guarded": {BOT: True}})
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": [BOT]}, note="still guarded")
add(v.done())

v = V("agents-cannot-unguard-themselves", ["P-15"], "closing sessions never unguards an agent; it can't unguard itself, and nor can an owner")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s1", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s3", "session.open", BOT, {"steerMode": "auto"}), "allow")
v.step(E("c1", "session.close", BOT, {"session": "s1"}), "allow", check={"guarded": {BOT: True}}, note="closing its last guarded session doesn't unguard")
v.step(E("c3", "session.close", BOT, {"session": "s3"}), "allow", check={"guarded": {BOT: True}})
v.step(E("s2", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("c2", "session.close", BOT, {"session": "s2"}), "allow", check={"guarded": {BOT: True}})
v.step(v.ung("u0", BOT, BOT), "denied", note="an agent can't unguard itself")
v.step(v.ung("u1", O, BOT), "denied", note="nor can an owner")
v.step(E("c4", "session.close", O, {"session": "s1"}), "invalid", note="a closed session is no longer in the state: no such session")
v.step(E("c5", "session.close", BOT, {"session": "s1"}), "invalid", note="even for its actor")
add(v.done())

v = V("guard-unguards", ["P-15"], "only the guard ends an agent's guarded choice, with agent.unguard, needing no session; session.input carries no release flags")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s1", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s3", "session.open", BOT, {"steerMode": "auto"}), "allow")
v.step(E("c1", "session.close", BOT, {"session": "s1"}), "allow", note="a live guarded session would not matter either")
v.step(E("bad", "session.input", OP, {"session": "s3", "unguard": True}), "invalid", note="F2: session.input is {session} only")
v.step(E("bad2", "session.input", OP, {"session": "s3", "release": True}), "invalid", note="F2: no release flag on a steer")
v.step(v.ung("u", OP, BOT), "allow", check={"guarded": {}}, note="names the agent, no session needed")
v.step(v.ung("u2", OP, BOT), "denied", note="no longer guarded")
v.step(v.ung("v00", OP, BOT2), "denied", note="BOT2 was never guarded")
v.step(E("s4", "session.open", BOT2, {"steerMode": "guarded"}), "allow").step(E("c4", "session.close", BOT2, {"session": "s4"}), "allow")
v.step(v.ung("v0", M, BOT2), "denied", note="not the guard")
v.step(v.ung("v1", OP2, BOT2), "denied", note="another operator")
v.step(v.ung("v2", OP, BOT2), "allow", check={"guarded": {}}, note="no session: the guard unguards")
add(v.done())

v = V("unguard-does-not-loosen-forcing", ["P-15"], "an unguard clears only the agent's own choice: owner forcing (forceGuarded) still guards it")
agents(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"guarded": {BOT: True}}).step(E("c", "session.close", BOT, {"session": "s"}), "allow")
v.step(v.ung("u", OP, BOT), "allow", check={"guarded": {}})
v.guard(BOT, {"guard": OP, "guarded": True, "forced": True})
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": [BOT]}, note="still forced")
v.step(v.ung("u2", OP, BOT), "denied", note="forcing is the owners' to switch off, not the guard's")
add(v.done())

# ── forced spaces: the operator in the profile pinned for each entry ──
v = V("force-guarded-agents-need-no-session", ["P-15"], "with forceGuarded, an agent with a confirmed operator is guarded without any session: its tasks and effects record it, and its effects need its operator")
agents(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(E("t0", "task", OP, {"to": [BOT]}), "allow", check={"tasks.t0.guardedFor": []}, note="its operator is human: never guarded")
v.step(E("t", "task", BOT, {"to": [BOT2]}), "allow", check={"tasks.t.guardedFor": [BOT]}, note="no session needed")
v.step(prop("d", author=M, executor=BOT2), "allow", check={"effects.d.guardedFor": [BOT2]}, note="a forced executor")
v.step(claim("c0", "d", author=BOT2), "denied", note="its guard must approve")
v.step(appr("a", "d", author=OP), "allow").step(claim("c1", "d", author=BOT2), "allow")
add(v.done())

v = V("force-guarded-is-off-by-default", ["P-15"], "without forceGuarded (the default) a session-less agent is not guarded; switching it on guards what is created from then on, and every claim from then on")
agents(v, policy(sessions=MEMBERS3))
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": []})
v.step(E("pf", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, "yes"))}), "invalid", note="forceGuarded is a boolean")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, True))}), "allow", check={"effects.p.guardedFor": []}, note="nothing recorded changes")
v.step(claim("c0", "p", author=BOT), "denied", note="its proposer is forced at the claim")
v.step(prop("q", author=BOT, executor=BOT), "allow", check={"effects.q.guardedFor": [BOT]})
v.step(appr("a", "p", author=OP), "allow").step(claim("c1", "p", author=BOT), "allow")
add(v.done())

v = V("force-guarded-spares-humans", ["P-15"], "forcing guards non-human actors only: humans are never guarded; a service is guarded like an agent, executor slot included")
agents(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.prof(X, dict(XS, operator=OP))
v.step(E("t", "task", P, {"to": [M, O]}), "allow", check={"tasks.t.guardedFor": []}, note="humans")
v.step(prop("h", author=M, executor=M), "allow", check={"effects.h.guardedFor": []})
v.step(prop("d", author=P, executor=X), "allow", check={"effects.d.guardedFor": [X]}, note="H6: a service as executor is guarded too; there is no self-declared exemption")
v.guard(M, {"guarded": False, "forced": False}).guard(X, {"guard": OP, "guarded": True, "forced": True})
add(v.done())

SVC = "@svc:b.example"
SVC = "@svc:b.example"
v = V("service-tasked-or-steered-is-forced", ["P-15"], "CX2, H6: a service is forced like an agent, as an author, an assignee or an executor; forced, it may not approve")
agents(v, policy(sessions=sess("member", "member", "member", MODES, True), approvals=[{"action": "git.push", "approvers": ["member"]}]))
v.prof(SVC, dict(XS, operator=OP))
v.step(ms("svc", O, SVC, "member"), "allow")
v.step(E("s", "session.open", SVC, {"steerMode": "auto"}), "allow")
v.step(E("in", "session.input", M, {"session": "s"}), "allow", note="steering an LLM labelled 'service' is allowed, and inert")
v.step(E("t", "task", SVC, {"to": [BOT]}), "allow", check={"tasks.t.guardedFor": [SVC]}, note="a forced author")
v.step(prop("d", author=P, executor=SVC), "allow", check={"effects.d.guardedFor": [SVC]}, note="a forced executor (H6)")
v.step(appr("ap", "d", author=SVC), "denied", note="a member may approve git.push here, but not a forced one")
v.step(appr("am", "d", author=M), "allow")
add(v.done())

NOOP = dict(AG, operatorConfirmed=False)

v = V("force-guarded-late-confirmation", ["P-15", "P-01"], "CX1: an agent its operator confirms only after it joined is forced all along; its effects wait until that operator approves")
v.prof(BOT, NOOP).prof(X, XS)
team(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": [BOT]}, note="forced, with no confirmed operator")
v.step(claim("c0", "p", author=BOT), "denied", note="no confirmed operator: it can't be claimed for")
v.step(appr("a0", "p", author=OP), "denied", note="OP is no guard until it confirms, and there is no rule")
v.step(E("w", "message", M, {}), "allow", profiles={BOT: AG}, note="OP confirms")
v.step(claim("c1", "p", author=BOT), "denied", note="the guard of a forced agent approves")
v.step(appr("a", "p", author=OP), "allow").step(claim("c2", "p", author=BOT), "allow")
add(v.done())


v = V("forcing-uses-each-entrys-profile", ["P-15", "P-01"], "the guard of a forced agent is the operator in the profile pinned for each entry: an approval, an unguard and a claim each read their own")
v.prof(BOT, AG)
team(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(ms("op", O, OP, "member"), "allow").step(ms("op2", O, OP2, "member"), "allow").step(ms("b", O, BOT, "member"), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow", profiles={BOT: AG2}, check={"effects.p.guardedFor": [BOT]}, note="pinned operator OP2")
v.step(appr("a1", "p", author=OP), "denied", note="OP is not the guard in the profile in force")
v.step(appr("a2", "p", author=OP2), "allow")
v.step(claim("c0", "p", author=BOT), "allow", note="OP2 is the guard at the claim too")
v.step(prop("q", author=BOT, executor=BOT), "allow", profiles={BOT: AG})
v.step(appr("b2", "q", author=OP2), "denied", note="the next entry pins OP: OP2 is an outsider now")
add(v.done())

v = V("instruction-targets-are-pinned", ["P-01"], "relevantActors lists the targets of an instruction (the session's actor, each assignee, the executor), the agent of an unguard, the proposer, executor and guardedFor of an approve, cancel or claim, and a claim's candidates")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(E("s", "session.open", BOT, {"steerMode": "auto"}), "allow")
v.actors(E("in", "session.input", M, {"session": "s"}), [M, BOT])
v.actors(E("in2", "session.input", M, {"session": ABSENT_SESSION}), [M])
v.actors(E("t", "task", M, {"to": [BOT2, M, BOT]}), [M, BOT2, BOT])
v.actors(prop("d", author=M, executor=BOT), [M, BOT])
v.actors(E("r", "agent.unguard", OP, {"agent": BOT}), [OP, BOT])
v.step(prop("d", author=M, executor=BOT), "allow").step(appr("a", "d", author=P), "allow")
v.actors(appr("a2", "d", author=O), [O, M, BOT])
v.actors(E("x", "effect.cancel", O, {"proposal": "d"}), [O, M, BOT])
v.actors(claim("c", "d", author=BOT), [BOT, M, P])
v.step(E("g", "session.open", BOT2, {"steerMode": "guarded"}), "allow").step(E("tg", "task", BOT2, {"to": [BOT]}), "allow")
v.step(prop("e", author=BOT, executor=X, task="tg"), "allow", check={"effects.e.guardedFor": [BOT2]})
v.actors(appr("a3", "e", author=O), [O, BOT, X, BOT2])
add(v.done())


v = V("returned-approvals-stay-superseded", ["P-08"], "an approval returned by a not-started outcome is removed if its author approved again meanwhile")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("p"), "allow").step(appr("a1", "p", author=O), "allow").step(claim("c", "p"), "allow")
v.step(appr("a2", "p", author=O), "allow")
v.step(outc("o", "c", "failed", "no"), "allow", check={"effects.p.approvals": [{"id": "a2", "author": O, "keyId": "k1"}]}, note="A5: one open approval per author; the returned one is gone")
add(v.done())













v = V("readiness-is-decided-at-claim", ["P-15", "P-07 E3", "P-06"], "K3: an effect is `open` until a claim, an outcome or a cancel changes it; whether a claim may proceed is judged by E3 at that moment (reviewer's s3, s4 and fuzz seed 1248)")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "pay", "approvers": ["member"]}]))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT, action="git.push", executor=X), "allow", check={"effects.p.phase": "open"})
v.step(claim("c0", "p"), "denied", note="s3: the claim is judged now: the guarded proposer's operator hasn't approved")
v.step(appr("a", "p", author=OP), "allow").step(claim("c1", "p"), "allow", check={"effects.p.phase": "claimed"})
v.step(outc("o1", "c1", "failed", "no"), "allow", check={"effects.p.phase": "open", "effects.p.approvals": [{"id": "a", "author": OP, "keyId": "k1"}]}, note="s4: back to open, the guard's approval returned")
v.step(appr("a2", "p", author=OP), "allow", check={"effects.p.approvals": [{"id": "a2", "author": OP, "keyId": "k1"}]}, note="it supersedes the returned one")
v.step(claim("c2", "p", attempt=2), "allow", note="s4: nothing is stuck")
v.step(outc("o2", "c2", "succeeded", "yes"), "allow")
v.step(prop("q", author=P, action="pay"), "allow", check={"effects.q.phase": "open"})
v.step(appr("aq", "q", author=M), "allow").step(ms("dm", O, M, "guest"), "allow", check={"effects.q.phase": "open"}, note="seed 1248: an approver's role change touches no phase")
v.step(claim("cq", "q"), "denied", note="M is no approver now: E3 finds no usable approval")
v.step(ms("rm", O, M, "member"), "allow").step(claim("cq2", "q"), "allow")
add(v.done())

v = V("guard-status", ["P-15"], "H8, K1, P1: guard_status(state, ctx, actor) = {guard?, guarded, forced}: guard is the confirmed operator in the profile pinned for the entry (absent for humans and unconfirmed operators); forced is the owners' flag for a non-human; guarded is forced or the agent's own choice")
agents(v, policy(sessions=MEMBERS3))
v.guard(BOT, {"guard": OP, "guarded": False, "forced": False}).guard(P, {"guarded": False, "forced": False})
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.guard(BOT, {"guard": OP, "guarded": True, "forced": False}).guard(BOT2, {"guard": OP, "guarded": False, "forced": False})
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, True))}), "allow")
v.guard(BOT, {"guard": OP, "guarded": True, "forced": True}).guard(BOT2, {"guard": OP, "guarded": True, "forced": True}).guard(P, {"guarded": False, "forced": False})
v.step(E("w", "message", M, {}), "allow", profiles={BOT2: dict(AG, operatorConfirmed=False)}, note="BOT2's operator withdraws")
v.guard(BOT2, {"guarded": True, "forced": True})
v.step(E("ps2", "policy.set", O, {"policy": policy(sessions=MEMBERS3)}), "allow", note="forcing off")
v.guard(BOT, {"guard": OP, "guarded": True, "forced": False}).guard(BOT2, {"guarded": False, "forced": False}).guard(P, {"guarded": False, "forced": False})
add(v.done())


# ── round 27 (DECISIONS-r27 P9): guarding recorded on the work; no holds ──
v = V("guarded-proposals-need-the-guard", ["P-15", "P-07 E3"], "N2: a guarded agent may propose work for a separate executor; the effect records it in guardedFor, and a claim needs its guard's own approval besides any rule")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "git.push", "approvers": ["member"]}]))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"guarded": {BOT: True}})
v.step(prop("p", author=BOT), "allow", check={"effects.p.guardedFor": [BOT], "effects.p.phase": "open"}, note="N2: X is a separate executor (a git service)")
v.step(appr("a0", "p", author=M), "allow").step(claim("c0", "p"), "denied", note="the rule is met, the guard hasn't approved")
v.step(appr("a1", "p", author=OP, expires="2026-10-10T12:00:25Z"), "allow")
v.step(claim("c1", "p"), "denied", at=40, note="the guard's approval expired")
v.step(appr("a2", "p", author=OP), "allow")
v.step(claim("c2", "p"), "allow", check={"effects.p.claims.0.approval": "a0", "effects.p.claims.0.guardApprovals": ["a2"]})
add(v.done())

v = V("unguarding-frees-no-recorded-work", ["P-15"], "N1: what a guarded agent proposed or delegated keeps needing its guard after the guard unguards it; work created after the unguard does not")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": [BOT]})
v.step(E("t", "task", BOT, {"to": [BOT2]}), "allow", check={"tasks.t.guardedFor": [BOT]})
v.step(v.ung("u", OP, BOT), "allow", check={"guarded": {}})
v.step(claim("c0", "p", author=BOT), "denied", note="N1: recorded when proposed; the unguard frees nothing")
v.step(prop("q", author=BOT2, executor=BOT2, task="t"), "allow", check={"effects.q.guardedFor": [BOT]}, note="t was created while BOT was guarded")
v.step(claim("cq", "q", author=BOT2), "denied")
v.step(prop("r", author=BOT, executor=BOT), "allow", check={"effects.r.guardedFor": []})
v.step(claim("cr", "r", author=BOT), "allow", note="proposed after the unguard: nobody's guard")
v.step(appr("a", "p", author=OP), "allow").step(claim("c1", "p", author=BOT), "allow")
add(v.done())

v = V("forcing-off-frees-no-recorded-work", ["P-15"], "an effect proposed by, or naming, a forced agent keeps needing its guard after owners switch forceGuarded off")
agents(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": [BOT]})
v.step(prop("d", author=M, executor=BOT2), "allow", check={"effects.d.guardedFor": [BOT2]}, note="a forced executor too")
v.step(prop("h", author=M, executor=M), "allow", check={"effects.h.guardedFor": []}, note="humans are never forced")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=MEMBERS3)}), "allow", note="forcing off")
v.step(claim("c0", "p", author=BOT), "denied", note="recorded when proposed")
v.step(claim("cd", "d", author=BOT2), "denied")
v.step(prop("q", author=BOT, executor=BOT), "allow", check={"effects.q.guardedFor": []})
v.step(claim("cq", "q", author=BOT), "allow")
v.step(appr("a", "p", author=OP), "allow").step(claim("c1", "p", author=BOT), "allow")
add(v.done())

v = V("operator-withdrawal-keeps-recorded-work-waiting", ["P-15", "P-03", "§4.3"], "R4: an operator never changes, it only confirms and withdraws; while it is withdrawn nothing recorded for its agent can be claimed and it can't approve as a guard, and once it confirms again its earlier approval counts")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT, executor=BOT), "allow").step(appr("a1", "p", author=OP), "allow")
v.step(E("w", "message", M, {}), "allow", profiles={BOT: dict(AG, operatorConfirmed=False)}, note="OP withdraws")
v.step(claim("c0", "p", author=BOT), "denied", note="no confirmed operator: it can't be claimed for")
v.step(appr("a2", "p", author=OP), "denied", note="OP is no guard while withdrawn, and there is no rule")
v.step(E("w2", "message", M, {}), "allow", profiles={BOT: AG}, note="OP confirms again")
v.step(claim("c1", "p", author=BOT), "allow", check={"effects.p.claims.0.guardApprovals": ["a1"]}, note="the approval OP made before withdrawing counts")
add(v.done())

v = V("delegation-keeps-the-guard", ["P-15", "P-05", "P-01"], "P3: a guarded agent may delegate; every effect for the task or its subtasks carries it in guardedFor and needs its guard, besides the delegates' own guards")
v.prof(BOT, AG).prof(BOT2, AG2).prof(BOT3, AG).prof(X, XS)
team(v, policy(sessions=MEMBERS3))
v.step(ms("op", O, OP, "member"), "allow").step(ms("op2", O, OP2, "member"), "allow")
v.step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow").step(ms("b3", O, BOT3, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("t", "task", BOT, {"to": [BOT2]}), "allow", check={"tasks.t.guardedFor": [BOT]}, note="a guarded agent delegates")
v.step(E("s2", "session.open", BOT2, {"steerMode": "guarded"}), "allow")
v.step(E("t2", "task", BOT2, {"to": [BOT3], "parent": "t"}), "allow", check={"tasks.t2.guardedFor": [BOT, BOT2]}, note="a subtask adds its guarded author")
v.step(prop("p", author=BOT3, task="t2"), "allow", check={"effects.p.guardedFor": [BOT, BOT2]}, note="BOT3 isn't guarded; the work it does for t2 is")
v.actors(claim("c", "p"), [X, BOT3, BOT, BOT2, OP, OP2])
v.step(appr("a1", "p", author=OP), "allow").step(claim("c0", "p"), "denied", note="OP2, BOT2's guard, hasn't approved")
v.step(appr("a2", "p", author=OP2), "allow").step(claim("c1", "p"), "allow", check={"effects.p.claims.0.guardApprovals": ["a1", "a2"]})
v.step(prop("q0", author=BOT3), "allow", check={"effects.q0.guardedFor": []}, note="V4: BOT3 hasn't accepted t2, so its work that names no task carries nothing")
v.step(E("acc", "task.update", BOT3, {"task": "t2", "state": "accepted"}), "allow", check={"tasks.t2.accepted": [BOT3]})
v.step(prop("q", author=BOT3), "allow", check={"effects.q.guardedFor": [BOT, BOT2]}, note="T1, V4: once accepted, work that names no task carries the task's guarding")
v.step(E("tc", "task.cancel", BOT, {"task": "t"}), "allow", note="a guarded agent may cancel what it delegated")
add(v.done())

v = V("guarded-agents-may-not-approve-govern-or-steer-others", ["P-15", "P-16"], "P5: a guarded author may not approve, govern or steer others' sessions (setting policy, unguarding and redacting others' entries need an owner or a guard anyway); it may delegate, propose, report, cancel, use extensions, redact its own entries and work its own sessions")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "git.push", "approvers": ["member"]}], membersMayInvite=True))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s2", "session.open", BOT2, {"steerMode": "auto"}), "allow")
v.step(prop("pm", author=M), "allow").step(E("mm", "message", M, {}), "allow")
v.step(appr("ap", "pm", author=BOT), "denied", note="no approving")
v.step(ms("inv", BOT, Z, "guest"), "denied", note="no governing: membersMayInvite would let a member invite")
v.step(E("ps", "policy.set", BOT, {"policy": policy(sessions=MEMBERS3)}), "denied", note="an owner's kind: never an agent's")
v.step(v.ung("u", BOT, BOT), "denied", note="a guard's kind: never an agent's")
v.step(E("rd", "redact", BOT, {"target": "mm"}), "denied", note="redacting others' entries is an owner's")
v.step(E("relay", "session.input", BOT, {"session": "s2"}), "denied", note="no steering another's session")
v.step(E("ghost", "session.input", BOT, {"session": ABSENT_SESSION}), "invalid", note="a session that isn't there is invalid, not denied")
v.step(E("own", "session.input", BOT, {"session": "s"}), "allow")
v.step(E("msg", "message", BOT, {"to": [BOT2]}), "allow").step(E("rd2", "redact", BOT, {"target": "msg"}), "allow", note="its own entry")
v.step(E("t", "task", BOT, {"to": [BOT2]}), "allow", note="delegating is allowed (P3)")
v.step(prop("q", author=BOT), "allow").step(E("x", "doc.edit", BOT, {}), "allow", note="so are proposals and extensions")
v.step(E("tc", "task.cancel", BOT, {"task": "t"}), "allow").step(E("qc", "effect.cancel", BOT, {"proposal": "q"}), "allow")
v.step(ms("inv2", M, Z, "guest"), "allow", note="the same invite by a member who isn't guarded")
add(v.done())

v = V("outside-instructions-are-inert", ["P-15", "R-24"], "P7: a steer, a task or an executor slot naming a guarded agent is allowed whoever sends it, even with its guard absent or unconfirmed; nothing it causes can be claimed without the guard")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(ms("gone", O, OP, "none"), "allow", check={"guarded": {BOT: True}})
v.step(E("in", "session.input", M, {"session": "s"}), "allow", note="no denial, no hold")
v.step(E("t", "task", M, {"to": [BOT]}), "allow", check={"tasks.t.guardedFor": []})
v.step(prop("d", author=M, executor=BOT), "allow", check={"effects.d.guardedFor": [BOT]})
v.step(prop("p", author=BOT, executor=BOT, task="t"), "allow", check={"effects.p.guardedFor": [BOT]})
v.step(claim("c0", "d", author=BOT), "denied", note="its guard holds no role")
v.step(E("w", "message", M, {}), "allow", profiles={BOT: dict(AG, operatorConfirmed=False)}, note="OP withdraws")
v.step(ms("back", O, OP, "member"), "allow")
v.step(claim("c1", "p", author=BOT), "denied", note="no confirmed operator: it can't be claimed for")
v.step(appr("a1", "p", author=OP), "denied", note="OP is no guard while unconfirmed, and there is no rule")
v.step(E("w2", "message", M, {}), "allow", profiles={BOT: AG}, note="OP confirms again")
v.step(appr("a2", "p", author=OP), "allow").step(claim("c2", "p", author=BOT), "allow")
add(v.done())

v = V("guarded-at-the-claim-counts-too", ["P-15", "P-07 E3"], "an effect proposed before its proposer or executor became guarded needs the guard at the claim; guardedFor records only what was true at creation")
agents(v, policy(sessions=MEMBERS3))
v.step(prop("p", author=BOT, executor=BOT), "allow", check={"effects.p.guardedFor": []})
v.step(prop("d", author=M, executor=BOT2), "allow", check={"effects.d.guardedFor": []})
v.step(prop("x", author=BOT), "allow", check={"effects.x.guardedFor": []}, note="executor X is not guarded")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("s2", "session.open", BOT2, {"steerMode": "guarded"}), "allow", check={"effects.p.guardedFor": [], "effects.d.guardedFor": []})
v.step(claim("c0", "p", author=BOT), "denied", note="its proposer is guarded at the claim")
v.step(claim("cd", "d", author=BOT2), "denied", note="so is the executor")
v.step(appr("a", "p", author=OP), "allow").step(claim("c1", "p", author=BOT), "allow")
v.step(appr("ad", "d", author=OP), "allow").step(claim("cd2", "d", author=BOT2), "allow")
v.step(claim("cx0", "x"), "denied", note="only its proposer is guarded at the claim").step(appr("ax", "x", author=OP), "allow").step(claim("cx", "x"), "allow")
add(v.done())

v = V("forced-agents-without-an-operator-are-inert", ["P-15", "P-16"], "in a forced space an agent or service with no confirmed operator holding a role may be instructed and named, but nothing recorded for it can be claimed, even after forcing is switched off")
v.prof(BOT, AG).prof(BOT2, NOOP).prof(X, dict(XS, operatorConfirmed=False)).prof(BOT3, dict(AG, operator="@gone:b.example")).prof("@gone:b.example", human())     # a reachable operator that holds no role here
team(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow").step(ms("b3", O, BOT3, "member"), "allow")
v.step(E("t1", "task", M, {"to": [BOT2, BOT3]}), "allow", note="instructing them is allowed")
v.step(prop("d1", author=M, executor=BOT2), "allow", check={"effects.d1.guardedFor": [BOT2]})
v.step(prop("d2", author=M, executor=X), "allow", check={"effects.d2.guardedFor": [X]}, note="H6: a service as executor is not exempt")
v.step(prop("d3", author=M, executor=BOT3), "allow", check={"effects.d3.guardedFor": [BOT3]})
v.step(claim("c1", "d1", author=BOT2), "denied", note="operator not confirmed")
v.step(claim("c2", "d2"), "denied", note="nor the service's")
v.step(claim("c3", "d3", author=BOT3), "denied", note="its confirmed operator holds no role here")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member"))}), "allow", note="forcing off")
v.step(claim("c4", "d1", author=BOT2), "denied", note="recorded: switching forcing off frees nothing")
v.step(prop("d4", author=M, executor=BOT2), "allow", check={"effects.d4.guardedFor": []}).step(claim("c5", "d4", author=BOT2), "allow")
add(v.done())

v = V("profile-is-reserved", ["§2", "R-09"], "a plain space named profile:<server> is invalid, not a crash")
v.step(E("C", "space.create", O, {"policy": policy()}, space="profile:a.example"), "invalid")
add(v.done())

v = V("abandon-never-rearms", ["P-09"], "an owner's abandon of a repeatable effect leaves it unknown, even when the owner is also the executor")
team(v)
v.step(prop("p", author=M, repeatable=True, executor=O), "allow").step(claim("c", "p", author=O, instance="k1"), "allow")
v.step(outc("ab", "c", "unknown", "unknown", author=O, key="k2"), "allow", at=200, profiles={O: human({"k1": {"publicKey": "pk", "status": "valid"}, "k2": {"publicKey": "pk2", "status": "valid"}})}, check={"effects.p.phase": "unknown"}, note="CX4: a different key is an abandon")
add(v.done())

v = V("closed-tasks-stop-their-effects", ["P-07 E5", "P-05"], "an effect charged to a closed task can't be claimed, budgeted or not")
team(v)
v.step(E("t", "task", O, {"to": [P]}), "allow").step(prop("p", author=P, task="t"), "allow")
v.step(E("tc", "task.update", O, {"task": "t", "state": "cancelled"}), "allow")
v.step(claim("c", "p"), "denied", note="CX5")
add(v.done())

v = V("agents-never-draw-on-the-space-budget", ["P-05", "P-07 E6"], "an agent's effect without a budgeted task can't be claimed against the space budget, even if the budget appeared after it was proposed")
v.prof(BOT, AG)
team(v)
v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow")
v.step(prop("p", author=BOT, cost=USD(400)), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(budget=USD(1000))}), "allow")
v.step(claim("c", "p"), "denied", note="D2")
add(v.done())

v = V("grammar-is-strict-ascii", ["§2", "R-09"], "trailing newlines and non-ASCII digits are invalid, as the §2 grammar says")
team(v)
v.step(E("m", "message", M + "\n", {}), "invalid", note="author with a trailing newline")
bad = prop("p"); bad["body"]["action"] = "git.push\n"
v.step(bad, "invalid", note="action with a trailing newline")
v.step(E("ps", "policy.set", O, {"policy": policy(approvals=[{"action": "git.push\n", "approvers": ["owner"]}])}), "invalid", note="an approval rule that would match nothing")
dl = E("t", "task", M, {"to": [P], "deadline": "\u0662\u0660\u0662\u0666-10-10T12:00:00Z"})
v.step(dl, "invalid", note="Arabic-Indic digits")
add(v.done())

# ── round 24 ──
v = V("attempt-limit", ["P-07 E5"], "H2: at most 64 claims per effect: the 65th is denied, whatever the earlier outcomes were")
team(v)
v.step(prop("p"), "allow")
for k in range(1, 65):
    v.step(claim(f"c{k}", "p", attempt=k), "allow").step(outc(f"o{k}", f"c{k}", "failed", "no"), "allow")
v.step(claim("c65", "p", attempt=65), "denied", check={"effects.p.phase": "open"}, note="attempt limit: propose again")
v.step(prop("q"), "allow", note="a new proposal has a fresh count")
add(v.done())

v = V("differential-fuzz-pins", ["P-04", "P-07", "P-09", "P-15"], "three readings ref and the TS clean-room once differed on (ref/fuzz_diff.py): a cancel before any claim sets cancelRequested too; a claim with no reservation is settled by a not-started outcome; a session may not name a closed task")
team(v)
v.step(prop("p1"), "allow").step(E("x1", "effect.cancel", P, {"proposal": "p1"}), "allow", check={"effects.p1.phase": "cancelled", "effects.p1.cancelRequested": True})
v.step(prop("p2"), "allow").step(claim("c2", "p2"), "allow").step(outc("o2", "c2", "failed", "no"), "allow", check={"effects.p2.claims.0.settled": True})
v.step(E("t", "task", M, {"to": [P]}), "allow").step(E("tc", "task.cancel", M, {"task": "t"}), "allow").step(E("tu", "task.update", P, {"task": "t", "state": "cancelled"}), "allow", check={"tasks.t.open": False})
v.step(E("s", "session.open", P, {"steerMode": "auto", "task": "t"}), "denied", note="task closed")
add(v.done())

v = V("cancel-needs-a-standing-approval", ["P-04", "P-08"], "H4: effect.cancel is open to the author of an approval still on the effect; once the approval is gone (its claim settled), so is the right")
team(v, policy(approvals=[{"action": "*", "approvers": [M]}]))
v.step(prop("pr", repeatable=True), "allow").step(appr("a1", "pr", author=M), "allow").step(claim("c", "pr"), "allow")
v.step(E("x0", "effect.cancel", M, {"proposal": "pr"}), "allow", check={"effects.pr.cancelRequested": True}, note="its approval is consumed but still on the effect")
v.step(outc("o", "c", "failed", "yes"), "allow", check={"effects.pr.approvals": [], "effects.pr.phase": "failed"})
v.step(prop("q", repeatable=True), "allow").step(appr("a2", "q", author=M), "allow").step(claim("c2", "q"), "allow")
v.step(outc("o2", "c2", "failed", "yes"), "allow", check={"effects.q.approvals": [], "effects.q.phase": "open"}, note="the settled claim took the consumed approval with it")
v.step(E("x1", "effect.cancel", M, {"proposal": "q"}), "denied", note="M's approval is no longer on the effect")
v.step(E("x2", "effect.cancel", P, {"proposal": "q"}), "allow", note="the proposer still may")
add(v.done())

# ── round 18: spec precision (clean-room gaps, implementation notes). Each vector pins a rule architecture.md now states ──
REVOKED = lambda: human({"k1": {"publicKey": "pk", "status": "revoked"}})
ABSENT_ID = hashlib.sha256(b"absent").hexdigest()
O2, U, BOT4 = "@o2:e.example", "@u:f.example", "@bot4:b.example"

v = V("role-history-bounds", ["P-02"], "a role held at seq k was granted at or before k and ended after k (from <= k < to); a current role reads every seq")
team(v)                                                    # C=1, M=2, P=3, X=4
v.step(ms("rm", O, M, "banned"), "allow").step(ms("rp", O, P, "none"), "allow")      # 5, 6
v.read(M, 1, False).read(M, 2, True).read(M, 4, True).read(M, 5, False, ).read(M, 6, False)
v.read("@:b.example", 2, False).read("@:b.example", 3, True).read("@:b.example", 5, True).read("@:b.example", 6, False)
v.step(ms("back", O, M, "member"), "allow")
v.read(M, 1, True).read(M, 5, True)
add(v.done())

v = V("approver-roles-are-exact", ["P-08"], "a role in an approvers list matches holders of that role only: an owner doesn't satisfy [member]")
team(v, policy(approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(prop("pr", author=P), "allow", check={"effects.pr.phase": "open"})
v.step(appr("a0", "pr", author=O), "denied", note="owner is not member")
v.step(appr("a1", "pr", author=M), "allow", check={"effects.pr.phase": "open"})
v.step(claim("c", "pr"), "allow")
add(v.done())

v = V("owner-servers-rule", ["P-11"], "policy.set may deny some owners' servers, not all of them")
v.step(create(), "allow").step(ms("o2", O, O2, "owner"), "allow")
v.step(E("mv", "space.move", O, {"to": "host.example", "accept": ACCEPT}), "allow", check={"home": "host.example"}, note="the home is no longer a.example")
v.step(E("p1", "policy.set", O, {"policy": policy(servers={"deny": ["e.example"]})}), "allow", note="one owner's server")
v.step(E("p2", "policy.set", O, {"policy": policy(servers={"deny": ["a.example", "e.example"]})}), "denied", note="the server of every owner")
add(v.done())

v = V("agent-check-only-on-grant", ["P-03"], "the agent checks apply when a readable role is granted to an actor with none; not to role changes, bans or removals")
v.prof(BOT, AG)
team(v, policy(allowAgents="any"))
v.step(ms("b", O, BOT, "member"), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(allowAgents="none")}), "allow")
v.step(ms("g", O, BOT, "guest"), "allow", note="already holds a readable role: not a grant")
v.step(ms("x", O, BOT, "banned"), "allow", note="banning is never a grant")
v.step(ms("r", O, BOT, "member"), "denied", note="banned to member is a grant")
v.step(ms("n", O, BOT, "none"), "allow")
v.step(ms("r2", O, BOT, "guest"), "denied")
add(v.done())

v = V("redact-needs-no-role", ["P-12"], "the target's author may redact it without holding a role now; a stranger may not")
team(v)
v.step(E("msg", "message", M, {}), "allow").step(ms("ban", O, M, "banned"), "allow")
v.step(E("r0", "redact", M, {"target": "msg"}), "allow", note="banned, but the author")
v.step(E("r1", "redact", Z, {"target": "m1"}), "denied")
add(v.done())

v = V("owner-assignee-still-waits", ["P-05"], "an owner who is also an assignee closes like an assignee; an owner who is not one force-closes")
team(v)
v.step(E("t1", "task", O, {"to": [O]}), "allow").step(prop("p1", author=O, task="t1"), "allow").step(claim("c1", "p1"), "allow")
v.step(E("u1", "task.update", O, {"task": "t1", "state": "done"}), "denied", note="an assignee can't close over a claimed effect")
v.step(E("t2", "task", O, {"to": [P]}), "allow").step(prop("p2", author=P, task="t2"), "allow").step(claim("c2", "p2"), "allow")
v.step(E("u2", "task.update", O, {"task": "t2", "state": "cancelled"}), "allow", check={"tasks.t2.open": False}, note="a non-assignee owner force-closes")
add(v.done())

v = V("references-must-be-the-right-kind", ["P-16", "R-05"], "a reference to an entry of another kind, or to nothing, is invalid, not denied; so is an empty assignee list")
team(v)
v.step(E("msg", "message", M, {}), "allow").step(prop("pr", author=P), "allow")
v.step(E("k1", "task.update", M, {"task": "msg", "state": "progress"}), "invalid")
v.step(E("k2", "task.cancel", M, {"task": "msg"}), "invalid")
v.step(E("k3", "task", M, {"to": [P], "parent": "msg"}), "invalid")
v.step(E("k4", "effect.propose", P, {"executor": X, "action": "git.push", "planDigest": digest_of("k4"), "repeatable": False, "task": "msg"}), "invalid")
v.step(appr("k5", "msg", author=O), "invalid")
v.step(claim("k6", "msg"), "invalid")
v.step(E("k7", "effect.cancel", O, {"proposal": "msg"}), "invalid")
v.step(outc("k8", "pr", "failed", "no"), "invalid", note="a proposal is not a claim")
v.step(E("k9", "effect.resolve", O, {"proposal": "msg", "result": "failed"}), "invalid")
v.step(E("k10", "redact", O, {"target": ABSENT_ID}), "invalid")
v.step(E("k11", "task", M, {"to": []}), "invalid", note="empty to")
add(v.done())

v = V("profile-space-membership", ["P-03", "§4.3"], "in a profile space only the operator's confirmation and its withdrawal (by the operator or the server) are allowed member.sets")
v.prof("@:b.example", human()).prof(BOT4, dict(AG))
PS4 = "profile:@bot4:b.example"
KEY1 = {"keyId": "k1", "publicKey": "pk"}
v.step(E("n0", "space.create", O, {"policy": policy(), "profile": {"actorKind": "human", "key": KEY1}}), "invalid", note="profile only in profile spaces")
v.step(E("n1", "space.create", "@:b.example", {"policy": policy(visibility="public")}, space=PS4), "invalid", note="a profile space needs profile")
v.step(E("PC", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": OP, "key": KEY1}}, space=PS4),
       "allow", check={"roles": {BOT4: "owner", "@:b.example": "owner"}})
v.step(E("s1", "member.set", "@:b.example", {"actor": OP, "role": "owner"}, space=PS4), "denied", note="the server can't confirm")
v.step(E("s2", "member.set", BOT4, {"actor": OP, "role": "owner"}, space=PS4), "denied", note="nor the actor")
v.step(E("s3", "member.set", OP, {"actor": Z, "role": "owner"}, space=PS4), "denied", note="only for itself")
v.step(E("s4", "member.set", OP, {"actor": OP, "role": "member"}, space=PS4), "denied", note="only owner or none")
v.step(E("c1", "member.set", OP, {"actor": OP, "role": "owner"}, space=PS4), "allow", check={"profile.operatorConfirmed": True, "roles": {BOT4: "owner", "@:b.example": "owner"}})
v.step(E("w1", "member.set", BOT4, {"actor": OP, "role": "none"}, space=PS4), "denied", note="the actor can't withdraw its operator")
v.step(E("w2", "member.set", Z, {"actor": OP, "role": "none"}, space=PS4), "denied")
v.step(E("w3", "member.set", "@:b.example", {"actor": OP, "role": "none"}, space=PS4), "allow", check={"profile.operatorConfirmed": False}, note="the server may withdraw")
v.step(E("c2", "member.set", OP, {"actor": OP, "role": "owner"}, space=PS4), "allow", check={"profile.operatorConfirmed": True})
v.step(E("w4", "member.set", OP, {"actor": OP, "role": "none"}, space=PS4), "allow", check={"profile.operatorConfirmed": False})
add(v.done())

v = V("relevant-actors-order", ["P-01"], "author, target, proposer and executor, then the approval candidates in order (every one while none is known to be valid), each actor once")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", "member"]}]))
v.step(prop("pr"), "allow").step(appr("a1", "pr", author=P), "allow").step(appr("a2", "pr"), "allow")
v.step(appr("a3", "pr", author=M), "allow").step(appr("a4", "pr"), "allow", note="supersedes a2")
v.actors(claim("c", "pr"), [X, P, M, O], pinned=[])
v.actors(claim("c", "pr"), [X, P])                       # P's own approval is the first candidate, and its key is valid
v.actors(claim("c9", ABSENT_ID), [X])
v.actors(ms("self", O, O, "member"), [O])
add(v.done())

v = V("approval-time-boundaries", ["P-08", "P-07 E3"], "an approval whose expiresAt equals ctx.time is expired")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("pr"), "allow", at=10)
v.step(appr("a0", "pr", expires="2026-10-10T12:00:20Z"), "denied", at=20, note="expires at this very second")
v.step(appr("a1", "pr", expires="2026-10-10T12:00:25Z"), "allow", at=20)
v.step(claim("c0", "pr"), "denied", at=25, note="a1 expires at 25: not a candidate")
v.step(appr("a2", "pr"), "allow", at=26).step(claim("c1", "pr"), "allow", at=27)
add(v.done())

v = V("approve-phases-and-resolve", ["P-08", "P-10"], "approvals are accepted while open or claimed; resolve failed removes every approval, reopens the effect and leaves none in hand")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("pr"), "allow").step(appr("a1", "pr"), "allow", check={"effects.pr.phase": "open"})
v.step(claim("c", "pr"), "allow").step(appr("a2", "pr"), "allow", check={"effects.pr.phase": "claimed"}, note="adds an approval while claimed")
v.step(outc("o", "c", "unknown", "yes"), "allow", check={"effects.pr.phase": "unknown"})
v.step(appr("a3", "pr"), "denied", note="unknown")
v.step(E("r", "effect.resolve", O, {"proposal": "pr", "result": "failed"}), "allow",
       check={"effects.pr.phase": "open", "effects.pr.approvals": []}, note="a2 removed, a1 consumed by the now settled claim: nothing in hand")
v.step(appr("a4", "pr"), "allow", check={"effects.pr.phase": "open"})
v.step(claim("c2", "pr", attempt=2), "allow").step(outc("o2", "c2", "succeeded", "yes"), "allow", check={"effects.pr.phase": "succeeded"})
v.step(appr("a5", "pr"), "denied", note="final")
add(v.done())

v = V("cancel-by-past-approvers", ["P-04"], "anyone whose approval is still on the effect, even if an open claim consumed it, may cancel it while they hold a role")
team(v, policy(approvals=[{"action": "*", "approvers": [M]}]))
v.step(prop("pr"), "allow").step(appr("a1", "pr", author=M), "allow").step(claim("c", "pr"), "allow")
v.step(E("x0", "effect.cancel", Z, {"proposal": "pr"}), "denied", note="holds no role")
v.step(E("x1", "effect.cancel", M, {"proposal": "pr"}), "allow", check={"effects.pr.cancelRequested": True}, note="its approval was consumed by the claim")
add(v.done())

v = V("settled-claims-release-their-approvals", ["P-08", "P-10"], "a consumed approval leaves the state once its claim settles; a returned one stays; an unknown outcome keeps it until resolved")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", "member"]}]))
A = lambda i, a: {"id": i, "author": a, "keyId": "k1"}
AC = lambda i, a, c: dict(A(i, a), consumedBy=c)
v.step(prop("pr", repeatable=True), "allow").step(appr("a1", "pr", author=O), "allow").step(appr("a2", "pr", author=M), "allow")
v.step(claim("c1", "pr"), "allow", check={"effects.pr.approvals": [AC("a1", O, "c1"), A("a2", M)]})
v.step(outc("o1", "c1", "failed", "yes"), "allow", check={"effects.pr.approvals": [A("a2", M)], "effects.pr.phase": "open"}, note="a1 consumed by a settled claim: gone")
v.step(claim("c2", "pr", attempt=2), "allow", check={"effects.pr.approvals": [AC("a2", M, "c2")]})
v.step(outc("o2", "c2", "unknown", "yes"), "allow", check={"effects.pr.approvals": [], "effects.pr.phase": "open"}, note="a repeatable unknown is settled and retried")
v.step(E("x", "effect.cancel", M, {"proposal": "pr"}), "denied", note="M's approval is gone: no longer an approver on record")
v.step(E("x2", "effect.cancel", O, {"proposal": "pr"}), "allow", note="an owner always may")
v.step(prop("pu", repeatable=False), "allow").step(appr("a3", "pu", author=O), "allow").step(claim("c3", "pu"), "allow")
v.step(outc("o3", "c3", "unknown", "yes"), "allow", check={"effects.pu.phase": "unknown", "effects.pu.approvals": [AC("a3", O, "c3")]}, note="unsettled: the approval stays")
v.step(E("r", "effect.resolve", O, {"proposal": "pu", "result": "succeeded"}), "allow", check={"effects.pu.approvals": []})
v.step(prop("pn"), "allow").step(appr("a4", "pn", author=O), "allow").step(claim("c4", "pn"), "allow")
v.step(outc("o4", "c4", "failed", "no"), "allow", check={"effects.pn.approvals": [A("a4", O)], "effects.pn.phase": "open"}, note="not started: the approval is returned, not pruned")
v.step(claim("c5", "pn", attempt=2), "allow").step(outc("o5", "c5", "succeeded", "yes"), "allow", check={"effects.pn.approvals": [], "effects.pn.phase": "succeeded"})
add(v.done())

v = V("closed-sessions-leave-the-state", ["P-15"], "a closed session is removed from the state: steering or closing it again names nothing (invalid), and it grants no access")
agents(v, policy(sessions=sess("member", "member", "member")))
v.step(E("s", "session.open", M, {"steerMode": "auto"}), "allow", check={"sessions.s.steers": 0})
v.step(E("s2", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("c", "session.close", M, {"session": "s"}), "allow", check={"sessions.s": "<missing>"})
v.access(M, "s", NONE)
v.step(E("in", "session.input", P, {"session": "s"}), "invalid", note="no such session")
v.step(E("c2", "session.close", O, {"session": "s"}), "invalid", note="no such session, even for an owner")
v.step(E("in2", "session.input", M, {"session": "s"}), "invalid", note="even for its actor")
v.step(E("c3", "session.close", BOT, {"session": "s2"}), "allow", check={"guarded": {BOT: True}})
v.step(E("in3", "session.input", BOT, {"session": "s2"}), "invalid", note="a guarded agent steering its closed session: nothing to steer, not a denial")
v.step(E("in4", "session.input", BOT, {"session": "s"}), "invalid", note="nor another one that is gone")
v.step(E("s3", "session.open", M, {"steerMode": "auto"}), "allow")
add(v.done())

v = V("agent-unguard-shape", ["P-15", "R-09", "§5"], "agent.unguard is {agent}; the prefix agent is reserved, and the retired agent.release is an unknown kind under it")
agents(v, policy(sessions=sess("member", "member", "member")))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"guarded": {BOT: True}})
v.step(E("b0", "agent.unguard", OP, {}), "invalid", note="agent is required")
v.step(E("b1", "agent.unguard", OP, {"agent": BOT, "unguard": True}), "invalid", note="no other field")
v.step(E("b2", "agent.unguard", OP, {"agent": BOT, "session": "s"}), "invalid", note="no session field")
v.step(E("b3", "agent.unguard", OP, {"agent": "not-an-actor"}), "invalid")
v.step(E("b4", "agent.note", OP, {"agent": BOT}), "invalid", note="agent.* is reserved: an unknown kind under a core prefix")
v.step(E("b5", "agent.release", OP, {"agent": BOT}), "invalid", note="the round-26 kind is gone")
v.step(v.ung("h", BOT, BOT), "denied", note="a guarded agent may not unguard")
v.step(v.ung("n", OP, BOT2), "denied", note="BOT2 isn't guarded")
v.step(v.ung("m", OP, M), "denied", note="nor is a human")
v.step(v.ung("ok", OP, BOT), "allow", check={"guarded": {}})
add(v.done())

v = V("refunds-skip-closed-tasks", ["P-05", "P-06"], "a refund goes to the nearest open budgeted ancestor of the task it came from, starting at that task")
team(v, policy(budget=USD(1000)))
v.step(E("t", "task", O, {"to": [P], "budget": USD(600)}), "allow", check={"budgetLeft": USD(400)})
v.step(E("c", "task", P, {"to": [X], "parent": "t", "budget": USD(300)}), "allow", check={"tasks.t.left": USD(300)})
v.step(prop("p", author=X, executor=X, cost=USD(100), task="c"), "allow").step(claim("cl", "p"), "allow", check={"tasks.c.left": USD(200)})
v.step(E("fc", "task.update", O, {"task": "c", "state": "cancelled"}), "allow", check={"tasks.t.left": USD(500), "tasks.c.left": USD(0)}, note="the owner force-closes c: 200 goes to t")
v.step(outc("o", "cl", "succeeded", "yes", author=X, cost=USD(40)), "allow", check={"tasks.t.left": USD(560)}, note="the 60 refund skips closed c")
v.step(E("dt", "task.update", P, {"task": "t", "state": "done"}), "allow", check={"budgetLeft": USD(960)})
add(v.done())

v = V("reservations-block-budget-changes", ["P-06"], "a claim's unsettled reservation, like a task budget, locks the unit; raising the amount is fine")
team(v, policy(budget=USD(100)))
v.step(prop("p", cost=USD(40)), "allow").step(claim("c", "p"), "allow")
v.step(E("u1", "policy.set", O, {"policy": policy(budget={"unit": "EUR-cent", "amount": 100})}), "denied")
v.step(E("u2", "policy.set", O, {"policy": policy(budget=None)}), "denied")
v.step(E("u3", "policy.set", O, {"policy": policy(budget=USD(200))}), "allow", check={"budgetLeft": USD(160)})
v.step(outc("o", "c", "succeeded", "yes"), "allow", check={"budgetLeft": USD(160)})
v.step(E("u4", "policy.set", O, {"policy": policy(budget={"unit": "EUR-cent", "amount": 500})}), "allow", check={"budgetLeft": {"unit": "EUR-cent", "amount": 500}})
add(v.done())

v = V("repeatable-rearm-needs-approval", ["P-09", "P-10"], "after a repeatable attempt ends without success the effect is open again, and a claim needs approvals in hand (E3), not a stored phase")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("p", repeatable=True), "allow").step(appr("a1", "p"), "allow").step(claim("c1", "p"), "allow")
v.step(outc("o1", "c1", "unknown", "unknown"), "allow", check={"effects.p.phase": "open"}, note="a1 is consumed")
v.step(claim("c1x", "p", attempt=2), "denied", note="E3: no approval in hand")
v.step(appr("a2", "p"), "allow", check={"effects.p.phase": "open"}).step(claim("c2", "p", attempt=2), "allow")
v.step(outc("o2", "c2", "failed", "yes"), "allow", check={"effects.p.phase": "open"})
v.step(appr("a3", "p"), "allow").step(claim("c3", "p", attempt=3), "allow")
v.step(outc("o3", "c3", "failed", "no"), "allow", check={"effects.p.phase": "open"}, note="not started: a3 returned")
v.step(claim("c4", "p", attempt=4), "allow").step(E("x", "effect.cancel", O, {"proposal": "p"}), "allow")
v.step(outc("o4", "c4", "failed", "yes"), "allow", check={"effects.p.phase": "failed"}, note="a cancel was requested: no retry")
add(v.done())

v = V("outcome-cost-codes", ["P-06", "P-09", "P-10", "P-16"], "a cost the reservation can't cover, or in another unit, is invalid; so is any cost on resolve failed")
team(v, policy(budget=USD(100)))
v.step(prop("p", cost=USD(40)), "allow").step(claim("c", "p"), "allow")
v.step(outc("o0", "c", "succeeded", "yes", cost={"unit": "EUR-cent", "amount": 1}), "invalid", note="another unit")
v.step(outc("o1", "c", "unknown", "yes"), "allow", check={"effects.p.phase": "unknown"})
v.step(E("r0", "effect.resolve", X, {"proposal": "p", "result": "failed", "cost": USD(0)}), "invalid", note="cost only with succeeded")
v.step(E("r1", "effect.resolve", X, {"proposal": "p", "result": "succeeded", "cost": {"unit": "EUR-cent", "amount": 1}}), "invalid")
v.step(E("r2", "effect.resolve", X, {"proposal": "p", "result": "succeeded", "cost": USD(40)}), "allow", check={"budgetLeft": USD(60)})
add(v.done())

v = V("decision-order", ["P-16", "R-12", "R-05"], "the checks every kind shares run in a fixed order: shape, pins, author key, position (seq 1, seen, refs), denied server")
team(v, policy(servers={"deny": ["d.example"]}))
v.step(E("s1", "message", M, {"extra": 1}), "invalid", profiles={M: REVOKED()}, note="shape before the key")
v.step(E("s2", "message", M, {}, refs=[ABSENT_ID]), "denied", note="the key before references")
v.step(ms("s3", M, U, "member"), "invalid", note="pins before the key: U has no pinned profile")
v.step(E("s4", "space.create", M, {"policy": policy()}), "denied", note="the key before 'only at seq 1'")
v.step(E("s5", "space.create", M, {"policy": policy()}), "invalid", profiles={M: human()}, note="a valid key: now it is the second space.create")
v.step(E("s6", "message", Z, {}, refs=[ABSENT_ID]), "invalid", note="references before the denied server")
v.step(E("s7", "message", Z, {}), "denied", note="denied server")
v.step(E("s8", "message", O, {}, space="s2:a.example"), "invalid", note="the first entry of a space must be space.create")
vec = v.done(); del vec["profiles"][U]
add(vec)

v = V("kind-check-order", ["P-16"], "within a kind the checks run in the order of the P-16 table: references before state, state before authority only where the table says so")
team(v, policy(budget=USD(100), approvals=[{"action": "git.push", "approvers": ["owner"]}]))
v.step(ms("g", O, G, "guest"), "allow")
v.step(prop("pr1", cost=USD(10)), "allow").step(E("x1", "effect.cancel", O, {"proposal": "pr1"}), "allow", check={"effects.pr1.phase": "cancelled"})
v.step(appr("a0", "pr1", author=O, digest="other"), "invalid", note="digest before phase")
v.step(appr("a1", "pr1", author=O), "denied", note="cancelled")
v.step(prop("pr2", cost=USD(40)), "allow").step(appr("a2", "pr2"), "allow").step(claim("c2", "pr2"), "allow")
v.step(outc("o0", "c2", "succeeded", "yes", author=M, cost=USD(99)), "invalid", note="the cost before the author")
v.step(outc("o1", "c2", "succeeded", "yes", author=M, cost=USD(10)), "denied")
v.step(outc("o2", "c2", "succeeded", "yes"), "allow", check={"effects.pr2.phase": "succeeded"})
v.step(outc("o3", "c2", "succeeded", "no"), "denied", note="the claim is not open before the pair is judged")
v.step(prop("pr3", cost=USD(10)), "allow").step(appr("a3", "pr3"), "allow").step(claim("c3", "pr3"), "allow")
v.step(outc("o4", "c3", "unknown", "yes"), "allow", check={"effects.pr3.phase": "unknown"})
v.step(E("r0", "effect.resolve", M, {"proposal": "pr3", "result": "failed", "cost": USD(1)}), "denied", note="the author before the cost")
v.step(E("r1", "effect.resolve", X, {"proposal": "pr3", "result": "failed", "cost": USD(1)}), "invalid")
v.step(claim("c9", ABSENT_ID, author=M), "invalid", note="no such proposal, whoever asks")
v.step(claim("c8", "pr2", author=M), "denied")
v.step(E("ck0", "checkpoint", G, {"through": 99}), "denied", note="the role before the position")
v.step(E("ck1", "checkpoint", M, {"through": 99}), "invalid")
v.step(E("rd", "redact", Z, {"target": ABSENT_ID}), "invalid", note="the target exists before the author is judged")
add(v.done())

v = V("small-p04-rules", ["P-04", "P-05", "P-11"], "checkpoints need owner or member; task.cancel may repeat; a move to the current home is allowed")
team(v)
v.step(ms("g", O, G, "guest"), "allow")
v.step(E("ck", "checkpoint", G, {"through": 1}), "denied")
v.step(E("t", "task", M, {"to": [P]}), "allow").step(E("c1", "task.cancel", M, {"task": "t"}), "allow").step(E("c2", "task.cancel", M, {"task": "t"}), "allow")
v.step(E("mv", "space.move", O, {"to": "a.example", "accept": ACCEPT}), "allow", check={"home": "a.example"})
add(v.done())

v = V("owners-may-charge-any-task", ["P-06"], "naming a task needs being its assignee, for any task; owners are exempt")
team(v, policy(budget=USD(1000)))
v.step(E("t", "task", O, {"to": [P], "budget": USD(100)}), "allow").step(E("t2", "task", O, {"to": [P]}), "allow")
v.step(prop("p1", author=O, cost=USD(10), task="t"), "allow", note="an owner who is not an assignee")
v.step(prop("p2", author=M, cost=USD(10), task="t"), "denied")
v.step(prop("p3", author=M, cost=USD(10), task="t2"), "denied", note="also for a task without a budget")
v.step(prop("p4", author=P, cost=USD(10), task="t2"), "allow")
add(v.done())

v = V("decide-ignores-log-fields", ["R-25", "R-11"], "Policy reads no nonce, header time, contentHash or sig: those belong to the Log, and vectors may stub them")
team(v)
e = E("m", "message", M, {}); e["nonce"] = ""; e["time"] = "yesterday"; e["contentHash"] = "not-a-hash"; e["sig"] = "whatever"
v.step(e, "allow")
add(v.done())

v = V("only-humans-create-spaces", ["P-03", "P-11"], "a space is created by a human (its first owner) and can't deny its own home")
v.prof(BOT, AG)
v.step(create(author=BOT, id="C0"), "denied", note="an agent can't become an owner by creating a space")
v.step(create(policy(servers={"deny": ["a.example"]}), id="C1"), "invalid", note="denies its own home")
v.step(create(), "allow")
add(v.done())

# ── round 26 ──



v = V("approval-cap-counts-open-approvals", ["P-08"], "M6 (reviewer's s3): the cap counts unexpired unconsumed approvals by other authors; 16 that have expired leave room for a new one, and the touch drops them")
CROWD = [f"@c{i}:a.example" for i in range(17)]
team(v, policy(approvals=[{"action": "*", "approvers": ["member"]}]))
for i, a_ in enumerate(CROWD): v.step(ms(f"cm{i}", O, a_, "member"), "allow")
v.step(prop("p"), "allow")
until = (BASE + timedelta(seconds=v.t + 20)).strftime("%Y-%m-%dT%H:%M:%SZ")
for i, a_ in enumerate(CROWD[:16]): v.step(appr(f"a{i}", "p", author=a_, expires=until), "allow")
v.step(appr("a16", "p", author=CROWD[16]), "denied", note="16 open approvals by others: the cap")
v.step(appr("a17", "p", author=CROWD[16]), "allow", dt=10, check={"effects.p.approvals": [{"id": "a17", "author": CROWD[16], "keyId": "k1"}]}, note="all 16 expired: they don't count, and this touch dropped them")
add(v.done())

v = V("relevant-actors-grow-with-the-pins", ["P-01", "P-15"], "M3: relevantActors(state, entry, ctx) is the sequencer's whole pin rule; with nothing pinned it names every candidate, with the profiles pinned it adds the guards and stops after the first candidate whose key is valid")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("d", author=M, executor=BOT), "allow", check={"effects.d.guardedFor": [BOT]})
v.step(appr("a1", "d", author=P), "allow").step(appr("a2", "d", author=X), "allow").step(appr("a3", "d", author=OP), "allow")
v.actors(claim("c", "d", author=BOT), [BOT, M, P, X, OP], pinned=[])
v.actors(claim("c", "d", author=BOT), [BOT, M, OP, P, X], pinned=[BOT, M])
v.actors(claim("c", "d", author=BOT), [BOT, M, OP, P])
v.step(E("msg", "message", M, {}), "allow", profiles={P: human({"k1": {"publicKey": "pk", "status": "revoked"}})}, note="P's key is revoked")
v.actors(claim("c", "d", author=BOT), [BOT, M, OP, P, X])
v.step(claim("c", "d", author=BOT), "allow", check={"effects.d.claims.0.approval": "a2", "effects.d.claims.0.guardApprovals": ["a3"]}, note="P's approval is skipped, X's is consumed, and the guard's")
add(v.done())

v = V("guard-status-takes-the-agent-view", ["P-15", "R-24"], "M5, P8, Z1: guardStatus reads only policy, guarded and the tasks whose accepted lists the agent (han.ts GuardInput), so a host passes the state {agent} reply as is")
agents(v, policy(sessions=MEMBERS3))
VIEW = {"space": S, "head": 9, "home": "a.example", "policy": policy(sessions=MEMBERS3), "guarded": {BOT: True}, "tasks": {}}
v.guard_view(BOT, VIEW, {"guard": OP, "guarded": True, "forced": False})
v.guard_view(BOT2, dict(VIEW, guarded={}), {"guard": OP, "guarded": False, "forced": False})
v.guard_view(BOT2, dict(VIEW, guarded={}, policy=policy(sessions=sess("member", "member", "member", MODES, True))), {"guard": OP, "guarded": True, "forced": True})
TASKV = {"author": BOT, "to": [BOT2, M], "open": True, "state": "accepted", "cancelRequested": False, "depth": 0, "seq": 8, "accepted": [M, BOT2], "guardedFor": [BOT]}
v.guard_view(BOT2, dict(VIEW, guarded={}, tasks={"ab" * 32: TASKV}), {"guard": OP, "guarded": True, "forced": False, "guards": [BOT]})
v.guard_view(M, dict(VIEW, guarded={}, tasks={"ab" * 32: TASKV}), {"guarded": True, "forced": False, "guards": [BOT]})
add(v.done())

# ── round 28 (DECISIONS-r28): the edges of recorded guarding ──
v = V("guarded-approvals-do-not-count", ["P-15", "P-07 E3", "P-01", "P-08"], "R2 (Q2), V5: an approval by an author who becomes guarded, by its choice or by forcing, never counts: the fold drops it when the author chooses guarding or a policy.set turns forcing on (judged from the actorKind the approval recorded), so a claim never meets, skips or pins it")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "pay", "approvers": ["member"]}]))
v.step(prop("p", author=P, action="pay"), "allow").step(appr("ab", "p", author=BOT), "allow", note="BOT isn't guarded yet: a rule approver like any member")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"effects.p.approvals": []}, note="T2: choosing guarding drops BOT's open approvals")
v.step(claim("c0", "p"), "denied", note="BOT is guarded at the claim: its approval doesn't count")
v.step(appr("am", "p", author=M), "allow")
v.actors(claim("c1", "p"), [X, P, M])
v.step(claim("c1", "p"), "allow", check={"effects.p.claims.0.approval": "am"})
v.step(prop("q", author=P, action="pay", executor=M), "allow").step(appr("aq", "q", author=BOT2), "allow")
v.step(prop("r", author=P, action="pay", executor=M), "allow").step(appr("ar", "r", author=BOT2), "allow").step(appr("ar2", "r", author=OP), "allow")
v.step(E("ps", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, True), approvals=[{"action": "pay", "approvers": ["member"]}])}), "allow",
       check={"effects.q.approvals": [], "effects.r.approvals": [{"id": "ar2", "author": OP, "keyId": "k1"}]}, note="V5: forcing on drops the open approvals of the agents it guards, judged from the actorKind each approval recorded")
v.step(claim("cq0", "q", author=M), "denied", note="BOT2's approval is gone")
v.actors(claim("cr", "r", author=M), [M, P, OP])
v.step(claim("cr", "r", author=M), "allow", check={"effects.r.claims.0.approval": "ar2"}, note="no forced candidate is left to skip or pin")
v.step(appr("aq2", "q", author=P), "allow", check={"effects.q.approvals": [{"id": "aq2", "author": P, "keyId": "k1"}]})
v.step(claim("cq", "q", author=M), "allow", check={"effects.q.claims.0.approval": "aq2"})
add(v.done())

v = V("guards-are-never-crowded-out", ["P-08", "P-15"], "R3 (Q3): the cap counts only approvals that aren't a guard's own: a guard's approval neither counts toward MAX_OPEN_APPROVALS nor is refused by it, and the guard holds one open approval")
CROWD28 = [f"@k{i}:a.example" for i in range(17)]
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "pay", "approvers": ["member"]}]))
for i, a_ in enumerate(CROWD28): v.step(ms(f"km{i}", O, a_, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT, action="pay"), "allow", check={"effects.p.guardedFor": [BOT]})
for i, a_ in enumerate(CROWD28[:16]): v.step(appr(f"a{i}", "p", author=a_), "allow")
v.step(appr("g1", "p", author=OP), "allow", note="Q3: 16 open approvals by members don't block the guard")
v.step(appr("a16", "p", author=CROWD28[16]), "denied", note="the cap: 16 open approvals by other non-guards")
v.step(appr("g2", "p", author=OP), "allow", check={"effects.p.approvals.16": {"id": "g2", "author": OP, "keyId": "k1"}}, note="the guard refreshes its one open approval")
v.step(claim("c", "p"), "allow", check={"effects.p.claims.0.approval": "a0", "effects.p.claims.0.guardApprovals": ["g2"]})
v.step(prop("q", author=BOT, action="pay"), "allow")
for i, a_ in enumerate(CROWD28[:15]): v.step(appr(f"b{i}", "q", author=a_), "allow")
v.step(appr("gq", "q", author=OP), "allow")
v.step(appr("b15", "q", author=CROWD28[15]), "allow", note="the guard's approval doesn't count toward the cap: 15 others")
v.step(appr("b16", "q", author=CROWD28[16]), "denied")
add(v.done())

v = V("a-full-guard-chain-is-claimable", ["P-15", "P-08", "P-05"], "R3 (Q3): in a forced space a task chain of depth 16 and an effect make 19 agents in guardedFor with 19 guards; all 19 may approve, and then it can be claimed")
CHAIN = [f"@g{i}:b.example" for i in range(19)]
GUARDS = [f"@h{i}:b.example" for i in range(19)]
for a_, h_ in zip(CHAIN, GUARDS): v.prof(a_, dict(AG, operator=h_))
v.step(create(policy(maxDelegationDepth=16, sessions=sess("member", "member", "member", MODES, True))), "allow")
for i, a_ in enumerate(CHAIN + GUARDS): v.step(ms(f"cm{i}", O, a_, "member"), "allow")
v.step(E("t0", "task", CHAIN[0], {"to": [CHAIN[1]]}), "allow", check={"tasks.t0.guardedFor": CHAIN[:1]})
for i in range(1, 17): v.step(E(f"t{i}", "task", CHAIN[i], {"to": [CHAIN[i + 1]], "parent": f"t{i - 1}"}), "allow")
v.step(prop("p", author=CHAIN[17], executor=CHAIN[18], task="t16"), "allow", check={"tasks.t16.depth": 16, "effects.p.guardedFor": CHAIN})
for i, h_ in enumerate(GUARDS[:18]): v.step(appr(f"a{i}", "p", author=h_), "allow")
v.step(claim("c0", "p", author=CHAIN[18]), "denied", note="the executor's guard hasn't approved")
v.step(appr("a18", "p", author=GUARDS[18]), "allow", note="the 19th guard: no cap stops it")
v.step(claim("c", "p", author=CHAIN[18]), "allow", check={"effects.p.claims.0.guardApprovals": [f"a{i}" for i in range(19)]})
add(v.done())

v = V("guarded-agents-may-leave", ["P-15", "P-03"], "R5 (Q5): a guarded author may set its own role to none (leaving is not governing); every other member.set stays denied, its own included, and joining again is the owners' to grant")
agents(v, policy(join="open", sessions=sess("member", "member", "member", MODES, True)))
v.step(ms("g", BOT, BOT, "guest"), "denied", note="changing its own role is governing")
v.step(ms("l", BOT, BOT, "none"), "allow", check={"roles": {O: "owner", M: "member", P: "member", X: "member", OP: "member", BOT2: "member"}}, note="a forced agent leaves")
v.step(ms("l2", BOT2, BOT, "none"), "denied", note="removing another is still governing")
v.step(ms("x", X, X, "none"), "allow", note="so does a forced service")
v.step(ms("j", BOT, BOT, "member"), "denied", note="an open join is not leaving: an owner re-admits it")
v.step(ms("j2", O, BOT, "member"), "allow")
add(v.done())

v = V("assignees-carry-their-tasks-guarding", ["P-15", "R-24", "§7.5"], "T1 (S1), V1, V4, X1, X4: an effect that names no task holds carried(proposer), the guardedFor of every task the proposer accepted and hasn't closed for itself: an agent's later, task-less proposal (the reviewer's S1) and a human delegate's work both wait for the delegator's guard once they accept; an unaccepted assignment, or a progress report, burdens nothing; the accepting delegate's parentless subtask carries the delegator too; a co-assignee closing the task ends nothing for the others; work proposed after an assignee's own final update is free, work proposed before stays recorded")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("t", "task", BOT, {"to": [BOT2, M]}), "allow", check={"tasks.t.guardedFor": [BOT], "tasks.t.accepted": []})
v.step(prop("p", author=BOT2, task="t"), "allow", check={"effects.p.guardedFor": [BOT]}, note="naming the task carries its guarding, accepted or not")
v.step(prop("n0", author=BOT2), "allow", check={"effects.n0.guardedFor": []}, note="V4: BOT2 hasn't accepted t: an assignment alone burdens nothing")
v.step(E("ab", "task.update", BOT2, {"task": "t", "state": "accepted"}), "allow", check={"tasks.t.accepted": [BOT2]})
v.step(prop("n", author=BOT2), "allow", check={"effects.n.guardedFor": [BOT]}, note="S1: a later proposal by the accepting assignee that names no task")
v.step(claim("cn0", "n"), "denied", note="E3: BOT's guard hasn't approved")
v.step(appr("an", "n", author=OP), "allow").step(claim("cn", "n"), "allow", check={"effects.n.claims.0.guardApprovals": ["an"]})
v.step(prop("hn0", author=M), "allow", check={"effects.hn0.guardedFor": []}, note="the human assignee hasn't accepted")
v.step(E("am0", "task.update", M, {"task": "t", "state": "progress"}), "allow", check={"tasks.t.accepted": [BOT2]}, note="X4 (W10): a progress report doesn't accept")
v.step(E("am", "task.update", M, {"task": "t", "state": "accepted"}), "allow", check={"tasks.t.accepted": [BOT2, M]}, note="only an explicit accept does")
v.step(prop("hn", author=M), "allow", check={"effects.hn.guardedFor": [BOT]}, note="a human assignee carries it too, once it accepted")
v.step(claim("chn0", "hn"), "denied")
v.step(E("tc", "task.cancel", BOT, {"task": "t"}), "allow")
v.step(prop("hc", author=M), "allow", check={"effects.hc.guardedFor": [BOT]}, note="a cancel request doesn't close the task")
v.step(E("t2", "task", BOT2, {"to": [X]}), "allow", check={"tasks.t2.guardedFor": [BOT]}, note="V1 (U1): the accepting delegate's subtask without a parent carries carried(BOT2)")
v.step(prop("x", author=X, executor=X, task="t2"), "allow", check={"effects.x.guardedFor": [BOT]})
v.step(E("done", "task.update", M, {"task": "t", "state": "done"}), "allow", check={"tasks.t.open": False, "tasks.t.accepted": [BOT2]}, note="X1: M's final update ends what M carries, and only that")
v.step(prop("h2", author=M), "allow", check={"effects.h2.guardedFor": []}, note="M closed the task for itself: its later work is free")
v.step(claim("ch2", "h2"), "allow")
v.step(prop("n2", author=BOT2), "allow", check={"effects.n2.guardedFor": [BOT]}, note="X1 (W1): a co-assignee closing the task ends nothing for BOT2")
v.step(E("bd", "task.update", BOT2, {"task": "t", "state": "done"}), "allow", check={"tasks.t.accepted": [], "tasks.t.open": False}, note="X1: BOT2's own final update on the closed task ends its part; nothing else changes")
v.step(prop("n3", author=BOT2), "allow", check={"effects.n3.guardedFor": []})
v.step(claim("chn1", "hn"), "denied", note="what was recorded before the close never shrinks")
add(v.done())

v = V("delegates-carry-the-limits", ["P-15", "P-16", "P-05"], "V1 (U1, the reviewer's three paths): while carried(X), the guardedFor of the tasks X accepted, is not empty, X may not approve, govern or steer others, like a guarded author; a task it creates without a parent carries carried(X); an owner that accepts carries them too; the limits end with each assignee's own final update (X1), and an unaccepted assignment imposes none")
v.prof(BOT3, AG)
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member", "owner"]}], membersMayInvite=True))
v.step(ms("b3", O, BOT3, "member"), "allow").step(ms("h", O, G, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow").step(E("s3", "session.open", BOT3, {"steerMode": "auto"}), "allow")
v.step(E("t", "task", BOT, {"to": [BOT2, O]}), "allow", check={"tasks.t.guardedFor": [BOT]})
v.step(prop("hp", author=G), "allow")
v.step(appr("a0", "hp", author=BOT2), "allow", note="V4: BOT2 hasn't accepted t: no limits")
v.step(E("acc", "task.update", BOT2, {"task": "t", "state": "accepted"}), "allow")
v.step(appr("a1", "hp", author=BOT2), "denied", note="U1, approve: BOT2 carries BOT's limits")
v.step(E("i3", "session.input", BOT2, {"session": "s3"}), "denied", note="U1, steer: BOT2 may not steer others")
v.step(E("i4", "session.input", BOT, {"session": "s3"}), "denied", note="as BOT itself may not")
v.step(ms("inv", BOT2, Z, "guest"), "denied", note="no governing: membersMayInvite would let a member invite")
v.step(E("t3", "task", BOT2, {"to": [BOT3]}), "allow", check={"tasks.t3.guardedFor": [BOT], "tasks.t3.accepted": []}, note="U1, the parentless subtask: it carries carried(BOT2)")
v.step(prop("p3", author=BOT3, task="t3", executor=X), "allow", check={"effects.p3.guardedFor": [BOT]})
v.step(E("ts", "task", BOT2, {"to": [BOT2, BOT3], "parent": "t"}), "allow", check={"tasks.ts.accepted": [BOT2], "tasks.ts.guardedFor": [BOT]}, note="V4: an author assigning itself has accepted (an agent claiming an issue); its co-assignee has not")
v.step(appr("g3", "p3", author=G), "allow").step(claim("c30", "p3"), "denied", note="BOT's guard must approve the subtask's work")
v.step(appr("ao0", "hp", author=O), "allow", note="V4 (U4): an unsolicited assignment to an owner burdens nothing")
v.step(E("oacc", "task.update", O, {"task": "t", "state": "accepted"}), "allow", note="an owner accepts BOT's task")
v.step(E("ops", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[])}), "denied", note="a carrying owner may not govern")
v.step(appr("ao", "hp", author=O), "denied", note="nor approve")
v.step(appr("op3", "p3", author=OP), "allow", note="BOT's guard approves; it carries nothing").step(claim("c3", "p3"), "allow")
v.step(E("done", "task.update", BOT2, {"task": "t", "state": "done"}), "allow")
v.step(E("dts", "task.update", BOT2, {"task": "ts", "state": "done"}), "allow")
v.step(appr("a2", "hp", author=BOT2), "allow", note="BOT2 closed t and ts itself: carried(BOT2) is empty")
v.step(E("i5", "session.input", BOT2, {"session": "s3"}), "allow")
v.step(E("ops1", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[], membersMayInvite=True)}), "denied", note="X1: BOT2 closing t ends nothing for O, which accepted it too")
v.step(E("od", "task.update", O, {"task": "t", "state": "done"}), "allow", note="O, an assignee, closes its own part of the closed task")
v.step(E("ops2", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[], membersMayInvite=True)}), "allow")
v.step(prop("p4", author=BOT3, task="t3"), "allow", check={"effects.p4.guardedFor": [BOT]}, note="what t3 recorded never shrinks")
add(v.done())



v = V("forced-service-executors-need-their-operator", ["P-15", "§11"], "R7 (Q4): in a forced space an effect's service executor is guarded too, even on an owner's own effect: its operator must hold a role there and approve")
agents(v, policy(sessions=sess("member", "member", "member", MODES, True)))
v.step(prop("p", author=O), "allow", check={"effects.p.guardedFor": [X]})
v.step(claim("c0", "p"), "denied", note="no service exemption: actorKind is self-declared")
v.step(appr("a", "p", author=OP), "allow").step(claim("c1", "p"), "allow", check={"effects.p.claims.0.guardApprovals": ["a"]})
add(v.done())

# ── round 29 (DECISIONS-r29): the host half of delegation becomes a Policy fact; the cap counts only what can still count ──
v = V("guarded-tasks-are-bounded", ["P-15", "P-16"], "T1, V2, X6: MAX_GUARDED_FOR (19) is a hard bound on every proposal, counting its proposer and executor whether guarded or not: a proposal whose guardedFor (carried(proposer) and carried(executor) included) with its proposer and executor would hold more than 19 agents is denied; a task's guardedFor may hold at most 17, so a proposer and an executor always fit; closing a task makes room")
FORCED29 = [f"@f{i}:b.example" for i in range(20)]
for a_ in FORCED29: v.prof(a_, AG)
v.prof(X, XS)
v.step(create(policy(sessions=sess("member", "member", "member", MODES, True))), "allow")
v.step(ms("m1", O, M, "member"), "allow").step(ms("op", O, OP, "member"), "allow").step(ms("x", O, X, "member"), "allow")
for i, a_ in enumerate(FORCED29): v.step(ms(f"fm{i}", O, a_, "member"), "allow")
for i, a_ in enumerate(FORCED29): v.step(E(f"t{i}", "task", a_, {"to": [M]}), "allow", check={f"tasks.t{i}.guardedFor": [a_]})
v.step(prop("p0", author=M, executor=X), "allow", check={"effects.p0.guardedFor": [X]}, note="V4: 20 tasks assigned, none accepted: they burden nothing")
for i in range(17): v.step(E(f"a{i}", "task.update", M, {"task": f"t{i}", "state": "accepted"}), "allow")
v.step(prop("p", author=M, executor=X), "allow", check={"effects.p.guardedFor": FORCED29[:17] + [X]}, note="17 carried, then the executor; with the proposer M, 19 agents: at the bound")
v.step(E("a17", "task.update", M, {"task": "t17", "state": "accepted"}), "allow")
v.step(prop("q", author=M, executor=X), "denied", note="V2: 18 carried, M and X make 20, though M is never guarded")
v.step(prop("q1", author=M, executor=M), "allow", check={"effects.q1.guardedFor": FORCED29[:18]}, note="18 carried and M: 19")
v.step(E("a18", "task.update", M, {"task": "t18", "state": "accepted"}), "allow")
v.step(prop("q2", author=M, executor=M), "denied", note="19 carried and M: 20")
v.step(prop("q3", author=M, executor=M, task="t19"), "denied", note="X3: M executes, so carried(M) joins t19's agent")
v.step(E("tm", "task", M, {"to": [OP]}), "denied", note="X6: a parentless task records carried(M), 19 agents; a task may hold 17")
v.step(E("d0", "task.update", M, {"task": "t0", "state": "done"}), "allow").step(E("d1", "task.update", M, {"task": "t1", "state": "done"}), "allow")
v.step(prop("q4", author=M, executor=M, task="t19"), "allow", check={"effects.q4.guardedFor": [FORCED29[19]] + FORCED29[2:19]}, note="the named task's agents first, then carried(executor) in the order the tasks were created (X3)")
v.step(prop("q5", author=M, executor=X, task="t19"), "denied", note="Z1: work named under any task carries guards(proposer) too: t19's agent, 17 carried, X and M make 20")
v.step(E("tm2", "task", M, {"to": [OP]}), "allow", check={"tasks.tm2.guardedFor": FORCED29[2:19]}, note="V1, X6: a parentless task records carried(author): 17, at the task bound")
add(v.done())

v = V("tasks-carry-an-external-reference", ["R-09", "P-05", "§5"], "V13: a task may name an external reference (an issue URL): printable ASCII without spaces, 1 to 1024 characters; Policy reads nothing else from it")
team(v)
v.step(E("t", "task", O, {"to": [M], "external": "https://github.com/lmvdz/han/issues/30"}), "allow")
v.step(E("t1", "task", O, {"to": [M], "external": "github:lmvdz/han#30"}), "allow")
v.step(E("t2", "task", O, {"to": [M], "external": ""}), "invalid", note="empty")
v.step(E("t3", "task", O, {"to": [M], "external": "an issue"}), "invalid", note="a space")
v.step(E("t4", "task", O, {"to": [M], "external": "x" * 1025}), "invalid", note="too long")
v.step(E("t5", "task", O, {"to": [M], "external": 30}), "invalid", note="not a string")
add(v.done())

v = V("later-guarding-stays-within-the-bound", ["P-15", "P-08"], "V2 (U2, the reviewer's counterexample): the proposer and executor count toward the bound at the proposal whether guarded or not, so when both become guarded later a claim still needs at most 19 guards, and the effect stays within MAX_UNCONSUMED_APPROVALS (36) and MAX_APPROVALS (55)")
BOTS30 = [f"@d{i}:b.example" for i in range(18)]
OPS30 = [f"@e{i}:b.example" for i in range(18)]
HUM30 = [f"@w{i}:a.example" for i in range(16)]
PR30, EX30, OPP30, OPE30 = "@prop:c.example", "@exec:c.example", "@opp:c.example", "@ope:c.example"
for a_, o_ in zip(BOTS30, OPS30): v.prof(a_, dict(AG, operator=o_))
v.prof(PR30, dict(AG, operator=OPP30)).prof(EX30, dict(XS, operator=OPE30))
v.step(create(policy(approvals=[{"action": "*", "approvers": ["member"]}], sessions=MEMBERS3)), "allow")
for i, a_ in enumerate([PR30, EX30, OPP30, OPE30] + OPS30 + BOTS30 + HUM30): v.step(ms(f"mm{i}", O, a_, "member"), "allow")
for i, a_ in enumerate(BOTS30):
    v.step(E(f"s{i}", "session.open", a_, {"steerMode": "guarded"}), "allow").step(E(f"t{i}", "task", a_, {"to": [PR30]}), "allow")
    v.step(E(f"a{i}", "task.update", PR30, {"task": f"t{i}", "state": "accepted"}), "allow")
v.step(prop("q", author=PR30, executor=EX30), "denied", note="18 carried, the unguarded proposer and executor make 20")
v.step(E("d17", "task.update", PR30, {"task": "t17", "state": "done"}), "allow")
v.step(prop("p", author=PR30, executor=EX30), "allow", check={"effects.p.guardedFor": BOTS30[:17]}, note="17 + 2 = 19")
v.step(E("sp", "session.open", PR30, {"steerMode": "guarded"}), "allow").step(E("se", "session.open", EX30, {"steerMode": "guarded"}), "allow", note="both become guarded after the proposal")
for i, o_ in enumerate(OPS30[:17] + [OPP30]): v.step(appr(f"g{i}", "p", author=o_), "allow")
v.step(claim("c0", "p", author=EX30), "denied", note="the executor's guard hasn't approved: 19 guards")
v.step(appr("g18", "p", author=OPE30), "allow")
for i, h_ in enumerate(HUM30): v.step(appr(f"h{i}", "p", author=h_), "allow")
v.step(claim("c", "p", author=EX30), "allow", check={"effects.p.claims.0.approval": "g0", "effects.p.claims.0.guardApprovals": [f"g{i}" for i in range(19)]},
       note="19 guard approvals, the rule approval being the first guard's own; 16 open by members, at most 36 unconsumed")
for i, o_ in enumerate(OPS30[:17] + [OPP30, OPE30]): v.step(appr(f"r{i}", "p", author=o_), "allow")
v.step(appr("hx", "p", author=HUM30[0]), "allow", note="a member refreshes its own")
add(v.done())


v = V("cap-counts-only-countable-approvals", ["P-08", "P-01", "P-15"], "T2, V3, V5 (S2, U3, U5): an open approval counts toward MAX_OPEN_APPROVALS only while it is an E3 candidate now (it matches the current rule and separateApprover, its author holds a role) and its author isn't guarded; forcing on drops the agents' open approvals, judged from the actorKind each recorded, so no approver is pinned for an approve and nothing counts again when forcing goes off; an approval's fold drops the open approvals that don't count")
AGENTS29 = [f"@a{i}:b.example" for i in range(16)]
HUM30C = [f"@u{i}:a.example" for i in range(16)]
for a_ in AGENTS29: v.prof(a_, AG)
team(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(ms("g", O, G, "member"), "allow").step(ms("op", O, OP, "member"), "allow").step(ms("z", O, Z, "member"), "allow")
for i, a_ in enumerate(AGENTS29 + HUM30C): v.step(ms(f"am{i}", O, a_, "member"), "allow")
v.step(prop("p", author=P, executor=M), "allow").step(prop("q", author=P, executor=M), "allow")
for i, a_ in enumerate(AGENTS29): v.step(appr(f"a{i}", "p", author=a_), "allow").step(appr(f"b{i}", "q", author=a_), "allow")
v.step(appr("g0", "p", author=G), "denied", note="16 countable approvals by others")
v.step(E("f1", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, True), approvals=[{"action": "*", "approvers": ["member"]}])}), "allow",
       check={"effects.p.approvals": [], "effects.q.approvals": []}, note="U5: forcing on drops the 16 agents' open approvals, judged from the actorKind each recorded")
v.actors(appr("g1", "p", author=G), [G, P, M])
v.step(appr("g1", "p", author=G), "allow", check={"effects.p.approvals": [{"id": "g1", "author": G, "keyId": "k1"}]}, note="no approver is pinned for an approve")
v.step(claim("c", "p", author=M), "allow", check={"effects.p.claims.0.approval": "g1"})
v.step(E("f0", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}])}), "allow", note="forcing off")
v.step(appr("gq", "q", author=G), "allow", note="the dropped approvals never come back")
v.step(prop("r", author=P, executor=M), "allow")
for i, a_ in enumerate(HUM30C): v.step(appr(f"u{i}", "r", author=a_), "allow")
v.step(appr("z0", "r", author=Z), "denied")
v.step(E("ro", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["owner"]}])}), "allow", note="U3: owners change the rule; the 16 member approvals stay in the state")
v.step(appr("or", "r", author=O), "allow", check={"effects.r.approvals": [{"id": "or", "author": O, "keyId": "k1"}]}, note="U3: they are no E3 candidates, so they don't count, and this approval's fold drops them")
v.step(claim("cr", "r", author=M), "allow", check={"effects.r.claims.0.approval": "or"})
v.step(E("rm", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}])}), "allow")
v.step(prop("s", author=P, executor=M), "allow")
for i, a_ in enumerate(HUM30C): v.step(appr(f"v{i}", "s", author=a_), "allow")
for i, a_ in enumerate(HUM30C): v.step(ms(f"dg{i}", O, a_, "guest"), "allow")
v.step(appr("os", "s", author=OP), "allow", check={"effects.s.approvals": [{"id": "os", "author": OP, "keyId": "k1"}]}, note="U3: 16 approvers demoted to guest are no candidates of the rule member")
v.step(claim("cs", "s", author=M), "allow", check={"effects.s.claims.0.approval": "os"})
add(v.done())


v = V("lost-roles-drop-approvals", ["P-08", "P-03", "P-15"], "T2 (S2, the reviewer's second repro): the fold drops an author's unconsumed approvals when it loses its role (none or banned) or chooses guarding, so they don't block the cap and don't come back; a consumed one stays with its claim and is dropped if a not-started outcome returns it")
HUMANS29 = [f"@h{i}:b.example" for i in range(16)]
v.prof(BOT, AG).prof(BOT2, AG)
team(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(ms("g", O, G, "member"), "allow").step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow")
for i, a_ in enumerate(HUMANS29): v.step(ms(f"hm{i}", O, a_, "member"), "allow")
v.step(prop("p", author=P, executor=M), "allow")
for i, a_ in enumerate(HUMANS29): v.step(appr(f"a{i}", "p", author=a_), "allow")
for i, a_ in enumerate(HUMANS29): v.step(ms(f"x{i}", O, a_, "none" if i < 8 else "banned"), "allow")
v.step(ms("back", O, HUMANS29[0], "member"), "allow", check={"effects.p.approvals": []}, note="removed or banned: their approvals are gone, and re-adding brings none back")
v.step(appr("m", "p", author=G), "allow").step(claim("c", "p", author=M), "allow")
v.step(prop("q", author=P, executor=M), "allow").step(appr("bq", "q", author=BOT), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"effects.q.approvals": []}, note="choosing guarding drops BOT's open approvals")
v.step(appr("b2q", "q", author=BOT2), "allow").step(claim("cq", "q", author=M), "allow")
v.step(ms("x2", O, BOT2, "none"), "allow", check={"effects.q.approvals": [{"id": "b2q", "author": BOT2, "keyId": "k1", "consumedBy": "cq"}]}, note="a consumed approval stays with its claim")
v.step(outc("oq", "cq", "failed", "no", author=M), "allow", check={"effects.q.approvals": [], "effects.q.phase": "open"}, note="returned, its author holds no role: dropped")
add(v.done())

v = V("revoked-keys-still-count-until-superseded", ["P-08", "R-12"], "T2: key revocation isn't visible in the fold, so an approval signed with a since-revoked key still counts toward the cap until it expires or is superseded; its author supersedes it with an approval signed by a valid key")
KEYED29 = [f"@k{i}:b.example" for i in range(16)]
K2 = {"k1": {"publicKey": "pk", "status": "revoked"}, "k2": {"publicKey": "pk2", "status": "valid"}}
team(v, policy(approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(ms("g", O, G, "member"), "allow")
for i, a_ in enumerate(KEYED29): v.step(ms(f"km{i}", O, a_, "member"), "allow")
v.step(prop("p", author=P, executor=M), "allow")
for i, a_ in enumerate(KEYED29): v.step(appr(f"a{i}", "p", author=a_), "allow")
v.step(appr("g0", "p", author=G), "denied", profiles={a_: human(K2) for a_ in KEYED29}, note="every approver's k1 is revoked: their approvals still count")
v.step(claim("c0", "p", author=M), "denied", note="E3: no usable approval")
v.step(E("r0", "effect.approve", KEYED29[0], {"proposal": "p", "planDigest": digest_of("p")}, key="k2"), "allow", note="an approver supersedes its own approval")
v.step(claim("c", "p", author=M), "allow", check={"effects.p.claims.0.approval": "r0"})
add(v.done())

v = V("guarded-approvals-grant-no-cancel", ["P-04", "P-15", "P-08"], "T7 (S7), V5: an approval whose author is guarded at the cancel's seq grants no cancel right (a consumed one stays with its claim); unforced again, the consumed approval grants it again; an open one is dropped when forcing goes on, and its right with it")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}]))
v.step(prop("p", author=P, executor=M), "allow").step(appr("ab", "p", author=BOT), "allow").step(claim("c", "p", author=M), "allow", check={"effects.p.claims.0.approval": "ab"})
v.step(E("f1", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, True), approvals=[{"action": "*", "approvers": ["member"]}])}), "allow", note="forcing on: BOT is guarded; its consumed approval stays with the claim")
v.step(E("x0", "effect.cancel", BOT, {"proposal": "p"}), "denied", note="S7: BOT's approval grants no cancel right while BOT is guarded")
v.step(E("f0", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}])}), "allow")
v.step(E("x1", "effect.cancel", BOT, {"proposal": "p"}), "allow", check={"effects.p.cancelRequested": True}, note="unforced, its approval grants the right again")
v.step(prop("q", author=P, executor=M), "allow").step(appr("bq", "q", author=BOT), "allow")
v.step(E("f2", "policy.set", O, {"policy": policy(sessions=sess("member", "member", "member", MODES, True), approvals=[{"action": "*", "approvers": ["member"]}])}), "allow", check={"effects.q.approvals": []}, note="V5: forcing on drops BOT's open approval")
v.step(E("f3", "policy.set", O, {"policy": policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member"]}])}), "allow")
v.step(E("x2", "effect.cancel", BOT, {"proposal": "q"}), "denied", note="its approval is gone")
add(v.done())


v = V("agents-name-an-operator", ["§4.3", "R-09", "P-16"], "T8 (S8): a non-human profile (agent or service) must name an operator at its profile space.create, else invalid; a human's may name none")
v.prof("@:b.example", human())
v.step(E("A0", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "key": {"keyId": "k1", "publicKey": "pk"}}}, space="profile:@ghost:b.example"), "invalid", note="an agent with no operator")
v.step(E("S0", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "service", "key": {"keyId": "k1", "publicKey": "pk"}}}, space="profile:@svc:b.example"), "invalid", note="a service with no operator")
v.step(E("A1", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": OP, "key": {"keyId": "k1", "publicKey": "pk"}}}, space="profile:@ghost:b.example"), "allow")
v.step(E("H0", "space.create", "@:b.example", {"policy": policy(visibility="public"), "profile": {"actorKind": "human", "key": {"keyId": "k1", "publicKey": "pk"}}}, space="profile:@hu:b.example"), "allow", note="a human has no operator")
add(v.done())

# ── round 31 (DECISIONS-r31): per-assignee closure, linked carrying, carrying executors, explicit acceptance, the task bound, denied servers ──
D31, E31, H31 = "@d:b.example", "@e:b.example", "@h:a.example"

v = V("closing-ends-only-the-closers-carry", ["P-15", "P-05", "P-16"], "X1, Z2 (the reviewer's p3_selfclose, the co-assignee decline, Q2 and Q5): an assignee's carry ends only with its own final update, when an owner who isn't an assignee makes a final update (a force-close, on a closed task too), or when the assignee leaves the space; the guarded author or another assignee closing or declining ends nothing, and neither does an owner's task.cancel; a closed task takes only final updates, which change only accepted")
v.prof(D31, AG).prof(E31, AG)
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member", "owner"]}]))
v.step(ms("d", O, D31, "member"), "allow").step(ms("e", O, E31, "member"), "allow").step(ms("h", O, H31, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("t", "task", BOT, {"to": [BOT, D31]}), "allow", check={"tasks.t.accepted": [BOT], "tasks.t.guardedFor": [BOT]}, note="BOT assigns itself too: accepted at creation")
v.step(E("ad", "task.update", D31, {"task": "t", "state": "accepted"}), "allow", check={"tasks.t.accepted": [BOT, D31]})
v.step(E("bc", "task.update", BOT, {"task": "t", "state": "done"}), "allow", check={"tasks.t.open": False, "tasks.t.accepted": [D31]}, note="p3: the guarded delegator closes the task")
v.step(prop("pd", author=D31), "allow", check={"effects.pd.guardedFor": [BOT]}, note="X1: D still carries BOT's guarding")
v.step(appr("ad0", "pd", author=D31), "denied", note="and may not approve")
v.step(appr("ao", "pd", author=O), "allow").step(claim("cd0", "pd"), "denied", note="BOT's guard must approve D's task-less work")
v.step(E("dp", "task.update", D31, {"task": "t", "state": "progress"}), "denied", note="a closed task takes no update but a final one")
v.step(E("dd", "task.update", D31, {"task": "t", "state": "done"}), "allow", check={"tasks.t.accepted": [], "tasks.t.state": "done"}, note="D's own final update on the closed task")
v.step(E("dd2", "task.update", D31, {"task": "t", "state": "done"}), "allow", check={"tasks.t.accepted": [], "tasks.t.state": "done"}, note="Z2: another final update changes nothing")
v.step(prop("pd2", author=D31), "allow", check={"effects.pd2.guardedFor": []})
v.step(appr("ad1", "pd2", author=D31), "allow", note="D's carry ended with its own final update")
v.step(E("t2", "task", BOT, {"to": [D31, E31]}), "allow")
v.step(E("ad2", "task.update", D31, {"task": "t2", "state": "accepted"}), "allow")
v.step(E("ed", "task.update", E31, {"task": "t2", "state": "declined"}), "allow", check={"tasks.t2.open": False, "tasks.t2.accepted": [D31]}, note="a co-assignee that never accepted declines: the task closes")
v.step(prop("pd3", author=D31), "allow", check={"effects.pd3.guardedFor": [BOT]}, note="X1: E's decline ends nothing for D")
v.step(E("ep", "task.update", E31, {"task": "t2", "state": "progress"}), "denied", note="the task is closed")
v.step(E("dd3", "task.update", D31, {"task": "t2", "state": "failed"}), "allow", check={"tasks.t2.state": "declined", "tasks.t2.accepted": []}, note="D's own final update keeps the closed task's state")
v.step(E("t3", "task", BOT, {"to": [E31]}), "allow").step(E("ae3", "task.update", E31, {"task": "t3", "state": "accepted"}), "allow")
v.step(E("oc", "task.cancel", O, {"task": "t3"}), "allow", check={"tasks.t3.accepted": [E31], "tasks.t3.open": True, "tasks.t3.cancelRequested": True}, note="Z2 (Q2): an owner's task.cancel only asks; it ends no carry")
v.step(prop("pe", author=E31), "allow", check={"effects.pe.guardedFor": [BOT]}, note="E still carries BOT's guarding")
v.step(E("bc3", "task.cancel", BOT, {"task": "t2"}), "denied", note="a closed task takes no cancel")
v.step(E("of3", "task.update", O, {"task": "t3", "state": "cancelled"}), "allow", check={"tasks.t3.accepted": [], "tasks.t3.open": False}, note="an owner who isn't an assignee force-closes it for everyone")
v.step(E("t4", "task", BOT, {"to": [E31]}), "allow").step(E("ae4", "task.update", E31, {"task": "t4", "state": "accepted"}), "allow")
v.step(E("bc4", "task.cancel", BOT, {"task": "t4"}), "allow", check={"tasks.t4.accepted": [E31]}, note="the guarded author's own cancel request ends nothing")
v.step(E("of", "task.update", O, {"task": "t4", "state": "cancelled"}), "allow", check={"tasks.t4.accepted": [], "tasks.t4.open": False}, note="X1: an owner who isn't an assignee force-closes it for everyone")
v.step(prop("pe2", author=E31), "allow", check={"effects.pe2.guardedFor": []})
v.step(E("t5", "task", BOT, {"to": [D31, E31]}), "allow").step(E("ad5", "task.update", D31, {"task": "t5", "state": "accepted"}), "allow").step(E("ae5", "task.update", E31, {"task": "t5", "state": "accepted"}), "allow")
v.step(E("ed5", "task.update", E31, {"task": "t5", "state": "done"}), "allow", check={"tasks.t5.open": False, "tasks.t5.accepted": [D31]})
v.step(E("of5", "task.update", O, {"task": "t5", "state": "cancelled"}), "allow", check={"tasks.t5.accepted": [], "tasks.t5.state": "done", "tasks.t5.open": False}, note="Z2 (Q5, Y9): an owner's final update clears accepted on a closed task, and changes nothing else")
v.step(E("oc5", "task.cancel", O, {"task": "t5"}), "denied", note="a closed task still takes no cancel")
v.step(E("t6", "task", BOT, {"to": [D31]}), "allow").step(E("ad6", "task.update", D31, {"task": "t6", "state": "accepted"}), "allow", check={"tasks.t6.accepted": [D31]})
v.step(ms("dl", D31, D31, "none"), "allow", check={"tasks.t6.accepted": []}, note="Z2: an actor that leaves the space leaves every accepted list")
v.step(ms("dr", O, D31, "member"), "allow")
v.step(prop("pd6", author=D31), "allow", check={"effects.pd6.guardedFor": []}, note="re-admitted, D carries nothing")
v.step(E("ad7", "task.update", D31, {"task": "t6", "state": "accepted"}), "allow", check={"tasks.t6.accepted": [D31]}, note="until it accepts again")
v.step(ms("db", O, D31, "banned"), "allow", check={"tasks.t6.accepted": []}, note="banning removes it too")
add(v.done())

v = V("a-guarded-authors-work-all-carries", ["P-15", "R-24", "§7.5"], "Z1 (the reviewer's p4_cascade and Q4): while X carries a guarded agent's task, X is guarded by that agent's guard: everything X creates records guards(X), whatever parent or task it names, so the guarding reaches whoever accepts X's work")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["member", "owner"]}]))
v.step(ms("h", O, H31, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("t1", "task", BOT, {"to": [O]}), "allow")
v.step(E("op1", "task.update", O, {"task": "t1", "state": "progress"}), "allow", check={"tasks.t1.accepted": []}, note="p4: the lead reports progress; that accepts nothing (X4)")
v.step(E("t2", "task", O, {"to": [H31]}), "allow", check={"tasks.t2.guardedFor": []})
v.step(E("ah2", "task.update", H31, {"task": "t2", "state": "accepted"}), "allow")
v.step(E("t3", "task", H31, {"to": [M]}), "allow", check={"tasks.t3.guardedFor": []})
v.step(E("am3", "task.update", M, {"task": "t3", "state": "accepted"}), "allow")
v.step(prop("dep", author=OP), "allow")
v.step(appr("ao", "dep", author=O), "allow").step(appr("ah", "dep", author=H31), "allow").step(appr("am", "dep", author=M), "allow", note="p4: none of the team is guarded")
v.step(E("ac1", "task.update", O, {"task": "t1", "state": "accepted"}), "allow", check={"tasks.t1.accepted": [O]}, note="now the lead accepts BOT's task")
v.step(E("u", "task", OP, {"to": [O]}), "allow").step(E("au", "task.update", O, {"task": "u", "state": "accepted"}), "allow", check={"tasks.u.guardedFor": []})
v.step(E("su", "task", O, {"to": [H31], "parent": "u"}), "allow", check={"tasks.su.guardedFor": [BOT]}, note="Z1: O's subtask of an unrelated parent records guards(O)")
v.step(E("ash", "task.update", H31, {"task": "su", "state": "accepted"}), "allow")
v.step(prop("hp", author=H31, task="su"), "allow", check={"effects.hp.guardedFor": [BOT]})
v.step(appr("ah2", "hp", author=H31), "denied", note="H accepted O's guarded work: H is guarded too")
v.step(prop("pu", author=O, executor=X, task="u"), "allow", check={"effects.pu.guardedFor": [BOT]}, note="Z1: O's effect named under the unrelated task u")
v.step(appr("ao2", "hp", author=O), "denied", note="O is guarded while O carries")
v.step(E("sl", "task", O, {"to": [M], "parent": "t1"}), "allow", check={"tasks.sl.guardedFor": [BOT]}, note="a subtask of O's accepted task")
v.step(E("sl2", "task", M, {"to": [M], "parent": "sl"}), "allow", check={"tasks.sl2.guardedFor": [BOT]}, note="and everything below it")
v.step(prop("pl", author=O, executor=X, task="t1"), "allow", check={"effects.pl.guardedFor": [BOT]})
v.step(E("tf", "task", O, {"to": [M]}), "allow", check={"tasks.tf.guardedFor": [BOT]}, note="a parentless task")
v.step(prop("pf", author=O, executor=X), "allow", check={"effects.pf.guardedFor": [BOT]}, note="and a task-less effect")
v.step(E("uq", "task", M, {"to": [O]}), "allow", check={"tasks.uq.guardedFor": [BOT]}, note="M accepted sl2, its own subtask of the guarded chain: M is guarded too")
v.step(E("s4", "task", O, {"to": [M], "parent": "uq"}), "allow", check={"tasks.s4.guardedFor": [BOT]}, note="Q4: a carrying author's subtask under a task it never accepted carries too")
add(v.done())

v = V("carrying-executors-need-the-guard", ["P-15", "P-07 E3"], "X3, Z1 (the reviewer's p1 W-a and Q1): an effect's guardedFor holds guards(executor) at the proposal, and E3 recomputes guards(proposer) and guards(executor) at the claim, so a carrying delegate can't execute anything without the delegator's guard, whenever it was proposed")
v.prof(D31, AG)
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(ms("d", O, D31, "member"), "allow").step(ms("h", O, H31, "member"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("t", "task", BOT, {"to": [D31]}), "allow")
v.step(prop("e0", author=H31, executor=D31), "allow", check={"effects.e0.guardedFor": []}, note="D hasn't accepted: nothing carried")
v.step(E("ad", "task.update", D31, {"task": "t", "state": "accepted"}), "allow")
v.step(prop("e1", author=H31, executor=D31), "allow", check={"effects.e1.guardedFor": [BOT]}, note="X3: a human asks the carrying D to execute")
v.step(appr("a1", "e1", author=O), "allow").step(claim("c0", "e1", author=D31), "denied", note="BOT's guard hasn't approved")
v.step(appr("g1", "e1", author=OP), "allow").step(claim("c1", "e1", author=D31), "allow", check={"effects.e1.claims.0.guardApprovals": ["g1"]})
v.step(appr("a0", "e0", author=O), "allow").step(claim("c2", "e0", author=D31), "denied", note="Z1 (Q1): D carries BOT now, and e0 never counted BOT: propose again")
v.step(prop("e2", author=D31, executor=D31), "allow", check={"effects.e2.guardedFor": [BOT]}).step(appr("a2", "e2", author=O), "allow")
v.step(claim("c3", "e2", author=D31), "denied", note="BOT's guard hasn't approved")
v.step(E("dd", "task.update", D31, {"task": "t", "state": "done"}), "allow", check={"tasks.t.accepted": []})
v.step(claim("c4", "e0", author=D31), "allow", note="D's own final update ended the carry: e0 needs no guard")
v.step(claim("c5", "e2", author=D31), "denied", note="what e2 recorded never shrinks")
add(v.done())

v = V("only-an-explicit-accept-accepts", ["P-05", "P-15"], "X4 (W10): only task.update with state accepted puts its author in accepted; progress doesn't; an author assigning itself has accepted at creation")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(E("t", "task", BOT, {"to": [M, BOT]}), "allow", check={"tasks.t.accepted": [BOT]})
v.step(E("p0", "task.update", M, {"task": "t", "state": "progress"}), "allow", check={"tasks.t.accepted": [BOT], "tasks.t.state": "progress"})
v.step(prop("n0", author=M), "allow", check={"effects.n0.guardedFor": []}, note="M only reported progress: it carries nothing")
v.step(E("a0", "task.update", M, {"task": "t", "state": "accepted"}), "allow", check={"tasks.t.accepted": [BOT, M]})
v.step(E("p1", "task.update", M, {"task": "t", "state": "progress"}), "allow", check={"tasks.t.accepted": [BOT, M]}, note="progress after accepting changes nothing")
v.step(prop("n1", author=M), "allow", check={"effects.n1.guardedFor": [BOT]})
add(v.done())

v = V("guarded-tasks-leave-room-to-work", ["P-15", "P-16"], "X6 (W11, the reviewer's p2_bound): a task's guardedFor may hold at most 17 agents at its creation, so a proposer and an executor always fit under the 19 of a proposal: a task at 18 is denied, and anyone may work a task at 17")
CHAIN31 = [f"@g{i}:b.example" for i in range(18)]
for a_ in CHAIN31: v.prof(a_, AG)
v.prof(X, XS).prof(D31, dict(human()))
v.step(create(policy(maxDelegationDepth=16, sessions=sess("member", "member", "member", MODES, True))), "allow")
for i, a_ in enumerate([OP, X, D31] + CHAIN31): v.step(ms(f"mm{i}", O, a_, "member"), "allow")
for i in range(16):
    body = {"to": [CHAIN31[i + 1]]}
    if i: body["parent"] = f"c{i - 1}"
    v.step(E(f"c{i}", "task", CHAIN31[i], body), "allow", check={f"tasks.c{i}.guardedFor": CHAIN31[:i + 1]})
v.step(E("c16", "task", CHAIN31[16], {"to": [D31], "parent": "c15"}), "allow", check={"tasks.c16.guardedFor": CHAIN31[:17]}, note="17 agents: at the task bound")
v.step(E("c16b", "task", CHAIN31[16], {"to": [CHAIN31[17]], "parent": "c15"}), "allow")
v.step(E("a17", "task.update", CHAIN31[17], {"task": "c16b", "state": "accepted"}), "allow")
v.step(E("c17", "task", CHAIN31[17], {"to": [D31]}), "denied", note="X6: carried(g17), 17 agents, and g17 itself: 18 is over the task bound (a subtask of c16b would be too deep)")
v.step(E("ad", "task.update", D31, {"task": "c16", "state": "accepted"}), "allow")
v.step(prop("w", author=D31, executor=X, task="c16"), "allow", check={"effects.w.guardedFor": CHAIN31[:17] + [X]}, note="17, the human proposer and the forced service executor: 19, workable")
v.step(prop("w2", author=D31, executor=D31, task="c16"), "allow")
v.step(prop("w3", author=O, executor=X, task="c16"), "allow", note="an owner works it too")
add(v.done())

v = V("denied-servers-approvals-are-dropped", ["P-08", "P-07 E3", "P-04"], "X7 (W12, the reviewer's p5_deny): the policy.set that denies a server drops the open approvals of its actors, so E3 never uses an approval whose author's server is denied; a consumed one a not-started outcome returns is dropped too")
team(v, policy(approvals=[{"action": "*", "approvers": ["member", "owner"]}]))
v.step(ms("z", O, Z, "member"), "allow").step(ms("g", O, G, "member"), "allow")
v.step(prop("e", author=O), "allow").step(appr("az", "e", author=Z), "allow")
v.step(prop("f", author=O), "allow").step(appr("az2", "f", author=Z), "allow").step(claim("cf", "f"), "allow", check={"effects.f.claims.0.approval": "az2"})
v.step(E("deny", "policy.set", O, {"policy": policy(approvals=[{"action": "*", "approvers": ["member", "owner"]}], servers={"deny": ["d.example"]})}), "allow",
       check={"effects.e.approvals": [], "effects.f.approvals": [{"id": "az2", "author": Z, "keyId": "k1", "consumedBy": "cf"}]}, note="p5: Z's open approval goes; its consumed one stays with the claim")
v.step(appr("az3", "e", author=Z), "denied", note="a denied server's actor approves nothing")
v.step(claim("ce", "e"), "denied", note="E3: no usable approval")
v.step(outc("of", "cf", "failed", "no"), "allow", check={"effects.f.approvals": [], "effects.f.phase": "open"}, note="returned, its author's server denied: dropped")
v.step(appr("ag", "e", author=G), "allow").step(claim("ce2", "e"), "allow", check={"effects.e.claims.0.approval": "ag"})
add(v.done())


v = V("grammar-bounds", ["§2", "R-09"], "X18 (Rust port clarifications): a Time's year is 0001 to 9999; a ServerName is at most 253 characters; opaque Json (an extension body) nests at most 32 arrays and objects, the outermost counted")
team(v)
v.step(E("t0", "task", O, {"to": [M], "deadline": "0000-12-31T23:59:59Z"}), "invalid", note="year 0000 is not a Time")
v.step(E("t1", "task", O, {"to": [M], "deadline": "0001-01-01T00:00:00Z"}), "allow").step(E("t9", "task", O, {"to": [M], "deadline": "9999-12-31T23:59:59Z"}), "allow")
LONG253 = ".".join(["a" * 63] * 3 + ["b" * 61])
v.step(ms("s253", O, "@u:" + LONG253, "none"), "allow", note="253 characters")
v.step(ms("s254", O, "@u:" + LONG253 + "c", "none"), "invalid", note="254 characters")
v.step(E("j32", "x.note", M, {"a": NEST(31)}), "allow", note="32 containers: the body and 31 below it")
v.step(E("j33", "x.note", M, {"a": NEST(32)}), "invalid", note="33 containers")
add(v.done())


# ── round 32 (DECISIONS-r32): carrying is guarding; a guard is not trapped by its agent ──
v = V("carrying-is-guarding", ["P-15", "P-16", "P-07 E3", "P-04"], "Z1 (the reviewer's Q1 and Q3): while X carries a guarded agent's task, X is guarded: E3 recomputes guards(proposer) and guards(executor) at the claim, and a carrying owner is a guarded author that may not force-close or cancel others' tasks, move the space or govern; guardStatus reports guards(X)")
v.prof(D31, AG)
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(ms("d", O, D31, "member"), "allow").step(ms("h", O, H31, "owner"), "allow")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("e", author=D31, executor=D31), "allow", check={"effects.e.guardedFor": []}, note="Q1: proposed before D accepts anything")
v.step(prop("e1", author=M, executor=D31), "allow", check={"effects.e1.guardedFor": []}, note="and another member's effect that D executes")
v.step(E("t", "task", BOT, {"to": [D31]}), "allow").step(E("ad", "task.update", D31, {"task": "t", "state": "accepted"}), "allow")
v.guard(D31, {"guard": OP, "guarded": True, "forced": False, "guards": [BOT]})
v.step(appr("ae", "e", author=O), "allow").step(claim("ce", "e", author=D31), "denied", note="Z1, E3: guards(D) holds BOT at the claim, and the proposal never counted it: propose again")
v.step(appr("ae1", "e1", author=O), "allow").step(claim("ce1", "e1", author=D31), "denied", note="as the executor too")
v.step(appr("ge", "e", author=OP), "denied", note="BOT's guard is no guard of e, whose guardedFor is empty: nothing it approves can count")
v.step(E("t1", "task", BOT, {"to": [H31]}), "allow").step(E("ah", "task.update", H31, {"task": "t1", "state": "accepted"}), "allow")
v.guard(H31, {"guarded": True, "forced": False, "guards": [BOT]})
v.step(E("hc", "task.update", H31, {"task": "t", "state": "cancelled"}), "denied", note="Q3: a carrying owner may not force-close another's task")
v.step(E("hk", "task.cancel", H31, {"task": "t"}), "denied", note="nor cancel another's task")
v.step(E("hm", "space.move", H31, {"to": "b.example", "accept": ACCEPT}), "denied", note="nor move the space")
v.step(ms("hs", H31, M, "guest"), "denied", note="nor govern")
v.step(E("th", "task", H31, {"to": [M]}), "allow", check={"tasks.th.guardedFor": [BOT]}, note="its own work carries its guards")
v.step(E("hk2", "task.cancel", H31, {"task": "th"}), "allow", note="and it may cancel its own task")
v.step(E("hd", "task.update", H31, {"task": "t1", "state": "done"}), "allow", check={"tasks.t1.accepted": []}, note="its own final update ends the carry")
v.step(E("hc2", "task.update", H31, {"task": "t", "state": "cancelled"}), "allow", check={"tasks.t.accepted": [], "tasks.t.open": False}, note="now H may force-close, which ends D's carry")
v.guard(D31, {"guard": OP, "guarded": False, "forced": False, "guards": []})
v.step(claim("ce3", "e", author=D31), "allow", note="e needs no guard any more")
add(v.done())

v = V("a-guard-is-not-trapped-by-its-agent", ["P-15", "P-16", "P-08"], "Z3 (the reviewer's probe6): an approval whose author is a required guard of that effect is exempt from the guarded Limits: a guard that carries its own agent's task still approves that agent's effects, and its own work under the task, which needs its own approval")
agents(v, policy(sessions=MEMBERS3, approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("e0", author=BOT), "allow", check={"effects.e0.guardedFor": [BOT]})
v.step(E("t", "task", BOT, {"to": [OP]}), "allow").step(E("ao", "task.update", OP, {"task": "t", "state": "accepted"}), "allow")
v.guard(OP, {"guarded": True, "forced": False, "guards": [BOT]})
v.step(appr("a0", "e0", author=O), "allow").step(appr("g0", "e0", author=OP), "allow", note="Z3: approving is the guard's role")
v.step(claim("c0", "e0"), "allow", check={"effects.e0.claims.0.guardApprovals": ["g0"]})
v.step(prop("e1", author=OP, task="t"), "allow", check={"effects.e1.guardedFor": [BOT]}, note="OP's own work under the task")
v.step(appr("a1", "e1", author=O), "allow").step(claim("c10", "e1"), "denied", note="needs BOT's guard: OP itself")
v.step(appr("g1", "e1", author=OP), "allow", note="a guard's approval of its own guarded work").step(claim("c1", "e1"), "allow", check={"effects.e1.claims.0.guardApprovals": ["g1"]})
v.step(prop("pm", author=M), "allow", check={"effects.pm.guardedFor": []}).step(appr("gm", "pm", author=OP), "denied", note="OP is no guard of M's effect: the Limits hold")
add(v.done())


v = V("never-confirmed-agent-is-unaccountable", ["P-03", "P-07 E1", "P-07 E2", "P-05"], "an agent whose operator never confirmed it: under allowAgents any it may join and act; once the space switches to with-operator it can't propose, claim, open a budgeted task, or have its proposal claimed, a new grant to such an agent is denied, a move between readable roles is not re-checked, and a confirmation lets it act again")
UNCONF = {"actorKind": "agent", "operator": OP, "operatorConfirmed": False, "keys": {"k1": {"publicKey": "pk", "status": "valid"}}}
BOT2 = "@bot2:b.example"
v.prof(BOT, UNCONF).prof(BOT2, UNCONF).prof(X, dict(human(), actorKind="service", operatorConfirmed=True))
team(v, policy(budget=USD(500)))
v.step(ms("b", O, BOT, "member"), "allow", note="allowAgents any: no confirmation needed")
v.step(E("t", "task", O, {"to": [BOT], "budget": USD(100)}), "allow")
v.step(prop("p0", author=BOT, cost=USD(5), task="t"), "allow", note="any: an unconfirmed agent may propose")
v.step(E("pol", "policy.set", O, {"policy": policy(budget=USD(500), allowAgents="with-operator")}), "allow")
v.step(ms("b2", O, BOT2, "member"), "denied", note="granting a readable role to an unconfirmed agent")
v.step(prop("p1", author=BOT, cost=USD(5), task="t"), "denied", note="accountability is re-checked at every proposal")
v.step(E("t2", "task", BOT, {"to": [BOT], "budget": USD(10), "parent": "t"}), "denied", note="and at every budgeted task")
v.step(claim("c0", "p0"), "denied", note="E2: the proposer is not accountable at claim time")
v.step(prop("p2", author=O, executor=BOT, cost=USD(5)), "allow", note="a human may still name the agent as executor")
v.step(claim("c2", "p2", author=BOT), "denied", note="E1: the executor is not accountable")
v.step(ms("g", O, BOT, "guest"), "allow", note="moving between readable roles is never re-checked")
v.step(ms("b3", O, BOT, "member"), "allow", note="nor is moving back")
v.step(claim("c0b", "p0"), "allow", profiles={BOT: dict(UNCONF, operatorConfirmed=True)}, note="the operator confirmed: its proposal can be claimed")
v.step(prop("p3", author=BOT, cost=USD(5), task="t"), "allow")
add(v.done())

v = V("executor-refusal", ["P-07a", "P-04", "§6.4"], "round 33: the executor may cancel an effect it is the executor of while the effect is open, holding a role; not in phase claimed or unknown, not for another's effect, not without a role")
team(v)
v.step(ms("m4", O, G, "guest"), "allow")
v.step(prop("p1"), "allow").step(E("x1", "effect.cancel", X, {"proposal": "p1"}), "allow", check={"effects.p1.phase": "cancelled", "effects.p1.cancelRequested": True}, note="the executor refuses an open effect")
v.step(claim("c1", "p1"), "denied", note="cancelled for good")
v.step(E("x1b", "effect.cancel", X, {"proposal": "p1"}), "denied", note="final")
v.step(prop("p2"), "allow").step(E("x2", "effect.cancel", M, {"proposal": "p2"}), "denied", note="M is not the executor, proposer, approver or owner")
v.step(prop("p3", executor=M), "allow").step(E("x3", "effect.cancel", X, {"proposal": "p3"}), "denied", note="another executor's effect")
v.step(E("x3b", "effect.cancel", M, {"proposal": "p3"}), "allow", check={"effects.p3.phase": "cancelled"}, note="its own executor may")
v.step(prop("p4"), "allow").step(claim("c4", "p4"), "allow")
v.step(E("x4", "effect.cancel", X, {"proposal": "p4"}), "denied", note="claimed: the executor has no cancel right of its own", check={"effects.p4.phase": "claimed", "effects.p4.cancelRequested": False})
v.step(outc("o4", "c4", "succeeded", "yes"), "allow", check={"effects.p4.phase": "succeeded"})
v.step(prop("p5", repeatable=True), "allow").step(claim("c5", "p5"), "allow").step(outc("o5", "c5", "failed", "yes"), "allow", check={"effects.p5.phase": "open"})
v.step(E("x5", "effect.cancel", X, {"proposal": "p5"}), "allow", check={"effects.p5.phase": "cancelled", "effects.p5.cancelRequested": True}, note="a repeatable effect that went back to open")
v.step(prop("p6"), "allow").step(claim("c6", "p6"), "allow").step(outc("o6", "c6", "unknown", "yes"), "allow", check={"effects.p6.phase": "unknown"})
v.step(E("x6", "effect.cancel", X, {"proposal": "p6"}), "denied", note="unknown: only the usual authors", check={"effects.p6.phase": "unknown", "effects.p6.cancelRequested": False})
v.step(prop("p7", executor=Z), "allow").step(E("x7", "effect.cancel", Z, {"proposal": "p7"}), "denied", note="the executor holds no role")
v.step(prop("p8", executor=G), "allow").step(E("x8", "effect.cancel", G, {"proposal": "p8"}), "allow", check={"effects.p8.phase": "cancelled"}, note="a guest executor holds a role")
v.step(prop("p9"), "allow").step(ms("b1", O, X, "banned"), "allow").step(E("x9", "effect.cancel", X, {"proposal": "p9"}), "denied", note="banned: no role")
add(v.done())

# ── P-17 semantic gates and risk tiers (round 33, implemented ahead of the round) ──
R, H3 = "@rev:a.example", "@h3:a.example"
GK = {"k1": {"publicKey": "pk", "status": "valid"}}
REVIEWER = {"actorKind": "agent", "operator": O, "operatorConfirmed": True, "keys": GK}
BOTP = {"actorKind": "agent", "operator": OP, "operatorConfirmed": True, "keys": GK}
REPO, REPO_B = "github:o/r", "github:o/b"
MISSING = "<missing>"

def chg(files, repo=REPO, label="d", total=None, truncated=False):
    """A change summary: files are (path, kind, lines) and, for a rename, (path, "rename", lines, fromPath)."""
    fl = []
    for f in files:
        d = {"path": f[0], "kind": f[1], "lines": f[2]}
        if f[1] == "rename": d["fromPath"] = f[3]
        fl.append(d)
    c = {"repo": repo, "deltaDigest": digest_of("delta:" + label), "total": len(fl) if total is None else total, "files": fl}
    if truncated: c["truncated"] = True
    return c

def cdigest(c):
    return hashlib.sha256(json.dumps(c, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()

def lprop(id, change=None, author=P, **kw):
    e = prop(id, author=author, action=kw.pop("action", "vcs.land"), **kw)
    if change is not None: e["body"]["change"] = change
    return e

def review(label="d", kind="han.review/1"):
    return {"kind": kind, "over": digest_of("delta:" + label)}

def lappr(id, pr, author=O, evidence=None):
    e = appr(id, pr, author=author)
    if evidence is not None: e["body"]["evidence"] = evidence
    return e

GATES = {"small": 20, "large": 500,
         "paths": [{"glob": "payments/**", "class": "sensitive"}, {"glob": "ops/**", "class": "sensitive"},
                   {"glob": "migrations/**", "class": "critical"}, {"glob": "auth/**", "class": "critical"},
                   {"glob": "only-b/**", "class": "critical", "repo": REPO_B},
                   {"glob": ".github/**", "class": "docs"}, {"glob": "**/Cargo.lock", "class": "generated"},
                   {"glob": "docs/**", "class": "docs"}, {"glob": "**/*.md", "class": "docs"},
                   {"glob": "**/tests/**", "class": "tests"}, {"glob": "gen/**", "class": "generated"}],
         "owners": [{"glob": "payments/**", "owners": [P, R]}, {"glob": "auth/**", "owners": [M]}]}
LAND_RULES = [{"action": "vcs.land", "maxTier": 1, "approvers": [R, "owner"], "evidence": "han.review/1"},
              {"action": "vcs.land", "maxTier": 2, "approvers": ["@path-owner", "owner"], "humans": True},
              {"action": "vcs.land", "approvers": ["owner", "member"], "humans": True}]

v = V("gate-tiers", ["P-17"], "round 33: Policy derives a vcs.land's tier from its change summary and the policy's gates: path classes, sizes, the built-in never-auto paths, renames, repo-scoped rules, and a summary that is missing or truncated fails closed; the proposer states no tier")
team(v, policy(gates=GATES))
def tier(v, id, change, want, note=None, **extra):
    v.step(lprop(id, change), "allow", check=dict({f"effects.{id}.gate.tier": want}, **extra), note=note)
tier(v, "a", chg([("docs/guide.md", "modify", 5)], label="a"), 0, "docs only, small", **{"effects.a.gate.deltaDigest": digest_of("delta:a"), "effects.a.gate.changeDigest": cdigest(chg([("docs/guide.md", "modify", 5)], label="a"))})
tier(v, "b", chg([("gen/x.rs", "add", 10), ("src/tests/t.rs", "modify", 3)], label="b"), 0, "generated and tests, small")
tier(v, "c1", chg([("docs/g.md", "modify", 20)], label="c1"), 0, "20 lines is small")
tier(v, "c2", chg([("docs/g.md", "modify", 21)], label="c2"), 1, "21 lines is not")
tier(v, "d", chg([("src/lib.rs", "modify", 3)], label="d"), 1, "ordinary code")
tier(v, "e", chg([("docs/g.md", "modify", 1), ("src/lib.rs", "modify", 1)], label="e"), 1, "docs and code")
tier(v, "f1", chg([("payments/pay.rs", "modify", 3)], label="f1"), 2, "a sensitive path")
tier(v, "f2", chg([("payments/NOTES.md", "modify", 1)], label="f2"), 2, "the first matching rule decides: payments comes before *.md")
tier(v, "g1", chg([("src/a.rs", "modify", 500)], label="g1"), 1, "500 lines is not large")
tier(v, "g2", chg([("src/a.rs", "modify", 501)], label="g2"), 2, "501 lines is")
tier(v, "g3", chg([("src/a.rs", "modify", 300), ("src/b.rs", "add", 300)], label="g3"), 2, "sizes add up")
tier(v, "h1", chg([("migrations/001.sql", "add", 3)], label="h1"), 3, "a critical path")
tier(v, "h2", chg([("auth/a.rs", "modify", 1), ("payments/p.rs", "modify", 1)], label="h2"), 3, "the highest path decides")
tier(v, "i1", chg([(".github/workflows/ci.yml", "modify", 1)], label="i1"), 2, "never auto: a rule that calls CI docs can't lower it")
tier(v, "i2", chg([("Cargo.lock", "modify", 1)], label="i2"), 2, "never auto: a lockfile called generated")
tier(v, "i3", chg([("crates/x/Cargo.toml", "modify", 1)], label="i3"), 2, "never auto: a dependency manifest")
tier(v, "i4", chg([("deploy/.env", "add", 1)], label="i4"), 2, "never auto: credentials")
tier(v, "i5", chg([("keys/server.pem", "add", 1)], label="i5"), 2, "never auto: a key")
tier(v, "i6", chg([(".han/policy.json", "modify", 1)], label="i6"), 2, "never auto: HAN's own config")
tier(v, "j1", chg([("docs/new.md", "rename", 0, "payments/old.md")], label="j1"), 2, "a rename is judged on both of its paths")
tier(v, "j2", chg([("payments/new.rs", "rename", 0, "docs/old.md")], label="j2"), 2, "and on the new path")
tier(v, "k1", chg([("only-b/x.rs", "modify", 1)], repo=REPO_B, label="k1"), 3, "a rule scoped to a repo applies in that repo")
tier(v, "k2", chg([("only-b/x.rs", "modify", 1)], label="k2"), 1, "and in no other")
tier(v, "l", chg([("docs/a.md", "modify", 1)], total=3, truncated=True, label="l"), 3, "files left out: fails closed")
v.step(lprop("m"), "allow", check={"effects.m.gate": {"tier": 3}}, note="no change summary: fails closed, and nothing to name evidence over")
v.step(prop("n"), "allow", check={"effects.n.gate": MISSING}, note="another action has no gate")
v.step(lprop("o", chg([("docs/a.md", "modify", 1)], label="o", total=0)), "invalid", note="total below the files listed")
bad = lprop("q", chg([("docs/a.md", "modify", 1)], label="q")); bad["body"]["tier"] = 0
v.step(bad, "invalid", note="a proposer states no tier: the body is closed")
v.step(lprop("r", chg([("docs/a.md", "modify", 1)], label="r"), action="git.push"), "invalid", note="a change summary belongs to a vcs.land")
v.step(E("pol", "policy.set", O, {"policy": policy(gates=dict(GATES, paths=[{"glob": "docs/**", "class": "critical"}]))}), "allow")
tier(v, "s", chg([("docs/g.md", "modify", 1)], label="s"), 3, "the new policy applies to a new proposal")
v.step(E("pol2", "policy.set", O, {"policy": policy()}), "allow", check={"effects.a.gate.tier": 0, "effects.s.gate.tier": 3}, note="a tier is fixed at the proposal: a later policy changes none")
v.step(lprop("t", chg([("docs/g.md", "modify", 1)], label="t")), "allow", check={"effects.t.gate": MISSING}, note="a policy without gates derives none")
add(v.done())

v = V("gate-schema", ["P-17", "R-09"], "round 33: the closed shapes of gates, approval rules, change summaries and approval evidence; every bound is checked")
v.step(create(), "allow")
def pol_with(**kw): return E("p" + str(len(v.v["steps"])), "policy.set", O, {"policy": policy(**kw)})
v.step(pol_with(gates=GATES, approvals=LAND_RULES), "allow", note="the full example is valid")
for note, g in [("small above large", dict(GATES, small=501)),
                ("unknown class", dict(GATES, paths=[{"glob": "a/**", "class": "secret"}])),
                ("a rule field the shape lacks", dict(GATES, paths=[{"glob": "a/**", "class": "docs", "tier": 0}])),
                ("an empty segment", dict(GATES, paths=[{"glob": "a//b", "class": "docs"}])),
                ("a segment of dots", dict(GATES, paths=[{"glob": "a/../b", "class": "docs"}])),
                ("** inside a segment", dict(GATES, paths=[{"glob": "a**/b", "class": "docs"}])),
                ("five ** segments", dict(GATES, paths=[{"glob": "**/**/**/**/**", "class": "docs"}])),
                ("a leading slash", dict(GATES, paths=[{"glob": "/a", "class": "docs"}])),
                ("a space in a glob", dict(GATES, paths=[{"glob": "a b", "class": "docs"}])),
                ("65 path rules", dict(GATES, paths=[{"glob": f"d{i}/**", "class": "docs"} for i in range(65)])),
                ("an owner rule with no owners", dict(GATES, owners=[{"glob": "a/**", "owners": []}])),
                ("nine owners", dict(GATES, owners=[{"glob": "a/**", "owners": [f"@u{i}:a.example" for i in range(9)]}])),
                ("an owner that is no actor", dict(GATES, owners=[{"glob": "a/**", "owners": ["owner"]}])),
                ("a repeated owner", dict(GATES, owners=[{"glob": "a/**", "owners": [M, M]}])),
                ("no owners member", {k: x for k, x in GATES.items() if k != "owners"})]:
    v.step(pol_with(gates=g), "invalid", note=note)
for note, rules in [("minTier above maxTier", [{"action": "vcs.land", "minTier": 2, "maxTier": 1, "approvers": [O]}]),
                    ("a tier above 3", [{"action": "vcs.land", "maxTier": 4, "approvers": [O]}]),
                    ("needs 0", [{"action": "vcs.land", "needs": 0, "approvers": [O]}]),
                    ("needs 4", [{"action": "vcs.land", "needs": 4, "approvers": [O]}]),
                    ("humans not a boolean", [{"action": "vcs.land", "humans": "yes", "approvers": [O]}]),
                    ("an evidence kind with capitals", [{"action": "vcs.land", "evidence": "Han.Review", "approvers": [O]}]),
                    ("an approver that is neither a role, an id nor @path-owner", [{"action": "vcs.land", "approvers": ["@path-owners"]}]),
                    ("an unknown rule field", [{"action": "vcs.land", "approvers": [O], "tier": 1}])]:
    v.step(pol_with(approvals=rules), "invalid", note=note)
v.step(pol_with(approvals=[{"action": "vcs.land", "minTier": 1, "maxTier": 1, "needs": 3, "humans": True, "evidence": "x", "approvers": ["@path-owner", O, "member"]}]), "allow", note="every rule field at its edge")
v.step(pol_with(gates=dict(GATES, small=0, large=0, paths=[], owners=[])), "allow", note="empty rule lists and zero limits")
v.step(pol_with(approvals=[{"action": "vcs.land", "approvers": ["owner"]}]), "allow")
v.step(ms("m1", O, P, "member"), "allow").step(ms("m2", O, X, "member"), "allow")
ok = chg([("a", "modify", 1), ("é", "add", 2), ("z/x", "rename", 0, "y")], label="s1")
ok["files"].sort(key=lambda f: f["path"].encode())
v.step(lprop("c0", ok), "allow", note="UTF-8 byte order: a, é (0xC3), z/x")
def badchange(note, mutate, label):
    c = chg([("a", "modify", 1), ("b", "modify", 1)], label=label)
    mutate(c)
    v.step(lprop(label, c), "invalid", note=note)
badchange("files out of byte order", lambda c: c["files"].reverse(), "u1")
badchange("a path twice", lambda c: c["files"].__setitem__(1, dict(c["files"][0])), "u2")
badchange("a rename without fromPath", lambda c: c["files"][0].update(kind="rename"), "u3")
badchange("fromPath on a modify", lambda c: c["files"][0].update(fromPath="z"), "u4")
badchange("a rename from itself", lambda c: c["files"][0].update(kind="rename", fromPath="a"), "u5")
badchange("an absolute path", lambda c: c["files"][0].update(path="/a"), "u6")
badchange("a dot-dot segment", lambda c: c["files"][0].update(path="x/../a"), "u7")
badchange("a trailing slash", lambda c: c["files"][0].update(path="a/"), "u8")
badchange("a control character", lambda c: c["files"][0].update(path="a\nb"), "u9")
badchange("a path over 255 bytes", lambda c: c["files"][0].update(path="a" * 256), "u10")
badchange("an unknown kind", lambda c: c["files"][0].update(kind="copy"), "u11")
badchange("a float for lines", lambda c: c["files"][0].update(lines=1.5), "u12")
badchange("truncated: false", lambda c: c.update(truncated=False), "u13")
badchange("truncated with all files listed", lambda c: c.update(truncated=True), "u14")
badchange("files left out and not truncated", lambda c: c.update(total=5), "u15")
badchange("an unknown member", lambda c: c.update(tier=0), "u16")
badchange("a repo with a space", lambda c: c.update(repo="a b"), "u17")
badchange("a digest that is no digest", lambda c: c.update(deltaDigest="abc"), "u18")
many = chg([(f"d/f{i:03d}", "modify", 1) for i in range(65)], label="u19")
v.step(lprop("u19", many), "invalid", note="65 files")
full = chg([(f"d/f{i:03d}", "modify", 1) for i in range(64)], label="u20")
v.step(lprop("u20", full), "allow", note="64 files fit")
fat = chg([("p/" + f"{i:02d}" + "x" * 200, "modify", 1) for i in range(64)], label="u21")
v.step(lprop("u21", fat), "invalid", note="over 12,288 bytes of summary")
trunc = chg([(f"d/f{i:03d}", "modify", 1) for i in range(64)], total=9000, truncated=True, label="u22")
v.step(lprop("u22", trunc), "allow", note="64 listed of 9,000: a truncated summary is valid")
for note, ev in [("evidence with no digest", {"kind": "han.review/1"}),
                 ("evidence with a bad kind", {"kind": "Han", "over": digest_of("delta:u20")}),
                 ("evidence over a non-digest", {"kind": "han.review/1", "over": "x"}),
                 ("evidence with an unknown member", dict(review("u20"), record=digest_of("r")))]:
    v.step(lappr("e" + str(len(v.v["steps"])), "u20", author=O, evidence=ev), "invalid", note=note)
v.step(lappr("ev1", "u20", author=O, evidence=review("u20")), "allow", note="evidence a human gives is only a record: shape-checked, never required of a human")
add(v.done())

v = V("gated-approvals", ["P-17", "P-08", "P-07"], "round 33: the example policy: tier 0 and 1 take the machine reviewer's approval only with a han.review/1 record over the delta digest, or an owner's; tier 2 needs the path owner or an owner and no machine ever counts; tier 3 needs two distinct humans")
v.prof(R, REVIEWER).prof("@bot:b.example", BOTP)
team(v, policy(gates=GATES, approvals=LAND_RULES + [{"action": "deploy", "approvers": ["member"], "needs": 2, "humans": True}]))
v.step(ms("mr", O, R, "member"), "allow").step(ms("mh", O, H3, "member"), "allow").step(ms("mb", O, "@bot:b.example", "member"), "allow").step(ms("mo", O, OP, "member"), "allow")
# tier 1: the reviewer
v.step(lprop("p1", chg([("src/lib.rs", "modify", 3)], label="p1")), "allow", check={"effects.p1.gate.tier": 1})
v.step(claim("c1x", "p1"), "denied", note="E3: nobody approved")
v.step(lappr("a1", "p1", author=R), "denied", note="the reviewer's approval carries no evidence")
v.step(lappr("a2", "p1", author=R, evidence=review("p1", kind="han.ci/1")), "denied", note="evidence of another kind")
v.step(lappr("a3", "p1", author=R, evidence=review("other")), "denied", note="a review over another delta")
v.step(lappr("a4", "p1", author=R, evidence=review("p1")), "allow", check={"effects.p1.approvals.0.evidence": {"kind": "han.review/1", "over": digest_of("delta:p1")}}, note="a han.review/1 record over the plan's delta digest")
v.step(claim("c1", "p1"), "allow", check={"effects.p1.claims.0.approval": "a4", "effects.p1.claims.0.coApprovals": MISSING})
# tier 0: the reviewer, or an owner with no evidence
v.step(lprop("p0", chg([("docs/g.md", "modify", 2)], label="p0")), "allow", check={"effects.p0.gate.tier": 0})
v.step(lappr("b1", "p0", author=O), "allow", note="an owner is a human: no evidence asked")
v.step(claim("c0", "p0"), "allow")
v.step(lprop("p0b", chg([("docs/g.md", "modify", 2)], label="p0b")), "allow")
v.step(lappr("b2", "p0b", author=M), "denied", note="a member is not listed for tier 0 and 1")
v.step(lappr("b3", "p0b", author=R, evidence=review("p0b")), "allow").step(claim("c0b", "p0b"), "allow")
# tier 2: path owner or owner; never a machine
v.step(lprop("p2", chg([("payments/pay.rs", "modify", 3)], label="p2"), author=M), "allow", check={"effects.p2.gate.tier": 2, "effects.p2.gate.owners": [P, R]})
v.step(lappr("d1", "p2", author=R, evidence=review("p2")), "denied", note="the reviewer is listed as owner of payments, but no machine counts at tier 2")
v.step(lappr("d2", "p2", author=H3), "denied", note="a member that owns no path")
v.step(lappr("d3", "p2", author=P), "allow", note="the path owner")
v.step(claim("c2", "p2"), "allow", check={"effects.p2.claims.0.approval": "d3"})
v.step(lprop("p2b", chg([("payments/pay.rs", "modify", 3)], label="p2b"), author=M), "allow")
v.step(lappr("d4", "p2b", author=O), "allow").step(claim("c2b", "p2b"), "allow", note="or an owner")
# a path owner approving a tier 3 change counts once
v.step(lprop("p3", chg([("migrations/001.sql", "add", 3)], label="p3"), author=M), "allow", check={"effects.p3.gate.tier": 3})
v.step(lappr("e1", "p3", author=R, evidence=review("p3")), "denied", note="no machine at tier 3")
v.step(lappr("e2", "p3", author=O), "allow")
v.step(claim("c3x", "p3"), "denied", note="E3: tier 3 needs two approvals")
v.step(lappr("e2b", "p3", author=O), "allow", note="the same human approving again supersedes")
v.step(claim("c3y", "p3"), "denied", note="still one human")
v.step(lappr("e3", "p3", author=P), "allow")
v.actors(claim("c3", "p3"), [X, M, O, P])
v.step(lappr("e4", "p3", author=H3), "allow")
v.actors(claim("c3", "p3"), [X, M, O, P])
v.step(claim("c3", "p3"), "allow", check={"effects.p3.claims.0.approval": "e2b", "effects.p3.claims.0.coApprovals": ["e3"]}, note="two distinct humans: the first two candidates are consumed, the third stays")
v.step(outc("o3", "c3", "failed", "no"), "allow", check={"effects.p3.phase": "open"}, note="not started: both approvals come back")
v.step(claim("c3b", "p3", attempt=2), "allow", check={"effects.p3.claims.1.approval": "e2b", "effects.p3.claims.1.coApprovals": ["e3"]})
# tier 3 by a truncated summary or none at all, and an agent proposer's operator as the fallback owner
v.step(lprop("p3t", chg([("docs/a.md", "modify", 1)], total=70, truncated=True, label="p3t"), author=M), "allow", check={"effects.p3t.gate.tier": 3})
v.step(lappr("f1", "p3t", author=O), "allow").step(claim("c3t", "p3t"), "denied", note="a truncated summary needs two people too")
v.step(lappr("f2", "p3t", author=P), "allow").step(claim("c3t2", "p3t"), "allow")
v.step(lprop("p3n", author=M), "allow", check={"effects.p3n.gate": {"tier": 3}})
v.step(lappr("f3", "p3n", author=O), "allow").step(claim("c3n", "p3n"), "denied", note="no change summary: two people")
v.step(lprop("p2o", chg([("ops/run.sh", "modify", 1)], label="p2o"), author="@bot:b.example"), "allow", check={"effects.p2o.gate.tier": 2, "effects.p2o.gate.owners": [OP]}, note="no owner rule for ops: the agent's confirmed operator is the path owner")
v.step(lappr("g1", "p2o", author=P), "denied", note="not the operator")
v.step(lappr("g2", "p2o", author=OP), "allow").step(claim("c2o", "p2o"), "allow")
v.step(lprop("p2h", chg([("ops/run.sh", "modify", 1)], label="p2h"), author=M), "allow", check={"effects.p2h.gate.owners": MISSING}, note="a human proposer: no path owner, only an owner approves")
v.step(lappr("g3", "p2h", author=OP), "denied").step(lappr("g4", "p2h", author=O), "allow")
# a rule that asks for two humans, with no tier at all
v.step(prop("dp", action="deploy"), "allow")
v.step(lappr("h1", "dp", author=M), "allow").step(claim("cd0", "dp"), "denied", note="needs 2: one approval")
v.step(lappr("h2", "dp", author=R), "denied", note="humans: an agent's approval never counts")
v.step(lappr("h3", "dp", author=H3), "allow").step(claim("cd", "dp"), "allow", check={"effects.dp.claims.0.approval": "h1", "effects.dp.claims.0.coApprovals": ["h3"]})
add(v.done())

v = V("gate-defaults-and-predicates", ["P-17", "P-08"], "round 33: with no rule for a gated effect, tier 0 needs no approval and tier 1 and above need an owner; a rule with a tier predicate does not apply to an effect with no gate; a rule change decides at the claim, a tier does not change")
v.prof(R, REVIEWER)
team(v, policy(gates=GATES))
v.step(ms("mr", O, R, "member"), "allow")
v.step(lprop("t0", chg([("docs/a.md", "modify", 1)], label="t0")), "allow").step(claim("ct0", "t0"), "allow", note="tier 0: no rule, no approval")
v.step(lprop("t1", chg([("src/a.rs", "modify", 1)], label="t1")), "allow").step(claim("ct1", "t1"), "denied", note="tier 1: no rule, an owner is needed")
v.step(lappr("x1", "t1", author=M), "denied", note="a member is not an owner")
v.step(lappr("x2", "t1", author=R, evidence=review("t1")), "denied", note="nor is a reviewer, evidence or not")
v.step(lappr("x3", "t1", author=O), "allow").step(claim("ct1b", "t1"), "allow")
v.step(lprop("t2", chg([("payments/a.rs", "modify", 1)], label="t2")), "allow").step(lappr("x4", "t2", author=O), "allow").step(claim("ct2", "t2"), "allow", note="tier 2: an owner")
v.step(lprop("t3", chg([("auth/a.rs", "modify", 1)], label="t3")), "allow").step(lappr("x5", "t3", author=O), "allow").step(claim("ct3", "t3"), "denied", note="tier 3: two humans, whatever the rules say")
v.step(lappr("x6", "t3", author=P), "denied", note="a member is not an owner (the default rule)")
v.step(ms("m9", O, H3, "owner"), "allow").step(lappr("x7", "t3", author=H3), "allow").step(claim("ct3b", "t3"), "allow", check={"effects.t3.claims.0.coApprovals": ["x7"]}, note="a second owner")
# a rule change decides at the claim; the tier stays
v.step(E("pol", "policy.set", O, {"policy": policy(gates=GATES, approvals=LAND_RULES)}), "allow")
v.step(lprop("t4", chg([("src/a.rs", "modify", 1)], label="t4")), "allow", check={"effects.t4.gate.tier": 1})
v.step(lappr("y1", "t4", author=R, evidence=review("t4")), "allow")
v.step(E("pol3", "policy.set", O, {"policy": policy(gates=GATES, approvals=[dict(LAND_RULES[0], approvers=["owner"])] + LAND_RULES[1:])}), "allow")
v.step(claim("ct4", "t4"), "denied", note="the reviewer is no longer listed: its approval counts for nothing now")
v.step(lappr("y2", "t4", author=O), "allow").step(claim("ct4b", "t4"), "allow", check={"effects.t4.claims.0.approval": "y2"}, note="and an owner's evidence-free approval does")
# a tier predicate needs a gate
v.step(E("pol4", "policy.set", O, {"policy": policy(approvals=[{"action": "vcs.land", "maxTier": 1, "approvers": [O]}, {"action": "vcs.land", "approvers": [M]}])}), "allow")
v.step(lprop("u1", chg([("src/a.rs", "modify", 1)], label="u1")), "allow", check={"effects.u1.gate": MISSING}, note="no gates in the policy: no gate on the effect")
v.step(lappr("z1", "u1", author=O), "denied", note="the tier rule does not apply to an effect with no gate")
v.step(lappr("z2", "u1", author=M), "allow").step(claim("cu1", "u1"), "allow", note="the next rule does")
add(v.done())

# ── A2: post-merge revert (round 33, implemented ahead of the round) ──
def rprop(id, of, files, author=X, executor=X, label=None, **kw):
    """A revert: a vcs.land whose change names the landed effect `of` (A2). `files` are the paths the inverse touches."""
    c = chg(files, label=label or id)
    c["revertOf"] = of
    return lprop(id, c, author=author, executor=executor, **kw)

def landed(v, id, files, approver=O, author=P, ev=None):
    """A vcs.land proposed, approved, claimed and succeeded (labels: id, id+'a', 'c'+id, 'o'+id)."""
    v.step(lprop(id, chg(files, label=id), author=author), "allow")
    v.step(lappr(id + "a", id, author=approver, evidence=ev), "allow")
    v.step(claim("c" + id, id), "allow")
    v.step(outc("o" + id, "c" + id, "succeeded", "yes"), "allow", check={f"effects.{id}.phase": "succeeded"})

def ci(label):
    return {"kind": "han.ci/1", "over": digest_of("delta:" + label)}

v = V("revert-of-validity", ["P-17", "P-08"], "round 33, A2: change.revertOf names a succeeded vcs.land of this space (else invalid, or denied while it has not landed); its shape is a digest; a revert is at least the tier of the change it reverts and never lower, whatever its own summary says, and a land with no summary or gate counts as tier 3; the rule predicate `revert` is true or absent")
team(v, policy(gates=GATES))
landed(v, "l1", [("src/a.rs", "modify", 3)], approver=O)
landed(v, "l2", [("payments/pay.rs", "modify", 3)], approver=O)
v.step(ms("mh", O, H3, "owner"), "allow")
v.step(lprop("l3", chg([("migrations/001.sql", "add", 3)], label="l3"), author=M), "allow")
v.step(lappr("l3a", "l3", author=O), "allow").step(lappr("l3b", "l3", author=H3), "allow")
v.step(claim("cl3", "l3"), "allow").step(outc("ol3", "cl3", "succeeded", "yes"), "allow")
v.step(lprop("l3n", author=M), "allow", check={"effects.l3n.gate": {"tier": 3}}, note="a land with no summary is tier 3")
v.step(lappr("l3na", "l3n", author=O), "allow").step(lappr("l3nb", "l3n", author=H3), "allow")
v.step(claim("cl3n", "l3n"), "allow").step(outc("ol3n", "cl3n", "succeeded", "yes"), "allow")
v.step(lprop("open1", chg([("src/b.rs", "modify", 1)], label="open1")), "allow", note="proposed, never claimed: phase open")
v.step(prop("gp", action="git.push"), "allow").step(claim("cgp", "gp"), "allow").step(outc("ogp", "cgp", "succeeded", "yes"), "allow")
v.step(lprop("fl", chg([("src/c.rs", "modify", 1)], label="fl")), "allow").step(lappr("fla", "fl", author=O), "allow").step(claim("cfl", "fl"), "allow").step(outc("ofl", "cfl", "failed", "yes"), "allow", check={"effects.fl.phase": "failed"})
v.step(rprop("r1", "l1", [("src/a.rs", "modify", 3)]), "allow", check={"effects.r1.gate.tier": 1, "effects.r1.gate.revertOf": "l1", "effects.r1.gate.revertedDigest": digest_of("delta:l1"), "effects.r1.gate.deltaDigest": digest_of("delta:r1")}, note="a revert of a succeeded vcs.land")
v.step(rprop("r1b", "l1", [("src/a.rs", "modify", 3)], author=M), "allow", note="anyone who may propose may name it; the executor binds the inverse")
v.step(rprop("r2", "l2", [("docs/x.md", "modify", 1)]), "allow", check={"effects.r2.gate.tier": 2}, note="its own summary says docs (tier 0): a revert of a tier 2 change is tier 2")
v.step(rprop("r3", "l3", [("docs/x.md", "modify", 1)]), "allow", check={"effects.r3.gate.tier": 3}, note="and of a tier 3 change, tier 3")
v.step(rprop("r3n", "l3n", [("docs/x.md", "modify", 1)]), "allow", check={"effects.r3n.gate.tier": 3}, note="a land with no summary was tier 3")
v.step(rprop("r4", "l1", [("migrations/z.sql", "add", 1)]), "allow", check={"effects.r4.gate.tier": 3}, note="its own summary may raise the tier")
v.step(rprop("rr", "r1", [("src/a.rs", "modify", 3)]), "denied", note="r1 has not landed yet")
v.step(rprop("x1", "open1", [("src/b.rs", "modify", 1)]), "denied", note="an effect that is open")
v.step(rprop("x2", "fl", [("src/c.rs", "modify", 1)]), "denied", note="an effect that failed")
v.step(rprop("x3", "gp", [("src/a.rs", "modify", 1)]), "invalid", note="a succeeded effect that is no vcs.land")
v.step(rprop("x4", "0" * 64, [("src/a.rs", "modify", 1)]), "invalid", note="no such effect")
v.step(rprop("x5", "abc", [("src/a.rs", "modify", 1)]), "invalid", note="no digest")
v.step(rprop("x6", "A" * 64, [("src/a.rs", "modify", 1)]), "invalid", note="capitals")
c = chg([("src/a.rs", "modify", 1)], label="x7"); c["revertOf"] = 7
v.step(lprop("x7", c), "invalid", note="a number")
v.step(rprop("x8", "l1", [("src/a.rs", "modify", 1)], action="git.push"), "invalid", note="a change on another action is invalid, a revert too")
v.step(E("pol1", "policy.set", O, {"policy": policy(gates=GATES, approvals=[{"action": "vcs.land", "revert": True, "approvers": [X], "evidence": "han.ci/1", "maxTier": 1}])}), "allow", note="revert: true")
v.step(E("pol2", "policy.set", O, {"policy": policy(gates=GATES, approvals=[{"action": "vcs.land", "revert": False, "approvers": [X]}])}), "invalid", note="revert: false is not a predicate")
v.step(E("pol3", "policy.set", O, {"policy": policy(gates=GATES, approvals=[{"action": "vcs.land", "revert": "yes", "approvers": [X]}])}), "invalid", note="revert is a boolean")
add(v.done())

LANE = X
REVERT_RULES = [{"action": "vcs.land", "revert": True, "maxTier": 1, "approvers": [LANE, "owner"], "evidence": "han.ci/1"}] + LAND_RULES
v = V("revert-rule", ["P-17", "P-08", "P-07"], "round 33, A2: the rule predicate `revert` covers only a revert; the lane executor approves its own revert proposal with a han.ci/1 record over the reverted delta, exempt from separateApprover for exactly that case (a machine that is both proposer and executor); it never lifts the human requirement of tier 2 or 3 or of a never-auto path, nor does it help a human or any other approver")
v.prof(R, REVIEWER)
team(v, policy(gates=GATES, approvals=REVERT_RULES, separateApprover=True))
v.step(ms("mr", O, R, "member"), "allow")
landed(v, "l1", [("src/a.rs", "modify", 3)], approver=O)
landed(v, "l2", [("payments/pay.rs", "modify", 3)], approver=P, author=M)
landed(v, "l3", [(".github/workflows/ci.yml", "modify", 2)], approver=O)
# tier 1: the lane approves its own revert
v.step(rprop("r1", "l1", [("src/a.rs", "modify", 3)]), "allow", check={"effects.r1.gate.tier": 1})
v.step(claim("cr1x", "r1"), "denied", note="E3: no approval yet")
v.step(lappr("a0", "r1", author=X), "denied", note="no evidence")
v.step(lappr("a1", "r1", author=X, evidence=ci("r1")), "denied", note="the record is over the revert's own delta, not the reverted one")
v.step(lappr("a2", "r1", author=X, evidence=dict(ci("l1"), kind="han.review/1")), "denied", note="a record of another kind")
v.step(lappr("a3", "r1", author=X, evidence=ci("other")), "denied", note="over another delta")
v.step(lappr("a4", "r1", author=X, evidence=ci("l1")), "allow", check={"effects.r1.approvals.0.evidence": ci("l1")}, note="the failing run over the reverted delta; the proposer approves its own proposal under separateApprover")
v.step(claim("cr1", "r1"), "allow", check={"effects.r1.claims.0.approval": "a4"})
v.step(outc("or1", "cr1", "succeeded", "yes"), "allow", check={"effects.r1.phase": "succeeded"})
# the exemption is narrow
v.step(rprop("r1c", "l1", [("src/a.rs", "modify", 3)], author=X, executor=O), "allow")
v.step(lappr("b1", "r1c", author=X, evidence=ci("l1")), "denied", note="the approver is the proposer but not the executor: separateApprover holds")
v.step(rprop("r1d", "l1", [("src/a.rs", "modify", 3)], author=O, executor=O), "allow")
v.step(lappr("b2", "r1d", author=O), "denied", note="a human proposer and executor: no exemption")
v.step(rprop("r1e", "l1", [("src/a.rs", "modify", 3)], author=M), "allow")
v.step(lappr("b3", "r1e", author=X, evidence=ci("l1")), "allow").step(claim("cr1e", "r1e"), "allow", note="proposed by another: the lane approves as any approver")
v.step(rprop("r1f", "l1", [("src/a.rs", "modify", 3)], author=M), "allow")
v.step(lappr("b4", "r1f", author=O), "allow").step(claim("cr1f", "r1f"), "allow", note="an owner approves a revert with no evidence")
v.step(rprop("r1g", "l1", [("src/a.rs", "modify", 3)], author=M), "allow")
v.step(lappr("b5", "r1g", author=R, evidence=ci("l1")), "denied", note="the reviewer is not named by the revert rule")
v.step(lprop("n1", chg([("src/n.rs", "modify", 1)], label="n1"), author=X), "allow", check={"effects.n1.gate.revertOf": MISSING})
v.step(lappr("b6", "n1", author=X, evidence=ci("n1")), "denied", note="the rule is for a revert only; this is not one, and the next rule does not name the lane")
# tier 2 and 3, never-auto: a human, whatever the rule says
v.step(rprop("r2", "l2", [("payments/pay.rs", "modify", 3)]), "allow", check={"effects.r2.gate.tier": 2, "effects.r2.gate.owners": [P, R]})
v.step(lappr("c1", "r2", author=X, evidence=ci("l2")), "denied", note="tier 2: no machine counts, the revert rule is for tier 0 and 1 anyway")
v.step(lappr("c2", "r2", author=R, evidence=ci("l2")), "denied", note="nor the reviewer")
v.step(lappr("c3", "r2", author=P), "allow").step(claim("cr2", "r2"), "allow", check={"effects.r2.claims.0.approval": "c3"}, note="the path owner, as for any tier 2 land")
v.step(rprop("r3", "l3", [(".github/workflows/ci.yml", "modify", 2)]), "allow", check={"effects.r3.gate.tier": 2}, note="a never-auto path")
v.step(lappr("d1", "r3", author=X, evidence=ci("l3")), "denied", note="never-auto: a human")
v.step(lappr("d2", "r3", author=O), "allow").step(claim("cr3", "r3"), "allow")
# a revert rule with no maxTier still lifts nothing at tier 2 and above
v.step(E("pol", "policy.set", O, {"policy": policy(gates=GATES, separateApprover=True, approvals=[{"action": "vcs.land", "revert": True, "approvers": [LANE], "evidence": "han.ci/1"}] + LAND_RULES)}), "allow")
v.step(rprop("r2b", "l2", [("payments/pay.rs", "modify", 3)]), "allow", check={"effects.r2b.gate.tier": 2})
v.step(lappr("e1", "r2b", author=X, evidence=ci("l2")), "denied", note="whatever the rule says, no machine counts at tier 2")
v.step(rprop("r3b", "l3", [(".github/workflows/ci.yml", "modify", 2)]), "allow", check={"effects.r3b.gate.tier": 2})
v.step(lappr("e2", "r3b", author=X, evidence=ci("l3")), "denied", note="nor on a never-auto path")
v.step(rprop("r1h", "l1", [("src/a.rs", "modify", 3)]), "allow")
v.step(lappr("e3", "r1h", author=X, evidence=ci("l1")), "allow").step(claim("cr1h", "r1h"), "allow", note="and tier 1 still works")
# a revert of a change that had no summary: tier 3, two humans
v.step(E("pol4", "policy.set", O, {"policy": policy(gates=GATES, separateApprover=True, approvals=REVERT_RULES)}), "allow")
v.step(lprop("l4x", author=M), "allow")
v.step(lappr("l4xa", "l4x", author=O), "allow").step(lappr("l4xb", "l4x", author=P), "allow").step(claim("cl4x", "l4x"), "allow").step(outc("ol4x", "cl4x", "succeeded", "yes"), "allow")
v.step(rprop("r4", "l4x", [("docs/x.md", "modify", 1)]), "allow", check={"effects.r4.gate.tier": 3}, note="its own summary is docs; the change it reverts had none")
v.step(lappr("f1", "r4", author=X, evidence=ci("l4x")), "denied")
v.step(lappr("f2", "r4", author=O), "allow").step(claim("cr4x", "r4"), "denied", note="tier 3: two humans")
v.step(lappr("f3", "r4", author=P), "allow").step(claim("cr4", "r4"), "allow")
add(v.done())

v = V("gate-coverage", ["P-17", "P-08", "P-07"], "round 33, coverage: (1) \"a rule with `minTier` or `maxTier` applies only to an effect with a gate whose tier is within them\": a rule with only `minTier` does not apply below it, and the next rule decides; (2) \"no machine counts at tier 2 or 3 whatever the rules say\": a rule without `humans` admits the machine reviewer below tier 2 only; (3) \"at tier 3 at least 2, by distinct authors ... tier 3 needs two distinct humans whatever the rules say\": a rule's `needs: 1` does not lower tier 3, and still holds at tier 2")
v.prof(R, REVIEWER)
team(v, policy(gates=GATES, approvals=[{"action": "vcs.land", "minTier": 2, "approvers": ["owner"]},
                                       {"action": "vcs.land", "approvers": ["member", "owner"]}]))
v.step(ms("mr", O, R, "member"), "allow").step(ms("mh", O, H3, "owner"), "allow")
# (1) minTier alone: below it the rule does not apply
v.step(lprop("n1", chg([("src/lib.rs", "modify", 3)], label="n1"), author=M), "allow", check={"effects.n1.gate.tier": 1})
v.step(lappr("na1", "n1", author=P), "allow", note="tier 1 is below the first rule's minTier 2: the second rule applies and a member counts")
v.step(claim("cn1", "n1"), "allow", check={"effects.n1.claims.0.approval": "na1"})
v.step(lprop("n0", chg([("docs/g.md", "modify", 2)], label="n0"), author=M), "allow", check={"effects.n0.gate.tier": 0})
v.step(lappr("na0", "n0", author=P), "allow", note="tier 0 is below minTier 2 too")
v.step(lprop("n2", chg([("payments/pay.rs", "modify", 3)], label="n2"), author=M), "allow", check={"effects.n2.gate.tier": 2})
v.step(lappr("na2", "n2", author=P), "denied", note="tier 2 is within minTier 2: the first rule applies and a member is not listed")
v.step(lappr("na2o", "n2", author=O), "allow").step(claim("cn2", "n2"), "allow")
# (2) a rule without `humans` admits a machine below tier 2 only
v.step(E("pol2", "policy.set", O, {"policy": policy(gates=GATES, approvals=[{"action": "vcs.land", "approvers": [R, "owner"]}])}), "allow")
v.step(lprop("q1", chg([("src/lib.rs", "modify", 3)], label="q1"), author=M), "allow", check={"effects.q1.gate.tier": 1})
v.step(lappr("qa1", "q1", author=R), "allow", note="tier 1, no `humans`, no `evidence`: the machine reviewer counts")
v.step(claim("cq1", "q1"), "allow", check={"effects.q1.claims.0.approval": "qa1"})
v.step(lprop("q2", chg([("payments/pay.rs", "modify", 3)], label="q2"), author=M), "allow", check={"effects.q2.gate.tier": 2})
v.step(lappr("qa2", "q2", author=R), "denied", note="tier 2: no machine counts, though the rule lists it and has no `humans`")
v.step(claim("cq2x", "q2"), "denied", note="E3: nothing counted")
v.step(lappr("qa2o", "q2", author=O), "allow").step(claim("cq2", "q2"), "allow")
v.step(lprop("q3", chg([("migrations/001.sql", "add", 3)], label="q3"), author=M), "allow", check={"effects.q3.gate.tier": 3})
v.step(lappr("qa3", "q3", author=R), "denied", note="tier 3: no machine counts whatever the rules say")
v.step(lappr("qa3o", "q3", author=O), "allow").step(claim("cq3x", "q3"), "denied", note="one human is not enough at tier 3")
v.step(lappr("qa3h", "q3", author=H3), "allow").step(claim("cq3", "q3"), "allow", check={"effects.q3.claims.0.approval": "qa3o", "effects.q3.claims.0.coApprovals": ["qa3h"]})
# (3) needs: 1 does not lower tier 3
v.step(E("pol3", "policy.set", O, {"policy": policy(gates=GATES, approvals=[{"action": "vcs.land", "approvers": ["owner"], "needs": 1}])}), "allow")
v.step(lprop("w2", chg([("payments/pay.rs", "modify", 3)], label="w2"), author=M), "allow", check={"effects.w2.gate.tier": 2})
v.step(lappr("wa2", "w2", author=O), "allow").step(claim("cw2", "w2"), "allow", note="tier 2 with needs 1: one approval is enough")
v.step(lprop("w3", chg([("migrations/001.sql", "add", 3)], label="w3"), author=M), "allow", check={"effects.w3.gate.tier": 3})
v.step(lappr("wa3", "w3", author=O), "allow").step(claim("cw3x", "w3"), "denied", note="tier 3 with needs 1: still two distinct humans")
v.step(lappr("wa3h", "w3", author=H3), "allow").step(claim("cw3", "w3"), "allow", check={"effects.w3.claims.0.approval": "wa3", "effects.w3.claims.0.coApprovals": ["wa3h"]})
add(v.done())

v = V("revert-budget", ["P-06", "P-16", "P-17", "P-07 E6"], "round 33, A2: in a budgeted space a non-human's proposal that carries change.revertOf may name exactly the task the reverted vcs.land named, if that task is open and budgeted (it need not be an assignee); the revert's cost is reserved from and charged to that task; a different task, a closed, unbudgeted or absent task, a reverted land that is not a landed vcs.land, and a proposal with no revertOf are denied as before; a human proposer is unaffected")
team(v, policy(budget=USD(1000)))
v.step(ms("mh", O, H3, "member"), "allow")
for t, n in (("t1", 300), ("t2", 300), ("t3", 100), ("t5", 110), ("t8", 100)):
    v.step(E(t, "task", O, {"to": [P], "budget": USD(n)}), "allow")
v.step(E("t7", "task", O, {"to": [P]}), "allow", note="no budget of its own")
def landc(id, task, cost):
    v.step(lprop(id, chg([("src/a.rs", "modify", 1)], label=id), cost=USD(cost), task=task), "allow")
    v.step(claim("c" + id, id), "allow").step(outc("o" + id, "c" + id, "succeeded", "yes", cost=USD(cost)), "allow", check={f"effects.{id}.phase": "succeeded"})
landc("l1", "t1", 50); landc("l2", "t2", 50); landc("l3", "t3", 50); landc("l5", "t5", 50); landc("l7", "t7", 10); landc("l8", "t8", 50)
v.step(lprop("l4", chg([("src/a.rs", "modify", 1)], label="l4"), cost=USD(10)), "allow", note="a human's land with no task: charged to the space")
v.step(claim("cl4", "l4"), "allow").step(outc("ol4", "cl4", "succeeded", "yes", cost=USD(10)), "allow")
v.step(lprop("l6", chg([("src/a.rs", "modify", 1)], label="l6"), cost=USD(10), task="t1"), "allow", note="proposed, never claimed")
v.step(E("t4", "task", O, {"to": [P]}), "allow", check={"tasks.t1.left": USD(250)})
# the exact task, open and budgeted: allowed and charged
v.step(rprop("r1", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), task="t1"), "allow", check={"effects.r1.task": "t1"}, note="the lane is no assignee of t1, yet it names the task l1 named")
v.step(claim("cr1", "r1"), "allow", check={"tasks.t1.left": USD(200), "budgetLeft": USD(70)}, note="E6: reserved from t1")
v.step(outc("or1", "cr1", "succeeded", "yes", cost=USD(40)), "allow", check={"tasks.t1.left": USD(210)}, note="settled on t1: the 10 not spent is refunded to t1")
v.step(prop("gp", cost=USD(10), task="t1"), "allow").step(claim("cgp", "gp"), "allow").step(outc("ogp", "cgp", "succeeded", "yes", cost=USD(10)), "allow")
v.step(rprop("rg", "gp", [("src/a.rs", "modify", 1)], cost=USD(10), task="t1"), "denied", note="gp succeeded under t1 but is no vcs.land: the exception does not apply")
# another task, whatever its state or budget
v.step(rprop("r2", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), task="t2"), "denied", note="another budgeted task, though open")
v.step(rprop("r2b", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), task="t4"), "denied", note="another task")
v.step(rprop("r7", "l7", [("src/a.rs", "modify", 1)], cost=USD(10), task="t7"), "denied", note="the right task but it has no budget: the space would pay")
v.step(rprop("r4", "l4", [("src/a.rs", "modify", 1)], cost=USD(10), task="t1"), "denied", note="the reverted land named no task")
v.step(rprop("r4n", "l4", [("src/a.rs", "modify", 1)], cost=USD(10)), "denied", note="no task at all")
v.step(rprop("r1n", "l1", [("src/a.rs", "modify", 1)], cost=USD(50)), "denied", note="no task, though l1 named one")
v.step(rprop("r6", "l6", [("src/a.rs", "modify", 1)], cost=USD(10), task="t1"), "denied", note="l6 has not landed")
v.step(lprop("n1", chg([("src/a.rs", "modify", 1)], label="n1"), cost=USD(10), task="t1", author=X), "denied", note="no revertOf: as before")
v.step(E("c3", "task.update", P, {"task": "t3", "state": "done"}), "allow")
v.step(rprop("r3", "l3", [("src/a.rs", "modify", 1)], cost=USD(50), task="t3"), "denied", note="the task is closed")
# the task closes between proposal and claim
v.step(rprop("r8", "l8", [("src/a.rs", "modify", 1)], cost=USD(50), task="t8"), "allow")
v.step(E("c8", "task.update", P, {"task": "t8", "state": "done"}), "allow")
v.step(claim("cr8", "r8"), "denied", note="E5: the task is closed")
# the budget is checked at claim
v.step(rprop("r5", "l5", [("src/a.rs", "modify", 1)], cost=USD(50), task="t5"), "allow", check={"effects.r5.task": "t5"})
v.step(rprop("r5b", "l5", [("src/a.rs", "modify", 1)], cost=USD(50), task="t5"), "allow")
v.step(claim("cr5", "r5"), "allow", check={"tasks.t5.left": USD(10)})
v.step(claim("cr5b", "r5b"), "denied", note="E6: t5 has 10 left")
# a human proposer is unaffected
v.step(rprop("h1", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), task="t1", author=M), "denied", note="a human member who is no assignee of t1 still may not charge it")
v.step(rprop("h2", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), task="t2", author=P), "allow", note="an assignee may name any task of theirs, as before")
v.step(rprop("h3", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), task="t1", author=O), "allow", note="an owner may charge any task, as before")
v.step(rprop("h4", "l1", [("src/a.rs", "modify", 1)], cost=USD(50), author=M), "allow", note="a human with no task draws on the space, as before")
add(v.done())

# ── vcs.try: a check-only effect that the proposer's own proposal suffices for (round 33, implemented ahead of the round) ──
TRY_RULE = {"action": "vcs.try", "approvers": ["owner"], "proposer": True}
def trypol(*rules, **kw): return policy(approvals=list(rules), **kw)
def polset(id, *rules, **kw): return E(id, "policy.set", O, {"policy": trypol(*rules, **kw)})

v = V("try-self-approve", ["P-17", "P-08", "P-07 E3", "P-01", "P-16"], "round 33: a rule with `proposer: true` is valid only on the check-only action `vcs.try` and nothing else on it; under it the proposal itself satisfies E3, so a claim needs and consumes no approval (the claim records none), nobody's approval is asked, and relevantActors pins no candidate; it never applies to another action (a `*` rule listed first shadows it; vcs.land, a revert and git.push still need their approvals), E1, E2 and the guards of P-15 are unchanged, and a change summary on a vcs.try is invalid")
v.step(create(trypol({"action": "vcs.land", "approvers": ["owner"], "proposer": True})), "invalid", note="proposer on a vcs.land rule")
v.step(create(trypol({"action": "*", "approvers": ["owner"], "proposer": True})), "invalid", note="proposer on a * rule")
team(v, trypol(TRY_RULE, {"action": "*", "approvers": ["owner"]}, separateApprover=True))
v.step(prop("t1", author=P, action="vcs.try"), "allow", check={"effects.t1.gate": MISSING}, note="a try has no gate")
v.actors(claim("ct1", "t1"), [X, P])
v.step(claim("ct1", "t1"), "allow", check={"effects.t1.phase": "claimed", "effects.t1.claims.0.approval": MISSING, "effects.t1.claims.0.coApprovals": MISSING, "effects.t1.claims.0.guardApprovals": MISSING}, note="no approval entry: the proposal suffices")
v.step(outc("ot1", "ct1", "succeeded", "yes"), "allow", check={"effects.t1.phase": "succeeded"})
v.step(prop("t2", author=P, action="vcs.try"), "allow")
v.step(appr("a2", "t2", author=O), "denied", note="nobody's approval is asked")
v.step(appr("a2p", "t2", author=P), "denied", note="not the proposer's either")
v.step(claim("ct2", "t2", author=M), "denied", note="E1: M is not the executor")
v.step(claim("ct2", "t2"), "allow", check={"effects.t2.claims.0.approval": MISSING})
v.step(prop("g1", author=P, action="git.push"), "allow").step(claim("cg1", "g1"), "denied", note="another action: the * rule still asks")
v.step(prop("l1", author=P, action="vcs.land"), "allow").step(claim("cl1", "l1"), "denied", note="a vcs.land never lets the proposer suffice")
v.step(appr("al1", "l1", author=O), "allow").step(claim("cl1", "l1"), "allow", check={"effects.l1.claims.0.approval": "al1"}, note="its approval is asked as ever")
v.step(ms("mh", O, H3, "member"), "allow")
v.step(prop("t3", author=H3, action="vcs.try"), "allow").step(prop("t4", author=H3, action="vcs.try"), "allow")
v.step(claim("ct3", "t3"), "denied", profiles={H3: human({"k1": {"publicKey": "pk", "status": "revoked"}})}, note="E2: the proposal's key was revoked")
v.step(claim("ct3", "t3"), "allow", profiles={H3: human()}, note="valid again")
v.step(ms("mh2", O, H3, "guest"), "allow").step(claim("ct4", "t4"), "denied", note="E2: the proposer is no member now")
v.step(E("t5", "effect.propose", P, dict(prop("t5", action="vcs.try")["body"], change=chg([("src/a.rs", "modify", 1)], label="t5"))), "invalid", note="a change summary belongs to a vcs.land")
# the rule is judged at the claim, in order: a * rule listed first applies
v.step(prop("t6", author=P, action="vcs.try"), "allow")
v.step(polset("pol1", {"action": "*", "approvers": ["owner"]}, TRY_RULE), "allow")
v.step(claim("ct6", "t6"), "denied", note="the first rule that applies decides: the * rule above asks an owner")
v.step(appr("a6", "t6", author=O), "allow").step(claim("ct6", "t6"), "allow", check={"effects.t6.claims.0.approval": "a6"})
v.step(prop("t10", author=P, action="vcs.try"), "allow").step(appr("a10", "t10", author=O), "allow", note="approved while the * rule applied")
v.step(polset("pol2", TRY_RULE, {"action": "*", "approvers": ["owner"]}), "allow")
v.actors(claim("ct10", "t10"), [X, P], pinned=[X, P])
v.step(claim("ct10", "t10"), "allow", check={"effects.t10.claims.0.approval": MISSING, "effects.t10.approvals.0.id": "a10", "effects.t10.approvals.0.consumedBy": MISSING}, note="the approval made earlier is neither pinned nor consumed: the proposal suffices now")
v.step(prop("t7", author=P, action="vcs.try"), "allow").step(claim("ct7", "t7"), "allow", check={"effects.t7.claims.0.approval": MISSING})
v.step(prop("t8", author=P, action="vcs.try"), "allow")
v.step(polset("pol3", {"action": "vcs.try", "approvers": ["owner"]}), "allow", note="the proposer rule is withdrawn after the proposal")
v.step(claim("ct8", "t8"), "denied", note="E3 is judged at the claim, under the policy then in force")
# validity of the member: true, on vcs.try only, with nothing else on the rule
v.step(polset("pol4", TRY_RULE), "allow", note="valid")
v.step(polset("pol5", {"action": "vcs.try", "approvers": ["owner", "member"], "proposer": True}), "allow", note="approvers stay, whatever they list")
v.step(polset("pe1", {"action": "vcs.land", "approvers": ["owner"], "proposer": True}), "invalid", note="vcs.land")
v.step(polset("pe2", {"action": "*", "approvers": ["owner"], "proposer": True}), "invalid", note="*")
v.step(polset("pe3", {"action": "git.push", "approvers": ["owner"], "proposer": True}), "invalid", note="another action")
v.step(polset("pe4", {"action": "vcs.try.x", "approvers": ["owner"], "proposer": True}), "invalid", note="not exactly vcs.try")
v.step(polset("pe5", {"action": "vcs.try", "approvers": ["owner"], "proposer": False}), "invalid", note="false is not a value")
v.step(polset("pe6", {"action": "vcs.try", "approvers": ["owner"], "proposer": "yes"}), "invalid", note="a boolean")
v.step(polset("pe7", {"action": "vcs.try", "approvers": ["owner"], "proposer": 1}), "invalid", note="a boolean")
for k, val in (("minTier", 0), ("maxTier", 3), ("humans", True), ("evidence", "han.review/1"), ("needs", 1), ("revert", True)):
    v.step(polset("pf" + k, {"action": "vcs.try", "approvers": ["owner"], "proposer": True, k: val}), "invalid", note=f"no {k} on a proposer rule")
v.step(polset("pe8", {"action": "vcs.try", "proposer": True}), "invalid", note="approvers are still required")
v.step(polset("pe9", {"action": "vcs.try", "approvers": ["owner"], "proposer": True}, {"action": "vcs.land", "approvers": ["owner"], "proposer": True}), "invalid", note="one bad rule spoils the document")
v.step(polset("pok1", {"action": "vcs.try", "approvers": ["owner"], "minTier": 0}), "allow", note="a plain vcs.try rule is a rule like any other")
v.step(polset("pok2", {"action": "vcs.land", "approvers": ["owner"], "revert": True}), "allow")
# a land and a revert keep their approvals under a policy with gates
v.step(E("pg", "policy.set", O, {"policy": policy(gates=GATES, separateApprover=True, approvals=[TRY_RULE] + LAND_RULES)}), "allow")
landed(v, "g2", [("src/a.rs", "modify", 3)], approver=O)
v.step(rprop("rv", "g2", [("src/a.rs", "modify", 3)]), "allow")
v.step(claim("crv", "rv"), "denied", note="a revert needs the approval of its land's rule: the proposer rule is not its rule")
v.step(prop("t9", author=P, action="vcs.try"), "allow", check={"effects.t9.gate": MISSING}).step(claim("ct9", "t9"), "allow", check={"effects.t9.claims.0.approval": MISSING}, note="and a try needs none, with gates in the policy")
add(v.done())

BOT3 = "@bot3:b.example"
v = V("try-guard", ["P-17", "P-15", "P-07 E3"], "round 33: the proposer rule does not lift P-15: a try proposed or executed by a guarded agent still needs its guard's own approval at the claim (a guard approves as a guard, rule or no rule), recorded as guardApprovals and with no `approval`; an owner's approval is not the guard's; a try by an agent nobody guards needs nothing, and forced guarding applies to it")
v.prof(BOT, AG).prof(BOT2, AG).prof(BOT3, AG).prof(X, XS)
team(v, trypol(TRY_RULE, {"action": "*", "approvers": ["owner"]}, sessions=MEMBERS3))
v.step(ms("op", O, OP, "member"), "allow").step(ms("b", O, BOT, "member"), "allow").step(ms("b2", O, BOT2, "member"), "allow").step(ms("b3", O, BOT3, "member"), "allow")
v.step(prop("u1", author=BOT2, action="vcs.try"), "allow", check={"effects.u1.guardedFor": []})
v.step(claim("cu1", "u1"), "allow", check={"effects.u1.claims.0.approval": MISSING, "effects.u1.claims.0.guardApprovals": MISSING}, note="an unguarded agent's try needs no approval")
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow", check={"guarded": {BOT: True}})
v.step(prop("q", author=BOT, action="vcs.try"), "allow", check={"effects.q.guardedFor": [BOT]})
v.step(claim("cq", "q"), "denied", note="E3: BOT's guard OP has not approved")
v.step(appr("aq0", "q", author=O), "denied", note="an owner is no approver under the proposer rule, and no guard")
v.step(claim("cq", "q"), "denied")
v.step(appr("aq", "q", author=OP), "allow", note="OP approves as BOT's guard")
v.actors(claim("cq", "q"), [X, BOT, OP])
v.step(claim("cq", "q"), "allow", check={"effects.q.claims.0.guardApprovals": ["aq"], "effects.q.claims.0.approval": MISSING, "effects.q.claims.0.coApprovals": MISSING})
v.step(prop("q2", author=P, action="vcs.try", executor=BOT), "allow", check={"effects.q2.guardedFor": [BOT]}, note="a guarded executor counts too")
v.step(claim("cq2", "q2", author=BOT), "denied", note="E3: its guard has not approved")
v.step(appr("aq2", "q2", author=OP), "allow").step(claim("cq2", "q2", author=BOT), "allow", check={"effects.q2.claims.0.guardApprovals": ["aq2"], "effects.q2.claims.0.approval": MISSING})
v.step(E("pf", "policy.set", O, {"policy": trypol(TRY_RULE, {"action": "*", "approvers": ["owner"]}, sessions=sess("member", "member", "member", force=True))}), "allow")
v.step(prop("f1", author=BOT3, action="vcs.try"), "allow", check={"effects.f1.guardedFor": [BOT3, X]}, note="forced guarding applies to every agent, the executor X too: its guard is the same OP")
v.step(claim("cf1", "f1"), "denied").step(appr("af1", "f1", author=OP), "allow").step(claim("cf1", "f1"), "allow", check={"effects.f1.claims.0.guardApprovals": ["af1"], "effects.f1.claims.0.approval": MISSING})
add(v.done())

v = V("try-budget", ["P-17", "P-06", "P-07 E6", "P-07 E5"], "round 33: the proposer rule lifts only the approval: a try is an ordinary costed effect in a budgeted space; a non-human must name an open budgeted task assigned to it and the cost is reserved from and settled on that task at the claim, a human's draws on the space; no cost, another task or a task without a budget is denied at the proposal, a cost the task cannot cover or a closed task at the claim")
team(v, trypol(TRY_RULE, {"action": "*", "approvers": ["owner"]}, budget=USD(1000)))
v.step(E("t1", "task", O, {"to": [X], "budget": USD(300)}), "allow").step(E("t2", "task", O, {"to": [X]}), "allow").step(E("t3", "task", O, {"to": [X], "budget": USD(50)}), "allow")
v.step(prop("a0", author=X, action="vcs.try", executor=X), "denied", note="a budgeted space: a cost is required")
v.step(prop("a0b", author=X, action="vcs.try", executor=X, task="t1"), "denied", note="its own budgeted task, but no cost: a try is costed like any effect")
v.step(prop("a0h", author=P, action="vcs.try"), "denied", note="a human's try needs a cost too")
v.step(prop("a1", author=X, action="vcs.try", executor=X, cost=USD(10)), "denied", note="a non-human names a budgeted task of its own")
v.step(prop("a2", author=X, action="vcs.try", executor=X, cost=USD(10), task="t2"), "denied", note="a task with no budget")
v.step(prop("a3", author=X, action="vcs.try", executor=X, cost=USD(10), task="nope"), "invalid", note="no such task")
v.step(prop("a4", author=X, action="vcs.try", executor=X, cost=USD(10), task="t1"), "allow", check={"effects.a4.task": "t1"})
v.step(claim("ca4", "a4"), "allow", check={"tasks.t1.left": USD(290), "budgetLeft": USD(650), "effects.a4.claims.0.approval": MISSING, "effects.a4.claims.0.reserved": USD(10)}, note="reserved from t1, no approval needed")
v.step(outc("oa4", "ca4", "succeeded", "yes", cost=USD(4)), "allow", check={"tasks.t1.left": USD(296)}, note="settled on t1: the rest is refunded")
v.step(prop("a5", author=X, action="vcs.try", executor=X, cost=USD(400), task="t1"), "allow")
v.step(claim("ca5", "a5"), "denied", note="E6: t1 holds 296")
v.step(prop("a6", author=X, action="vcs.try", executor=X, cost=USD(40), task="t3"), "allow")
v.step(E("c3", "task.update", X, {"task": "t3", "state": "done"}), "allow")
v.step(claim("ca6", "a6"), "denied", note="E5: the task is closed")
v.step(prop("h1", author=P, action="vcs.try", cost=USD(20)), "allow", note="a human's draws on the space")
v.step(claim("ch1", "h1"), "allow", check={"budgetLeft": USD(680), "effects.h1.claims.0.approval": MISSING})
v.step(prop("h2", author=P, action="vcs.try", cost=USD(900)), "allow")
v.step(claim("ch2", "h2"), "denied", note="E6: the space cannot cover it")
v.step(prop("g1", author=X, action="git.push", executor=X, cost=USD(10), task="t1"), "allow").step(claim("cg1", "g1"), "denied", note="another action: an owner still approves")
add(v.done())

# ── R-01 id derivation ──
ENC = {"name": "entry-id", "rules": ["R-01", "§2"], "description": "id = sha256('han-entry-v1\\n' + JCS(entry minus sig)); test the exact preimage",
       "entry": {"v": 1, "space": S, "kind": "message", "author": M, "keyId": "k1", "body": {"to": [O]}, "contentHash": "",
                 "refs": [], "seen": 3, "nonce": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "time": "2026-10-10T12:00:00Z", "sig": "ignored"},
       "preimage": "han-entry-v1\n" + '{"author":"@m:a.example","body":{"to":["@o:a.example"]},"contentHash":"","keyId":"k1","kind":"message","nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaa","refs":[],"seen":3,"space":"s1:a.example","time":"2026-10-10T12:00:00Z","v":1}'}

# RFC 8785 orders object keys by UTF-16 code units: U+1F600 (D83D DE00) sorts before U+FFFD. Hand-written preimage.
JCS16 = {"name": "jcs-utf16-key-order", "rules": ["§2"], "description": "keys are ordered by UTF-16 code units, not code points",
         "entry": {"v": 1, "space": S, "kind": "x.note", "author": M, "keyId": "k1", "body": {"�": 1, "\U0001F600": 2},
                   "contentHash": "", "refs": [], "seen": 0, "nonce": "aaaaaaaaaaaaaaaaaaaaaaaaaa", "time": "2026-10-10T12:00:00Z"},
         "preimage": "han-entry-v1\n" + '{"author":"@m:a.example","body":{"\U0001F600":2,"�":1},"contentHash":"","keyId":"k1","kind":"x.note","nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaa","refs":[],"seen":0,"space":"s1:a.example","time":"2026-10-10T12:00:00Z","v":1}'}

# Repository-scoped Trusted team grants. Expected verdicts are written from P-17, not computed.
TRUSTED_RULE = {"action": "vcs.land", "repo": REPO, "maxTier": 1, "approvers": ["owner"], "proposer": True}
def trusted_policy(*rules, **kw):
    return policy(gates=GATES, approvals=list(rules) + [{"action": "*", "approvers": ["owner"]}], **kw)

v = V("trusted-repository-landing", ["P-17", "P-08", "P-07 E3", "P-15", "P-03"],
      "An owner grants approval-free ordinary landing for an exact repository. Claims recheck the current grant; other repositories, sensitive changes, unknown summaries, guarded work and shadowed grants still require approval. Agents cannot widen the grant.")
v.prof(BOT, AG).prof(X, XS)
team(v, trusted_policy(TRUSTED_RULE))
v.step(ms("bot", O, BOT, "member"), "allow").step(ms("operator", O, OP, "member"), "allow")
v.step(lprop("ordinary", chg([("src/a.rs", "modify", 4)]), author=BOT), "allow", check={"effects.ordinary.gate.repo": REPO})
v.step(claim("ordinary-claim", "ordinary"), "allow", check={"effects.ordinary.claims.0.approval": MISSING})
for label, change in [
    ("other-repo", chg([("src/a.rs", "modify", 4)], repo=REPO_B)),
    ("prefix-repo", chg([("src/a.rs", "modify", 4)], repo=REPO + "-suffix")),
    ("never-auto", chg([("Cargo.toml", "modify", 1)])),
    ("rename-sensitive", chg([("src/a.rs", "rename", 0, "Cargo.toml")])),
    ("truncated", chg([("src/a.rs", "modify", 1)], total=2, truncated=True)),
    ("missing-summary", None),
]:
    v.step(lprop(label, change), "allow").step(claim(label + "-claim", label), "denied")
v.step(lprop("revoke", chg([("src/a.rs", "modify", 4)])), "allow")
v.step(E("remove-grant", "policy.set", O, {"policy": trusted_policy()}), "allow")
v.step(claim("revoke-claim", "revoke"), "denied", note="a prior proposal loses authority when its repository grant is removed")
v.step(E("bot-widen", "policy.set", BOT, {"policy": trusted_policy(TRUSTED_RULE)}), "denied")
v.step(E("restore", "policy.set", O, {"policy": trusted_policy(TRUSTED_RULE)}), "allow")
v.step(claim("restored-claim", "revoke"), "allow")
v.step(E("guarded-session", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(lprop("guarded-land", chg([("src/a.rs", "modify", 4)]), author=BOT), "allow")
v.step(claim("guarded-claim", "guarded-land"), "denied")
v.step(appr("guard-approval", "guarded-land", author=OP), "allow")
v.step(claim("guarded-claim", "guarded-land"), "allow", check={"effects.guarded-land.claims.0.guardApprovals": ["guard-approval"], "effects.guarded-land.claims.0.approval": MISSING})
v.step(E("shadow", "policy.set", O, {"policy": trusted_policy({"action": "*", "approvers": ["owner"]}, TRUSTED_RULE)}), "allow")
v.step(lprop("shadowed-land", chg([("src/a.rs", "modify", 4)])), "allow").step(claim("shadowed-claim", "shadowed-land"), "denied")
for label, bad in [
    ("unscoped", {k: val for k, val in TRUSTED_RULE.items() if k != "repo"}),
    ("no-cap", {k: val for k, val in TRUSTED_RULE.items() if k != "maxTier"}),
    ("tier-two", dict(TRUSTED_RULE, maxTier=2)),
    ("wildcard-action", dict(TRUSTED_RULE, action="*")),
    ("empty-repo", dict(TRUSTED_RULE, repo="")),
    ("human-contradiction", dict(TRUSTED_RULE, humans=True)),
]:
    v.step(E(label, "policy.set", O, {"policy": trusted_policy(bad)}), "invalid")
add(v.done())

# ── P-18 passkey presence (DECISIONS-g2): real WebAuthn assertions over P-256, deterministic (RFC 6979) so a rerun writes the same files ──
import base64, sys
sys.path.insert(0, HERE)
import p256                                                    # the curve only; the challenge and assertion bytes are built here from the spec

RP = "han.example"
def b64e(raw): return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
def pk_secret(name): return int.from_bytes(hashlib.sha256(("passkey:" + name).encode()).digest(), "big") % p256.N
def pk_public(name): return b64e(p256.public_key(pk_secret(name)))
def pk_view(name, status="valid"):
    return {"publicKey": pk_public(name), "status": status, "alg": "webauthn-es256",
            "credentialId": b64e(hashlib.sha256(("cred:" + name).encode()).digest()[:16]), "rpId": RP}
def bound(*passkeys, status="valid", revoked=()):
    """A human with the device key k1 and the passkeys named (P-18: passkey-bound)."""
    keys = {"k1": {"publicKey": "pk", "status": "valid"}}
    for n in passkeys: keys[n] = pk_view(n, "revoked" if n in revoked else status)
    return human(keys)
def pres(key, **opts):
    """A placeholder the finishing pass replaces with an assertion by `key` over the entry's own challenge. opts: rp, flags (UP 0x01,
    UV 0x04), high (high-S), challenge (sign another text's hash instead), replay (copy the assertion of that earlier entry), noncanon."""
    return {"$sign": dict(opts, key=key)}
def appr_p(id, pr, author=O, key="pkO", **opts):
    e = appr(id, pr, author=author); e["body"]["presence"] = pres(key, **opts); return e
def kadd(id, author, name, space, presence=None):
    v_ = pk_view(name)
    b = {"keyId": name, "publicKey": v_["publicKey"], "alg": "webauthn-es256", "credentialId": v_["credentialId"], "rpId": RP}
    if presence: b["presence"] = presence
    return E(id, "key.add", author, b, space=space)

def challenge_of(entry):
    """P-18: sha256("han-presence-v1\\n" ‖ JCS(entry minus sig, body.presence = {keyId})); a vector's `id` is not part of the entry."""
    e = {k: x for k, x in entry.items() if k not in ("id", "sig")}
    jcs_ = json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False)     # every key here is ASCII: code-point order is JCS order
    return hashlib.sha256(b"han-presence-v1\n" + jcs_.encode("utf-8")).digest()

def assertion(key, chal, rp=RP, flags=0x05, high=False, noncanon=False):
    ad = hashlib.sha256(rp.encode()).digest() + bytes([flags]) + (0).to_bytes(4, "big")    # rpIdHash, flags, signCount 0 (synced passkeys)
    cd = b'{"type":"webauthn.get","challenge":"' + b64e(chal).encode() + b'","origin":"https://' + rp.encode() + b'","crossOrigin":false}'
    sig = p256.sign(pk_secret(key), ad + hashlib.sha256(cd).digest())
    out = {"keyId": key, "authenticatorData": b64e(ad), "clientDataJSON": b64e(cd), "signature": b64e(p256.high_s(sig) if high else sig)}
    if noncanon:                                                # 37 bytes leave 4 unused bits in the last character: set one
        s = out["authenticatorData"]
        out["authenticatorData"] = s[:-1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"["ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".index(s[-1]) | 1]
    return out

def signed(vec):
    """Replaces every presence placeholder, in step order, once the ids are final (the challenge covers them)."""
    made = {}
    for st in vec["steps"]:
        e = st.get("entry")
        p = e["body"].get("presence") if e else None
        if not (isinstance(p, dict) and "$sign" in p): continue
        o = dict(p["$sign"]); key = o.pop("key")
        if "replay" in o:
            e["body"]["presence"] = copy.deepcopy(made[vec["ids"][o["replay"]]])
        elif "batch" in o:
            e["body"]["presence"] = assertion_batch(vec, key, o)
        else:
            e["body"]["presence"] = {"keyId": key}
            chal = hashlib.sha256(o.pop("challenge").encode()).digest() if "challenge" in o else challenge_of(e)
            e["body"]["presence"] = assertion(key, chal, **o)
        made[e["id"]] = e["body"]["presence"]
    return vec

def assertion_batch(vec, key, o):
    """G4: one assertion by `key` over sha256("han-presence-batch-v1\\n" ‖ JCS(batch)), batch = the ascending own challenges of the
    entries labelled in o["batch"] (each with body.presence = {keyId}). o["field"] (tests only) rewrites the `batch` member after
    signing: "desc" reverses it, "drop" keeps only its first digest, "add" lists one more 32-byte digest."""
    o = dict(o)
    labels, field = o.pop("batch"), o.pop("field", None)
    by_id = {st["entry"]["id"]: st["entry"] for st in vec["steps"] if st.get("entry")}
    def own(label):
        m = copy.deepcopy(by_id[vec["ids"][label]]); m["body"]["presence"] = {"keyId": key}
        return b64e(challenge_of(m))
    batch = sorted({own(l) for l in labels})
    chal = hashlib.sha256(b"han-presence-batch-v1\n" + json.dumps(batch, separators=(",", ":")).encode("ascii")).digest()
    out = dict(assertion(key, chal, **o), batch=batch)
    if field == "desc": out["batch"] = batch[::-1]
    if field == "drop": out["batch"] = batch[:1]
    if field == "add": out["batch"] = sorted(batch + [b64e(hashlib.sha256(b"another entry").digest())])
    return out

v = V("passkey-approvals", ["P-18", "P-08", "R-12", "R-01"], "G2: a passkey-bound human's approval carries a WebAuthn assertion over its own entry; the node's device key alone, a replay onto another plan or another entry, a wrong challenge or rpId, UP or UV unset, a high-S or non-canonical signature, an unknown passkey, or a passkey signing the entry are all refused")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("pr"), "allow", profiles={O: bound("pkO")}, note="from here O's profile holds the passkey pkO")
v.step(appr("a0", "pr"), "denied", note="a node holding only O's device key cannot approve")
v.step(E("m0", "message", O, {}), "allow", note="a message needs no presence")
v.step(appr_p("a1", "pr"), "allow", check={"effects.pr.approvals.0.presence": "pkO"})
v.step(prop("pr2"), "allow")
v.step(appr_p("r1", "pr2", replay="a1"), "denied", note="a1's assertion replayed onto another plan")
v.step(appr_p("r2", "pr", replay="a1"), "denied", note="and onto another entry for the same plan: the challenge covers the nonce")
v.step(appr_p("w1", "pr2", challenge="something else"), "denied", note="wrong challenge")
v.step(appr_p("w2", "pr2", rp="evil.example"), "denied", note="wrong rpId")
v.step(appr_p("w3", "pr2", flags=0x04), "denied", note="UP unset")
v.step(appr_p("w4", "pr2", flags=0x01), "denied", note="UV unset")
v.step(appr_p("w5", "pr2", high=True), "denied", note="high-S")
v.step(appr_p("w6", "pr2", key="pkZ"), "denied", note="a passkey that is not in O's profile")
v.step(E("w7", "effect.approve", O, {"proposal": "pr2", "planDigest": digest_of("pr2")}, key="pkO"), "denied", note="a passkey signs no entry")
v.step(E("w9", "message", O, {}, key="pkO"), "denied", note="not even one that needs no presence")
v.step(appr_p("w8", "pr2", noncanon=True), "invalid", note="non-canonical base64url")
v.step(appr_p("a2", "pr2"), "allow")
v.step(claim("c1", "pr"), "allow", check={"effects.pr.claims.0.approval": "a1"})
add(signed(v.done()))

v = V("passkey-revocation", ["P-18", "P-07 E3", "P-01"], "G2: revoking a passkey withdraws the approvals it made (E3), a revoked passkey makes none, and revoking the last brings no device approvals back; a device approval made before its author bound a passkey no longer counts")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner", "member"]}]))
v.step(prop("pr"), "allow", profiles={O: bound("pkO")})
v.step(appr_p("a1", "pr"), "allow")
v.step(claim("c1", "pr"), "denied", profiles={O: bound("pkO", status="revoked")}, note="E3: the passkey a1 was made with is revoked")
v.step(appr_p("a2", "pr"), "denied", note="a revoked passkey makes no approval")
v.step(appr("a3", "pr"), "denied", note="the ratchet: O stays passkey-bound with no valid passkey")
v.step(prop("pq"), "allow")
v.step(appr("am", "pq", author=M), "allow", note="M holds no passkey: a device approval, as before G2")
v.actors(claim("cq", "pq"), [X, P, M])
v.step(claim("cq", "pq"), "denied", profiles={M: bound("pkM")}, note="M has bound a passkey since: its device approval no longer counts")
v.actors(claim("cq", "pq"), [X, P, M])
v.step(appr_p("am2", "pq", author=M, key="pkM"), "allow")
v.step(claim("cq", "pq"), "allow", check={"effects.pq.claims.0.approval": "am2"})
add(signed(v.done()))

v = V("passkey-governance", ["P-18", "P-03", "P-04"], "G2: a passkey-bound owner's grants, policy and moves need its passkey; leaving does not; presence on another kind is invalid")
team(v)
v.step(E("m0", "message", O, {}), "allow", profiles={O: bound("pkO"), M: bound("pkM")})
v.step(ms("g0", O, G, "guest"), "denied", note="granting a role is governance")
g1 = ms("g1", O, G, "guest"); g1["body"]["presence"] = pres("pkO")
v.step(g1, "allow", check={"roles.@g:a.example": "guest"})
v.step(E("pol0", "policy.set", O, {"policy": policy(join="open")}), "denied")
v.step(E("pol1", "policy.set", O, {"policy": policy(join="open"), "presence": pres("pkO")}), "allow")
v.step(ms("l0", M, M, "none"), "allow", note="leaving only gives up authority")
v.step(E("mv0", "space.move", O, {"to": "b.example", "accept": ACCEPT}), "denied")
v.step(E("bad", "message", O, {"presence": pres("pkO")}), "invalid", note="presence only on the kinds that take it")
v.step(E("mv1", "space.move", O, {"to": "b.example", "accept": ACCEPT, "presence": pres("pkO")}), "allow")
add(signed(v.done()))

v = V("passkey-guard", ["P-18", "P-15", "P-07 E3"], "G2: a guard is a person: its approval needs its passkey, and a revoked passkey withdraws it at the claim")
agents(v, policy(sessions=MEMBERS3))
v.step(E("s", "session.open", BOT, {"steerMode": "guarded"}), "allow")
v.step(prop("p", author=BOT), "allow", profiles={OP: bound("pkOP")})
v.step(appr("g0", "p", author=OP), "denied", note="the guard's device key alone")
v.step(appr_p("g1", "p", author=OP, key="pkOP"), "allow")
v.step(claim("c0", "p"), "denied", profiles={OP: bound("pkOP", "pkOP2", revoked=("pkOP",))}, note="E3: the guard's passkey is revoked")
v.step(appr_p("g2", "p", author=OP, key="pkOP2"), "allow")
v.step(claim("c1", "p"), "allow", check={"effects.p.claims.0.guardApprovals": ["g2"]})
add(signed(v.done()))

PO, SA, SB = "profile:@o:a.example", "@:a.example", "@:b.example"
v = V("passkey-keys", ["P-18", "§4.3", "R-12"], "G2: a passkey is added with its own assertion while the profile has no valid one, and after that only with a valid one's; a bound human's key changes need it; the server's recovery needs none; only a human holds a passkey")
v.prof(SA, dict(human(), actorKind="service")).prof(SB, dict(human(), actorKind="service")).prof(O, human()).prof(BOT, AG)
v.step(E("P0", "space.create", SA, {"policy": policy(visibility="public"), "profile": {"actorKind": "human", "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PO), "allow")
v.step(kadd("n0", O, "pkN", PO), "denied", note="the node cannot slip in a passkey of its own making without its assertion")
v.step(kadd("k0", O, "pkO", PO, pres("pkO")), "allow", check={"profile.keys.pkO": pk_view("pkO")})
v.step(kadd("n1", O, "pkN", PO, pres("pkN")), "denied", profiles={O: bound("pkO")}, note="once bound, a new passkey needs a valid one's assertion")
v.step(kadd("k1b", O, "pkO2", PO, pres("pkO")), "allow")
v.step(E("d0", "key.add", O, {"keyId": "k2", "publicKey": "pk2"}, space=PO), "denied", note="a bound human's device keys change only with the passkey")
v.step(E("d1", "key.add", O, {"keyId": "k2", "publicKey": "pk2", "presence": pres("pkO")}, space=PO), "allow")
v.step(E("r0", "key.revoke", O, {"keyId": "pkO"}, space=PO), "denied")
v.step(E("r1", "key.revoke", O, {"keyId": "pkO", "presence": pres("pkO")}, space=PO), "allow", check={"profile.keys.pkO.status": "revoked"})
v.step(E("h0", "key.add", O, {"keyId": "pkH", "publicKey": pk_public("pkH"), "alg": "webauthn-es256"}, space=PO), "invalid", note="alg, credentialId and rpId come together")
v.step(kadd("s0", SA, "pkS", PO), "allow", note="the server's account recovery needs no presence (§7.5)")
v.step(E("P1", "space.create", SB, {"policy": policy(visibility="public"), "profile": {"actorKind": "agent", "operator": OP, "key": {"keyId": "k1", "publicKey": "pk"}}}, space=PS), "allow")
v.step(kadd("b0", BOT, "pkB", PS, pres("pkB")), "invalid", note="only a human holds a passkey")
add(signed(v.done()))

v = V("passkey-batch", ["P-18", "P-08", "P-04", "R-12"], "G4: one passkey assertion signs several entries (a grouped approval, or an approval and the policy.set that remembers it): each entry carries the ascending list of the batch's own challenges, which must hold its own; a copy onto an entry outside the list, a tampered list, a list of one or out of order are refused")
team(v, policy(approvals=[{"action": "*", "approvers": ["owner"]}]))
v.step(prop("pr1"), "allow", profiles={O: bound("pkO")})
v.step(prop("pr2"), "allow")
v.step(prop("pr3"), "allow")
v.step(appr_p("b1", "pr1", batch=["b1", "b2", "b3"]), "allow", check={"effects.pr1.approvals.0.presence": "pkO"}, note="three plans, one tap")
v.step(appr_p("b2", "pr2", batch=["b1", "b2", "b3"]), "allow")
v.step(appr_p("b3", "pr3", batch=["b1", "b2", "b3"]), "allow")
v.step(prop("pr4"), "allow")
v.step(appr_p("x1", "pr4", replay="b1"), "denied", note="the batch's assertion copied onto an entry it does not list")
v.step(appr_p("x2", "pr4", batch=["x2", "b1"], field="add"), "denied", note="the list was changed after the tap: the challenge it signed is another")
v.step(appr_p("x3", "pr4", batch=["x3", "b1"], field="drop"), "invalid", note="a batch of one")
v.step(appr_p("x4", "pr4", batch=["x4", "b1"], field="desc"), "invalid", note="not in ascending order")
v.step(appr_p("x5", "pr4", batch=["b1", "b2"]), "denied", note="a fresh list that leaves this entry out")
v.step(appr_p("a4", "pr4", batch=["a4", "pol"]), "allow", note="approve and remember: the approval and the rule it adds, one tap")
pol = E("pol", "policy.set", O, {"policy": policy(approvals=[{"action": "git.push", "approvers": ["owner", "member"]}, {"action": "*", "approvers": ["owner"]}]), "presence": pres("pkO", batch=["a4", "pol"])})
v.step(pol, "allow", check={"policy.approvals.0.action": "git.push"})
v.step(claim("c1", "pr1"), "allow", check={"effects.pr1.claims.0.approval": "b1"})
add(signed(v.done()))

if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for f in os.listdir(OUT):
        if f.endswith(".json"): os.remove(os.path.join(OUT, f))
    for i, vec in enumerate(VECTORS, 1):
        with open(os.path.join(OUT, f"{i:02d}-{vec['name']}.json"), "w", encoding="utf-8") as fh:
            json.dump(vec, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(OUT, "00-entry-id.json"), "w", encoding="utf-8") as fh:
        json.dump(ENC, fh, indent=1, ensure_ascii=False)
    with open(os.path.join(OUT, "00-jcs-utf16-order.json"), "w", encoding="utf-8") as fh:
        json.dump(JCS16, fh, indent=1, ensure_ascii=False)
    print(f"wrote {len(VECTORS) + 2} vectors")
