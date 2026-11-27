"""HAN v1 reference Policy — executable form of architecture.md §6 (P-01…P-18) and the R-09 body schemas.

Six pure functions (R-11): decide(state, entry, ctx), fold(state, record, ctx), can_read(state, reader, seq),
relevant_actors(state, entry, ctx), session_access(state, actor, session), guard_status(state, ctx, actor). Entries and states are plain dicts shaped exactly like han.ts.
Signatures, content and the exact wire header are checked by Log/Identity (ref/wire.py), not here; Policy reads
only `kind`, `author`, `keyId`, `body`, `refs`, `seen`, and hashes the whole header for a passkey assertion's challenge (P-18).
Test vectors may carry an explicit "id" (see ref/README.md).
"""
from __future__ import annotations
import base64
import hashlib
import json
import pickle
import re
from datetime import datetime, timezone

import p256

STALL_BOUND = 10            # seconds between the executor's deadline check and its launch (X-04)

DRIFT_PPM = 10_000          # R-03a: every clock's rate is within ±1% (10,000 ppm) of true time

def abandon_after(window: int, drift_ppm: int = None) -> int:
    """P-09: whole seconds after the claim's receipt time before an owner may abandon it.
    The executor launches at most `window` after sending, on its own clock: ≤ window·(1+d) true seconds if that clock
    runs slow by d. The home measures from a receipt time rounded down (≤ 1 s early) on a clock that may run fast by d.
    Safe iff A·(1−d) − 1 > window·(1+d), i.e. A > window·(1+d)/(1−d) + 1. We take the next whole second, plus one."""
    d = DRIFT_PPM if drift_ppm is None else drift_ppm
    num, den = window * (1_000_000 + d), (1_000_000 - d)
    return -(-num // den) + 2
READ_ROLES = ("owner", "member", "guest")
FINAL = ("succeeded", "failed", "cancelled")
TASK_FINAL = ("done", "failed", "declined", "cancelled")
MAX_OPEN_APPROVALS = 16       # P-08: countable open approvals (E3 candidates now, by other authors that aren't the effect's guards) when a non-guard approves
MAX_OPEN_SESSIONS = 64        # open sessions per actor per space (P-15)
MAX_ATTEMPTS = 64             # claims per effect (P-07 E5): the 65th is denied, propose again
ROLE_INTERVALS = 64           # P-02: role intervals kept per actor (the most recent)
MAX_GUARDED_FOR = 16 + 3      # P-15, checked: a proposal whose guardedFor with its proposer and executor would hold more than this many
                              # agents is denied (the proposer and executor count whether guarded or not, so later guarding can't push a
                              # claim past 19 guards); a task whose guardedFor would hold more than MAX_GUARDED_FOR - 2 (17) is denied, so a
                              # proposer and an executor always fit under it (round 31, X6)
# P-08, derived and never checked. Each author has at most one unconsumed and one consumed approval on an effect. Authors that are never
# its guards hold at most MAX_OPEN_APPROVALS + 1 approvals in all (the cap, plus one a not-started outcome returns; every approval's fold
# keeps only countable ones besides the guards'); its possible guards are the operators of guardedFor, proposer and executor (operators
# never change, §4.3), at most MAX_GUARDED_FOR by the check above, two approvals each.
MAX_UNCONSUMED_APPROVALS = MAX_OPEN_APPROVALS + 1 + MAX_GUARDED_FOR       # 36: bounds an effect's E3 candidates and so receipt.profiles (P-01)
MAX_APPROVALS = MAX_OPEN_APPROVALS + 1 + 2 * MAX_GUARDED_FOR              # 55: bounds an effect's state item (§3)

MAX_CHANGE_FILES = 64         # P-17 (round 33): files a change summary lists
MAX_CHANGE_BYTES = 12288      # P-17: the JCS of a change summary (the proposal's header stays under 16 KiB)
MAX_GATE_RULES = 64           # P-17: path-class rules, and path-owner rules, per policy
MAX_PATH_OWNERS = 16          # P-17: path owners an effect keeps (the first by file order, each once)

# ───────────────────────── encoding ─────────────────────────
def _jcs_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)

def _jcs(v) -> str:
    if v is None: return "null"
    if v is True: return "true"
    if v is False: return "false"
    if isinstance(v, int): return str(v)
    if isinstance(v, str): return _jcs_str(v)
    if isinstance(v, list): return "[" + ",".join(_jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))      # RFC 8785: order by UTF-16 code units
        return "{" + ",".join(_jcs_str(k) + ":" + _jcs(v[k]) for k in keys) + "}"
    raise TypeError(f"not JCS-encodable in HAN: {type(v)}")

def jcs(v) -> bytes:
    """RFC 8785 for the JSON subset HAN uses (no floats)."""
    return _jcs(v).encode("utf-8")

def entry_id(entry: dict) -> str:
    e = {k: v for k, v in entry.items() if k not in ("sig", "id")}
    return hashlib.sha256(b"han-entry-v1\n" + jcs(e)).hexdigest()

def ts(t: str) -> float:
    return datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()

def server_of(actor_or_space: str) -> str:
    return actor_or_space.rsplit(":", 1)[1]

# ───────────────────────── R-09 grammar and schemas (mirrored in han.ts) ─────────────────────────
def _rx(pattern):
    """§2 grammar: ASCII only, and the whole string must match (Python's `$` would also accept a trailing newline)."""
    return re.compile(pattern, re.ASCII)

SERVER_RE = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
SERVER_LEN = r"(?=[a-z0-9.-]{1,253}$)"                  # §2 (round 31, X18): a ServerName is at most 253 characters, as in DNS
SERVER = _rx(r"^" + SERVER_LEN + SERVER_RE + r"$")
ACTOR = _rx(r"^@[a-z0-9._-]{0,64}:" + SERVER_LEN + SERVER_RE + r"$")
SPACE = _rx(r"^((?!profile:)[a-z0-9]{1,26}:" + SERVER_LEN + SERVER_RE + r"|profile:@[a-z0-9._-]{0,64}:" + SERVER_LEN + SERVER_RE + r")$")   # "profile" is reserved
HEX = _rx(r"^[0-9a-f]{64}$")
KEYID = _rx(r"^[A-Za-z0-9_-]{1,64}$")
TIME = _rx(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
ACTION = _rx(r"^[a-z0-9][a-z0-9._-]{0,127}$")
UNIT = _rx(r"^[A-Za-z0-9_-]{1,32}$")
INT_MAX = 2 ** 53

def _int(v): return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < INT_MAX
def _budget(v): return isinstance(v, dict) and set(v) == {"unit", "amount"} and isinstance(v["unit"], str) and bool(UNIT.fullmatch(v["unit"])) and _int(v["amount"])
def _actor(v): return isinstance(v, str) and bool(ACTOR.fullmatch(v))
def _id(v): return isinstance(v, str) and bool(HEX.fullmatch(v))
def _hex(v): return isinstance(v, str) and bool(HEX.fullmatch(v))
def _keyid(v): return isinstance(v, str) and bool(KEYID.fullmatch(v))
def _time(v):
    if not (isinstance(v, str) and TIME.fullmatch(v)): return False
    try:
        datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ"); return True       # a real proleptic Gregorian date, seconds 00–59
    except ValueError:
        return False
def _actors(v): return isinstance(v, list) and len(v) <= 64 and all(_actor(x) for x in v)
B64URL = _rx(r"^[A-Za-z0-9_-]{1,128}$")
def _pubkey(v): return isinstance(v, str) and bool(B64URL.fullmatch(v))

# ── P-18 passkey presence (DECISIONS-g2) ──
PASSKEY_ALG = "webauthn-es256"
PRESENCE_DOMAIN = b"han-presence-v1\n"
PRESENCE_BATCH_DOMAIN = b"han-presence-batch-v1\n"   # G4: one assertion over several entries' own challenges
MAX_BATCH = 32
CREDENTIAL = _rx(r"^[A-Za-z0-9_-]{1,1366}$")
B64_ANY = _rx(r"^[A-Za-z0-9_-]*$")
PRESENCE_FIELDS = {"keyId", "authenticatorData", "clientDataJSON", "signature"}

def b64d(v) -> bytes | None:
    """Canonical base64url (§2): the alphabet, no padding, a length that is not 1 mod 4, and re-encoding gives the same string."""
    if not (isinstance(v, str) and B64_ANY.fullmatch(v)) or len(v) % 4 == 1: return None
    raw = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
    return raw if b64e(raw) == v else None

def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def _batch(v) -> bool:
    """G4: 2 to 32 own challenges (canonical base64url of 32 bytes), strictly ascending."""
    return (isinstance(v, list) and 2 <= len(v) <= MAX_BATCH and all(isinstance(d, str) and (r := b64d(d)) is not None and len(r) == 32 for d in v)
            and all(a < b for a, b in zip(v, v[1:])))

def _presence(v) -> bool:
    """P-18: a WebAuthn assertion `{keyId, authenticatorData, clientDataJSON, signature, batch?}`, canonical base64url of at most 1,024,
    1,024 and 72 bytes (authenticator data at least 37); `batch` (G4) as `_batch`."""
    if not (isinstance(v, dict) and set(v) - {"batch"} == PRESENCE_FIELDS and _keyid(v["keyId"])): return False
    if "batch" in v and not _batch(v["batch"]): return False
    ad, cd, sig = b64d(v["authenticatorData"]), b64d(v["clientDataJSON"]), b64d(v["signature"])
    return (ad is not None and 37 <= len(ad) <= 1024 and cd is not None and 1 <= len(cd) <= 1024
            and sig is not None and 1 <= len(sig) <= 72)
def _space(v): return isinstance(v, str) and bool(SPACE.fullmatch(v))
EXTERNAL = _rx(r"^[!-~]{1,1024}$")              # a task's external reference (an issue URL): printable ASCII, no space, opaque to Policy
def _external(v): return isinstance(v, str) and bool(EXTERNAL.fullmatch(v))
def json_ok(v, depth=0) -> bool:
    """Opaque Json (extension bodies and content, plan.args): integers in [0, 2^53) only, no floats, and at most 32 nested arrays and
    objects, the outermost counted (§2, R-09; round 31, X18). `depth` is the number of containers around `v`."""
    if v is None or isinstance(v, (bool, str)): return True
    if isinstance(v, int): return _int(v)
    if depth >= 32: return False
    if isinstance(v, list): return all(json_ok(x, depth + 1) for x in v)
    if isinstance(v, dict): return all(isinstance(k, str) and json_ok(x, depth + 1) for k, x in v.items())
    return False

POLICY_FIELDS = {"visibility", "join", "membersMayInvite", "allowAgents", "approvals", "separateApprover", "budget",
                 "maxDelegationDepth", "minDurability", "launchWindow", "extensionsMinRole", "sessions", "servers"}

# ── P-17 semantic gates (round 33): the grammar of paths, globs and the summary of a change ──
PATH_OWNER = "@path-owner"                       # an approvers entry: an author of the effect's `gate.owners` (P-17)
RULE_FIELDS = {"action", "approvers", "repo", "minTier", "maxTier", "humans", "evidence", "needs", "revert", "proposer"}
CHECK_ONLY = "vcs.try"                                        # P-17: the check-only proposer rule
EVIDENCE_KIND = _rx(r"^[a-z0-9][a-z0-9./_-]{0,63}$")
REPO_NAME = _rx(r"^[!-~]{1,128}$")
GLOB_TEXT = _rx(r"^[A-Za-z0-9._/*?@+=,~:-]{1,256}$")
CLASS_TIER = {"docs": 0, "tests": 0, "generated": 0, "code": 1, "sensitive": 2, "critical": 3}
CHANGE_KINDS = ("add", "modify", "delete", "rename")
# Paths no rule can let a machine approve (P-17): CI, HAN's own policy and gate config, dependency manifests and lockfiles,
# credentials, and who may approve what.
NEVER_AUTO = (
    ".github/**", ".gitlab/**", ".gitlab-ci.yml", ".circleci/**", "**/Jenkinsfile", "azure-pipelines.yml",
    ".han/**",
    "**/Cargo.toml", "**/Cargo.lock", "**/package.json", "**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock", "**/bun.lock",
    "**/bun.lockb", "**/go.mod", "**/go.sum", "**/requirements*.txt", "**/pyproject.toml", "**/poetry.lock", "**/uv.lock",
    "**/Pipfile", "**/Pipfile.lock", "**/Gemfile", "**/Gemfile.lock", "**/pom.xml", "**/build.gradle", "**/build.gradle.kts",
    "**/deny.toml", "**/rust-toolchain.toml",
    "**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.keystore", "**/id_rsa*", "**/id_ed25519*",
    "**/.secrets/**", "**/secrets/**", "**/credentials", "**/credentials.*", "**/.netrc", "**/.npmrc", "**/.pypirc",
    "**/CODEOWNERS", "**/sudoers", "**/sudoers.d/**", "**/.ssh/**",
)

def _repo_path(v) -> bool:
    """A path of a change: UTF-8 of 1 to 255 bytes, `/`-separated, no empty, `.` or `..` segment, no control character."""
    if not (isinstance(v, str) and 0 < len(v.encode("utf-8", "surrogatepass")) <= 255): return False
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in v): return False
    return all(seg not in ("", ".", "..") for seg in v.split("/"))

def _glob(v) -> bool:
    """A path glob: `*` and `?` inside a segment, `**` as a whole segment (zero or more segments), at most four of them."""
    if not (isinstance(v, str) and GLOB_TEXT.fullmatch(v)): return False
    segs = v.split("/")
    return (all(seg not in ("", ".", "..") for seg in segs) and sum(seg == "**" for seg in segs) <= 4
            and all(seg == "**" or "**" not in seg for seg in segs))

def _seg_match(pat: str, s: str) -> bool:
    row = [True] + [False] * len(s)
    for c in pat:
        nxt = [False] * (len(s) + 1)
        if c == "*":
            ok = False
            for j in range(len(s) + 1):
                ok = ok or row[j]
                nxt[j] = ok
        else:
            for j in range(1, len(s) + 1):
                nxt[j] = row[j - 1] and (c == "?" or c == s[j - 1])
        row = nxt
    return row[len(s)]

def glob_match(pat: str, path: str) -> bool:
    """P-17: whether `pat` matches the whole of `path`. Anchored, case-sensitive, over Unicode scalar values."""
    ps, ss = pat.split("/"), path.split("/")
    m = [[False] * (len(ss) + 1) for _ in range(len(ps) + 1)]
    m[len(ps)][len(ss)] = True
    for i in range(len(ps) - 1, -1, -1):
        for j in range(len(ss), -1, -1):
            if ps[i] == "**": m[i][j] = m[i + 1][j] or (j < len(ss) and m[i][j + 1])
            else: m[i][j] = j < len(ss) and _seg_match(ps[i], ss[j]) and m[i + 1][j + 1]
    return m[0][0]

def _change(v) -> bool:
    """P-17: the summary of a change (`effect.propose.change`, and the plan's `args.change`): what Policy reads of a `vcs.land`."""
    if not (isinstance(v, dict) and {"repo", "deltaDigest", "total", "files"} <= set(v) <= {"repo", "deltaDigest", "total", "files", "truncated", "revertOf"}): return False
    if not (isinstance(v["repo"], str) and REPO_NAME.fullmatch(v["repo"]) and _hex(v["deltaDigest"]) and _int(v["total"])): return False
    if "truncated" in v and v["truncated"] is not True: return False
    if "revertOf" in v and not _hex(v["revertOf"]): return False         # A2: the EntryId of the vcs.land this inverts
    files = v["files"]
    if not (isinstance(files, list) and len(files) <= MAX_CHANGE_FILES): return False
    last = None
    for f in files:
        if not (isinstance(f, dict) and {"path", "kind", "lines"} <= set(f) <= {"path", "kind", "lines", "fromPath"}): return False
        if not (_repo_path(f["path"]) and f["kind"] in CHANGE_KINDS and _int(f["lines"])): return False
        if f["kind"] == "rename":
            if not (_repo_path(f.get("fromPath")) and f["fromPath"] != f["path"]): return False
        elif "fromPath" in f: return False
        b = f["path"].encode("utf-8")
        if last is not None and b <= last: return False             # strictly ascending by UTF-8 bytes: one entry per path
        last = b
    if (v["total"] > len(files)) != ("truncated" in v): return False   # truncated exactly when files are left out
    if v["total"] < len(files): return False
    return len(jcs(v)) <= MAX_CHANGE_BYTES

def _evidence(v) -> bool:
    return (isinstance(v, dict) and set(v) == {"kind", "over"} and isinstance(v["kind"], str)
            and bool(EVIDENCE_KIND.fullmatch(v["kind"])) and _hex(v["over"]))

def _rule(a) -> bool:
    if not (isinstance(a, dict) and {"action", "approvers"} <= set(a) <= RULE_FIELDS): return False
    if not (isinstance(a["action"], str) and (a["action"] == "*" or bool(ACTION.fullmatch(a["action"])))): return False
    if not (isinstance(a["approvers"], list) and 0 < len(a["approvers"]) <= 64
            and all(x in READ_ROLES or x == PATH_OWNER or _actor(x) for x in a["approvers"])): return False
    for k in ("minTier", "maxTier"):
        if k in a and not (_int(a[k]) and a[k] <= 3): return False
    if "minTier" in a and "maxTier" in a and a["minTier"] > a["maxTier"]: return False
    if "humans" in a and not isinstance(a["humans"], bool): return False
    if "evidence" in a and not (isinstance(a["evidence"], str) and EVIDENCE_KIND.fullmatch(a["evidence"])): return False
    if "revert" in a and a["revert"] is not True: return False
    if "repo" in a and not (isinstance(a["repo"], str) and REPO_NAME.fullmatch(a["repo"])): return False
    if "proposer" in a:
        check = a["action"] == CHECK_ONLY and set(a) <= {"action", "approvers", "proposer"}
        land = (a["action"] == "vcs.land" and "repo" in a and "maxTier" in a and a["maxTier"] <= 1
                and set(a) <= {"action", "approvers", "proposer", "repo", "minTier", "maxTier"})
        if a["proposer"] is not True or not (check or land): return False
    return "needs" not in a or (_int(a["needs"]) and 1 <= a["needs"] <= 3)

def _gates(g) -> bool:
    if not (isinstance(g, dict) and set(g) == {"small", "large", "paths", "owners"}): return False
    if not (_int(g["small"]) and _int(g["large"]) and g["small"] <= g["large"]): return False
    if not (isinstance(g["paths"], list) and len(g["paths"]) <= MAX_GATE_RULES and all(
            isinstance(r, dict) and {"glob", "class"} <= set(r) <= {"glob", "class", "repo"} and _glob(r["glob"]) and r["class"] in CLASS_TIER
            and ("repo" not in r or (isinstance(r["repo"], str) and REPO_NAME.fullmatch(r["repo"]))) for r in g["paths"])): return False
    return (isinstance(g["owners"], list) and len(g["owners"]) <= MAX_GATE_RULES and all(
            isinstance(r, dict) and {"glob", "owners"} <= set(r) <= {"glob", "owners", "repo"} and _glob(r["glob"])
            and isinstance(r["owners"], list) and 0 < len(r["owners"]) <= 8 and len(set(r["owners"])) == len(r["owners"]) and all(_actor(x) for x in r["owners"])
            and ("repo" not in r or (isinstance(r["repo"], str) and REPO_NAME.fullmatch(r["repo"]))) for r in g["owners"]))
SESSION_LEVELS = ("guest", "member", "owner", "nobody")      # least to most restrictive (P-15)
STEER_MODES = ("auto", "guarded")

def _policy(v):
    if not (isinstance(v, dict) and POLICY_FIELDS <= set(v) <= POLICY_FIELDS | {"gates"}): return False
    if "gates" in v and not _gates(v["gates"]): return False
    if v["visibility"] not in ("members", "public") or v["join"] not in ("invite", "open", "closed"): return False
    if not isinstance(v["membersMayInvite"], bool) or not isinstance(v["separateApprover"], bool): return False
    if v["allowAgents"] not in ("any", "with-operator", "none") or v["minDurability"] not in ("local", "replicated"): return False
    if not (isinstance(v["approvals"], list) and len(v["approvals"]) <= 64 and all(_rule(a) for a in v["approvals"])): return False
    if not (v["budget"] is None or _budget(v["budget"])): return False
    if not (_int(v["maxDelegationDepth"]) and v["maxDelegationDepth"] <= 16): return False
    if not (_int(v["launchWindow"]) and 15 <= v["launchWindow"] <= 3600): return False
    if v["extensionsMinRole"] not in READ_ROLES: return False
    ss = v["sessions"]
    if not (isinstance(ss, dict) and set(ss) - {"forceGuarded"} == {"watch", "read", "steer", "modes"}
            and all(ss[k] in SESSION_LEVELS for k in ("watch", "read", "steer"))
            and isinstance(ss.get("forceGuarded", False), bool)): return False
    L = SESSION_LEVELS.index
    if L(ss["watch"]) > L(ss["read"]) or L(ss["watch"]) > L(ss["steer"]): return False   # read and steer need watch
    m = ss["modes"]
    if not (isinstance(m, list) and m and len(set(m)) == len(m) and all(x in STEER_MODES for x in m)): return False
    if not (isinstance(v["servers"], dict) and set(v["servers"]) == {"deny"} and isinstance(v["servers"]["deny"], list)
            and len(v["servers"]["deny"]) <= 256 and all(isinstance(x, str) and bool(SERVER.fullmatch(x)) for x in v["servers"]["deny"])): return False
    return True

RECEIPT_FIELDS = {"space", "seq", "id", "prev", "home", "homeKey", "time", "durability", "profiles", "homeSig"}
def _receipt(v):
    return (isinstance(v, dict) and set(v) == RECEIPT_FIELDS and _space(v["space"])
            and _int(v["seq"]) and v["seq"] >= 1 and _id(v["id"]) and (v["prev"] == "" or _hex(v["prev"]))
            and isinstance(v["home"], str) and bool(SERVER.fullmatch(v["home"])) and _keyid(v["homeKey"]) and _time(v["time"])
            and v["durability"] in ("local", "replicated") and isinstance(v["profiles"], dict)
            and all(_actor(a) and _int(n) for a, n in v["profiles"].items()) and isinstance(v["homeSig"], str))
def _profile(v):
    return (isinstance(v, dict) and set(v) <= {"actorKind", "operator", "key"} and {"actorKind", "key"} <= set(v)
            and v["actorKind"] in ("human", "agent", "service") and ("operator" not in v or _actor(v["operator"]))
            and isinstance(v["key"], dict) and set(v["key"]) == {"keyId", "publicKey"} and _keyid(v["key"]["keyId"]) and _pubkey(v["key"]["publicKey"]))

# kind → {field: (validator, required)}
SCHEMA = {
    "space.create": {"policy": (_policy, True),
                     "forkOf": (lambda v: isinstance(v, dict) and set(v) == {"space", "through"} and _space(v["space"]) and _int(v["through"]), False),
                     "profile": (_profile, False)},
    "member.set": {"actor": (_actor, True), "role": (lambda v: v in ("owner", "member", "guest", "banned", "none"), True), "presence": (_presence, False)},
    "policy.set": {"policy": (_policy, True), "presence": (_presence, False)},
    "key.add": {"keyId": (_keyid, True), "publicKey": (_pubkey, True), "alg": (lambda v: v == PASSKEY_ALG, False),
                "credentialId": (lambda v: isinstance(v, str) and bool(CREDENTIAL.fullmatch(v)), False),
                "rpId": (lambda v: isinstance(v, str) and bool(SERVER.fullmatch(v)), False), "presence": (_presence, False)},
    "key.revoke": {"keyId": (_keyid, True), "presence": (_presence, False)},
    "message": {"to": (_actors, False)},
    "task": {"to": (lambda v: _actors(v) and len(v) > 0, True), "budget": (_budget, False), "parent": (_id, False), "deadline": (_time, False),
             "external": (_external, False)},
    "task.update": {"task": (_id, True), "state": (lambda v: v in ("accepted", "progress") + TASK_FINAL, True)},
    "task.cancel": {"task": (_id, True)},
    "effect.propose": {"executor": (_actor, True), "action": (lambda v: isinstance(v, str) and bool(ACTION.fullmatch(v)), True),
                       "planDigest": (_hex, True), "cost": (_budget, False), "repeatable": (lambda v: isinstance(v, bool), True), "task": (_id, False),
                       "expiresAt": (_time, False), "change": (_change, False)},
    "effect.approve": {"proposal": (_id, True), "planDigest": (_hex, True), "expiresAt": (_time, False), "evidence": (_evidence, False),
                       "presence": (_presence, False)},
    "effect.claim": {"proposal": (_id, True), "attempt": (lambda v: _int(v) and v >= 1, True), "instance": (_keyid, True),
                     "window": (lambda v: _int(v) and 15 <= v <= 3600, True)},
    "effect.cancel": {"proposal": (_id, True)},
    "effect.outcome": {"claim": (_id, True), "result": (lambda v: v in ("succeeded", "failed", "cancelled", "unknown"), True),
                       "started": (lambda v: v in ("yes", "no", "unknown"), True), "cost": (_budget, False)},
    "effect.resolve": {"proposal": (_id, True), "result": (lambda v: v in ("succeeded", "failed"), True), "cost": (_budget, False)},
    "checkpoint": {"through": (_int, True)},
    "redact": {"target": (_id, True)},
    "session.open": {"task": (_id, False), "steerMode": (lambda v: v in STEER_MODES, True)},
    "session.close": {"session": (_id, True)},
    "session.input": {"session": (_id, True)},
    "agent.unguard": {"agent": (_actor, True), "presence": (_presence, False)},
    "space.move": {"to": (lambda v: isinstance(v, str) and bool(SERVER.fullmatch(v)), True),
                   "accept": (lambda v: isinstance(v, dict) and set(v) == {"keyId", "sig"} and _keyid(v["keyId"]) and isinstance(v["sig"], str), True),
                   "presence": (_presence, False)},
}
CORE_PREFIXES = {"space", "member", "policy", "key", "message", "task", "effect", "checkpoint", "redact", "session", "agent"}
EXT = _rx(r"^[a-z][a-z0-9-]{0,31}\.[a-z0-9][a-z0-9._-]{0,63}$")

def is_extension(kind) -> bool:
    """Extension kinds: `<prefix>.<name>` with a prefix the core doesn't use (§5). Bodies are opaque to Policy."""
    return isinstance(kind, str) and bool(EXT.fullmatch(kind)) and kind.split(".")[0] not in CORE_PREFIXES

POLICY_HEADER = {"v", "space", "kind", "author", "keyId", "body", "contentHash", "refs", "seen", "nonce", "time", "sig", "id"}

def validate(entry) -> str | None:
    """R-09 for the fields Policy reads. The exact wire header is checked by wire.validate_header."""
    if not isinstance(entry, dict) or not set(entry) <= POLICY_HEADER: return "unknown header field"
    if entry.get("v") != 1: return "version"
    if not _actor(entry.get("author")): return "author"
    if not _keyid(entry.get("keyId")): return "keyId"
    if not _space(entry.get("space")): return "space"
    if not (isinstance(entry.get("refs"), list) and len(entry["refs"]) <= 64 and all(_id(r) for r in entry["refs"])): return "refs"
    if not _int(entry.get("seen")): return "seen"
    kind, body = entry.get("kind"), entry.get("body")
    if not isinstance(body, dict): return "body not object"
    if kind not in SCHEMA:
        if not is_extension(kind): return "unknown kind"
        return None if json_ok(body) else "extension body: only non-negative integers, no floats"
    sch = SCHEMA[kind]
    for f in body:
        if f not in sch: return f"unknown body field {f}"
    for f, (ok, req) in sch.items():
        if f in body:
            if not ok(body[f]): return f"bad {f}"
        elif req: return f"missing {f}"
    if kind == "key.add" and len({"alg", "credentialId", "rpId"} & set(body)) not in (0, 3):
        return "a passkey's alg, credentialId and rpId come together"                     # P-18
    return None

# ───────────────────────── small helpers ─────────────────────────
def deny(reason): return {"allow": False, "code": "denied", "reason": reason}
def invalid(reason): return {"allow": False, "code": "invalid", "reason": reason}
ALLOW = {"allow": True}

def key_status(ctx, actor, key_id):
    p = ctx["profiles"].get(actor)
    if p is None: return None
    return p["keys"].get(key_id, {}).get("status", "absent")

def role_of(state, actor):
    return state["roles"].get(actor)

def approval_rule(policy, action):
    for r in policy["approvals"]:
        if r["action"] == action or r["action"] == "*":
            return r
    return None

DEFAULT_GATED_RULE = {"action": "*", "approvers": ["owner"]}   # a gated effect of tier 1 or more that no rule covers still needs an owner (P-17)

def rule_for(state, eff):
    """P-08 (round 33): the rule that applies to `eff`: the first whose action matches and whose tier predicate (`minTier`, `maxTier`) holds. A rule
    with a tier predicate never applies to an effect without a gate. A gated effect of tier 1 or more that no rule covers needs an owner."""
    g = eff.get("gate")
    for r in state["policy"]["approvals"]:
        if r["action"] != eff["action"] and r["action"] != "*": continue
        if "repo" in r and (g is None or r["repo"] != g.get("repo")): continue
        if r.get("revert") and (g is None or "revertOf" not in g): continue          # A2: the revert predicate covers only a revert
        if ("minTier" in r or "maxTier" in r) and (g is None or g["tier"] < r.get("minTier", 0) or g["tier"] > r.get("maxTier", 3)): continue
        return r
    return DEFAULT_GATED_RULE if g is not None and g["tier"] >= 1 else None

def proposer_suffices(rule) -> bool:
    """P-17: a valid check-only or repository-scoped ordinary-landing grant satisfies the rule approval.
    No rule approval is asked, made or consumed; the guards of P-15 are asked as ever."""
    return bool(rule) and rule.get("proposer") is True

def asks_approval(state, eff) -> bool:
    """P-07 E3: whether a claim of `eff` consumes approvals of the rule that applies: there is a rule and it does not let the proposer suffice."""
    rule = rule_for(state, eff)
    return rule is not None and not proposer_suffices(rule)

def counts(state, eff, rule, actor, kind, evidence):
    """P-08, P-17: whether an approval by `actor` (of `kind` `human`, `agent` or `service`, with `evidence` {kind, over} or None) counts under `rule`:
    the actor holds a role the rule names (a role, its id, or `@path-owner`); of tier 2 or more, or under `humans`, only humans count; and when
    the rule asks for `evidence`, a non-human approval counts only with that kind over the effect's `deltaDigest`."""
    role, g = role_of(state, actor), eff.get("gate")
    if role not in READ_ROLES: return False
    if not any(x == actor or x == role or (x == PATH_OWNER and g is not None and actor in g.get("owners", [])) for x in rule["approvers"]): return False
    if kind != "human":
        if rule.get("humans") or (g is not None and g["tier"] >= 2): return False
        if rule.get("evidence"):
            over = g.get("revertedDigest") if rule.get("revert") and g is not None else g.get("deltaDigest") if g is not None else None   # A2: a revert's is over the reverted delta
            if not (g is not None and evidence == {"kind": rule["evidence"], "over": over}): return False
    return True

def self_revert_approval(eff, rule, author, kind) -> bool:
    """A2: the lane approving its own revert, which `separateApprover` does not stop: a revert rule, a machine author that is both the
    proposer and the executor. A machine never counts at tier 2 or more (`counts`), so this lifts nothing there."""
    return bool(rule.get("revert")) and kind != "human" and author == eff["proposer"] and author == eff["executor"]

def needs(eff, rule) -> int:
    """P-07 E3 (round 33): the distinct approvals a claim consumes under the rule: its `needs`, and two when the effect's tier is 3."""
    g = eff.get("gate")
    return max(rule.get("needs", 1), 2 if g is not None and g["tier"] >= 3 else 1)

def never_auto(path: str) -> bool:
    return any(glob_match(g, path) for g in NEVER_AUTO)

def _in_repo(rule, repo) -> bool:
    return "repo" not in rule or rule["repo"] == repo

def gate_of(policy, body, effects, ctx, author):
    """P-17: the gate of a `vcs.land` proposal, derived from the policy in force and the proposal's change summary, never from a tier
    the proposer states; None when the policy has no `gates` or the action is another. {tier, deltaDigest?, changeDigest?, owners?}."""
    gates = policy.get("gates")
    if gates is None or body["action"] != "vcs.land": return None
    ch, out, owners = body.get("change"), {}, []
    if ch is None or ch.get("truncated"):
        tier = 3                                                    # fails closed: what is not shown is not known
    else:
        tier, lines = 0, 0
        for f in ch["files"]:
            lines += f["lines"]
            for path in [f["path"]] + ([f["fromPath"]] if "fromPath" in f else []):
                cls = next((r["class"] for r in gates["paths"] if _in_repo(r, ch["repo"]) and glob_match(r["glob"], path)), "code")
                tier = max(tier, CLASS_TIER[cls], 2 if never_auto(path) else 0)
        if lines > gates["large"]: tier = max(tier, 2)
        elif tier == 0 and lines > gates["small"]: tier = 1
    if ch is not None:
        out["repo"] = ch["repo"]
        out["deltaDigest"] = ch["deltaDigest"]
        out["changeDigest"] = hashlib.sha256(jcs(ch)).hexdigest()
        for f in ch["files"]:
            for path in [f["path"]] + ([f["fromPath"]] if "fromPath" in f else []):
                r = next((r for r in gates["owners"] if _in_repo(r, ch["repo"]) and glob_match(r["glob"], path)), None)
                for o in (r["owners"] if r else []):
                    if o not in owners: owners.append(o)
    if not owners:                                                  # no path owner: the proposer's confirmed operator
        pr = ctx["profiles"][author]
        if pr["actorKind"] != "human" and pr.get("operatorConfirmed") and pr.get("operator"): owners = [pr["operator"]]
    reverted = effects.get(ch["revertOf"]) if ch is not None and "revertOf" in ch else None
    if reverted is not None:                                        # A2: a revert is at least the tier of the change it reverts
        rg = reverted.get("gate")                                   # (one with no gate is not known: tier 3)
        tier = max(tier, rg["tier"] if rg is not None else 3)
        out["revertOf"] = ch["revertOf"]
        if rg is not None and "deltaDigest" in rg: out["revertedDigest"] = rg["deltaDigest"]
    out["tier"] = tier
    if owners: out["owners"] = owners[:MAX_PATH_OWNERS]
    return out

def latest_claim(eff):
    return eff["claims"][-1] if eff["claims"] else None

def find_claim(state, claim_id):
    for pid, eff in state["effects"].items():
        for c in eff["claims"]:
            if c["id"] == claim_id:
                return pid, eff, c
    return None, None, None

def approval_candidates(state, eff, time):
    """E3 order: unconsumed, unexpired approvals whose author satisfies the rule now (no profiles needed). These are also the approvals
    the cap counts (P-08). The state holds no open approval by a guarded author (the fold drops them), so a candidate is usable at a
    claim if its key is valid, which needs its pinned profile (`usable`)."""
    rule = rule_for(state, eff)
    out = []
    if proposer_suffices(rule): return out
    for a in eff["approvals"]:
        if a.get("consumedBy"): continue
        if time is not None and a.get("expiresAt") and ts(a["expiresAt"]) <= ts(time): continue
        if not rule or not counts(state, eff, rule, a["author"], a["actorKind"], a.get("evidence")): continue
        if state["policy"]["separateApprover"] and a["author"] == eff["proposer"] and not self_revert_approval(eff, rule, a["author"], a["actorKind"]): continue
        out.append(a)
    return out

def usable(state, ctx, a) -> bool:
    """E3: a candidate is consumed if its key is valid and its presence still holds (P-18). (A guarded author's approval never counts,
    P-15: the fold drops it when its author chooses guarding, when forcing goes on for it, and when a not-started outcome returns it,
    so no candidate's author is guarded.)"""
    return key_status(ctx, a["author"], a["keyId"]) == "valid" and presence_holds(ctx, a)

def is_passkey(key) -> bool:
    return key.get("alg") == PASSKEY_ALG

def passkey_bound(p) -> bool:
    """P-18: a human whose profile holds a passkey key, valid or revoked (a ratchet)."""
    return bool(p) and p["actorKind"] == "human" and any(is_passkey(k) for k in p["keys"].values())

def presence_holds(ctx, a) -> bool:
    """P-18, E3: an approval counts at a claim only if the passkey it was made with is still valid in the author's profile pinned for
    the claim, or, made without one, its author is not passkey-bound."""
    p = ctx["profiles"].get(a["author"])
    if "presence" in a:
        k = p["keys"].get(a["presence"]) if p else None
        return bool(k) and is_passkey(k) and k["status"] == "valid"
    return not passkey_bound(p)

PRESENCE_KINDS = ("effect.approve", "policy.set", "space.move", "agent.unguard", "member.set", "key.add", "key.revoke")

def needs_presence(entry, p) -> bool:
    """P-18: whether a passkey-bound author's entry needs a passkey assertion: approvals and governance, but not leaving."""
    b = entry["body"]
    if entry["kind"] == "member.set" and b["actor"] == entry["author"] and b["role"] == "none": return False
    return entry["kind"] in PRESENCE_KINDS and passkey_bound(p)

def presence_challenge(entry) -> bytes:
    """P-18: sha256("han-presence-v1\\n" ‖ JCS(entry minus sig, its body's presence replaced by {keyId})). A vector's `id` is left out."""
    e = {k: v for k, v in entry.items() if k not in ("sig", "id")}
    e["body"] = dict(e["body"], presence={"keyId": e["body"]["presence"]["keyId"]})
    return hashlib.sha256(PRESENCE_DOMAIN + jcs(e)).digest()

def batch_challenge(batch) -> bytes:
    """G4: sha256("han-presence-batch-v1\\n" ‖ JCS(batch)), what one assertion signs for every entry of a grouped approval."""
    return hashlib.sha256(PRESENCE_BATCH_DOMAIN + jcs(batch)).digest()

def presence_verify(key, challenge: bytes, pres) -> str | None:
    """P-18: None if `pres` is a WebAuthn assertion by the passkey `key` ({publicKey, rpId}) over `challenge`; else why not."""
    pk, ad, cd, sig = b64d(key["publicKey"]), b64d(pres["authenticatorData"]), b64d(pres["clientDataJSON"]), b64d(pres["signature"])
    if pk is None: return "the passkey's public key is not base64url"
    if ad[:32] != hashlib.sha256(key["rpId"].encode("ascii")).digest(): return "authenticatorData is for another rpId"
    if not ad[32] & 0x01: return "the user was not present (UP)"
    if not ad[32] & 0x04: return "the user was not verified (UV)"
    if not cd.startswith(b'{"type":"webauthn.get","challenge":"' + b64e(challenge).encode("ascii") + b'"'):
        return "clientDataJSON is not a webauthn.get over this entry"
    return p256.verify(pk, ad + hashlib.sha256(cd).digest(), sig)

def check_presence(entry, ctx):
    """P-18, common step 3a: a passkey signs no entry; a passkey-bound author's approval or governance carries a valid assertion; a
    passkey is added with the assertion of a valid one, or of itself when the profile has none. None when it passes."""
    author, kind, b = entry["author"], entry["kind"], entry["body"]
    p = ctx["profiles"][author]
    if is_passkey(p["keys"][entry["keyId"]]): return deny("a passkey signs no entry (R-12)")
    pres = b.get("presence")
    adds_passkey = kind == "key.add" and "alg" in b and not author.startswith("@:")
    if pres is None:
        return deny("a passkey assertion is required (P-18)") if needs_presence(entry, p) or adds_passkey else None
    valid = {kid: k for kid, k in p["keys"].items() if is_passkey(k) and k["status"] == "valid"}
    if adds_passkey and pres["keyId"] == b["keyId"]:
        if valid: return deny("a new passkey needs the assertion of a valid one (P-18)")
        key = {"publicKey": b["publicKey"], "rpId": b["rpId"]}
    else:
        key = valid.get(pres["keyId"])
        if key is None: return deny("presence names no valid passkey of the author (P-18)")
    chal = presence_challenge(entry)
    if "batch" in pres:                                          # G4: the batch holds this entry's own challenge, and the assertion is over the batch
        if b64e(chal) not in pres["batch"]: return deny("presence: the batch does not hold this entry (G4)")
        chal = batch_challenge(pres["batch"])
    why = presence_verify(key, chal, pres)
    return deny(f"presence: {why} (P-18)") if why else None

def named_actors(state, entry) -> list[str]:
    """P-01, the actors an entry names, which `decide` needs pinned: the author; the target of member.set; the targets of an instruction
    (the actor of the session a steer goes into, each assignee of a task, the executor of a proposal); the agent of an unguard; for an
    approve, cancel or claim, the proposer, the executor and the `guardedFor` of the proposal (their operators are the guards, P-15).
    Approvers are never pinned for an approve: forcing is judged from the `actorKind` each approval recorded (P-08, round 30)."""
    out = [entry["author"]]
    b = entry["body"]
    if entry["kind"] == "member.set":
        out.append(b["actor"])
    if entry["kind"] == "task":
        out.extend(b["to"])
    if entry["kind"] == "effect.propose":
        out.append(b["executor"])
    if entry["kind"] == "session.input" and state:
        sess = state["sessions"].get(b["session"])
        if sess: out.append(sess["actor"])
    if entry["kind"] == "agent.unguard":
        out.append(b["agent"])
    if entry["kind"] in ("effect.approve", "effect.cancel", "effect.claim") and state:
        eff = state["effects"].get(b["proposal"])
        if eff: out.extend([eff["proposer"], eff["executor"]] + eff["guardedFor"])
    return list(dict.fromkeys(out))

def relevant_actors(state, entry, ctx) -> list[str]:
    """P-01, the complete pin list given the profiles pinned so far (`ctx.profiles`): the named actors; for a claim, then the guards
    (the operators, in the profiles in `ctx`, of the agents whose guard must approve it, P-15) and the E3 candidates in order up to
    and including the first that is usable by the profiles in `ctx` (every candidate before it, unknown, revoked or guarded, included). The
    sequencer calls it again with what it fetched until it names nothing new: at most three calls (P-01)."""
    out = named_actors(state, entry)
    eff = state["effects"].get(entry["body"]["proposal"]) if entry["kind"] == "effect.claim" and state else None
    if eff:
        out.extend(g for g in guards_of(state, ctx, eff) if g)
        rule, got = rule_for(state, eff), 0
        for a in approval_candidates(state, eff, ctx["time"]):
            out.append(a["author"])
            if usable(state, ctx, a):
                got += 1
                if got >= needs(eff, rule): break
    return list(dict.fromkeys(out))


# ── budgets (P-05, P-06): one budget per space, one unit ──
def space_unit(state):
    b = state["policy"]["budget"]
    return b["unit"] if b else None

def task_source(state, parent_id):
    """Where a new task's budget is reserved from: its parent if the parent has a budget, else the space."""
    p = state["tasks"].get(parent_id) if parent_id else None
    return ("task", parent_id) if p and p.get("left") else ("space", None)

def effect_source(state, eff):
    """Where an effect's cost is charged: its task if that task has a budget, else the space."""
    t = state["tasks"].get(eff.get("task")) if eff.get("task") else None
    return ("task", eff["task"]) if t and t.get("left") else ("space", None)

def remaining(state, src):
    return state["tasks"][src[1]]["left"]["amount"] if src[0] == "task" else state["budgetLeft"]["amount"]

def has_reservations(state):
    if any(t["open"] and t.get("left") for t in state["tasks"].values()): return True
    for e in state["effects"].values():
        c = latest_claim(e)
        if c and c.get("reserved") and not c.get("settled"): return True
    return False

def rebudget(old_budget, old_left, new_budget):
    """Remaining budget after a policy change (P-06): same unit → new amount − committed (reserved or spent so far).
    The result may be negative when a budget is cut below what is already committed: nothing new can be reserved
    until refunds bring it back above zero. A unit change (only allowed with nothing reserved) starts fresh."""
    if new_budget is None: return None
    if old_budget and old_left and old_budget["unit"] == new_budget["unit"]:
        committed = old_budget["amount"] - old_left["amount"]
        return {"unit": new_budget["unit"], "amount": new_budget["amount"] - committed}
    return dict(new_budget)

def budget_change_ok(state, new_budget):
    old = state["policy"]["budget"]
    same = (old is None and new_budget is None) or (old is not None and new_budget is not None and old["unit"] == new_budget["unit"])
    return same or not has_reservations(state)

# ───────────────────────── decide ─────────────────────────
def decide(state, entry, ctx) -> dict:
    err = validate(entry)
    if err: return invalid(err)
    kind, author = entry["kind"], entry["author"]
    for actor in named_actors(state, entry):
        if actor not in ctx["profiles"]: return invalid(f"no pinned profile for {actor}")
    if key_status(ctx, author, entry["keyId"]) != "valid": return deny("author key not valid")
    pres = check_presence(entry, ctx)
    if pres: return pres

    if state is None:
        return _decide_create(entry, ctx)
    if kind == "space.create": return invalid("space.create only at seq 1")
    if entry["seen"] > state["head"]: return invalid("seen beyond head")
    for r in entry["refs"]:
        if r not in state["entries"]: return invalid("ref not in space")          # R-05
    if server_of(author) in state["policy"]["servers"]["deny"] and kind not in ("effect.outcome", "effect.resolve"):
        return deny("server denied")
    if state["space"].startswith("profile:"): return _decide_profile(state, entry, ctx)

    role = role_of(state, author)
    if guard_status(state, ctx, author)["guarded"] and governs_others(state, ctx, entry):
        return deny("a guarded author may not approve, govern or steer others")                  # P-15, the Limits (Z1)
    if is_extension(kind):
        need = state["policy"]["extensionsMinRole"]
        return ALLOW if role in READ_ROLES[:READ_ROLES.index(need) + 1] else deny(f"extensions need role {need} or higher")
    fn = {"member.set": _member_set, "policy.set": _policy_set, "message": _message, "task": _task,
          "task.update": _task_update, "task.cancel": _task_cancel, "effect.propose": _propose,
          "effect.approve": _approve, "effect.claim": _claim, "effect.cancel": _cancel,
          "effect.outcome": _outcome, "effect.resolve": _resolve, "checkpoint": _checkpoint,
          "redact": _redact, "space.move": _move,
          "session.open": _session_open, "session.close": _session_close, "session.input": _session_input,
          "agent.unguard": _agent_unguard}.get(kind)
    if fn is None: return deny(f"{kind} not allowed here")
    return fn(state, entry, ctx, role)

def _decide_create(entry, ctx):
    if entry["kind"] != "space.create": return invalid("first entry must be space.create")
    b, author, space = entry["body"], entry["author"], entry["space"]
    if space.startswith("profile:"):
        actor = space[len("profile:"):]
        if author != "@:" + server_of(actor): return deny("a profile space is created by its server")
        if "profile" not in b: return invalid("profile space needs profile")
        if b["profile"]["actorKind"] != "human" and "operator" not in b["profile"]: return invalid("a non-human profile names its operator")
        if b["profile"].get("operator") == actor: return invalid("an actor can't be its own operator")
        return ALLOW
    if "profile" in b: return invalid("profile only in profile spaces")
    if server_of(space) in b["policy"]["servers"]["deny"]: return invalid("a space can't deny its own home")
    if not is_human(ctx, author): return deny("owners are human: only a human creates a space (P-03)")
    return ALLOW

def _decide_profile(state, entry, ctx):
    kind, author, b = entry["kind"], entry["author"], entry["body"]
    actor = state["space"][len("profile:"):]
    server = "@:" + server_of(actor)
    keys = state["profile"]["keys"]
    if kind in ("key.add", "key.revoke"):
        if author not in (actor, server): return deny("only the actor or its server manages keys")
        if kind == "key.add" and b["keyId"] in keys: return invalid("keyIds are single-use")
        if kind == "key.add" and "alg" in b and state["profile"]["actorKind"] != "human": return invalid("only a human holds a passkey")
        if kind == "key.revoke" and keys.get(b["keyId"], {}).get("status") != "valid": return invalid("no such valid key")
        return ALLOW
    if kind == "member.set":
        op = state["profile"].get("operator")
        if op and author == op and b == {"actor": op, "role": "owner"}:
            if ctx["profiles"][op]["actorKind"] != "human": return deny("an operator must be a human actor")
            return ALLOW
        if op and author in (op, server) and b == {"actor": op, "role": "none"}:
            return ALLOW                                                          # operator withdraws (or server revokes)
        return deny("only operator confirmation or withdrawal allowed")
    return deny(f"{kind} not allowed in a profile space")

def _member_set(state, entry, ctx, role):
    author, tgt, new = entry["author"], entry["body"]["actor"], entry["body"]["role"]
    cur = role_of(state, tgt)
    pol = state["policy"]
    owners = [a for a, r in state["roles"].items() if r == "owner"]
    if cur == "owner" and new != "owner" and len(owners) == 1: return deny("would leave zero owners")
    if new in READ_ROLES and server_of(tgt) in pol["servers"]["deny"]: return deny("target server denied")
    if new == "owner" and ctx["profiles"][tgt]["actorKind"] != "human": return deny("owners must be human")
    if new in READ_ROLES and cur not in READ_ROLES:
        prof = ctx["profiles"][tgt]
        if prof["actorKind"] != "human":
            if pol["allowAgents"] == "none": return deny("agents not allowed")
            if pol["allowAgents"] == "with-operator" and not prof.get("operatorConfirmed"): return deny("agent needs confirmed operator")
    if role == "owner": return ALLOW
    if author == tgt and new == "none" and cur not in (None, "banned"): return ALLOW                        # self-leave
    if author == tgt and new == "member" and cur is None and pol["join"] == "open": return ALLOW           # open join
    if role == "member" and pol["membersMayInvite"] and cur is None and new in ("guest", "member"): return ALLOW  # invite
    return deny("member.set not permitted")

def _policy_set(state, entry, ctx, role):
    if role != "owner": return deny("owners only")
    deny_list = entry["body"]["policy"]["servers"]["deny"]
    if state["home"] in deny_list: return deny("can't deny the home's own server")
    if all(server_of(a) in deny_list for a, r in state["roles"].items() if r == "owner"): return deny("can't deny every owner's server")
    if not budget_change_ok(state, entry["body"]["policy"]["budget"]): return deny("budget unit can't change while reservations exist")
    return ALLOW

def _message(state, entry, ctx, role):
    return ALLOW if role in READ_ROLES else deny("not a member")

def _task(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    if role not in READ_ROLES: return deny("author holds no role")
    for a in b["to"]:
        if role_of(state, a) not in READ_ROLES: return deny("assignee holds no role")
    parent = state["tasks"].get(b["parent"]) if "parent" in b else None
    if "parent" in b:
        if not parent: return invalid("no such parent task")
        if not parent["open"]: return deny("parent task closed")
        if author not in parent["to"]: return deny("only an assignee may delegate")
        if parent["depth"] + 1 > state["policy"]["maxDelegationDepth"]: return deny("delegation too deep")
        if parent.get("left") and "budget" not in b: return deny("child of a budgeted task needs a budget")
    elif role not in ("owner", "member"):
        return deny("not allowed to create tasks")
    if "budget" in b and not _accountable(state, ctx, author):
        return deny("an agent without a confirmed operator can't draw budget")
    if "budget" in b and ctx["profiles"][author]["actorKind"] != "human":
        if b.get("parent") not in _budgeted_tasks_of(state, author): return deny("agents draw budget only beneath a budgeted task assigned to them")
    if "budget" in b:
        unit = space_unit(state)
        if unit is None: return deny("no space budget")
        if b["budget"]["unit"] != unit: return deny("budget unit must be the space's unit")
        if b["budget"]["amount"] > remaining(state, task_source(state, b.get("parent"))): return deny("budget exceeds what is left")
    if len(task_guarded_for(state, ctx, author, b.get("parent"))) > MAX_GUARDED_FOR - 2: return deny("too many guarded tasks; close some")   # P-15, X6
    return ALLOW

def _task_update(state, entry, ctx, role):
    t = state["tasks"].get(entry["body"]["task"])
    if not t: return invalid("no such task")
    final = entry["body"]["state"] in TASK_FINAL
    if not t["open"] and not final: return deny("task closed")          # Z2: a final update still ends carries on a closed task
    if role not in READ_ROLES: return deny("author holds no role")
    if role == "owner" and final and entry["author"] not in t["to"]: return ALLOW         # owner force-close (P-05)
    if entry["author"] in t["to"]:
        if final and any(e.get("task") == entry["body"]["task"] and e["phase"] in ("claimed", "unknown") for e in state["effects"].values()):
            return deny("task has effects still running or of unknown outcome")
        return ALLOW
    return deny("only assignees update")

def _task_cancel(state, entry, ctx, role):
    t = state["tasks"].get(entry["body"]["task"])
    if not t: return invalid("no such task")
    if not t["open"]: return deny("task closed")
    if role not in READ_ROLES: return deny("author holds no role")
    if entry["author"] != t["author"] and role != "owner": return deny("only asker or owner")
    return ALLOW

def _revert_task(state, ctx, author, b):
    """P-06 (round 33): a non-human's proposal of a revert in a budgeted space may name exactly the task its reverted `vcs.land` named,
    if that task is open and budgeted. Then neither the assignee check nor the agent's own-task check applies to it."""
    if not space_unit(state) or ctx["profiles"][author]["actorKind"] == "human": return False
    if b.get("action") != "vcs.land" or "task" not in b or "revertOf" not in b.get("change", {}): return False
    target = state["effects"].get(b["change"]["revertOf"])
    if target is None or target["action"] != "vcs.land" or target["phase"] != "succeeded": return False
    t = state["tasks"].get(b["task"])
    return target.get("task") == b["task"] and bool(t) and t["open"] and bool(t.get("left"))

def _propose(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    if role not in ("owner", "member"): return deny("not allowed to propose")
    revert_task = _revert_task(state, ctx, author, b)
    if "task" in b:
        t = state["tasks"].get(b["task"])
        if not t: return invalid("no such task")
        if not t["open"]: return deny("task not open")
        if author not in t["to"] and role != "owner" and not revert_task: return deny("only an assignee or owner charges a task")
    unit = space_unit(state)
    if unit and ("cost" not in b or b["cost"]["unit"] != unit): return deny("budgeted space: cost in the space's unit required")
    if not _accountable(state, ctx, author): return deny("agent's operator confirmation withdrawn")
    if unit and ctx["profiles"][author]["actorKind"] != "human":
        mine = _budgeted_tasks_of(state, author)
        if b.get("task") not in mine and not revert_task: return deny("agents spend only from a budgeted task assigned to them")
    if over_bound(effect_guarded_for(state, ctx, author, b["executor"], b.get("task")), author, b["executor"]):
        return deny("too many guarded tasks; close some")                       # P-15: the bound is kept, never exceeded
    if "change" in b and b["action"] != "vcs.land": return invalid("a change summary belongs to a vcs.land")   # P-17
    if "revertOf" in b.get("change", {}):                                   # A2: a revert names a vcs.land of this space that has landed
        target = state["effects"].get(b["change"]["revertOf"])
        if target is None or target["action"] != "vcs.land": return invalid("revertOf names no vcs.land of this space")
        if target["phase"] != "succeeded": return deny("revertOf names a vcs.land that has not succeeded")
    return ALLOW

def _budgeted_tasks_of(state, actor):
    return [tid for tid, t in state["tasks"].items() if t["open"] and t.get("left") and actor in t["to"]]

def _accountable(state, ctx, actor):
    """P-03: under allowAgents "with-operator", a non-human actor needs a confirmed operator at every propose/claim/budget draw."""
    p = ctx["profiles"][actor]
    if p["actorKind"] == "human": return True
    if state["policy"]["allowAgents"] == "none": return False
    return state["policy"]["allowAgents"] != "with-operator" or bool(p.get("operatorConfirmed"))

def _approve(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    eff = state["effects"].get(b["proposal"])
    if not eff: return invalid("no such proposal")
    if b["planDigest"] != eff["planDigest"]: return invalid("planDigest mismatch")
    if eff["phase"] not in ("open", "claimed"): return deny(f"cannot approve in {eff['phase']}")
    rule = rule_for(state, eff)
    if b.get("expiresAt") and ts(b["expiresAt"]) <= ts(ctx["time"]): return deny("approval already expired")
    guards = guards_of(state, ctx, eff)
    if not (author in guards and role in READ_ROLES):                    # a guard approves as a guard (P-15): no rule, no cap
        if proposer_suffices(rule): return deny("the rule asks no approval: the proposer suffices")
        if not rule or not counts(state, eff, rule, author, ctx["profiles"][author]["actorKind"], b.get("evidence")): return deny("not an approver for this action")
        if (state["policy"]["separateApprover"] and author == eff["proposer"]
                and not self_revert_approval(eff, rule, author, ctx["profiles"][author]["actorKind"])): return deny("separate approver required")
        if sum(1 for a in approval_candidates(state, eff, ctx["time"])
               if a["author"] != author and a["author"] not in guards) >= MAX_OPEN_APPROVALS:
            return deny("too many open approvals")       # only E3 candidates count; a new one supersedes the author's own; the guards' never count (P-08)
    return ALLOW

def open_approvals(eff, time):
    """P-08: unconsumed approvals that haven't expired at `time` (the fold drops the expired ones on every touch)."""
    return [a for a in eff["approvals"] if not a.get("consumedBy") and not (a.get("expiresAt") and ts(a["expiresAt"]) <= ts(time))]

def reopen(eff):
    """The phase after an attempt ends without success: `cancelled` if asked, else `open` (E3 at claim decides whether it can proceed)."""
    return "cancelled" if eff["cancelRequested"] else "open"

def pick_approval(state, eff, ctx):
    """E3: the first usable candidates (a valid key, an author not guarded now), as many as the rule needs (one, two at tier 3). A candidate
    reached with no pinned profile → invalid; fewer usable candidates than needed → none."""
    picked, rule = [], rule_for(state, eff)
    for a in approval_candidates(state, eff, ctx["time"]):
        if key_status(ctx, a["author"], a["keyId"]) is None: return "unpinned", picked
        if usable(state, ctx, a):
            picked.append(a)
            if len(picked) >= needs(eff, rule): return "ok", picked
    return "none", picked

def _claim(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    eff = state["effects"].get(b["proposal"])
    if not eff: return invalid("no such proposal")
    if author != eff["executor"] or b["instance"] != entry["keyId"]: return deny("E1 not the named executor instance")
    if role not in ("owner", "member"): return deny("E1 executor no longer a member")
    if not _accountable(state, ctx, author): return deny("E1 executor's operator confirmation withdrawn")
    if eff.get("expiresAt") and ts(eff["expiresAt"]) <= ts(ctx["time"]): return deny("E5 proposal expired")
    if role_of(state, eff["proposer"]) not in ("owner", "member") or key_status(ctx, eff["proposer"], eff["proposerKey"]) != "valid":
        return deny("E2 proposer no longer authorized")
    if not _accountable(state, ctx, eff["proposer"]): return deny("E2 proposer's operator confirmation withdrawn")
    if b["window"] != state["policy"]["launchWindow"]: return deny("E5 claim's window is not the space's launchWindow")
    if asks_approval(state, eff):
        res, _ = pick_approval(state, eff, ctx)
        if res == "unpinned": return invalid("approver profile not pinned")
        if res == "none": return deny("E3 no usable approval")
    if unbounded_guards(state, ctx, eff): return deny("E3 the proposer or executor took on guarding the proposal never counted: propose again")   # Z1
    for g in guards_of(state, ctx, eff):
        if g is None: return deny("E3 a guarded agent has no confirmed operator")
        res, _ = guard_approval(state, eff, g, ctx)
        if res == "unpinned": return invalid("guard profile not pinned")
        if res == "none": return deny("E3 a guard hasn't approved")
    if eff["cancelRequested"]: return deny("E4 cancel requested")
    if eff["phase"] != "open": return deny(f"E5 phase {eff['phase']}")
    if eff.get("task") and not state["tasks"][eff["task"]]["open"]: return deny("E5 the effect's task is closed")
    if b["attempt"] != len(eff["claims"]) + 1: return deny("E5 attempt number")
    if len(eff["claims"]) >= MAX_ATTEMPTS: return deny("E5 attempt limit: propose again")
    unit = space_unit(state)
    if unit:
        if not eff.get("cost") or eff["cost"]["unit"] != unit: return deny("E6 uncosted effect in budgeted space")
        if remaining(state, effect_source(state, eff)) < eff["cost"]["amount"]: return deny("E6 budget")
        if effect_source(state, eff)[0] == "space" and not is_human(ctx, eff["proposer"]):
            return deny("E6 agents spend only from a budgeted task assigned to them")
    return ALLOW

def _cancel(state, entry, ctx, role):
    eff = state["effects"].get(entry["body"]["proposal"])
    if not eff: return invalid("no such proposal")
    a = entry["author"]
    if role not in READ_ROLES: return deny("author holds no role")
    approved = not guard_status(state, ctx, a)["guarded"] and any(          # a guarded author's approval grants no cancel right (P-04, Z1)
        x["author"] == a for x in eff["approvals"] if x.get("consumedBy") or x in open_approvals(eff, ctx["time"]))
    refusal = a == eff["executor"] and eff["phase"] == "open"              # round 33: the executor may refuse an effect no attempt is running on
    if not (a == eff["proposer"] or role == "owner" or a in guards_of(state, ctx, eff) or approved or refusal):
        return deny("not proposer/approver/owner")
    if eff["phase"] in FINAL: return deny("already final")
    if eff["phase"] in ("claimed", "unknown") and eff["cancelRequested"]: return deny("already requested")
    return ALLOW

VALID_PAIRS = {("succeeded", "yes"), ("failed", "yes"), ("failed", "no"), ("cancelled", "yes"), ("cancelled", "no"),
               ("unknown", "yes"), ("unknown", "unknown")}

def _cost_ok(state, cost, reserved):
    """P-06: a reported cost must fit the claim's reservation; with no reservation it is allowed only when the space
    has no budget (then it is informational)."""
    if reserved:
        return cost["unit"] == reserved["unit"] and cost["amount"] <= reserved["amount"]
    return space_unit(state) is None

def _outcome(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    pid, eff, c = find_claim(state, b["claim"])
    if not c: return invalid("no such claim")
    if c is not latest_claim(eff) or eff["phase"] != "claimed": return deny("claim not open")
    if (b["result"], b["started"]) not in VALID_PAIRS: return invalid("inconsistent result/started")
    if "cost" in b:
        if b["started"] != "yes": return invalid("cost only with started:yes")
        if not _cost_ok(state, b["cost"], c.get("reserved")): return invalid("cost not covered by the reservation")
    if author == eff["executor"] and entry["keyId"] == c["instance"]: return ALLOW
    if role == "owner" and b["result"] == "unknown" and b["started"] == "unknown" and "cost" not in b:
        if ts(ctx["time"]) >= ts(c["time"]) + abandon_after(c["window"]): return ALLOW
        return deny("abandon before the launch window closed")
    return deny("only the claiming instance reports")

def _resolve(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    eff = state["effects"].get(b["proposal"])
    if not eff: return invalid("no such proposal")
    if eff["phase"] != "unknown": return deny("nothing to resolve")
    if author != eff["executor"] and role != "owner": return deny("executor or owner only")
    if "cost" in b:
        if b["result"] == "failed": return invalid("no cost on failed")
        c = latest_claim(eff)
        if not _cost_ok(state, b["cost"], c.get("reserved") if c else None): return invalid("cost not covered by the reservation")
    return ALLOW

def _checkpoint(state, entry, ctx, role):
    if role not in ("owner", "member"): return deny("not allowed")
    return ALLOW if entry["body"]["through"] <= state["head"] else invalid("through beyond head")

def _redact(state, entry, ctx, role):
    tid = entry["body"]["target"]
    t = state["entries"].get(tid)
    if not t: return invalid("no such entry")
    if t["kind"] == "redact": return deny("cannot redact a redact")
    if t["kind"] == "effect.propose" and state["effects"][tid]["phase"] not in FINAL:
        return deny("the plan of an unfinished effect can't be redacted; cancel it first")
    return ALLOW if (entry["author"] == t["author"] or role == "owner") else deny("author or owner only")

def is_human(ctx, actor):
    return ctx["profiles"].get(actor, {}).get("actorKind") == "human"

def governs_others(state, ctx, entry) -> bool:
    """P-15, the Limits: what a guarded author (`guards` not empty) may not do: approve (unless it is one of the effect's guards, Z3:
    approving is the guard's role), govern (`member.set` other than leaving, `policy.set`, `space.move`, a final update of a task it
    isn't assigned, a `task.cancel` of another's task) or steer others (`session.input` into another's session). A task, session or
    proposal that isn't there is left to the kind's own checks, except an approve, which is denied here as before."""
    k, b, author = entry["kind"], entry["body"], entry["author"]
    if k == "member.set": return b != {"actor": author, "role": "none"}                    # leaving is not governing
    if k in ("policy.set", "space.move"): return True
    if k == "effect.approve":
        eff = state["effects"].get(b["proposal"])
        return not eff or author not in guards_of(state, ctx, eff)
    if k == "session.input": return b["session"] in state["sessions"] and state["sessions"][b["session"]]["actor"] != author
    t = state["tasks"].get(b.get("task")) if k in ("task.update", "task.cancel") else None
    if k == "task.update": return bool(t) and b["state"] in TASK_FINAL and author not in t["to"]      # a force-close (Z1, Y3)
    if k == "task.cancel": return bool(t) and t["author"] != author
    return False

def guard_status(state, ctx, x) -> dict:
    """P-15, the one guard function: `{guard?, guarded, forced, guards}` for `x` at this entry. `state` needs only `policy`, `guarded`
    and the tasks whose `accepted` lists `x` (han.ts GuardInput), so a `state {agent}` reply serves as is (R-24). `guard` is the
    `operator` in the profile pinned for this entry, if it is confirmed and `x` is not human. `forced`: owners' `forceGuarded` is on
    and `x` is not human. `guards` (round 32, Z1): the agents whose guard `x` answers to, `x` itself if it chose guarding (sticky)
    or is forced, then `carried(x)`, each once; each stands for its guard. `guarded`: `guards` is not empty."""
    p = ctx["profiles"].get(x)
    agent = bool(p) and p["actorKind"] != "human"
    forced = agent and bool(state["policy"]["sessions"].get("forceGuarded"))
    own = [x] if forced or x in state["guarded"] else []
    gs = own + [a for a in carried(state, x) if a not in own]
    out = {"guarded": bool(gs), "forced": forced, "guards": gs}
    if agent and p.get("operatorConfirmed") and p.get("operator"): out["guard"] = p["operator"]
    return out

def guards(state, ctx, x) -> list:
    """P-15, Z1: guards(x), the agents whose guard x answers to (guard_status)."""
    return guard_status(state, ctx, x)["guards"]

def carried(state, x) -> list:
    """P-15: the guarded agents whose guarding `x` carries: the union of the `guardedFor` of the tasks whose `accepted` lists `x`, in the
    order the tasks were created. An assignee joins `accepted` with `task.update` `accepted` (an author assigning itself, at creation)
    and leaves it with its own final update, or when it leaves the space; a final update by an owner who isn't an assignee (a
    force-close, on a closed task too) empties it (round 32, Z2). Nothing else ends a carry: not a cancel, nor another's close."""
    out = []
    for t in sorted((t for t in state["tasks"].values() if x in t["accepted"]), key=lambda t: t["seq"]):
        out += [a for a in t["guardedFor"] if a not in out]
    return out

def task_guarded_for(state, ctx, author, parent_id) -> list:
    """P-15, a task's `guardedFor` at its creation: the parent's list, then guards(author); each agent once (Z1)."""
    out = list(state["tasks"][parent_id]["guardedFor"]) if parent_id else []
    return out + [a for a in guards(state, ctx, author) if a not in out]

def effect_guarded_for(state, ctx, proposer, executor, task_id) -> list:
    """P-15, an effect's `guardedFor` at its proposal: the named task's list, then guards(proposer), then guards(executor); each
    agent once (Z1)."""
    out = list(state["tasks"][task_id]["guardedFor"]) if task_id else []
    for x in (proposer, executor):
        out += [a for a in guards(state, ctx, x) if a not in out]
    return out

def over_bound(recorded, *actors) -> bool:
    """P-15: the proposal bound, counting the proposer and the executor whether guarded or not (round 30, V2)."""
    return len(dict.fromkeys(list(recorded) + list(actors))) > MAX_GUARDED_FOR

def claim_guards(state, ctx, eff) -> list:
    """P-15, E3 (Z1): guards(proposer) then guards(executor) as they stand at this entry."""
    return list(dict.fromkeys(guards(state, ctx, eff["proposer"]) + guards(state, ctx, eff["executor"])))

def unbounded_guards(state, ctx, eff) -> list:
    """E3 (Z1): the agents of claim_guards that the proposal never bounded: neither in `guardedFor` nor the proposer or executor.
    A claim needing one is denied (propose again), so every guard a claim needs is the guard of an agent the proposal counted."""
    return [a for a in claim_guards(state, ctx, eff) if a not in eff["guardedFor"] and a not in (eff["proposer"], eff["executor"])]

def guards_of(state, ctx, eff):
    """P-15: whose own approval a claim of `eff` needs besides any rule: the guard (pinned operator) of each agent in its `guardedFor`,
    then of each agent of guards(proposer) and guards(executor) now (Z1) that the proposal counted, each guard once. `None` stands for
    such an agent with no confirmed operator in the pinned profile (or none pinned yet): nobody can approve for it."""
    need = list(eff["guardedFor"]) + [a for a in claim_guards(state, ctx, eff) if a in (eff["proposer"], eff["executor"]) and a not in eff["guardedFor"]]
    return list(dict.fromkeys(guard_status(state, ctx, a).get("guard") for a in need))

def guard_approval(state, eff, g, ctx):
    """E3 for a guard: an unconsumed, unexpired approval by `g` itself, while `g` holds a role, signed with a
    valid key. Nobody stands in for a guard. No pinned profile → unpinned (invalid claim)."""
    if role_of(state, g) not in READ_ROLES: return "none", None
    for a in eff["approvals"]:
        if a["author"] != g or a.get("consumedBy"): continue
        if a.get("expiresAt") and ts(a["expiresAt"]) <= ts(ctx["time"]): continue
        st = key_status(ctx, a["author"], a["keyId"])
        if st is None: return "unpinned", a
        if st == "valid" and presence_holds(ctx, a): return "ok", a
    return "none", None

def live(state, sess):
    """Live: open (closed sessions are not in the state) and its actor holds a role."""
    return bool(sess) and role_of(state, sess["actor"]) in READ_ROLES

def session_access(state, actor, session_id) -> dict:
    """P-15: what `actor` may do with a live session: watch its output, read its full context, steer it.
    The session's own actor has all three. A level of "nobody" grants nothing to anyone else."""
    s = state["sessions"].get(session_id)
    if not live(state, s): return {"watch": False, "read": False, "steer": False}
    if actor == s["actor"]:
        return {"watch": True, "read": True, "steer": True}
    role = state["roles"].get(actor)
    out = {}
    for right in ("watch", "read", "steer"):
        need = state["policy"]["sessions"][right]
        out[right] = need != "nobody" and role in READ_ROLES and READ_ROLES.index(role) <= READ_ROLES.index(need)   # owner < member < guest
    return out

def _session_open(state, entry, ctx, role):
    b, author = entry["body"], entry["author"]
    if role not in READ_ROLES: return deny("author holds no role")
    if not _accountable(state, ctx, author): return deny("agent's operator confirmation withdrawn")
    if b["steerMode"] not in state["policy"]["sessions"]["modes"]: return deny("steer mode not allowed in this space")
    if b["steerMode"] == "guarded" and not is_human(ctx, author):
        if role_of(state, guard_status(state, ctx, author).get("guard")) not in READ_ROLES:
            return deny("a guarded agent session needs a confirmed operator who holds a role here")
    t = b.get("task")
    if t is not None:
        task = state["tasks"].get(t)
        if not task: return invalid("no such task")
        if not task["open"]: return deny("task closed")
        if author not in task["to"] and role != "owner": return deny("only an assignee or owner works a task")
    if sum(1 for x in state["sessions"].values() if x["actor"] == entry["author"]) >= MAX_OPEN_SESSIONS:
        return deny("too many open sessions for this actor")
    return ALLOW

def _session_close(state, entry, ctx, role):
    sess = state["sessions"].get(entry["body"]["session"])
    if not sess: return invalid("no such session")
    if entry["author"] != sess["actor"] and role != "owner": return deny("only the session's actor or an owner closes it")
    return ALLOW

def _session_input(state, entry, ctx, role):
    sess = state["sessions"].get(entry["body"]["session"])
    if not sess: return invalid("no such session")
    if not live(state, sess): return deny("session not live")
    if not _accountable(state, ctx, entry["author"]): return deny("agent's operator confirmation withdrawn")
    if not session_access(state, entry["author"], entry["body"]["session"])["steer"]: return deny("no steer right on this session")
    return ALLOW

def _agent_unguard(state, entry, ctx, role):
    x = entry["body"]["agent"]
    if x not in state["guarded"] or guard_status(state, ctx, x).get("guard") != entry["author"]:
        return deny("only the guard of an agent that chose guarding unguards it")
    return ALLOW if role in READ_ROLES else deny("guard holds no role")

def _move(state, entry, ctx, role):
    if role != "owner": return deny("owners only")
    if any(e["phase"] == "claimed" for e in state["effects"].values()): return deny("cannot move while an effect is claimed")
    return ALLOW

# ───────────────────────── fold ─────────────────────────
def fold(state, record, ctx) -> dict:
    e, rc = record["entry"], record["receipt"]
    kind, author, b = e["kind"], e["author"], e["body"]
    eid = e.get("id") or entry_id(e)
    if state is None:
        return _fold_create(e, rc, ctx, eid)
    s = pickle.loads(pickle.dumps(state, pickle.HIGHEST_PROTOCOL))           # a deep copy: fold never changes its input
    s["head"] = rc["seq"]
    s["entries"][eid] = {"author": author, "kind": kind}
    seq = rc["seq"]
    profile_space = s["space"].startswith("profile:")

    if kind == "member.set" and not profile_space:
        tgt, new = b["actor"], b["role"]
        hist = s["roleHistory"].setdefault(tgt, [])
        before = s["roles"].get(tgt) in READ_ROLES
        if new == "none": s["roles"].pop(tgt, None)
        else: s["roles"][tgt] = new
        if new not in READ_ROLES:
            drop_open_approvals(s, tgt)                                          # P-08: they could never count again
            for t in s["tasks"].values():                                        # Z2: an actor that leaves carries nothing
                if tgt in t["accepted"]: t["accepted"] = [a for a in t["accepted"] if a != tgt]
        now = new in READ_ROLES
        if now and not before:
            hist.append({"from": seq})
            del hist[:-ROLE_INTERVALS]
        if before and not now and hist: hist[-1]["to"] = seq
    elif kind == "member.set":
        s["profile"]["operatorConfirmed"] = b["role"] == "owner"
    elif kind == "key.add":
        s["profile"]["keys"][b["keyId"]] = {"publicKey": b["publicKey"], "status": "valid"}
        for f in ("alg", "credentialId", "rpId"):                               # P-18: a passkey's
            if f in b: s["profile"]["keys"][b["keyId"]][f] = b[f]
    elif kind == "key.revoke":
        s["profile"]["keys"][b["keyId"]]["status"] = "revoked"
    elif kind == "policy.set":
        s["budgetLeft"] = rebudget(s["policy"]["budget"], s["budgetLeft"], b["policy"]["budget"])
        s["policy"] = b["policy"]
        for eff in s["effects"].values():                                        # P-08: forcing on drops the open approvals of the authors
            eff["approvals"] = [a for a in eff["approvals"] if a.get("consumedBy") or not approval_dead(s, a)]   # it guards; a deny, those of the servers it denies (X7)
    elif kind == "task":
        parent = s["tasks"].get(b.get("parent")) if b.get("parent") else None
        t = {"author": author, "to": b["to"], "open": True, "state": "pending", "cancelRequested": False, "depth": parent["depth"] + 1 if parent else 0,
             "seq": rc["seq"], "accepted": [author] if author in b["to"] else []}       # P-15: an author assigning itself accepts at once
        if parent: t["parent"] = b["parent"]
        t["guardedFor"] = task_guarded_for(s, ctx, author, b.get("parent"))                     # P-15: fixed now, never shrinks
        if "budget" in b:
            _debit(s, task_source(s, b.get("parent")), b["budget"]["amount"])
            t["budget"] = dict(b["budget"]); t["left"] = dict(b["budget"])
        s["tasks"][eid] = t
    elif kind == "task.update":
        t = s["tasks"][b["task"]]
        was_open = t["open"]
        if was_open: t["state"] = b["state"]                                     # a closed task only loses acceptances (Z2)
        if b["state"] == "accepted" and author not in t["accepted"]:
            t["accepted"].append(author)                                         # P-15, X4: only an explicit accept accepts
        if b["state"] in TASK_FINAL:                                             # Z2: an assignee's own final update ends what it carries;
            t["accepted"] = [a for a in t["accepted"] if a != author] if author in t["to"] else []   # an owner's force-close, all
        if b["state"] in TASK_FINAL and was_open:
            t["open"] = False
            if t.get("left"):
                amount = t["left"]["amount"]
                t["left"] = {"unit": t["left"]["unit"], "amount": 0}
                _credit(s, t.get("parent"), amount)
    elif kind == "task.cancel":
        s["tasks"][b["task"]]["cancelRequested"] = True
    elif kind == "effect.propose":
        eff = {"proposer": author, "proposerKey": e["keyId"], "executor": b["executor"], "action": b["action"],
               "planDigest": b["planDigest"], "repeatable": b["repeatable"], "cancelRequested": False,
               "approvals": [], "claims": [], "seq": rc["seq"], "phase": "open"}
        if "cost" in b: eff["cost"] = dict(b["cost"])
        if "task" in b: eff["task"] = b["task"]
        if "expiresAt" in b: eff["expiresAt"] = b["expiresAt"]
        eff["guardedFor"] = effect_guarded_for(s, ctx, author, b["executor"], b.get("task"))      # P-15: fixed now, never shrinks
        gate = gate_of(s["policy"], b, s["effects"], ctx, author)                                              # P-17: fixed now, from the policy in force
        if gate is not None: eff["gate"] = gate
        s["effects"][eid] = eff
    elif kind == "effect.approve":
        eff = s["effects"][b["proposal"]]
        guards = guards_of(s, ctx, eff)
        keep = approval_candidates(s, eff, ctx["time"]) + [x for x in eff["approvals"] if x["author"] in guards]
        eff["approvals"] = [old for old in eff["approvals"]       # a new approval supersedes (and drops) the author's open ones, and
                            if old.get("consumedBy") or (old["author"] != author and old in keep)]   # the open ones that don't count (P-08)
        a = {"id": eid, "author": author, "keyId": e["keyId"], "actorKind": ctx["profiles"][author]["actorKind"]}
        if "expiresAt" in b: a["expiresAt"] = b["expiresAt"]
        if "evidence" in b: a["evidence"] = dict(b["evidence"])
        if "presence" in b: a["presence"] = b["presence"]["keyId"]              # P-18: the passkey, re-checked at the claim (E3)
        eff["approvals"].append(a)
    elif kind == "effect.claim":
        eff = s["effects"][b["proposal"]]
        c = {"id": eid, "attempt": b["attempt"], "instance": b["instance"], "time": rc["time"], "window": b["window"], "settled": False}
        chosen = []
        if asks_approval(s, eff):
            _, picked = pick_approval(s, eff, ctx)
            chosen.extend(picked); c["approval"] = picked[0]["id"]
            if len(picked) > 1: c["coApprovals"] = [x["id"] for x in picked[1:]]
        for g in guards_of(s, ctx, eff):
            a = next((x for x in chosen if x["author"] == g), None) or guard_approval(s, eff, g, ctx)[1]
            if a is None: continue                           # unreachable when decide allowed the claim
            if a not in chosen: chosen.append(a)
            c.setdefault("guardApprovals", []).append(a["id"])
        for a in chosen: a["consumedBy"] = eid
        if space_unit(s):
            src = effect_source(s, eff)
            _debit(s, src, eff["cost"]["amount"])
            c["reserved"] = dict(eff["cost"]); c["source"] = list(src)
        eff["claims"].append(c); eff["phase"] = "claimed"
    elif kind == "effect.cancel":
        eff = s["effects"][b["proposal"]]
        if eff["phase"] == "open":
            eff["phase"] = "cancelled"
        eff["cancelRequested"] = True
    elif kind == "effect.outcome":
        pid, eff, c = find_claim(s, b["claim"])
        c["outcome"], c["started"] = b["result"], b["started"]
        if b["started"] == "no":
            _settle(s, c, 0)
            back = set(c.get("guardApprovals", [])) | set(c.get("coApprovals", [])) | ({c["approval"]} if c.get("approval") else set())
            gone = []
            for a in eff["approvals"]:
                if a["id"] in back:
                    a.pop("consumedBy", None)
                    if any(n["author"] == a["author"] and not n.get("consumedBy") and n is not a and n not in gone
                           and eff["approvals"].index(n) > eff["approvals"].index(a) for n in eff["approvals"]):
                        gone.append(a)                         # superseded while it was consumed
                    elif role_of(s, a["author"]) not in READ_ROLES or approval_dead(s, a):
                        gone.append(a)                         # its author lost its role, became guarded or was denied meanwhile (P-08)
            eff["approvals"] = [a for a in eff["approvals"] if a not in gone]
            eff["phase"] = reopen(eff)
        elif b["result"] == "unknown":
            if eff["repeatable"] and not eff["cancelRequested"] and author == eff["executor"] and e["keyId"] == c["instance"]:
                _settle(s, c, None)                    # charged in full, then retry
                eff["phase"] = reopen(eff)
            else:
                eff["phase"] = "unknown"
        else:
            _settle(s, c, b["cost"]["amount"] if "cost" in b else None)
            if b["result"] == "succeeded": eff["phase"] = "succeeded"
            elif eff["repeatable"] and not eff["cancelRequested"]: eff["phase"] = reopen(eff)
            else: eff["phase"] = "failed"
        prune_approvals(eff)
    elif kind == "effect.resolve":
        eff = s["effects"][b["proposal"]]
        c = latest_claim(eff)
        if b["result"] == "succeeded":
            _settle(s, c, b["cost"]["amount"] if "cost" in b else None)
            eff["phase"] = "succeeded"
        else:
            _settle(s, c, 0)
            eff["approvals"] = [a for a in eff["approvals"] if a.get("consumedBy")]
            eff["phase"] = reopen(eff)
        prune_approvals(eff)
    elif kind == "space.move":
        s["home"] = b["to"]
    elif kind == "session.open":
        s["sessions"][eid] = {"actor": author, "opened": rc["time"], "steers": 0, "steerMode": b["steerMode"]}
        if b["steerMode"] == "guarded" and not is_human(ctx, author):
            s["guarded"][author] = True                                          # sticky: only its guard unguards it
            drop_open_approvals(s, author)                                       # P-08: a guarded author's approval never counts
        if "task" in b: s["sessions"][eid]["task"] = b["task"]
    elif kind == "session.close":
        del s["sessions"][b["session"]]                                          # F3(b): closed sessions leave the state
    elif kind == "session.input":
        sess = s["sessions"][b["session"]]
        sess["steers"] += 1
    elif kind == "agent.unguard":
        s["guarded"].pop(b["agent"], None)                                       # only the guard loosens its agent
    if kind.startswith("effect."):                                               # K4: every entry touching an effect drops its expired approvals
        live_ = open_approvals(eff, ctx["time"])
        eff["approvals"] = [a for a in eff["approvals"] if a.get("consumedBy") or a in live_]
    return s

def approval_dead(s, a) -> bool:
    """P-08: whether an open approval can never count again: its author is guarded now, judged from the state and the `actorKind` the
    approval recorded (it never changes; round 30, V5), or its author's server is denied by the current policy (round 31, X7)."""
    return (a["author"] in s["guarded"] or (bool(s["policy"]["sessions"].get("forceGuarded")) and a["actorKind"] != "human")
            or server_of(a["author"]) in s["policy"]["servers"]["deny"])

def drop_open_approvals(s, actor):
    """P-08: the fold drops `actor`'s unconsumed approvals on every effect when it loses its role or chooses guarding (a consumed one
    stays with its claim; if a not-started outcome returns it, it is dropped then). A `policy.set` that turns forcing on drops the open
    approvals of every non-human author (`approval_dead`)."""
    for eff in s["effects"].values():
        eff["approvals"] = [a for a in eff["approvals"] if a["author"] != actor or a.get("consumedBy")]

def prune_approvals(eff):
    """F3(a): a consumed approval goes once its claim has settled (dropped ones are removed when they are dropped)."""
    done = {c["id"] for c in eff["claims"] if c.get("settled")}
    eff["approvals"] = [a for a in eff["approvals"] if a.get("consumedBy") not in done]

def _debit(s, src, amount):
    if src[0] == "task": s["tasks"][src[1]]["left"]["amount"] -= amount
    else: s["budgetLeft"]["amount"] -= amount

def _settle(s, claim, spent):
    """Settle a claim once (D14: `settled` is on every claim): spent=None → charge the reservation in full; spent=n → refund reserved−n (P-06).
    A claim without a reservation is marked settled and nothing moves."""
    if not claim or claim.get("settled"): return
    claim["settled"] = True
    if not claim.get("reserved"): return
    refund = 0 if spent is None else claim["reserved"]["amount"] - spent
    if refund: _credit(s, claim["source"][1] if claim["source"][0] == "task" else None, refund)

def _credit(s, task_id, amount):
    """Return `amount` to the nearest open budgeted task from task_id upward, else to the space (P-05, P-06)."""
    while task_id:
        t = s["tasks"].get(task_id)
        if t and t["open"] and t.get("left"):
            t["left"]["amount"] += amount; return
        task_id = t.get("parent") if t else None
    if s["budgetLeft"]: s["budgetLeft"]["amount"] += amount

def _fold_create(e, rc, ctx, eid):
    b, author, space = e["body"], e["author"], e["space"]
    base = {"space": space, "head": rc["seq"], "home": server_of(space), "policy": b["policy"], "roles": {}, "roleHistory": {},
            "tasks": {}, "effects": {}, "sessions": {}, "guarded": {}, "budgetLeft": dict(b["policy"]["budget"]) if b["policy"]["budget"] else None,
            "entries": {eid: {"author": author, "kind": "space.create"}}}
    if space.startswith("profile:"):
        actor = space[len("profile:"):]
        p = b["profile"]
        base["roles"] = {actor: "owner", author: "owner"}
        base["profile"] = {"actorKind": p["actorKind"], "operator": p.get("operator"), "operatorConfirmed": False,
                           "keys": {p["key"]["keyId"]: {"publicKey": p["key"]["publicKey"], "status": "valid"}}}
        return base
    base["roles"] = {author: "owner"}                                      # plain or fork (P-13): fresh
    base["roleHistory"] = {author: [{"from": rc["seq"]}]}
    return base

# ───────────────────────── read rights (P-02) ─────────────────────────
def can_read(state, reader, seq) -> bool:
    if state["policy"]["visibility"] == "public" or state["space"].startswith("profile:"): return True
    def held(actor):
        if state["roles"].get(actor) in READ_ROLES: return True
        return any(h["from"] <= seq and ("to" not in h or seq < h["to"]) for h in state["roleHistory"].get(actor, []))
    if reader.startswith("@:"):
        srv = reader[2:]
        if srv == state["home"]: return True                                   # the home always reads its own space
        if srv in state["policy"]["servers"]["deny"]: return False
        return any(server_of(a) == srv and held(a) for a in set(state["roles"]) | set(state["roleHistory"]))
    return held(reader)
