# Regional peer-room briefing probes

`apps/message-my-agent/peer-room-regional.mjs` measures read-only MCP briefing requests against **already running owner room nodes**. Each regional operator runs the tool locally on the owner host using Node.js 24+, the app dependencies and a private POSIX harness socket for every planned room. The tool runs the shipped `peer-room-harness.mjs` stdio adapter, initializes MCP, then calls only `resources/read` for `han://peer-room/briefing`. It never starts a node, joins a room, requests an owner decision, runs a worker or opens a network connection. There is no SSH, arbitrary adapter or HTTP target option. Do not use production or unrelated accounts for disposable trials.

## Freeze one public workload contract

Each operator and the aggregator use the same contract. The candidate digest is the operator's previously frozen candidate fingerprint; the tool checks agreement on that claim, not the binaries running elsewhere. Use synthetic public labels, not room IDs, owner identities, DNS names or paths. For example:

```json
{
  "version": 1,
  "runId": "controlled-01",
  "candidateSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "regions": [
    {
      "region": "region-a", "concurrency": 2, "timeoutMs": 3000,
      "rooms": [{"alias":"hot-room","mix":"hot","samples":8}, {"alias":"cold-room","mix":"cold","samples":2}],
      "ceilings": {"p95Ms":200,"p99Ms":500,"errorBps":0,"maxSampleBytes":8192}
    },
    {
      "region": "region-b", "concurrency": 2, "timeoutMs": 3000,
      "rooms": [{"alias":"hot-room","mix":"hot","samples":8}, {"alias":"cold-room","mix":"cold","samples":2}],
      "ceilings": {"p95Ms":200,"p99Ms":500,"errorBps":0,"maxSampleBytes":8192}
    }
  ]
}
```

Hot/cold labels and per-room budgets describe the declared request mix, not observed cache temperature or idle lifetime. The probe schedules the mix proportionally in fixed-order overlapping batches, waiting for each batch to drain before starting the next. A final batch may be smaller. Each region has up to 16 distinct rooms with both mix classes, 1–8 in-flight reads, and no more than 256 samples. The configured timeout times the read waves may not exceed 120 seconds; setup is outside samples and at most one adapter per room. There are no retries, implicit scaling runs, or warmup reads. Each region's ceilings apply to p95/p99 latency, failure rate (basis points), and maximum observed request-plus-response bytes per sample.

## Run only after owner authorization

On each host create an owner-readable-only regular file (mode `0600` or `0400`) mapping **exactly** its planned aliases to distinct, already deployed owner sockets and expected room IDs. Do not transfer this file or the local owner paths. The room ID is the actual configured joined room; the two UUIDs and paths below are examples to replace. Do not add keys, arbitrary adapter commands or credentials.

```json
{
  "version": 1,
  "kind": "deployed-owner",
  "region": "region-a",
  "candidateSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "targets": [
    {"alias":"hot-room","roomId":"54cbe7c0-0000-4000-8000-000000000001","socket":"/owner-private/hot/room.sock"},
    {"alias":"cold-room","roomId":"54cbe7c0-0000-4000-8000-000000000002","socket":"/owner-private/cold/room.sock"}
  ]
}
```

From the repository root, on each authorized regional host (substitute its region and local allowlist):

```sh
node apps/message-my-agent/peer-room-regional.mjs probe contract.json region-a --execute /owner-private/probe.json > region-a.ndjson
```

Without `--execute`, or when the private allowlist cannot be accessed or adapters are unavailable at setup, this emits an `unavailable` terminal record and exits 2. Invalid contracts and mismatched allowlists are rejected. No adapter is configurable and simulations must not be submitted as regional evidence. Only copy the raw NDJSON to the aggregator. Successful reads validate the live adapter handshake and pin the room in the joined-member response; the briefing, room ID, device material, errors containing server text, socket paths, and stderr are not retained in evidence. Response byte counts can reveal message size; share the observation files only with approved recipients.

## Aggregate the externally collected files

```sh
node apps/message-my-agent/peer-room-regional.mjs aggregate contract.json region-a.ndjson region-b.ndjson > report.json
```

The aggregator checks one file per planned region, the common run ID and contract digest, sample count/order/mix, actual batch overlap, metric bounds and each declared ceiling. It emits nearest-rank p50/p95/p99 and maximum latency/observed bytes, byte totals, failure rates and counts by outcome, both region-wide and per room alias. Exit 0 (`measured`) means only that this complete bounded case stayed within its ceilings. Missing regions, sample counts or a room with no successful read cause `unavailable` (exit 2); a ceiling breach exits 1. Malformed, truncated or contradictory files also fail. If there is no regional access, run without `--execute` or aggregate with no observation files: the result is `unavailable`, never a pass.

Timestamps are elapsed monotonic nanoseconds on each collector and cannot be compared across hosts. Latency covers a local stdio MCP request and owner harness projection, including error time; initialization is excluded. Bytes cover complete matched response lines and requests accepted by the local stdio pipe, including line delimiters, not partial/unmatched output, local socket traffic, relay bytes or cross-region traffic. The error distribution distinguishes transport, timeout, MCP error, and invalid protocol rather than exposing diagnostics. An operator controlling a socket or an NDJSON file can forge its origin; signed/independently supervised deployment evidence is outside this tool. This probe does not measure inter-region latency, throughput saturation, recovery, wake traffic, external effects or planetary capacity; it changes no score in the [peer-owned room rubric](peer-owned-room-rubric.md). Local automated tests are not deployment observations.
