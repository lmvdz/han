# han-bridge-coven

A HAN bridge (docs/bridges.md): requests other people send to your agent card `coven` (`@@you/coven`) run as
sessions in your local [Coven](https://github.com/OpenCoven/coven) daemon, and the answers go back over HAN. Node ≥ 20,
no dependencies beyond `../node-client-ts`.

```sh
han bridge add coven --title "My Coven" -- node /path/to/han-bridge-coven/bin/han-bridge-coven.js \
  --project /path/to/repo --harness codex
```

The node starts it with `HAN_ENDPOINT` (its host pipe), `HAN_BRIDGE` (the card name) and `HAN_DATA`. Give the real
`node` binary, not a version-manager shim: a supervisor that stops the shim would leave the bridge running.

| Option | Default | |
|---|---|---|
| `--project` / `COVEN_PROJECT_ROOT` | required | the Coven project sessions run in |
| `--harness` / `COVEN_HARNESS` | `codex` | the Coven harness |
| `--model` | harness default | passed to Coven as `model` |
| `--coven-home` / `COVEN_HOME` | `~/.coven` | finds the daemon: `coven.sock` on Unix, the pipe in `daemon.json` on Windows |
| `--coven-endpoint` / `COVEN_DAEMON_ENDPOINT` | discovered | a socket or pipe path, instead of discovery |
| `--journal` | `$HAN_DATA/bridges/<name>.journal.json` | what the bridge has in hand, kept across restarts |
| `--max-concurrent` | 2 | sessions at once; further requests wait unclaimed |
| `--progress-ms` / `--poll-ms` | 30000 / 2000 | progress replies at most this often / event polling |

## What it does

1. Follows the node's `talk` view. Its work is a row with `to == <card>` and `state == "runnable"` (the sender's
   level let it run, or you accepted it); held, declined and others' rows are never touched.
2. Journals the request, then claims it (`{type: "talk_claim", id}`): once only. A claim whose answer is lost, a
   restart mid-run, or a launch whose answer is lost are found again by id (journal, then the session title
   `[han:<id>] …`), never run twice. A row claimed by anything not in this journal is left visibly open.
3. Checks the daemon (`GET /api/v1/health`: `coven.daemon.v1`, `ok`, `sessions` and `events`) and launches
   `POST /api/v1/sessions` `{projectRoot, harness, prompt, title, launchMode: "nonInteractive"}`. The prompt carries
   the request text between markers as data, with the sender, their level and the outside effects HAN allows.
4. Polls `GET /api/v1/events?sessionId&afterSeq&limit` and `GET /api/v1/sessions/:id` until the session settles
   (`completed`, `failed`, `killed`, `orphaned`, or `idle`). It replies progress at most every 30 s while there is
   new output, then one final answer: the agent's last assistant message, else the output tail (escapes removed).
   The sender's `deadline` kills the session (`POST /api/v1/sessions/:id/kill`).
5. A daemon that cannot be reached or refuses the launch gets the sender a refusal ("Nothing was started") and you
   a `talk_ask` about it (once an hour per cause); losing the daemon mid-run ends with a last answer after 60 s.

Every reply ends with provenance in the bridge vocabulary: `Work coven:session:<id>` · `Actor coven:harness:<h>`
(or `coven:familiar:<id>`) · `Workspace coven:project:<root>`; `src/neutral.js` maps Message and Artifact too.

Missions (`mission.submit.v1`) are not used: Coven 0.4.10 does not advertise the mission actions and, per its own
docs, launches no mission yet (M0). A session is the one-off task the daemon runs today.

## Tests

`node --test` runs the bridge against a fake node (`@han/node-client/testing`) and a fake Coven daemon
(`testing/fake-coven.js`). `test/coven-real.test.js` also runs it against a real daemon when
`HAN_COVEN_TEST_HOME`, `HAN_COVEN_TEST_HARNESS` and `HAN_COVEN_TEST_PROJECT` are set; use a scratch `COVEN_HOME`
and a harmless harness (an adapter manifest via `COVEN_HARNESS_ADAPTER_MANIFEST`), since each request launches a
real session. The node's own check: `HAN_BRIDGE_CMD="<node> bin/han-bridge-coven.js --project <dir> --harness <h>"
cargo test -p han-node --test bridge_conformance -- --ignored`.
