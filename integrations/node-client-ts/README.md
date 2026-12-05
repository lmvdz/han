# @han/node-client

A small client of the HAN node API for Node ≥ 20 (ESM, no runtime dependencies). It speaks the node's local wire
(`crates/han-node/src/rpc`): JSON-RPC 2.0, one message per line, over the node's named pipe on Windows
(`\\.\pipe\<endpoint>`) or its Unix socket path elsewhere. Bridges use the host-class endpoint `<endpoint>-host`,
which `han` passes to a bridge as `HAN_ENDPOINT`.

```js
import { connect } from '@han/node-client'; // or integrations/node-client-ts/src/index.js

const node = await connect(process.env.HAN_ENDPOINT);
const stop = node.follow({ type: 'talk', window: { limit: 10000, from_end: true } }, (rows) => {
  for (const { view, row } of rows) if (view === 'talk' && row.state === 'runnable') console.log(row.id, row.text);
});
await node.call({ type: 'talk_reply', id: 'msg-id', text: 'on it' });
```

- `connect(endpoint)` → `NodeClient`; rejects with `NodeRpcError` code `unavailable` when nothing listens.
- `call(cmd)` → the `CallResult`. Commands are internally tagged, snake_case: `{type: 'talk_claim', id}`,
  `{type: 'talk_reply', id, text}`, `{type: 'talk_ask', about, text}`. A refusal rejects with `NodeRpcError`, whose
  `code` is the node's (`conflict`, `invalid`, `denied`, `not_found`, `unavailable`, …).
- `view(query, onEvent)` → unsubscribe (synchronous). `onEvent` gets the raw `ViewEvent`s; a refused view or a lost
  connection arrives as `{type: 'failed', error}`.
- `follow(query, onRows, onEnd?)` keeps the window's rows from the snapshot and diffs and subscribes again on a
  `resync` or a gap in `seq`.
- `closed` resolves when the connection ends (`null` after `close()`, the error when the node went away); pending
  calls reject `unavailable` and open views get a `failed` event.

`@han/node-client/testing` has fake nodes for tests: `startFakeNode({onCall, onView})` and `startFakeTalkNode()`, a
`talk` view with the node's claim rules (one claim per runnable request, `conflict` after, `invalid` otherwise) that
refuses Face commands as the host pipe does.

Test: `node --test` in this folder.
