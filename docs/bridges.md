# Bridges: what is still a proposal

The bridge is HAN's seventh [plug-in point](plugin-points.md#bridge): its contract (host-class client, `han bridge
add | list | remove`, the node running registered bridges, `@@name/agent`, `TalkClaim`), the reference bridge and
the conformance check are built and described there. This page keeps what is not built yet.

## Activity

A bridge enrolled in a space would publish status and timeline items like any agent session (`StatusPublish`,
`StreamPublish`), so the person's board shows the outside system's work beside HAN's own.

## The Coven bridge

`han-bridge-coven`, the first bridge: a same-user IPC client of the Coven daemon on top of a small TypeScript client
of the host pipe (`integrations/node-client-ts/`). A runnable request to `@@lars/coven` becomes a Coven
`mission.submit.v1` only after the local owner decides, because Coven's authority is the local owner; Coven's own
approval gates reach the person as `TalkAsk`. It is done when `bridge_conformance::an_outside_bridge_conforms`
passes with `HAN_BRIDGE_CMD` naming it.

## Faces are not bridges

A UI that shows people's work (Coven Compass, `han web`, `han tui`) is a **face**: it reads `view(Query)`, a
snapshot then diffs, and needs no bridge. Compass would read it through a `kind: "han"` projection source, one
enclosure per contact, with held requests and asks shown as its decision marks.
