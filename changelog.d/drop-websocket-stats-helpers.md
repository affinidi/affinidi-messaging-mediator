### Breaking — remove the Redis-only WebSocket stats helpers

`DatabaseHandler::global_stats_increment_websocket_open` and
`global_stats_increment_websocket_close` in `affinidi-messaging-mediator-common`
are gone. Nothing called them: the mediator counts WebSocket opens and closes
through `stats_increment(StatCounter::WebsocketOpen | WebsocketClose, n)`,
which every store backend implements. Call that instead.
