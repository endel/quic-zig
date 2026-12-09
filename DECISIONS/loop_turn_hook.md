# `onLoopTurn`: a handler's call between the loop's turns

**Date:** 2026-12-09

A handler may declare `onLoopTurn(self)`. Where the library runs the event
loop, it calls it on the loop's thread before the loop's first turn and
after each one, outside every callback.

## Why it is there

netcode-http runs request handlers as fibers on the loop's thread: a
`std.Io` of its own on the libxev loop a quic-zig server already runs
(its `DECISIONS/fibers.md`). A handler that waits parks, and a completion
on the loop makes it ready again.

Such a scheduler can't do its work in a callback. Resuming a task is fine
there, but awaiting or canceling one may have to run the loop until the
task lets go (`loop.run(.once)`), and libxev isn't re-entrant: a loop run
from inside one of its own callbacks corrupts its queues. So a callback
may only mark what is ready, and something has to run it once the loop is
back outside its callbacks.

libuv has that built in (prepare and check handles). libxev doesn't, and a
zero-delay timer or an `Async` wake is itself a callback. The only place
that is outside every callback is between two `loop.run(.once)` calls, and
that place belongs to whoever runs the loop. For `Server.run()` and the
pools, that is quic-zig.

Before the hook, netcode-http could only drive a single QUIC server by
hand, through `start()` and `own_loop`, and couldn't use the pools at all:
their threads run their own loops.

## What it is

- `xev_backend.Turn`: the callback, type-erased. `Turn.of(H, handler)` is
  null for a handler with no `onLoopTurn`.
- `event_loop.Server.run()`: with a `Turn`, runs the loop a turn at a time
  and calls it between; without, `loop.run(.until_done)` as before.
  `event_loop.Pool`'s workers call `run()`.
- `http1.Server.run()`: the same for an HTTP/1.1 server on a loop of its
  own, until `isStopped`. `http1.Pool`'s workers call it; so can an
  embedder with one server and one loop. `http1.Handlers.turn` is where
  `handlersFor` leaves the callback for it.
- `http1.Pool.eventLoop(i)`: a worker's loop before `start`, to put a
  scheduler on it while it is still the caller's thread's.

## Decisions

**An optional handler callback, not a config field.** It is how handlers
already opt in (`onPollComplete`, `onWritable`): found at compile time,
checked against the known names, and per handler, so each pool worker has
its own with nothing more to pass.

**Nothing for who doesn't ask.** A handler without it keeps
`loop.run(.until_done)`: the C API, WebTransport and MoQ servers run the
code they ran. With it, the cost is one indirect call a turn.

**Generic: quic-zig knows no fibers.** The scheduler is not transport and
nothing here would call it. It stays in netcode-http; this is the one
thing it needs from whoever owns the loop.

**Before the first turn too.** A scheduler has to claim the thread before
any callback can hand it work.

**The last call is on a loop that still runs.** A QUIC server on its own
loop ended `stop()` with `own_loop.stop()` from inside a callback. The
handler's last call then found a loop whose turns do nothing, and a task
it canceled there waited forever: a timer's cancel never completed.
`Server.turns` records that `run()` is calling the hook; `stop()` then
only marks the end, and `run()` stops the loop after one more call. The
server is as it is between `stop()` and its end in that call: its
callbacks may still fire, and find every connection closed.

`http1.Server` needed no change: it never stops a loop, `run()` just ends
once `isStopped`.

## Limits

- Only where the library runs the loop. A server on a shared loop
  (`Config.loop`), or one driven by `tick()`, never has it called: whoever
  runs that loop calls their handler between its turns themselves. Nothing
  warns of a handler that declares it and is run so.
- Not for clients: `Client.run()` has no such call, and `onLoopTurn` isn't
  among a client handler's callbacks.
- A shared queue's workers (`http1.Pool` with `.shared`) have no loop, so
  no turns.
