# Identities, replicas, and production

Per-user RLS (`sql.as()`), room fan-out caches, read replicas, standby workers, GUCs, and monitoring.

## Contents

- [Per-user data, identities, and RLS](#per-user-data-identities-and-rls)
- [Fan-out and delivery coordination](#fan-out-and-delivery-coordination)
- [Read replicas and standby live queries](#read-replicas-and-standby-live-queries)
- [Production settings](#production-settings)
- [Access control and role limits](#access-control-and-role-limits)
- [Preloading](#preloading)
- [Monitoring with kyber.server()](#monitoring-with-kyberserver)
- [Failure handling, types, and TLS](#failure-handling-types-and-tls)

## Per-user data, identities, and RLS

Use `sql.as({ role, settings })` to run queries, transactions, and live watches under a specific Postgres role and session settings over the existing pool. Chain `.watch(options)` onto `` user`...` `` (the tagged template `` user.watch`...` `` takes no options object):

```ts
const user = sql.as({
  role: "authenticated",
  settings: { "request.jwt.claims": JSON.stringify({ sub: userId }) }, // stable claims only so tabs share one watch
});

await user.begin(async (tx) => {
  await tx`insert into todos (owner, title) values (${userId}, ${"Review"})`;
});

const live = await user<{ id: number; title: string }[]>`
  select id, title from todos order by id
`.watch({
  key: (row) => row.id,
  onError: (err) => console.error("inbox watch failed:", err),
});
```

Create a non-owner, non-`BYPASSRLS` role that the app login role can `SET ROLE` to, index the owner column, and guard empty-string setting resets with `nullif(..., '')` before casting to `jsonb`:

```sql
CREATE ROLE authenticated NOLOGIN;
GRANT authenticated TO app;
GRANT USAGE ON SCHEMA public TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON todos TO authenticated;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO authenticated;

CREATE INDEX ON todos (owner);
ALTER TABLE todos ENABLE ROW LEVEL SECURITY;

CREATE POLICY own_todos ON todos
  FOR ALL TO authenticated
  USING (owner = nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
  WITH CHECK (owner = nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub');
```

Isolation and scaling rules for `sql.as()`:

- **Role requirements:** The pool's login role must be able to `SET ROLE` to `role`, `role` must not own the table or hold `BYPASSRLS`, and `role` is matched case-sensitively (`"Admin"` is not `admin`). Do not enable `FORCE ROW LEVEL SECURITY` on tables that also use `kyber.expiry()`. Under a role lock-down, `EXECUTE` on `kyber.*` belongs to the pool's login role for subscribing, while any `as` role writing to tables with `DEFAULT kyber.connection_id()` or write policies calling it also needs `GRANT EXECUTE ON FUNCTION kyber.connection_id() TO <role>`.
- **Pooled reset and poolers:** Each identity statement runs in an implicit transaction and resets role, settings, cursors, temp tables, and advisory locks before returning the connection. Identity clients use pipelined lanes (up to half of `max` connections, minimum 1; keep `max >= 4`) and cannot run through a transaction-mode pooler like PgBouncer (ordinary queries behind a transaction pooler need `prepare: false`). Raw `BEGIN`/`COMMIT`/`ROLLBACK`, `COPY`, and wire-encoding settings (`DateStyle`, `IntervalStyle`, `extra_float_digits`, `client_encoding`) are refused; use `user.begin()`.
- **Sharing vs scale:** Identical `(SQL, params, role, settings)` tuples share one rerun, so strip volatile JWT fields (`iat`, `exp`, `jti`) from `settings` to share watches across a user's tabs. Per-user identities cost ~18 µs of worker CPU per matching write on analyzed tables, fitting private views and small teams; for a room with tens of thousands of viewers, verify membership at join and watch once under a shared role.
- **Revoking access mid-watch:** A live watch keeps its `settings` until closed. To cut off a revoked user immediately, back the policy with an indexed membership table (`EXISTS (SELECT 1 FROM memberships ...)` so deleting the membership empties the watch) or abort the watch's `AbortSignal` on session expiry.
- **Session settings:** Running `SET` on a pooled connection never reaches a live query. Put persistent settings in `postgres(url, { connection })`, `sql.as({ settings })`, `ALTER ROLE ... SET`, or `ALTER DATABASE ... SET`.

## Fan-out and delivery coordination

When multiple sockets watch the same query on one client, `kybersql` shares one server subscription by default (`share: true`), while each handle keeps its own `data`, `key`, events, and `close()`. For large rooms, hold one `.watch()` per room and serialize each batch once ([`fanout.ts`](https://github.com/reylosql/kyber/blob/main/kybersql/bench/fanout.ts), 10,000 sockets, 20-row room, Postgres 18):

| Pattern | Median to last subscriber | App CPU per message |
| --- | --- | --- |
| Separate `.watch({ share: false })` per socket | 220 ms | 263 ms |
| Shared `.watch()` per socket (default) | 15 ms | 19 ms |
| One `.watch()` per room, broadcast in app code | **0.6 ms** | **1.2 ms** |

Hash rooms to one app instance at the load balancer so each room holds one subscription across the fleet. Manage room watches in a module-scoped cache that deduplicates concurrent joins, sends `live.data` synchronously on join, drops slow sockets, and closes when empty:

```ts
import type { LiveQuery } from "kybersql";

type Message = { id: string; author: string; body: string; sent_at: string };
interface ClientSocket { bufferedAmount: number; send(data: string): void; close(): void }
interface RoomEntry { ready: Promise<LiveQuery<Message[]>>; live?: LiveQuery<Message[]>; sockets: Set<ClientSocket>; pending: number }

const rooms = new Map<string, RoomEntry>();

function closeIfEmpty(room: string, entry: RoomEntry) {
  if (entry.sockets.size === 0 && entry.pending === 0 && rooms.get(room) === entry) {
    rooms.delete(room);
    void entry.live?.close().catch(() => {});
  }
}

async function joinRoom(room: string, socket: ClientSocket) {
  for (let attempt = 0; attempt < 2; attempt++) {
    let entry = rooms.get(room);
    if (!entry) {
      const sockets = new Set<ClientSocket>();
      const ready = sql<Message[]>`
        select id, author, body, sent_at from messages
        where room = ${room} order by sent_at desc, id desc limit 50
      `.watch({ key: (m) => m.id });
      entry = { ready, sockets, pending: 0 };
      rooms.set(room, entry);
      void ready.then(async (live) => {
        entry!.live = live;
        try {
          for await (const batch of live.batches()) {
            const frame = JSON.stringify(
              batch.resynced ? { kind: "snapshot", rows: batch.value } : { kind: "events", events: batch.events },
            );
            for (const s of [...sockets]) {
              if (s.bufferedAmount > 64 * 1024) { sockets.delete(s); s.close(); continue; }
              try { s.send(frame); } catch { sockets.delete(s); s.close(); }
            }
            closeIfEmpty(room, entry!);
          }
        } catch (err) {
          console.error(`room ${room} watch failed:`, err);
          for (const s of sockets) s.close();
          sockets.clear();
        } finally {
          if (rooms.get(room) === entry) rooms.delete(room);
          await live.close().catch(() => {});
        }
      }, () => {
        if (rooms.get(room) === entry) rooms.delete(room);
      });
    }

    entry.pending++;
    try {
      const live = await entry.ready;
      entry.live = live;
      if (rooms.get(room) !== entry) continue;
      // send live.data (never frozen initialData) and register socket in the same turn
      socket.send(JSON.stringify({ kind: "snapshot", rows: live.data }));
      entry.sockets.add(socket);
      return () => {
        entry!.sockets.delete(socket);
        closeIfEmpty(room, entry!);
      };
    } finally {
      entry.pending--;
      closeIfEmpty(room, entry);
    }
  }
  throw new Error(`room ${room} watch closed during join`);
}
```

On the browser, apply each batch's `RowEvent` indices sequentially in the exact order received:

```ts
type WireMsg<R> =
  | { kind: "snapshot"; rows: R[] }
  | { kind: "events"; events: Array<
      | { kind: "added"; row: R; newIndex: number }
      | { kind: "removed"; oldIndex: number }
      | { kind: "changed"; row: R; oldIndex: number; newIndex: number }
    > };

function applyBatch<R>(rows: R[], msg: WireMsg<R>): R[] {
  if (msg.kind === "snapshot") return msg.rows.slice();
  const next = rows.slice();
  for (const e of msg.events) {
    if (e.kind === "added") next.splice(e.newIndex, 0, e.row);
    else if (e.kind === "removed") next.splice(e.oldIndex, 1);
    else { next.splice(e.oldIndex, 1); next.splice(e.newIndex, 0, e.row); }
  }
  return next;
}
```

By default (`together: true`), live queries on one client touched by the same commit deliver together on a primary, waiting up to 50 ms for fast sibling queries. On a standby, each rerun takes its own snapshot, so two watches can reflect different commits in one batch. Pass `{ together: false }` on a latency-sensitive watch to deliver immediately:

```ts
const unread = await sql<{ n: number }[]>`
  select count(*)::int as n from messages where to_id = ${me} and not read
`.watch({ key: () => 0, together: false });
```

## Read replicas and standby live queries

Configure `replicas` for non-stale ordinary reads across streaming standbys, and `watchUrl` (Postgres 16+) to offload the Kyber worker onto a physical standby:

```ts
const sql = postgres(primaryUrl, {
  replicas: [replica1Url, replica2Url],
  watchUrl: standbyUrl,
});
```

### Non-stale replica reads (`replicas`)

- Before each top-level read (`SELECT`, `WITH`, `VALUES`, `TABLE` outside a transaction), `kybersql` fetches the primary's WAL insert LSN, coalescing concurrent asks. On Postgres 19 the replica waits up to 50 ms via `WAIT FOR LSN`; on Postgres 14 to 18 it polls replay position every 1 ms up to 50 ms.
- Writes, transactions, `FOR UPDATE`, sequences, `pg_*` calls, `set_config`, and `SELECT INTO` stay on the primary. Reads fall back to the primary if a replica misses the 50 ms window (including `synchronous_commit = off` or unflushed loss-window writes), saturates `max` connections for 1 s, hits a recovery conflict, or errors as read-only.
- **One standby per URL:** Point each replica URL at a single standby (a pooler in front of one standby is fine). Never point a replica URL at a load balancer or transaction pooler spread across multiple standbys, or the LSN check and query can hit different servers.

### Live queries on a physical standby (`watchUrl`, Postgres 16+)

Offloading the worker keeps worker CPU, memory, and C-extension crash recovery off the primary:

1. Install the `kyber` extension files on both servers and run `CREATE EXTENSION kyber` on the primary.
2. On the primary, set `wal_level = logical`. Set `kyber.worker = off` on the primary only when every live query runs on the standby; if a primary client watches tracked unlogged tables, leave `kyber.worker = on`.
3. On the standby, set `wal_level = logical` and `hot_standby_feedback = on` directly (`ALTER SYSTEM` on the primary does not replicate), and stream from a physical slot on the primary.
4. Pass `watchUrl: standbyUrl` to `postgres()`, including its own credentials and database (neither `watchUrl` nor `replicas` inherits them from `primaryUrl`).

Standby operational caveats:

- With `hot_standby_feedback = on`, a slow rerun holds back vacuum on the primary.
- Set `max_slot_wal_keep_size` on the standby to bound WAL retention.
- Unlogged tables cannot be read on a standby, so tracked unlogged watches need a primary client with `kyber.worker = on` (or a proxy announcing `kyber.live = routed` with no `watchUrl`, which routes them automatically).
- The `kybersql` client keeps an internal live pool (up to `max` connections plus one persistent `kyber.next()` listener) alongside the main pool; size Postgres `max_connections` accordingly.

## Production settings

Change `kyber.*` GUCs as a superuser via `ALTER SYSTEM SET ...` plus `SELECT pg_reload_conf()`. On Postgres 14 to 16 without preload, run `LOAD 'kyber'` first in that session:

| Setting | Default | Guidance |
| --- | --- | --- |
| `kyber.rerun_timeout` | `10s` | Lower to what the slowest legitimate live query needs; one worker runs queries serially per database |
| `kyber.max_worker_memory` | 1/16 of machine or cgroup RAM (min 16 MB) | Per-database worker cap; lower when several databases run live queries on one host |
| `kyber.max_result_rows`, `kyber.max_result_bytes` | `100,000` rows, `8 MB` | Keep bounded; page large feeds with `LIMIT` |
| `kyber.delivery_memory` | `64 MB` | Server-wide shared memory for unread batches; slow clients past 25% evict and resync |
| `kyber.rerun_max_share` | `10` (10%) | Max worker CPU share per live query; prevents one hot query from starving others |
| `kyber.rerun_lock_timeout` | `50 ms` | Keeps reruns from queueing behind migrations (`ALTER TABLE`) |
| `kyber.rerun_helpers` | `0` | Processes (at most 16) that run the queries of 10 ms or more beside the worker, so no other live query waits for them |
| `max_worker_processes`, `max_replication_slots` | Postgres defaults | Reserve 1 worker and 1 slot per active database, plus 1 flusher (loss windows) and 1 launcher plus 1 sweeper/db (expiry or coalesced writes) |
| `max_slot_wal_keep_size` | `-1` (unlimited) | Always set a cap so a stalled worker drops its slot instead of filling the disk |

## Access control and role limits

By default, every login role can start live queries. Restrict access to application roles and tighten per-role limits (non-superusers cannot lift them):

```sql
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber TO app;
-- also grant connection_id() to any sql.as() role writing socket-bound rows
GRANT EXECUTE ON FUNCTION kyber.connection_id() TO authenticated;

ALTER ROLE app SET kyber.rerun_timeout = '5s';
ALTER ROLE app SET kyber.rerun_max_share = 5;
```

Revoking a role's grant terminates its active live queries on the next worker pass. Both `pg_dump`/`pg_restore` and `ALTER EXTENSION kyber UPDATE` preserve grants, while `DROP EXTENSION kyber` followed by `CREATE EXTENSION kyber` restores `PUBLIC` execute, so reapply the lock-down in the same migration.

## Preloading

Live queries work without `shared_preload_libraries = 'kyber'`, but preloading (one restart) enables:

- Loss windows (`kyber.loss_window()`), coalesced writes, expiry (`kyber.expiry()`), and `sql.openConnection()`.
- Row-level matching and non-blocking async commits for `kyber.track()` unlogged tables.
- Instant `DROP DATABASE` while live queries are active (without preload, run `ALTER DATABASE db ALLOW_CONNECTIONS false` first).
- Zero cross-database worker wakeups (~12 µs/commit), sub-millisecond wakeups on Postgres 14–15 or `max_wal_senders = 0`, and flushing `synchronous_commit = off` commits on the worker's next pass.

## Monitoring with `kyber.server()`

Inspect worker health in the current database with `SELECT jsonb_pretty(kyber.server()::jsonb)`:

| Field | Healthy state | Action when elevated |
| --- | --- | --- |
| `coarse`, `coarse_queries` | `0`, `[]` for filtered queries | Add missing indexes or primary keys for listed filtered statements (unfiltered global scans like leaderboards or `cursors` legitimately appear in `coarse` while staying in `delta_queries`) |
| `memory` / `max_memory` | Comfortably under `max_memory` | Share watches, add `LIMIT`, or raise `kyber.max_worker_memory` |
| `evictions` | `0` | Raise `kyber.delivery_memory` or fix slow app consumers |
| `delta_mismatches`, `off_path` | `0`, `0` | Check Postgres logs for the `WARNING` naming the statement; report a bug |
| `delta_rests` | Low | Statements whose commits rewrite whole results rest off the delta path automatically |
| `recycles` | Occasional | Worker restarted on its own to release long-lived Postgres backend cache memory |
| `conflicts`, `replay_misses` | Low (standby) | Tune `max_standby_streaming_delay` or shorten slow standby reruns |
| `coalesced.dropped` | `0` | Inspect server logs for policies or constraints rejecting buffered writes at landing |

Worker memory scales with result row count: with ~100-byte rows on the delta path (Postgres 18), a query holds about 15 KB at 20 rows, 23 KB at 100 rows, and 630 KB at 10,000 rows. Roughly 4,300 twenty-row queries fit in 64 MB.

## Failure handling, types, and TLS

- **Reconnects:** A dropped connection, standby restart, or worker crash (~1.2 s recovery) is not a terminal error. The handle's `status` becomes `"connecting"`, `kybersql` reconnects, and it delivers a resync batch (`batch.resynced === true`).
- **Terminal errors:** A SQL error, refusal, revoked grant, dropped extension, or thrown callback ends the watch (`status === "error"`), calls `onError`, and rejects every active `for await` reader, `sync()`, and `awaitTxId()` with `LiveError`. Passing `onError` does not suppress reader rejections, so always catch every `for await` loop.
- **Graceful shutdown:** Call `await sql.end()` on `SIGTERM` and `SIGINT` so `sql.openConnection()` proxy leases and server subscriptions close immediately instead of lingering until lapse.
- **Startup slot waits and slow readers:** The first live query in a database waits for open transactions to finish before creating its slot; pass `onWaiting` to log blocking PIDs. An unread `for await` loop buffers up to ~256 MB before dropping unread events and throwing `LiveError` on its next read while `live.data` continues updating.

Use `types: { timestamptz: exact.timestamptz }` when you need microsecond timestamps without converting `bigint` to `BigInt` (full `types: exact` throws in `JSON.stringify` without a replacer). Subscribe to `kybersql:live` for tracing, and pass `prepareWrites` or `isolateCancels` as needed:

```ts
import diagnostics from "node:diagnostics_channel";
import { postgres, exact } from "kybersql";

const sql = postgres(process.env.DATABASE_URL!, {
  types: exact,          // int8 -> BigInt, timestamptz -> ISO UTC string, bytea -> Uint8Array
  prepareWrites: false,  // avoid stale parameter types on writes after column-type migrations
  isolateCancels: true,  // run .signal() queries on a dedicated connection closed on abort
});

diagnostics.subscribe("kybersql:live", (msg) => {
  // msg is LiveTrace: { event: "start" | "delivery" | "error", query, ... }
});
```

On Postgres 18+ (OpenSSL 3.5+) with `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'` and Node 22.20 or 24.5+, `kybersql` negotiates hybrid ML-KEM automatically. Pass `{ ssl: { ecdhCurve: "X25519MLKEM768" } }` to require it.
