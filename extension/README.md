# kyber

A Postgres extension (14–19) that tracks what each live query reads, matches committed changes inside the server, and reruns affected queries as each subscriber's role so only changed rows leave Postgres.

## Install

```sh
make PG_CONFIG=/path/to/pg_config && make install PG_CONFIG=/path/to/pg_config     # Postgres 14 to 19
```

```sql
-- as a superuser, in each database
CREATE EXTENSION kyber;
```

On Postgres 19, that is the entire install — the first live query enables logical WAL automatically from `wal_level = replica` with no restart. On Postgres 14–18, set `wal_level = logical` and restart first.

### Workers, slots, and memory limits

- **Workers and slots:** Each database with active live queries uses one background worker and one temporary logical slot (`max_worker_processes`, `max_replication_slots`). Idle databases hold neither. `kyber.max_databases` (default `32`, set at startup when preloaded) caps concurrent workers across the server (~8.5 KB shared memory per slot at startup). The worker loads its `kyber` output plugin directly without needing `output_plugin_libraries`.
- **WAL cap:** Set `max_slot_wal_keep_size` so a stalled worker cannot fill the disk. Past the cap, Postgres ends the worker and live queries resubscribe on a fresh slot.
- **Delivery buffer:** `kyber.delivery_memory` (default `64 MB`, reloadable) bounds server-wide shared memory for queued results, growing on demand. One client channel may use up to a quarter of it before being evicted to resubscribe; single results larger than the whole buffer are refused. Under pressure (4,096 channels or memory full), a tenant evicts heavier users first so one slow client cannot starve others ([design](https://github.com/reylosql/kyber/blob/main/docs/design.md#delivery)).
- **Result size caps:** `kyber.max_result_rows` (default `100,000`, `0` = unlimited) and `kyber.max_result_bytes` (default `8 MB` JSON text, `0` = unlimited) are captured at subscribe time; exceeding either ends that query. Superuser-only (server, role, or session).
- **Worker memory cap:** `kyber.max_worker_memory` (default 1/16 of host/container/systemd RAM, min `16 MB`, `0` = unlimited) bounds one worker's read sets, row hashes, plans, and caches (`memory` / `max_memory` in `kyber.server()`). Past the cap, new subscriptions are refused and growing queries terminate. `64 MB` holds roughly 4,300–6,800 20-row queries or 104–325 10,000-row queries ([measurements](https://github.com/reylosql/kyber/blob/main/docs/design.md#what-the-worker-holds)).
- **Automatic worker recycling:** If permanent Postgres caches outside live queries exceed half of `kyber.max_worker_memory` while full (and grew by ≥25% since the first batch, or ≥1 GB when unlimited) — or on Linux, if untracked RSS exceeds `max(kyber.max_worker_memory, 256 MB)` — the worker logs a `WARNING` and recycles cleanly (at most once per 10 minutes per database; see `recycles` and `last_recycle` in `kyber.server()` and [why](https://github.com/reylosql/kyber/blob/main/docs/design.md#a-worker-that-holds-too-much)).

### Rerun limits

Because reruns execute inside Postgres, superusers can bound any single query's runtime and CPU share (`ALTER SYSTEM` + reload, or `ALTER DATABASE … SET` for the next worker):

| Setting | Default | What it limits |
| --- | --- | --- |
| `kyber.rerun_timeout` | 10 s (`0` = none) | Max time for one rerun. Exceeding it terminates only that live query; without it, a slow query blocks every other live query in the database. |
| `kyber.rerun_warn_after` | 1 s (`0` = never) | Logs a server warning and emits a client `KyberWarning` (at most once/min) naming the statement hash and runtime. |
| `kyber.rerun_delay_warn_after` | 5 s (`0` = never) | Warns the same way when `kyber.rerun_max_share` or locks delay a query past this threshold. |
| `kyber.rerun_lock_timeout` | 50 ms (`0` = none) | Max wait for a table lock so reruns never queue behind migrations. Timed-out runs retry cleanly afterward. |
| `kyber.rerun_max_share` | 10% (`100` = none) | Max worker CPU share per live query (at 10%, a 100 ms run waits ≥900 ms). Sub-millisecond runs wait only if another query is queued. On Linux, OS-preempted time is excluded. |
| `kyber.rerun_helpers` | 0 (at most 16) | Processes beside the worker that make the runs of 10 ms or more (`kyber.rerun_helper_ms`), so that [no other live query waits for them](https://github.com/reylosql/kyber/blob/main/docs/design.md#runs-in-helpers). Each takes one of `max_worker_processes` while it has work. |

Inspect running statements in `pg_stat_activity` (`backend_type = 'kyber worker'` or `'kyber helper'`). Calling `pg_cancel_backend` cancels the active rerun and its live query without stopping the worker (or restarts a worker still waiting on slot creation). If a rerun ignores cancellation for an extra 10 s (or another timeout duration), the worker exits, clients resubscribe, and the next worker refuses that query. `dblink` is refused inside reruns.

### Preloading

Live queries work without preloading. Adding `shared_preload_libraries = 'kyber'` (keeping existing entries) and restarting changes eight behaviors:

| | Without the preload | Preloaded |
| --- | --- | --- |
| `DROP DATABASE` | Refused while live queries run and for 5 s after, even `WITH (FORCE)`. Run `ALTER DATABASE … ALLOW_CONNECTIONS false` first to stop the worker. | Works immediately |
| Commits in other databases | Wake each worker (~12 µs per commit) | Wake nothing |
| Commit to event on Postgres 14–15, or at `max_wal_senders = 0` | ~9 ms (polls every 10 ms) | Under 1 ms |
| [Loss windows](#loss-windows) | Refused | Available |
| [Expiry and connections](#expiry-and-connections) | Refused | Available |
| [Coalesced writes](#coalesced-writes) | Refused | Available |
| [Unlogged tables](#unlogged-tables), once tracked | Every write wakes all live queries on the table | Row-level matching |
| Commits writing only tracked unlogged tables | Wait for WAL flush (like logged tables) | Flushless; worker flushes for them |

Before Postgres 17, run `LOAD 'kyber'` in your session before `ALTER SYSTEM SET kyber.…` (or set it in `postgresql.conf`).

### On a standby

From Postgres 16 onward, live queries can run on a physical standby instead of the primary ([design](https://github.com/reylosql/kyber/blob/main/docs/design.md#on-a-standby)):

1. Install Kyber files on both servers and run `CREATE EXTENSION kyber` on the primary.
2. On the primary, set `wal_level = logical` and `kyber.worker = off` (reloadable) to keep live queries off it.
3. On the standby, set `wal_level = logical` and `hot_standby_feedback = on`, streaming via a physical slot from the primary (`ALTER SYSTEM` does not replicate).
4. Configure the client with `postgres(url, { watchUrl: standbyUrl })`.

Families and the delta path run identically on a standby. Note that `hot_standby_feedback` lets slow reruns hold back vacuum on the primary, and the worker's slot retains undecoded WAL on the standby's disk.

### The delta path and batching

Queries whose rows map 1:1 to one table's rows probe only the changed keys instead of rerunning whole ([design](https://github.com/reylosql/kyber/blob/main/docs/design.md#the-delta-path)). Statements whose commits repeatedly modify every row temporarily step off the path until commits become selective again. Aggregate queries grouped by table columns update only touched groups — maintaining states incrementally (including across inner joins) or probing changed groups via SQL.

Worker settings for the delta path and batching (set via `ALTER DATABASE … SET` for the next worker, or `postgresql.conf` + reload):

| Setting | Default | Behavior |
| --- | --- | --- |
| `kyber.delta_path` | `on` | Enables/disables per-key delta probing. |
| `kyber.delta_aggregates` | `maintain` | `maintain` updates kept group states; `probe` re-reads changed groups via SQL; `off` forces full runs. |
| `kyber.delta_members` | `100000` (`0` = none) | Max row-to-group (or join/sublink column) entries cached per query when a table's replica identity is neither `FULL` nor covers those columns. Exceeding it falls back to a full run on update/delete. |
| `kyber.delta_check_seconds` | `60` (`0` = never) | Interval for verifying modified delta queries against a full run; mismatches log, increment counters, repair clients, and disable delta for that statement until restart. |
| `kyber.delta_scrub_share` | `2`% (`0` = none) | Idle worker time spent running early verification checks on queries taking under 50 ms. Until checked, clients hold the delta-built state. |
| `kyber.delta_probation` | deprecated | No-op in release builds; removed in 0.2.0. |
| `kyber.throttle` | `0` (none) | Max delivery rate of live queries subscribed under it: once per tick of this length, up to `60s`. Any role can set it, for a session or in `kyber.subscribe`'s `settings`. |
| `kyber.pass_gap_ms` | `-1` (auto) | Max wait after a pass to batch incoming commits (when ≥2 commits arrive within the gap). `-1` adapts automatically (`5 ms` when worker CPU ≥20% and passes batch ≥2 commits, halving CPU; `0 ms` below 8% or on 1-commit passes). `0` never waits. Active value appears as `pass_gap_ms` in `kyber.server()`. |

When preloaded, the worker also flushes WAL on its next pass after `synchronous_commit = off` commits (for tables without a [loss window](#loss-windows)) so live queries see them immediately instead of waiting for `wal_writer`.

### On a managed host

A Postgres host can allow non-superusers to run `CREATE EXTENSION kyber` by handling four pieces:

- installing the extension files built for its Postgres version (preloading is optional for live queries);
- setting `trusted = true` in the control file (or allowlisting `kyber`, e.g., Supabase's `supautils.privileged_extensions`);
- enabling `wal_level = logical` on Postgres 14–18 and sizing `max_worker_processes` / `max_replication_slots` for one worker and slot per active database;
- granting database roles permission to set limits: `GRANT SET ON PARAMETER kyber.rerun_timeout, kyber.rerun_max_share, kyber.max_result_rows, kyber.max_result_bytes TO <role>` (Postgres 15+, or `supautils.privileged_role_allowed_configs`). Note that a granted role can also raise its own limits.

The install script creates schema `kyber` itself and refuses an existing one so no untrusted role can pre-create or own it. Database owners can `pg_dump` and `pg_restore` databases including expiry, loss windows, proxies, and connections (pass `pg_restore --no-comments` to skip the extension comment).

## Loss windows

A table's loss window bounds how many milliseconds of acknowledged commits a crash may lose. Transactions touching only loss-window tables commit without waiting for WAL flush, and Kyber flushes by each window's deadline:

```sql
SELECT kyber.loss_window('positions', '50 ms');  -- from 1 ms to 1 minute
SELECT kyber.loss_window('positions');           -- 00:00:00.05, or 0 for none
SELECT kyber.loss_window('positions', null);     -- ends it, as 0 does
```

- **Eligibility:** Table owner (or member) on a logged, non-partitioned table. Requires preloading.
- **Unchanged transactions:** Transactions writing any non-window logged table, modifying catalogs, or explicitly setting `synchronous_commit` still flush normally (temp and unlogged tables do not count).
- **Flusher worker:** One server-wide background worker (`max_worker_processes`) starts on the first loss-window commit; commits wait until it is running.
- **Live queries:** Decoding reads only flushed WAL, so every state live queries deliver survives a crash.
- **Failover:** Commits do not wait for synchronous standbys, so failover can also lose up to one window.

Windows live in `kyber.loss_windows`, survive `pg_dump`, and drop with their table ([design](https://github.com/reylosql/kyber/blob/main/docs/design.md#loss-windows)).

## Coalesced writes

A coalesced table buffers writes for up to its loss window and flushes only the newest row per key in a single commit — turning 100 updates to one key into one row version:

```sql
SELECT kyber.loss_window('cursors', '50 ms', coalesced => true);

INSERT INTO cursors (id, x, y) VALUES (7, 10, 20);  -- held
INSERT INTO cursors (id, x, y) VALUES (7, 11, 20)   -- replaces the held row
  ON CONFLICT (id) DO UPDATE SET x = excluded.x, y = excluded.y;
DELETE FROM cursors WHERE id = 7;                    -- replaces it too: 7 is deleted
```

- **Table requirements:** Non-deferrable primary key, no inheritance, no rules, plus all loss-window rules.
- **Accepted statements:** `INSERT` (replacing any buffered row for that key), `INSERT … ON CONFLICT (<pk>) DO UPDATE` setting every non-key column from `EXCLUDED`, and `DELETE` with one equality per PK column. `UPDATE`, `MERGE`, `RETURNING`, and other `DELETE`s are refused with instructions.
- **Privileges:** `INSERT` requires `SELECT` on key columns and `UPDATE` on non-key columns (matching upsert privileges).
- **Transaction rules:** Must not write other tables, lock rows, run DDL, or use prepared transactions. Rolled-back savepoints discard their buffered writes.
- **Flushing:** The database's sweeper commits buffered writes within one window under each writer's role, `search_path`, `kyber.connection`, and custom settings (enforcing RLS, constraints, and triggers then). Buffered writes are invisible — even to the writer — until flushed.
- **Rejections and locks:** Policy/constraint rejections at flush time are dropped, counted in `kyber.server()`, and logged once/min per table. Lock or serialization conflicts retry on the next sweep without blocking other tables.
- **Immediate operations:** `COPY`, `TRUNCATE`, and cascading foreign-key deletes write immediately as usual.
- **Memory and crashes:** Buffered writes cap at `kyber.coalesce_memory` (default `64 MB` server-wide, reloadable) across up to 8,192 transactions (256 KB startup overhead); exceeding either fails the transaction. Crashes lose buffered writes; clean shutdown flushes them first.

## Expiry and connections

Expire rows automatically based on a `timestamptz` column; live queries see deletes as normal commits:

```sql
CREATE INDEX ON sessions (expires_at);
SELECT kyber.expiry('sessions', 'expires_at');  -- the timestamptz column rows expire by
SELECT kyber.expiry('sessions');                -- expires_at, or null for none
SELECT kyber.expiry('sessions', null);          -- ends it
```

- **Eligibility:** Table owner (or member), non-temporary table without `FORCE ROW LEVEL SECURITY`, indexed `timestamptz` leading column, and Kyber preloaded.
- **Sweeper workers:** One server-wide launcher plus one sweeper per database with expirations (counted against `max_worker_processes`, capped at `kyber.max_databases`), deleting as table owners every `kyber.sweep_interval` (default `100 ms`, reloadable). Sweepers exit when idle and restart on the next relevant commit.
- **Locks and blockers:** Tables or rows locked over 1 s wait until the next sweep; on deadlocks the sweeper yields. Rows blocked by foreign keys or raising triggers stay while others delete, retrying with exponential backoff (1 s up to 1 min; past 10,000 blocked rows, remaining rows retry individually). Deferred constraints check per delete; errors log at most once/min per table.
- **DDL protection:** Column renames are tracked automatically. Changing the column away from `timestamptz`, enabling `FORCE ROW LEVEL SECURITY`, or dropping the last leading index is refused until expiry is removed. Dropping the column or table ends expiry.

Expirations live in `kyber.expirations` and survive `pg_dump` ([design](https://github.com/reylosql/kyber/blob/main/docs/design.md#expiry-and-connections)).

### Connections

Scope rows to a client session by referencing `kyber.connections`. Each connection belongs to a proxy (your app process); if the process stops renewing its proxy before `lapse`, the sweeper deletes the proxy, its connections, and cascading rows:

```sql
CREATE TABLE cursors (
  connection_id uuid NOT NULL DEFAULT kyber.connection_id() REFERENCES kyber.connections ON DELETE CASCADE,
  x int,
  y int
);
SELECT kyber.open_proxy('30 seconds');           -- its token, renewed within 30 s
SELECT kyber.renew_proxy(proxy_token);            -- false once it has lapsed or closed
SELECT * FROM kyber.open_connection(proxy_token); -- (id, token)
SET kyber.connection = '<the connection token>';  -- kyber.connection_id() is now its id
SELECT kyber.close_connection(token);             -- deletes it, and the rows that reference it
SELECT kyber.close_proxy(proxy_token);            -- deletes it, its connections, and their rows
```

- **Tokens:** 64 random hex characters; only SHA-256 hashes are stored. Holding the token authorizes writes or proxy renewals.
- **RLS protection:** Use `WITH CHECK (connection_id = kyber.connection_id())` to prevent sessions from spoofing another connection's rows.
- **`kyber.connection_id()`:** Returns the active connection's UUID, `NULL` if `kyber.connection` is unset, or an error if the token is invalid/closed. Disallowed inside live queries.
- **Final lapse:** Once lapsed, `kyber.renew_proxy` returns `false` and `kyber.open_connection` refuses the proxy.

In Node, `kybersql`'s `sql.openConnection()` manages one proxy and renewal timer automatically.

## Unlogged tables

Unlogged tables write no row WAL, so logical decoding ignores them by default. Call `kyber.track()` to capture their changes for live queries:

```sql
CREATE UNLOGGED TABLE presence (user_id int PRIMARY KEY, room int NOT NULL);
SELECT kyber.track('presence');  -- called again, it enables a trigger disabled since
```

The table owner (or member) may track any non-partitioned unlogged table (track unlogged partitions individually):

- **Triggers:** Installs `kyber_capture` (`AFTER INSERT/UPDATE/DELETE`) and `kyber_capture_truncate` (`AFTER TRUNCATE`), both `ENABLE ALWAYS` so `session_replication_role = replica` fires them and `pg_dump` preserves them. Disabling or dropping either ends active live queries on that table and refuses new ones until `kyber.track()` runs again.
- **Capture and flushing:** Copies each written row (including toasted values), respects savepoint rollbacks, queues rows in shared memory at commit, and logs a small signed logical marker message (signed with `kyber_track.key` created on first write in the data directory). Preloaded commits touching only unlogged tables skip WAL flush; without preloading, they wait for flush.
- **Matching:** Matches rows identically to decoded WAL, always carrying the full old row regardless of replica identity.
- **Crashes and standbys:** Crashes truncate unlogged tables (clients resubscribe cleanly); clean restarts preserve them. Standbys cannot read unlogged tables during recovery, so live queries on them run only on the primary.

Commits fall back to waking every live query on the affected unlogged tables when:

- Kyber is not preloaded, or no worker is running for the database;
- server-wide buffered rows exceed `kyber.tracked_memory` (default `64 MB`, reloadable) or 4,096 queued transactions (224 KB startup overhead);
- the transaction is prepared (`PREPARE TRANSACTION`).

## Upgrading and uninstalling

Because the worker's logical slot is temporary, nothing outlives a stopped server or survives past recovery after a crash.

- **Update Kyber:** install the new extension files, restart Postgres, and run `ALTER EXTENSION kyber UPDATE` in each database.
- **Upgrade Postgres (`pg_upgrade`):** install Kyber for the target Postgres major version, preserve `shared_preload_libraries = 'kyber'` if used, and run `pg_upgrade` normally.
- **Uninstall:** run `DROP EXTENSION kyber` in every database, remove `kyber` from `shared_preload_libraries`, restart, and lower `wal_level` if unused.

## What it does

- **The observer (`src/observer.c`):** Walks every query plan executed by the worker. Index and bitmap heap scans record scan-key ranges (using immutable index operators) plus returned row keys; other scans and parallel scans record the whole table (parallel planning activates only after a prior run scanned every table whole). Disables index-only scans. Refuses clocks, `random()`, sequences, system catalogs, temp tables, untracked unlogged tables, foreign tables, and writes with explicit errors.
- **The worker (`src/worker.c`):** One per active database, started on the first `kyber.subscribe`. Holds temporary slot `kyber_worker_<dboid>`, decodes WAL in-process, reruns affected queries in one `REPEATABLE READ` transaction (subtransaction per query or shared-plan family; see [design](https://github.com/reylosql/kyber/blob/main/docs/design.md#inside-the-server)), diffs results, and queues edits into shared memory (`src/delivery.c`). Exits 60 s after the last subscription (5 s without preload). See [the slot](https://github.com/reylosql/kyber/blob/main/docs/design.md#the-slot).
- **The delta path (`src/delta.c`):** Analyzes kept plans, probes individual changed keys or aggregate groups, and merges results into cached query state.
- **Tracked unlogged tables (`src/track.c`):** Trigger capture copies written rows into shared memory at pre-commit and emits a signed logical message replayed in commit order.
- **The output plugin (`src/decoder.c`):** Loaded in-process as `kyber`. Indexes read sets by equality values and returned row keys so commits only check potentially affected queries ([matching at scale](https://github.com/reylosql/kyber/blob/main/docs/design.md#matching-at-scale)).

### SQL functions

| Function | What it does |
| --- | --- |
| `kyber.subscribe(channel, query, params, settings, as_role) → (id, epoch, lease)` | Registers a live query under the caller or an authorized `as_role` with settings that can only tighten worker limits ([design](https://github.com/reylosql/kyber/blob/main/docs/design.md#what-one-live-query-can-do-to-the-others)). Set `kyber.deliver_together = off` to deliver commits immediately rather than grouped per channel ([delivery](https://github.com/reylosql/kyber/blob/main/docs/design.md#delivery)), or `kyber.throttle = 100` to deliver at most once per 100 ms ([throttled queries](https://github.com/reylosql/kyber/blob/main/docs/design.md#throttled-queries)). A newer `lease` indicates older subscriptions were lost. |
| `kyber.next(channel, after, wait_ms, epoch, until_lsn, for_sub) → setof (seq, sub, body)` | Acknowledges through `after` and returns subsequent bodies, waiting up to `wait_ms` (or until `until_lsn` is processed, emitting `{"processed": lsn}` on sub `-1`). Negative `wait_ms` enables pipelined [read-ahead](https://github.com/reylosql/kyber/blob/main/docs/protocol.md#reading-ahead) (`kyber.read_ahead`, default `on`, returning `{"ahead":false}` on sub `0` if invalid). Negative `for_sub` without `until_lsn` requests commit proofs on sub `-1`. Sub `-2` carries deduplicated body aliases (`{"same": ...}`). |
| `kyber.unsubscribe(id)` | Ends a subscription. |
| `kyber.position() → pg_lsn` | Returns a flushed WAL LSN past every currently visible commit, for `sync()`. |
| `kyber.log_standby_snapshot() → pg_lsn` | Primary helper (callable by any role, throttled to 1/s when a standby is connected) to accelerate standby slot creation. |
| `kyber.server() → text` | Returns JSON telemetry for this database's worker and preloaded subsystems (fields below). |
| `kyber.loss_window(table, interval, coalesced) → interval` | Configures a table's loss window (1 ms–1 min; `null`/`0` disables) and optional [coalesced writes](#coalesced-writes). |
| `kyber.loss_window(table) → interval` | Returns the table's loss window (`0` if none). |
| `kyber.expiry(table, column) → name` | Configures automatic row [expiry](#expiry-and-connections) on a `timestamptz` column (`null` disables). |
| `kyber.expiry(table) → name` | Returns the table's expiry column (`null` if none). |
| `kyber.track(table)` | Installs or re-enables triggers to track an [unlogged table](#unlogged-tables). |
| `kyber.open_proxy(lapse) → text` | Opens a connection proxy (default `30 s`, 1 s–1 day) and returns its token ([connections](#connections)). |
| `kyber.renew_proxy(token) → boolean` | Extends a proxy's lapse (`false` if lapsed or closed). |
| `kyber.close_proxy(token) → boolean` | Deletes a proxy, its connections, and cascading rows. |
| `kyber.open_connection(proxy_token) → (id, token)` | Opens a connection under a proxy. |
| `kyber.close_connection(token) → boolean` | Deletes a connection and cascading rows. |
| `kyber.connection_id() → uuid` | Returns the active connection UUID for `kyber.connection` (`null` if unset, error if invalid). |
| `kyber.version() → text` | Returns the installed extension version. |

### `kyber.server()` fields

| Group | Fields |
| --- | --- |
| **Worker & mode** | `preloaded`, `worker` (PID), `waiting` (slot-creation blockers), `epoch`, `standby`, `enabled`, `processed` (LSN) |
| **Queries & runs** | `queries`, `subscriptions`, `reruns`, `parallel_runs`, `helpers`, `helper_runs`, `helper_checks`, `helper_drops`, `batches`, `turns`, `pass_gap_ms`, `gap_waits`, `families`, `family_queries`, `plans`, `checks` |
| **Memory & delivery** | `memory`, `max_memory`, `decoding`, `undelivered_bytes`, `request_bytes`, `evictions`, `recycles`, `last_recycle` |
| **Standby & coarse scans** | `conflicts`, `replay_waits`, `replay_misses`, `coarse`, `coarse_queries` (statement + tables, redacted per `pg_stat_activity` rules) |
| **Delta path** | `deltas`, `probes`, `probe_ms`, `run_ms`, `probe_wait_ms`, `run_wait_ms`, `delta_queries`, `delta_breaks`, `delta_rests`, `delta_rest_holds`, `delta_returns`, `delta_revalidations`, `classifications`, `delta_checks`, `delta_mismatches`, `scrubs`, `off_path`, `off_path_statements` (latest 8 with `why`), `probation_passes`/`probation_failures` (deprecated, gone in 0.2.0) |
| **Aggregates** | `maintained` (group rows from kept states), `folds` (groups re-read), `whole_folds` (full-group reads), `member_seeds` (row-to-group maps built) |
| **Preloaded subsystems** | `loss_windows` (`commits`, `flushes`, `flusher`), `expiry` (`sweeper`, `swept`), `coalesced` (`waiting`, `written`, `dropped`), `tracked` (`waiting`, `queued`, `whole`) |

Read-set text format is documented in `src/kyber.h`; architecture details live in [the design](https://github.com/reylosql/kyber/blob/main/docs/design.md).

## Test

Run the `pg_regress` suite (`test/sql/capture.sql`, `decode.sql`, `decode_error.sql`):

```sh
make installcheck PG_CONFIG=… PGHOST=127.0.0.1 PGPORT=<port> PGUSER=postgres   # pg_regress: test/sql/capture.sql, decode.sql, decode_error.sql
```

See [extension/test/hunt/README.md](https://github.com/reylosql/kyber/blob/main/extension/test/hunt/README.md) for the crash hunt (assertions, ASan/UBSan, hostile inputs, and seeded fuzzing).
