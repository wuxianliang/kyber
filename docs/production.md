# Running Kyber in production

Kyber is a preview that runs inside Postgres. This guide covers settings, role access, post-quantum TLS, standbys, memory sizing, monitoring, and crash recovery.

## The settings to know

| Setting | Default | What it bounds | When to change it |
| --- | --- | --- | --- |
| `kyber.rerun_timeout` | 10 s | Maximum time for one rerun. Exceeding it ends that live query with an error naming the setting. | Lower to what your slowest live query needs. Because each database's worker runs one query at a time, one slow query stalls the rest, unless a helper runs it (below). `0` disables the limit; also configurable [per role](#per-role-limits). |
| `kyber.max_worker_memory` | 1/16 of server RAM | Memory one database's worker may hold (read sets, row hashes, plans, caches). Past it, new queries are refused and growing ones end. | Lower if several databases run live queries, since each worker takes its own sixteenth ([sizing](#sizing-and-memory)). |
| `kyber.max_result_rows`, `kyber.max_result_bytes` | 100,000 rows, 8 MB | Maximum size of a single live query's result. Exceeding either ends the query. | [Page with `LIMIT`](../kybersql/README.md#paging), or raise for larger results. Each rerun buffers its rows' text and sends full results to new subscribers. |
| `kyber.delivery_memory` | 64 MB | Shared memory across the server for results awaiting delivery. Clients falling more than a quarter behind reconnect and resync. | Raise if `evictions` in `kyber.server()` climbs. |
| `kyber.rerun_max_share` | 10% | Share of worker time one live query may consume. At 10%, a 100 ms rerun waits at least 900 ms before running again. Sub-millisecond queries wait only when another query is queued. | Lower to stop a busy query from starving others; raise to keep a query closer to commits. |
| `kyber.rerun_helpers` | 0 | Processes beside the worker that make the runs of 10 ms or more, at most 16, so that [no other live query waits for them](design.md#runs-in-helpers). | Raise to 1 or more where queries that take over 10 ms to run share a database with ones that must stay fast. Each takes one of `max_worker_processes` and the memory of a session of its own. |
| `kyber.delta_path` | on | Enables incremental per-key probing for queries whose rows map 1:1 to a single table ([below](#delivered-states)). | Turn off to force full reruns on every change. |
| `kyber.delta_aggregates` | `maintain` | Controls aggregate updates: `maintain` updates kept group states, `probe` re-reads changed groups via SQL, `off` reruns the whole query. | Set to `probe` or `off` when troubleshooting aggregate results. |
| `kyber.delta_members` | 100,000 rows | Caps how many row-to-group (or join/sublink column) mappings the worker caches when a table's replica identity is neither `FULL` nor covers those columns. Small maps build right after the first run; larger ones build on the first update or delete. | Raise for larger tables, or set `REPLICA IDENTITY FULL` on the table to avoid the map and update aggregates directly. |

Most other settings can stay at their defaults (see [the extension's README](../extension/README.md) for warnings, lock timeouts, delta checks, and pass gap). Only a superuser may change Kyber settings. Apply server-wide changes with `ALTER SYSTEM` and reload so running workers pick them up:

```sh
sudo -u postgres psql -c "ALTER SYSTEM SET kyber.rerun_timeout = '5s'" -c "SELECT pg_reload_conf()"
```

```
ALTER SYSTEM
 pg_reload_conf 
----------------
 t
(1 row)
```

A few notes on applying settings:

- **Loading parameters in a session:** `SHOW kyber.rerun_timeout` returns `unrecognized configuration parameter` until the session loads the library (for example, by calling `SELECT kyber.version()`). Before Postgres 17, run `LOAD 'kyber'` before `ALTER SYSTEM SET kyber.…`.
- **Per-database overrides:** Use `ALTER DATABASE … SET`. Changes take effect when that database's worker next starts.

Postgres's own settings matter too:

| Setting | Why |
| --- | --- |
| `wal_level = logical` | Required before Postgres 19. Postgres 19 turns logical WAL on automatically at the first live query. |
| `max_worker_processes`, `max_replication_slots` | Reserve one worker and one slot per database with live queries, on top of existing usage. [Loss windows](#loss-windows) add one server-wide worker; [expiry](#expiry-and-connections) and [coalesced writes](#coalesced-writes) add one server-wide launcher plus one sweeper per active database. |
| `max_slot_wal_keep_size` | Caps WAL retained by the worker's slot so a lagging worker cannot fill the disk. Past the limit, the worker exits and live queries resubscribe. |

## Access to live queries

By default, any role that can log in may start live queries. You can restrict access to specific roles and apply per-role limits so one role cannot starve others.

### The default

On install, Postgres grants `EXECUTE` on Kyber's functions to `PUBLIC`, so their ACLs start empty:

```text
=# select p.oid::regprocedure as function, p.proacl from pg_proc p where p.pronamespace = 'kyber'::regnamespace order by 1;
                        function                        | proacl
--------------------------------------------------------+--------
 kyber.version()                                        |
 kyber.subscribe(bigint,text,text[],text[],regrole)     |
 kyber.unsubscribe(bigint)                              |
 kyber.next(bigint,bigint,integer,bigint,pg_lsn,bigint) |
 kyber."position"()                                     |
 kyber.log_standby_snapshot()                           |
 kyber.server()                                         |
(7 rows)
```

### Live queries for some roles only

Revoke `EXECUTE` from `PUBLIC` and grant it only to approved roles in each database that has the extension:

```sql
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber TO app;
```

```text
REVOKE
GRANT
                        function                        |                proacl
--------------------------------------------------------+--------------------------------------
 kyber.version()                                        | {postgres=X/postgres,app=X/postgres}
 kyber.subscribe(bigint,text,text[],text[],regrole)     | {postgres=X/postgres,app=X/postgres}
 kyber.unsubscribe(bigint)                              | {postgres=X/postgres,app=X/postgres}
 kyber.next(bigint,bigint,integer,bigint,pg_lsn,bigint) | {postgres=X/postgres,app=X/postgres}
 kyber."position"()                                     | {postgres=X/postgres,app=X/postgres}
 kyber.log_standby_snapshot()                           | {postgres=X/postgres,app=X/postgres}
 kyber.server()                                         | {postgres=X/postgres,app=X/postgres}
(7 rows)
```

Unapproved roles get standard Postgres permission errors from SQL:

```text
shop=> select * from kyber.subscribe(1, 'select id, total from orders order by id');
ERROR:  permission denied for function subscribe
shop=> select kyber.server();
ERROR:  permission denied for function server
```

In `kybersql`, `.watch()` rejects with the exact `GRANT` needed while ordinary queries keep working:

```text
LiveError: This client's role may not use live queries: permission denied for kyber.subscribe(), which this database's administrator has revoked. GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber TO reporting allows it.
```

How the grant behaves:

- **Checked on the calling role.** The role calling `kyber.subscribe` must hold the grant (directly or by inheritance). With `sql.as({ role })`, that is the client's login role — the impersonated role needs no grant, and a role that can only `SET ROLE` without inheriting is refused.
- **Revocation ends active queries.** Revoking `EXECUTE` (or the inherited role membership) terminates that role's live queries on the worker's next pass, leaving other roles untouched:

  ```text
  LiveError: permission denied for function subscribe: role "app" may no longer start live queries, so the ones it started end. GRANT EXECUTE ON FUNCTION kyber.subscribe TO app allows it again
  ```

- **Grant the full schema.** The driver also calls `kyber.next` (to read results) and `kyber.position` (for `sync()`). Without `kyber.unsubscribe`, `kyber.server`, or `kyber.log_standby_snapshot`, queries still run, though the last two help a standby's first worker start on a quiet primary.

### Dumps, updates and reinstalls

| What happens | The lock-down |
| --- | --- |
| `pg_dump`, then `pg_restore` into another database | Kept: the dump carries the `REVOKE` and `GRANT` statements. |
| `ALTER EXTENSION kyber UPDATE` | Kept, as long as the update script replaces functions in place. |
| `DROP EXTENSION kyber`, then `CREATE EXTENSION kyber` | Lost: functions default back to `PUBLIC`, so re-apply the lock-down in the same migration. |

### Per-role limits

Because one worker reruns a database's live queries sequentially, a single slow query holds back every other live query in that database. A superuser can cap a role's reruns:

```sql
ALTER ROLE app SET kyber.rerun_timeout = '5s';     -- a rerun past it ends that live query, saying so
ALTER ROLE app SET kyber.rerun_max_share = 5;      -- each of its queries takes at most 5 % of the worker's time
```

```text
ALTER ROLE
ALTER ROLE
 setrole | setdatabase |                    setconfig
---------+-------------+--------------------------------------------------
 app     |           0 | {kyber.rerun_timeout=5s,kyber.rerun_max_share=5}
(1 row)
```

- **Whose settings apply:** both the role calling `kyber.subscribe` (read at subscribe time) and the role running the query via `sql.as({ role })`. `ALTER ROLE … IN DATABASE` works as usual.
- **Tightest value wins.** A query obeys the strictest setting across the server, database, and both roles; looser role overrides are ignored.
- **Roles cannot raise their own limits.** Only a superuser may set either parameter in a session or via `as.settings`:

  ```text
  shop=> set kyber.rerun_timeout = 0;
  ERROR:  permission denied to set parameter "kyber.rerun_timeout"
  ```

  If Kyber is not preloaded, `SET` succeeds as a placeholder until the library loads, at which point Postgres logs `WARNING:  permission denied to set parameter "kyber.rerun_timeout"` and keeps the role's value.

- **`statement_timeout` is not a ceiling.** It also applies to reruns, but a subscriber can reset it to `0` inside its session.
- **Share is per query.** `kyber.rerun_max_share` bounds each individual query, not the role's combined queries.

A rerun that exceeds its timeout terminates that live query:

```text
LiveError: The live query ran past kyber.rerun_timeout (300 ms)
```

Measured on Postgres 18.6: one role's live query counting 200 million rows alongside another role's live query on a one-row table (write-to-delivery latency for the second role while the count ran, across 3–4 runs per setup):

| Setup | While the count ran |
| --- | --- |
| `kyber.rerun_timeout = 0` | 26,416 to 37,481 ms |
| Lock-down, counting role not granted | 2 to 12 ms; the count is refused |
| `kyber.rerun_timeout = '200ms'` for the counting role | 3 to 17 ms; the count ended at 200 ms, before the write |

With a timeout in place, a role can stall the worker for at most its timeout before its query is terminated.

## Post-quantum TLS

Traffic recorded today could be decrypted once a quantum computer breaks classical key exchange. Because Kyber runs over your client's regular Postgres connections, enabling ML-KEM TLS covers all live-query traffic too.

### The server

Postgres 18 and later support ML-KEM when built against OpenSSL 3.5+ and configured in `ssl_groups`:

```sh
sudo -u postgres psql -c "ALTER SYSTEM SET ssl_groups = 'X25519MLKEM768:X25519:prime256v1'" -c "SELECT pg_reload_conf()"
```

The hybrid `X25519MLKEM768` pairs ML-KEM with X25519, so connections are never weaker than X25519 alone, and older clients fall back to X25519. Postgres's default is `X25519:prime256v1`; Postgres 14–17 accept only one curve via `ssl_ecdh_curve` and cannot offer ML-KEM. The `kyber-postgres` image enables it from Postgres 18 onward.

Verify the negotiated group with OpenSSL 3.5+:

```sh
openssl s_client -starttls postgres -connect db.example.com:5432 -brief < /dev/null 2>&1 | grep group
```

```
Negotiated TLS1.3 group: X25519MLKEM768
```

### The client

On Node 22.20+, 24.5+, or newer (which ship OpenSSL 3.5), `kybersql` offers ML-KEM automatically over TLS. To reject servers that do not negotiate it:

```ts
const sql = postgres(url, { ssl: { ecdhCurve: "X25519MLKEM768" } });
```

Passing an `ssl` object also verifies the server certificate against Node's CAs (or your custom `ca`), and applies to live-query connections too. Connecting to a server without ML-KEM fails with a TLS `handshake failure` alert.

### The certificate

An ML-DSA certificate prevents a quantum computer from impersonating the server, and `kybersql` verifies it normally. Because SCRAM channel binding hashes the certificate using its signature hash — and ML-DSA has none — `kybersql` skips channel binding under the default `channel_binding=prefer` and refuses under `require`. Through Postgres 19, `psql` and other libpq clients fail unless given `channel_binding=disable` (`could not find digest for NID UNDEF`).

## Delivered states

Every state a live query delivers is produced by Postgres in one of three ways:

- **A full run.** The worker reruns the entire statement under the subscriber's role and settings and delivers Postgres's exact output.
- **A delta probe.** For statements whose rows map 1:1 to a single table's rows, the worker runs the statement only for the keys a commit changed and merges the returned rows into the previous state. Unchanged rows carry over.
- **A group update (aggregates).** For queries grouping one table's rows by its columns, a commit identifies the groups its rows left or joined, and only those groups update. The worker maintains `count`, `sum`, `avg`, `min`, and `max` using Postgres's own aggregate functions and re-reads a group's rows when an inverse is unavailable. Other aggregates probe one group at a time ([the design](design.md#the-delta-path)).

Delta-maintained states are continuously verified against full runs. A modified query is checked once `kyber.delta_check_seconds` (60 s) elapses; queries under 50 ms are also checked in idle worker time (`kyber.delta_scrub_share`), often within milliseconds on a quiet server. Until checked, clients see the delta-built state. Any mismatch logs a `WARNING` naming the statement, increments the `kyber.server()` counter, repairs clients with a full run, and disables the delta path for that statement until restart.

## Loss windows

A table can trade bounded durability for faster commits ([the rules](../extension/README.md#loss-windows)). Transactions writing only loss-window tables commit without waiting for disk flush:

```sql
SELECT kyber.loss_window('cursors', '50 ms');
```

- **Crash loss:** at most one window of commits, and only for transactions that wrote nothing else. Postgres's WAL writer flushes on its own within `3 × wal_writer_delay` (600 ms by default), so larger windows have no effect.
- **Live query visibility:** live queries see a commit only after it flushes (within its window). Every delivered state is already durable.
- **Requirements:** Kyber preloaded, plus one `max_worker_processes` slot for the flusher starting at the first loss-window commit.
- **Failover:** commits do not wait for synchronous standbys either, so a failover can also lose up to one window.

## Coalesced writes

Tables updated many times per second by key (cursors, presence) can buffer writes for their loss window and flush only the newest row per key ([the rules](../extension/README.md#coalesced-writes)):

```sql
SELECT kyber.loss_window('cursors', '50 ms', coalesced => true);
```

- **Savings:** one row version per key per window, written in a single commit and seen by live queries as one change.
- **Crash loss:** buffered writes (at most one window while the sweeper keeps up). Clean shutdown flushes them first.
- **Requirements:** Kyber preloaded, one `max_worker_processes` slot for the database's sweeper, and shared memory up to `kyber.coalesce_memory` (64 MB server-wide).
- **Writer visibility:** writes immediately return `INSERT 0 1` and become readable once the sweeper commits them. Writes rejected at flush time by a policy or constraint are dropped, counted, and logged.

## Expiry and connections

Rows can automatically expire at a timestamp column, and per-client rows can disappear when their client disconnects ([the rules](../extension/README.md#expiry-and-connections)):

```sql
SELECT kyber.expiry('sessions', 'expires_at');
```

- **Timing:** expired rows delete within `kyber.sweep_interval` (100 ms) while the sweeper keeps up. Connection-owned rows delete within the proxy lapse plus one sweep after the process dies.
- **Requirements:** Kyber preloaded, one server-wide launcher worker, and one sweeper worker per database with active expirations (all counted against `max_worker_processes`). If no worker slot is free, Postgres logs a message once a minute and rows wait.
- **Cost:** one indexed `DELETE` transaction per table per sweep. Live queries observe each delete as an ordinary commit.
- **Locks and blockers:** tables locked over 1 second wait until the next sweep; on deadlocks the sweeper yields. Rows blocked by a foreign key or trigger remain while others delete. Failures log at most once a minute per table. Database-exclusive DDL (`DROP DATABASE`) stops the sweeper first.
- **Standbys:** configure expiry on the primary; deletes replicate normally.

## Unlogged tables

Rows that do not need to survive a crash (such as presence) can live in unlogged tables and still power live queries ([the rules](../extension/README.md#unlogged-tables)). They write no row WAL, and when Kyber is preloaded, transactions touching only tracked unlogged tables commit without waiting for disk flush:

```sql
CREATE UNLOGGED TABLE presence (user_id int PRIMARY KEY, room int NOT NULL);
SELECT kyber.track('presence');
```

- **Crash recovery:** Postgres truncates unlogged tables on crash recovery; clients resubscribe and see the empty table.
- **WAL overhead:** 136 bytes for a single-row upsert (commit + table marker) versus 190 bytes on a logged table (Postgres 18).
- **Worker cost:** normal matching plus flushing each commit's WAL (since writers didn't wait). At 1,000 single-row commits/s on Postgres 18, that took 86–104 µs/row versus 71–76 µs logged; 1,000-row ticks took 3.7–4.0 µs/row either way.
- **Requirements:** preloading for row-level matching and flushless commits, plus shared memory up to `kyber.tracked_memory` (64 MB server-wide). Without preloading — or past the memory cap — writes wake every live query on the table and commits wait for WAL flush.
- **Signing key:** the first write creates `kyber_track.key` in the data directory to sign each transaction's marker message.
- **Standbys:** Postgres cannot read unlogged tables during recovery, so live queries over tracked unlogged tables run only on the primary.

## On a standby

From Postgres 16 onward, live queries can run on a physical standby instead of the primary. The worker, slot, and memory move off the primary, and a worker crash only restarts the standby.

1. Install Kyber's extension files on both servers and run `CREATE EXTENSION kyber` on the primary (its catalogs replicate).
2. On the primary, set `wal_level = logical` and `kyber.worker = off` to keep live queries off it.
3. On the standby, set `wal_level = logical` and `hot_standby_feedback = on`, streaming from a physical slot on the primary. Set these directly on the standby (`ALTER SYSTEM` on the primary does not replicate).
4. Point the driver's live queries at the standby; all other queries stay on the primary:

```ts
const sql = postgres(primaryUrl, { watchUrl: standbyUrl });
```

A new live query waits for the standby to replay everything committed on the primary when `.watch()` was called, so recent writes and `CREATE TABLE` statements are visible immediately. Both `sync()` and `awaitTxId()` anchor to the primary's position and wait for standby replay (unless a delivery or [proof](design.md#catching-up) already confirmed the commit). Families and the delta path work identically on a standby.

Operational notes for standbys:

- **Recovery conflicts:** conflicts past `max_standby_streaming_delay` cancel only the worker's transaction, not the worker itself; queries rerun automatically.
- **Vacuum:** `hot_standby_feedback` lets a slow rerun hold back vacuum on the primary. Check the primary's `pg_replication_slots` for `xmin` and `catalog_xmin`, held until the worker exits (one minute after the last subscription ends).
- **Disk:** set `max_slot_wal_keep_size` on the standby to cap WAL retained by the worker's slot.
- **Restarts and promotion:** a standby restart, promotion, or lost slot causes live queries to resubscribe cleanly.
- **Stalled replay:** new live queries time out after 10 seconds if standby replay cannot catch up (including when `recovery_min_apply_delay` exceeds 10 s), reporting how far replay reached.
- **Latency:** colocated on the primary's machine, median delivery stays under 1 ms versus under 0.3 ms on the primary ([measured](design.md#on-a-standby)). Across hosts, add replication lag.

See [the design](design.md#on-a-standby) for full details.

## Sizing and memory

Each database with live queries runs one single-core worker. Per-query worker memory scales with result size (measured on Postgres 18.7 with ~100-byte rows):

| Rows in each result | Per live query, delta path off | On it, after a change | Live queries in 64 MB, off, on |
| --- | --- | --- | --- |
| 1 | 6.6 KB | 9.2 KB | 10,000, 7,200 |
| 20 | 9.7 KB | 15.3 KB | 6,800, 4,300 |
| 100 | 12.7 KB | 23.3 KB | 5,100, 2,800 |
| 10,000 | 201 KB | 630 KB | 325, 104 |

How memory adds up in practice:

- **Shared queries and RLS:** subscriptions with identical SQL, parameters, role, and settings share one query in the worker (1,000 clients = 1 query). Separate queries reading the same rows (such as per-user RLS queries) share the worker's row-key index: 24 queries over the same 10,000 rows use 223 KB each.
- **Resident overhead and in-flight runs:** actual worker RSS is roughly `1.5×` what `kyber.max_worker_memory` accounts for, before counting shared buffers. One active rerun sits outside the budget, holding its rows' text (up to `kyber.max_result_bytes`) and output bodies (up to ~4× that).
- **Default budget:** `kyber.max_worker_memory` defaults to 1/16 of host, container, or systemd RAM (minimum 16 MB; 256 MB on a 4 GB machine), checked at worker start and reload and shown as `max_memory` in `kyber.server()`. Because the limit is per database, three active databases can use 3× as much. See [the design](design.md#what-the-worker-holds) for details on automatic worker recycling.
- **Coarse scans:** a query without an index scans its whole table and reruns on every write to it. Watch `coarse` and `coarse_queries` in `kyber.server()` to spot them.

## `kyber.server()`

The `kyber.server()` function returns the current database worker's state as JSON. Any role with `EXECUTE` may call it (everyone until [locked down](#live-queries-for-some-roles-only)); statement text is redacted unless `pg_stat_activity` would show it to the caller. Sample output from the quickstart database after one live query and one update:

```sh
sudo -u postgres psql -Atc "SELECT jsonb_pretty(kyber.server()::jsonb)"
```

```json
{
    "epoch": 847583398177892,
    "plans": 1,
    "checks": 1,
    "coarse": 0,
    "deltas": 0,
    "memory": 2723672,
    "probes": 1,
    "reruns": 2,
    "scrubs": 0,
    "worker": 170,
    "batches": 2,
    "enabled": true,
    "queries": 1,
    "standby": false,
    "decoding": 49024,
    "families": 0,
    "off_path": 0,
    "recycles": 0,
    "conflicts": 0,
    "evictions": 0,
    "preloaded": false,
    "processed": "0/1C7EA40",
    "max_memory": 67108864,
    "delta_breaks": 0,
    "delta_checks": 0,
    "last_recycle": null,
    "delta_queries": 1,
    "request_bytes": 0,
    "subscriptions": 1,
    "coarse_queries": [
    ],
    "family_queries": 0,
    "delta_mismatches": 0,
    "probation_passes": 1,
    "undelivered_bytes": 0,
    "probation_failures": 0,
    "delta_revalidations": 0
}
```

Later fields added after this capture include `probe_ms`, `run_ms`, `probe_wait_ms`, `run_wait_ms`, `off_path_statements`, `pass_gap_ms`, `gap_waits`, `delta_rests`, `delta_rest_holds`, `delta_returns`, `maintained`, `folds`, `member_seeds`, `whole_folds`, `turns`, `parallel_runs`, `replay_waits`, and `replay_misses`.

Key fields to monitor:

| Field | What it says |
| --- | --- |
| `worker`, `waiting` | Worker PID (`0` when stopped) and what it waits on while creating its slot (such as open transactions). |
| `queries`, `subscriptions` | Distinct live queries running in the worker and total subscriptions sharing them. |
| `memory`, `max_memory` | Current worker memory vs. `kyber.max_worker_memory`, in bytes. |
| `coarse`, `coarse_queries` | Count and commonest statements of queries that scanned a whole table (like the quickstart query without an index on `owner`). |
| `undelivered_bytes`, `evictions` | Shared-memory backlog awaiting reads, and clients evicted for falling behind. |
| `delta_mismatches`, `off_path` | Delta results that differed from a full run, and statements removed from the delta path. Both should stay `0`. (`probation_passes` and `probation_failures` are deprecated and removed in 0.2.0.) |
| `recycles`, `last_recycle` | How often and when the worker restarted itself to reclaim permanent Postgres cache memory. |
| `helpers`, `helper_runs`, `helper_checks`, `helper_drops` | [Helper processes](design.md#runs-in-helpers) running now, the runs and delta checks they made, and the results dropped because a table changed meanwhile. |
| `parallel_runs` | Full runs that launched parallel workers ([runs in parallel](design.md#runs-in-parallel)), sharing `max_parallel_workers` and `max_worker_processes` with normal clients. |
| `batches`, `turns` | Batches processed and transactions used (one per batch on a primary; extra turns on a standby after runs calling user-defined functions). |
| `conflicts`, `replay_waits`, `replay_misses` | On a standby: recovery-cancelled transactions, turns that waited for WAL replay, and timeouts that fell back to full runs. |
| `loss_windows` | Preloaded: flushless `commits`, flusher `flushes`, and flusher PID (`flusher`, or `null` when idle). |
| `expiry` | Preloaded: database sweeper PID (`sweeper`, or `null`) and rows deleted since start (`swept`). |
| `coalesced` | Preloaded: server-wide buffered bytes (`waiting`) and writes `written` or `dropped` since start. |
| `tracked` | Preloaded: server-wide unlogged bytes `waiting`, plus transactions matched row-by-row (`queued`) vs. waking whole tables (`whole`). |

See [the extension's README](../extension/README.md) for every field. You can inspect the active statements in `pg_stat_activity` (`backend_type = 'kyber worker'`, and `'kyber helper'` for [its helpers](design.md#runs-in-helpers)), and cancel a stuck rerun with `pg_cancel_backend(pid)`.

## Upgrading and uninstalling

The worker's logical replication slot is temporary, so a stopped server holds none.

- **Upgrading Kyber:** install the new files, restart Postgres so the worker and every session load the same build, and run `ALTER EXTENSION kyber UPDATE`.
- **Major Postgres upgrades (`pg_upgrade`):** install Kyber for the new Postgres version and run `pg_upgrade` as usual — no slot gets in the way.
- **Uninstalling:** run `DROP EXTENSION kyber` in each database, remove `kyber` from `shared_preload_libraries` if present, and lower `wal_level` if nothing else needs it.

Dropping a database fails while its worker holds an active slot, even with `WITH (FORCE)`. Disallow connections first so the worker exits, then drop:

```sh
sudo -u postgres psql -c "ALTER DATABASE waitdemo ALLOW_CONNECTIONS false"
sudo -u postgres psql -c "DROP DATABASE waitdemo"
```

```
ALTER DATABASE
DROP DATABASE
```

With `shared_preload_libraries = 'kyber'` enabled, `DROP DATABASE` works immediately; [the extension's README](../extension/README.md#preloading) lists every preloading difference.

## Worker crashes

Because the worker runs inside Postgres, an abnormal exit (a crash or OOM kill) is treated by Postgres as potential shared-memory corruption: Postgres terminates every session and runs crash recovery, just like any other extension crash. After killing the worker with `SIGKILL` on Postgres 18, the server log read:

```
LOG:  background worker "kyber worker" (PID 69) was terminated by signal 9: Killed
LOG:  all server processes terminated; reinitializing
LOG:  database system was not properly shut down; automatic recovery in progress
```

Unrelated sessions saw `the database system is in recovery mode`. The live query reconnected automatically, resubscribed, and caught up 1.2 s later with a full resync.

To isolate your primary from worker crashes, run live queries [on a standby](#on-a-standby). Keep `kyber.max_worker_memory` bounded so the worker stays clear of the OOM killer. A query that ignores its timeout does not crash the server: the worker exits cleanly, clients resubscribe, and the next worker refuses that query.
