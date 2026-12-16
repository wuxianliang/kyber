# How Kyber's live queries work

A live query re-reads its statement after every commit that can change the result, compares the new rows with the previous ones, and streams only the edits to the client. Both halves live in the `kyber` pure Postgres extension (`CREATE EXTENSION kyber`, plus `wal_level = logical` before Postgres 19): nothing runs outside Postgres except the driver over an ordinary connection, and a server without the extension refuses live queries while explaining what to install.

- **Read half:** the observer records the index ranges each scan covered (as operator terms on any type) and the replica identity keys of returned rows, falling back to the whole table when a scan covers no range.
- **Write half:** one background worker per database decodes WAL on that database's single logical slot.
- **Who reruns:** the worker inside Postgres, using one snapshot per batch and one subtransaction per subscription under its own role.
- **What reaches the client:** only the edits for results that actually changed.
- **Runs on:** Postgres 14 to 19 in preview (some hosted providers disallow arbitrary extensions), and on a physical standby from Postgres 16 onward ([On a standby](#on-a-standby)).
- **Where it stops:** at the server. The application holds each live query in its own process and serves results to clients ([Server-side by design](#server-side-by-design)).

Every state a live query delivers comes from Postgres in one of two ways, so any SQL Postgres runs can be live except for the cases explicitly [refused below](#refused-with-the-reason):

- **Full runs:** the worker executes the whole statement and delivers the exact result Postgres returned.
- **The delta path:** on [the delta path](#the-delta-path), the worker starts from the previous state and replaces every row under a key named by a commit (a row's own key, an aggregate group, or a window partition) with what Postgres's executor returns for that key. Probes run the statement's own plan with one added equality, under the query's role and settings, at a snapshot with nothing undecoded in it. A full `ORDER BY … LIMIT` window that a commit leaves short can take the rows its last run read just past it, each probed the same way under its own key ([The reserve](#the-reserve-past-a-limit-window)). Rows under untouched keys carry over by the same read-set argument that lets a run be skipped, and row positions come from the statement's own sort operators on executor values, with any tie falling back to a full run.
- **Unordered statements:** without `ORDER BY`, SQL leaves row order unspecified, so the result is treated as a multiset. Both the delta path and full runs build its order from the previous state: unchanged rows keep their place, changed rows take the place of an unreturned row under the same key, and any remaining rows go last (for a full run, in the order Postgres returned them). Verification runs compare unordered states as multisets.
- **Verification of delta-built states:** because Postgres did not return a delta-built state whole, full runs check it at each check period (60 s) and during the worker's spare time. Until verified, clients hold the state as built: a query whose run takes under 50 ms is checked within milliseconds on a quiet server, and others within 60 s. Any mismatch is logged, repaired by a full run, and removes the statement from the delta path until the server restarts.

## What a live query delivers

Calling `watch()` resolves once the first result arrives, populating the frozen `initialData` snapshot and the live `data` property that every later delivery updates. No change event fires for the initial result.

Each later delivery emits the events needed to turn the previous result into the new one. The worker sends compact edits, which the driver applies to its held rows before comparing:

- **Lists:** emit `added`, `removed`, and `changed` row events, with each index counted as if earlier events in the same batch had already been applied (matching Firestore's indexing). A result is treated as a list when its Standard Query sets `cardinality` to `many`, or—when no `cardinality` is declared—whenever the output is an array (a one-row statement's value can itself be an array).
- **Single values:** emit one `changed` event carrying the new value and the previous value.
- **Row order:** matches the server for both Standard Queries and hand-written SQL. An `ORDER BY` determines order (with tied rows in full-run order); without `ORDER BY`, rows behave as a multiset positioned from the previous state by both full runs and the delta path.

## Why the extension is required

The observer hooks into Postgres execution, so it sees what actually ran rather than guessing from query text or an `EXPLAIN` plan:

- **Hidden scans:** scans inside row-level security policies and function bodies.
- **Runtime probes:** the exact keys a nested loop probed during execution.
- **Limited scans:** the rows a scan under `ORDER BY … LIMIT` returned before stopping. Under a top-level `LIMIT` over a B-tree index scan, the observer also records where the scan stopped: the last row's value in the first index column that varies. A write past such a window does not reach the query. Any other limited scan keeps its scan keys' range, or the whole table with none, so a write past its window reaches the query, which then finds nothing changed.

Static plans and SQL text miss all of these. Without the extension, live queries could only track table by table, rerunning on every commit to a read table and sending every change over the network ([Measured](#measured)). With the extension, commits reach only the queries whose ranges or returned rows they touched, and only the edits of changed results leave Postgres.

## Inside the server

The first `kyber.subscribe(channel, query, params, settings, as_role)` call in a database starts a background worker for that database. The worker holds the database's single logical slot and decodes WAL in-process through Kyber's output plugin, so registrations take effect between decoded records and commits reach only matching read sets. Subscriptions with the same statement, parameters, role, and settings share a single query—one rerun, one set of row hashes, and edits copied to each subscriber—so 1,000 clients watching one chat room cost one rerun per message.

### Batching, scheduling, and kept plans

When commits reach live queries, the worker reruns them inside the server in bounded batches:

- **Queue priority and batch caps:** cheap queries run first, followed by queries that have not run yet, then expensive queries (10 ms or more) running alone in their own batch, all oldest-first. Unrun queries jump to the front after waiting 50 ms so constantly dirty cheap queries cannot starve a new subscription's first result. Each batch runs up to 1,000 queries or 50 ms in a single `REPEATABLE READ` transaction sharing one snapshot; remaining queries wait for the next batch so no snapshot holds vacuum back for long and no batch buffers more than its own results.
- **Role and transaction isolation:** each query runs read-only in its own subtransaction ([on a standby](#on-a-standby), at its own settings nest level) under the query's role and that role's session settings ([below](#the-settings-a-rerun-runs-under)), so row-level security filters each query as that subscriber.
- **Kept plans and invalidation:** plans persist across reruns and are shared by all queries with the same statement, role, settings, and parameter types. After any cache invalidation that could change parsing (naming a read relation, a composite type in values, or no relation at all), a fresh parse verifies that inferred parameter types still match. A new query's first run reuses that plan when verified since the last such invalidation—parsing infers types from the statement and catalog, never parameter values—and otherwise parses fresh.
- **Placeholder settings in plan keys:** placeholder settings not defined by any module (`request.jwt.claims`, `app.user`) key by setting name alone, letting 1,000 identities share one plan because Postgres does not read them during planning and functions reading them execute later. The exception is a database function marked `IMMUTABLE` reachable through views, policies, or SQL function bodies: because the planner folds its result into the plan, each setting value keeps its own plan.
- **Observer read-set reuse:** the observer captures what each rerun read. When the read set's keyed text hash matches the previous run, it stays registered unchanged, and only commits invisible to the run's snapshot are treated as new.

### Plan families

Queries in the same batch that share a kept plan can execute together as a family, paying executor startup, subtransaction overhead, capture setup, and plan lookup once:

- **How a family runs:** one executor state runs inside one subtransaction once per query, updating parameters and placeholder settings and resetting every plan node between queries. Each query keeps its own row order, `LIMIT`, row/byte/time limits, and read set, with no SQL rewriting. A table the plan itself scans whole—such as a bitmap scan stepping through array elements on a hash index, where the scan key holds only the last element—is still read whole for every query in the family and every key in a probe.
- **Eligibility:** families run only when the plan cache already picks a generic plan for every run and nothing one query executes can affect the next. After inlining, the plan may call only non-volatile built-in functions, with no domain checks and parameters read without them (a `STABLE` PL/pgSQL function can call `set_config`, which only a rollback undoes). Plans with startup partition pruning (which would prune using the first query's parameters) or `FROM` functions and `WITH` queries (which re-evaluate only on plan parameter changes) do not join families.
- **Bounds and error handling:** a family runs for at most 5 ms, 256 queries, or 4 MB of rows so deliveries do not wait long, and excludes any query previously seen taking 10 ms or more. A timeout, cancel, or lock ends only the active query with its own error or wait. Any other error stops the family: earlier queries keep their results, and the failing query reruns alone to report its exact error. On a standby, an error discards the entire family's work and reruns the first query alone. The `kyber.server()` function reports `families` and `family_queries`.

### Row diffing, leases, and lifecycle

Between runs, the worker minimizes both memory and vacuum impact while delivering edits over shared memory:

- **Linear-time keyed hashing:** each result is diffed against the previous one by row content (and repeated rows by occurrence) using a hash table, taking time linear in row count. The worker retains only a 16-byte hash per row—never row text, which clients already hold—so edits need only positions and new rows. To prevent accidental or crafted collisions from hiding changes, the hash is 128-bit SipHash-2-4 with a secret per-worker random key rather than the digest's FNV-1a. Measured on an M1 Max, it costs ~25 ns plus 0.67 ns/byte (~80 ns for a 100-byte row, matching FNV-1a).
- **Edits and joining queries:** edits (remove at, add at, move from to) flow through a shared-memory queue ([Delivery](#delivery)) that `kyber.next(channel, after, wait_ms, epoch)` reads while waiting on a condition variable. Joining an already-running query triggers a rerun so the new subscriber gets a full up-to-date first result. A rerun with no changes still reports the commits it observed in an empty edit.
- **Role checks and 60-second leases:** subscribers may subscribe only as roles they can `SET ROLE` to. Clients acknowledge progress via `after`, and any channel making no progress for 60 s (neither acknowledging nor caught up) is dropped so stalled callers cannot pin memory forever. When a paused or starved client calls `kyber.next` again, it learns its lease lapsed, drops stale state, and resubscribes every query. If its next call is `kyber.subscribe`, a newer returned `lease` signals that earlier subscriptions were lost.
- **Zero vacuum hold while waiting:** leases and acknowledgements live in shared memory with no row locks or transaction IDs. Outside a transaction block at `READ COMMITTED` (as the driver calls it), `kyber.next` releases its `xmin` while waiting; any enclosing statement keeps its snapshot and `xmin` so it can continue reading.
- **Restarts and idle shutdown:** all worker query state lives in memory. On restart, the worker's timestamp-based `epoch` advances (including across server restarts, which recreate shared memory), prompting clients to resubscribe from scratch while `sync()` waits for fresh results. One minute after its last subscription on a primary—or five seconds [without the preload](#without-the-preload)—the worker exits and drops its logical slot, since an active logical slot blocks `DROP DATABASE` even `WITH (FORCE)`.

### Output plugin loading, catalog caches, and decoding flags

Three Postgres internals require explicit coordination inside the single-process worker:

- **`output_plugin_libraries`:** on minor releases from 2026 onward that enforce `output_plugin_libraries`, the worker temporarily adds `kyber` for its own session while creating decoding contexts and restores the original value before running queries. Only a superuser can create the extension and could configure the list anyway, so `CREATE EXTENSION` stays the complete install.
- **Shared catalog caches:** the worker decodes historical commits and runs current queries in one process sharing one set of catalog caches. While a catalog change is committed but not yet decoded, a rerun caching a new column type would corrupt decoding of an older row (reading an old `int` as a `text` length crashed the server), and decoding caching the old layout would leave reruns stuck with it. From an invalidation until decoding passes that WAL position, the worker clears its caches between decoding and rerunning—just as SQL decoding functions do—causing replans only during that window.
- **New-slot DDL failures:** any decoding error ends the worker so clients resubscribe on a fresh slot. Under sustained DDL bursts, Postgres itself fails on ~2 in 1,000 new slots (`could not map filenumber`, `unexpected duplicate for tablespace`, `pg_attribute catalog is missing`), with or without Kyber, because catalog commits during snapshot building are omitted from early snapshots. Recovery costs one worker restart and misses nothing because every query's first run happens after the slot exists.
- **`PROC_IN_LOGICAL_DECODING`:** creating a decoding context flags the process with `PROC_IN_LOGICAL_DECODING`, excluding it from vacuum horizons so rerun snapshots would not protect rows they read. The worker clears the flag once and decodes without it (as SQL decoding functions do), holding no `xmin` during decoding.

## The settings a rerun runs under

Reruns execute under the same settings a login session for that role and database would receive, keeping `watch()` results identical to ordinary queries. The worker connects as the bootstrap role, clears anything that login read from `pg_db_role_setting`, and keeps only server-level settings so no query inherits the bootstrap role's `search_path`.

### Setting precedence and reloads

Each run applies settings locally in the same order `process_settings` uses at login, with later entries winning:

1. `ALTER ROLE ALL`
2. `ALTER DATABASE`
3. `ALTER ROLE`
4. `ALTER ROLE … IN DATABASE` (for the query's role)
5. Subscriber `settings` passed to `kyber.subscribe`

Caching, plan isolation, and reloads follow three rules:

- **Invalid values and caching:** invalid values are skipped just as a login skips them with a warning. The worker caches its database's catalog rows in memory, so a role with no custom settings costs one hash lookup.
- **Plan keys and roles:** plans are keyed per role and include subscriber settings so differing `search_path` values never share a plan; using `sql.as({ role })` applies that role's login settings, unlike `SET ROLE`.
- **Reloads and timeouts:** config reloads reach running queries because the worker preserves server settings with their pre-login sources so `ProcessConfigFile` updates them. Reloads have no commit, so `sync()` does not wait for them. A role's `statement_timeout` is honored per run.

### Driver startup parameters

Because the worker cannot inspect another client session, the driver forwards its connection startup parameters through `settings`:

- **Forwarded sources:** `connection: { search_path: "app" }`, URL query parameters and `options` (`-c name=value`, `--name=value`), and `PGOPTIONS`, in the order Postgres applies them.
- **Formatting and precision:** the server-reported `TimeZone`, the full `DateStyle`, and the `extra_float_digits` the driver pins on its connections. Because client `ISO` sets only the display style, the login's date order stays intact so a role or database `DMY` cannot alter date parsing, and pinned `extra_float_digits` prevents dropping float precision.
- **Server-native text output:** the worker pins no date or interval style of its own, so `::text` casts and `lc_monetary` match plain queries. Clients with identical options share a query; clients with different options get separate ones.

### Settings not honored

Some settings cannot safely cross from a client session into the shared worker:

| Setting | What happens | Why |
| --- | --- | --- |
| `SET` run on a connection (`sql.query("set search_path = app")`) | Not seen | A pool's connections differ and the driver does not parse statements; say it in `connection` or `as.settings` |
| The startup parameters of a postgres.js client made elsewhere | Not seen | The driver did not make it; say them in `as.settings` |
| `role` and `session_authorization`, from the catalog | Not applied | The query's role is fixed at `kyber.subscribe`, which a login with `ALTER ROLE … SET role` has already taken |
| `kyber.*`, from the catalog | Not applied to a run | They limit the worker, not a session: a database's are read when its worker starts, and a role's by `kyber.subscribe` |
| `client_encoding` | Ignored | Values are compared in the server's encoding; rows reach a client through `kyber.next`, in that connection's |
| `transaction_timeout`, `exit_on_error` | Ignored | They end the session, which here is the worker every subscriber in the database shares; `kyber.rerun_timeout` and `statement_timeout` bound each run |
| `work_mem`, `hash_mem_multiplier` above the server's | The server's | A run's settings can only tighten what the worker holds |
| `session_preload_libraries`, `local_preload_libraries` | Not loaded | A login loads them once; a role's would stay in the worker for every other role |
| A setting only a login can take (`log_connections`), in `connection` | The live query is refused, with the server's reason | It cannot be changed after a connection starts |
| An option other than `-c` in `options` | The live query is refused | It has no setting to send |
| `SET x TO DEFAULT` or `RESET` in a function's body | The server's value, not the role's | A run's role settings are local; a login's are its session's default |
| `current_setting('app.x', true)` where nothing sets it, once any run in this worker has set `app.x` | `''` where a new session reads `NULL` | Postgres cannot remove a placeholder setting from a process. An ordinary session has this after its first `SET LOCAL`, and policies usually write `nullif(current_setting('app.x', true), '')` for it |

## Who may start a live query

By default, any role that can log in can start a live query because installation grants `EXECUTE` on all `kyber` functions to `PUBLIC`. Restrict access with standard function privileges:

```sql
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA kyber TO app;
```

Access control follows these rules:

- **Required privilege:** the role calling `kyber.subscribe` must hold `EXECUTE` on it (directly or through role inheritance); the target role named in `as_role` does not need it.
- **Revocation:** if a role loses `EXECUTE` (directly or via revoked membership), the worker terminates all live queries that role started on its next pass with the reason, while other roles' queries continue undisturbed.
- **Supporting functions:** the driver also calls `kyber.next`, `kyber.position`, `kyber.unsubscribe`, `kyber.server`, and (with a standby) `kyber.log_standby_snapshot`, so a lockdown should grant all of them. Without `kyber.next` no results arrive; without `kyber.position` `sync()` fails; without the last three, live queries continue running.
- **Dump and upgrade persistence:** both `pg_dump` and `ALTER EXTENSION … UPDATE` preserve custom grants (as long as update scripts replace functions in place), whereas `DROP EXTENSION` followed by `CREATE EXTENSION` resets grants back to `PUBLIC`.

## What one live query can do to the others

Because one worker session serves every subscriber in a database sequentially, reruns are bounded by limits only a superuser can change (via `ALTER SYSTEM` and reload, or `ALTER DATABASE … SET` for the next worker). Superusers can also tighten `kyber.rerun_timeout` and `kyber.rerun_max_share` per role with `ALTER ROLE … SET`—applied from both the subscribing role at subscribe time and the execution role dynamically—with each query bound by the tightest of the worker, subscribing session, and role limits so no subscriber setting can loosen them.

| Setting | Default | What it does |
| --- | --- | --- |
| `kyber.rerun_timeout` | 10 s, 0 for none | A rerun that passes it ends its live query with an error naming the setting. A lower `statement_timeout` in the subscriber's settings applies too; none lifts it. A subscriber can lift a `statement_timeout` its role was given, as in any session, so a role's bound is this setting, not that one. |
| `kyber.rerun_warn_after` | 1 s, 0 for never | A rerun that takes this long warns its subscribers, which the driver logs, and the server's log, as a `WARNING` naming the statement's hash, its time and the start of its text. Each subscription hears it at most once a minute, and the log at most once a minute for each statement. |
| `kyber.rerun_delay_warn_after` | 5 s, 0 for never | A query a commit reached that its share or a lock has held back this long warns its subscribers while it waits, and the server's log, as for a slow rerun: its result is that far behind its commits. |
| `kyber.rerun_lock_timeout` | 50 ms, 0 for none | The longest a rerun waits for a lock. A rerun that waits this long is no failure: the query stays dirty, tries again 200 ms later, twice that each time after up to 5 s, and its subscribers see nothing until it runs. A query on the delta path whose run was put off so tries again as a run, since the commits it was to answer may have reached a table no probe reads from, though a change to its driving table comes first. |
| `kyber.rerun_max_share` | 10 %, 100 for none | The most of the worker's time one query's reruns may take: at 10, a rerun of 100 ms runs again no sooner than 900 ms later, however many commits reached it. A query whose reruns take under 1 ms waits only while another query waits for the worker. Set for a role, it bounds each of that role's queries, not the role's queries together. |

Timeouts, cancels, and visibility follow Postgres's own mechanisms:

- **Wall-clock timeout:** the timeout uses Postgres's statement timer, armed after subscriber settings. Because it tracks wall-clock time, CPU contention can time out a query that would otherwise finish.
- **Cancellation:** calling `pg_cancel_backend` on the worker cancels the currently executing rerun just like a timeout, and does nothing when idle because cancels are held off outside reruns so errors cannot kill the worker. Slot creation is the one exception so recovery can cancel that wait—cancelling there ends the worker cleanly, live queries wait, and the next worker takes over.
- **Inspection and coalescing:** `pg_stat_activity` shows the active statement without parameters (to roles permitted to read other roles' queries) and `idle` between batches. Commits arriving while a query is already rerunning mark it dirty once.

### A cheap query alone

The CPU share limit prevents one query from starving others, but enforcing it when nothing else is waiting would leave the worker idle and unnecessarily batch commits. A query whose reruns take under 1 ms therefore skips its share cooldown unless another query needs the worker:

- **When cooldown still applies:** skipped only when no other query is due and no non-yielding check is waiting. Lock backoffs are never skipped, and a query grouped with a slower query on the same client still waits for that slower query.
- **Measuring under 1 ms:** uses the minimum of the last two reruns or probe turns so a single slow spike cannot penalize a cheap query (a cold 9 ms first rerun at 1% share previously delayed a 0.1 ms query by 900 ms). A first rerun counts as cheap, letting an expensive query run a second time immediately when alone.
- **Wait accounting:** skipped cooldown time is deducted from `run_wait_ms` and `probe_wait_ms`.
- **Stall protection and CPU scheduling:** each rerun or probe turn is charged at most twice its previous duration plus 10 ms so one stall cannot impose a 9× penalty. On Linux, kernel CPU run-queue delay from `/proc/self/schedstat` is excluded so a 0.1 ms rerun delayed 10 ms on a busy host is not deferred for 90 ms; I/O, lock, and sleep wait times remain charged.

Benchmark results for one row written at a steady rate with one live query on Postgres 18.7 (M1 Max, load 21–27, three runs each, `KYBER_BENCH_PLAYERS=1 KYBER_BENCH_ZONES=1` in [`kybersql/bench/ticks.ts`](../kybersql/bench/ticks.ts)):

| Writes a second | | Writes the query showed | Commit to event, p99 | Worker's share of its core |
| --- | --- | --- | --- | --- |
| 960 | before | 85 to 87% | 1.7 to 2.6 ms | 3.8 to 5.0% |
| 960 | now | 99.6 to 100% | 0.4 to 1.8 ms | 4.2 to 4.7% |
| 1,920 | before | 63 to 66% | 1.5 to 2.4 ms | 5.6 to 6.9% |
| 1,920 | now | 99.5 to 99.9% | 0.5 to 1.9 ms | 6.3 to 8.1% |

### The pass gap

Every worker pass pays fixed overhead shared by all commits in that pass: starting a transaction, taking a snapshot, catching up before probes, and revalidating kept plans. When decoded transactions with changes arrive at two or more per `kyber.pass_gap_ms` (measured with a count decaying over ten gaps), a pass that did work waits until that interval elapses from its start so incoming commits coalesce into the next batch; on a quiet server nothing waits. The `kyber.server()` function reports `batches` and the active `pass_gap_ms`.

Measured on Postgres 18.6 (M1 Max, load 20–40, 10,000 live 10-row lists on the delta path unless noted, each write reaching one query, two runs each):

| Writes a second | Gap | Worker CPU per write | Commit to reflected, p50 / p99 |
| --- | --- | --- | --- |
| 200 | 0 | 62-69 µs | 1.0 / 5-8 ms |
| 200 | 5 ms | 61 µs (nothing to gather, nothing waits) | 1.0 / 6 ms |
| 1,000 | 0 | 41-42 µs | 0.9 / 5 ms |
| 1,000 | 5 ms | 26-28 µs | 4.7-5.2 / 10-13 ms |
| 5,000 | 0 | 32.5-32.7 µs | 0.9-1.0 / 15-50 ms |
| 5,000 | 5 ms | 17.4-17.8 µs | 5.3 / 13-23 ms |
| 1,000, off the path | 0 | 60-61 µs | 0.9 / 8-21 ms |
| 1,000, off the path | 5 ms | 43-45 µs | 4.6-4.9 / 9-17 ms |
| 1,000, `LIMIT 10` of 30 | 0 | 40-42 µs | 0.9-1.0 / 6-20 ms |
| 1,000, `LIMIT 10` of 30 | 5 ms | 30 µs | 4.9-5.1 / 15-18 ms |

From roughly 1,000 writes/s upward, a 5 ms gap cuts one-third to nearly half of worker CPU while adding about the gap duration to median latency.

With the default `kyber.pass_gap_ms = -1`, the worker enables a 5 ms gap adaptively based on core utilization and batching efficiency:

- **Core-share hysteresis:** enables 5 ms when passes consume 20% or more of a core over the last second (and some passes collect two or more commits), and disables it below 8% or when passes see only one commit. Measuring core share reflects both hardware speed and query cost automatically, and spacing the thresholds more than 2× apart prevents oscillation when enabling the gap halves CPU usage.
- **Sequential-writer detection:** a gap saves CPU only when concurrent commits arrive during the wait, whereas a writer waiting for each reflection before committing again sends one commit per pass regardless. The worker therefore tracks the share of the last ~50 non-empty passes that collected two or more commits, enabling the gap only at 5% or higher—concurrent writers hit roughly 1 in 6 passes at 5,000 writes/s, while sequential writers stay at zero.

Measured on Postgres 18.7 on the same machine at load 5–15 using [`kybersql/bench/pass-gap.ts`](../kybersql/bench/pass-gap.ts):

| Writes a second | Gap | Worker CPU per write | Worker's share of its core | Commit to reflected, p50 / p99 |
| --- | --- | --- | --- | --- |
| 1,000 | -1: none | 77 µs | 8% | 0.3 / 3.4 ms |
| 3,000 | -1: none | 45 µs | 14% | 0.2 / 3.2 ms |
| 5,000 | 0 | 38 µs | 19% | 0.2 / 3.1 ms |
| 5,000 | 5 ms | 19 µs | 9% | 3.8 / 6.6 ms |
| 7,000 | 0 | 37 µs | 26% | 0.2 / 3.8 ms |
| 7,000 | 5 ms | 19 µs | 13% | 4.4 / 38 ms |
| 7,000 | -1: 5 ms | 17 µs | 12% | 3.9 / 6.4 ms |

Two windows saw a 38–43 ms p99 (once with the gap and once without) while host load spiked—machine tail latency that the gap neither causes nor cures. At 5,000 writes/s this host sits right on the threshold, so the worker engaged the gap for most of the window.

Sequential-writer test on Postgres 18.7 (same machine, load 18–23, [`kybersql/bench/scale.ts`](../kybersql/bench/scale.ts), one writer waiting for each update across 10,000 live queries, three runs each):

| `kyber.pass_gap_ms` | Gap in force | Commit to reflected, p50 / p90 / p99 |
| --- | --- | --- |
| -1, before this rule | 5 ms | 0.8–1.0 / 7.0 / 7.3–7.7 ms |
| -1 | none | 0.4 / 0.5–0.6 / 1.2–1.9 ms |
| 0 | none | 0.4–0.5 / 0.6–0.9 / 1.6–5.4 ms |

### Migrations and table locks

While an `ALTER TABLE` waits for its lock, new queries on that table queue behind it. Measured on Postgres 18 with a migration queued behind a long transaction:

- **Migrations are not delayed:** queued reruns sit behind the migration, which still ran ~1 ms after the blocking transaction ended at every lock timeout (including 0).
- **Unrelated tables stay live:** without a lock timeout, a queued rerun stalls the entire worker so live queries on other tables receive nothing until the migration finishes. With `kyber.rerun_lock_timeout = 50ms`, unrelated tables keep a 0.6 ms median.
- **Conditional lock probe:** the first lock timeout makes reruns over the next 5 s attempt a conditional lock on each kept plan's tables first, failing immediately while a migration is queued so 2,000 queries on the blocked table cost zero wait each. Values from 1 ms to 1,000 ms all keep unrelated medians under 1 ms and bound worst-case wait by roughly the timeout; 50 ms lets ordinary brief locks pass without retries.
- **Delta path probes:** probes encounter the same locks and defer the same way ([The delta path](#the-delta-path)).

### Isolation between reruns

Every rerun rolls back its subtransaction when finished (on a standby, its transaction—shared only with runs that leave no state—and its local settings nest level), with explicit resets for state that survives rollback:

- **Undone by rollback:** setting changes (`set_config(…, false)`, including `search_path`), cursors, transaction-level advisory locks, and `NOTIFY`. Background workers refuse `LISTEN`, read-only mode refuses writes, and Postgres refuses `SET ROLE` and `SET SESSION AUTHORIZATION` under a changed user ID.
- **Reset after each run:** session advisory locks (`LockReleaseSession`), prepared statements, and the `random()` seed. Inside a rerun, `is_superuser` reflects the query's role rather than the worker's superuser identity, and `session_user` is refused because a client using `SET ROLE` expects its login user there.
- **Refused cross-run state:** `dblink` is refused at call sites because its connections outlive rollback and would run under another subscriber's login. Replication-slot functions (including aggregate final or support functions) are refused at plan time for all callers because the worker holds a slot and some assert no slot is held before checking privileges; anything else acquiring the worker's slot would crash the server (without assertions, the worker exits cleanly and the next worker refuses that query).
- **What cannot be reset:** any custom placeholder setting name referenced by a rerun stays defined as `''` for the worker's lifetime, so `current_setting('app.user', true)` returns `''` instead of `NULL` afterward, just like a pooled connection (write `nullif(…, '')` to handle both; values never leak across runs). Process-scoped extension state—such as `plpython`'s `GD` or `plperl`'s `%_SHARED` (scoped per role, not per identity)—cannot be reset by Kyber.

### Subscriber setting bounds

Subscriber settings apply only to that query's reruns and can never exceed the worker's own limits:

- **Tightened only:** `work_mem` and `hash_mem_multiplier` can only be lowered below the worker's values because an active run sits outside `kyber.max_worker_memory`. Similarly, `max_parallel_workers_per_gather` can only be lowered below the role's login default (0 forces serial execution; see [Runs in parallel](#runs-in-parallel)). A `SET` inside a statement or function body can still raise them, bounded only by the rerun timeout.
- **Session-ending settings blocked:** `transaction_timeout` and `exit_on_error` would kill the shared worker, so Kyber ignores them in subscriber settings, config files, and `ALTER DATABASE`. A function that sets either and kills the worker is refused by the next worker, just like a query ignoring its timeout.
- **Other settings:** `enable_indexonlyscan` is overridden by the capture after subscriber settings; `temp_buffers` has no effect because temporary tables are refused; planner settings (`enable_*`, `jit`, `join_collapse_limit`) change only query cost within its timeout and share; and `maintenance_work_mem` and `logical_decoding_work_mem` have no reader inside a rerun subtransaction. Plan-dependent results (`EXPLAIN` inside a function, `row_number() over ()`, or `LIMIT` without a total order) can still differ because the worker's plan may differ from a client's.

### What the timer cannot reach

Postgres enforces timeouts only at interrupt checkpoints, so Kyber guards the places where execution can run long without checking:

- **Plan inspection:** the observer inspects plans by walking plan nodes with interrupt checks rather than printing plans, so large folded constants (literals or custom-plan parameters) add no overhead.
- **CTE inlining protection:** Postgres's planner does not check interrupts during CTE inlining—1,000 chained CTEs consume minutes and gigabytes, and 30 branching CTEs that each reference the previous twice run far longer, stoppable only by `SIGKILL` (which restarts the server). Rerun planning therefore forces CTE materialization past 100 CTEs or 100 copies without changing results.
- **Uninterruptible functions and giant statements:** some functions omit interrupt checks—filtering a 40,000-element `jsonb` array against another ran 9.7 s under a 1 s `statement_timeout` even in a plain session, and a 30,000-CTE statement (~1 MB of text) spent ~17 s before checking. Other tested shapes (nested subqueries, `UNION ALL`, sublinks, joins, long `OR`s and `IN` lists) hit a 300 ms timeout within ~100 ms.
- **Overrun watchdog:** any query that exceeds its timeout by 10 s or by 2× its limit (whichever is greater)—whether it caught `EXCEPTION WHEN query_canceled` or never checked interrupts—cleanly terminates the worker. The next worker refuses that query, and clients resubscribe.

### Serial-worker limits and delay floors

Because one serial worker serves a database, a query just under `kyber.rerun_timeout` delays other queries while it executes, unless [a helper](#runs-in-helpers) runs it:

- **Latency under slow neighbors:** measured alongside 700 ms queries under continuous writes, a cheap query's median stayed at 1 ms with 1 or 5 slow queries, rose to 600 ms from 10 onward (once slow queries saturated the worker), and had a worst wait of ~1.4 s with 20 slow queries (two runs, not their sum). Setting `kyber.rerun_timeout = 0` removes the 10 s cap—a 30 s rerun stalls the entire database for 30 s, showing no error a plain query would not raise.
- **Per-subscription delay floors:** a query deferred for more than 50 ms by its CPU share or a lock holds back only its own subscriptions. The worker publishes overall progress alongside per-subscription and per-channel floors; the driver passes its subscription ID to `kyber.next` for `sync()` and `awaitTxId()`, preventing unrelated queries from waiting (1–2 ms on Postgres 18 vs. 4.0 s without floors behind a 3.6 s deferred query). Clients not naming a subscription use their channel's floor, as do deferred subscriptions past the 512-entry database floor cap.
- **Catalog sweeps and deferred queries:** after a catalog change, `sync()` waits only for its own query's rerun, not deferred ones. The sweep completes without deferred queries, which report zero progress for their subscriptions and the database position until they run—they cannot report the commit they would show because the worker ingests the catalog message only after decoding past the requested position.

## The delta path

When a statement's result is a row-by-row function of one driving table, a commit touching that table changes only the output rows produced by the modified driving rows. Instead of rerunning the entire query, the worker probes Postgres for those changed keys alone and merges the returned rows into the held result (`extension/src/delta.c`):

- **How a probe is built:** Kyber takes the statement's rewritten parse tree and adds the changed row's replica identity key as a parameter in the first security condition on the driving table, so it runs before any RLS policy and can use an index regardless of what else the statement calls.
- **Native execution:** Postgres plans the probe once, and the worker reuses one executor across keys (across queries like a family, or one query at a time when user-defined functions are present), leaving filters, policies, target expressions, output functions, TOAST, virtual generated columns, domains, collations, and session settings to Postgres under the query's role.

### Eligibility and probe execution

Classification inspects the kept plan's rewritten query tree, so it applies to any SQL from any driver. A statement takes the delta path when all of the following hold:

- **Single driving table:** it is one `SELECT` referencing the driving table once (including inside policies, sublinks, and subqueries) on a non-nullable side of all joins—directly or through a view, `FROM` subquery, or `WITH` query (each following the same rules except `ORDER BY`, with no `LIMIT`) that exposes the key columns unchanged. An inlined SQL function in `FROM` counts as such a subquery (its planned body), while PL/pgSQL, `SECURITY DEFINER`, `STRICT`, and `SET`-clause calls remain opaque and run whole. Runtime capture must confirm the table (or each partition) is scanned once, function bodies included, or the query falls back to runs.
- **Row-independent clauses:** it has no set operation other than an eligible `UNION` or `UNION ALL` ([below](#union-union-all-and-keyless-tables)), no recursive or data-modifying `WITH`, and no `OFFSET`, row locking, set-returning target, or volatile function, so no output row depends on another driving key or earlier row positions. Statements with aggregates or `DISTINCT` use [group keys](#aggregates-and-distinct), and window functions use [partition keys](#window-functions).
- **Table and replica identity:** the driving table is an ordinary table with no inheritance children, or a partitioned table whose partitions are ordinary tables with matching column names and attribute numbers (so changes decode with the same column numbers). Each table or partition must have a replica identity covering every key column (`FULL` or a valid unique index of built-in or enum types), since modifying a key column outside the identity logs no old key. Under `REPLICA IDENTITY FULL`, the key is the primary key—or every stored column if none exists—and key columns must appear in the target list so output rows identify themselves by key bytes.
- **Total ordering:** any `ORDER BY` references target columns and imposes a total order on the run's rows (no two rows indistinguishable to the sort operators). A standalone call to an inlined SQL function (`select * from f($1)` with no outer `WHERE`, join, or `LIMIT`) inherits its body's `ORDER BY` when all sort columns are projected, since Postgres plans it as a scan preserving body order.
- **Unordered queries:** without `ORDER BY`, the statement must also have no `LIMIT` and nothing in `FROM` that imposes a visible order (a function call, or a subquery, view, or `WITH` query with `ORDER BY`), treating the result as a multiset ([below](#unordered-results-and-limit-windows)).
- **Multi-row benefit:** statements whose `WHERE` pins a unique index with equalities (returning at most one row) stay on full runs, since a full run costs the same as a probe (50–52 µs per write vs. 49–51 µs at 10,000 queries) without merging, ordering, or windowing.
- **Multi-key executor reuse:** the probe plan must contain no volatile functions after inlining and no startup partition pruning (partitioned probes disable pruning to search each partition's index, weighed by the cost rule). Built-in-only plans share one executor across every query on the statement; plans calling user-defined database functions (including in policies or inlined bodies) or domain checks probe one query's keys per subtransaction (on a standby, per settings nest level), rolling back and resetting session state before the next query so side effects (such as a `STABLE` PL/pgSQL function calling a volatile `SET` or `PREPARE`) affect only that query's remaining keys and never another identity. Any violation sends the statement's queries back to full runs until reclassified.

### Read-set growth during probes

Changes to joined tables or sublink tables probe as described below, while everything else the statement reads stays in its read set and triggers a full run—as does any commit reported at registration that the run did not see:

- **Incremental capture:** anything a probe reads beyond the driving table that is not yet in the read set (such as a new join partner or rows touched by a correlated subquery) joins the read set, immediately reporting any commit invisible to the probe's snapshot. Tables already watched whole and row keys already present are skipped, so a group probe reading joined rows by key adds nothing if the last run read them all.
- **Bounded growth:** once probe additions reach the size of the last run's read set (minimum 8 kB), the query performs a full run to rebuild its read set from scratch. Read sets therefore grow to at most twice a run's size while amortizing rerun cost across many probes.
- **Zero-capture single-table probes:** probes whose plans name only the driving table skip capture overhead while counting nested executors. If a built-in SPI function (`table_to_xml`, `schema_to_xml`, or `database_to_xml` on a row value) starts an unlisted executor, the query falls back to a run and future probes on that statement enable capture.

### Classification and plan revalidation

Every query sharing a kept plan shares one classification, which stays valid while the plan cache holds that plan unchanged:

- **Per-batch revalidation:** before probing, each batch calls `SPI_plan_get_cached_plan` (acquiring locks and re-checking inferred parameter types after parse-affecting invalidations) and probes only while the plan's analysis matches what was classified—same query list and generation (or equal query), same inlined function bodies under the query's role, and unchanged driving-table replica identity, shape, persistence, and partitions.
- **Rebuilds and clears:** changing a function triggers caller re-analysis, and changing a table read only inside an inlined body triggers a new generic plan, re-checking both. Whenever the plan cache creates a new generic plan, the probe plan is rebuilt too. Catalog sweeps and reloads free all kept plans and classifications; invalidations on unrelated tables cost nothing.
- **First runs and cached refusals:** a first run without a verified kept plan parses fresh and defers classification until a batch matches its analysis to the kept plan. Refusals attach to the kept plan as well, avoiding repeated classification until a relation or global invalidation, reload, or sweep clears the plan.

### Snapshots, commit order, and merging

Probes and runs coordinate decoding, snapshots, and invalidations so delivered states never mix two snapshots:

- **No undecoded commits in probe snapshots:** before probing, the worker decodes WAL up to its flush position so every commit visible to the batch snapshot is decoded. Synchronous commits flush before becoming visible; preloaded backends count asynchronous commits at pre-commit and commit so the worker flushes first. [Without the preload](#without-the-preload), no backend counts them and the worker flushes all unflushed WAL (without that flush, 115 of 125,303 states in the transfer oracle delivered half a transaction).
- **Mid-snapshot invalidations:** any catalog change still moving through decoding sends the batch to full runs. For individual probes, a post-snapshot invalidation naming a read relation (plan tables, indexes, TOAST tables, partition ancestors, or composite-type relations) also falls back to a run because `TRUNCATE`, table-rewriting `ALTER TABLE`, and `ALTER TYPE` are not MVCC-safe and would expose new storage or type layouts beside older held rows (verified by a fault-build test pausing a probe). Global invalidations (types, functions, operators, roles, settings, relcache flush, queue overflow, or watched names) affect every probe, and once a probe spawns a nested executor, every relation invalidation affects it. Unrelated `ANALYZE` or `VACUUM` costs nothing because the worker tracks what the last 1,024 invalidations named.
- **Commit order and skipping:** decoding hands driving-table changes to delta queries in commit order, marking them dirty normally so queue order, `processed`, `sync()`, and `awaitTxId()` work identically to full runs. Each turn probes old and new keys from visible commits while later commits wait; commits already shown by a full run are skipped when decoded so nothing applies twice.
- **Full runs naming every visible commit:** a primary's batch also decodes up to its snapshot before running anything (stopping at WAL end as of snapshot time so a lagging worker does not fall further behind), putting every visible commit into the batch's `txids`. Pending catalog changes defer the batch up to four consecutive passes so DDL bursts cannot starve queries; commits shown by a run are emitted in an empty change once decoded for `awaitTxId()` (as on a standby when decoding fails to catch up after four snapshots). On the patched Postgres commit ring, batches read visible frames directly without catalog stalls; a fault-build test pauses before each snapshot to verify every case.
- **In-place merge:** probe rows replace all held rows under each probed key or returned row's key, placed using the statement's sort operators on executor values (any tie falls back to a full run). The merge is computed immediately after probing under the query's role without mutating held state, then applied in place when writing edits—avoiding double buffering and keeping held state intact on fallback. Rows whose text and sort-operator equality remain unchanged emit nothing (values that print alike can still sort differently), and waiting clients learn of the commit from worker progress.

### Batching keys and family probes

When a batch contains multiple keys or multiple queries seeing the same commit, Kyber collapses probe work into fewer executor passes:

- **Multiple keys in one probe:** when the key is a single column compared directly by its index without casts, a turn with 4 or more keys runs a single probe using `= ANY($array)` (preserving operator and collation) and routes returned rows by key bytes. On 1,000 keys of a 10,000-row result this cut probe time from 1.3 ms to 1.0 ms. Multi-column keys, cast keys, and aggregate groups probe one key at a time.
- **Family probes across queries:** when 4 or more queries of one statement in a batch see the same changes (such as per-subscriber range queries or followed-author feeds), one probe runs `LATERAL` against `ROWS FROM (unnest($1), …) WITH ORDINALITY` so Postgres reads each changed row once and evaluates it against every query's parameters. Parameters whose type lacks an array type (such as arrays) pass as text parsed via their input functions. Each query merges under its own row and byte limits; passes exceeding 65,536 rows or 4 MB fall back to per-query probes. The 5 ms per-turn probe cap counts only per-query probes so queries answered by the shared pass keep their results instead of re-probing.
- **Family-probe exclusions and failures:** family probes exclude queries with per-query placeholder settings, joined or sublink tables, groups, keyless tables, per-query probe plans, and plans reading stored tables besides the driving table/partitions/view base or reading a table twice. When probation is compiled in, a family probe checks its first `kyber.delta_probation` outcomes as its own statement (a check covering both probations counts for both); on a standby, it answers only the active query until then. A non-lock, non-invalidation error disables family probing for that kept plan so queries probe individually with their own errors; a nested executor sends queries to runs.

Measured for one write entering every one of N range queries (`score > $1`, each with its own threshold) across 40 writes on a `c4a-standard-8` (Postgres 18.7 preloaded, client on the same box, latency from commit acknowledgement to last subscriber delivery):

| Queries | Before, p50 / p95 | Family probes, p50 / p95 | Worker CPU a write, before / after | Client CPU a write, before / after |
| --- | --- | --- | --- | --- |
| 10 | 0.34 / 0.47 ms | 0.30 / 1.32 ms | 0.25 / 0.75 ms | 1.1 / 1.2 ms |
| 100 | 1.58 / 8.06 ms | 1.08 / 2.31 ms | 1.0 / 1.5 ms | 2.4 / 2.2 ms |
| 1,000 | 16.1 / 25.2 ms | 12.8 / 18.5 ms | 6.3 / 5.0 ms | 20.8 / 19.1 ms |
| 10,000 | 136 / 167 ms | 104 / 139 ms | 55.8 / 32.8 ms | 193 / 166 ms |

These numbers were captured with probation enabled at 64 (the default at the time): at 10 queries the first seven writes ran full verification runs, producing the 1.32 ms p95, and the 8.06 ms p95 at 100 was the scrub (whose turns now cap at 1 ms). At 10,000 queries the worker publishes the first delivery 19 ms after commit, and the remainder is client processing.

### Joined tables and sublinks

Changes to non-driving tables can still stay on the delta path when Kyber can map the modified row back to affected driving keys:

- **Joined tables:** up to 4 tables joined to the driving table qualify if each is read once, has a built-in or enum replica identity, and is not on the nullable side of an outer join referenced in join conditions or `WHERE`. Every held result row records its joined row's key; a change to a joined table probes both the driving keys holding its old key and the driving keys reached by its new values (catching child rows moving between parents).
- **Sublinks:** `EXISTS`, `IN`, scalar, `ARRAY`, `ANY`, and `ALL` sublinks (in `WHERE`, join conditions, targets, or driving-table policies) reading one otherwise-unread table with a mergeable strict equality to a driving-table column probe the driving rows matching the changed row's old and new values. Under `NOT` or in a target (anywhere not reached solely via `AND` and `OR` in `WHERE`, joins, or policies), `IN` distinguishes `false` from `null`—`NULL IN (S)` flips from false when `S` is empty to null once non-empty—so changes also probe driving rows whose left side is null, and inserting a null value falls back to a run. Driving keys are looked up without driving-table policies because each key's full probe enforces them.
- **Old values for sublinks:** old column values come from WAL when part of the replica identity (or under `REPLICA IDENTITY FULL`). Otherwise the worker builds a map from each row's identity to its equality values at a run's snapshot as the query's role—after the first run when small, or after the first update or delete that needs it (which runs)—capped at `kyber.delta_members` rows (on a standby, built only on its run's own snapshot; see [On a standby](#on-a-standby)). Rows in the read set stay current in the map; untracked rows may be stale and only probe unneeded driving rows; missing rows run; inserts always probe; rows excluded by the sublink's own `WHERE` are outside the read set and reach nothing.

### UNION, UNION ALL, and keyless tables

Set operations and keyless tables use specialized key schemes to stay on the delta path:

- **`UNION ALL`:** each arm must read one distinct table with a single-column replica identity of the same type across all arms, projected in an internal column not delivered to clients. A change to any arm probes every arm for that key and replaces all held rows under it. Duplicate tables, differing key types, or arms with joins, grouping, or `ORDER BY` fall back to runs.
- **`UNION`:** behaves as a grouping over every output column—a row exists while any arm returns it. Each arm reads one distinct table and projects plain columns of the `UNION`'s type using byte-exact equality. Changes name old and new result rows and probe every arm for them; the first arm's old values come from WAL or held rows (as for aggregates), and other arms' from WAL or a table map (as for sublinks). Rows with a `NULL`, mixed `UNION`/`UNION ALL`, differing column types, non-column targets, or repeated tables fall back to runs.
- **Keyless tables:** under `REPLICA IDENTITY FULL`, every stored column forms the key and duplicate rows share one key, with probes returning and replacing all copies. Every column must use byte-exact equality (excluding unscaled `numeric`, where `1.0 = 1.00`, and floats). Changes touching a row with `NULL` run, and duplicate rows under `ORDER BY` tie and run. Partitioned keyless tables qualify when every partition logs `FULL`; any other replica identity logs no old row and stays on runs.

### Unordered results and LIMIT windows

Row placement and bounded windows handle ordering semantics:

- **No `ORDER BY` (multiset placement):** for each probed key, unchanged rows keep their positions (by occurrence), changed rows replace an unreturned row of that key (preferring one with matching joined rows, then in arrival order) so updates happen in place, leftover old rows are removed, and leftover new rows go last. Verification runs compare unordered states as multisets, and full runs delivering states apply the same placement rule (unchanged content keeps its place, new content replaces missing rows of the same key, extras append in plan order) so stable rows never move.
- **Ordered unchanged rows:** under `ORDER BY` as well, rows returning with identical text, joined rows, and sort values stay in place and emit nothing (matched as a multiset within their key), so updating a driving row with many joined rows rewrites only the changed rows.
- **`ORDER BY … LIMIT` windows:** rows sorting past a full window's last row stay out, and a window with room holds every matching row. A full window that shrinks below its limit is refilled by a full run, unless [its reserve](#the-reserve-past-a-limit-window) holds the rows just past it.
- **Window boundary ties:** a full window's last row can tie with an omitted row unless `ORDER BY` contains a non-null unique index of the single read table or every grouping column. Otherwise, full runs also read one row past the window: if it ties with the last row, changes run until a run finds no tie (after four consecutive ties, lookahead backs off by doubling up to every 64th run). That extra read evaluates only `ORDER BY` and `GROUP BY` columns so target expressions (`100 / d` where `d = 0`) or filters past the window cannot error: on primaries it runs in its own subtransaction (errors count as ties waiting 64 runs), while on standbys (which lack subtransactions) it runs only if all functions are leakproof or `count`, falling back to runs otherwise.

### The reserve past a LIMIT window

A leaderboard whose top rows keep leaving would run in full at every such change. After the first change that leaves a full window short, the statement's runs read a few rows past the window and keep each one's key and sort values, its reserve. The next change that leaves the window short takes its rows from there:

- **Which statements:** one permanent heap table with no row-level security, read in `ORDER BY` order by a `Limit` directly over a scan of a B-tree index on exactly the score and the key. Both are `integer` or `bigint` compared by their types' own operators, and the key is the replica identity and the last sort column. The `LIMIT` is a constant from 128 to 100,000, every output column is a plain `boolean`, `smallint`, `integer`, `bigint`, `text`, `varchar` or `timestamptz` column, and there is no filter, join, sublink, function, `OFFSET`, `WITH TIES` or row lock. Every other statement, and every statement on the commit ring, keeps nothing past its window.
- **How far a run reads:** 32 rows past a window under 512 rows, 128 past a larger one, and 512 past a window of 2,048 or more that a change left at least 8 short. Those rows are neither printed nor detoasted. A run never reads past `kyber.max_result_rows`, and the reserve counts toward `kyber.max_worker_memory`: a query past the budget drops its reserve first, and its runs stop reading past the window.
- **Why the rows are still the next ones:** the run that read them registered a read set covering at least every row up to the last one it read, by the scan's watermark and by key, so a commit that moves a row into, out of or among them reaches the query. A turn trims the reserve at the first row such a commit places at or before one of its rows, and drops it whole when a row enters the window from outside or the window pushes a row out. Checks change neither the read set nor the reserve, and the next full run replaces both.
- **How a row is taken:** the turn probes each row it needs under its own key, on its own executors at the batch's snapshot, so the window gets the row Postgres returns for that key now. It takes the row only if the probe returns exactly that key with the sort values the run read, and only if a later change to the key still reaches the query, since a read set lets go of keys its result no longer holds. Anything else sends the query to a full run, which reads past the window again.
- **Events:** a window filled this way delivers the events a full run would. With the score and the key shown, a run's diff can only remove and add rows, as the fill does. With the score hidden, a row that moved within the window could be a moved row in a run's diff, so a change that also moves one runs instead.

Measured on Postgres 18.7 (M1 Max under a load average above 100, `select id, k, v from t order by k, id limit 5000` over an index on `(k, id)`, 200 writes each), against the same build with `kyber.max_result_rows` one row past the window so that no run reads past it:

| Each write | Full runs, without → with | Median ms, without → with |
| --- | ---: | ---: |
| Moves the first row out of the window | 200 → 0 | 25.2 → 0.69 |
| Moves 10 rows out | 200 → 4 | 23.4 → 0.79 |
| Moves 32 rows out | 200 → 12 | 23.6 → 1.16 |
| Deletes 10 rows | 200 → 4 | 23.6 → 0.59 |
| Moves one row out and edits a row just past the window | 200 → 50 | 25.8 → 1.01 |
| Moves one row out and edits a row far past it | 200 → 0 | 26.5 → 0.95 |
| Edits a row in the window | 0 → 0 | 0.46 → 0.37 |

Smaller windows gain less, since their runs cost less. With one row leaving at each of 360 writes, a window of 128 ran 360 → 10 times (median 0.78 → 0.59 ms), and one of 2,048 ran 360 → 2 times (3.03 → 0.47 ms). Over 5,000 writes that each moved the first row out of a 5,000-row window, 38 ran in full, one for each 128 rows taken, and the worker's memory stayed at 3.70 MB through the last 1,920 writes.

### Aggregates and DISTINCT

Aggregate and `DISTINCT` queries take the delta path by keying on their groups instead of individual rows:

- **Group keys:** statements with aggregates, `GROUP BY`, or `HAVING` qualify when each group's output depends only on that group's rows—grouping columns must be plain columns of one driving table read once. A change names its old group and new group, probing each with equalities on the grouping columns. Without `GROUP BY`, the statement is one keyless group returning one row. `ORDER BY`, `LIMIT` (edge-checked like any window), `HAVING`, `FILTER`, and expressions over aggregates all execute natively. Grouping sets and non-column grouping expressions stay on runs.
- **Byte-exact grouping types:** grouping columns must use types where equal values share identical bytes (as required for B-tree deduplication), excluding unscaled `numeric` (`1.0 = 1.00`), floats, nondeterministic text collations, and `character` (`'a' = 'a  '`). Kyber accepts an explicit allowlist: integers, `oid`, `bool`, `text`, `bytea`, `uuid`, dates, times, timestamps, bit strings, `macaddr`, `pg_lsn`, `money`, and enums.
- **Filtered subqueries and joins:** grouping over a `FROM` subquery or inlined `WITH` query (read once, non-recursive, not `MATERIALIZED`) that only filters one table with `WHERE` (such as `with x as (select g, v from t where v > 3) select g, count(*) from x group by g`) classifies as grouping that table directly. Grouping over views or subqueries that join, limit, or group runs whole. Aggregates over joins take the path when grouping columns belong to one table ([below](#a-joined-tables-change-reaches-groups)).
- **`DISTINCT` and `DISTINCT ON`:** `SELECT DISTINCT` classifies, probes, and maintains as `GROUP BY` over all projected columns (`select distinct room from messages`), requiring plain columns of the driving table with allowed grouping types. `DISTINCT ON` re-reads each affected group only when its `ON` and `ORDER BY` columns together hold a unique index leaving no ties (`select distinct on (room) room, id, at from messages order by room, at desc, id` qualifies; without `id`, same-timestamp messages tie and the statement runs). `DISTINCT ON` under a `LIMIT` runs.
- **Order-dependent aggregates:** probing a single group may read rows in a different order than a full scan (index vs. heap, serial vs. parallel). Order-dependent aggregates—float `sum`, `string_agg`, `array_agg`, `json_agg`—stay on runs unless the aggregate's own `ORDER BY` leaves no ties (`string_agg(label, ',' ORDER BY id)` qualifies; `array_agg(id ORDER BY name)` runs). The worker verifies this on single-table queries by checking that the ordering columns cover a unique index sorted by each type's own operator with validated `NOT NULL` constraints (`NOT NULL ... NOT VALID` counts only once validated), re-checking on DDL so dropping the index reverts to runs. Order-independent aggregates are those with an inverse transition function (`count`, integer/numeric `sum` and `avg`, `bool_and`, `bool_or`, variances) plus `min` and `max` over byte-exact types. `DISTINCT` aggregates also require byte-exact types (except `count`). Declared-scale `numeric` (such as `numeric(12,2)`, where `2` and `2.00` store identically) counts as byte-exact for `min`, `max`, `DISTINCT`, and `GROUP BY`; unscaled `numeric` runs because `min` of `2.0` and `2.00` depends on scan order. User-defined database aggregates stay on runs.

### Maintained aggregate states and whole folds

Probing a group re-reads every row in that group. When a statement reads one table with no RLS policy, subquery, or `WITH` query (or 2–5 inner-joined tables; [below](#aggregates-kept-over-inner-joins)), calls only immutable built-in functions, and uses plain aggregates (no `DISTINCT`, `ORDER BY`, or `WITHIN GROUP`), the worker maintains each group's transition states directly (`extension/src/maintain.c`):

- **Native Postgres transition functions:** the worker stores one transition state per aggregate per group—exactly as Postgres maintains window frames—advancing it on added and removed rows via `pg_aggregate.aggmtransfn` and `aggminvtransfn` and reading results via the aggregate's final function. Kyber performs no arithmetic or rounding itself: a numeric sum is whatever `numeric_avg_accum`, `numeric_accum_inv`, and `numeric_sum` produce, matching Postgres scale and overflow exactly.
- **Inverse decline and `min`/`max`:** when an inverse cannot determine the remaining state—such as numeric losing the value with the most decimal digits (`1.10 + 2.0 = 3.10`, leaving `2.0` instead of `2.00`)—or when the current `min` or `max` leaves (non-extremum changes touch nothing), the group's states are rebuilt from its rows via a restricted scan.
- **Lifetime, NULL groups, and caps:** states are created when a change first hits a group and dropped on full runs unless the run reads at the snapshot a turn just advanced them to (as when a `LIMIT` window shrinks). Kept states cap at 100,000 groups or 64 MB (counting toward `kyber.max_worker_memory`), after which they drop and rebuild as changes arrive. Groups with a `NULL` grouping column work only under kept states (probes match by equality and fall back to runs). Set `kyber.delta_aggregates` to `maintain` (default), `probe` (SQL group probes), or `off` (full runs).
- **Weighing moves against reads and whole folds:** the worker times moves (held groups) and reads (unheld groups) separately. When WAL logs whole rows, a commit costs its moves plus one read per unheld group (2,000 rows into held groups cost 2,000 moves). If reads would cost more than the last run—or exceed 2× a run mid-turn, catching missing grouping indexes—it falls back to a run. Each such run accrues its excess cost over moves; once that reaches the cost of reading every group at once, the turn runs a **whole fold** (one query reading all `WHERE`-passing rows' aggregate inputs and grouping columns into group states). Every populated group is then held, unheld groups start empty with zero reads, and future multi-group commits become pure moves—costing at most twice the optimal choice. A whole fold exceeding the group cap leaves the statement on runs without retrying.
- **Finding an old row's group:** inserts need no old row. Updates and deletes know their old group from WAL under `REPLICA IDENTITY FULL`, tracked unlogged triggers ([Unlogged tables](#unlogged-tables)), or a replica identity containing the grouping columns (kept states require whole old rows; knowing only the group forces a group re-read). Under any other replica identity (including the default), the worker reads a row-identity-to-group map at a run's snapshot (~0.5 µs/row to build, ~85 bytes/row at 1,000–100,000 rows regardless of planner estimates): built right after the first run (after sending its result) if reading costs at most max(5 ms, first run) and memory stays under half the worker limit, or after the first update or delete that needs it (which runs). The map survives runs when all intermediate changes were tracked; on a standby it builds only on its run's own snapshot ([On a standby](#on-a-standby)). Maps cap at `kyber.delta_members` (100,000) rows—beyond that, updates and deletes run while inserts stay on the path. On a patched Postgres, the commit ring carries every old row whole.

### A joined table's change reaches groups

When an aggregate statement joins other tables, a change to a joined row can affect only the groups containing join rows that row belonged to before or after the change. To find them, Kyber removes the aggregation and replaces the changed table with a single-row `VALUES` input holding the old or new values for columns referenced in joins and `WHERE`, then re-reads each returned group through the original statement.

For example, when a new message arrives for `select u.name, count(*) from messages m join users u on u.id = m.user_id group by u.name`, Kyber runs the equivalent of:

```sql
select distinct u.name
from (values ($1)) m (user_id)
join users u on u.id = m.user_id
```

Because Postgres plans that lookup query, it handles arbitrary join graphs under these rules:

- **Supported join shapes:** works across up to 4 joined tables (changes to additional tables run), chained joins, non-equality join conditions, and nullable sides of outer joins (where strict tests isolate matching join rows). `NULL` values pass through as `NULL`. Policies on the changed table are omitted from the lookup; any hidden row simply triggers a harmless group re-read under the query's role.
- **Old-row tracking:** old values come from WAL when covered by the replica identity (such as a primary-key join) or `REPLICA IDENTITY FULL`. Otherwise the worker builds a `kyber.delta_members` map from row identity to join/`WHERE` column values (after the first run if small, or after the first update/delete that needs it, which runs). For joined aggregates, the grouping table's own map stores every row of that table rather than only join-passing rows, so a row gaining its first join partner needs no run.
- **Concurrent deletions across joins:** each changed row is evaluated against the batch snapshot's other tables, which misses a former join row if another joined table also lost or changed its partner in the same turn (including cascading deletes). Any turn where two joined tables lose rows therefore falls back to a run.
- **Exclusions:** joined-table changes stay on runs if the table is read twice, is not a plain table in `FROM`, sits on the nullable side of an outer join referenced above the join (an anti-join's `IS NULL` exposes a row when an insert removes its partner), is referenced whole-row, uses a user-defined column type, or runs on a patched Postgres commit ring.

### Aggregates kept over inner joins

When a query joins 2 to 5 plain tables using inner joins alone—with no RLS policies, only immutable built-in functions in join conditions and `WHERE`, and plain aggregates—the worker keeps per-group transition states across all joined tables just as it does over one table. Instead of reading groups, a turn replaces the changed table with all added and removed rows via `unnest`, returning each affected join row's group columns, aggregate inputs, and signed count (`+1` added, `-1` removed).

For the query above, a batch of new messages runs a single planned join equivalent to:

```sql
select u.name, m.net
from unnest($1, $2) as m (user_id, net)
join users u on u.id = m.user_id
```

Each returned row feeds directly into Postgres's transition and inverse functions with no group re-reads:

- **When moves apply:** used when a turn modifies one table of the statement and WAL provides every column the statement reads (inserts, `REPLICA IDENTITY FULL`, or an identity covering all read columns). Rows unchanged in every read column cancel out and query nothing. Any other turn (including rows resolved via member maps, which store groups rather than input values) identifies affected groups as above and re-reads them into states.
- **Whole folds and keyless joins:** unheld groups are read on first touch and count toward a whole fold, which reads all join rows into group states so subsequent multi-thousand-row commits on any joined table become pure moves. Inner-joined aggregates with no `GROUP BY` work identically as one group.
- **Read-set accounting and exclusions:** partner rows read during moves join the query's read set just like probe reads; if the read set runs out of room, those tables switch to whole-table watching (so unmatched rows trigger empty turns). Outer joins, subqueries, `WITH` queries, repeated tables, RLS policies, and the patched Postgres commit ring fall back to group reads.
- **Verification and metrics:** probation, periodic checks, and scrubbing verify maintained states like any delta result, reverting to runs on mismatch. The `kyber.server()` function reports `maintained` (group rows built from kept states), `folds` (groups re-read), `whole_folds` (full-table folds), and `member_seeds` (maps built).

### Window functions

Window functions stay on the delta path by probing entire partitions whenever every window in the statement partitions by columns of the driving table:

- **Partition keys:** the columns shared by all `PARTITION BY` clauses form the key (`partition by room` probes `room = $1`), replacing every held row in the changed row's old and new partitions (moving rows probe both). Windows may sit inside a `FROM` subquery or CTE with an outer `WHERE` (enabling top-N per partition like `where rn <= 3`) and over joins with a non-nullable driving table (partner-table changes run). Old partitions come from WAL (`FULL` or a partition-column index) or a `kyber.delta_members` (100,000) map; null partition keys run because probes match by equality.
- **Peer ordering:** rows tied under a window's `ORDER BY` can reach a probe in a different order than a full run. Order-sensitive functions (`row_number`, `ntile`, `lag`, `lead`, `first_value`, aggregates over `ROWS` frames, float `sum`, `string_agg`) qualify only on a single driving table where `PARTITION BY` and `ORDER BY` cover a non-null unique index (re-checked on DDL so dropping it reverts to runs). Tie-invariant functions (`rank`, `dense_rank`, `percent_rank`, `cume_dist`, and order-independent aggregates like `count`, `max`, and integer `sum` under `RANGE`, `GROUPS`, or whole-partition `ROWS`) qualify even with ties.
- **Exclusions:** unpartitioned windows (any write can change every row), expression partitions, non-byte-exact partition types (unscaled `numeric`, nondeterministic collations), and windows paired with `GROUP BY` or aggregates stay on runs.

### Fallbacks, cost rules, and resting on runs

Whenever a probe cannot guarantee correctness or beat a full run, Kyber falls back cleanly to full runs (`kyber.delta_path = off` disables the path globally):

- **Correctness fallbacks:** a query's next turn runs whole after DDL or `TRUNCATE` on a read table; a change to a read table outside the driving, joined, or sublink tables; a change to a joined, sublink, or `UNION` table also scanned elsewhere (such as inside a function, remembered across future classifications); a sublink update/delete missing its old value and absent from its map; a new subscription needing a whole result; a missing key (such as an unchanged TOASTed key); a tuple shape mismatch; a probe error (letting the run confirm or raise it); results exceeding `kyber.max_result_rows`, delivery room, or the upper-bound `kyber.max_result_bytes` estimate (held rows carry no text to subtract removals, so a run recounts accurately); or buffered changes exceeding 64 MB globally or the query's per-turn cap (2× the cost rule's key count once measured, or 1/8 of held rows clamped between 64 and 16,384 beforehand).
- **CPU cost rule:** after three measured probes (skipping cold cache warmup), a turn whose probe CPU would exceed the query's last full run falls back to a run. Both sides count worker CPU including shared batch/family work, read sets, diff/merge, and delivery. Statements where a single probe costs more than a run (such as a window whose driving row has more join partners than the window shows) stay on runs, probing every 16th turn to re-measure. One-off parses/plans are excluded from probe cost (and from run cost once a non-planning run exists), whereas custom plans rebuilt inside called functions count as part of ongoing cost.
- **Resting on runs:** if every commit changes every row a statement holds, probing every key adds change-handoff, merge, and seeding overhead (on ticks mutating 1,000 rows of 10-row queries, delta cost 2.6 µs/row vs. 2.0 µs/row off-path or resting). After 16 consecutive full-replacement turns across a kept plan (once 3 probes are measured), those queries leave the path and run unseeded (in families where possible). A query whose cheapest on-path run exceeded 4× its probe cost resets the counter (cheapest avoids host-load noise; a planning run triggers a clean measurement run unless custom plans always re-plan). Queries return via probation after 16 consecutive partial-change runs or 10 minutes of rest so table growth can be re-weighed.
- **Timeouts, shares, locks, and seeding:** probing obeys `kyber.rerun_timeout` and `statement_timeout` (a timeout falls back to a run, whose limit terminates the query), charges `kyber.rerun_max_share` separately from runs (cheap probes keep the last run duration for batch/family/scrub decisions), isolates errors to the single failing query, and defers behind migrations via `kyber.rerun_lock_timeout` and conditional-lock lookahead. During runs, keys and sort values are seeded as rows arrive so tuples never outlive the run.

### Verification: probation, periodic checks, and scrubbing

Because the stream digest only verifies the client against the worker, Kyber checks delta-built states directly against real Postgres runs:

- **Probation (test builds only):** compiled into `-DKYBER_FAULTS` and assertion builds (release builds accept `kyber.delta_probation` as a no-op; removed in 0.2.0). Default 0; when nonzero, each classification probes and runs its first N changes at the same batch snapshot (exempt from `kyber.rerun_max_share`), delivering the run's result and comparing hashes. A mismatch logs a `WARNING` (statement, row counts, short hashes of mismatched keys, snapshot; subscriber data only at `DEBUG1`), increments `probation_failures`, records the statement hash in shared memory so it stays off the path across worker restarts under all roles/settings/parameter types, and immediately reruns affected queries. Errors, lock waits, and differing plans are inconclusive; invalidations keeping the same classification retain count while reloads reset it. The crash hunt enables probation; production servers rely on periodic checks and scrubbing.
- **Periodic checks (`kyber.delta_check_seconds`):** every 60 s (0 disables) after a query takes a change, the worker runs it read-only without changing read sets or sending output, waiting for idle passes and yielding to new commits (checking every 256 rows, plus every 1 ms via timeout when preloaded on primaries from Postgres 15 to interrupt slow bitmaps, sorts, or hashes). A check waiting 1 s plus its `rerun_max_share` cooldown runs whole in its own turn (never behind a same-batch change), and `sync()` never waits on checks. Because a check snapshot can sit ahead of decoding, differences wait until decoding passes the check position: an intervening commit explains it and reschedules; otherwise a mismatch (a bug, or upgraded tzdata/collation rules under a live server) logs a `WARNING`, increments `delta_mismatches`, removes the statement from the path server-wide, and reruns every affected query to repair clients. Test builds (`-DKYBER_FAULTS`) include `kyber.delta_faults` to inject synthetic mismatches.
- **Spare-time scrubbing (`kyber.delta_scrub_share`):** while idle, the worker checks oldest-changed statements early using up to 2% of its time (0 disables), running each kept plan's waiting queries as a family capped at 1 ms of accumulated last-run time per turn (queries ≥1 ms check alone and yield). Once all pending checks finish, it rotates through every previously changed query at most once per check period (catching silent drifts; ineligible queries move to the back, and queries ≥50 ms wait for their periodic check). Wrong states therefore survive only milliseconds on a quiet server and at most one check period on a busy server; `kyber.server()` counts these in `scrubs`.

The `kyber.server()` function exposes delta-path metrics alongside run stats:

- **Activity and timing:** `deltas`, `reruns`, `probes` (keys run), `probe_ms`, `probe_wait_ms`, `run_ms`, `run_wait_ms`, `family_probes`, and `family_probe_queries`.
- **Classification and lifecycle:** `delta_queries` (active on path), `classifications` (including refusals), `delta_breaks`, `delta_rests`, `delta_returns`, and `delta_revalidations` (runs caused by invalidations: stale classification, pending catalog change in decoding, yielding probe, unseeded run after invalidation, or invalidated check).
- **Verification and off-path tracking:** `delta_checks`, `delta_mismatches`, `probation_passes` and `probation_failures` (always 0 in release builds; gone in 0.2.0), `off_path`, and `off_path_statements` (latest eight off-path statements with `why` set to `probation`, `check`, or `scrub`, visible like `coarse_queries` to subscribed roles and `pg_read_all_stats`).
- **Aggregates:** `maintained`, `folds`, `whole_folds`, and `member_seeds`.

### Delta path performance

Worker CPU per write measured on Postgres 18.6 (M1 Max, load 20–35, 1,000 writes/s, 10,000 live queries, each write reaching one query or two for a row move, two runs each, pass gap off), comparing full runs with families, the earlier custom tuple-evaluator delta path, and the executor-based probe:

| Shape | Reruns and families | The tuple evaluator | The probe |
| --- | --- | --- | --- |
| 10-row list | 63-72 µs | 35-37 µs | 44-46 µs |
| `LIMIT 10` of 30 | 90-103 µs | 34-36 µs | 47-54 µs |
| 10-row list, a row moved to another | 84-86 µs | 37-38 µs | 46 µs |
| 1,000-row list, 100 queries, 200 writes a second | 1,032-1,075 µs | 69-78 µs | 69-77 µs |
| Join, 10 rows, a write to the driving table | 65-73 µs | runs, 65-72 µs | 53-57 µs |
| Per-user list under row-level security, 10 rows | 63-68 µs | runs, 64-65 µs | 47-53 µs |
| One row, no order | 46-53 µs | runs | runs, 52-53 µs |

Memory per query was 12.5 kB for a 10-row list on the probe path (vs. 11.3 kB under the tuple evaluator and 10.1 kB off-path) and 325 kB for a 1,000-row list (vs. 317 kB and 260 kB). Median commit-to-reflected latency was 0.9–1.2 ms in every mode (1.8–3.2 ms for 1,000-row lists), with zero discrepancies against fresh runs.



## Delivery

Results and subscription requests pass through shared memory rather than a table (`extension/src/delivery.c`), writing no WAL, leaving nothing for vacuum, and needing no writable server or transaction ID on rerun batches. The worker publishes every result from a snapshot together—marking the final body on each channel before waking readers—and client acknowledgements free space immediately.

### Atomic batches and delivering commits together

On a single channel, every handle receiving an update from one snapshot updates its `data` before the first change handler runs. When results span multiple reads, the driver buffers them together using `"continues":true` on every body except the last, discarding any partial batch if the lease lapses or the worker restarts.

On a primary, all queries on one client affected by a commit deliver it together (on a standby, each run has its own snapshot):

- **Pre-run decoding:** the worker decodes every commit visible to the batch snapshot before running queries, so each visible commit reaches its affected queries.
- **50 ms batch extension:** a batch that would otherwise stop before an expensive or unrun query continues running cheap queries within its 50 ms budget. Commits taking longer than 50 ms on one client can split across deliveries; commits reaching 100 cheap queries on one client (or 250 across four) arrived in one delivery 20 out of 20 times (`SHAPES=a1` in `kybersql/bench/commit-to-event.ts`).
- **Share coordination:** a cheap query deferred by `kyber.rerun_max_share` for up to 50 ms holds co-delivered queries back until it runs. Because queries shared across clients wait together, one client's slower query can delay other clients sharing that query too.
- **Solo turns:** expensive queries (two consecutive runs ≥10 ms), queries deferred past 50 ms, unrun queries, and repairs run in their own turns.

A cheap query paired with a slower query delivers on the slower query's schedule (at 10% share, a 4 ms run waits 36 ms). Commit-to-event latency for a cheap query alongside a 4 ms query hit by every commit at 100 commits/s on a quiet 8-core VM (`kybersql/bench/commit-to-event.ts`):

| `kyber.rerun_max_share` | | Cheap, p50 / p99 | 4 ms query, p50 / p99 | In one publication |
| --- | --- | --- | --- | --- |
| 10 % | before | 0.08 / 2.7 ms | 16.0 / 28.9 ms | 15 of 1,000 |
| 10 % | now | 15.9 / 28.7 ms | 16.0 / 28.8 ms | 1,000 of 1,000 |
| 10 % | now, `together: false` | 0.08 / 2.7 ms | 16.0 / 28.5 ms | 10 of 1,001 |
| 100 | before | 2.7 / 2.8 ms | 2.7 / 2.8 ms | 998 of 1,001 |
| 100 | now | 2.6 / 2.8 ms | 2.7 / 2.8 ms | 1,000 of 1,000 |

To deliver commits as soon as a query finishes without waiting on slower neighbors, pass `together: false`:

```ts
const unread = await sql`select count(*)::int as n from messages where to_id = ${me} and not read`.watch({ together: false });
```

This sends `kyber.deliver_together = off` in the subscription's settings (so waiting and non-waiting subscriptions are separate queries). Set it client-wide on connection options with `postgres(url, { connection: { "kyber.deliver_together": "off" } })`.

When a list and a count must always agree even if one would run alone, watch them in a single statement:

```ts
const accounts = await sql`
  select array(select id from pub_accounts where balance > 0 order by id) as ids,
         (select count(*)::int from pub_accounts where balance > 0) as n
`.watch();
```

#### Throttled queries

To cap how often one live query delivers, pass `throttle` in milliseconds:

```ts
const cells = await sql`select id, value from cells where board = ${board} order by id`.watch({ throttle: 100 });
```

The driver sends this as `kyber.throttle` in the subscription's settings, and the worker holds the query back:

- **Ticks:** time is divided into ticks of the throttle's length, on the server's clock. A query takes one turn per tick. The first commit in an unused tick runs at once, and later ones wait for the next tick, when the worker's timer wakes it even if no commit does.
- **Coalescing:** a turn covers every commit since the last. Its edits are the net change, `txids` names each transaction, and a key changed many times is probed once. A query on the delta path that collects more changes than its cap runs whole instead.
- **Sharing:** subscriptions with different throttles are separate queries on one kept plan. Queries with the same throttle come due together, so one family probe can answer them.
- **Waiting:** `sync()` and `awaitTxId()` wait for the query's next tick. A throttled query is left out of coordinated delivery, as with `together: false`. Throttles up to 50 ms can delay `sync()` on other live queries by as much; longer ones hold back only their own subscriptions, up to 512 of them, and past that the others on their channel.
- **Exceptions:** a first result is never held, and the run that makes one for a new subscriber can deliver to the others early. A repair found by a check is delivered when it is found.

Against a worker without `kyber.throttle`, the driver holds deliveries to the same ticks itself. That limits events, but saves no work on the server.

### Pipelined read-ahead

Over a network, reading one reply at a time caps delivery at one publication per round trip. The driver instead pipelines reads ahead on the same connection ([protocol](protocol.md#reading-ahead)), keeping one read in flight per publication arriving per round trip (averaged over the last four round trips) plus one, up to 16; below one publication per round trip (as on localhost), it reads one at a time.

Measured for a counter written at a steady rate and watched through a proxy adding 45 ms each way (`kybersql/bench/read-ahead.ts`, Postgres 18.7 preloaded on an M1 Max, load 14–35):

| Commits a second | | Write acknowledged to seen, p50 / p95 | Listener's statements a second | Its server process's CPU a second |
| --- | --- | --- | --- | --- |
| 10 | one read at a time | 0.1 / 0.3 ms | 9.9 | 1.0 ms |
| 10 | reading ahead | 0.1 / 0.3 ms | 10.1 | 0.5 ms |
| 30 | one read at a time | 47.2 / 91.5 ms | 10.7 | 1.0 ms |
| 30 | reading ahead | 0.1 / 0.3 ms | 29.8 | 1.5 ms |
| 60 | one read at a time | 46.5 / 89.4 ms | 10.9 | 0.5 ms |
| 60 | reading ahead | 0.1 / 1.4 ms | 59.4 | 3.0 ms |
| 120 | one read at a time | 46.5 / 88.5 ms | 10.9 | 0.5 ms |
| 120 | reading ahead | 0.1 / 1.4 ms | 118.3 | 5.5 ms |

Adaptive sizing avoids two traps: a fixed 16-read window stalled a client's first enum live query for 3.1 s instead of 0.28 s at 5 commits/s (the enum type lookup queued behind waiting reads), and in-flight reads delay acknowledgements because each read only acknowledges bodies applied before it was sent (so read-ahead refuses to wait when only those acknowledgements can free channel room; see [protocol](protocol.md#reading-ahead)). Disable read-ahead with `postgres(url, { connection: { "kyber.read_ahead": "off" } })`.

### Wire deduplication

Queries on one channel whose bodies from a snapshot match verbatim except for subscription and delivery numbers share a single payload. The worker sends the first body whole and appends a sub `-2` reference (`{"same":"<seq> <sub>:<n> <sub>:<n>"}`) that the driver expands into each subscription's copy.

Bytes sent from the server for one write to a row watched by 100 live queries (each with its own parameter) on a quiet 8-core VM (`kybersql/bench/dedup.ts`):

| Clients | Every body whole | Shared |
| --- | --- | --- |
| 1 | 17,839 | 1,162 |
| 10 | 20,180 | 5,530 |

### Shared memory limits, fair eviction, and transactions

All delivery queues live in a single server-wide dynamic shared memory area with these bounds:

| | |
| --- | --- |
| What holds it | One dynamic shared memory area for the server, made at its first subscription and growing on use. A server that preloads kyber and runs no live query reserves 751 kB more at startup than it would otherwise (768,896 bytes of its fixed shared memory measured on 18, nearly all of it three tables: one of databases, `kyber.max_databases`, 32 by default, at 8,536 bytes each with its sweeper's, its queue of coalesced writes and its last proof, one of 8,192 places for transactions of coalesced writes, at 32 bytes each, and one of 4,096 places for transactions of tracked tables' rows, at 56 bytes each), and maps nothing; one that does not preload it reserves nothing, and takes that much at the first subscription |
| The limit | `kyber.delivery_memory`, 64 MB by default (`SIGHUP`): what bodies may hold in the area, over every database. The area maps at most twice that, since it grows by doubling and a large body needs one piece. A channel, one client process's, may hold a quarter of the limit |
| A channel past its share | Evicted, as a channel silent for a lease is: its bodies are freed, its subscriptions dropped, and its next `kyber.next` says `{"expired":true}`, once, so the client subscribes again and gets each result whole, as a resync. A client reads on more than one connection, so a position's row names the lease the channel began when it last lost one: a `sync()` that reads it before the notice arrives subscribes again rather than take the position. No other channel notices |
| A first result | Waits for its channel's room, and does not hold back the position others wait for. A client subscribing to more than a channel holds gets its results as fast as it reads them |
| A result larger than a channel's share | Arrives alone, when its channel has nothing else queued; with `kyber.max_result_bytes` at its 8 MB default, no result is that large |
| A result larger than the area | Refused: the live query ends with the sizes in its `LiveError` |
| The area is full | See below. A full shared memory device (Docker's `/dev/shm` is 64 MB unless told otherwise) counts as a full area |
| `kyber.server()` | `undelivered_bytes`, `request_bytes` and `evictions`, for watching it |

The 4,096-entry channel table and the delivery area are shared across tenants (each role in a database) with no static quota while room remains, so a solo tenant can use everything. Under contention, the requesting tenant evicts from whoever holds more than it would then hold (picking the largest database, then its largest role; otherwise itself):

- **Full channel table:** reclaims any channel silent past its 60 s lease in any tenant first (already expired, so no eviction is counted), then the victim tenant's longest-silent channel. Because no metadata stays behind, returning clients discover the loss on their next read (`{"expired":true}`) or `kyber.subscribe` (a newer returned lease).
- **Full delivery area:** evicts the victim tenant's channel unacknowledged longest past 5 s, or else its fullest channel—one tiny unread body pins a 64 kB superblock, so evicting active readers would not cure fragmentation. First results that would evict their own tenant wait FIFO for that client to read instead, avoiding self-eviction during bulk subscribes.
- **Accounting and isolation:** every evicted channel increments `evictions` and logs a reason at most once every 10 s. Body text shared across multiple subscriptions at the same delivery number is stored once in memory (while counting in full against each channel's share). Channels are scoped to database and role, so another role using the same channel number gets a distinct channel.
- **Transactional requests:** `kyber.subscribe` and `kyber.unsubscribe` allocate request memory before commit—separate from body limits and without evicting anyone—so out-of-memory errors abort the transaction cleanly. One request may take at most 1/16 of `kyber.delivery_memory` (refused immediately); pending requests cap at 1/8 per database and 1/4 server-wide (failing commit with SQLSTATE `53200`, which the driver retries briefly). Requests reach the worker after commit so first results see the transaction's writes, savepoint rollbacks drop their requests, requests carry the worker's `epoch`, and transactions holding a request cannot be prepared.

### Client-side sharing and incremental edits

Within a single client process (`kybersql/src/live.ts`), `watch()` calls sharing statement, decoder, parameters, role, and settings reuse one refcounted server subscription so the worker writes each body once and the client parses and applies it once:

- **Per-handle state:** each handle owns its own `data`, events, readers, counts, `signal`, and `close()`, decoding its event rows itself so removed or replaced rows match what it held (handles starting from the first result share its frozen `initialData`). A query error terminates every handle; an error in a handle's `key` function or handler terminates only that handle.
- **Late joins:** a handle joining an existing subscription waits (like `sync()`) for commits prior to its arrival before starting from that result, matching a fresh subscription; concurrent joiners share one wait.
- **Incremental row decoding:** hand-written SQL lists that decode row by row apply the worker's edits directly, decoding only placed rows while unchanged rows keep their decoded values, text, and object identity. A removal and addition with the same key combine into one `changed` event (in place if its relative position among surviving rows held, else moved), keeping delivery cost proportional to changed rows rather than total length. Where splicing the edits one by one would move more than four times as many rows as they span, as reversing a ranking does, the driver puts those rows in order in one pass instead. Standard Queries with whole-result `decode` functions (and resyncs) decode and compare whole results; either way `data` stays one array edited in place (replacing all objects only on a full rebuild).
- **Shared key diffs:** handles using the same `key` function—or different `key` functions whose identities agree on newly added rows (or novel row text on whole results)—share one edit computation, so inline `key: (r) => r.id` closures across handles pay for one diff.
- **Opting out:** passing `share: false` gives a live query its own dedicated server subscription.

Fanout measured for `select id, body from chat where room = $1 order by id desc limit 20` watched by 10,000 or 100,000 subscribers in one process across 100 sequential inserts (`kybersql/bench/fanout.ts`, via `postgres()`, Postgres 18.6 preloaded on an M1 Max, load 13–16):

| Subscribers, how | Subscriptions | Last saw it, median | Driver CPU per insert | Worker CPU per insert |
| --- | --- | --- | --- | --- |
| 10,000, a `watch()` each with `share: false` | 10,000 | 220 ms | 263 ms | 1.2 ms |
| 10,000, a `watch()` each | 1 | 15 ms | 19 ms | 0.2 ms |
| 10,000, one `watch()` the app sends on | 1 | 0.6 ms | 1.2 ms | 0.2 ms |
| 100,000, a `watch()` each | 1 | 149 ms | 181 ms | 0.2 ms |
| 100,000, one `watch()` the app sends on | 1 | 3.0 ms | 3.8 ms | 0.2 ms |

Each shared handle still costs ~1.8 µs per insert for decoding its rows, building events, and invoking handlers.

Incremental edit cost scales with changed rows rather than result length. Measured for `select id, grp, val, note from large_result order by id` with a `key` across 100 commits per case (`kybersql/bench/large-result.ts`, Postgres 18.7 preloaded on a 4-vCPU GCE VM; each cell shows whole-result decode/compare → worker edits applied):

| Rows | Commit | Event after the commit, median | Driver CPU per commit |
| --- | --- | --- | --- |
| 1,000 | one row updated | 3.7 → 1.7 ms | 2.9 → 1.0 ms |
| 10,000 | one row updated | 21 → 2.0 ms | 22 → 1.4 ms |
| 10,000 | one row inserted, one deleted | 22 → 1.8 ms | 21 → 0.8 ms |
| 10,000 | 100 rows updated | 24 → 5.1 ms | 22 → 3.0 ms |
| 100,000 | one row updated | 319 → 5.4 ms | 358 → 3.2 ms |
| 100,000 | one row inserted, one deleted | 325 → 6.2 ms | 367 → 3.6 ms |
| 100,000 | 100 rows updated | 332 → 35 ms | 371 → 23 ms |

## On a standby

Because reruns only read and delivery writes nothing, Postgres 16 and later (which support logical decoding during recovery) can run the Kyber worker on a physical standby—including families and [the delta path](#the-delta-path). Live queries then cost the primary only WAL it already writes and the vacuum held back by `hot_standby_feedback`. Running on a standby is optional for topologies that already have one; logical replicas are not supported.

| | Primary | Standby |
| --- | --- | --- |
| Files | Installed: `CREATE EXTENSION kyber` runs here, and its catalogs replicate. Its validator loads the library into that session, which does nothing beyond defining the settings | Installed |
| Settings | `wal_level = logical`, on Postgres 19 or `effective_wal_level` logical through a logical slot. `kyber.worker = off` keeps the worker off, and it says `live queries are turned off on this server (kyber.worker = off)` | `wal_level = logical`, `hot_standby_feedback = on`, and a physical slot from the primary |
| Who talks to it | Everything else, and `sync()`'s position | `postgres(url, { watchUrl })`: `kyber.subscribe`, `kyber.unsubscribe`, `kyber.next` |

A proxy in front of Postgres can route live queries automatically over a single URL: it adds `ParameterStatus` `kyber.live = routed` to primary startup replies and routes any connection carrying startup setting `kyber.live = on` to the standby (stripping the setting). A client without `watchUrl` that sees `kyber.live = routed` opens live connections to the same URL with `kyber.live = on` and treats the standby identically.

### Behavioral differences on a standby

Running during recovery changes how the worker wakes, snapshots, handles conflicts, and manages its slot:

- **Waking:** because no backend commits on a standby, the worker waits on the replay condition variable that wakes logical walsenders (`max_wal_senders` above 0) and reads only replayed WAL so decoded commits are visible.
- **Snapshots:** standby snapshots include in-progress xids together with their subtransactions, and each run records unshown commits from there.
- **No subtransactions:** Postgres terminates any process hit by a recovery conflict inside a subtransaction (rolling one back may not release the replay blocker), so the worker opens none. A batch shares one transaction and snapshot across runs and probes—undoing settings via local nest levels—until a plan a family cannot share runs (user-defined or volatile function, or domain check), after which the next query starts a fresh transaction and snapshot so rollback cleans up cursors and locks (`turns` in `kyber.server()` counts transactions; every turn rolls back).
- **Keeping snapshots aligned with decoding:** replay exposes commits before finishing their records, while decoding reads only completed records. Before probing or running a batch's first query, the worker checks where the active replay record ends, ends its transaction, waits up to 2 ms for replay to finish it, decodes outside any transaction holding no snapshot, and takes a new snapshot (up to four retries)—avoiding holding interrupts across long decodes, which would stall conflicts and shutdown. If decoding still lags, probes fall back to runs and runs proceed (emitting empty post-decode changes for `awaitTxId()`), tracked by `replay_waits` and `replay_misses` in `kyber.server()`. Outcomes apply only on the snapshot that produced them (including probe groups and probation); checks and scrubbing work identically to primaries.
- **Recovery conflicts:** conflicts cancel the worker's transaction rather than the worker itself, letting the batch continue in a new transaction (`conflicts` in `kyber.server()`). An interrupted family discards its work (so a new snapshot cannot corrupt read sets), probes fall back to runs, and runs stay dirty with nothing delivered. One exception: a conflict inside a user function's own subtransaction (such as a PL/pgSQL `EXCEPTION` block) terminates the worker as Postgres terminates any session there, and clients resubscribe (user-raised errors with the same SQLSTATE fail normally, distinguished by error origin). A conflict during slot creation also ends the worker quietly so clients resubscribe once replay passes.
- **First results after writes:** to prevent a new live query from missing a recent write or newly created table due to replication lag, the client reads `kyber.position()` on the primary and passes it as `kyber.subscribe_after`. The standby worker holds the request until replay passes that position (woken by replay, without blocking a backend): at 20 ms replication lag, first results arrived in a median 22 ms on Postgres 18 and 19 (`kybersql/bench/standby-first.ts`), vs. 26–31 ms when waiting in the subscribing backend or client. Requests not reached within 10 s fail with the replay position; unsubscribed requests never run; primaries ignore the setting.
- **Catching up:** `sync()` reads `kyber.position()` on the primary and waits via `kyber.next(…, until_lsn)` on the standby. `awaitTxId()` uses standby proofs (which count only replayed commits) or checks transaction status on the primary and waits the same way; a lagging standby causes waits or timeouts while continuing to serve valid older states.
- **Slot creation and `kyber.log_standby_snapshot()`:** a standby slot starts at the last restartpoint and becomes ready on the next running-transactions WAL record. On a quiet restarted primary, only the primary can log one (`pg_log_standby_snapshot()`, normally superuser-only), so Kyber exposes `kyber.log_standby_snapshot()` to all roles, invoked by the driver while `kyber.next` and `kyber.server()` report `{"waiting": {"for": "primary", …}}`. Because each record causes every logical slot on the primary to write a file with two fsyncs, it logs at most once per second server-wide and does nothing when no standby is connected. Like a primary, the standby worker exits 60 s after its last subscription (5 s [without the preload](#without-the-preload)), dropping its slot and `catalog_xmin`.
- **Slot invalidation, promotion, and minimum version:** if primary vacuum removes needed catalog rows (prevented by `hot_standby_feedback`), recovery invalidates the slot; the worker checks on every pass and exits so clients resubscribe. Promotion similarly restarts the worker as a primary worker. Before Postgres 16, `kyber.subscribe` on a standby fails with `live queries on a standby need Postgres 16 or later`.

### Standby disk impact and benchmarks

Running the worker on a standby shifts most live-query overhead off the primary while adding two storage trade-offs:

- **Primary vacuum:** with `hot_standby_feedback`, slow reruns hold back vacuum on the primary just like any long standby query.
- **Standby disk:** unread WAL for the standby's logical slot stays on the standby's disk rather than the primary's; set `max_slot_wal_keep_size` on the standby to bound disk use at the cost of slot invalidation and client resubscription.

Worker CPU per commit on Postgres 18.7 (`c4a-standard-8`, primary and standby colocated on one VM, `kybersql/bench/standby.ts` with `STEPS=2000` and `PRIMARY=1`, 2,000 commits reaching 1 or 50 of 10,000 live queries, `kyber.pass_gap_ms = 0`, comparing `main` before standby delta support vs. now):

| Shape | Standby, before | Standby, now | Primary, now |
| --- | --- | --- | --- |
| 50 queries' rows in one commit | 1,143–1,146 µs | 667–676 µs | 570–573 µs |
| The same, 1,000 live queries | 1,596–1,609 µs | 1,109–1,136 µs | 969–975 µs |
| 10-row list | 53–59 µs | 68–80 µs | 61–65 µs |
| Count and sum, one group | 52–55 µs | 87–96 µs | 83–86 µs |
| Join, 10 rows | 70–86 µs | 84–87 µs | 80–81 µs |
| One row, no order | 43–48 µs | 52–56 µs | 47–64 µs |

Small shapes add a few microseconds on the delta path for the probe plus spare-time scrubbing. Median commit-to-delivery stayed 0.43–0.56 ms on the standby (0.06–0.10 ms on the primary), while the 50th query in a batch finished in 1.9 ms vs. 2.4 ms before. Under Neon Realtime's stress workload (`kybersql/bench/neon-h2h.ts eq:1000 agg`, `H2H_WATCH_URL` pointing to the standby), a write to one of 1,000 filtered queries reached its subscriber in 0.66–0.72 ms median (0.17–0.18 ms on primary), and one of 100 grouped queries took 0.80 ms (0.27–0.28 ms on primary), with every result matching a fresh `SELECT`.

## What the worker holds

Because an OOM kill on a background worker restarts Postgres, each database worker enforces its own memory budget via `kyber.max_worker_memory`—defaulting to 1/16 of server memory (minimum 16 MB; 0 disables the cap).

### Memory accounting and enforcement

The worker tracks all persistent state held between runs and enforces the budget without disrupting unrelated queries:

- **What counts toward the budget:** per live query, 16 bytes per row hash, its read set, parameters, and (on [the delta path](#the-delta-path)) row keys, sort values, and digest hashes; per statement, its text (stored once across all subscribers), kept plan, and classification; and per worker, catalog caches and decoding state. The `kyber.server()` function reports `memory` (all worker context blocks, allocator free space included) and `max_memory` in bytes.
- **Automatic RAM detection:** the default 1/16 share reads host RAM—or on Linux, the lowest enclosing cgroup limit (containers, systemd units), matching the JVM and Go runtime—at startup and on config reload so live container resizes take effect without a restart. An explicit byte size overrides the fraction (superuser-only; `ALTER DATABASE … SET` applies at next worker start).
- **Behavior at the limit:** past the budget, new subscriptions are refused without running (SQLSTATE `53400` naming the setting). Because query cost is known only after execution, any query growing past the limit on its first or a later run terminates with the same error and frees its memory while other queries continue undisturbed. Delta queries pushed over budget solely by row keys and sort values shed them and fall back to full runs (keeping hashes); [a reserve past a `LIMIT` window](#the-reserve-past-a-limit-window) goes first. Lowering `kyber.max_worker_memory` below current usage drops nothing immediately—it simply blocks new subscriptions and growing queries until closes bring memory under budget.
- **Walk frequency and exclusions:** per-query memory updates every run, while a full context walk runs once per second and whenever queries grow by 1/32 of the limit (taking 1.3 ms at 20,000 queries and staying within ~1% of the cap under subscription bursts). Two items are bounded separately outside this limit: transaction decoding (`logical_decoding_work_mem`, reported as `decoding`) so unrelated large transactions cannot kill live queries, and one in-progress run's row text (`kyber.max_result_bytes`, plus up to ~4× for output bodies; a batch holds only one run's text at a time).

### Measured per-query memory

Measured on Postgres 18.7 (8-vCPU Google Axion VM, `kybersql/bench/key-memory.ts`, `select id, pad from d where owner = $1 order by id` over ~100-byte rows; the `10,000`-row case reads `id > $1 … limit 10000` as an interval so keys stay out of the key index):

| Rows in each result | Off the path | On it, after a change | Live queries in 64 MB, off, on |
| --- | --- | --- | --- |
| 1 | 6.6 KB | 9.2 KB | 10,000, 7,200 |
| 20 | 9.7 KB | 15.3 KB | 6,800, 4,300 |
| 100 | 12.7 KB | 23.3 KB | 5,100, 2,800 |
| 10,000 | 201 KB | 630 KB | 325, 104 |

Per-query overhead breaks down across four structures:

- **Compact binary keys:** each row keeps a 16-byte hash plus its binary row key (just 4 bytes for fixed-width `int4`). On the delta path, rows also store keys, sort values, digest hashes, and (~20 bytes per row after the first change) key and order index entries.
- **Shared key index:** each indexed key appears once per table regardless of how many queries hold it (~37 bytes/row when unshared). Twenty-four queries watching the same 10,000 rows (one statement or 24 RLS roles) hold 223 KB each vs. 1,317 KB without sharing, and memory returns as queries close.
- **Shared statement text:** 2,000 parameterized queries on one statement hold 8.0 KB each whether the SQL is 53 bytes or 10 kB (vs. 28.2 KB if copied per query).
- **RSS multiplier:** worker RSS is roughly 1.5× the budgeted context memory before counting touched shared buffers.

### Permanent Postgres allocations and sizing

Some allocations made during reruns remain inside the worker process for its lifetime even after every live query closes, yet still count toward the budget: every subscriber `TimeZone` (~25 kB each), custom setting name (~300 bytes), dropped compiled function (~18 kB for PL/pgSQL), and new anonymous row type. Two rules prevent permanent lockouts:

- **Time-zone allowlist:** subscriber `TimeZone` must name a real file in Postgres's timezone directory (`pg_timezone_names`: 598 on Postgres 18, case-insensitive) or a fixed whole quarter-hour offset (`<+05:30>-05:30`); anything else is refused at subscribe time. Together these total ~700 zones (~17 MB worst case, more on system tzdata).
- **Automatic recycling:** a worker whose budget fills with permanent allocations [recycles cleanly](#a-worker-that-holds-too-much) at most once every 10 minutes per database. Runs pushing such a worker past its budget wait for the next worker instead of failing, so an abusive role naming new custom settings or dropping functions causes at most a periodic resync rather than locking out other subscribers.
- **Per-database sizing:** because the limit is per worker (per database), three active databases can use 3× as much. At the default 1/16 RAM share, a 1 GB host gets 64 MB (95–140 MB RSS, ~1/10 of RAM), a 4 GB host gets 256 MB (17,000–27,000 20-row queries), and a 32 GB host gets 2 GB (140,000–215,000 queries—more than one core can rerun simultaneously). Hosts running live queries in multiple databases should set an explicit absolute size.

## A worker that holds too much

Long-running workers can accumulate memory Postgres never frees back to the OS (such as ~25 kB per named time zone or ~18 kB per dropped PL/pgSQL function), which would permanently block new subscriptions once the budget filled. Between batches, the worker checks two thresholds:

| What it reads | Line |
| --- | --- |
| Memory in Postgres's caches: everything its contexts hold except its own (each query's memory and read set, their indexes, statements' text, its hash tables, the decoding of transactions, the delta path's changes) and the kept plans with their classifications. Read once the budget is full, at most once a second | More than half of `kyber.max_worker_memory`, with the budget full, and grown by a quarter of it since the worker's first batch, so that the caches a successor would load again do not count. With no limit, grown by 1 GB |
| On Linux, `RssAnon` beyond everything in its contexts, after `malloc_trim` gives back what malloc has freed, read once a second. This holds what no context knows of, such as a library's `malloc` and JIT | `kyber.max_worker_memory`, at least 256 MB. With no limit, 1 GB |

Crossing either line triggers a clean worker recycle:

- **Graceful handoff:** the worker logs a `WARNING` with the memory totals (plus a full memory-context breakdown on the second line), updates `recycles` and `last_recycle` in `kyber.server()`, gives clients up to 5 s to drain queued edits, and exits. Clients detect the new epoch, resubscribe, and wait for a fresh slot.
- **Rate limit and caveats:** each database recycles at most once every 10 minutes, bounding both false alarms and lockouts. The first threshold measures allocated context blocks at their high-water mark (reading 2,000 tables raised `CacheMemoryContext` to 8.5 MB with 349 kB live). Sanitized builds skip `RssAnon` because shadow memory and quarantine inflate it.

## The slot

A database with no live queries costs nothing: no worker runs, no slot retains WAL or `catalog_xmin`, and on Postgres 19 at `wal_level = replica`, logical WAL turns back off. The worker creates a temporary slot named `kyber_worker_<database oid>`, so it disappears automatically on clean stop or crash recovery—never blocking `wal_level = replica` restarts, `pg_upgrade`, offline cluster copies, or abandoned standbys.

### Slot creation wait and startup latency

Creating a logical slot must wait for every in-progress transaction holding an xid (across any database) to finish, which also guarantees no pre-slot commit is invisible to a first run:

- **Non-blocking subscribe and reporting:** `kyber.subscribe` returns immediately while the worker waits in the background. When nothing is ready to read, `kyber.next` and `kyber.server()` report `{"waiting": {"for": "transactions", "seconds": …, "blockers": [{"pid": …, "application_name": …, "xact_seconds": …}]}}` (showing ages according to `pg_stat_activity` privileges; the driver invokes `onWaiting` or emits a warning).
- **Timeouts and refusals:** an abandoned wait ends after one 60 s lease. Hard failures (`max_replication_slots` exhausted, wrong `wal_level`) return as query errors. Calling the first `kyber.subscribe` inside a transaction that has already written fails immediately because its slot would wait on itself.

Median time from subscribe to first result on Postgres 18.6 (load 40–80, alternating two rounds each against a prototype keeping a persistent slot across stops):

| | Temporary | Kept |
| --- | --- | --- |
| Server restarted, nothing open | 27 to 36 ms | 35 to 49 ms |
| Server restarted, four sessions writing | 22 to 37 ms | 24 to 27 ms |
| Worker ended, nothing open | 13 to 15 ms | 15 to 16 ms |
| Worker ended, a transaction open for 3 s | 3.1 s | 14 to 19 ms |
| Standby restarted, quiet primary, the driver asking it to log | 137 ms | 25 to 50 ms |
| Standby restarted, a primary's transaction open for 3 s | 3.1 s | 32 to 49 ms |

Server restarts terminate all transactions, so primary restarts pay no wait. The temporary slot trades only the two 3.1 s cases (worker or standby restart during a long transaction) to avoid persistent slots pinning WAL with no worker and breaking `wal_level = replica` restarts and `pg_upgrade`.

### Snapshot builder gap under DDL

Postgres's logical snapshot builder ignores catalog commits during `BUILDING_SNAPSHOT`, omitting them from `FULL_SNAPSHOT` historic snapshots until the next catalog commit (Postgres commitfest entry 5029, reproduced on 14, 18, 19, and `master`). Without mitigation, newly added columns or rewritten files vanish during replay, `DELETE`s without a replica identity drop silently before reaching the plugin, and stale layouts poison rerun caches (`select *` drops columns and explicit column queries fail).

Kyber compensates in the output plugin:

- **Advancing replay `xmin`:** each replay starts with its historic snapshot `xmin` at or past the oldest transaction still running after slot creation, since all older transactions have finished and the commit log resolves them.
- **Pre-consistent-point transactions:** transactions whose queued snapshot overrides the repaired `xmin` trigger every query and flush caches (missing-column terms already match, and the delta path already rejects mismatched descriptors).
- **Measured impact:** across 1,500 cold starts under DDL (18 live queries each compared to fresh runs), this reduced stale deleted rows from 1 to 0 and worker errors from 11 to 0. It adds zero cost when no transaction is open at slot creation, and at most ~1 extra rerun under 8 concurrent writers (54 vs. 50 avg for 50 queries, 583 vs. 500 for 500; identical medians of 50 and 500, with no first-result delay).

### WAL retention, DROP DATABASE, and Postgres 19

Active slots interact with WAL bounds, database DDL, and Postgres 19's dynamic `wal_level`:

- **WAL bounds (`max_slot_wal_keep_size`):** the worker confirms WAL continuously, though long reruns (single-process) and the oldest open writing transaction hold the slot back. Set `max_slot_wal_keep_size` (which Kyber does not alter) to cap disk growth; exceeding it sends `SIGTERM` to the worker and invalidates the slot, causing clients to resync cleanly on a fresh slot. Idle workers drop their slot 60 s after the last subscription (5 s [without the preload](#without-the-preload)).
- **`DROP DATABASE` and `CREATE DATABASE … TEMPLATE`:** because an active logical slot blocks `DROP DATABASE` even `WITH (FORCE)`, the preloaded utility hook stops the worker first and blocks new workers until the statement completes (and does the same for idle workers during `CREATE DATABASE … TEMPLATE`). [Without the preload](#without-the-preload), `DROP DATABASE` is refused while the worker holds its slot.
- **Postgres 19 dynamic logical WAL:** at `wal_level = replica`, the first logical slot enables logical WAL without a restart when the worker calls `EnsureLogicalDecodingEnabled()` after `CreateInitDecodingContext`, and dropping the last slot turns it off lazily on the checkpointer's next pass. Enabling waits for every backend to absorb a global barrier: if a backend is blocked writing to a stalled client, callers see `{"waiting": {"for": "logical_wal", "blockers": [those backends]}}` until it unblocks or terminates.

### Logical WAL overhead

At `wal_level = logical`, updates log the entire new row rather than only changed bytes, so extra WAL scales with row width rather than update size. Measured on Postgres 18 and 19 alike (WAL bytes per single-row `int` update beside a `text` column, and per insert, each in its own commit past the first full-page image; Postgres 19 measured at `wal_level = replica` off vs. on via a logical slot):

| Text beside it | Update, `replica` | Update, `logical` | More | Insert, `replica` | Insert, `logical` | More |
| --- | --- | --- | --- | --- | --- | --- |
| 10 bytes | 165 | 189 | 15% | 252 | 260 | 3% |
| 100 bytes | 172 | 284 | 65% | 345 | 353 | 2% |
| 1,000 bytes | 176 | 1,195 | 577% | 1,253 | 1,261 | 1% |

Tables with `REPLICA IDENTITY FULL` also log the entire old row. Weigh row widths on update-heavy tables, keeping in mind that logical WAL applies for as long as any logical slot (Kyber's or another's) exists.

## Without the preload

Running `CREATE EXTENSION kyber` is the entire install once the extension files are on disk (plus `wal_level = logical` before Postgres 19). Sessions remain untouched until they invoke a `kyber` function, nothing is reserved at startup, and a missing library file affects only live queries. Adding `shared_preload_libraries = 'kyber'` and restarting enables the preloaded features noted throughout this document:

| | Without the preload | Preloaded |
| --- | --- | --- |
| Shared memory | The same at the first subscription, with `kyber.max_databases` at its default, since it is a setting of the preload: the DSM registry from Postgres 17, and before it a segment of its own, whose handle takes 4 bytes of the room a server keeps spare | 751 kB at startup |
| Commit wake-up | The condition variable a logical walsender sleeps on, which every WAL flush broadcasts, from Postgres 16 with `max_wal_senders` above 0. Otherwise it looks every 10 ms | A callback in each committing session, and the same condition variable |
| Before a probe | Flushes whatever WAL is not yet flushed, since no session counts its commits with `synchronous_commit = off`, whose record can be visible before it is flushed; nothing to flush costs nothing | Flushes only when a session has committed so since the last flush |
| Idle exit | 5 s | 60 s |
| `DROP DATABASE` | Refused while the worker holds its slot, even `WITH (FORCE)`. `ALTER DATABASE … ALLOW_CONNECTIONS false` ends the worker in under 30 ms, and the drop works | Works at once |
| A [tracked unlogged table](#unlogged-tables)'s write | Reaches every live query on the table, since its rows have no shared memory to wait in | Each row matched |
| A commit that writes only tracked unlogged tables | Waits for its flush, which wakes the worker | Commits without waiting, and the worker flushes for it |
| `CREATE DATABASE … TEMPLATE` from an idle worker's database | Postgres ends the worker itself on 19 (`BGWORKER_INTERRUPTIBLE`). Before 19 it is refused until the worker ends | Works at once |

### Segment versioning and visibility backoff

Two mechanics differ when the library loads dynamically rather than at postmaster startup:

- **Shared segment versioning:** the first process that calls a `kyber` function creates the shared memory segment, which lasts until server restart. If the shared library file is replaced under a running server, new sessions detect a `KYBER_SHARED_VERSION` mismatch against the live worker's segment, refuse to attach, and ask for a restart.
- **Commit visibility backoff:** WAL flushes occur before a commit becomes visible, and without preloaded callbacks nothing signals visibility directly. A still-dirty query therefore re-checks on a 1 ms to 64 ms backoff while waiting on visibility (for example, until a synchronous standby replies).

### Wake-up latency benchmarks

Commit acknowledged to event on Postgres 19 RC1 (10-core Mac, load 200–350, milliseconds):

| Wake-up | Idle p50 / p90 / p99 | Back to back p50, rate | `synchronous_commit = off` p50 / p90 |
| --- | --- | --- | --- |
| Preloaded | 0.23 / 2.17 / 16.62 | 0.13, 2,801/s | 102 / 110 |
| Condition variable | 0.23 / 1.17 / 23.01 | 0.10, 3,357/s | 99 / 172 |
| `session_preload_libraries` | 0.24 / 1.16 / 7.12 | 0.12, 2,830/s | 102 / 107 |

These numbers were recorded before preloaded workers also slept on the condition variable and flushed asynchronous commits on their next pass ([below](#matching-at-scale)), using the physical walsender `wal_flush_cv` (broadcast in the same call on primaries). Before Postgres 16 or with `max_wal_senders = 0`, nothing broadcasts WAL flushes, so the worker polls every 10 ms—consuming 0.53–0.57% of a core while active vs. 0.07% asleep.

The same benchmark on Postgres 19 RC1 inside a Linux container on the same machine (load 50–100):

| Wake-up | Idle p50 / p90 / p99 | Back to back p50, rate |
| --- | --- | --- |
| Preloaded | 0.67 / 4.92 / 20.88 | 0.47, 195/s |
| Condition variable | 0.88 / 3.90 / 73.45 | 0.53, 176/s |
| Every 10 ms | 8.96 / 13.90 / 63.96 | 10.08, 80/s |

Key overhead and Postgres 19 cold-start observations:

- **Why `session_preload_libraries` is avoided:** connections opened before reload keep the fallback latency, every new connection pays 0.69 ms, and a missing library blocks all new logins.
- **Commit and cross-database costs:** committing sessions cost 28–46 µs in all modes (within noise). Without the preload, commits in other databases cost the worker 12 µs each vs. 0–1 µs preloaded (1.2% of a core per worker at 1,000 commits/s).
- **Postgres 19 `wal_level = replica` startup:** cold first results took 11.7 ms idle, 13.8 ms beside 500 idle connections, and 22.4 ms under 8-client pgbench (switching logical WAL on took 0.9, 3.3, and 1 ms respectively). A 3 s open transaction pushed startup to 3,033 ms while the slot waited. Logical WAL turned back off 9–11 ms after the last slot dropped when the checkpointer was free, or 266 s during a spread checkpoint.

## Checking the stream

Because clients reconstruct each result from incremental worker edits, a dropped, duplicated, or misapplied body would leave client state silently wrong until the next full result. Two end-to-end checks catch any discrepancy:

- **Delivery sequence numbers:** every body carries a monotonically increasing delivery number starting at 1 for the first full result; the client rejects any gap or duplicate.
- **Rolling result digest:** every result body carries the row count, the XOR of every row's 64-bit FNV-1a hash (computed identically in C and TypeScript over each value's length and UTF-8 bytes regardless of database encoding, with a distinct `NULL` marker), and the hashes of the first and last rows. The client updates the XOR incrementally by hashing only added, removed, and endpoint rows while the worker hashes rows as it writes them.
- **Automatic resync:** on a sequence error or digest mismatch, the client drops and resubscribes that query, delivering the new full result as a diff from its last state and incrementing `repairCount`.
- **What the digest does and does not decide:** it will not catch rows swapped strictly between interior positions with nothing else wrong, or cancelling XOR collisions (2^-64 random chance). Row-change detection itself relies on the worker's secret-keyed SipHash, so rows crafted to collide under FNV-1a still deliver as real changes.

## Catching up

Calling `live.sync()` resolves once the live query reflects every transaction committed before the call (whether or not it touched the query), and `live.awaitTxId(txid)` resolves once that specific transaction is reflected (waiting for commit, or rejecting on rollback).

### WAL position targets and single-trip sync

Both methods track worker progress against flushed WAL positions:

- **WAL target:** both target `kyber.position()`—the current WAL insert position, flushed so commits made under `synchronous_commit = off` are covered. The worker publishes how far it has decoded and rerun (excluding deferred queries), and `kyber.next(…, until_lsn)` returns once passed, ending with that position and all preceding results; untouched writes resolve immediately.
- **Single-trip sync:** on a single server, the driver captures the position and waits for it in one SQL statement (an earlier position cannot answer because catalog messages may still be in flight; separate watch routes query the writer for the position first). One trip is the minimum possible for `sync()`, down from two statements previously (and three for `awaitTxId()`).

Measured for 100 calls on one live query after unrelated writes, with 1 and 10,000 queries in the database (`kybersql/bench/progress.ts`, Postgres 18.7 preloaded on a quiet 8-core VM):

| Call, live queries | Trips, before | Trips, now | Median, before | Median, now | p99, before | p99, now |
| --- | --- | --- | --- | --- | --- | --- |
| `sync()`, 1 | 200 | 100 | 0.28 ms | 0.20 ms | 1.12 ms | 0.53 ms |
| `awaitTxId()` at once, 1 | 300 | 1 | 0.26 ms | 0.037 ms | 0.69 ms | 0.15 ms |
| `awaitTxId()` 5 ms later, 1 | 300 | 0 | 0.29 ms | 0.006 ms | 0.84 ms | 0.016 ms |
| `sync()`, 10,000 | 200 | 100 | 0.18 ms | 0.13 ms | 0.33 ms | 0.27 ms |
| `awaitTxId()` at once, 10,000 | 300 | 1 | 0.23 ms | 0.035 ms | 0.32 ms | 0.083 ms |
| `awaitTxId()` 5 ms later, 10,000 | 300 | 0 | 0.25 ms | 0.007 ms | 0.37 ms | 0.029 ms |

### Commit proofs for zero-trip awaits

Most `awaitTxId()` calls cost zero round trips, answered either by a delivery naming the transaction or by a commit proof the worker publishes after each pass. Because snapshots alone cannot distinguish rollbacks, each proof uses a 64-bit mask where bit `i` confirms the worker decoded full transaction ID `newest - i`, processed its catalog messages, and ran every affected query:

- **On a primary:** counts a commit once its transaction lock releases (meaning it left the proc array and sent invalidations, including after `COMMIT PREPARED`). Because commit callbacks wake the worker slightly before lock release, locked commits are rechecked on a 1 ms to 64 ms backoff (catching commits held by a synchronous standby).
- **On the commit ring:** matching commits count once the worker reads their frame (published after lock release); non-matching commits publish no frame and count once the commit log shows commit with no lower xid still committing (rechecked on a 1 ms to 64 ms backoff).
- **On a standby:** counts only commits replay has reached.
- **When proofs publish:** only when no sweep waits and no query owes a run. Deferred queries are listed by subscription ID as exceptions (waiting past the 512-floor limit); awaits on excepted subscriptions fall back to asking the server.

Proofs are opt-in per listener so idle clients pay nothing (broadcasting every proof to 50 idle clients cost 2.8 ms of backend CPU per commit, and attaching proofs to every reply added 106 of 411 wire bytes on a top-1,000 leaderboard in `kybersql/bench/rooms/leaderboard.mjs`):

- **Listener signaling:** listeners pass `-1 - (serial << 1 | wake)` as `for_sub` to `kyber.next` (with no `until_lsn`). With `wake` set, `kyber.next` returns as soon as a proof newer than `serial` publishes (even with no rows); without `wake`, newer proofs piggyback on regular replies.
- **Adaptive wake and placement:** the driver enables `wake` while an await is active (keeping it until two proofs in a row answer none) and until the first proof arrives so nudges confirm server support. Idle clients pass a future serial to suppress proofs while still waking on an await's nudge. A live query whose first result arrived without a proof anchors to the next proof (the worker publishes an empty proof at startup before sealing results), and unplaced queries ask the server immediately.

### Fallback awaits and concurrent writers

When no proof answers an await, the driver executes one statement that checks transaction status, reads the WAL position if committed, and runs `kyber.next` up to that position for its subscription (using a negative `for_sub` with `until_lsn` to nudge the listener into requesting proofs, and rejecting on rollback or forgotten xid). Any proof arriving meanwhile resolves the await too. Fallback triggers when:

- no newer proof arrives within 20 ms;
- two newer proofs skip the transaction;
- the subscription is excepted, or the transaction is older than the 64-bit mask.

Measured for concurrent writers in one client each awaiting their own unrelated commits (`kybersql/bench/progress-writers.ts`):

| Writers | Awaits | Asked the server | Median | p99 |
| --- | --- | --- | --- | --- |
| 1 | 100 | 1 | 0.050 ms | 3.5 ms |
| 4 | 400 | 0 | 0.053 ms | 0.15 ms |
| 16 | 1,600 | 0 | 0.10 ms | 0.54 ms |
| 64 | 6,400 | 8 | 0.14 ms | 1.7 ms |

The 8 server queries at 64 writers aged past the 64-bit mask before a proof arrived. With a synchronous standby 10 ms away holding commit locks, 64 writers asked the server 32 times in 3,200 awaits (0.20 ms median); when each writer's commits also touched other queries, they asked twice (2.8 ms median). Standard commit visibility rules below still apply: commits already visible to a query's snapshot are skipped, and registrations report recent commits their snapshot missed.

## Joining a running query

For a snapshot and the changes that follow it, open the iterator before the next `await`:

```ts
const query = sql`select id, title from todos order by id`;
await using live = await query.watch({ key: row => row.id });
const batches = live.batches()[Symbol.asyncIterator]();
const snapshot = live.initialData;
const next = await batches.next();
```

The client already holds the latest rows, even if the first reader asked only for `.changes()`. A late reader waits for the subscription to catch up to a fresh WAL position (readers arriving during that wait join the next round, and a worker restart waits for the replacement result), then decodes the rows and attaches without yielding—so concurrent commits may already appear in the snapshot, and normal joins need no rerun or edit history:

| Reader | First result | After a lost stream |
| --- | --- | --- |
| `query.watch({ onValue })` | On the handle as `initialData` | Calls `onValue` if the result changed |
| `query.changes()` | Omitted, including writes visible at startup | Emits the edits from the last result to the recovered one |
| `live.batches()` | On the handle as `initialData` | Delivers a batch with `resynced: true`, even without edits |

Separate calls share the server subscription by default, but each has its own starting point and decoded rows. Applying a separately opened change stream to an earlier snapshot can skip or repeat edits, since a change stream describes result differences rather than a commit log.

## Commits and snapshots

Each run executes under its batch snapshot, and every decoded commit either is already visible in a query's last snapshot (skipped) or reaches it and marks it dirty—so no commit is missed or counted twice.

### Visibility order versus WAL order

Because a backend writes its WAL commit record before leaving the proc array (a gap lasting a network round trip under synchronous replication), a commit can be decoded before it is visible to a snapshot taken just after. Two rules close this gap:

- **Recent-commit history at registration:** the plugin retains the tables written by the last 16,384 writing commits (in commit order and indexed by xid). When a read set registers with its snapshot, the plugin scans newest-first until the newest preceding xid falls below the snapshot's `xmax`, then looks up older in-progress xids by ID—reading only commits since the snapshot even when a long transaction pins `xmin` far back. Every commit the snapshot missed that touched a depended table triggers immediately. If a synchronous standby holds a commit back past 16,384 newer commits (still listed as in-progress in the snapshot but committed in the commit log), it reaches the read set regardless of table and triggers a rerun once visible.
- **Deferring invisible commits:** a run reports only commits visible to its snapshot. A query whose every pending commit is still invisible stays dirty without running until commit callbacks wake the worker, preventing a tight rerun loop while a synchronous standby answers and preventing a result from claiming commits it does not yet show.

### Logical messages and read-set safety

Transactions replay at commit against all read sets registered before decoding reaches them, with strict hardening around untrusted inputs:

- **Authenticated logical messages:** because `pg_logical_emit_message` is callable by `PUBLIC`, the plugin processes only `kyber.track` messages carrying a valid HMAC under the server's key ([Unlogged tables](#unlogged-tables)), ignoring forged messages.
- **Safe term decoding:** read sets are bounds-checked, restricted to non-volatile C functions taking the column and value, and decode domain values as their base types so checks never run arbitrary role functions as superuser (any other term counts as a match). Values and row keys are serialized in each type's binary `send` format independent of session settings (`DateStyle`, `TimeZone`). A query registers its first read set alongside its first result, relying on the recent-commit rule above for commits in between.

### Term evaluation limits

Because the plugin evaluates terms on every change with cancels disabled (outside `kyber.rerun_timeout`), two caps protect the worker by forcing expensive terms to match immediately:

- **Size cap:** value bytes × row-value bytes exceeding 16,777,216 (reached by 4 kB against 4 kB). A 40,000-number `jsonb` array filtered against another otherwise stalls the worker for 10 s without checking cancels; at the cap it takes ~6 ms.
- **Time cap:** 100 ms total across one row's terms whenever any term calls a non-leakproof function. A `jsonpath` with ten `.**` steps over 100 nested arrays (201 bytes requesting ~10^13 items) cancels at its interrupt check and marks that term a permanent match.
- **Full run instead of probe:** any change hitting a cap goes to a full run rather than a probe—a probe would invoke the same function on that row for the full `kyber.rerun_timeout`, whereas an index-backed run passes only matching rows (taking 102 ms total: the 100 ms cap plus a 2 ms run).

## Loss windows

A table's loss window bounds how much acknowledged write history a crash may lose: call `kyber.loss_window(table, interval)` (1 ms to 1 minute, stored in `kyber.loss_windows`). Only the disk-flush wait changes—transactions still commit atomically, become visible immediately, and return errors normally:

- **The writer:** Kyber's executor and utility hooks record every table a transaction writes, including inside functions and triggers. At pre-commit, a transaction that wrote only tables with a loss window sets `synchronous_commit = off` for itself before `RecordTransactionCommit` reads it. Temporary and unlogged tables count as neither kind.
- **What still waits synchronously:** any transaction touching a non-window table; utility statements outside a short allowlist of non-writing or executor-driven statements (`COPY FROM` counts as its target table); direct catalog writes by functions (detected via catalog invalidations, or transaction stats for large objects); and transactions that explicitly execute `SET synchronous_commit` (`set_config()` is not intercepted).
- **The flusher:** at commit, the transaction posts a deadline (commit time plus the shortest window written) to shared memory and wakes the server-wide flusher worker if it is now the earliest. Started on the first windowed commit, the flusher flushes WAL at the earliest deadline and wakes each database worker (commits wait synchronously until the flusher is running; Postgres's WAL writer also flushes within three times `wal_writer_delay`).
- **Live queries:** because decoding reads only flushed WAL, windowed commits reach live queries once flushed. To prevent a rerun snapshot from exposing an unflushed commit, the worker flushes after taking each batch snapshot whenever any unflushed commit occurred since the last flush—ensuring every state delivered to clients survives a crash.
- **Window changes, drops, and failover:** `kyber.loss_window` acquires a lock conflicting with writers and invalidates the table's relation cache so all subsequent commits use the new window. An event trigger removes the row on `DROP TABLE` so reused OIDs do not inherit windows (if `event_triggers = off` or in single-user mode, the row remains). Windowed commits also skip waiting for synchronous standbys, so failover can lose up to one window.

## Coalesced writes

A coalesced table buffers writes in shared memory for up to its loss window, then flushes only the newest row per key in one sweeper transaction: call `kyber.loss_window(table, interval, coalesced => true)` (stored in `kyber.loss_windows`). Writes acknowledge at client commit and become visible to all sessions (including the writer) once the sweeper commits:

- **The writer:** after `standard_ExecutorStart`, the executor hook replaces a coalesced `INSERT` or `DELETE`'s `ModifyTable` node so Postgres's own plan evaluates rows, defaults, casts, and `ON CONFLICT`. An `INSERT` buffers detoasted tuples; a `DELETE` extracts its key from `WHERE` equalities (one per key column against fixed values cast to column types, checked by the planner hook before RLS adds policies). Buffered rows live in transaction memory, and savepoint rollbacks drop their own writes.
- **Transaction restrictions:** because buffered writes commit later in their own transaction, nothing else may commit without them. Any transaction mixing a coalesced write with another written or row-locked table, a disallowed utility statement, or `PREPARE TRANSACTION` fails at commit (advancing a sequence or acquiring an xid is allowed).
- **Commit handoff:** at pre-commit, the transaction reserves one of 8,192 transaction slots and copies its rows into a dynamic shared memory area bounded by `kyber.coalesce_memory` (failing cleanly if either is full). Commit itself cannot fail: it links the slot into the database queue due at commit time plus the window and wakes the sweeper. Writes to the same key apply in commit-link order, so a later commit overwrites an earlier one.
- **The sweeper:** expiry's per-database sweeper wakes at the earliest due time, drains the queue, and writes the newest row per table and key in one synchronously flushed transaction. Each write runs as its original role inside a security-restricted operation (`INSERT … ON CONFLICT` updating all other columns with `OVERRIDING SYSTEM VALUE`, or `DELETE` by key), preserving `search_path`, `kyber.connection`, and non-empty custom settings (inherited from leaders in parallel workers). Privileges, RLS policies, triggers, and constraints (with deferred constraints checked immediately) apply per write.
- **Failures and locks:** writes run in one subtransaction first, falling back to one subtransaction per write on failure. Rejected writes are dropped, counted in `kyber.server()`, and logged at most once per minute per table. Locked tables are skipped without waiting; transient errors (lock timeout, serialization failure, deadlock, resource shortage) re-queue for retry 100 ms later (along with remaining writes for that table on lock timeout) so one locked table never stalls others.
- **Schema changes, shutdown, and triggers:** each buffered write carries a hash of its table's columns and key; writes for altered, dropped, or rule-modified tables are dropped. On clean shutdown, the sweeper flushes its queue (retrying blocked tables for up to 1 s); crashes lose buffered writes (matching the loss window), and `DROP DATABASE` discards that database's queue. Coalescing uses hooks rather than triggers because a `DELETE` of a buffered row has no on-disk row to trigger on, and a skipping trigger reports zero rows written.

## Expiry and connections

Rows can expire automatically based on a `timestamptz` column registered via `kyber.expiry(table, column)` (stored in `kyber.expirations`). Because deletions commit normally, live queries see every expiry as an ordinary delete.

### The expiry sweeper and launcher

One launcher worker coordinates per-database sweepers that delete expired rows without letting locks or foreign-key blockers stall other tables:

- **Scheduled sweeps:** each database with active expirations runs one sweeper worker. Every `kyber.sweep_interval`, it reads `kyber.expirations` and runs `DELETE FROM t WHERE col <= now()` per table in its own transaction, as the table owner, under a fixed `search_path`, in a security-restricted operation (`SET CONSTRAINTS ALL IMMEDIATE` checks deferred constraints at each delete because security-restricted operations do not queue deferred triggers). The required index keeps deletes bounded to expired rows, and the utility hook refuses dropping the last qualifying index before execution (since `DROP INDEX CONCURRENTLY` commits progressively).
- **Lock isolation:** a table locked longer than 1 s is skipped until the next sweep. If a delete waits 1 s on a row lock (on the table or a cascade target), the sweeper switches to row-by-row deletion using `FOR UPDATE SKIP LOCKED`, giving up immediately on locked rows and ending the pass after ten consecutive row locks so sweeps stay bounded.
- **Binary splitting on refusing rows:** if a row fails with a non-transient error (such as a foreign-key constraint without `ON DELETE CASCADE`), the sweeper rolls back to a savepoint, reads expired rows 1,000 at a time newest-first, and binary-splits failing blocks across subtransactions down to individual refusing rows—isolating a handful of held rows among 100,000 in a few dozen deletes (shrinking to single-row deletes if most rows refuse, capped at 1,000 deletes per sweep, with the next sweep resuming by timestamp, partition, and tuple position).
- **Remembered-row backoff:** each refusing row is remembered by partition, tuple position, and writer xid (so a new row reusing the slot is distinct), excluded from bulk deletes, and retried alone with exponential backoff from 1 s up to 1 minute—costing one delete per minute and clearing within a minute once freed. Caps sit at 10,000 remembered rows per table and 100,000 per sweeper, beyond which remaining rows retry individually each pass.
- **The launcher:** one server-wide worker (connected to no database) starts sweepers across all connectable databases at startup (covering pre-restart/promotion work) and whenever a commit adds to `kyber.expirations` or `kyber.proxies`, creates a database, or opens one to connections. Sweepers exit once no expirations remain.
- **Database-exclusive DDL:** because `DROP DATABASE`, `CREATE DATABASE … TEMPLATE`, `ALTER DATABASE … RENAME`, and `… SET TABLESPACE` reject active sessions, the utility hook stops the database's sweeper and holds restarts until the statement's transaction finishes (unless dropped), preventing stale reads and Postgres 14 rename-lookup failures.

### Column tracking, restores, connections, and tokens

Metadata tables survive dumps, restores, and schema edits while supporting expiring proxy connections:

- **Name-based tracking:** `pg_dump` stores `kyber.expirations` by table and column name because restores renumber columns. An event trigger on `ALTER TABLE` tracks column renames (including in child tables) and refuses changes that remove the `timestamptz` column or enable `FORCE ROW LEVEL SECURITY` (which would filter the owner's deletes). Another trigger cleans up rows on table or column drop (if event triggers are off, the sweeper logs the missing column).
- **Owner-verified restores:** on managed Postgres, a superuser installs the extension while the app role dumps and restores. All four dumped tables grant `INSERT` to every role, guarded by `ALWAYS` triggers (firing even under `session_replication_role = replica`) that restrict expiry and loss-window inserts to the table owner, proxy and connection inserts to the database owner, and loss windows to 1 ms–1 minute.
- **Connections and cascading expiry:** proxies live in `kyber.proxies` and expire by `expires_at`; `kyber.renew_proxy` extends `expires_at` by the proxy's lapse and refuses already-expired proxies so lapse is final even before sweeping. Rows in `kyber.connections` reference their proxy with `ON DELETE CASCADE`, propagating proxy expiration to application rows via standard foreign keys.
- **Hashed tokens:** each proxy and connection uses a random token whose SHA-256 hash alone is stored, making the tables safe to read and dump. Sessions set `kyber.connection` to their token and read `kyber.connection_id()`, which live queries cannot call because the worker reads the table outside the query plan and would not track connection expiry.

## Unlogged tables

Logical decoding cannot see unlogged tables because they write no WAL. Calling `kyber.track(table)` on a non-partitioned, non-temporary unlogged table attaches triggers that capture changes into shared memory and emit authenticated logical messages at commit:

- **The triggers:** `kyber.capture()` runs `AFTER INSERT OR UPDATE OR DELETE` for each row and `AFTER TRUNCATE`, both enabled `ALWAYS`. The observer accepts an unlogged table only while both triggers exist unmodified (enabled `ALWAYS`, no `WHEN`, no column list, invoking the C function verified by address); any other state refuses the live query with instructions to call `kyber.track`, and altering a trigger invalidates the table so active queries re-check and terminate.
- **The writer:** the row trigger copies detoasted rows into transaction memory (whole old and new rows on `UPDATE`, whole old row on `DELETE`), prefixing each table with a schema record on first write and after column changes, and truncating on savepoint rollback. When the worker reads a patched Postgres commit ring (which carries rows directly), the trigger skips copying and marks the table whole.
- **Commit handoff:** at pre-commit, the transaction reserves one of 4,096 slots under its xid, copies rows into a dynamic shared memory area bounded by `kyber.tracked_memory`, and emits a transactional `kyber.track` logical message listing each table, truncation status, and whether rows are buffered. If slots, memory, a worker, or preload are absent—or the transaction is prepared—the message marks the table whole instead; commits never fail for lack of room.
- **HMAC authentication:** because any role can emit a `kyber.track` message, every message ends with a 16-byte HMAC-SHA256 computed with a random 32-byte key stored in `kyber_track.key` in the data directory (created by the first writing session and cached per process). Unsigned messages are ignored; unreadable keys fall back to marking tables whole.
- **Durability and flush timing:** a transaction touching only unlogged tables writes no WAL before the message. Preloaded, it sets `synchronous_commit = off` and lets the worker flush afterward; without the preload, no backend counts async commits so the transaction waits synchronously for its flush rather than stalling up to `wal_writer_delay`.
- **Decoding and delta support:** messages decode in commit order under the transaction's catalog snapshot (or mid-stream for streamed transactions). The plugin retrieves buffered rows by xid for valid signed messages and feeds them—complete with whole old rows regardless of replica identity—into matching and the delta path. Shape mismatches, missing rows, or whole-table markers notify all queries on that table; unparseable records notify all queries in the database.
- **Cleanup, crashes, and standbys:** aborts free their own slots; skipped rows (such as past a new slot start) are swept once per second once their message precedes both the oldest open decoding transaction and the read position; `DROP DATABASE` frees that database's rows. Crashes empty both unlogged tables and shared memory, prompting clients to resubscribe. Because standbys cannot read unlogged tables, live queries on them run only on the primary.

## Materialized views

Live queries read materialized views just like tables, rerunning on every refresh:

- **Plain refresh:** writes new data to separate storage skipped by logical decoding, then swaps storage by updating the view's `pg_class` row; the resulting relation invalidation triggers every query reading the view.
- **Concurrent refresh:** deletes and inserts changed rows (reported via decoding) and also updates `pg_class`, triggering every query on the view even when no row changed.
- **`WITH NO DATA`:** leaves the view unreadable, so the next rerun ends the live query with Postgres's error.

Writes to underlying tables do not trigger queries on a materialized view until a refresh runs. Because Postgres forbids unlogged materialized views, all refreshes replicate in WAL and work on standbys.

## Why the observer's read set is enough

A commit can change a query's result only by making at least one scan return different rows. The first such scan in plan order still ran with its recorded scan keys (every prior scan returned identical rows), so the commit must do one of three things:

- insert a row satisfying the scan's terms;
- update a row into those terms (where the new row is in the change);
- update or delete a row the scan returned, whose replica identity key is in both the change and the read set.

Scan capture handles special plan shapes conservatively so no change slips through:

- **Unreturned rows and bitmap `AND`:** a row in a range that failed other filter conditions cannot alter the result unless updated into them; a bitmap `AND` records only its first child, which always executes and is a superset of the `AND`.
- **Nested loops and replica identities:** a nested loop's inner scan records one range per distinct probed key so unprobed keys never trigger reruns. Under `REPLICA IDENTITY FULL`, old rows are checked against terms too; tables with no replica identity are watched whole because changes omit old rows; index-only scans are disabled during capture so scans always return row keys.

### Safe term evaluation

Because the plugin evaluates terms inside the worker under server settings rather than query settings (and on rows no scan produced), two rules prevent missed changes or worker crashes:

- **Immutable operators only:** any comparison reading session settings is omitted from its range (widening the range, or watching the whole table if no terms remain)—for example, comparing `timestamptz` with `date` or `timestamp` (reads `TimeZone`), or `pg_trgm`'s `%` (reads its threshold).
- **Errors match permanently:** if evaluating a term raises an error (such as reading a composite after `ALTER TYPE … ADD ATTRIBUTE`, a renamed enum label, or a `LIKE` pattern ending in an escape), the term becomes a permanent match so the query reruns and reports any real Postgres error.

### DDL, composite types, and procedural bodies

Schema changes alter results without writing table rows, so Kyber tracks relation dependencies, composite types, and hidden function-body types at multiple layers:

- **Plan relations (`relationOids`):** the observer records every table, partitioned parent, and view a plan depends on. Relation cache invalidations logged by DDL transactions trigger all dependent queries, and any term or key whose column changed type since capture defaults to a match.
- **Composite type relations:** because composite attributes live on a backing relation that plans do not list, the observer records up to 256 composite-type relations appearing anywhere in plan columns, constants, casts, function returns, or statement parameters (even unused ones)—recursing into arrays, domains, ranges, nested composites, and table row types—so `ALTER TYPE` triggers reruns like table DDL.
- **Hidden types inside function bodies:** PL/pgSQL variables and expressions can reference types invisible to any plan. The plugin therefore inspects catalog writes for pre-existing types and sweeps all queries when a transaction adds, drops, retypes, or renames a composite attribute; alters a domain's check, default, or nullability; or renames, moves, or drops a composite, domain, enum, or range (types created and dropped in one transaction are ignored).
- **Table row types and non-structural DDL:** table, view, or foreign-table column/row-type DDL triggers only queries whose runs called procedural functions, domain checks, or folded `IMMUTABLE` functions (SQL functions expose row types in plans; C functions are assumed not to). Storage parameters (`ALTER TABLE … SET (fillfactor = 90)`), statistics, and non-unique index creation/validation/drops trigger no reruns (replanning lazily when stale), while `TRUNCATE`, temporary-table DDL (only dependent queries), view options, `user_catalog_table`, unique indexes (needed by delta proofs), and streamed-transaction invalidations trigger as required. Because nothing locks types like tables, the first batch seeing type DDL flushes worker caches before running.

### Global catalog invalidations and reloads

Catalog changes that produce no relation invalidation—function bodies, role memberships and attributes (including `BYPASSRLS`, untracked by Postgres plan caches through 18.6), schema grants, operators, casts, enum labels, and text search configurations—are handled via the invalidation queue rather than decoding:

- **Scoped function invalidations:** pre-fold parses show which functions a statement calls. Queries using only built-in C functions, built-in types and operators, and non-computed columns rerun only when a called function changes (including grants or `STRICT`) or a same-named function is added, renamed, or moved. All other queries (calling SQL/PL functions, user aggregates, `has_function_privilege()`, `to_regproc()`, `pg_get_*`, domain checks, or catalog tables) sweep on any function change. Changes to `kyber.subscribe` always sweep every query to re-check privileges, and role changes terminate revoked subscriptions.
- **Queue polling and `sync()` ordering:** backends emit invalidations after commit visibility (covering cross-database role changes invisible to decoding). The worker drains the queue every pass (and every 100 ms when idle). Because decoding can outrun invalidation dispatch, `kyber.next` stamps each `sync()` request with a queue sequence number and answers only after the worker drains past it and finishes queued sweeps. Frequently modified catalogs (`pg_type`, `pg_class`) are filtered against tracked user types and shadowing search-path names so `CREATE TEMP TABLE` costs nothing.
- **Measured overhead:** with 10,000 live queries on Postgres 18 (load 40–53, 8 s per DDL type), 50/s temp tables, create/drop table, and `ANALYZE` triggered zero reruns and cost under 0.1 s worker CPU (aside from one ~0.09 s sweep per connection slot creating its initial temp schema). Replacing an unused function under 1,000 built-in-only queries triggered zero reruns, and bursts deduplicate into a single sweep.
- **Config reloads and untracked blind spots:** reloading `postgresql.conf` or running `ALTER ROLE/DATABASE … SET` (detected by re-reading `pg_db_role_setting` on any queue message) sweeps all queries with new plans and is covered by `sync()`. Two edge cases stay untracked: a new table shadowing a search-path name already cached in a PL/pgSQL body's plan, and a table row type referenced inside an unreachable PL function called by an operator class or by OID from C.

## Runs in parallel

Because parallel workers bypass the leader's executor hooks, any scan below a `Gather` or `Gather Merge` records its whole table (the leader initializes every plan node, so capture sees scans inside parallel hash joins, sequence scans, index scans, and bitmaps). Parallel execution therefore runs only when whole-table tracking loses nothing:

- **When enabled:** solo full runs of a query whose previous run already read every table whole, after the plan cache chooses between generic and custom plans (the sixth serial run for parameterized statements; families also follow that choice). Plans use the role's login `max_parallel_workers_per_gather` (or a lower subscriber setting; 0 forces serial). Functions called inside a run still plan their own queries serially.
- **Returning to serial:** if any scan below a `Gather` returns 20,000 rows or fewer (which a serial run could index by key), the next run reverts to serial based on executor row counts.
- **User-defined functions:** parallel workers would execute database functions unobserved, so any parallel plan calling one is replanned serially (built-in query-running functions are already parallel-unsafe).
- **Always serial:** families and probes (since `Gather` distributes parameters once at startup), delta-path verification checks (comparing against serial order), and runs seeding the delta path.
- **Accounting, worker pool, and standbys:** parallel runs count all workers' time toward `kyber.rerun_max_share`, enforce `kyber.max_result_rows` as rows arrive, and draw from `max_parallel_workers` and `max_worker_processes` (falling back to serial if none are free). The `kyber.server()` function reports `parallel_runs`, and on a standby a recovery conflict cancels the workers with the run and retries it.

## Runs in helpers

One worker decodes commits, runs queries and queues results in turn, so a 150 ms run makes every other live query of the database up to 150 ms late. Set `kyber.rerun_helpers` to the number of processes that may take such runs, 1 to 16, and the worker hands them over and carries on. It is 0 by default, where the worker makes every run itself.

| What else the database is doing | Worker alone, p50 / p95 / p99 | With 4 helpers |
| --- | --- | --- |
| 1 live query that takes 148 ms to run, its table written twice a second | 0 / 70 / 130 ms | 0 / 1 / 1 ms |
| 8 of them | 52 / 136 / 144 ms | 0 / 1 / 1 ms |
| The checks of 8 such queries on the delta path, every 5 s | 0 / 18 / 50 ms | 0 / 1 / 1 ms |
| 8 clients subscribing at once, each to 5 queries that take 350 ms to run | 657 / 1,432 / 1,502 ms | 0 / 1 / 2 ms |

That is how late 300 one-row live queries hear of their changes, from a write's own clock to the client, on Postgres 18.7 and an 8-core Arm machine at 100 to 200 writes a second. The 8 clients in the last row have all 40 first results after 3.5 s with helpers, and 14.1 s without.

A helper gives the result the worker's own run would have given:

- **What it runs:** first runs, reruns and [checks](#the-delta-path) that take `kyber.rerun_helper_ms` (10 ms) or more. A statement with no run yet starts in the worker, which stops it at 10 ms and hands it over.
- **Snapshot and identity:** the helper imports the worker's snapshot, and runs as the query's role under its settings.
- **Commits meanwhile:** the worker keeps the rows of the commits it decodes, up to 16 MB, and holds them against the read set the helper returns. One that reached the query runs it again or takes its delta path, and one that did not costs nothing. Past 16 MB, a commit to any table the query read runs it again.
- **Delivery:** results leave through the worker, in commit order for each query. While a helper has a query, only its own subscriptions wait, as for one its share puts off.

Some work stays in the worker: probes, the states kept for aggregates, every run on the commit ring, and any run handed over before decoding has caught up with its snapshot.

| What happens to a helper | What happens to its query |
| --- | --- |
| Its run passes `kyber.rerun_timeout`, or `pg_cancel_backend` cancels it | The live query ends, as in the worker |
| It takes no notice of the timeout for 10 s more | The helper ends, and the query is refused from then on; the worker carries on |
| It is terminated, or has no memory for the result | The worker makes the query's runs for the next minute |
| A table the query read is altered during the run | The result is dropped and the query runs again, in the worker after two in a row |
| A standby's replay cancels the run | The query runs again, in the worker after two in a row |

Each helper takes one of `max_worker_processes`, keeps plans and caches of its own outside `kyber.max_worker_memory`, and ends after a minute with nothing to run. It is a `kyber helper` in `pg_stat_activity`, and `kyber.server()` counts `helpers`, `helper_runs`, `helper_checks` and `helper_drops`.

## Matching at scale

The output plugin indexes registered read sets by relation, row key, equality terms, and range intervals so each commit evaluates only relevant subscriptions instead of scanning every live query on the table.

### Key, equality, and interval indexes

Each read set is placed into the most selective index its scans allow:

- **Row-key index:** keys returned by scans are stored once per table with all referencing read sets, so queries reading overlapping rows share entries. Keys longer than 157 bytes (such as URLs) are stored as a 16-byte digest—any digest collision only triggers an extra rerun that finds no change, so digests stay until the query's next run.
- **Compound equality hash:** for each range, the plugin hashes all usable equality terms together (`tenant = 1 and owner = $1`).
- **Priority search tree for intervals:** when a range lacks usable equalities, the plugin indexes an interval on one column—preferring bounded windows (`d >= $1 and d < $2`) over single bounds (`id > $1`). Each column's tree splits by lower bound and keeps the largest upper bound at every subtree root for `O(log n + k)` lookup across `n` intervals with `k` matches. It supports built-in, immutable, leakproof same-type comparisons on integers, `oid`, `date`, `timestamp`, `timestamptz`, `uuid`, `bytea`, and `text`/`varchar` under the `C` collation; bounds over 8 KiB stay on the scan list.
- **Fallback verification:** ranges with neither equalities nor indexable intervals are checked on every table change. Every change looks up new-row values and old-row keys (or old-row values for whole-row read sets) and verifies candidates with their own operators; unplaceable changes (retyped column, unchanged TOASTed value, missing key) check every read set on the relation.

### Indexed pages and type rules

A page scanned in index order stops at its last row, so its read set records that upper bound (including ties on the boundary value):

```sql
select id, n from items where id > $1 order by id limit 50
-- reads id > $1 and id <= the 50th row's id
```

Pages filtered by leading equalities work the same way (`tenant = $1 and at > $2 order by at, id`), so rows appended past every open page reach none of them. Storing one interval over the key column replaces individual key entries—costing ~260 bytes per query instead of 368 KB for 10,000 keys.

Because a false non-match would drop an update, equality hashing accepts only types where equal values share identical bytes:

| Column | Indexed | Why |
| --- | --- | --- |
| `bool`, `int2`, `int4`, `int8`, `oid`, `date`, `timestamp`, `timestamptz`, `uuid` | Yes | One representation per value |
| `text`, `varchar`, under a deterministic collation | Yes | Their equality compares bytes; a compressed or TOASTed value is hashed as its bytes |
| `bytea` | Yes | Its equality compares bytes |
| `text`, `varchar`, under a nondeterministic collation | No | `'a' = 'A'` |
| `citext` | No | `'a' = 'A'`, and no built-in type promises anything of an extension's |
| `char(n)`, `bpchar` | No | `'a' = 'a  '` |
| `numeric` | No | `1.0 = 1.00` |
| `interval`, `float4`, `float8` | No | `'1 day' = '24 hours'`, `0 = -0` |
| A domain, an enum, `name`, and any other type | No | Not checked; they stay on the scan list |

Dropping an ineligible equality from the hash only widens its bucket, so a range combining an unindexed column and an indexed column still indexes by the second (`= ANY` is not treated as an equality here). Text terms always use the server's encoding—the worker sets `client_encoding` to match, and the observer writes values in server encoding regardless of any function's `SET` clause.

### Matching benchmarks and coarse query visibility

Measured on Postgres 18.7 (M1 Max, load 9–11, `kybersql/bench/scale.ts`, N live queries on distinct owners, 300 sequential single-row updates, three runs each):

| Live queries | Worker CPU per write | Commit to reflected, median (p99) | Subscribing them all |
| --- | --- | --- | --- |
| 100 | about 0.1 ms | 0.4 ms (0.8–1.5 ms) | under 0.1 s |
| 1,000 | about 0.1 ms | 0.4 ms (1.2–1.3 ms) | 0.2–0.3 s |
| 10,000 | about 0.1 ms | 0.3 ms (1.3–1.7 ms) | 2.2–2.3 s |

Before indexing, 10,000 queries cost 6.7 ms of worker CPU per write and 5.2 s to subscribe (scanning every read set on every write and rebuilding the index on every registration), and before commit wake-ups the median latency was 12 ms due to WAL polling.

Worker CPU per write touching none of 10,000 live queries on Postgres 18 (alternating builds before vs. with compound equality and text hashing, 4 rounds of 10 s at 100 writes/s, load 38–117; `checks` in `kyber.server()` confirms exact read-set evaluations):

| Read set | Before | With every equality hashed, and text |
| --- | --- | --- |
| `owner = $1`, `int4` | 0.040 to 0.042 ms | 0.040 to 0.043 ms |
| `owner = $1`, `text` | 3.0 to 3.9 ms | 0.040 to 0.051 ms |
| `owner = $1`, `varchar` | 2.6 to 3.6 ms | 0.042 to 0.051 ms |
| `tenant = 1 and owner = $1`, `int4`, index on both, one tenant | 5.0 to 5.5 ms | 0.039 to 0.051 ms |
| `tenant = 1 and owner = $1`, `text` owner, one tenant | 5.8 to 6.7 ms | 0.041 to 0.050 ms |

Three of the 20 new-build rounds measured 0.16–0.18 ms when an autoanalyze overlapped (before autoanalyze filtering stopped rerunning queries); matched writes reran their single query once in every shape.

Range and page matching on Postgres 18.7 (8-vCPU VM, `kybersql/bench/matcher.ts`, 100,000 live queries, 200 sequential single-row updates per row, 20 for appends):

| Read set | Write | Read sets checked, before and now | p99, before and now |
| --- | --- | --- | --- |
| A page of 50 over 300,000 rows | Past every page | 100,000, 0 | 948 ms, 0.23 ms |
| A page of 50 over 300,000 rows | Into 13 pages | 100,000, 13 | 39.5 ms, 1.5 ms |
| A date window | In none | 100,000, 0 | 31.0 ms, 0.23 ms |
| A date window | In one | 100,000, 1 | 31.5 ms, 0.47 ms |
| A page with no bound (`order by id limit $2`) | Past every page | 100,000, 0 | 36.7 ms, 0.23 ms |
| A page with no bound | Into one | 100,000, 1 | 37.2 ms, 1.1 ms |

Worker CPU per append past every page previously scaled linearly with query count and now sits below clock resolution over 20 writes (without the last-row upper bound, every page interval matched appends and the tree alone took 1.2 s CPU per append at 100,000 queries):

| Live queries | Before | Now |
| --- | --- | --- |
| 100 | 3.5 ms | under 0.5 ms |
| 1,000 | 5.0 ms | under 0.5 ms |
| 10,000 | 50 ms | under 0.5 ms |
| 100,000 | 787 ms | under 0.5 ms |

Because tracking precision follows Postgres's query plan, a plan shift can downgrade a query from row-level to whole-table matching without changing its results. Kyber never refuses such queries, but exposes them in `kyber.server()`: `coarse` counts queries whose last run scanned a table whole, and `coarse_queries` lists the most common statements (tables, query counts, and first 200 bytes up to 2 kB total, refreshed at most once per second). Following `pg_stat_activity` visibility rules, text and table names appear only to roles holding the privileges of a subscribed role or `pg_read_all_stats`; other roles see `<insufficient privilege>` and the count.

### Family execution benchmarks

All-in worker CPU per rerun (decoding, execution, read set, diff, and delivery) on Postgres 18 (medians of three runs vs. no families, load 200–260, 10,000 live join queries off the delta path with 100 or 10,000 dirty per commit; burst writes a table every query joins). A family amortizes overhead around each scan rather than merging scans themselves:

| Shape | One execution each | Family, and a read set left as it was |
| --- | --- | --- |
| 1 row, 100 dirty | 17.1 µs | 8.4 µs |
| 10 rows, 100 dirty | 32.8 µs | 19.0 µs |
| 20 rows, 100 dirty | 44.0 µs | 27.8 µs |
| 1 row, 10,000 dirty | 16.6 µs | 6.7 µs |
| 10 rows, 10,000 dirty | 31.6 µs | 18.0 µs |
| 20 rows, 10,000 dirty | 44.5 µs | 29.2 µs |
| Burst, 10 rows, each changed | 28.8 µs | 16.6 µs |
| Burst, 1 row, none changed | 15.2 µs | 5.3 µs |

In a 5,000-identity RLS chat room on analyzed tables, moving from per-identity plans to one shared plan and a family cut cost from 78 µs per rerun and 151 MB to 18 µs and 45 MB (on unanalyzed tables where executor sorting dominates, total CPU per message dropped from 1,920 ms to 1,470 ms). Statements on the delta path avoid full runs altogether; for full runs, a `LATERAL`/`unnest` query costs the same within noise, whereas [family probes](#batching-keys-and-family-probes) win because Postgres reads each changed key once across all queries.

### Commit wake-ups and asynchronous commits

Worker wake-up latency depends on whether Kyber is preloaded and how commits flush WAL:

- **Synchronous commit wake-up:** when preloaded, every committing backend sets its database worker's latch once a writing commit is durable and visible. Active passes re-check immediately so self-commits and waiting positions resolve without another wake-up. When idle, the worker waits up to 100 ms on the logical walsender condition variable (Postgres 16+, covering early wakes and all standby commits; before 16 it covers async commits). [Without the preload](#without-the-preload), no backend signals the latch, so the condition variable drives wake-ups when `max_wal_senders > 0`, falling back to 10 ms polling otherwise and before Postgres 16.
- **Asynchronous commits (`synchronous_commit = off`):** because decoding and standbys read only flushed WAL, a preloaded backend wakes the worker on async commit and the worker flushes WAL once at the start of its next pass (letting `kyber.pass_gap_ms` batch flushes; [loss-window](#loss-windows) tables remain handled by the flusher). At 1,000 single-row async commits/s on Postgres 18.6 (release build, 10-core Mac, load 30–52), commit-to-event latency dropped from 158–179 ms (WAL writer) to 0.21 ms median and 0.56–1.01 ms p99, at 84 µs worker CPU/commit vs. 24–26 µs.

Without the preload—and on standbys—async commit latency follows `wal_writer_delay` (200 ms default). Measured before the worker flushed async commits (200 probes, p50 / p99 ms, Postgres 18.6 arm64 Linux container under load; a 100 ms `kyber.next` client matches):

| `synchronous_commit` on the primary | Live query on the primary | Live query on a standby |
| --- | --- | --- |
| `on` | 3 to 6 / 42 to 91 | 5 to 6 / 50 to 61 |
| `off`, `wal_writer_delay = 200ms` | 171 / 212 to 253 | 171 / 220 to 372 |
| `off`, `wal_writer_delay = 10ms` | 11 / 28 to 52 | 13 / 33 to 37 |

### Streaming large transactions, DDL scope, and ANALYZE

Three decoding optimizations keep heavy write transactions and maintenance from blocking unrelated live queries:

- **In-process transaction streaming:** past `logical_decoding_work_mem` (64 MB default), Postgres 14+ streams large transactions incrementally to the output plugin instead of stalling replay at commit. Kyber matches changes as they write, tracks hits per subtransaction (discarding aborts and subaborts), and marks queries dirty only at commit. Read sets registered mid-transaction conservatively trigger at commit if the transaction wrote a depended table invisible to their snapshot. Streaming also eliminated 904 MB of disk spill during the benchmark below.
- **Transaction-scoped DDL:** only relation invalidations logged by a transaction itself trigger dependent queries at its commit, ignoring unrelated invalidations replayed or received mid-decoding.
- **Skipping `ANALYZE` and `VACUUM`:** both update `relpages` and `reltuples` in place and emit relation invalidations, so Kyber skips transactions whose only catalog writes target `pg_statistic` or `pg_statistic_ext_data` (or none). Live queries already refuse catalogs and statistics functions, plan shifts only affect unspecified row order, and each run's read set covers its own plan (verified concurrently by the oracle). At 10,000 live queries (load 100–150, three rounds), `ANALYZE` dropped from 10,000 reruns and 0.042–0.045 s worker CPU to 0 reruns and 0.001 s—leaving only the brief cache flush until decoding passes the invalidation and lazy replanning/reclassification on the next run.

Unrelated live-query latency during a 2,000,000-row update to an unwatched table (Postgres 18.6, M1 Max, load 70–80, alternating builds, three rounds each):

| Commit to the unrelated query's edit | Replayed at commit | Streamed |
| --- | --- | --- |
| Before the update | 1 ms | 1 ms |
| While it wrote, median (worst) | 10 to 13 ms (3.3 to 4.1 s) | 3 to 9 ms (32 to 134 ms) |
| Right after its commit | 2.6 to 2.9 s | 1 to 6 ms |

## Refused, with the reason

Any live query that reads state no commit can report terminates with a `LiveError` naming the cause:

- **Not a single `SELECT`:** anything Postgres parses as other than one `SELECT` (multiple statements, empty text, utility statements) is refused before execution (`a live query is one SELECT`).
- **Clocks, randomness, and transaction ages:** `now()`, `CURRENT_TIMESTAMP`, `random()`, `nextval()`, and `age()` or `mxid_age()` of a transaction ID (such as `age(xmin)`).
- **Untrackable catalog lookups:** `has_table_privilege()` and similar privilege checks on tables the query does not read, and `to_regclass()` on a table that does not yet exist.
- **Session-identity state:** because live queries execute in the shared worker rather than on a client connection, Kyber refuses `inet_*()` functions, `pg_settings`, `pg_my_temp_schema()`, session cursors, prepared statements, channels, `session_user` (the worker's is the query role, whereas a client using `SET ROLE` expects its login), and `current_setting()` on worker-managed settings (`application_name`, `transaction_isolation`, `lock_timeout`, `role`, etc.) or computed setting names—preventing RLS policies on `inet_client_addr()` from filtering against an empty address. Refused wherever planned, including PL/pgSQL bodies.
- **Untrackable relations:** system catalogs, temporary tables, untracked unlogged tables (see [Unlogged tables](#unlogged-tables)), and foreign tables.
- **Unobserved C and stats functions:** any volatile C function (`lo_get()`, `pg_relation_size()`) and all `pg_stat_*` functions (procedural-language functions are allowed because their queries run through the executor).
- **External connections and Kyber internals:** `dblink` anywhere (including PL/pgSQL bodies, because its connections reach other servers and outlive rollback), and every `kyber.*` function except `kyber.version()` (`kyber.next()` would deadlock the worker on itself, and the others change without commits).
- **Writes and WAL emission:** every rerun is read-only, so Postgres refuses writes (including in function bodies and `nextval()`). Because `pg_logical_emit_message()` is callable by any role and writes WAL even in read-only transactions, it is refused wherever planned (including PL/pgSQL expressions).

### Size limits, sequences, and sampled scans

Queries reading sequences, using `TABLESAMPLE`, or holding more than 256 composite types (the read-set cap) are refused. Results exceeding `kyber.max_result_rows` (100,000 default) or `kyber.max_result_bytes` (8 MB default, counting JSON row text) also terminate the live query—both are superuser-only to bound server memory. The worker counts bytes as each row arrives and stops immediately at the cap without buffering oversized results, refusing stored values over 8× the byte limit before detoasting them from TOAST.

### Clock functions and date-word literals

Clock and random functions (`now()` and other clock functions, `CURRENT_TIMESTAMP` and friends, `random()`, `random_normal()`, `setseed()`, `gen_random_uuid()`, `uuidv4()`, `uuidv7()`) are refused wherever Postgres plans them—in the statement, inlined SQL bodies, and PL/pgSQL bodies including simple expressions—naming the offending function. Because PL/pgSQL plans simple expressions on first execution, a clock inside an untaken branch fires only when a write leads there; a clock caught by a PL/pgSQL `EXCEPTION` block reads nothing and is not refused.

Special date words (`'now'`, `'today'`, `'tomorrow'`, `'yesterday'`) require extra inspection because Postgres converts them at parse or cast time:

- **Parse-time literals:** Postgres turns cast literals into constants retaining source offsets, which the planner hook reads back in statements, PL/pgSQL expressions, standalone SQL functions, and nested arrays, ranges, domains, and composites. For inlined SQL bodies (where hooks do not see constants), the function-call hook scans raw body text—conservatively rejecting an occasional function returning literal `'today'` text. Parameters bound to those words fail on first run, while literals frozen at creation time in views or `BEGIN ATOMIC` bodies remain allowed.
- **Runtime casts from text:** a cast from text that survives into the plan evaluates those words on every run, so Kyber inspects the plan as well:

| The cast reads | Refused when | As in |
| --- | --- | --- |
| A constant, once the planner has folded what it can | It holds one of the words | `upper('now')::timestamptz`, `'now'::name::timestamptz`, `('n' \|\| 'ow')::timestamptz` |
| A constant through another cast, `COALESCE`, `CASE`, `GREATEST`, an array or a row | It holds one of the words | `coalesce(label, 'today')::date` |
| A stable function's result, from constants and parameters alone | One of them holds a word | `format('%s', 'now')::timestamptz` |
| A parameter of another type, text above all | Its value holds one of the words, read as each run starts | `$1::text::timestamptz` |
| What a subquery returns | The statement holds one of the words as a constant anywhere | `(select 'now')::timestamptz` |

### What stays unseen

Several subtle reads bypass static and plan-time detection and can go silently stale:

- **Non-SQL clocks:** a clock read inside a procedural language (such as PL/Python's `time.time()`) or a non-volatile C function.
- **Unplanned PL/pgSQL simple expressions:** other refused functions inside simple expressions rather than executed plans (`has_table_privilege()`, `to_regclass()`, `txid_current()`, `pg_backend_pid()`, and volatile C functions like `set_config()` or `lo_get()`).
- **Dynamic date words:** text stored in a column or variable cast at runtime (`label::timestamptz` when `label = 'now'`), words assembled dynamically (`concat('n', 'ow')::timestamptz`, `jsonb_populate_record()`), or literals obfuscated via `E''` numeric escapes or line-split strings.
- **Stable catalog-cache readers:** `pg_get_indexdef()`, `pg_table_is_visible()`, `format_type()`, `pg_get_userbyid()`, and `regtype`/`regclass` output are not refused and can go stale when definitions or names change without touching read tables.

## Measured

Bytes sent to one subscriber watching 1 owner out of 100 while 1,002 single-row updates ran against a 10,000-row table (12 touching that owner, `kybersql/bench/bytes.ts`, Postgres 18.6 on an M1 Max):

| Row width | Table by table (`pgoutput`) | With kyber |
| --- | --- | --- |
| 40 bytes | 252,118 | 2,559 |
| 1,000 bytes | 1,212,141 | 12,159 |

The baseline column is what table-level logical decoding (`pgoutput`) delivered when measured on 2026-10-27 before that mode was removed—every commit triggered the query and every row change crossed the network. With `kyber`, only changed rows and their edits leave Postgres. On the same machine, median commit-to-event latency is under 1 ms (commit wake-ups) and subscribe-to-first-result takes 5–11 ms once the worker is running.

## Tested

Kyber's test suites cover Postgres 14 through 19 across extension regression tests, driver integration suites, randomized fuzzers, deterministic oracles, and a sanitizer-enabled crash hunt.

### Extension, matching, and access tests

- **`extension/test/` (`pg_regress`, Postgres 14–19):** exercises `kyber.subscribe` and `kyber.next` across query shapes and refusals (bitmap `AND` stopping early on generic plans, enum and array keys, rollbacks, `DateStyle` shifts, in-transaction column retypes, partition attaches).
- **`kybersql/test/matcher.test.ts`:** verifies zero read-set checks on non-matching writes across `text`, `varchar`, compound indexes, intervals, and pages. With `KYBER_ORACLE`, fuzzes byte-distinct equal values (nondeterministic collations, `citext`, `bpchar`, `numeric`, `interval`, floats, domains, compressed/TOASTed text, compound indexes) and boundary moves against fresh runs; `-DKYBER_CHECK_INDEX` verifies every change against an exhaustive scan.
- **`kybersql/test/terms.test.ts`:** tests `timestamptz` vs. `date`/`timestamp` under custom time zones (while sibling terms still narrow ranges), raising terms during decoding (altered composites, renamed enums, trailing-escape `LIKE` under `pg_trgm`) without killing the worker, and size/time-capped terms falling back to full runs (including on the commit ring).
- **`kybersql/test/lockdown.test.ts`:** tests `REVOKE`/`GRANT` access control, `as_role` exemptions, live query termination on privilege or membership revocation, individual driver function revocations, persistence across `pg_dump`/`pg_restore`, `ALTER EXTENSION … UPDATE`, and `DROP`/`CREATE EXTENSION`, plus role-tightened `kyber.rerun_timeout` and `kyber.rerun_max_share`.
- **`kybersql/test/settings.test.ts`:** compares live results against matching client sessions across `search_path`, policy settings, `pg_db_role_setting` precedence (excluding bootstrap role), `connection`/URL `options`, formatting settings (`DateStyle`, `IntervalStyle`, `extra_float_digits`, `bytea_output`, `lc_monetary`), cross-database `ALTER ROLE`/`ALTER DATABASE`, and config reloads.
- **`kybersql/test/catalog.test.ts`:** verifies 76 zero-write catalog changes (functions in statements/policies/views/bodies, operators, casts, enums, domains, text search, schemas, roles/memberships/owners, grants, policies, views, partitions, columns, composite attributes across columns/parameters/arrays/domains/nested composites/returns, PL/pgSQL hidden types and row types including folded functions) converge on `sync()`. Also verifies cross-DB role updates, zero reruns on unrelated/storage/stats/non-unique index DDL, delta survival past dropped non-unique indexes, reruns on unique indexes/`user_catalog_table`/replica identity/view options, 256-composite refusal, and (in `slot.test.ts`) streamed-transaction type changes.

### Driver, sharing, and limit tests

- **`kybersql/test/diff.test.ts` (no server):** checks minimal edit reconstruction over 25,000 random list pairs (each row changed at most once; moving one row past 1,000 others emits one event).
- **`kybersql/test/` (Postgres 14–19):** covers postgres.js compatibility, SCRAM/MD5, client hardening (`hardening.test.ts`: connect/TLS deadlines, `verify-full` on IP, SCRAM server proof, channel binding, NUL startup params, `BEGIN` on shared pool, `COPY`, `end()`, large values, `FATAL`, multi-host, custom types, named statements across migrations), missing-extension refusals, `sync()`/`awaitTxId()` (including async commits, wire proofs, and next-commit proof answers), shared reruns, worker restarts, delivery limits (`delivery.test.ts`: stalled channels, share/area exhaustion, FIFO first results, oversized results, transactional requests, role isolation, silent channel reclamation), RLS, keyed/unkeyed events, PL/pgSQL reads, non-`SELECT` refusals, column retypes, a 4-writer oracle, and rerun-count precision tests (`VACUUM`/`ANALYZE` zero reruns, nested loops, `REPLICA IDENTITY FULL`, keyless tables).
- **`kybersql/test/share.test.ts`:** verifies refcounted client-side subscription sharing, per-handle rows/events, late-joining handles seeing pending commits, differing vs. 10,000 identical `key` closures, throwing key functions, `share: false`, mid-handler closes, aborts, query failures, worker restarts, list/scalar transitions, and `end()`.
- **`kybersql/test/limits.test.ts`:** tests rerun timeouts, `ALTER TABLE` queued behind a long transaction, `pg_cancel_backend` when idle vs. running, `pg_stat_activity`, cross-run state resets, `rerun_max_share` (including cheap solo queries and excluded CPU run-queue pauses), and timeout-ignoring queries.

### Delta path, aggregate, and oracle tests

- **`kybersql/test/aggregates.test.ts`:** covers maintained vs. probed vs. full-run classification across `REPLICA IDENTITY FULL`, default, and grouping-column identities; numeric sum scale and NULL recovery; NULL groups; oversized group keys; whole-fold caps; TOAST, RLS, partitions, and DDL; joined aggregates (inner-join moves, outer-join/unlogged-row group reads, whole folds); rolled-back upsert rows on logged and tracked tables; and seeded fuzzers across single-table and multi-table cascading writes under `maintain`, `probe`, checks, scrubbing, and the commit ring.
- **`kybersql/test/delta.test.ts`:** verifies delta-path eligibility, rerun/delta counts, and every hazard: filter/order transitions, key updates and deferrable key swaps, oversized URL keys, joined partners, sublink equalities (`NOT IN` and target `IN` with empty sets and nulls), `UNION`/`UNION ALL`, tables also read inside functions (across re-creation, grants, `ANALYZE`, reloads, rests), window partitions, partitioned and keyless tables, multi-change transactions, TOAST, virtual generated columns, RLS families, `LIMIT` edge ties (including divide-by-zero lookahead), cost rules (including custom-plan functions), resting on full-replacement ticks and returning, migration locks, probation/check/scrub mismatches, post-snapshot `TRUNCATE`/table-rewrite/composite-type invalidations vs. harmless unrelated `ANALYZE`, family probes (multi-type/NULL/array params, isolated per-query errors, probation faults, >5 ms turns), and user-defined function isolation (`SET`/`SET LOCAL`/`PREPARE`/`NOTIFY`/writes/raises across three identities sharing one plan).
- **`kybersql/test/hazards.test.ts`:** isolates individual probe hazards with probation, checks, and scrubbing disabled (new join partners, policy/correlated subqueries, key reuse in one transaction, windows under joins, self-joins, window partitions across null keys/views/partitions/RLS/TOAST/dropped indexes, long-lived concurrent xids, read-set growth caps, policy toggling) plus two seeds of `kybersql/bench/probe-fuzz.ts`.
- **`kybersql/test/oracle.test.ts` and fuzzers:** tests 40 delta statements (including 9 partitioned windows and 2 keyless tables across logged and [tracked unlogged](#unlogged-tables) tables) against linearizable Postgres states, concurrent unordered writers, and async transfers (catching the 55 and 77 of ~107,000 half-transaction states when snapshot catch-up or async flush is omitted). Also runs `KYBER_ORACLE=<rounds>` across 8 live query shapes with 4 concurrent savepoint writers + single-write checks, `kybersql/bench/delta-soak.ts`, `kybersql/bench/delta-fuzz.ts` (`FUZZ_SHAPE`, `FUZZ_FANOUT`), and `kybersql/test/progress-oracle.test.ts` (6 writers awaiting commits across DDL, async commits, prepared transactions, rollbacks, share deferrals, and 700 ms worker kills, plus `-DKYBER_FAULTS` `kyber.progress_faults` fault injection).

### Standby, ephemeral tables, and slot tests

- **`kybersql/test/replica.test.ts` (`KYBER_TEST_BIN`, `KYBER_TEST_PORT`):** tests a non-Kyber primary + Kyber standby across quiet primaries, open transactions, lagging first results, paused replay, dropped waiting subscriptions, recovery conflicts, slot invalidation, restarts, `kyber.worker = off`, promotion, pre-16 refusal, crashed/copied clusters, standby families/probes/family probes, leakproof `LIMIT` lookahead, `SET` isolation, cursor turns, replayed `VACUUM`/locks/`DROP TABLE`, and non-blocking large-transaction decoding. Oracles and fuzzers also run on standbys via `KYBER_TEST_LIVE`.
- **`kybersql/test/loss-window.test.ts`:** runs with a 10 s WAL writer testing permissions, sync vs. windowed transactions (functions, triggers, `COPY`, large objects, catalog writes), 50 ms flusher deadlines, flush-before-live-delivery, and crash recovery verifying unlogged commits disappear while synchronous commits and all live-delivered states survive.
- **`kybersql/test/expiry.test.ts`:** runs with a 20 ms sweep interval testing permissions, owner-scoped deletes, live query visibility, renames (including inherited tables), retype refusals, dump/restore column renumbering and owner triggers, proxy renewals and cascades, `kyber.connection_id()` RLS, `openConnection()`, sweeper lifecycle, `DROP`/`TEMPLATE`/`RENAME DATABASE` coordination, lock timeouts, deadlocks with `DROP TABLE`, and post-restart discovery (`--expiry` in the crash hunt fuzzer).
- **`kybersql/test/coalesce.test.ts`:** runs with a 20 ms sweep interval testing coalesced `INSERT`/`DELETE` ordering, statement/transaction restrictions, savepoints, prepared transactions, per-role settings and RLS `WITH CHECK`, lock/serialization isolation across tables, rules, `COPY`/`TRUNCATE`/detoasted values, concurrent schema changes, clean shutdown, `DROP DATABASE`, and `kyber.coalesce_memory`.
- **`kybersql/test/unlogged.test.ts`:** tests untracked refusals, range transitions, rolled-back savepoints, `TRUNCATE`, mixed logged/unlogged transactions, shape changes, TOAST, preloaded precision and delta path, HMAC key creation and forged-message rejection, disabled triggers, permissions, and prepared transactions.
- **`kybersql/test/no-preload.test.ts`:** verifies `CREATE EXTENSION`-only installs on default Postgres across restarts, crashes, pre-visibility decodes, async commits, `DROP DATABASE` recovery, `CREATE DATABASE … TEMPLATE`, non-liftable role limits, refusals of preload-only features (expiry, connections, coalesced writes), tracked unlogged tables, full `max_worker_processes`, and slot-exit races.
- **`kybersql/test/slot-server.test.ts`:** tests temporary slot creation with open transactions, worker restarts, pre-visibility DDL, synchronous-standby commits aged past 16,384 entries (and commit-ring delivery), `max_slot_wal_keep_size` invalidation, `DROP DATABASE`, clean/crash restarts with/without Kyber and `wal_level = replica`, cluster copies, and Postgres 19 dynamic logical WAL.
- **`examples/reylo/`:** exercises Reylo `.sql` imports typed by the content mapper running on `kybersql` both once and live.

### Crash hunt and independent review

- **`extension/test/hunt/`:** runs Postgres built with assertions, AddressSanitizer, and UBSan (with bug-detection canaries), feeding Postgres's own regression suite through `kyber.subscribe`, hostile inputs at every entry point (including coalescing and tracking), concurrent DDL and signals, a seeded oracle fuzzer, and mutants verifying fuzzer sensitivity (see its `README.md` and `RESULTS.md`).
- **2026-10-27 independent review:** surfaced three crashes (bitmap `AND` early stop, enum/array/range keys, column retype under a live query) and the two missed-change windows described above, each now fixed with regression tests.

## Server-side by design

Kyber stops at the server. An application server holds live queries over an ordinary Postgres connection and fans results out to browsers or other clients through its existing API—leaving Kyber with no browser client, no auth layer, and no API framework. Authorization stays with the application and Postgres roles/row-level security (`sql.as()`), and serverless functions that cannot hold open connections read live state through that server.

## Not built yet

- **Decoding in its own process:** moving WAL decoding out of the rerun worker so a long rerun no longer holds the logical slot's position back.
