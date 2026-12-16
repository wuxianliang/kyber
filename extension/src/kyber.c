/*
 * kyber's entry point, and its version:
 *
 *   kyber.version() -> text
 *
 * The other SQL functions are the worker's (worker.c), loss windows' (tick.c), and expiry's and
 * connections' (sweep.c).
 */
#include "postgres.h"

#include "miscadmin.h"

#include "fmgr.h"
#include "utils/builtins.h"
#include "utils/guc.h"

#include "kyber.h"

PG_MODULE_MAGIC;

#define PGKYBER_VERSION "0.1.1"

void		_PG_init(void);

#define KYBER_RERUN_LOCK_TIMEOUT_DEFAULT 50
#define KYBER_RERUN_TIMEOUT_DEFAULT 10000

/* The most rows a live query's result may have inside the server; 0 for no limit. */
int			kyber_max_result_rows = 100000;

/* The most bytes of JSON text a live query's rows may take inside the server; 0 for no limit. */
int			kyber_max_result_bytes = 8 * 1024 * 1024;

/* The most memory, in kB, one database's worker may hold in live queries; 0 for no limit. Its default is for the smallest instance a host runs, with 1 GB of RAM. */
int			kyber_max_worker_memory = -1;

/* How many databases may have a worker for live queries at once. */
int			kyber_max_databases = 32;

/* Whether this server runs a worker for live queries: off, a server preloads kyber and refuses them. */
bool		kyber_worker_enabled = true;

/* The longest one rerun may take, in milliseconds; 0 for no limit. Ten seconds by default: the worker runs one query at a time, so with no limit a query that never ends holds every other live query of its database until someone cancels it, and any role that may subscribe can write one. */
int			kyber_rerun_timeout = KYBER_RERUN_TIMEOUT_DEFAULT;

/* The longest a rerun waits for a lock, in milliseconds; 0 for as long as kyber.rerun_timeout allows. */
int			kyber_rerun_lock_timeout = KYBER_RERUN_LOCK_TIMEOUT_DEFAULT;

/* How long a rerun takes before its subscribers and the server's log are told, in milliseconds; 0 for never. */
int			kyber_rerun_warn_after = 1000;

/* How long a dirty query is held back from its rerun, by its share or a lock, before its subscribers and the server's log are told, in milliseconds; 0 for never. */
int			kyber_rerun_delay_warn_after = 5000;

/* The most of the worker's time one query's reruns may take, in percent; 100 for no limit. */
int			kyber_rerun_max_share = 10;
int			kyber_rerun_helpers = 0;
int			kyber_rerun_helper_ms = 10;
bool		kyber_deliver_together = true;
/* The shortest time between two deliveries of one live query, in milliseconds; 0 for none. */
int			kyber_throttle = 0;
/* Read by clients alone: the library answers a read sent ahead either way. */
static bool kyber_read_ahead = true;

/* Whether the worker may apply changes to results it holds, and how often it holds one against a run. */
bool		kyber_delta_path = true;
int			kyber_delta_check_seconds = 60;
int			kyber_delta_probation = 0;
int			kyber_delta_aggregates = KYBER_AGGREGATES_MAINTAIN;
int			kyber_delta_members = 100000;
int			kyber_delta_scrub_share = 2;
int			kyber_pass_gap_ms = -1;
char	   *kyber_core_mode = "auto";
bool		kyber_qual_capture = true;
char	   *kyber_subscribe_after = "";

#ifdef KYBER_FAULTS
/* A build for tests only: how many values the delta path is to build wrong, so that a test can see the check find them. */
int			kyber_delta_faults = 0;
/* How long, in ms, a worker that is ending sleeps once it has given up its pid: a descheduled process, made long. */
int			kyber_exit_delay = 0;
/* The OID of the database whose workers end as they start, before they reach kyber's shared memory, as one that loads another build of kyber does. */
int			kyber_start_faults = 0;
/* Which part of a proof of progress the worker leaves out: 1 the wait for a commit to finish, 2 the queries still dirty, 3 the subscriptions put off. */
int			kyber_progress_faults = 0;
bool		kyber_watch_faults = false;
/* After how many runs a batch ends, as at its cap: the queries one commit reached, made certain to span two. */
int			kyber_batch_faults = 0;
/* How many MB the worker loses outside any memory context each second, so that a test sees it notice. */
int			kyber_memory_faults = 0;
/* How long, in ms, the worker waits after a batch's snapshot before its probes look at the catalog: a commit that lands in between, made certain. */
int			kyber_probe_pause = 0;
int			kyber_standby_pause = 0;
/* Whether every run alone that may plan in parallel does, whatever its last run read: a test's way to send every such run through a Gather. */
bool		kyber_parallel_always = false;
int			kyber_decode_pause = 0;
/* How long, in ms, a primary's worker stops before each batch transaction's snapshot: a commit that lands after decoding and before the snapshot, made certain. */
int			kyber_snapshot_pause = 0;
/* How long, in ms, a primary's worker stops after a batch's snapshot, before it reads what came since to catch up with it: a commit the snapshot does not show and the batch reads, made certain. */
int			kyber_catch_up_pause = 0;
bool		kyber_catching_up = false;
/* How many probes, after the worker starts or reloads, find a query they were to work out off the path, as a run earlier in the batch can leave it, and give way. */
int			kyber_probe_faults = 0;
/* How many secondary probes, after the worker starts or reloads, raise an error while the nested capture frame is pushed (on the commit ring, the primary probe's capture paused). */
int			kyber_sec_probe_faults = 0;
/* Whether what a probe adds to its query's read set fails at each allocating call in turn, one call further each time, until an addition has gone through: at 1 for want of memory, at 2 by a lock's timeout. */
int			kyber_extend_faults = 0;
/* How long, in ms, a check waits after it counts the invalidations it has taken in, before its run: an invalidation that meets the check, made certain. */
int			kyber_check_pause = 0;
/* How long, in ms, a family probe's pass waits once it has read its rows: a pass as long as a slow server's, made certain. */
int			kyber_family_pause = 0;
/* How long, in ms, the worker stops at the end of each run alone, counted as time the machine kept it from the CPU: a machine short of cores, made certain. */
int			kyber_preempt_pause = 0;
/* How long, in ms, a statement rests off the delta path before its queries come back to be weighed again, in place of ten minutes; 0 for those. */
int			kyber_rest_ms = 0;
/* Which run on the delta path, counted from when the worker starts, is measured as costing a second more of its CPU; 0 for none. */
int			kyber_run_cost_faults = 0;
#endif

static const struct config_enum_entry delta_aggregates_options[] = {
	{"off", KYBER_AGGREGATES_OFF, false},
	{"probe", KYBER_AGGREGATES_PROBE, false},
	{"maintain", KYBER_AGGREGATES_MAINTAIN, false},
	{NULL, 0, false}
};

void
_PG_init(void)
{
	/* Superuser-only: a role may not raise its own limit, so it bounds what one subscriber holds in the worker. */
	DefineCustomIntVariable("kyber.max_result_rows",
							"The most rows a live query's result may have inside the server; 0 for no limit.",
							"A subscription keeps the limit in force when it subscribed; a result with more rows ends it with an error.",
							&kyber_max_result_rows, 100000, 0, PG_INT32_MAX, PGC_SUSET, 0, NULL, NULL, NULL);
	/* Superuser-only for the same reason: a run holds its rows' text, and each subscriber that needs it a copy of it. */
	DefineCustomIntVariable("kyber.max_result_bytes",
							"The most bytes of JSON text a live query's rows may take inside the server; 0 for no limit.",
							"A subscription keeps the limit in force when it subscribed; a larger result ends it with an error.",
							&kyber_max_result_bytes, 8 * 1024 * 1024, 0, PG_INT32_MAX, PGC_SUSET, GUC_UNIT_BYTE, NULL, NULL, NULL);
	/* Superuser-only, and read by the worker alone: from the server's configuration, at each reload, and from ALTER DATABASE … SET, when the worker starts. */
	DefineCustomIntVariable("kyber.max_worker_memory",
							"The most memory one database's worker may hold in live queries; 0 for no limit, -1 for a sixteenth of the server's memory.",
							"Past it, a new subscription is refused, and a query whose result grows past it ends, each with an error naming this setting. At -1, the memory is the machine's or a cgroup's limit below it, at least 16 MB, read when the worker starts and at each reload; kyber.server() shows the limit in force.",
							&kyber_max_worker_memory, -1, -1, PG_INT32_MAX, PGC_SUSET, GUC_UNIT_KB, NULL, NULL, NULL);
	/* Sizes shared memory, so only when preloaded: Postgres ends a session that defines such a setting later, and a CREATE EXTENSION loads this library into its session without preload. */
	if (process_shared_preload_libraries_in_progress)
		DefineCustomIntVariable("kyber.max_databases",
								"How many databases may have a worker for live queries at once.",
								"Each takes about 9 kB of shared memory at startup whether it is used or not, and a running worker takes one of max_worker_processes.",
								&kyber_max_databases, 32, 1, 4096, PGC_POSTMASTER, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.worker",
							 "Whether live queries run inside this server.",
							 "Off, kyber.subscribe refuses, and a worker running ends: preload kyber on a primary and a standby, and turn this off on the primary, so that live queries run only on the standby.",
							 &kyber_worker_enabled, true, PGC_SIGHUP, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.delivery_memory",
							"The most results waiting to be read may hold in shared memory, across the server.",
							"It grows on use, from nothing. A channel may hold a quarter of it; a client that falls further behind is told, and subscribes again. A result larger than this is refused. Its area maps at most twice this, when fragmented.",
							&kyber_delivery_memory, 64, 8, MAX_KILOBYTES / 1024, PGC_SIGHUP, GUC_UNIT_MB, NULL, NULL, NULL);
	/* Superuser-only: the worker is every live query's, so a subscriber's settings may not lift it. */
	DefineCustomIntVariable("kyber.rerun_timeout",
							"The longest one rerun of a live query may take; 0 for no limit.",
							"A rerun that takes longer ends its live query with an error naming this setting. The worker reads it when it starts and at a reload.",
							&kyber_rerun_timeout, KYBER_RERUN_TIMEOUT_DEFAULT, 0, PG_INT32_MAX, PGC_SUSET, GUC_UNIT_MS, NULL, NULL, NULL);
	/* Superuser-only, as the timeout is: it is what tells a host that has none which live query holds the others up. */
	DefineCustomIntVariable("kyber.rerun_warn_after",
							"How long a rerun of a live query takes before it is warned of; 0 for never.",
							"A rerun that takes this long, by the clock, sends its subscribers a warning, which the driver logs, and logs one in the server's log, each at most once a minute. The worker reads it when it starts and at a reload.",
							&kyber_rerun_warn_after, 1000, 0, PG_INT32_MAX, PGC_SUSET, GUC_UNIT_MS, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.rerun_delay_warn_after",
							"How long a live query is held back from rerunning, by kyber.rerun_max_share or a lock, before it is warned of; 0 for never.",
							"A query a commit reached that has waited this long sends its subscribers a warning, which the driver logs, and logs one in the server's log, each at most once a minute. The worker reads it when it starts and at a reload.",
							&kyber_rerun_delay_warn_after, 5000, 0, PG_INT32_MAX, PGC_SUSET, GUC_UNIT_MS, NULL, NULL, NULL);
	/* Superuser-only too: while a migration waits for its lock, every query on the table queues behind it, and a rerun there holds up the worker. */
	DefineCustomIntVariable("kyber.rerun_lock_timeout",
							"The longest a rerun of a live query waits for a lock; 0 for as long as kyber.rerun_timeout allows.",
							"A rerun that waits this long is no failure: its live query stays dirty and runs again shortly. The worker reads it when it starts and at a reload.",
							&kyber_rerun_lock_timeout, KYBER_RERUN_LOCK_TIMEOUT_DEFAULT, 0, PG_INT32_MAX, PGC_SUSET, GUC_UNIT_MS, NULL, NULL, NULL);
	/* Superuser-only: it is what keeps one expensive query under constant writes from taking the worker from the others. */
	DefineCustomIntVariable("kyber.rerun_max_share",
							"The most of the worker's time one live query's reruns may take, in percent; 100 for no limit.",
							"After a rerun, the query waits until this share holds: at 10, a rerun that took 100 ms runs again no sooner than 900 ms later, however many commits reached it. One whose reruns take under 1 ms waits only while another query waits for the worker. Where Linux reports it, a rerun is charged without the time the machine kept the worker from the CPU. The worker reads it when it starts and at a reload.",
							&kyber_rerun_max_share, 10, 1, 100, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.rerun_helpers",
							"The most processes beside its worker that run one database's expensive live queries; 0 for none.",
							"A run that takes 10 ms or more goes to one of these, so that no other live query waits for it. Each starts when one is needed, takes one of max_worker_processes and ends after a minute with nothing to run. The worker reads it when it starts and at a reload.",
							&kyber_rerun_helpers, 0, 0, 16, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.rerun_helper_ms",
							"How long a run of a live query must take for its next to go to one of kyber.rerun_helpers, and how long the worker runs one before it hands it over; 0 for every run.",
							NULL,
							&kyber_rerun_helper_ms, 10, 0, 60000, PGC_SUSET, GUC_UNIT_MS, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.deliver_together",
							 "Whether a live query subscribed under it waits for the other live queries one commit reached on its client, so that the client sees the commit in all of them at once.",
							 "Read as kyber.subscribe runs, from its session or from its settings. Off, the query delivers each commit as soon as its result is ready, and no other query waits for it.",
							 &kyber_deliver_together, true, PGC_USERSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.throttle",
							"How often, at most, a live query subscribed under it delivers: once a tick of this many milliseconds, with every commit since; 0 for every commit.",
							"Read as kyber.subscribe runs, from its session or from its settings. Every live query with one throttle ticks together, so the worker reruns them in one pass; a commit that finds its query's tick unused is delivered at once, and the next waits for the next tick. A first result is never held. A throttled query also neither waits for nor holds back the others on its client, as with kyber.deliver_together off.",
							&kyber_throttle, 0, 0, KYBER_THROTTLE_MAX_MS, PGC_USERSET, GUC_UNIT_MS, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.read_ahead",
							 "Whether a client may send reads of its live queries' results ahead of the last read's reply, on one connection, so that one always waits while results come faster than a round trip.",
							 "Read by the client, from its session: kybersql reads ahead only where this is on. This library answers a read sent ahead either way.",
							 &kyber_read_ahead, true, PGC_USERSET, 0, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.delta_path",
							 "Whether the worker applies a change to a result it holds, where a query's plan allows, instead of running the query.",
							 "Read by the worker: per database with ALTER DATABASE, then a new worker; or in the configuration file, then a reload.",
							 &kyber_delta_path, true, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomEnumVariable("kyber.delta_aggregates",
							 "How the worker applies a change to an aggregate statement's result: off, by running the statement; probe, by running it for the groups the change names; maintain, by keeping each group's aggregates where the statement allows.",
							 "Read by the worker, as kyber.delta_path is, which it is under. At maintain, a statement that cannot be kept is probed.",
							 &kyber_delta_aggregates, KYBER_AGGREGATES_MAINTAIN, delta_aggregates_options, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.delta_members",
							"The most rows of a table the worker remembers, for one live query, the group or partition of, or the values its sublink's equalities read, so that an update or a delete whose old row the log does not hold reaches only what it changes; 0 for none.",
							"Read by the worker. A query with more rows, of a table whose replica identity is not FULL and does not hold the grouping, partition or sublink columns, runs on such a change.",
							&kyber_delta_members, 100000, 0, INT_MAX / 2, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.delta_check_seconds",
							"How often the worker runs a query that took changes since its last check, to hold the result it built against a real one; 0 for never.",
							"Read by the worker. A difference is logged, counted in kyber.server() as delta_mismatches, and repaired.",
							&kyber_delta_check_seconds, 60, 0, 86400, PGC_SUSET, GUC_UNIT_S, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.delta_probation",
							"Deprecated: does nothing in a release build, and 0.2.0 removes it. In a build for tests, how many of a statement's changes, after each time it is classified for the delta path, are both worked out and run, the run's result delivered and the two held against each other; 0 for none.",
							"Read by the worker in a build with -DKYBER_FAULTS or assertions. A difference keeps the statement on runs until the server restarts, with a warning, counted in kyber.server() as probation_failures.",
							&kyber_delta_probation, 0, 0, PG_INT32_MAX, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.delta_scrub_share",
							"The share of the worker's time, in percent, it spends holding results the delta path built against runs before their kyber.delta_check_seconds come, while it has nothing else to do; 0 for none.",
							"Read by the worker. The queries that took changes longest ago go first, those of one statement together.",
							&kyber_delta_scrub_share, 2, 0, 100, PGC_SUSET, 0, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.pass_gap_ms",
							"The most the worker waits after a pass that did something before the next, while commits come at two or more to such a gap, so that they share one batch; 0 for never, -1 for the worker to choose.",
							"Read by the worker. Each commit waits at most this long more to be reflected; with commits fewer than that, nothing waits. At -1, 5 ms while the worker's passes take a fifth of its core or more, and none once they take less than 8%; kyber.server() shows the gap in force.",
							&kyber_pass_gap_ms, -1, -1, 1000, PGC_SUSET, GUC_UNIT_MS, NULL, NULL, NULL);
	DefineCustomStringVariable("kyber.core_mode",
							   "Change capture mode: auto (use patched Postgres commit ring + SSI WatchLocks when available), ring, or logical.",
							   NULL,
							   &kyber_core_mode, "auto", PGC_SUSET, 0, NULL, NULL, NULL);
	/* Set by a client in the statement that calls kyber.subscribe (docs/protocol.md). */
	DefineCustomStringVariable("kyber.subscribe_after",
							   "On a standby, where the primary's WAL was when a client asked for a live query: kyber.subscribe holds the query until replay reaches it.",
							   "Set in the statement that calls kyber.subscribe, so that the first result has every commit the primary had then. Ignored on a primary.",
							   &kyber_subscribe_after, "", PGC_USERSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.qual_capture",
							 "Whether to extract SeqScan WHERE predicates (qpqual) and ORDER BY ... LIMIT N watermarks into read sets.",
							 "Eliminates false wakeups on unindexed filters and historical writes outside top-N ordered windows.",
							 &kyber_qual_capture, true, PGC_USERSET, 0, NULL, NULL, NULL);
#ifdef KYBER_FAULTS
	/* Only in a build made with -DKYBER_FAULTS, for its tests: a release build has no such setting. */
	DefineCustomIntVariable("kyber.delta_faults",
							"A build for tests only: how many values the worker's delta path builds wrong, with digests that agree, after it starts or reloads.",
							"Corrupts live query results on purpose, so that a test sees kyber.delta_check_seconds find and repair them. Never in a release build.",
							&kyber_delta_faults, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.watch_faults",
							 "A build for tests only: the worker takes each run's WatchLocks on the commit ring as finding no room in the shared table.",
							 "Makes the worker hear every change to a table a query read, as it does when the table is full, so that a test sees it. Never in a release build.",
							 &kyber_watch_faults, false, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.progress_faults",
							"A build for tests only: which part of a proof of progress the worker leaves out, 1 the wait for a commit to finish, 2 the queries still dirty, 3 the subscriptions put off.",
							"Makes awaitTxId() resolve before a live query shows the transaction, so that a test sees its oracle notice. Never in a release build.",
							&kyber_progress_faults, 0, 0, 3, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.batch_faults",
							"A build for tests only: after how many runs a batch ends, as at its cap, 0 for its own limits.",
							"Makes the queries one commit reached span batches, so that a test sees each client get them together. Never in a release build.",
							&kyber_batch_faults, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.exit_delay",
							"A build for tests only: how long, in ms, a worker that is ending sleeps once it has given up its pid.",
							NULL,
							&kyber_exit_delay, 0, 0, PG_INT32_MAX, PGC_SIGHUP, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.start_faults",
							"A build for tests only: the OID of the database whose workers end as they start, before they reach kyber's shared memory.",
							"As a worker does that loads another build of kyber than its server's sessions, so that a test sees its live queries refused rather than kept waiting. Never in a release build.",
							&kyber_start_faults, 0, 0, PG_INT32_MAX, PGC_SIGHUP, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.memory_faults",
							"A build for tests only: how many MB the worker loses outside any memory context each second.",
							"Leaks on purpose, so that a test sees the worker notice and end. Never in a release build.",
							&kyber_memory_faults, 0, 0, 1024, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomBoolVariable("kyber.parallel_always",
							 "A build for tests only: whether every run alone that may plan in parallel does, whatever its last run read.",
							 "With parallel plans made free, it sends each such run through a Gather, whose scans are read whole, so that a test holds every state a parallel run delivers to a fresh run's. Never in a release build.",
							 &kyber_parallel_always, false, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.standby_pause",
							"A build for tests only: how long, in ms, standby probes and families hold their locks for a recovery conflict.",
							"Lets a test make replay conflict with a probe or a family. Never in a release build.",
							&kyber_standby_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.decode_pause",
							"A build for tests only: how long, in ms, a standby's worker stops before each batch transaction's snapshot, and at the first change of each transaction it decodes to catch up with a probe's snapshot.",
							"Lets a test have a commit replayed before the snapshot and decoded after it, and stand for a long decoding. Never in a release build.",
							&kyber_decode_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.snapshot_pause",
							"A build for tests only: how long, in ms, a primary's worker stops before each batch transaction's snapshot.",
							"Lets a test commit something after the worker last decoded and before the batch's snapshot, which its runs then show. Never in a release build.",
							&kyber_snapshot_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.catch_up_pause",
							"A build for tests only: how long, in ms, a primary's worker stops after a batch's snapshot, before it reads what came since to catch up with it.",
							"Lets a test commit something the batch's snapshot does not show and the batch then reads, before its runs. Never in a release build.",
							&kyber_catch_up_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.probe_pause",
							"A build for tests only: how long, in ms, the worker waits after a batch's snapshot before its probes look at the catalog.",
							"Lets a test commit something between the two, as a busy server can. Never in a release build.",
							&kyber_probe_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.probe_faults",
							"A build for tests only: how many probes of two or more queries, after the worker starts or reloads, find one of them off the path and give way.",
							"Takes a query off the delta path in the middle of a batch on purpose, as a run that keeps no seed does. Never in a release build.",
							&kyber_probe_faults, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.sec_probe_faults",
							"A build for tests only: how many secondary probes, after the worker starts or reloads, raise an error while the nested capture frame is pushed (on the commit ring, the primary probe's capture paused).",
							"Exercises nested capture unwinding on secondary-probe error. Never in a release build.",
							&kyber_sec_probe_faults, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.extend_faults",
							"A build for tests only: 1 or 2 for what a probe adds to its query's read set to fail at its first allocating call, the next addition at its second, and so on, until one has gone through; at 1 for want of memory, at 2 by a lock's timeout.",
							"Lets a test see what an error leaves at every step of one. Never in a release build.",
							&kyber_extend_faults, 0, 0, 2, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.check_pause",
							"A build for tests only: how long, in ms, a check of a result the delta path built waits before its run.",
							"Lets a test commit something the check's run then takes in, as a busy server can. Never in a release build.",
							&kyber_check_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.family_pause",
							"A build for tests only: how long, in ms, a family probe's pass waits once it has read its rows.",
							"Makes a pass take as long as a slow server's, so that a test sees its queries' turns take what it found. Never in a release build.",
							&kyber_family_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.preempt_pause",
							"A build for tests only: how long, in ms, the worker stops at the end of each run alone, counted as time the machine kept it from the CPU.",
							"Makes a run as late as one on a machine short of cores, so that a test sees what kyber.rerun_max_share charges it. Never in a release build.",
							&kyber_preempt_pause, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.rest_ms",
							"A build for tests only: how long, in ms, a statement rests off the delta path before its queries come back to be weighed again; 0 for ten minutes.",
							"Lets a test see a rest end by its age. Never in a release build.",
							&kyber_rest_ms, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
	DefineCustomIntVariable("kyber.run_cost_faults",
							"A build for tests only: which run on the delta path whose cost the worker measures, counted from when it starts, is measured as costing a second more of its CPU; 0 for none.",
							"Lets a test slow one run's measure, as a busy machine can. Never in a release build.",
							&kyber_run_cost_faults, 0, 0, PG_INT32_MAX, PGC_SUSET, GUC_NO_SHOW_ALL | GUC_NOT_IN_SAMPLE, NULL, NULL, NULL);
#endif
	kyber_observer_init();
	kyber_worker_init();
	/* After the worker: its commit callback, registered last, runs first, so the worker's sees the setting it leaves. */
	kyber_tick_init();
	kyber_sweep_init();
	kyber_coalesce_init();
	/* Last, so that its commit callback runs first: the worker's counts a commit by the setting this one leaves. */
	kyber_track_init();
}

PG_FUNCTION_INFO_V1(kyber_version);
Datum
kyber_version(PG_FUNCTION_ARGS)
{
	PG_RETURN_TEXT_P(cstring_to_text(PGKYBER_VERSION));
}
