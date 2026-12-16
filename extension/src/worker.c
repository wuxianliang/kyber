/*
 * The worker: live queries rerun inside Postgres, so that only the rows that change leave it.
 *
 * The first kyber.subscribe() in a database starts a
 * background worker for it. The worker holds the database's one logical slot and decodes the WAL
 * itself, through kyber's output plugin (decoder.c), so a commit reaches exactly the subscriptions
 * whose read sets it touches. It then reruns those subscriptions inside
 * the server: one REPEATABLE READ transaction for the whole batch, a subtransaction per
 * subscription with the subscriber's role and settings (row-level security applies per
 * subscriber), the observer capturing what each run read. Each result is compared with the last,
 * and only the edits go to the client, through a queue in shared memory (delivery.c) that
 * kyber.next() reads. Nothing here writes to a table, so the worker runs on a hot standby as it does
 * on a primary, from Postgres 16, which can decode WAL during recovery. A query whose plan shows the
 * change alone says what its new result is does not run at all: the change is applied to the result
 * it holds (delta.c, and "The delta path" below).
 *
 * Clients need no replication connection, no replication role and no slot of their own.
 *
 * The worker is one session every subscriber shares, and it reruns one query at a time, so a rerun is held to limits only a superuser can change (kyber.rerun_timeout, kyber.rerun_lock_timeout, kyber.rerun_max_share) and leaves nothing behind (reset_session_state); docs/design.md says what each is for.
 *
 * Subscriptions to the same statement with the same parameters, role and settings share one query:
 * one rerun, one result's hashes kept, its edits written to each subscription. Queries that differ only by their parameters or placeholder settings share a plan and, where the plan allows, one execution of it (run_family).
 *
 *   kyber.subscribe(channel, query, params, settings, as_role) -> (id, epoch)
 *   kyber.unsubscribe(id)
 *   kyber.next(channel, after, wait_ms, epoch, until_lsn, for_sub) -> setof (seq, sub, body)
 *   kyber.server() -> text            whether the worker can run here, and its state: what it holds against kyber.max_worker_memory among it
 *
 * A body is JSON: the first result of a subscription and any result after its columns changed are
 * `{"cols": [[name, type oid], …], "rows": [[text, …], …], "txids": […]}`; a later one is
 * `{"edits": [["r", i], ["a", i, row], ["m", from, i], …], "txids": […]}`, each index into the
 * rows as the earlier edits left them, and empty when commits reached the query and changed
 * nothing; a failure is `{"error": message, "code": sqlstate}`, after which the subscription is
 * gone. Every body of a subscription carries `"n"`, its delivery number, 1 for its first whole
 * result and one more for each body after it, and every result body `"digest"`, the result as the
 * worker holds it after this run: `<rows>:<xor>:<first>:<last>`, the row count, then in 16
 * hexadecimal digits the XOR of every row's hash, the first row's and the last's (0 for none). A
 * row's hash is FNV-1a 64 over its values in order, each as its length in four bytes,
 * little-endian, and its text's UTF-8 bytes, a NULL as the length 0xFFFFFFFF alone. A client that
 * sees a gap in `n`, or rebuilds a result whose digest is not this one, subscribes again. A warning,
 * `{"warning": {"kind": "slow"|"delayed", "ms": …, "message": …}}`, carries no `n` and no result: the
 * client logs it, and one that does not know it skips it. Given `until_lsn`, kyber.next returns when the worker gets that far, or when its wait ends,
 * with the rows readable then, and ends with a row for sub -1, `{"processed": lsn, "told": n}`: every result of every commit before that position is in
 * the rows before it, for a client that has heard of the lost lease `n` (kyber_channel_told, which `{"expired": true}` names too). A client that misses the epoch (the worker restarted) subscribes again: every
 * subscription lives in the worker's memory. While the worker waits to make its slot (a first
 * subscription in a database, with a transaction open anywhere in the server), kyber.next and
 * kyber.server say so: at the end of a wait with nothing to read, a row for sub 0,
 * `{"waiting": {"for": "transactions" | "logical_wal" | "primary", "seconds": n, "blockers": [{"pid": n,
 * "application_name": text, "xact_seconds": n} | {"prepared": true}, …]}, "epoch": n}`, naming what
 * it waits for. A worker that could not make one ends, and kyber.next says why, once for each
 * client, `{"failed": message}`.
 */
#include "postgres.h"

#include <math.h>

#include <signal.h>
#include <unistd.h>
#ifdef __linux__
#include <fcntl.h>
#endif

#include "access/detoast.h"
#include "access/genam.h"
#include "access/htup_details.h"
#include "access/relation.h"
#include "access/table.h"
#include "access/xact.h"
#include "access/xlog.h"
#include "access/xlog_internal.h"
#include "access/xlogreader.h"
#if PG_VERSION_NUM >= 150000
#include "access/xlogrecovery.h"
#endif
#include "access/xlogutils.h"
#if PG_VERSION_NUM >= 150000
#include "access/xlogrecovery.h"
#endif
#include "access/subtrans.h"
#include "access/transam.h"
#include "catalog/dependency.h"
#include "catalog/index.h"
#include "catalog/pg_authid.h"
#include "catalog/pg_database.h"
#include "catalog/pg_db_role_setting.h"
#include "catalog/pg_language.h"
#include "catalog/pg_proc.h"
#include "catalog/partition.h"
#include "catalog/pg_type.h"
#include "commands/dbcommands.h"
#include "commands/defrem.h"
#include "commands/prepare.h"
#include "common/hashfn.h"
#include "common/string.h"
#include "executor/executor.h"
#include "executor/functions.h"
#include "executor/nodeSubplan.h"
#include "executor/spi.h"
#include "executor/tuptable.h"
#include "nodes/nodeFuncs.h"
#include "nodes/params.h"
#include "nodes/plannodes.h"
#include "optimizer/optimizer.h"
#include "fmgr.h"
#include "funcapi.h"
#include "lib/ilist.h"
#include "lib/stringinfo.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "optimizer/planner.h"
#include "parser/parse_func.h"
#include "parser/parse_param.h"
#include "pgstat.h"
#include "port/atomics.h"
#include "portability/instr_time.h"
#include "postmaster/bgworker.h"
#include "postmaster/interrupt.h"
#include "replication/decode.h"
#include "replication/logical.h"
#if PG_VERSION_NUM >= 190000
#include "replication/logicalctl.h"
#endif
#include "replication/slot.h"
#include "replication/walreceiver.h"
#include "replication/walsender.h"
#include "replication/walsender_private.h"
#if PG_VERSION_NUM >= 190000
#include "replication/logicalctl.h"
#endif
#include "storage/condition_variable.h"
#include "storage/dsm.h"
#if PG_VERSION_NUM >= 170000
#include "storage/dsm_registry.h"
#endif
#include "storage/fd.h"
#include "storage/ipc.h"
#include "storage/lock.h"
#include "storage/latch.h"
#include "storage/lmgr.h"
#include "storage/lwlock.h"
#include "storage/proclist.h"
#include "storage/proc.h"
#include "storage/procarray.h"
#include "storage/shmem.h"
#include "storage/sinval.h"
#include "storage/spin.h"
#include "storage/standby.h"
#include "tcop/pquery.h"
#include "tcop/tcopprot.h"
#include "tcop/utility.h"
#include "utils/acl.h"
#include "utils/array.h"
#include "utils/backend_status.h"
#include "utils/builtins.h"
#include "utils/catcache.h"
#include "utils/datum.h"
#include "utils/fmgrprotos.h"
#include "utils/guc.h"
#include "utils/guc_tables.h"
#include "utils/hsearch.h"
#include "utils/inval.h"
#include "utils/json.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/pg_lsn.h"
#include "utils/plancache.h"
#include "utils/portal.h"
#include "utils/snapmgr.h"
#include "utils/syscache.h"
#include "utils/timeout.h"
#include "utils/timestamp.h"
#include "utils/tuplestore.h"
#include "utils/varlena.h"
#include "pgtime.h"
#include "utils/wait_event.h"

#include "kyber.h"

#if defined(__has_include)
#if __has_include("access/kyber_ring.h") && __has_include("storage/kyber_watch.h")
#define HAVE_KYBER_CORE 1
#include "access/kyber_ring.h"
#include "storage/kyber_watch.h"
#endif
#endif
#ifndef HAVE_KYBER_CORE
#define HAVE_KYBER_CORE 0
#endif
/* A patched Postgres that adds to a query's WatchLocks between its runs (KyberWatchAppendRecord), which its probes' reads take. */
#if HAVE_KYBER_CORE && defined(KYBER_WATCH_APPEND)
#define RING_PROBE_WATCHES 1
#else
#define RING_PROBE_WATCHES 0
#endif

/* A subscription whose query the worker put off, and how far it has gotten: the floors in KyberDb.sub_floors, by id. */
typedef struct SubFloor
{
	int64		sub;
	int64		channel;
	Oid			owner;
	XLogRecPtr	floor;
} SubFloor;

/* The most of them a database's worker keeps: past it, a subscription not among them goes by its channel's floor. */
#define MAX_SUB_FLOORS 512

/* How long the worker waits for a commit, or on a standby a replayed record, to wake it before it looks at the WAL anyway. */
#define IDLE_WAIT_MS 100
/* How often a worker looks when nothing says a commit happened: no preload, and no WAL flush to sleep on. */
#define POLL_WAIT_MS 10
/*
 * The most queries one batch reruns, and the longest it runs for, whichever comes first. A batch
 * holds every result it made and one REPEATABLE READ snapshot until it commits: the snapshot holds
 * back vacuum, and its results reach clients only at the commit. A query the cap leaves stays dirty,
 * first in line for the next batch, after the WAL that came meanwhile is decoded.
 */
#ifndef KYBER_BATCH_MAX_QUERIES
#define KYBER_BATCH_MAX_QUERIES 1000
#endif
#ifndef KYBER_BATCH_MAX_MS
#define KYBER_BATCH_MAX_MS 50
#endif
#define IDLE_EXIT_MS 60000
/*
 * Without the preload no hook sees DROP DATABASE, which refuses a database with an active slot, and a first
 * subscription costs a few milliseconds where no transaction is open: so a worker lingers for a client that
 * flaps, and for no longer.
 */
#define IDLE_EXIT_NO_PRELOAD_MS 5000
/* How long past its limit a rerun that takes no notice of the cancel keeps the worker, before the worker ends. */
#define RERUN_GRACE_MS 10000
/* How soon a rerun that met a lock it would have to wait for tries again. */
#define LOCK_RETRY_MS 200
/* A query not known to be blocked until it waits (it has not run yet), the longest it is put off, each wait doubling it. */
#define LOCK_RETRY_MAX_MS 5000
/* For how long after a rerun met such a lock each rerun looks first (rerun_blocked), and waits for at most this long. */
#define LOCK_WARY_MS 5000
#define LOCK_WARY_TIMEOUT_MS 1
/* A rerun this long or longer is an expensive query's: the cheap ones go first, and one that has waited this long past its time leads every other batch. */
#define EXPENSIVE_RERUN_MS 10
/* A query put off for longer than this holds back only its own channels and subscriptions (publish_progress), and has its own turn (hold_back): a shorter wait is no longer than a batch's. */
#define PUT_OFF_MS 50
/* A query its share charged less than this for either of its last two runs or probe turns is not put off while no other query waits for the worker (share_waived). */
#define SHARE_IDLE_MS 1.0
/*
 * The most queries one family runs, and the longest, before their rows are turned into edits and go out: a family holds its results, and what it delivers waits for its end. Of these rows, a batch holds no more than this many bytes.
 */
#define KYBER_FAMILY_MAX_QUERIES 256
/* The statements one database keeps off the delta path after a result built wrong, and how many of the latest kyber.server() names with what found it. */
#define KYBER_OFF_PATH 256
#define KYBER_OFF_PATH_SHOWN 8
/* The most entries of its rounds one turn of the scrub looks at; a build for tests looks at four, so that a test can fill that many. */
#ifndef KYBER_SCRUB_LOOK
#ifdef KYBER_FAULTS
#define KYBER_SCRUB_LOOK 4
#else
#define KYBER_SCRUB_LOOK (4 * KYBER_FAMILY_MAX_QUERIES)
#endif
#endif
#define KYBER_FAMILY_MAX_MS 5
/* How long one turn of the scrub runs for at most, by its queries' last runs: a commit that comes meanwhile waits for it. */
#define KYBER_SCRUB_SLICE_MS 1
#define KYBER_FAMILY_MAX_BYTES (4 * 1024 * 1024)
#define EXPENSIVE_WAIT_MS 1000
/* The most copies of a CTE's query a rerun's planner may make; 100 chained CTEs plan in about 20 ms. */
#define MAX_CTE_COPIES 100
/* How often kyber.server()'s report of the queries read whole is made again, at most, and its size. */
#define COARSE_REPORT_MS 1000
#define COARSE_REPORT_SIZE 2048
#define COARSE_STATEMENT_BYTES 200
#define COARSE_ROWS 16
#define COARSE_ROW_OWNERS 8
/* How long a statement that needs a database's worker gone waits for it; and how long the mark that keeps another from starting outlives a backend that died. */
#define CLOSE_WAIT_MS 10000
#define CLOSE_MARK_MS 60000
/* How often a database's worker may end to give its memory back, at most; and how long it waits for its clients to read what it has queued first. */
#define RECYCLE_EVERY_MS (10 * 60 * 1000)
#define RECYCLE_DRAIN_MS 5000
/* A database's slot is this and its oid. */
#define SLOT_PREFIX "kyber_worker_"
#if PG_VERSION_NUM >= 190000
#define SLOT_ACTIVE(s) ((s)->active_proc != INVALID_PROC_NUMBER)
#else
#define SLOT_ACTIVE(s) ((s)->active_pid != 0)
#endif

/* What a database's worker is doing about its slot. */
typedef enum SlotState
{
	SLOT_NONE,					/* no slot yet */
	SLOT_ENABLING,				/* waiting for every process to write logical WAL (Postgres 19, wal_level = replica) */
	SLOT_MAKING,				/* waiting for the transactions running now to end, which a new slot must; on a standby, for the primary to log them */
	SLOT_READY
} SlotState;

/* Shared memory: a worker per database, and the condition variable its clients wait on. */
/*
 * A row of kyber.server()'s report of the queries read whole: its JSON in the report's text, and the roles that subscribed to its statement, each of which may read it (nowners -1: more than fit, so only a role that reads all statistics may).
 */
typedef struct CoarseRow
{
	uint16		off;
	uint16		len;
	int32		queries;
	int32		nowners;
	Oid			owners[COARSE_ROW_OWNERS];
} CoarseRow;

typedef struct Progress
{
	uint64		newest;			/* full xid, bit i says newest - i committed */
	uint64		mask;
	uint64		serial;
	uint64		floors;			/* published with exactly this set of exceptions */
} Progress;

/* A process that runs a database's expensive live queries beside its worker, which hands it each run and its snapshot, and registers and delivers what comes back (offload). */
#define KYBER_HELPERS_MAX 16
typedef enum HelperState
{
	HELPER_NONE,
	HELPER_STARTING,
	HELPER_IDLE,
	HELPER_ASKED,				/* a request is there: the worker waits for its snapshot to be taken up before its own transaction ends */
	HELPER_RUNNING,
	HELPER_DONE					/* a reply is there */
} HelperState;

typedef struct KyberHelper
{
	pid_t		pid;
	Latch	   *latch;
	pg_atomic_uint32 state;
	dsa_pointer request;
	dsm_handle	reply;			/* a segment of the helper's own, which it lets go of once the worker has read it */
	uint64		overran;		/* the key's hash of the query whose run ended it; 0 for none */
	bool		leave;			/* a database's worker found no slot of max_worker_processes: a helper with nothing to do gives its own up */
} KyberHelper;

typedef struct KyberDb
{
	Oid			dboid;
	KyberHelper helpers[KYBER_HELPERS_MAX];
	uint64		helper_runs;	/* runs a helper made */
	uint64		helper_drops;	/* and those whose result could not be used: an invalidation, a standby's replay or the want of room met them */
	uint64		helper_checks;	/* checks a helper made */
	pid_t		pid;
	bool		starting;
	uint64		launched;		/* counts the workers launched for this slot: `starting` is the latest's, which a launcher, or a worker that never had the slot, gives up only for its own */
	pid_t		owner;			/* the one worker that has this slot, from its first moment until it ends: no other may start or run for it meanwhile */
	uint64		epoch;
	SlotState	slot;
	uint8		gear;			/* how its worker reads commits once ready: 2 the commit ring, 1 logical decoding; 0 before */
	TimestampTz slot_since;		/* when it began waiting */
	pg_atomic_uint64 request_bytes;	/* of requests here its worker has not read */
	pg_atomic_uint64 client_seen;	/* when a client last called: a wait for a slot nobody wants ends */
	char		failure[256];	/* why the last worker could not make its slot */
	TimestampTz closing_until;	/* no worker may start: its database is on its way out */
	Latch	   *latch;
	dsa_pointer requests;		/* the requests clients committed since the worker last read them, newest first */
	bool		sweep;			/* a channel lost its lease: its subscriptions are to be dropped at once */
	ConditionVariable cv;		/* a client that waits for a position: the worker got further, or queued results */
	XLogRecPtr	processed;		/* every commit before it is decoded, and its reruns' results written */
	XLogRecPtr	processed_free;	/* as far, but for the queries put off (their share, a lock), whose channels have floors */
	uint64		floors_gen;		/* the generation of those floors (kyber_channel_set_floor) */
	bool		floors_writing;	/* the worker is writing the next generation: none holds */
	dsa_pointer sub_floors;		/* the subscriptions put off, and their floors, by id (SubFloor); kept from one worker to the next */
	int32		nsub_floors;
	bool		sub_floors_all;	/* every subscription put off is among them */
	XLogRecPtr	sync_wanted;	/* the furthest position a client waits in kyber.next for */
	uint64		sync_asked;		/* counts the clients that asked for a position */
	Progress	progress;
	uint64		sync_done;		/* the worker took in the queue of messages after this many asked, and reran what it said */
	int32		nqueries;
	int32		nsubs;
	uint64		reruns;
	uint64		parallel_runs;	/* those that launched a parallel worker */
	uint64		conflicts;		/* reruns a recovery conflict cancelled, and that ran again */
	uint64		replay_waits;	/* standby turns that waited for replay to finish the record their snapshot may show */
	uint64		replay_misses;	/* and those it did not finish in time, whose runs leave their commits to name_late */
	uint64		overran;		/* the key's hash of the query that ended the last worker; 0 for none */
	uint64		checks;			/* the read sets changes were checked against one by one */
	int32		ncoarse;		/* queries whose last run read a table whole, so that every write to it reruns them */
	int32		ncoarse_rows;
	CoarseRow	coarse_rows[COARSE_ROWS];	/* the commonest of them */
	char		coarse[COARSE_REPORT_SIZE];	/* their rows' JSON */
	uint64		memory;			/* what its budget counts, in bytes */
	uint64		max_memory;		/* the budget, in bytes; 0 for none */
	uint64		decoding;		/* what the decoding of transactions holds beside it, in bytes */
	uint64		families;		/* runs of one executor state for more than one query */
	uint64		family_queries;	/* the queries those ran */
	uint64		family_probes;	/* family probes run (probe_family) */
	uint64		family_probe_queries;	/* the queries whose rows those worked out */
	int32		nplans;			/* the plans it keeps */
	uint64		deltas;			/* changes of results made by applying commits, without a rerun */
	uint64		probes;			/* runs of a statement's plan restricted to one changed row's key */
	uint64		maintained;		/* group rows worked out from the aggregates kept for the group, with no read of its rows */
	uint64		folds;			/* group rows worked out by reading the group's rows into the aggregates kept for it */
	uint64		member_seeds;	/* times a query's rows were read to remember which group each is in */
	uint64		whole_folds;	/* times a query's rows were read to make every group's kept aggregates at once */
	double		probe_ms;		/* what the turns of those took, in milliseconds */
	double		probe_wait_ms;	/* and how long their charges put their queries off for (kyber.rerun_max_share) */
	double		run_ms;			/* what the runs counted in `reruns` took, in milliseconds */
	double		run_wait_ms;	/* and how long their charges put their queries off for */
	pg_atomic_uint64 async_started;	/* transactions about to commit with synchronous_commit off, whose record can be visible before it is flushed */
	pg_atomic_uint64 commits;	/* transactions that wrote and committed here: a check gives way to one counted after its pass began decoding (check_should_yield) */
	pg_atomic_uint64 async_done;	/* those that have committed, or failed after their pre-commit */
	pg_atomic_uint64 unbounded_started;	/* of those, the ones that wrote no table with a loss window, whose flush only the WAL writer would bring */
	pg_atomic_uint64 unbounded_done;	/* and those of them that have ended */
	int32		ndelta;			/* queries on the delta path */
	uint64		delta_breaks;	/* turns a query ran because applying its changes would have cost more */
	uint64		delta_rests;	/* times a statement's queries left the path because its commits kept changing whole results */
	uint64		delta_rest_holds;	/* turns that changed a whole result and did not count toward a rest, a run costing more than probing (weigh_whole_turn) */
	uint64		delta_returns;	/* and came back to it */
	uint64		delta_checks;	/* runs that held a built result against a real one */
	uint64		delta_mismatches;	/* of them, found to differ with no commit to explain it */
	uint64		delta_revalidations;	/* runs a cache invalidation cost queries on the path: a classification made stale, a catalog change on its way through decoding, a probe, run or check it met */
	uint64		classifications;	/* statements' plans classified for the delta path (kyber_delta_classify) */
	uint64		recycles;		/* workers that ended to give back what Postgres keeps for a process's life (recycle_if_due) */
	TimestampTz recycled_at;	/* when the last did; 0 for never */
	uint64		probation_passes;	/* changes on probation that a run's result agreed with */
	uint64		probation_failures;	/* and those it did not, each taking its statement off the path */
	uint64		scrubs;			/* checks made before their time, while the worker had nothing else to do */
	uint64		batches;		/* batches run: what a pass gap saves is batches */
	uint64		turns;			/* the transactions they ran in: one a batch on a primary, more on a standby (batch_begin) */
	int32		pass_gap_ms;	/* the gap in force, kyber.pass_gap_ms or the worker's choice */
	uint64		gap_waits;		/* passes that waited out the gap, commits having come at two or more to it (pass_gap) */
	/* The statements a result built wrong took off the path (found on probation, by a check or by the scrub), by a hash of their text: they stay on runs while the server is up, whatever worker runs them, the oldest replaced when it is full. The worker writes it, and reads it when it starts. */
	int32		noff_path;
	uint64		off_path[KYBER_OFF_PATH];
	/* The latest of them, at noff_path - 1 modulo their number: what found the result built wrong ("probation", "check" or "scrub") and the statement, as kyber.server() shows it. */
	struct
	{
		char		why[12];
		char		statement[COARSE_STATEMENT_BYTES + 1];
		int32		nowners;	/* the roles that subscribed to it when it went off, as a query read whole keeps them; -1 for more than fit */
		Oid			owners[COARSE_ROW_OWNERS];
	}			off_path_shown[KYBER_OFF_PATH_SHOWN];
} KyberDb;

/*
 * Raise this with any change to what processes share: KyberShared, KyberDb, the delivery header, or what a
 * request or a channel holds. Without the preload a library file replaced under a running server loads into
 * each new session, beside a worker still running the old one, so a session checks this before it trusts the
 * segment. Preloaded, every process has the library the server started with.
 */
#define KYBER_SHARED_VERSION 14

typedef struct KyberShared
{
	uint32		version;		/* KYBER_SHARED_VERSION of the library that made it */
	slock_t		mutex;
	pg_atomic_uint64 next_id;
	pg_atomic_uint64 claims;	/* how many times a database has taken a slot */
	KyberDb		dbs[FLEXIBLE_ARRAY_MEMBER];	/* kyber.max_databases of them */
} KyberShared;

#define KYBER_SHARED_SIZE() add_size(offsetof(KyberShared, dbs), mul_size(kyber_max_databases, sizeof(KyberDb)))

static KyberShared *shared = NULL;

#if PG_VERSION_NUM >= 150000
static shmem_request_hook_type prev_shmem_request = NULL;
#endif
static shmem_startup_hook_type prev_shmem_startup = NULL;

#if PG_VERSION_NUM >= 150000
static void
kyber_shmem_request(void)
{
	if (prev_shmem_request)
		prev_shmem_request();
	RequestAddinShmemSpace(add_size(MAXALIGN(KYBER_SHARED_SIZE()), kyber_delivery_shmem_size()));
}
#endif

static void
init_shared(KyberShared *s)
{
	int			i;

	memset(s, 0, KYBER_SHARED_SIZE());
	s->version = KYBER_SHARED_VERSION;
	SpinLockInit(&s->mutex);
	pg_atomic_init_u64(&s->next_id, 1);
	pg_atomic_init_u64(&s->claims, 1);
	for (i = 0; i < kyber_max_databases; i++)
	{
		int			h;

		ConditionVariableInit(&s->dbs[i].cv);
		for (h = 0; h < KYBER_HELPERS_MAX; h++)
			pg_atomic_init_u32(&s->dbs[i].helpers[h].state, HELPER_NONE);
		pg_atomic_init_u64(&s->dbs[i].client_seen, 0);
		/* Counted for the server's life, whichever database holds the slot: a probe compares them, never reads them alone. */
		pg_atomic_init_u64(&s->dbs[i].async_started, 0);
		pg_atomic_init_u64(&s->dbs[i].commits, 0);
		pg_atomic_init_u64(&s->dbs[i].async_done, 0);
		pg_atomic_init_u64(&s->dbs[i].unbounded_started, 0);
		pg_atomic_init_u64(&s->dbs[i].unbounded_done, 0);
		pg_atomic_init_u64(&s->dbs[i].request_bytes, 0);
	}
}

static void
kyber_shmem_startup(void)
{
	bool		found;

	if (prev_shmem_startup)
		prev_shmem_startup();
	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
	shared = ShmemInitStruct("kyber", KYBER_SHARED_SIZE(), &found);
	if (!found)
		init_shared(shared);
	kyber_delivery_shmem_init();
	LWLockRelease(AddinShmemInitLock);
}

/*
 * Without the preload: the same memory, in a segment made by the first process that asks and kept until the
 * server restarts. A server nobody asks maps nothing. kyber.max_databases is a setting of the preload, so the
 * table has its default size.
 */
static bool kyber_preloaded = false;

#if PG_VERSION_NUM >= 190000
static void
init_segment(void *memory, void *arg)
#else
static void
init_segment(void *memory)
#endif
{
	init_shared(memory);
	kyber_delivery_bind((char *) memory + MAXALIGN(KYBER_SHARED_SIZE()), true);
}

#if PG_VERSION_NUM < 170000
/*
 * What the DSM registry does from Postgres 17: the segment's handle, in the room a server keeps spare in its
 * main shared memory for just such late requests. It takes four bytes of that, and a restart forgets it
 * along with the segment.
 */
static void *
named_segment(Size size, bool *found)
{
	dsm_handle *handle;
	bool		had;
	dsm_segment *segment;

	LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
	handle = ShmemInitStruct("kyber segment", sizeof(dsm_handle), &had);
	if (!had)
		*handle = DSM_HANDLE_INVALID;
	*found = *handle != DSM_HANDLE_INVALID;
	if (*found)
	{
		segment = dsm_attach(*handle);
		if (segment == NULL)
			elog(ERROR, "could not map kyber's dynamic shared memory segment");
	}
	else
	{
		segment = dsm_create(size, 0);
		dsm_pin_segment(segment);
		init_segment(dsm_segment_address(segment));
		*handle = dsm_segment_handle(segment);
	}
	dsm_pin_mapping(segment);
	LWLockRelease(AddinShmemInitLock);
	return dsm_segment_address(segment);
}
#endif

static void
attach_shared(void)
{
	bool		found;
	KyberShared *memory;
	Size		size = add_size(MAXALIGN(KYBER_SHARED_SIZE()), kyber_delivery_shmem_size());

#if PG_VERSION_NUM >= 190000
	memory = GetNamedDSMSegment("kyber", size, init_segment, &found, NULL);
#elif PG_VERSION_NUM >= 170000
	memory = GetNamedDSMSegment("kyber", size, init_segment, &found);
#else
	memory = named_segment(size, &found);
#endif
	if (memory->version != KYBER_SHARED_VERSION)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("kyber's library was replaced while this server was running, and the new one cannot share memory with the old"),
				 errhint("Restart the server.")));
	if (found)
		kyber_delivery_bind((char *) memory + MAXALIGN(KYBER_SHARED_SIZE()), false);
	shared = memory;
}

static void wake_callback(XactEvent event, void *arg);
static void kyber_process_utility(PlannedStmt *pstmt, const char *queryString, bool readOnlyTree, ProcessUtilityContext context, ParamListInfo params, QueryEnvironment *queryEnv, DestReceiver *dest, QueryCompletion *qc);
static ProcessUtility_hook_type prev_process_utility = NULL;

void
kyber_worker_init(void)
{
	/* Loaded on demand, into a session that calls one of kyber's functions: no commit callback, no hook on DROP DATABASE, nothing at the server's startup. */
	if (!process_shared_preload_libraries_in_progress)
		return;
	kyber_preloaded = true;
	RegisterXactCallback(wake_callback, NULL);
	prev_process_utility = ProcessUtility_hook;
	ProcessUtility_hook = kyber_process_utility;
#if PG_VERSION_NUM >= 150000
	prev_shmem_request = shmem_request_hook;
	shmem_request_hook = kyber_shmem_request;
#else
	RequestAddinShmemSpace(add_size(MAXALIGN(KYBER_SHARED_SIZE()), kyber_delivery_shmem_size()));
#endif
	prev_shmem_startup = shmem_startup_hook;
	shmem_startup_hook = kyber_shmem_startup;
}

static void
require_shared(void)
{
	if (shared == NULL)
		attach_shared();
}

static KyberDb *my_db = NULL;
static KyberHelper *my_helper = NULL;	/* this process is one */
/* Which launch of its slot this worker is (KyberDb.launched), from its launcher. */
static uint64 my_launch = 0;

/* A live query that calls kyber's own functions would have the worker wait on itself, or subscribe in its own batch; and what the others read (the worker's state, the WAL's end) changes with no write. */
static void
refuse_in_worker(void)
{
	if (my_db != NULL)
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("a live query cannot call kyber's own functions")));
}

/* The same, for kyber's functions outside this file (tick.c). */
void
kyber_refuse_in_worker(void)
{
	refuse_in_worker();
}

/* Whether this process is a database's worker: what takes a tracked table's rows (track.c), which a session decoding by hand leaves for it. */
bool
kyber_is_worker(void)
{
	return my_db != NULL;
}

/* This backend's database's slot, or NULL: each backend remembers it until a slot changes hands. */
static KyberDb *
this_database(void)
{
	static KyberDb *db = NULL;
	static uint64 seen_claims = 0;
	uint64		claims;
	int			i;

	if (shared == NULL)
		return NULL;
	claims = pg_atomic_read_u64(&shared->claims);
	if (claims != seen_claims)
	{
		db = NULL;
		for (i = 0; i < kyber_max_databases && db == NULL; i++)
			if (shared->dbs[i].dboid == MyDatabaseId)
				db = &shared->dbs[i];
		seen_claims = claims;
	}
	return db;
}

/*
 * Whether this database has a worker running, for a tracked table's rows, which wait in shared
 * memory only for it (track.c). Read without the lock: rows queued for a worker that has just ended
 * wait for the next one's sweep, and none queued for one that has just started reach every query on
 * their tables.
 */
bool
kyber_worker_running(void)
{
	KyberDb    *db = this_database();

	return db != NULL && db->pid != 0;
}

/*
 * Whether this database's worker reads commits from the commit ring, which carries a tracked table's
 * rows itself: none wait in shared memory for it (track.c), where nothing would take them. Read
 * without the lock, as kyber_worker_running is: a transaction that finds the ring says its tables
 * changed whole in its message, which a worker that has just started on logical decoding reads as
 * every query on them to run.
 */
bool
kyber_worker_reads_ring(void)
{
	KyberDb    *db = this_database();

	return db != NULL && db->pid != 0 && db->gear == 2;
}

/*
 * Whether a commit made with synchronous_commit off reaches live queries as soon as one that waited
 * for its flush: only preloaded, where every backend's commit callback (wake_callback) counts it
 * and wakes its database's worker, which flushes for it at its next pass. Without the preload no
 * backend counts it, and nothing flushes it before the WAL writer does, up to wal_writer_delay
 * later, so kyber leaves a commit synchronous rather than make it so (track.c).
 */
bool
kyber_flushes_async_commits(void)
{
	return kyber_preloaded;
}

/* Gives a slot to a database, with nothing of the one that had it before. Under the mutex. */
static KyberDb *
claim_slot(KyberDb *db, Oid dboid)
{
	db->dboid = dboid;
	pg_atomic_fetch_add_u64(&shared->claims, 1);
	db->slot = SLOT_NONE;
	db->failure[0] = '\0';
	db->closing_until = 0;
	db->latch = NULL;
	db->requests = InvalidDsaPointer;
	db->sweep = false;
	db->processed = InvalidXLogRecPtr;
	db->processed_free = InvalidXLogRecPtr;
	db->floors_writing = false;
	/* None of the last database's floors: the table itself is kept, to be written by the next. */
	db->nsub_floors = 0;
	db->sub_floors_all = true;
	db->sync_wanted = InvalidXLogRecPtr;
	db->sync_asked = 0;
	db->sync_done = 0;
	db->nqueries = 0;
	db->nsubs = 0;
	db->reruns = 0;
	db->parallel_runs = 0;
	db->helper_runs = 0;
	db->helper_drops = 0;
	db->helper_checks = 0;
	db->conflicts = 0;
	db->replay_waits = 0;
	db->replay_misses = 0;
	db->overran = 0;
	db->checks = 0;
	db->ncoarse = 0;
	db->ncoarse_rows = 0;
	db->memory = 0;
	db->max_memory = 0;
	db->decoding = 0;
	db->families = 0;
	db->family_queries = 0;
	db->family_probes = 0;
	db->family_probe_queries = 0;
	db->nplans = 0;
	db->deltas = 0;
	db->probes = 0;
	db->maintained = 0;
	db->folds = 0;
	db->member_seeds = 0;
	db->whole_folds = 0;
	db->probe_ms = 0;
	db->probe_wait_ms = 0;
	db->run_ms = 0;
	db->run_wait_ms = 0;
	db->ndelta = 0;
	db->delta_breaks = 0;
	db->delta_rests = 0;
	db->delta_rest_holds = 0;
	db->delta_returns = 0;
	db->delta_checks = 0;
	db->delta_mismatches = 0;
	db->delta_revalidations = 0;
	db->classifications = 0;
	db->recycles = 0;
	db->recycled_at = 0;
	db->probation_passes = 0;
	db->probation_failures = 0;
	db->scrubs = 0;
	db->batches = 0;
	db->turns = 0;
	db->pass_gap_ms = 0;
	db->gap_waits = 0;
	db->noff_path = 0;
	return db;
}

/*
 * A database's slot. Given `launch`, a slot it has not yet is claimed: a free one, or, when every
 * slot is taken, one whose database runs no worker (it ended when idle, or its database was
 * dropped), so a server that has seen more databases than slots keeps working; and *launch says
 * whether the caller starts the worker, the slot marked as starting in the same critical section,
 * so no other database can take it over in between, and *launched which launch that is. A client
 * still waiting on a slot taken over finds another database's name on it and subscribes again.
 */
static KyberDb *
find_db(Oid dboid, bool *launch, uint64 *launched)
{
	KyberDb    *db = NULL;
	TimestampTz now = launch ? GetCurrentTimestamp() : 0;
	int			i;

	SpinLockAcquire(&shared->mutex);
	for (i = 0; i < kyber_max_databases && db == NULL; i++)
		if (shared->dbs[i].dboid == dboid)
			db = &shared->dbs[i];
	for (i = 0; i < kyber_max_databases && db == NULL && launch; i++)
		if (shared->dbs[i].dboid == InvalidOid)
			db = claim_slot(&shared->dbs[i], dboid);
	/* One whose last worker ended over a query goes last: its mark is what makes that database's next worker refuse the query. */
	for (i = 0; i < kyber_max_databases && db == NULL && launch; i++)
		if (shared->dbs[i].pid == 0 && !shared->dbs[i].starting && shared->dbs[i].owner == 0 && shared->dbs[i].overran == 0)
			db = claim_slot(&shared->dbs[i], dboid);
	for (i = 0; i < kyber_max_databases && db == NULL && launch; i++)
		if (shared->dbs[i].pid == 0 && !shared->dbs[i].starting && shared->dbs[i].owner == 0 && shared->dbs[i].closing_until <= now)
			db = claim_slot(&shared->dbs[i], dboid);
	/* A worker that has the slot, announced or not, is the one: a cancelled launcher clears `starting`, not the worker it launched, which may still come up. */
	if (db != NULL && launch && db->pid == 0 && !db->starting && db->owner == 0 && db->closing_until <= now)
	{
		db->starting = true;
		*launched = ++db->launched;
		db->failure[0] = '\0';
		pg_atomic_write_u64(&db->client_seen, (uint64) now);
		*launch = true;
	}
	SpinLockRelease(&shared->mutex);
	return db;
}

/* ---------------------------------------------------------------------------------------------
 * The client's side
 */

/*
 * Refuses, with the reason, a server that cannot run the worker. The kyber.worker setting keeps it off
 * a server that preloads kyber, so that live queries run only on a replica. On a standby, decoding
 * needs Postgres 16, and the primary's WAL to be logical.
 */
static void
refuse_no_worker(void)
{
	if (!kyber_worker_enabled)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("live queries are turned off on this server (kyber.worker = off)"),
				 errhint("Connect to a server where kyber.worker is on, such as a standby, or set it on and reload.")));
	if (!RecoveryInProgress())
		return;
#if PG_VERSION_NUM < 160000
	ereport(ERROR,
			(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
			 errmsg("live queries on a standby need Postgres 16 or later, which can decode WAL during recovery; this server is %s", PG_VERSION),
			 errhint("Connect to the primary for live queries.")));
#else
	if (!XLogLogicalInfoActive())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("live queries on a standby need wal_level = logical on the standby")));
#if PG_VERSION_NUM >= 190000
	if (!IsLogicalDecodingEnabled())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("live queries on a standby need the primary's effective_wal_level to be logical"),
				 errhint("On the primary, set wal_level = logical, or create a logical slot there, which turns it on while wal_level is replica.")));
#else
	if (GetActiveWalLevelOnStandby() < WAL_LEVEL_LOGICAL)
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("live queries on a standby need wal_level = logical on the primary")));
#endif
#endif
}

/*
 * Starts the worker for this database when none runs, and waits until it has said so, which it does
 * before it makes its slot: that may take as long as a transaction stays open, and it goes on in the
 * background while kyber.next and kyber.server say what it waits for.
 */
/* How many workers a subscription starts, each ended before it said it runs, before that is a failure. */
#define START_ATTEMPTS 5

/* How a wait for the database's worker to say it runs ended. */
typedef enum WorkerWait
{
	WORKER_READY,				/* it said so */
	WORKER_ENDED,				/* it ended first, and gave up `starting` itself */
	WORKER_LOST,				/* the one this backend launched ended before it could give `starting` up */
} WorkerWait;

/* A launch this backend made, which it ends if it leaves before its worker has the slot. */
typedef struct Launch
{
	KyberDb    *db;
	BackgroundWorkerHandle *handle;
	uint64		launched;
} Launch;

/* Gives up `starting` for a launch whose worker never had the slot, unless a later launch has it now. */
static void
end_launch(KyberDb *db, uint64 launched)
{
	SpinLockAcquire(&shared->mutex);
	if (db->launched == launched && db->pid == 0 && db->owner == 0)
		db->starting = false;
	SpinLockRelease(&shared->mutex);
}

/*
 * A launcher that leaves while its worker starts (cancelled, ended, or its client gone) is the one that
 * would learn the worker never started (the postmaster could not fork it) or ended before it could give
 * up `starting`, and the slot would stay marked, with every later subscriber waiting on it. So the worker
 * goes too, and the next subscriber starts another. A worker that has the slot stays: its own exit gives
 * the mark up.
 */
static void
abandon_launch(int code, Datum arg)
{
	Launch	   *l = (Launch *) DatumGetPointer(arg);
	bool		taken;

	SpinLockAcquire(&shared->mutex);
	taken = l->db->pid != 0 || l->db->owner != 0;
	SpinLockRelease(&shared->mutex);
	if (taken)
		return;
	TerminateBackgroundWorker(l->handle);
	end_launch(l->db, l->launched);
}

/*
 * Waits for the database's worker to say it runs. A launcher also asks the postmaster about the worker it
 * launched: one that ends as it starts, before it reaches kyber's shared memory (it loaded another build
 * of kyber than this session's), cannot give up `starting`, and nothing else would.
 */
static WorkerWait
await_worker(KyberDb *db, BackgroundWorkerHandle *handle, uint64 launched)
{
	for (;;)
	{
		pid_t		pid;
		pid_t		forked;
		bool		ended;
		bool		starting;
		bool		mine;
		char		failure[sizeof(db->failure)];

		/* Asked first: a worker that has ended by now gave up `starting` before it did, if it could. */
		ended = handle != NULL && GetBackgroundWorkerPid(handle, &forked) == BGWH_STOPPED;
		SpinLockAcquire(&shared->mutex);
		pid = db->pid;
		starting = db->starting || db->owner != 0;
		mine = db->starting && db->launched == launched && db->owner == 0;
		memcpy(failure, db->failure, sizeof(failure));
		SpinLockRelease(&shared->mutex);
		if (pid != 0)
			return WORKER_READY;
		if (failure[0] != '\0')
			ereport(ERROR, (errmsg("kyber's worker could not start: %s", failure)));
		if (ended && mine)
		{
			end_launch(db, launched);
			return WORKER_LOST;
		}
		if (!starting)
			return WORKER_ENDED;
		(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 10, PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);
		CHECK_FOR_INTERRUPTS();
	}
}

/* Every helper with nothing to do, in every database, ends: its process takes one of the slots a database's worker needs. */
static void
ask_helpers_to_leave(void)
{
	int			i;
	int			k;

	for (i = 0; i < kyber_max_databases; i++)
		for (k = 0; k < KYBER_HELPERS_MAX; k++)
		{
			KyberHelper *h = &shared->dbs[i].helpers[k];

			if (pg_atomic_read_u32(&h->state) == HELPER_IDLE && h->latch != NULL)
			{
				h->leave = true;
				SetLatch(h->latch);
			}
		}
}

static KyberDb *
ensure_worker(void)
{
	bool		launch;
	KyberDb    *db;
	uint64		launched = 0;
	int			attempts = 0;
	int			lost = 0;
	TimestampTz full_until = 0;
	WorkerWait	outcome;

	refuse_no_worker();
again:
	launch = false;
	db = find_db(MyDatabaseId, &launch, &launched);
	if (db == NULL)
		ereport(ERROR,
				(errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED),
				 errmsg("live queries are running in %d databases, the most kyber.max_databases allows", kyber_max_databases),
				 errhint("Close them in a database with none to spare, or raise kyber.max_databases and restart: each takes about 9 kB of shared memory, and a worker, so max_worker_processes must allow for it too.")));
	pg_atomic_write_u64(&db->client_seen, (uint64) GetCurrentTimestamp());
	if (!launch)
		outcome = await_worker(db, NULL, 0);
	else
	{
		BackgroundWorker w;
		Launch		l;

		memset(&w, 0, sizeof(w));
		snprintf(w.bgw_name, BGW_MAXLEN, "kyber worker for database %u", MyDatabaseId);
		snprintf(w.bgw_type, BGW_MAXLEN, "kyber worker");
		w.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION;
#if PG_VERSION_NUM >= 190000
		/* No hook of ours sees CREATE DATABASE … TEMPLATE or ALTER DATABASE … RENAME without the preload: Postgres ends the worker itself. */
		if (!kyber_preloaded)
			w.bgw_flags |= BGWORKER_INTERRUPTIBLE;
#endif
		/* Consistent is the earliest a backend can ask, and a standby never finishes recovery. */
		w.bgw_start_time = BgWorkerStart_ConsistentState;
		w.bgw_restart_time = BGW_NEVER_RESTART;
		snprintf(w.bgw_library_name, BGW_MAXLEN, "kyber");
		snprintf(w.bgw_function_name, BGW_MAXLEN, "kyber_worker_main");
		w.bgw_main_arg = ObjectIdGetDatum(MyDatabaseId);
		w.bgw_notify_pid = MyProcPid;
		/* Which launch it is: one whose launcher gave up on it leaves the next launch's mark alone. */
		memcpy(w.bgw_extra, &launched, sizeof(launched));
		if (!RegisterDynamicBackgroundWorker(&w, &l.handle))
		{
			end_launch(db, launched);

			/*
			 * A worker that has ended keeps its slot until the postmaster reaps it. On a standby a
			 * run of recovery conflicts can end this database's worker several times in a moment,
			 * each launched by a subscriber the conflict cancelled as it waited, and every slot is
			 * then held for a moment by workers that are going. So the slots have 2 s to come back.
			 */
			if (full_until == 0)
				full_until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), 2000);
			ask_helpers_to_leave();
			if (GetCurrentTimestamp() < full_until)
			{
				(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 50, PG_WAIT_EXTENSION);
				ResetLatch(MyLatch);
				CHECK_FOR_INTERRUPTS();
				goto again;
			}
			ereport(ERROR,
					(errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED),
					 errmsg("could not start kyber's worker: every worker max_worker_processes (%d) allows is in use", max_worker_processes),
					 errhint("Raise max_worker_processes and restart: each database with live queries runs one worker, beside the server's others.")));
		}
		l.db = db;
		l.launched = launched;
		PG_ENSURE_ERROR_CLEANUP(abandon_launch, PointerGetDatum(&l));
		{
			outcome = await_worker(db, l.handle, launched);
		}
		PG_END_ENSURE_ERROR_CLEANUP(abandon_launch, PointerGetDatum(&l));
	}
	if (outcome == WORKER_READY)
		return db;

	/*
	 * Ended before it said it runs, with no failure of its own to report: the backend that started it was cancelled and took it down (on a standby, by a recovery conflict), or it was ended, or a conflict met it as it read the catalogs, or it could not read kyber's shared memory. None of that is this subscription's: another worker starts, a few times before it is called a failure.
	 */
	if (outcome == WORKER_LOST)
		lost++;
	if (++attempts < START_ATTEMPTS)
		goto again;
	ereport(ERROR,
			(errmsg("kyber's worker did not start; the server log says why"),
			 lost == attempts ? errhint("If kyber was installed or updated while the server ran, restart the server: a worker that loads the new build cannot share memory with sessions that run the old one.") : 0));
}

static struct config_generic **every_setting(int *n);

/*
 * Whether this session's value of a setting is one its role was given (ALTER ROLE … SET), or a superuser set in it: one the worker does not have. The server's and the database's are the worker's own, which a reload or its next start changes; taken from a session that logged in before, they would hold a query to a value since raised.
 */
static bool
role_given(const char *name)
{
	int			n;
	struct config_generic **vars = every_setting(&n);
	int			i;

	for (i = 0; i < n; i++)
		if (strcmp(vars[i]->name, name) == 0)
			return vars[i]->source == PGC_S_USER || vars[i]->source == PGC_S_DATABASE_USER || vars[i]->source == PGC_S_SESSION;
	return false;
}

/*
 * A request to the worker. A subscription made in a transaction takes effect if that transaction
 * commits, and when it commits, so its first result shows what the transaction wrote: the requests
 * wait here, in the transaction's memory, get their shared memory before the commit, where an error
 * can still abort it, and are linked for the worker after it, where none can.
 */
typedef struct KyberRequest
{
	dsa_pointer next;
	dsa_pointer self;
	int64		id;
	int64		channel;
	Oid			role;
	Oid			owner;
	int32		max_rows;
	int32		max_bytes;
	int32		rerun_timeout;	/* kyber.rerun_timeout in the subscribing session, 0 for none */
	int32		rerun_share;	/* kyber.rerun_max_share there */
	bool		drop;
	int32		nparams;
	int32		nsettings;
	XLogRecPtr	after;			/* on a standby, where replay must be before its first run: where the primary was when the client asked (kyber.subscribe_after); InvalidXLogRecPtr for anywhere */
	TimestampTz asked;			/* when it was asked for: it waits SUBSCRIBE_AFTER_MS at most for replay to reach `after` */
	Size		size;
	char		data[FLEXIBLE_ARRAY_MEMBER];	/* the query, then each parameter and setting: 'n', or 'v' and its text */
} KyberRequest;

typedef struct PendingRequest
{
	KyberDb    *db;
	uint64		epoch;			/* the worker it is for: another knows nothing of the client's channel, and it tells the client so */
	SubTransactionId subid;
	KyberRequest *local;
	KyberRequest *in_shared;
} PendingRequest;

static List *pending_requests = NIL;

static void
free_request(KyberDb *db, KyberRequest *r)
{
	Size		size = offsetof(KyberRequest, data) + r->size;

	pg_atomic_sub_fetch_u64(&db->request_bytes, size);
	kyber_request_free(r->self, size);
}

static void
free_requests(KyberDb *db, dsa_pointer p)
{
	while (DsaPointerIsValid(p))
	{
		KyberRequest *r = kyber_delivery_address(p);
		dsa_pointer next = r->next;

		free_request(db, r);
		p = next;
	}
}

static void
request_xact_callback(XactEvent event, void *arg)
{
	ListCell   *lc;

	if (pending_requests == NIL)
		return;
	switch (event)
	{
		case XACT_EVENT_PRE_PREPARE:
			ereport(ERROR,
					(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
					 errmsg("cannot PREPARE a transaction that made or dropped a live query")));
			break;
		case XACT_EVENT_PRE_COMMIT:
			foreach(lc, pending_requests)
			{
				PendingRequest *p = lfirst(lc);
				Size		size = offsetof(KyberRequest, data) + p->local->size;
				dsa_pointer d = InvalidDsaPointer;

				if (pg_atomic_add_fetch_u64(&p->db->request_bytes, size) <= kyber_request_database_limit())
					d = kyber_request_allocate(size);
				if (!DsaPointerIsValid(d))
				{
					pg_atomic_sub_fetch_u64(&p->db->request_bytes, size);
					ereport(ERROR,
							(errcode(ERRCODE_OUT_OF_MEMORY),
							 errmsg("kyber has no room for this transaction's live query requests until its worker reads those waiting (they may hold %zu bytes in a database, an eighth of kyber.delivery_memory, which is %d MB)", kyber_request_database_limit(), kyber_delivery_memory)));
				}
				p->in_shared = kyber_delivery_address(d);
				memcpy(p->in_shared, p->local, size);
				p->in_shared->self = d;
			}
			break;
		case XACT_EVENT_COMMIT:
			{
				PendingRequest *first = linitial(pending_requests);
				KyberDb    *db = first->db;
				Latch	   *latch;
				dsa_pointer unused = InvalidDsaPointer;

				SpinLockAcquire(&shared->mutex);
				foreach(lc, pending_requests)
				{
					PendingRequest *p = lfirst(lc);
					bool		ours = db->dboid == MyDatabaseId && db->pid != 0 && db->epoch == p->epoch;

					p->in_shared->next = ours ? db->requests : unused;
					if (ours)
						db->requests = p->in_shared->self;
					else
						unused = p->in_shared->self;
				}
				latch = db->latch;
				SpinLockRelease(&shared->mutex);
				free_requests(db, unused);
				if (latch)
					SetLatch(latch);
				pending_requests = NIL;
			}
			break;
		case XACT_EVENT_ABORT:
			foreach(lc, pending_requests)
			{
				PendingRequest *p = lfirst(lc);

				if (p->in_shared)
					free_request(p->db, p->in_shared);
			}
			pending_requests = NIL;
			break;
		default:
			break;
	}
}

/* A savepoint rolled back takes its requests with it; one released leaves them to its parent. */
static void
request_subxact_callback(SubXactEvent event, SubTransactionId sub, SubTransactionId parent, void *arg)
{
	ListCell   *lc;

	if (event != SUBXACT_EVENT_ABORT_SUB && event != SUBXACT_EVENT_COMMIT_SUB)
		return;
	foreach(lc, pending_requests)
	{
		PendingRequest *p = lfirst(lc);

		if (p->subid != sub)
			continue;
		if (event == SUBXACT_EVENT_COMMIT_SUB)
			p->subid = parent;
		else
			pending_requests = foreach_delete_current(pending_requests, lc);
	}
}

/* An array's elements in a request: 'n' for a NULL, else 'v' and its text. */
static int
append_items(StringInfo data, Datum array, bool isnull)
{
	Datum	   *elems;
	bool	   *nulls;
	int			n = 0;
	int			i;

	if (isnull)
		return 0;
	deconstruct_array(DatumGetArrayTypeP(array), TEXTOID, -1, false, TYPALIGN_INT, &elems, &nulls, &n);
	for (i = 0; i < n; i++)
	{
		if (nulls[i])
			appendStringInfoChar(data, 'n');
		else
		{
			char	   *v = TextDatumGetCString(elems[i]);

			appendStringInfoChar(data, 'v');
			appendBinaryStringInfo(data, v, strlen(v) + 1);
			pfree(v);
		}
	}
	return n;
}

/* Whether a settings array names a setting, at a name's place in it. */
static bool
names_setting(Datum array, bool isnull, const char *name)
{
	Datum	   *elems;
	bool	   *nulls;
	int			n = 0;
	int			i;

	if (isnull)
		return false;
	deconstruct_array(DatumGetArrayTypeP(array), TEXTOID, -1, false, TYPALIGN_INT, &elems, &nulls, &n);
	for (i = 0; i + 1 < n; i += 2)
	{
		if (!nulls[i])
		{
			char	   *v = TextDatumGetCString(elems[i]);
			bool		same = pg_strcasecmp(v, name) == 0;

			pfree(v);
			if (same)
				return true;
		}
	}
	return false;
}

/* The value a subscription's settings give a setting, the last where several do; NULL where none does. */
static char *
setting_named(Datum array, bool isnull, const char *name)
{
	Datum	   *elems;
	bool	   *nulls;
	int			n = 0;
	int			i;
	char	   *value = NULL;

	if (isnull)
		return NULL;
	deconstruct_array(DatumGetArrayTypeP(array), TEXTOID, -1, false, TYPALIGN_INT, &elems, &nulls, &n);
	for (i = 0; i + 1 < n; i += 2)
	{
		char	   *v;

		if (nulls[i] || nulls[i + 1])
			continue;
		v = TextDatumGetCString(elems[i]);
		if (pg_strcasecmp(v, name) == 0)
			value = TextDatumGetCString(elems[i + 1]);
		pfree(v);
	}
	return value;
}

/* A throttle as kyber.throttle reads it, in milliseconds: refused here, where the subscriber hears why, rather than as the query's first run fails. */
static int
parse_throttle(const char *value)
{
	int			ms;
	const char *hint = NULL;

	if (!parse_int(value, &ms, GUC_UNIT_MS, &hint) || ms < 0 || ms > KYBER_THROTTLE_MAX_MS)
		ereport(ERROR,
				(errcode(ERRCODE_INVALID_PARAMETER_VALUE),
				 errmsg("invalid value for kyber.throttle: \"%s\"", value),
				 errhint("A live query's throttle is a time from 0 to %d ms, as 100 or '100ms'.", KYBER_THROTTLE_MAX_MS)));
	return ms;
}

/* Keeps a request for the end of this transaction. */
static void
request(KyberDb *db, uint64 epoch, int64 id, int64 channel, Oid role, Oid owner, bool drop, const char *query, Datum params, bool noparams, Datum settings, bool nosettings, XLogRecPtr after)
{
	static bool registered = false;
	MemoryContext old = MemoryContextSwitchTo(TopTransactionContext);
	StringInfoData data;
	PendingRequest *p = palloc0(sizeof(PendingRequest));
	int			nparams;
	int			nsettings;
	KyberRequest *r;

	if (!registered)
	{
		RegisterXactCallback(request_xact_callback, NULL);
		RegisterSubXactCallback(request_subxact_callback, NULL);
		registered = true;
	}
	initStringInfo(&data);
	if (query)
		appendBinaryStringInfo(&data, query, strlen(query) + 1);
	nparams = append_items(&data, params, noparams);
	nsettings = append_items(&data, settings, nosettings);
	/*
	 * The session's kyber.throttle, where its settings do not name it, as kyber.deliver_together below: in milliseconds, so that one throttle is one key however it came. One its settings name is checked here.
	 */
	if (query)
	{
		char	   *named = setting_named(settings, nosettings, "kyber.throttle");

		if (named != NULL)
			(void) parse_throttle(named);
		else if (kyber_throttle > 0)
		{
			char		ms[16];

			snprintf(ms, sizeof(ms), "%d", kyber_throttle);
			appendStringInfoChar(&data, 'v');
			appendBinaryStringInfo(&data, "kyber.throttle", sizeof("kyber.throttle"));
			appendStringInfoChar(&data, 'v');
			appendBinaryStringInfo(&data, ms, strlen(ms) + 1);
			nsettings += 2;
		}
	}
	/* The session's kyber.deliver_together, where its settings do not name it: one setting, keyed as they are, whichever way it came. */
	if (query && !kyber_deliver_together && !names_setting(settings, nosettings, "kyber.deliver_together"))
	{
		appendStringInfoChar(&data, 'v');
		appendBinaryStringInfo(&data, "kyber.deliver_together", sizeof("kyber.deliver_together"));
		appendStringInfoChar(&data, 'v');
		appendBinaryStringInfo(&data, "off", sizeof("off"));
		nsettings += 2;
	}
	if (data.len > kyber_request_limit())
		ereport(ERROR,
				(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
				 errmsg("this live query's request takes %d bytes, with its statement, parameters and settings, more than the %zu a request may, a sixteenth of kyber.delivery_memory (%d MB)", data.len, kyber_request_limit(), kyber_delivery_memory)));
	r = palloc0(offsetof(KyberRequest, data) + data.len);
	r->id = id;
	r->channel = channel;
	r->role = role;
	r->owner = owner;
	r->max_rows = kyber_max_result_rows;
	r->max_bytes = kyber_max_result_bytes;
	r->rerun_timeout = role_given("kyber.rerun_timeout") ? kyber_rerun_timeout : 0;
	r->rerun_share = role_given("kyber.rerun_max_share") ? kyber_rerun_max_share : 0;
	r->drop = drop;
	r->after = after;
	r->asked = GetCurrentTimestamp();
	r->nparams = nparams;
	r->nsettings = nsettings;
	r->size = data.len;
	memcpy(r->data, data.data, data.len);
	pfree(data.data);
	p->db = db;
	p->epoch = epoch;
	p->subid = GetCurrentSubTransactionId();
	p->local = r;
	pending_requests = lappend(pending_requests, p);
	MemoryContextSwitchTo(old);
}

/* A subscription runs as a role its subscriber could SET ROLE to: its policies are that role's. */
static bool
may_subscribe_as(Oid member, Oid role)
{
#if PG_VERSION_NUM >= 160000
	return member_can_set_role(member, role);
#else
	return is_member_of_role(member, role);
#endif
}

/*
 * A worker with no slot yet waits for every transaction with an xid to end, and a slot it has to make
 * waits for this one too: its first result could only come after a commit that is waiting for it.
 */
static void
refuse_waiting_on_self(void)
{
	KyberDb    *db;
	bool		ready = false;

	if (!TransactionIdIsValid(GetTopTransactionIdIfAny()))
		return;
	db = find_db(MyDatabaseId, NULL, NULL);
	if (db != NULL)
	{
		SpinLockAcquire(&shared->mutex);
		ready = db->dboid == MyDatabaseId && db->pid != 0 && db->slot == SLOT_READY;
		SpinLockRelease(&shared->mutex);
	}
	if (!ready)
		ereport(ERROR,
				(errcode(ERRCODE_ACTIVE_SQL_TRANSACTION),
				 errmsg("the first live query in a database cannot start in a transaction that has written"),
				 errdetail("Its worker makes a logical slot, which waits for every transaction with an xid to end, this one included."),
				 errhint("Commit first, or call kyber.subscribe outside this transaction.")));
}

/* How long a live query asked for on a standby waits for replay to reach kyber.subscribe_after, before it is refused. */
#define SUBSCRIBE_AFTER_MS 10000

/*
 * On a standby, kyber.subscribe_after: where the primary was when the client asked for the live query,
 * which its first result must follow. On a primary, or where it is not set, InvalidXLogRecPtr.
 */
static XLogRecPtr
subscribe_after(void)
{
	if (!RecoveryInProgress() || kyber_subscribe_after == NULL || kyber_subscribe_after[0] == '\0')
		return InvalidXLogRecPtr;
	return DatumGetLSN(DirectFunctionCall1(pg_lsn_in, CStringGetDatum(kyber_subscribe_after)));
}

/* Why a live query that waited SUBSCRIBE_AFTER_MS for replay to reach `after` is refused. */
static char *
replay_refusal(XLogRecPtr after)
{
	XLogRecPtr	at = GetXLogReplayRecPtr(NULL);

	return psprintf("this standby has replayed the WAL to %X/%X, short of %X/%X, where the primary was when the live query was asked for, and got no further in %d ms", LSN_FORMAT_ARGS(at), LSN_FORMAT_ARGS(after), SUBSCRIBE_AFTER_MS);
}


PG_FUNCTION_INFO_V1(kyber_subscribe);
Datum
kyber_subscribe(PG_FUNCTION_ARGS)
{
	int64		channel;
	text	   *query;
	Datum		params = PG_ARGISNULL(2) ? (Datum) 0 : PG_GETARG_DATUM(2);
	Datum		settings = PG_ARGISNULL(3) ? (Datum) 0 : PG_GETARG_DATUM(3);
	Oid			role = PG_ARGISNULL(4) ? GetUserId() : PG_GETARG_OID(4);
	KyberDb    *db;
	int64		id;
	uint64		epoch;
	uint64		lease;
	bool		tell;
	TupleDesc	tupdesc;
	Datum		out[3];
	bool		outnulls[3] = {false, false, false};
	XLogRecPtr	after;

	if (PG_ARGISNULL(0) || PG_ARGISNULL(1))
		ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("kyber.subscribe takes a channel and a query")));
	channel = PG_GETARG_INT64(0);
	query = PG_GETARG_TEXT_PP(1);
	require_shared();
	refuse_in_worker();
	if (!SearchSysCacheExists1(AUTHOID, ObjectIdGetDatum(role)))
		ereport(ERROR,
				(errcode(ERRCODE_UNDEFINED_OBJECT),
				 errmsg("role with OID %u does not exist", role)));
#if HAVE_KYBER_CORE
	if (RecoveryInProgress() || pg_strcasecmp(kyber_core_mode, "logical") == 0)
#endif
	{
#if PG_VERSION_NUM >= 190000
		/* At replica, the worker's slot switches logical WAL on with no restart. */
		if (wal_level < WAL_LEVEL_REPLICA)
			ereport(ERROR,
					(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
					 errmsg("live queries need wal_level = replica or logical"),
					 errhint("Set wal_level = replica and restart the server.")));
#else
		if (!XLogLogicalInfoActive())
			ereport(ERROR,
					(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
					 errmsg("live queries need wal_level = logical"),
					 errhint("Set wal_level = logical and restart the server.")));
#endif
	}
	if (!may_subscribe_as(GetUserId(), role))
		ereport(ERROR,
				(errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
				 errmsg("permission to subscribe as role \"%s\" denied", GetUserNameFromId(role, false))));
	after = subscribe_after();
	refuse_waiting_on_self();
	db = ensure_worker();
	id = (int64) pg_atomic_fetch_add_u64(&shared->next_id, 1);
	SpinLockAcquire(&shared->mutex);
	epoch = db->epoch;
	SpinLockRelease(&shared->mutex);
	request(db, epoch, id, channel, role, GetUserId(), false, text_to_cstring(query), params, PG_ARGISNULL(2), settings, PG_ARGISNULL(3), after);
	/*
	 * The lease it joins, for the client: the worker takes the request when this transaction
	 * commits, under the channel's lease then, which is this one or a later one. A later one, and a
	 * channel that has lost its place by then, the client hears of as it hears of any lost lease.
	 */
	(void) kyber_channel_touch(channel, 0, GetUserId(), false, &tell, &lease);
	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "kyber: kyber.subscribe must return a record");
	tupdesc = BlessTupleDesc(tupdesc);
	out[0] = Int64GetDatum(id);
	out[1] = Int64GetDatum((int64) epoch);
	out[2] = Int64GetDatum((int64) lease);
	PG_RETURN_DATUM(HeapTupleGetDatum(heap_form_tuple(tupdesc, out, outnulls)));
}

PG_FUNCTION_INFO_V1(kyber_unsubscribe);
Datum
kyber_unsubscribe(PG_FUNCTION_ARGS)
{
	KyberDb    *db;
	uint64		epoch;

	require_shared();
	refuse_in_worker();
	db = find_db(MyDatabaseId, NULL, NULL);
	if (db == NULL)
		PG_RETURN_VOID();
	SpinLockAcquire(&shared->mutex);
	epoch = db->epoch;
	SpinLockRelease(&shared->mutex);
	request(db, epoch, PG_GETARG_INT64(0), 0, GetUserId(), GetUserId(), true, NULL, (Datum) 0, true, (Datum) 0, true, InvalidXLogRecPtr);
	PG_RETURN_VOID();
}

/* Every backend's status as this backend last read it: the entry at a 1-based index. */
static PgBackendStatus *
backend_status(int i)
{
#if PG_VERSION_NUM >= 160000
	LocalPgBackendStatus *local = pgstat_get_local_beentry_by_index(i);
#else
	LocalPgBackendStatus *local = pgstat_fetch_stat_local_beentry(i);
#endif

	return local ? &local->backendStatus : NULL;
}

/*
 * What the worker waits for, as JSON: the sessions a new slot waits on, each with how long its
 * transaction has been open. The worker cannot say while it waits, so whoever asks works it out, from
 * the lock manager and the backends' status: the pid and name pg_stat_activity shows anyone, and to who
 * may see it there the age of the transaction, never its statement.
 */
static void
slot_wait_json(StringInfo s, pid_t worker, SlotState slot, TimestampTz since)
{
	TimestampTz now = GetCurrentTimestamp();
	bool		first = true;
	int			nbackends;
	int			i;

	appendStringInfo(s, "{\"for\":\"%s\",\"seconds\":%.3f,\"blockers\":[", slot == SLOT_ENABLING ? "logical_wal" : RecoveryInProgress() ? "primary" : "transactions", (double) (now - since) / USECS_PER_SEC);
	pgstat_clear_snapshot();
	nbackends = pgstat_fetch_stat_numbackends();
	if (slot == SLOT_MAKING)
	{
		ArrayType  *pids = DatumGetArrayTypeP(DirectFunctionCall1(pg_blocking_pids, Int32GetDatum(worker)));
		int			npids = ArrayGetNItems(ARR_NDIM(pids), ARR_DIMS(pids));
		int32	   *pid = (int32 *) ARR_DATA_PTR(pids);
		int			n;

		for (n = 0; n < npids; n++)
		{
			if (!first)
				appendStringInfoChar(s, ',');
			first = false;
			/* A prepared transaction blocks with no session to name. */
			if (pid[n] == 0)
			{
				appendStringInfoString(s, "{\"prepared\":true}");
				continue;
			}
			appendStringInfo(s, "{\"pid\":%d", pid[n]);
			for (i = 1; i <= nbackends; i++)
			{
				PgBackendStatus *b = backend_status(i);

				if (b == NULL || b->st_procpid != pid[n])
					continue;
				appendStringInfoString(s, ",\"application_name\":");
				escape_json(s, b->st_appname ? b->st_appname : "");
				/* As pg_stat_activity shows xact_start: to the role itself, or one that reads all statistics. */
				if (b->st_xact_start_timestamp != 0 &&
					(has_privs_of_role(GetUserId(), ROLE_PG_READ_ALL_STATS) || has_privs_of_role(GetUserId(), b->st_userid)))
					/* To the millisecond: the first report can come within 50 ms of the transaction's start, which tenths print as 0.0. */
					appendStringInfo(s, ",\"xact_seconds\":%.3f", (double) (now - b->st_xact_start_timestamp) / USECS_PER_SEC);
				break;
			}
			appendStringInfoChar(s, '}');
		}
	}
	else
	{
		/* A barrier is absorbed at an interrupt, which a backend blocked writing to a client that stopped reading never reaches. */
		for (i = 1; i <= nbackends; i++)
		{
			PgBackendStatus *b = backend_status(i);
			PGPROC	   *proc = b ? BackendPidGetProc(b->st_procpid) : NULL;

			if (proc == NULL || proc->wait_event_info != WAIT_EVENT_CLIENT_WRITE)
				continue;
			/* What a backend waits on is shown as pg_stat_activity shows it. */
			if (!has_privs_of_role(GetUserId(), ROLE_PG_READ_ALL_STATS) && !has_privs_of_role(GetUserId(), b->st_userid))
				continue;
			if (!first)
				appendStringInfoChar(s, ',');
			first = false;
			appendStringInfo(s, "{\"pid\":%d,\"application_name\":", b->st_procpid);
			escape_json(s, b->st_appname ? b->st_appname : "");
			appendStringInfoChar(s, '}');
		}
	}
	appendStringInfoString(s, "]}");
}

/*
 * Lets go of this statement's xmin for a wait, where nothing can read with its snapshot afterwards: a
 * waiting client would otherwise hold vacuum back for as long as it waits, on the primary too through a
 * standby's feedback, and meet recovery conflicts. Postgres has no way to release a snapshot its
 * portal holds, so this takes it from the proc array, as SnapshotResetXmin would with none registered.
 * That is safe only for the statement a client waits with, one call of kyber.next with its results
 * taken from memory: the snapshot is never read again. Any other (in a transaction block, or under an
 * isolation level that reads on with it, or reading anything else) keeps its xmin.
 */
static void
release_xmin_for_wait(FunctionCallInfo fcinfo)
{
	PlannedStmt *stmt;
	Plan	   *plan;
	RangeTblFunction *rtf;

	if (IsTransactionBlock() || IsolationUsesXactSnapshot() || ActivePortal == NULL || list_length(ActivePortal->stmts) != 1)
		return;
	stmt = linitial_node(PlannedStmt, ActivePortal->stmts);
	plan = stmt->planTree;
	if (stmt->commandType != CMD_SELECT || stmt->subplans != NIL || list_length(stmt->rtable) != 1 || !IsA(plan, FunctionScan))
		return;
	if (plan->initPlan != NIL || plan->qual != NIL || contain_mutable_functions((Node *) plan->targetlist))
		return;
	if (list_length(((FunctionScan *) plan)->functions) != 1)
		return;
	rtf = linitial_node(RangeTblFunction, ((FunctionScan *) plan)->functions);
	if (!IsA(rtf->funcexpr, FuncExpr) || ((FuncExpr *) rtf->funcexpr)->funcid != fcinfo->flinfo->fn_oid || contain_mutable_functions((Node *) ((FuncExpr *) rtf->funcexpr)->args))
		return;
	InvalidateCatalogSnapshot();
	MyProc->xmin = InvalidTransactionId;
}

/*
 * What this connection's last kyber.next returned, for a read sent ahead of that one's reply: the
 * channel, worker and lease it read, the last seq it returned, whether it returned any body, and
 * the newest proof its client has with it. Cleared when a call begins, and set once the
 * transaction of a call that returned its rows commits: a call that raised, or returned a notice
 * instead, leaves nothing for the next to follow, and nor does one whose statement or transaction
 * failed after it returned, as a cancel can make it while the rows go out, since its client may
 * not have them.
 */
typedef struct ReadBefore
{
	int64		channel;
	int64		epoch;
	uint64		lease;
	int64		last;
	bool		bodies;
	uint64		serial;
} ReadBefore;

static ReadBefore read_before;
/* The last call's, until its transaction ends. */
static ReadBefore read_returned;
static bool read_pending = false;
static bool read_callbacks = false;

static void
read_before_xact(XactEvent event, void *arg)
{
	if (!read_pending)
		return;
	if (event == XACT_EVENT_COMMIT)
		read_before = read_returned;
	if (event == XACT_EVENT_COMMIT || event == XACT_EVENT_ABORT || event == XACT_EVENT_PREPARE)
		read_pending = false;
}

/* A savepoint rolled back may have taken the call's statement: it counts for nothing. */
static void
read_before_subxact(SubXactEvent event, SubTransactionId mySubid, SubTransactionId parentSubid, void *arg)
{
	if (event == SUBXACT_EVENT_ABORT_SUB)
		read_pending = false;
}

PG_FUNCTION_INFO_V1(kyber_next);
Datum
kyber_next(PG_FUNCTION_ARGS)
{
	SlotState	slot = SLOT_NONE;
	TimestampTz slot_since = 0;
	pid_t		worker_pid = 0;
	int64		channel;
	int64		after;
	int32		wait_ms;
	int64		epoch;
	XLogRecPtr	until = PG_ARGISNULL(4) ? InvalidXLogRecPtr : PG_GETARG_LSN(4);
	/* A driver that names the subscription it waits for is answered for that subscription alone. */
	int64		for_sub = PG_NARGS() > 5 && !PG_ARGISNULL(5) ? PG_GETARG_INT64(5) : 0;
	/*
	 * Waiting for a position, a negative for_sub names subscription -for_sub and asks the channel's
	 * reader to return, so that it reads again woken for proofs (kyber_channel_nudge). A driver
	 * sends it only to a library that has sent it a proof.
	 */
	bool		nudge = !XLogRecPtrIsInvalid(until) && for_sub < 0 && for_sub != PG_INT64_MIN;
	KyberChannel *first_channel = NULL;
	uint64		nudges = 0;
	/*
	 * With no position, a negative for_sub, -1 - (serial << 1 | wake), asks for the worker's proof of
	 * progress once it is newer than serial: on the reply it returns anyway, and with wake set, as a
	 * reason to return. A library before this one ignores it.
	 */
	bool		listening = XLogRecPtrIsInvalid(until) && for_sub < 0;
	uint64		known = listening ? ((uint64) -(for_sub + 1)) >> 1 : 0;
	bool		wake_for_proof = listening && (((uint64) -(for_sub + 1)) & 1) != 0;
	Progress	proof = {0};
	bool		fresh = false;
	int64		except[MAX_SUB_FLOORS];
	int			nexcept = 0;
	XLogRecPtr	processed = InvalidXLogRecPtr;
	int64		last;
	int			count = 0;
	bool		more = false;
	bool		released = false;
	ReturnSetInfo *rsinfo = (ReturnSetInfo *) fcinfo->resultinfo;
	TupleDesc	tupdesc;
	Tuplestorestate *store;
	MemoryContext old;
	KyberDb    *db;
	uint64		current;
	TimestampTz deadline;
	Oid			role = GetUserId();
	uint64		asked = 0;
	bool		caught_up = false;
	XLogRecPtr	processed_free = InvalidXLogRecPtr;
	uint64		floors_gen = 0;
	bool		floors_held = false;
	dsa_pointer sub_floors = InvalidDsaPointer;
	int32		nsub_floors = 0;
	bool		sub_floors_all = false;
	/*
	 * A negative wait_ms is a read sent ahead: its client sent it on this connection before the reply
	 * to the read before it came, so its `after` predates that reply. It reads on from the last body
	 * that read returned, never returning one twice, and waits only behind a read that returned
	 * bodies. Behind any other it returns at once, saying so, and its client reads again as usual.
	 */
	bool		ahead;
	ReadBefore	before = read_before;
	bool		placed = false;
	int64		from;
	uint64		read_lease = 0;

	/* Until this call returns its rows and its transaction commits, a read sent after it follows nothing. */
	memset(&read_before, 0, sizeof(read_before));
	read_pending = false;
	if (!read_callbacks)
	{
		RegisterXactCallback(read_before_xact, NULL);
		RegisterSubXactCallback(read_before_subxact, NULL);
		read_callbacks = true;
	}
	require_shared();
	refuse_in_worker();
	if (nudge)
		for_sub = -for_sub;
	if (PG_ARGISNULL(0) || PG_ARGISNULL(1) || PG_ARGISNULL(2) || PG_ARGISNULL(3))
		ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("kyber.next takes a channel, a seq, a wait and an epoch")));
	channel = PG_GETARG_INT64(0);
	after = PG_GETARG_INT64(1);
	wait_ms = PG_GETARG_INT32(2);
	epoch = PG_GETARG_INT64(3);
	/* A wait for a position is the caller's own, never sent ahead. */
	ahead = wait_ms < 0 && XLogRecPtrIsInvalid(until);
	if (ahead)
		wait_ms = wait_ms == PG_INT32_MIN ? PG_INT32_MAX : -wait_ms;
	from = after;
	last = after;
	/* Nor a proof: one sent ahead knows the proof the read before it returned. */
	if (ahead && listening && before.bodies && before.channel == channel && before.epoch == epoch)
		known = Max(known, before.serial);
	if (rsinfo == NULL || !IsA(rsinfo, ReturnSetInfo) || !(rsinfo->allowedModes & SFRM_Materialize))
		elog(ERROR, "kyber: kyber.next must be called in FROM");
	if (get_call_result_type(fcinfo, NULL, &tupdesc) != TYPEFUNC_COMPOSITE)
		elog(ERROR, "kyber: kyber.next must return records");
	old = MemoryContextSwitchTo(rsinfo->econtext->ecxt_per_query_memory);
	tupdesc = CreateTupleDescCopy(tupdesc);
	store = tuplestore_begin_heap(true, false, work_mem);
	rsinfo->returnMode = SFRM_Materialize;
	rsinfo->setResult = store;
	rsinfo->setDesc = tupdesc;
	MemoryContextSwitchTo(old);

	db = find_db(MyDatabaseId, NULL, NULL);
	deadline = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), Max(wait_ms, 0));
	for (;;)
	{
		Latch	   *worker = NULL;
		bool		ours;
		char		failure[sizeof(db->failure)];
		bool		tell = false;
		uint64		lease;
		KyberChannel *c = NULL;
		ConditionVariable *cv;
		bool		expired;

		failure[0] = '\0';
		if (db != NULL)
			pg_atomic_write_u64(&db->client_seen, (uint64) GetCurrentTimestamp());
		/* A client that waits for a position or a proof sleeps on what says the worker got further; any other, on its own channel. */
		if (db != NULL && (wake_for_proof || !XLogRecPtrIsInvalid(until)))
			ConditionVariablePrepareToSleep(&db->cv);
		/* How far the worker got, read before the queue: every result before it is there. */
		SpinLockAcquire(&shared->mutex);
		/* A slot another database took over (find_db) runs no worker of this one's. */
		ours = db != NULL && db->dboid == MyDatabaseId;
		current = ours && db->pid != 0 ? db->epoch : 0;
		processed = ours ? db->processed : InvalidXLogRecPtr;
		fresh = false;
		if (ours && listening)
		{
			proof = db->progress;
			fresh = proof.serial > known && !db->floors_writing && proof.floors == db->floors_gen;
			nsub_floors = db->nsub_floors;
			sub_floors = db->sub_floors;
		}
		if (ours)
		{
			slot = db->slot;
			slot_since = db->slot_since;
			worker_pid = db->pid;
			if (current == 0)
				memcpy(failure, db->failure, sizeof(failure));
		}
		if (current != 0 && !XLogRecPtrIsInvalid(until))
		{
			/*
			 * A catalog change is known from the queue of messages, not the WAL, and its message is
			 * sent after its commit record is decoded: the position alone can pass it. This caller
			 * has seen the commit, so its message is in the queue now, and the worker takes it in
			 * before it answers this number.
			 */
			if (asked == 0)
				asked = ++db->sync_asked;
			caught_up = processed >= until && db->sync_done >= asked;
			/* Short of it only for a query put off, which may not be this channel's: its floor says (below). */
			processed_free = db->sync_done >= asked ? db->processed_free : InvalidXLogRecPtr;
			floors_gen = db->floors_gen;
			floors_held = !db->floors_writing;
			sub_floors = db->sub_floors;
			nsub_floors = db->nsub_floors;
			sub_floors_all = db->sub_floors_all;
			if (processed < until && db->sync_wanted < until)
				db->sync_wanted = until;
			if (!caught_up)
				worker = db->latch;
		}
		SpinLockRelease(&shared->mutex);
		/*
		 * The worker restarted, or never ran, before this call or while it waited: every
		 * subscription must be made again.
		 */
		if (current == 0 || (int64) current != epoch)
		{
			Datum		values[3];
			bool		nulls[3] = {false, false, false};
			StringInfoData body;

			ConditionVariableCancelSleep();
			initStringInfo(&body);
			/* It could not make its slot, and the next subscription starts another: this one is told why, rather than subscribing again for the same answer. */
			if (failure[0] != '\0')
			{
				appendStringInfoString(&body, "{\"failed\":");
				escape_json(&body, failure);
				appendStringInfoChar(&body, '}');
			}
			else
				appendStringInfo(&body, "{\"epoch\":" UINT64_FORMAT "}", current);
			values[0] = Int64GetDatum(0);
			values[1] = Int64GetDatum(0);
			values[2] = CStringGetTextDatum(body.data);
			tuplestore_putvalues(store, tupdesc, values, nulls);
			return (Datum) 0;
		}
		/*
		 * The channel lost its lease: its client was silent for longer than a lease lasts, fell
		 * behind by more than a channel may hold, or lost its slot to a full table; the worker drops
		 * every subscription on it. The client is told, and makes them again, rather than waiting
		 * on results that will never come. It is told once.
		 */
		c = kyber_channel_touch(channel, after, role, true, &tell, &lease);
		if (first_channel == NULL && c != NULL)
		{
			first_channel = c;
			if (nudge)
				kyber_channel_nudge(c);
			nudges = kyber_channel_nudges(c);
		}
		if (tell)
		{
			Datum		values[3];
			bool		nulls[3] = {false, false, false};
			char		body[96];

			ConditionVariableCancelSleep();
			snprintf(body, sizeof(body), "{\"expired\":true,\"epoch\":" UINT64_FORMAT ",\"told\":" UINT64_FORMAT "}", current, kyber_channel_told(channel, role));
			values[0] = Int64GetDatum(0);
			values[1] = Int64GetDatum(0);
			values[2] = CStringGetTextDatum(body);
			tuplestore_putvalues(store, tupdesc, values, nulls);
			return (Datum) 0;
		}
		if (!placed)
		{
			placed = true;
			read_lease = lease;
			/*
			 * Sent ahead behind a read of the same channel, worker and lease that returned bodies, a
			 * read takes up where that one left off. Behind any other it does not wait: the client
			 * reads again from what it has applied, as it would have.
			 */
			if (ahead && before.bodies && before.channel == channel && before.epoch == epoch && before.lease == lease)
				from = last = Max(after, before.last);
			else if (ahead)
			{
				Datum		values[3] = {Int64GetDatum(0), Int64GetDatum(0), CStringGetTextDatum("{\"ahead\":false}")};
				bool		nulls[3] = {false, false, false};

				ConditionVariableCancelSleep();
				tuplestore_putvalues(store, tupdesc, values, nulls);
				return (Datum) 0;
			}
		}
		/*
		 * The worker has gotten past the position for every query but those it put off (their share, a lock): a subscription named has caught up unless it is among them, which its own floor says, and a channel unless one of its own is, which its floor says. The floors and the position are of one generation, read as the worker left them, not while it wrote the next. A subscription not among them, while the worker keeps every one put off, was not put off.
		 */
		if (!caught_up && floors_held && !XLogRecPtrIsInvalid(until) && processed_free >= until)
		{
			XLogRecPtr	floor;
			bool		has = kyber_channel_floor(c, floors_gen, &floor);
			SubFloor	mine = {0, 0, InvalidOid, InvalidXLogRecPtr};
			bool		found = false;
			bool		same;

			/* Its subscription's own floor, when the worker keeps every one put off: one not among them was not put off. */
			if (for_sub != 0 && DsaPointerIsValid(sub_floors))
			{
				SubFloor   *floors = kyber_delivery_address(sub_floors);
				int			lo = 0,
							hi = Min(nsub_floors, MAX_SUB_FLOORS) - 1;

				while (lo <= hi)
				{
					int			mid = (lo + hi) / 2;
					SubFloor	f = floors[mid];

					if (f.sub == for_sub)
					{
						mine = f;
						found = true;
						break;
					}
					if (f.sub < for_sub)
						lo = mid + 1;
					else
						hi = mid - 1;
				}
			}
			/* What was read is of the generation read before it only if the worker began no other meanwhile. */
			pg_memory_barrier();
			SpinLockAcquire(&shared->mutex);
			same = db->floors_gen == floors_gen && !db->floors_writing && db->dboid == MyDatabaseId;
			SpinLockRelease(&shared->mutex);
			if (same)
			{
				bool		own = for_sub != 0 && sub_floors_all && (!found || (mine.channel == channel && mine.owner == role));

				if (own && found && mine.floor >= until)
				{
					caught_up = true;
					processed = Min(processed_free, mine.floor);
				}
				else if (own && !found)
				{
					caught_up = true;
					processed = processed_free;
				}
				else if (!own && (!has || floor >= until))
				{
					caught_up = true;
					processed = has ? Min(processed_free, floor) : processed_free;
				}
			}
		}
		/* Read the exceptions before the queue, with the same generation check as a named wait. */
		if (fresh && nsub_floors > 0)
		{
			SubFloor   *floors = kyber_delivery_address(sub_floors);
			int			i;

			nexcept = 0;
			for (i = 0; i < nsub_floors; i++)
			{
				SubFloor	f = floors[i];

				if (f.channel == channel && f.owner == role)
#ifdef KYBER_FAULTS
					/* The planted bug: a query put off is not excepted. */
					if (kyber_progress_faults != 3)
#endif
						except[nexcept++] = f.sub;
			}
			pg_memory_barrier();
			SpinLockAcquire(&shared->mutex);
			fresh = db->floors_gen == proof.floors && !db->floors_writing && db->dboid == MyDatabaseId;
			SpinLockRelease(&shared->mutex);
		}
		else
			nexcept = 0;
		/* A client waits for a position: the worker looks at the WAL now rather than at its next tick. */
		if (worker != NULL)
			SetLatch(worker);
		cv = !wake_for_proof && XLogRecPtrIsInvalid(until) ? kyber_channel_cv(c) : &db->cv;
		if (!wake_for_proof && XLogRecPtrIsInvalid(until))
			ConditionVariablePrepareToSleep(cv);
		/*
		 * A client waiting for a position is answered when the worker gets there, or at the end of its
		 * wait, with the rows readable then. Answered at the first row instead, under a stream of
		 * commits it would be answered before every pass that takes in its ask, and ask again.
		 */
		expired = GetCurrentTimestamp() >= deadline;
		if (XLogRecPtrIsInvalid(until) || caught_up || expired)
			count = kyber_channel_read(c, channel, role, from, 1000, store, tupdesc, &last, &more);
		if (count > 0 || expired || caught_up || (fresh && wake_for_proof))
			break;
		/* Sent ahead, it would hold up the reads behind it, whose acknowledgements alone make room in a crowded channel. */
		if (ahead && kyber_channel_crowded(c))
			break;
		/* Its client asked it back, to read woken for proofs, or its channel is another's now. */
		if (listening && !wake_for_proof && (c != first_channel || kyber_channel_nudges(c) != nudges))
			break;
		{
			long		left = (long) ((deadline - GetCurrentTimestamp()) / 1000);

			if (left > 0)
			{
				if (!released)
				{
					release_xmin_for_wait(fcinfo);
					released = true;
				}
				(void) ConditionVariableTimedSleep(cv, Min(left, 1000), PG_WAIT_EXTENSION);
			}
		}
		CHECK_FOR_INTERRUPTS();
	}
	ConditionVariableCancelSleep();
	/* Nothing to read, since the worker has no slot yet: the client is told what it waits for. */
	if (count == 0 && (slot == SLOT_MAKING || slot == SLOT_ENABLING))
	{
		Datum		values[3];
		bool		nulls[3] = {false, false, false};
		StringInfoData body;

		initStringInfo(&body);
		appendStringInfoString(&body, "{\"waiting\":");
		slot_wait_json(&body, worker_pid, slot, slot_since);
		appendStringInfo(&body, ",\"epoch\":" UINT64_FORMAT "}", current);
		values[0] = Int64GetDatum(0);
		values[1] = Int64GetDatum(0);
		values[2] = CStringGetTextDatum(body.data);
		tuplestore_putvalues(store, tupdesc, values, nulls);
	}
	/*
	 * Asked for a position, the last row says how far the worker had gotten when these rows were
	 * read: every result before it is among them, unless the limit cut them short. A proof, read
	 * before the rows, is of results every one of which is among them or was read before.
	 */
	if (fresh && !more)
	{
		Datum		values[3];
		bool		nulls[3] = {false, false, false};
		StringInfoData body;
		int			i;

		initStringInfo(&body);
		appendStringInfo(&body, "{\"serial\":\"" UINT64_FORMAT "\",\"newest\":\"" UINT64_FORMAT "\",\"mask\":\"" UINT64_FORMAT "\",\"epoch\":\"" UINT64_FORMAT "\",\"told\":" UINT64_FORMAT ",\"except\":[",
						 proof.serial, proof.newest, proof.mask, current, kyber_channel_told(channel, role));
		for (i = 0; i < nexcept; i++)
			appendStringInfo(&body, "%s\"" INT64_FORMAT "\"", i ? "," : "", except[i]);
		appendStringInfoString(&body, "]}");
		values[0] = Int64GetDatum(last);
		values[1] = Int64GetDatum(-1);
		values[2] = CStringGetTextDatum(body.data);
		tuplestore_putvalues(store, tupdesc, values, nulls);
	}
	else if (!XLogRecPtrIsInvalid(until) && !more)
	{
		Datum		values[3];
		bool		nulls[3] = {false, false, false};
		char		body[96];

		/* Short of the catalog's messages, it says nothing yet of the position asked for. */
		if (!caught_up && processed >= until)
			processed = until - 1;
		snprintf(body, sizeof(body), "{\"processed\":\"%X/%X\",\"told\":" UINT64_FORMAT "}", LSN_FORMAT_ARGS(processed), kyber_channel_told(channel, role));
		values[0] = Int64GetDatum(last);
		values[1] = Int64GetDatum(-1);
		values[2] = CStringGetTextDatum(body);
		tuplestore_putvalues(store, tupdesc, values, nulls);
	}
	/* Its rows go back now: once its transaction commits, a read sent ahead behind this one follows it. */
	read_returned.channel = channel;
	read_returned.epoch = epoch;
	read_returned.lease = read_lease;
	read_returned.last = last;
	read_returned.bodies = count > 0;
	read_returned.serial = fresh && !more ? proof.serial : known;
	read_pending = true;
	return (Datum) 0;
}

/*
 * The end of the last record inserted: where the next record begins, or at a page boundary the
 * page's start rather than the position past its header. GetXLogInsertEndRecPtr() returns it from
 * the minor releases of May 2026 on (14.23, 15.18, 16.14, 17.10, 18.4), and a library that calls it
 * fails to load on every release before them, Neon's public images among them. So it is computed
 * from the insert position, which every release has: that differs only past a page's header, the
 * long one at a segment's start and the short one at any other page's.
 */
XLogRecPtr
kyber_insert_end(void)
{
	XLogRecPtr	p = GetXLogInsertRecPtr();

	if (XLogSegmentOffset(p, wal_segment_size) == SizeOfXLogLongPHD)
		return p - SizeOfXLogLongPHD;
	if (p % XLOG_BLCKSZ == SizeOfXLogShortPHD && XLogSegmentOffset(p, wal_segment_size) > XLOG_BLCKSZ)
		return p - SizeOfXLogShortPHD;
	return p;
}

/*
 * A position in the WAL past the commit of every transaction visible now, flushed so that
 * decoding reaches it: a commit made with synchronous_commit off is visible before its record is
 * flushed, so the flush position alone could fall short of it. It is the end of the last record
 * inserted, which decoding reaches exactly; the insert position, past the header of a page no
 * record has reached yet, is one no flush reaches. On a standby, what is visible is what was
 * replayed. A client of a standby asks the primary for the position, and the standby's worker for
 * when it gets there.
 */
PG_FUNCTION_INFO_V1(kyber_position);
Datum
kyber_position(PG_FUNCTION_ARGS)
{
	XLogRecPtr	position;

	refuse_in_worker();
	if (RecoveryInProgress())
		PG_RETURN_LSN(GetXLogReplayRecPtr(NULL));
	position = kyber_insert_end();
	XLogFlush(position);
	PG_RETURN_LSN(position);
}

/*
 * Logs the running transactions, on a primary, for a logical slot being made on a standby: its slot
 * is ready at the next such record, and a primary with no writes logs none. pg_log_standby_snapshot()
 * does this for a superuser; this is for the ordinary role a client of a standby connects to the
 * primary as. Each record costs every logical slot on the server a file and two fsyncs, so any role
 * may have one written at most once a second, across the server, and only with a standby there to
 * hear it. Otherwise it writes nothing and says where the WAL is.
 */
static bool
standby_connected(void)
{
	int			i;

	for (i = 0; i < max_wal_senders; i++)
	{
		WalSnd	   *w = &WalSndCtl->walsnds[i];
		pid_t		pid;
		WalSndState state;

		SpinLockAcquire(&w->mutex);
		pid = w->pid;
		state = w->state;
		SpinLockRelease(&w->mutex);
		if (pid != 0 && state >= WALSNDSTATE_CATCHUP)
			return true;
	}
	return false;
}

/* When one was last written, in shared memory: a primary that does not preload kyber has none reserved, so it comes from what Postgres keeps spare, and costs a few bytes on the first call. */
static bool
standby_snapshot_due(void)
{
	static pg_atomic_uint64 *written = NULL;
	TimestampTz now = GetCurrentTimestamp();
	uint64		last;

	if (written == NULL)
	{
		bool		found;
		pg_atomic_uint64 *p;

		LWLockAcquire(AddinShmemInitLock, LW_EXCLUSIVE);
		p = ShmemInitStruct("kyber standby snapshot", sizeof(pg_atomic_uint64), &found);
		if (!found)
			pg_atomic_init_u64(p, 0);
		LWLockRelease(AddinShmemInitLock);
		written = p;
	}
	last = pg_atomic_read_u64(written);
	return now - (TimestampTz) last >= USECS_PER_SEC && pg_atomic_compare_exchange_u64(written, &last, (uint64) now);
}

PG_FUNCTION_INFO_V1(kyber_log_standby_snapshot);
Datum
kyber_log_standby_snapshot(PG_FUNCTION_ARGS)
{
	refuse_in_worker();
	if (RecoveryInProgress())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("kyber.log_standby_snapshot() runs on the primary")));
	if (!XLogStandbyInfoActive())
		ereport(ERROR,
				(errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
				 errmsg("kyber.log_standby_snapshot() needs wal_level = replica or higher")));
	if (!standby_connected() || !standby_snapshot_due())
		PG_RETURN_LSN(GetXLogInsertRecPtr());
	PG_RETURN_LSN(LogStandbySnapshot());
}

/*
 * The report of the queries read whole, each statement and its tables only to a role pg_stat_activity would show them to: one with the privileges of a role that subscribed to it, as it shows a session's query to one with the privileges of that session's role, or one that reads all statistics. Any other gets Postgres's own placeholder, and the count.
 */
static void
coarse_json(StringInfo s, const KyberDb *db)
{
	bool		all = has_privs_of_role(GetUserId(), ROLE_PG_READ_ALL_STATS);
	int			i;

	appendStringInfoChar(s, '[');
	for (i = 0; i < db->ncoarse_rows; i++)
	{
		const CoarseRow *row = &db->coarse_rows[i];
		bool		visible = all;
		int			j;

		for (j = 0; j < row->nowners && !visible; j++)
			visible = has_privs_of_role(GetUserId(), row->owners[j]);
		if (i > 0)
			appendStringInfoChar(s, ',');
		if (visible)
			appendBinaryStringInfo(s, db->coarse + row->off, row->len);
		else
			appendStringInfo(s, "{\"statement\":\"<insufficient privilege>\",\"tables\":\"<insufficient privilege>\",\"queries\":%d}", row->queries);
	}
	appendStringInfoChar(s, ']');
}

/*
 * The statements taken off the path, latest first, each with what found a result built wrong for it, the text shown as coarse_json shows a statement's: to a role with the privileges of a role that subscribed to the query it went off for, as those subscribers stood then, or of pg_read_all_stats. A statement whose query had no subscriber then, or more than fit, is shown only to pg_read_all_stats: a later subscriber to the same text, or one of the roles past the first eight, reads it hidden, which is the side to err on. What found it is no one's text, and is always shown.
 */
static void
off_path_json(StringInfo s, const KyberDb *db)
{
	bool		all = has_privs_of_role(GetUserId(), ROLE_PG_READ_ALL_STATS);
	int			i;

	appendStringInfoChar(s, '[');
	for (i = 0; i < Min(db->noff_path, KYBER_OFF_PATH_SHOWN); i++)
	{
		int			at = (db->noff_path - 1 - i) % KYBER_OFF_PATH_SHOWN;
		bool		visible = all;
		int			j;

		for (j = 0; j < db->off_path_shown[at].nowners && !visible; j++)
			visible = has_privs_of_role(GetUserId(), db->off_path_shown[at].owners[j]);
		appendStringInfoString(s, i ? ",{\"statement\":" : "{\"statement\":");
		escape_json(s, visible ? db->off_path_shown[at].statement : "<insufficient privilege>");
		appendStringInfoString(s, ",\"why\":");
		escape_json(s, db->off_path_shown[at].why);
		appendStringInfoChar(s, '}');
	}
	appendStringInfoChar(s, ']');
}

PG_FUNCTION_INFO_V1(kyber_server);
Datum
kyber_server(PG_FUNCTION_ARGS)
{
	KyberDb    *db;
	KyberDb		copy;
	StringInfoData s;
	SlotState	slot;
	TimestampTz slot_since;
	pid_t		worker_pid;
	uint64		bytes;
	uint64		request_bytes;
	uint64		evictions;
	uint64		recycles;
	TimestampTz recycled_at;

	refuse_in_worker();
	require_shared();
	initStringInfo(&s);
	db = find_db(MyDatabaseId, NULL, NULL);
	kyber_delivery_stats(&bytes, &request_bytes, &evictions);
	/* Copied under the lock and written out after it: an allocation that fails under a spinlock would leave it held. */
	memset(&copy, 0, sizeof(copy));
	SpinLockAcquire(&shared->mutex);
	if (db)
		copy = *db;
	SpinLockRelease(&shared->mutex);
	slot = db && copy.pid != 0 ? copy.slot : SLOT_NONE;
	slot_since = copy.slot_since;
	worker_pid = copy.pid;
	recycles = db ? copy.recycles : 0;
	recycled_at = db ? copy.recycled_at : 0;
	appendStringInfo(&s, "{\"preloaded\":%s,\"enabled\":%s,\"standby\":%s,\"worker\":%d,\"epoch\":" UINT64_FORMAT ",\"queries\":%d,\"subscriptions\":%d,\"reruns\":" UINT64_FORMAT ",\"parallel_runs\":" UINT64_FORMAT ",\"families\":" UINT64_FORMAT ",\"family_queries\":" UINT64_FORMAT ",\"family_probes\":" UINT64_FORMAT ",\"family_probe_queries\":" UINT64_FORMAT ",\"plans\":%d,\"deltas\":" UINT64_FORMAT ",\"delta_queries\":%d,\"delta_breaks\":" UINT64_FORMAT ",\"delta_rests\":" UINT64_FORMAT ",\"delta_rest_holds\":" UINT64_FORMAT ",\"delta_returns\":" UINT64_FORMAT ",\"delta_checks\":" UINT64_FORMAT ",\"delta_mismatches\":" UINT64_FORMAT ",\"delta_revalidations\":" UINT64_FORMAT ",\"classifications\":" UINT64_FORMAT ",\"probes\":" UINT64_FORMAT ",\"maintained\":" UINT64_FORMAT ",\"folds\":" UINT64_FORMAT ",\"member_seeds\":" UINT64_FORMAT ",\"whole_folds\":" UINT64_FORMAT ",\"probe_ms\":%.3f,\"probe_wait_ms\":%.3f,\"run_ms\":%.3f,\"run_wait_ms\":%.3f,\"probation_passes\":" UINT64_FORMAT ",\"probation_failures\":" UINT64_FORMAT ",\"off_path\":%d,\"scrubs\":" UINT64_FORMAT ",\"batches\":" UINT64_FORMAT ",\"turns\":" UINT64_FORMAT ",\"pass_gap_ms\":%d,\"gap_waits\":" UINT64_FORMAT ",\"checks\":" UINT64_FORMAT ",\"coarse\":%d,\"memory\":" UINT64_FORMAT ",\"max_memory\":" UINT64_FORMAT ",\"decoding\":" UINT64_FORMAT ",\"processed\":\"%X/%X\",\"undelivered_bytes\":" UINT64_FORMAT ",\"request_bytes\":" UINT64_FORMAT ",\"evictions\":" UINT64_FORMAT ",\"conflicts\":" UINT64_FORMAT ",\"replay_waits\":" UINT64_FORMAT ",\"replay_misses\":" UINT64_FORMAT,
					 kyber_preloaded ? "true" : "false",
					 kyber_worker_enabled ? "true" : "false", RecoveryInProgress() ? "true" : "false",
					 (int) copy.pid, copy.epoch, copy.nqueries, copy.nsubs, copy.reruns, copy.parallel_runs, copy.families, copy.family_queries, copy.family_probes, copy.family_probe_queries, copy.nplans,
					 copy.deltas, copy.ndelta, copy.delta_breaks, copy.delta_rests, copy.delta_rest_holds, copy.delta_returns, copy.delta_checks, copy.delta_mismatches, copy.delta_revalidations, copy.classifications,
					 copy.probes, copy.maintained, copy.folds, copy.member_seeds, copy.whole_folds, copy.probe_ms, copy.probe_wait_ms, copy.run_ms, copy.run_wait_ms, copy.probation_passes, copy.probation_failures, (int) copy.noff_path, copy.scrubs, copy.batches, copy.turns, (int) copy.pass_gap_ms, copy.gap_waits,
					 copy.checks, copy.ncoarse,
					 copy.memory, copy.max_memory, copy.decoding,
					 LSN_FORMAT_ARGS(copy.processed), bytes, request_bytes, evictions, copy.conflicts, copy.replay_waits, copy.replay_misses);
	if (slot == SLOT_MAKING || slot == SLOT_ENABLING)
	{
		appendStringInfoString(&s, ",\"waiting\":");
		slot_wait_json(&s, worker_pid, slot, slot_since);
	}
	appendStringInfo(&s, ",\"recycles\":" UINT64_FORMAT ",\"last_recycle\":", recycles);
	if (recycled_at != 0)
		escape_json(&s, timestamptz_to_str(recycled_at));
	else
		appendStringInfoString(&s, "null");
	appendStringInfoString(&s, ",\"coarse_queries\":");
	coarse_json(&s, &copy);
	appendStringInfoString(&s, ",\"off_path_statements\":");
	off_path_json(&s, &copy);
#if HAVE_KYBER_CORE
	{
		KyberWatchStatsData ws;
		KyberRingStatsData rs;

		KyberWatchGetStats(&ws);
		KyberRingGetStats(&rs);
		/* The worker's own, once it reads commits; before that, what this session's settings would choose. */
		appendStringInfo(&s, ",\"gear\":%d,\"core_hooks\":true,\"watch_locks\":" UINT64_FORMAT ",\"ring_csn\":" UINT64_FORMAT,
						 copy.pid != 0 && copy.gear != 0 ? copy.gear : (pg_strcasecmp(kyber_core_mode, "logical") != 0 && !RecoveryInProgress()) ? 2 : 1,
						 ws.active_entries, rs.latest_csn);
	}
#else
	appendStringInfoString(&s, ",\"gear\":1,\"core_hooks\":false");
#endif
	{
		int			nhelpers = 0;
		int			i;

		for (i = 0; db && i < KYBER_HELPERS_MAX; i++)
			nhelpers += copy.helpers[i].pid != 0;
		appendStringInfo(&s, ",\"helpers\":%d,\"helper_runs\":" UINT64_FORMAT ",\"helper_drops\":" UINT64_FORMAT ",\"helper_checks\":" UINT64_FORMAT, nhelpers, copy.helper_runs, copy.helper_drops, copy.helper_checks);
	}
	kyber_tick_json(&s);
	kyber_sweep_json(&s);
	kyber_coalesce_json(&s);
	kyber_track_json(&s);
	appendStringInfoChar(&s, '}');
	PG_RETURN_TEXT_P(cstring_to_text(s.data));
}

/* ---------------------------------------------------------------------------------------------
 * The worker
 */

/*
 * What the diff knows a row by: SipHash-2-4 with 128 bits of output, of its JSON text, under a key this worker drew at random and never shows. A changed row must not read as unchanged, so a hash anyone can compute, whose collisions a row's author could craft, would hide a change from every viewer; with the key unknown, a chosen row meets another's hash with a chance of 2^-128.
 */
typedef KyberRowHash RowHash;

/* A run's result: its columns, and each row as JSON text, `["1","x",null]`, with what identifies it, and the digest of its rows. It lives until the run's edits are written. */
typedef struct LiveResult
{
	int			ncols;
	char	  **colnames;
	Oid		   *coltypes;
	int			nrows;
	char	  **rows;
	RowHash    *hashes;			/* each row's keyed hash, which the diff matches rows by */
	uint64	   *digests;		/* each row's digest hash, which the delta path keeps for the rows it holds */
	uint64		xor;			/* the XOR of every row's digest hash */
	uint64		first;			/* the first row's digest hash, 0 for none */
	uint64		last;			/* the last row's digest hash, 0 for none */
	Size		bytes;			/* every row's text */
	char	   *coarse;			/* the tables this run read whole, in the batch's memory; not kept */
	/* On the delta path: each row's key, sort columns, and secondary join keys, as its rows arrived, and the classification they were made for */
	char	  **keys;
	Datum	   *sort;
	bool	   *sortnull;
	char	  **sec_keys;
	bool		seed_failed;	/* a row's key could not be made */
	bool		cold;			/* it did work a statement does once, so its cost is not a run's */
	uint64		delta_gen;		/* the classification they serve, once the run is done; keys is NULL when none */
	RowHash		others;			/* a keyed hash of what it read beside its driving table */
	int			driving_scans;	/* the scans of its driving table */
	List	   *depends;		/* the relations its plans depended on (kyber_capture_depends), for run_invalidated */
	bool		depends_complete;	/* those are all of them: false for a result no capture made */
	int			workers;		/* the parallel workers its plans launched, whose time it took too */
	bool		depends_held;	/* the capture held every relation its plans named (kyber_capture_depends_shape) */
	bool		calls_bodies;	/* a plan called a function with a body of its own */
	int			ahead;			/* the rows it read past its window (kyber_delta_reserve_stmt), whose keys and sort values follow its rows' in keys, sort and sortnull */
} LiveResult;

/*
 * The last result delivered, as the next run's diff needs it: its columns and a hash per row, never the rows' text. The clients hold the rows, an edit needs only positions and the new run's rows, and a subscription with no result yet gets the whole of a new run.
 */
typedef struct KeptResult
{
	int			ncols;
	char	  **colnames;
	Oid		   *coltypes;
	int			nrows;
	RowHash    *hashes;
	int			capacity;		/* the rows its arrays have room for */
	/*
	 * On the delta path, which builds results from changes: each row's digest hash, key and sort columns, and the digest whole, in a context of the query's own, and the classification they were made for. NULL off the path.
	 */
	MemoryContext seed_cxt;
	uint64	   *digests;
	DeltaKeys  *keys;
	Datum	   *sort;
	bool	   *sortnull;
	char	  **sec_keys;
	int			nslots;			/* the slots of the arrays above in use, and of hashes: nrows until a change is merged (DeltaRows) */
	struct DeltaIndex *index;	/* what finds a row by key and by place once one is: in seed_cxt */
	uint64		xor;			/* the digest, as a run's (LiveResult), on the path or off it */
	uint64		first;
	uint64		last;
	uint64		delta_gen;
	bool		bag;			/* its statement has no ORDER BY: its rows are a multiset, in no order a run need return them in */
	Size		bytes;			/* at least its rows' text: the last run's, and every row a change added since, none taken off for what changes removed */
	/*
	 * On the delta path, the rows just past a full window, as the last run read them past it and the turns since have left them (kyber_delta_reserve_left): reserve[0] the first of them, nreserve of them, in a context of their own, which the budget counts as the query's. `reserve_gen` tells this reserve from any other, for a turn worked out against it. NULL for none.
	 */
	MemoryContext reserve_cxt;
	DeltaSpare *reserve;
	int			nreserve;
	uint64		reserve_gen;
} KeptResult;

/*
 * A query the worker reruns: one statement with its parameters, role and settings, shared by every
 * subscription that asked for exactly that, so that a hundred clients on one query cost one rerun.
 */
typedef struct LiveQuery
{
	int64		id;				/* its read set's name in the decoder */
	char	   *key;			/* what identifies it, with its statement: role, limits, the statement's hash, parameters, settings */
	int			keylen;
	Oid			role;			/* the role it runs as */
	struct Statement *statement;	/* its statement's text, shared with every query that runs it */
	char	   *query;			/* that text */
	int			nparams;
	char	  **params;			/* NULL for a NULL */
	int			nsettings;
	char	  **settings;		/* name, value, name, value */
	int			max_rows;		/* kyber.max_result_rows when it was subscribed; 0 for no limit */
	int			rerun_timeout;	/* kyber.rerun_timeout in the session that subscribed, which the worker's own and the role's tighten; 0 for none */
	int			rerun_share;	/* kyber.rerun_max_share there, as tightened */
	int			max_bytes;		/* kyber.max_result_bytes when it was subscribed; 0 for no limit */
	bool		apart;			/* kyber.deliver_together off in its settings: it neither waits for nor holds back the others a commit reached on its clients */
	MemoryContext cxt;
	KeptResult *result;			/* the last delivered; NULL before the first */
	Size		bytes;			/* what it holds, itself and its read set, as last counted */
	int			readset_len;	/* the text of the read set it last grew to, or shrank to */
	bool		dirty;			/* on the dirty queue: a commit reached it, or a subscription waits for its first result */
	bool		held;			/* dirty, but the only clients that wait on it have no room for a first result yet */
	Size		need;			/* the size of a first result that found no room */
	dlist_node	dirty_node;		/* its place on the dirty queue */
	uint64		queued;			/* when it joined the queue */
	bool		dead;
	int			job;			/* the helper its run is with, from 1; 0 for none */
	bool		job_swept;		/* a catalog sweep reached it meanwhile: the result answers the commits it shows, and it runs again */
	TimestampTz runs_here;		/* a helper ended before it was done, or had no memory for its reply: its runs are the worker's until then */
	int			drops;			/* the results of a helper's in a row that could not be used, as something changed what they read (run_moves) */
	bool		seeds_over;		/* its rows' keys and sort values would take the worker past kyber.max_worker_memory: it runs, holding its hashes alone */
	bool		wide;			/* its next run alone may be planned in parallel: its last read every table whole, or ran in parallel losing no keys (run_attempt) */
	TimestampTz not_before;		/* dirty, it does not run again until then */
	int			throttle_ms;	/* kyber.throttle in its settings: one turn a tick of this many milliseconds at most; 0 for none */
	TimestampTz throttle_due;	/* the next tick after its last turn's, before which it takes no turn (query_due) */
	bool		throttle_fresh; /* a subscription waits for its first result, which no throttle holds */
	double		share_charged_ms;	/* for the wait in force, the smaller of what its share charged its last two runs or probe turns, or, held back, the query's it waits with; -1 for a lock's wait */
	double		last_charged_ms;	/* what its share charged its last run or probe turn */
	char		share_wait;		/* which count that wait went into: 'r' run_wait_ms, 'p' probe_wait_ms, 0 neither */
	double		last_ms;		/* how long its last rerun took */
	double		prev_ms;		/* how long the one before took */
	double		last_probe_ms;	/* how long its last probe turn took, which says nothing of its runs */
	int			lock_waits;		/* the reruns in a row that met a lock they would have to wait for */
	bool		lock_deferred;	/* put off by a lock, not by its share */
	bool		owes_sweep;		/* put off when a catalog sweep reached it, which was answered without it: until it runs, it has gotten nowhere */
	bool		unseeded;		/* its last run kept no seed, an invalidation having met it: its next run stands for a change the path would have worked out */
	int			edge_wait;		/* runs to go before one reads past its window again, its last reads having found ties (window_clear) */
	int			edge_ties;		/* how many reads in a row found one */
	TimestampTz dirty_since;	/* when it became dirty, which a run that met a lock does not change */
	TimestampTz delay_checked;	/* when warn_if_delayed last looked at its subscriptions */
	XLogRecPtr	pending;		/* the earliest commit that reached it and that no run has shown */
	/* the snapshot of the last run; its bounds in 64 bits, since it can stay the last for longer than 32 can compare */
	uint64		xmin;
	uint64		xmax;
	int			nxip;
	TransactionId *xip;
	List	   *txids;			/* the xids of commits that reached it since the last delivery */
	List	   *late;			/* commits its last run showed that decoding reached only after it, to name in a delivery of their own (name_late) */
	List	   *members;		/* its subscriptions */
	/* the parameters' types its last fresh parse inferred, and the kept plan it runs while they hold */
	int			nptypes;
	Oid		   *ptypes;
	struct KeptPlan *kept;
	uint64		last_batch;		/* the batch whose turn it last took */
	uint64		listed;			/* the batch whose list it was on */
	uint64		weighed;		/* the batch that weighed its turn: enlisted it for its family's probe or run, or took it in after its catch-up (run_batch) */
	bool		recheck;		/* a role changed: its subscribers are checked again before it runs */
	char	   *coarse;			/* the tables its last run read whole, by name; NULL for none */
	List	   *depends;		/* the relations its last run's plans depended on (LiveResult's), for the ring's DDL (ring_ddl_reach) */
	bool		depends_complete;
	bool		depends_held;
	bool		calls_bodies;
	struct DeltaQuery *delta;	/* what the delta path holds of it: NULL off the path */
	MemoryContext hybrid_cxt;	/* reset per run to hold Gear 2 hybrid qpqual filter without leaks */
	KyberHybridFilter *hybrid_filter;	/* its last run's, one for each table a scan read by terms (ring_capture_filters) */
	uint64		watch_after_xid;	/* next full xid right after WatchLocks + bloom were installed */
	uint64		watch_settle_xid;	/* upper bound of in-flight xids that may have written pre-install */
	bool		in_settle;
	dlist_node	settle_node;
	bool		in_ring_coarse;	/* its last run's WatchLocks found no room: every change to a table it read reaches it (ring_coarse_hits) */
	dlist_node	ring_coarse_node;
	Oid		   *watched_rels;		/* Gear 2 relations watched by SSI WatchLocks */
	int			nwatched_rels;
	int			ring_watch_count;	/* the WatchLocks its last run installed (ring_keep_watches) */
	int			ring_appended;	/* those its probes installed since (ring_probe_watches) */
	uint64		ring_complete_xid;	/* the first full xid whose ring frame holds every row it writes of the tables its last run depended on (ring_keep_watches); 0 for none */
	Oid		   *ring_pending_rels;	/* the tables ring_pending_watch lists it under while a run is owed it, NULL for none */
	int			nring_pending_rels;
	int			short_by;		/* the most rows a change left its full window short of, which only a run filled: its runs read past the window, and keep a reserve (kyber_delta_reserve_stmt); 0 until then */
	bool		reserve_over;	/* a reserve took the worker past its budget: its runs read no further than their window */
} LiveQuery;

/* The most tables a query's probes may have read since its last run that the ring holds no keys of (DeltaQuery.ring_probed): past them, its turn is a run's. */
#define RING_PROBED_MAX 16

/*
 * What a query on the delta path holds beyond any other, out of its own memory so that a query off
 * the path pays nothing for it, and one on it pays for no block of its own.
 */
typedef struct DeltaQuery
{
	struct LiveQuery *query;
	bool		rerun;			/* something reached it that only a run can answer */
	List	   *changes;		/* the KyberChanges on the driving table that reached it and are not applied yet */
	List	   *sec_changes[KYBER_DELTA_MAX_SEC];	/* pending KyberChanges on each secondary joined table */
	dlist_head	ring_keys;		/* Gear 2: RingKeyEntry nodes owned by this query */
	dlist_head	ring_rels;		/* Gear 2: RingRelRef nodes owned by this query */
	struct DeltaPlan *ring_plan;	/* Gear 2: the kept plan its ring_keys were built from, which then follow its turns' rows; NULL while it has none */
	Oid			ring_probed[RING_PROBED_MAX];	/* Gear 2: tables beside its driving tables that its probes read since its last run (ring_delta_note_probed) */
	int			nring_probed;
	uint64		ring_probe_after;	/* Gear 2: the next full xid once its last turn's probes held WatchLocks on what they read (ring_probe_watches), until its outcome settles them (ring_probe_settle); 0 for none */
	int			nring_noted;	/* Gear 2: its ring_keys a change named since its last run (ring_delta_note_key) */
	int64		nring_keys;		/* Gear 2: its entries in ring_delta_keys, which the budget charges it for (ring_key_bytes) */
	struct DeltaOutcome *outcome;	/* the result with the commits this batch's snapshot shows applied */
	float8		change_cost;	/* what probing one key has cost it, in microseconds of the worker's CPU, at its least of late: for a plan that keeps its groups' states, what reading a group again has */
	float8		move_cost;		/* what one change has cost a turn that moved kept states and read no group, likewise */
	float8		whole_cost;		/* what reading every group's states at once has cost it (a whole fold), in microseconds */
	float8		forgone;		/* what its runs have cost over the moves they stood in for, its groups not being held: once it is a whole fold's cost, one is due */
	bool		whole_due;		/* its next turn folds every group at once */
	bool		keeps;			/* its last turn kept its groups' states: its plan keeps them and its probes are not captured */
	uint64		moved_at;		/* the snapshot (snapshot_number) a turn moved its groups' states to and then left to a run, its rows not merging; zero for none */
	bool		whole_over;		/* such a fold met more groups than may be held, or a key it could not make: none is tried again */
	float8		run_cost;		/* what its last run cost, likewise */
	int			probe_overran_ms;	/* on the commit ring, the bound a probe of it ran past (probe_cap_ms): its changes run until ten of its runs take longer */
	bool		run_cold;		/* that run planned, which the next will not: it is the first */
	float8		run_least;		/* what its cheapest run on the path has cost, likewise: noise only adds to a run's CPU time, so this is what the rest rule weighs (weigh_whole_turn) */
	bool		run_least_cold; /* that run planned */
	bool		measure;		/* its next turn runs, to give the rest rule a run that did not plan (weigh_whole_turn) */
	int			cost_runs;		/* the turns in a row its probes' cost sent to runs */
	int			cost_probes;	/* the probes change_cost has taken in */
	bool		weighed;		/* the rule has counted the turn it waits for, which has not come yet */
	/* Holding the built result against a real one, every so often */
	bool		check;			/* its next turn checks */
	bool		scrub_turn;		/* that check is the scrub's, before its time */
	bool		scrub_found;	/* the checks that differ since it last agreed began with the scrub's */
	bool		check_queued;	/* on the queue of checks to come: it took a change since its last */
	dlist_node	check_node;
	TimestampTz check_due;
	bool		in_rounds;		/* on the scrub's rounds: it has taken a change on the path */
	dlist_node	rounds_node;
	TimestampTz checked;		/* when it was last checked */
	bool		suspect;		/* its last check differed: is a commit it had not decoded yet the reason? */
	bool		suspect_hit;	/* a commit reached it since, from before the check's position */
	XLogRecPtr	suspect_lsn;	/* the check's position, past every commit its snapshot showed */
	int			check_retries;	/* checks in a row that a commit could explain */
	bool		owed;			/* on the list of checks owed (owed_checks): due, waiting for a pass with nothing else to do */
	dlist_node	owed_node;
	TimestampTz check_since;	/* when the check owed, or under way, came due: what it may still give way to commits for is measured from here */
	uint64		check_from;		/* a check stopped before its run could say what met it: the invalidations counted as it began, which its next check judges from; 0 for none */
	int			check_job;		/* a helper checks it: the job's number, from 1; 0 for none */
	bool		check_waits;	/* owed, and every helper that may check is busy: it waits for one to be done */
	bool		check_here;		/* its next check is the worker's own: a helper's found a difference, or ended before it could say */
	bool		scrub_had_check;	/* the scrub took it off the queue of checks to come, to which a scrub that gives way returns it */
	RowHash    *others;			/* what its read set holds beside its driving table, as read at once by a run or a probe */
	int			nothers;
	int			maxothers;
	int			extended;		/* the bytes probes added to its read set since its last run (extend_room) */
	uint64		drop_gen;		/* bumped when kyber_decoder_drop_key removes a driving key, so secondary-probe captures re-extend if a key returns */
	KyberGroups *groups;		/* an aggregate statement's: the aggregates kept for its groups (maintain.c); NULL until a change needs them */
#ifdef KYBER_PROBATION
	bool		keep_groups;	/* the run under way is a probation's, at the snapshot those were moved to: they outlast it if it agrees */
#endif
	KyberMembers *members;		/* which group each of its rows is in, where the log does not say an old row's (maintain.c); NULL for none held */
	bool		want_members;	/* a change of its met an old row whose group nothing said: its next run is followed by the statement that makes them */
	bool		seed_due;		/* that run was in this batch */
	uint64		seed_snapshot;	/* the snapshot that run registered at (snapshot_number): on a standby, the seeding reads at it or not at all */
	bool		members_full;	/* they passed kyber.delta_members, or met a row they could not hold: no more are made */
	int			seed_failures;	/* times the statement that makes them failed */
	DeltaPlan  *members_plan;	/* the classification they were made under */
	uint64		members_gen;	/* and what tells it from another that took its place in memory */
	List	   *answered;		/* the changes a run under way answers for, held until it registers so that the members can follow them */
	bool		lost;			/* a commit reached it since its last run with no change held for it, so its members can no longer follow */
	/*
	 * Per secondary, a sublink table's map: each of its rows' values on the sublink's equalities, where the log does not say an old row's (sublink_keys_for); NULL for none held. Made as the members are, at a run's snapshot, of every row, and following every change to the table the decoder hands this query. A row whose old version the result depended on is one the read set holds by key, or a change to it would not have reached the query: every change to it since its key was there was handed over, so its values here are its own. A row the read set does not hold may be stale here, which costs a probe of keys no row has, and none the result needs.
	 */
	KyberMembers *corr[KYBER_DELTA_MAX_SEC];
	bool		corr_on[KYBER_DELTA_MAX_SEC];	/* the last run registered that table as this secondary's, so the decoder hands its changes over */
	List	   *corr_answered[KYBER_DELTA_MAX_SEC];	/* as `answered`, of that table */
	bool		want_corr;		/* a change met a row whose old values no map said: its next run is followed by the statements that make them */
	bool		corr_full;		/* they passed kyber.delta_members, or met a row they could not hold: no more are made */
	DeltaPlan  *corr_plan;		/* the classification they were made under */
	uint64		corr_gen;
	DeltaPlan  *eager_plan;		/* the classification its maps were weighed under before any change needed one (eager_due) */
	uint64		eager_gen;
	uint8		eager_skip;		/* those weighed too dear to make so: bit 0 its members, bit s + 1 secondary s's map; a change that needs one clears its kind's */
} DeltaQuery;

/*
 * A plan kept across reruns (SPI_keepplan), shared by every query with the same statement, role,
 * settings and parameter types: the queries a thousand subscribers watch with a thousand parameters
 * hold one plan, which the plan cache keeps valid as tables change. A placeholder setting (one no module defines, as `request.jwt.claims` or `app.user`) counts by its name alone, so a thousand identities hold one plan too: Postgres itself reads no such setting, and a function that does runs after planning, unless it is folded into the plan (statement_folds). The delta path's expressions call only built-in immutable functions, so that it reads no such setting either.
 */
typedef struct KeptPlan
{
	char	   *key;
	int			keylen;
	uint64		hash;
	int			statement_len;	/* how much of the key names its statement, role and settings, before the types */
	uint64		statement_hash;	/* that part's hash, for a query that has run nothing yet (adopt_kept) */
	int			nptypes;		/* the parameters' types its key ends with */
	Oid		   *ptypes;
	SPIPlanPtr	plan;			/* NULL until a run makes it */
	SPIPlanPtr	wide;			/* the same, planned as a client's would be, in parallel where that pays: NULL until a run alone asks (prepare_wide_plan) */
	uint64		verified;		/* the invalidations counted when a fresh parse last inferred its types; 0 for never */
	int			plan_mode;		/* plan_cache_mode under its settings, as of then: the worker's session has no role's */
	int			refs;
	int			nrelations;
	Oid		   *relations;		/* the tables a fresh parse's plan depended on, for rerun_blocked */
	DeltaPlan  *delta;			/* what its plan says of the delta path; NULL for a statement that stays on reruns */
	uint64		refused;		/* the invalidations counted as the run began whose classification of `plan` refused it the path, which holds until one since can change that (refusal_holds); 0 for none */
	List	   *delta_batch;	/* the queries on it this batch can apply changes to, not yet computed */
	bool		any_identity;	/* its key leaves out the values of placeholder settings */
	bool		folds;			/* its statement reaches a function the planner may fold into the plan (statement_folds), as of its last fresh parse */
	uint64		runs_alone;		/* the invalidations counted when its plan was found to need a run per query; 0 for never */
	uint64		family_batch;	/* the batch `family` was made for */
	List	   *family;			/* that batch's queries on this plan, in the order they run */
	/* Resting off the delta path while its commits change whole results (weigh_whole_turn) */
	int			whole_turns;	/* its queries' turns in a row on the path whose commits changed every row they held, where a run cost little more than probing them */
	bool		resting;		/* off the path for now: its queries run, and their runs seed nothing */
	int			partial_runs;	/* resting, its runs in a row whose commits left a row of the result as it was */
	double		run_ms;			/* how long the last run of any of its queries took; 0 before one */
	TimestampTz rest_since;		/* when it went to rest */
	/* What its statement calls, as of its last fresh parse (kyber_query_calls): a function's message reaches its queries only where it is for one of these, or for a function of one of their names (functions_reach). Not known, every such message does. */
	bool		calls_known;
	int			ncalls;
	Oid		   *calls;
	bool		reached;		/* the last messages on functions reached it */
} KeptPlan;

/* The kept plans whose keys share a hash. */
typedef struct PlanBucket
{
	uint64		hash;
	List	   *plans;
} PlanBucket;

/* A subscription: one client's channel on a query. */
/* In this order it is 64 bytes, which the allocator gives it exactly; one more would take a chunk of 128, for every subscription. */
typedef struct Sub
{
	int64		id;
	int64		channel;
	uint64		lease;			/* the channel's lease it joined under: under another, it is gone */
	LiveQuery	   *query;
	int64		delivered;		/* the bodies written to it: the next is number delivered + 1 */
	TimestampTz warned[2];		/* when it was last warned of each kind (WarningKind) */
	Oid			owner;			/* the role that subscribed, which reads its results */
	bool		fresh;			/* has no result yet: the next run sends it the whole one */
} Sub;

StaticAssertDecl(sizeof(Sub) <= 64, "a subscription fits the allocator's chunk of 64 bytes");

typedef struct SubEntry
{
	int64		id;
	Sub		   *sub;
} SubEntry;

typedef struct QueryEntry
{
	int64		id;
	LiveQuery	   *query;
} QueryEntry;

/*
 * A statement's text, held once however many queries run it: ten thousand queries on one long statement, each with its own parameters, would otherwise each hold it. A query's key names it by a hash that means the same to the next worker, which refuses a query by its key's hash, and a query is found by its statement and its key, so that no two statements whose hashes collide can be taken for one.
 */
typedef struct Statement
{
	uint64		hash;
	int			refs;
	TimestampTz logged[2];		/* when the server's log was last told of each kind (WarningKind) */
	char		text[FLEXIBLE_ARRAY_MEMBER];
} Statement;

/* The statements whose text shares a hash. */
typedef struct StatementEntry
{
	uint64		hash;
	List	   *statements;
} StatementEntry;

static HTAB *statements = NULL;

/* The queries whose keys share a hash. */
typedef struct KeyEntry
{
	uint64		hash;
	List	   *queries;
} KeyEntry;

static MemoryContext worker_cxt = NULL;
static HTAB *subs = NULL;
static HTAB *queries = NULL;
static HTAB *keys = NULL;
/*
 * The dirty queries, oldest first: a pass reads this rather than every query, so its cost follows
 * the queries a pass has to run, not the number held.
 */
static dlist_head dirty_queue = DLIST_STATIC_INIT(dirty_queue);
static uint64 dirty_queued = 0;
static void prove_commit(uint64 x);
#if HAVE_KYBER_CORE
static bool commit_proven(uint64 x);
#endif

#if HAVE_KYBER_CORE
/* Between batch_begin and batch_end: decoding in a batch (its catch-up) finds commits its snapshot may not show, which ring_seen keeps for the settle after a run (settle_hit). */
static bool batch_open = false;
static dlist_head settle_list = DLIST_STATIC_INIT(settle_list);
/* The queries whose last run's WatchLocks found no room in shared memory (ring_keep_watches), and when that was last logged. */
static dlist_head ring_coarse_queries = DLIST_STATIC_INIT(ring_coarse_queries);
static uint64 watch_fallbacks = 0;
static TimestampTz watch_fallback_logged = 0;
/*
 * The transactions whose ring frames this worker read since the batch's snapshot was taken (batch_begin). A
 * transaction that snapshot showed in progress publishes its frame after it left the proc array, so after the
 * snapshot: one not among these is still to be read.
 */
static HTAB *ring_seen = NULL;

/*
 * A frame read in the batch, and the tables it wrote: past RING_SEEN_RELS, or for a frame whose rows say less than its
 * commit did, every one. Another database's frame, which only its DDL brings here, wrote none of them: what it changed
 * of the catalogs every database shares reaches the queries by its invalidation messages, as on logical decoding.
 */
#define RING_SEEN_RELS 8
typedef struct RingSeen
{
	TransactionId xid;
	XLogRecPtr	lsn;			/* its commit's position */
	bool		elsewhere;		/* another database's */
	int			nrels;			/* -1 for every table */
	Oid			rels[RING_SEEN_RELS];
} RingSeen;

static void
ring_seen_note(const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, XLogRecPtr lsn)
{
	RingSeen   *seen;
	bool		found;
	const char *cp = changes_ptr;

	if (ring_seen == NULL)
	{
		HASHCTL		ctl;

		ctl.keysize = sizeof(TransactionId);
		ctl.entrysize = sizeof(RingSeen);
		ctl.hcxt = worker_cxt;
		ring_seen = hash_create("kyber ring frames read", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	seen = hash_search(ring_seen, &hdr->xid, HASH_ENTER, &found);
	if (!found)
		seen->nrels = 0;
	seen->lsn = lsn;
	seen->elsewhere = hdr->dboid != MyDatabaseId;
	if (seen->elsewhere)
		return;
	if (hdr->flags & (KYBER_TXN_FLAG_DDL | KYBER_TXN_FLAG_OVERFLOW))
		seen->nrels = -1;
	for (uint32 i = 0; i < hdr->nchanges && seen->nrels >= 0; i++)
	{
		KyberRingChangeHeader ch;
		int			k;

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
		{
			seen->nrels = -1;
			break;
		}
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader)) + MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len);
		for (k = 0; k < seen->nrels && seen->rels[k] != ch.relid; k++)
			;
		if (k < seen->nrels)
			continue;
		if (seen->nrels == RING_SEEN_RELS)
			seen->nrels = -1;
		else
			seen->rels[seen->nrels++] = ch.relid;
	}
}

static RingSeen *
ring_seen_find(TransactionId xid)
{
	return ring_seen != NULL ? hash_search(ring_seen, &xid, HASH_FIND, NULL) : NULL;
}

/* Whether a frame read in the batch wrote a table q's last run read. */
static bool
ring_seen_touches(const RingSeen *seen, const LiveQuery *q)
{
	if (seen->nrels < 0)
		return true;
	for (int i = 0; i < seen->nrels; i++)
		for (int k = 0; k < q->nwatched_rels; k++)
			if (seen->rels[i] == q->watched_rels[k])
				return true;
	return false;
}

static void
add_settle(LiveQuery *q, uint64 until_xid)
{
	q->watch_settle_xid = until_xid;
	if (!q->in_settle)
	{
		dlist_push_tail(&settle_list, &q->settle_node);
		q->in_settle = true;
	}
}

static void
clear_settle(LiveQuery *q)
{
	if (q->in_settle)
	{
		dlist_delete(&q->settle_node);
		q->in_settle = false;
	}
	q->watch_settle_xid = 0;
}
#endif
static LogicalDecodingContext *dctx = NULL;
static bool using_core_ring = false;
#if HAVE_KYBER_CORE
static uint64 ring_cursor = 0;
static char *ring_buf = NULL;
static Size ring_held = 0;		/* bytes at the start of ring_buf already read from the ring, from a frame whose commit is not flushed yet */
static XLogRecPtr ring_held_lsn = InvalidXLogRecPtr;	/* that commit's end */
/* The oldest full xid a proof may yet name with no frame of its own (ring_unframed), from the ring's start. */
static uint64 unframed_from = 0;
/* Of the KYBER_PROOF_BITS xids from there, by bit, those the commit log said committed: no later pass asks it again. */
static uint64 unframed_committed = 0;
/* A commit the last pass found in the commit log, still on its way to the ring: nothing wakes the worker when it gets there. */
static bool unframed_waiting = false;
static MemoryContext ring_buf_cxt = NULL;	/* the buffer's own, so the budget leaves it out as it leaves out decoding (budget_walk) */
static MemoryContext ring_filter_cxt = NULL;
static LiveQuery *get_query(int64 id);

/* Whether a ring row passes a query's hybrid filter, its evaluation's memory let go after. */
static bool
hybrid_filter_matches(const KyberHybridFilter *f, HeapTuple tuple)
{
	MemoryContext old;
	bool		matched;

	if (ring_filter_cxt == NULL)
		ring_filter_cxt = AllocSetContextCreate(worker_cxt, "kyber ring filter", ALLOCSET_SMALL_SIZES);
	old = MemoryContextSwitchTo(ring_filter_cxt);
	matched = kyber_hybrid_filter_matches_tuple(f, tuple);
	MemoryContextSwitchTo(old);
	MemoryContextReset(ring_filter_cxt);
	return matched;
}

/*
 * Whether q's scan could have read a version of a row its filter refuses, the old or the new: one passes its btree
 * index condition (kyber_hybrid_filter_index_matches). A row neither version of which does was never read, and its
 * next version comes into the scan's range only with a new index entry there, which the scan's WatchLocks on the
 * index's leaf pages meet: its key need not be noted.
 */
static bool
hybrid_filter_read(const KyberHybridFilter *f, HeapTuple oldp, HeapTuple newp)
{
	MemoryContext old;
	bool		read;

	if (ring_filter_cxt == NULL)
		ring_filter_cxt = AllocSetContextCreate(worker_cxt, "kyber ring filter", ALLOCSET_SMALL_SIZES);
	old = MemoryContextSwitchTo(ring_filter_cxt);
	read = (oldp != NULL && kyber_hybrid_filter_index_matches(f, oldp)) || (newp != NULL && kyber_hybrid_filter_index_matches(f, newp));
	MemoryContextSwitchTo(old);
	MemoryContextReset(ring_filter_cxt);
	return read;
}

static bool ring_delta_probed(LiveQuery *q, Oid relid);
static MemoryContext ring_dispatch_cxt;
static uint64 ring_commits;

/*
 * The frame under dispatch, its changes to a table by the hash of one column's value in their rows, old and new, for
 * the filters whose equality term on their scan's index condition names the column (ring_filter_candidates): a frame
 * that reaches many queries is weighed once for each of them, and each weighs only the changes whose value hashes as
 * its term's does, not all of them. Made once a frame, when first asked, in ring_dispatch_cxt.
 */
typedef struct RingValuesKey
{
	Oid			relid;
	AttrNumber	att;
	Oid			hashfn;
	Oid			coll;
} RingValuesKey;

typedef struct RingCandidates
{
	uint32		hash;
	int			n;
	int			room;
	uint32	   *changes;		/* ascending; a change's old and new rows can both be here */
} RingCandidates;

typedef struct RingValues
{
	RingValuesKey key;
	bool		usable;			/* every row of the table in the frame had its value hashed */
	HTAB	   *byhash;
} RingValues;

static HTAB *ring_values = NULL;
static uint64 ring_values_frame = 0;
static const RingCandidates ring_no_candidates = {0, 0, 0, NULL};

static void
ring_values_build(RingValues *rv, const KyberHybridFilter *f, const KyberQualTerm *t, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end)
{
	HASHCTL		ctl;
	const char *cp = changes_ptr;
	Form_pg_attribute attr;

	rv->usable = false;
	memset(&ctl, 0, sizeof(ctl));
	ctl.keysize = sizeof(uint32);
	ctl.entrysize = sizeof(RingCandidates);
	ctl.hcxt = ring_dispatch_cxt;
	rv->byhash = hash_create("kyber ring frame values", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	if (t->att <= 0 || t->att > f->tupdesc->natts)
		return;
	attr = TupleDescAttr(f->tupdesc, t->att - 1);
	if (attr->attisdropped || attr->atttypid != t->coltype)
		return;
	for (uint32 i = 0; i < hdr->nchanges; i++)
	{
		KyberRingChangeHeader ch;
		const char *ptrs[2];
		uint32		lens[2];

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
			return;
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader));
		ptrs[0] = cp;
		lens[0] = ch.old_len;
		if (cp + MAXALIGN(ch.old_len) > txn_end)
			return;
		cp += MAXALIGN(ch.old_len);
		ptrs[1] = cp;
		lens[1] = ch.new_len;
		if (cp + MAXALIGN(ch.new_len) > txn_end)
			return;
		cp += MAXALIGN(ch.new_len);
		if (ch.relid != f->relid && ch.relnumber != f->relnumber)
			continue;
		/* A change whose rows say less than it did is weighed whole, by every filter. */
		if (ch.op == KYBER_OP_COARSE ||
			(ch.op == KYBER_OP_INSERT && ch.new_len < SizeofHeapTupleHeader) ||
			(ch.op == KYBER_OP_DELETE && ch.old_len < SizeofHeapTupleHeader) ||
			(ch.op == KYBER_OP_UPDATE && (ch.old_len < SizeofHeapTupleHeader || ch.new_len < SizeofHeapTupleHeader)))
			return;
		for (int k = 0; k < 2; k++)
		{
			HeapTupleData ht;
			bool		isnull;
			Datum		d;
			uint32		h;
			bool		found;
			RingCandidates *c;

			if (lens[k] < SizeofHeapTupleHeader)
				continue;
			memset(&ht, 0, sizeof(ht));
			ht.t_len = lens[k];
			ht.t_data = (HeapTupleHeader) ptrs[k];
			d = heap_getattr(&ht, t->att, f->tupdesc, &isnull);
			/* No null equals the term's value. */
			if (isnull)
				continue;
			/* Never fetched outside a transaction. */
			if (attr->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(d)))
				return;
			h = DatumGetUInt32(FunctionCall1Coll((FmgrInfo *) &t->hashinfo, t->coll, d));
			c = hash_search(rv->byhash, &h, HASH_ENTER, &found);
			if (!found)
			{
				c->n = 0;
				c->room = 4;
				c->changes = MemoryContextAlloc(ring_dispatch_cxt, sizeof(uint32) * c->room);
			}
			else if (c->n > 0 && c->changes[c->n - 1] == i)
				continue;
			else if (c->n == c->room)
			{
				c->room *= 2;
				c->changes = repalloc(c->changes, sizeof(uint32) * c->room);
			}
			c->changes[c->n++] = i;
		}
	}
	rv->usable = true;
}

/*
 * The changes of the frame under dispatch to f's table that can pass f, in ascending order: those whose row, old or
 * new, hashes as f's first equality term on its scan's index condition does. Any other passes neither version of that
 * term, so the scan never read it, and it is in no result before or after. NULL where f has no such term, or the frame
 * has a row of the table its value could not be hashed from: every change is f's to weigh.
 */
static const RingCandidates *
ring_filter_candidates(KyberHybridFilter *f, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end)
{
	const KyberQualTerm *t = NULL;
	RingValuesKey key;
	RingValues *rv;
	RingCandidates *c;
	bool		found;
	MemoryContext old;

	if (f->cand_frame == ring_commits)
		return f->cands;
	f->cand_frame = ring_commits;
	f->cands = NULL;
	if (f->empty_always)
		return NULL;
	for (int i = 0; i < f->nterms && t == NULL; i++)
		if (f->terms[i].kind == 'v' && f->terms[i].indexed && f->terms[i].hashed)
			t = &f->terms[i];
	if (t == NULL)
		return NULL;
	if (ring_dispatch_cxt == NULL)
		ring_dispatch_cxt = AllocSetContextCreate(worker_cxt, "kyber ring dispatch", ALLOCSET_SMALL_SIZES);
	if (ring_values_frame != ring_commits)
	{
		ring_values = NULL;
		ring_values_frame = ring_commits;
	}
	old = MemoryContextSwitchTo(ring_dispatch_cxt);
	if (ring_values == NULL)
	{
		HASHCTL		ctl;

		memset(&ctl, 0, sizeof(ctl));
		ctl.keysize = sizeof(RingValuesKey);
		ctl.entrysize = sizeof(RingValues);
		ctl.hcxt = ring_dispatch_cxt;
		ring_values = hash_create("kyber ring frame columns", 8, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	memset(&key, 0, sizeof(key));
	key.relid = f->relid;
	key.att = t->att;
	key.hashfn = t->hashcol;
	key.coll = t->coll;
	rv = hash_search(ring_values, &key, HASH_ENTER, &found);
	if (!found)
	{
		volatile bool ok = true;

		PG_TRY();
		{
			ring_values_build(rv, f, t, hdr, changes_ptr, txn_end);
		}
		PG_CATCH();
		{
			FlushErrorState();
			ok = false;
		}
		PG_END_TRY();
		if (!ok)
			rv->usable = false;
	}
	MemoryContextSwitchTo(old);
	if (!rv->usable)
		return NULL;
	c = hash_search(rv->byhash, &t->valhash, HASH_FIND, NULL);
	f->cands = c != NULL ? c : &ring_no_candidates;
	return f->cands;
}

/* Whether change `i` is among `c`. */
static bool
ring_candidate(const RingCandidates *c, uint32 i)
{
	int			lo = 0;
	int			hi = c->n - 1;

	while (lo <= hi)
	{
		int			mid = (lo + hi) / 2;

		if (c->changes[mid] == i)
			return true;
		if (c->changes[mid] < i)
			lo = mid + 1;
		else
			hi = mid - 1;
	}
	return false;
}

/* q's filter for a table, by its oid or its file; NULL for none. */
static KyberHybridFilter *
ring_filter_for(LiveQuery *q, Oid relid, uint32 relnumber)
{
	for (KyberHybridFilter *f = q->hybrid_filter; f != NULL; f = f->next)
		if (f->relid == relid || f->relnumber == relnumber)
			return f;
	return NULL;
}

/* Whether q's last run read a table, by its WatchLocks, or a probe of it has since; any, where its run's are not known. */
static bool
ring_reads_rel(LiveQuery *q, Oid relid)
{
	if (q->watched_rels == NULL)
		return true;
	for (int i = 0; i < q->nwatched_rels; i++)
		if (q->watched_rels[i] == relid)
			return true;
	return q->delta != NULL && ring_delta_probed(q, relid);
}

/*
 * Whether a frame has a change q's filters do not refuse: a row of a table a filter weighs, either version of which
 * passes it, or any change to a table q read that none weighs. A frame that `reached` q, by a WatchLock or a table q
 * read, and has no change to a table q read reached it by what this cannot tell, and does. One the settle step weighs
 * reached it by nothing but its commit's place, and carries every row it wrote of q's tables: with no such change, it
 * wrote nothing q read.
 */
static bool
core_ring_frame_matches(LiveQuery *q, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, bool reached)
{
	const char *p = changes_ptr;
	uint32		i;
	bool		matched = false;
	bool		saw_read = false;
	MemoryContext old;

	if (q == NULL || q->dead || (reached && q->hybrid_filter == NULL))
		return true;
	if ((hdr->flags & (KYBER_TXN_FLAG_DDL | KYBER_TXN_FLAG_OVERFLOW)) || hdr->nchanges == 0)
		return true;

	if (ring_filter_cxt == NULL)
		ring_filter_cxt = AllocSetContextCreate(worker_cxt, "kyber ring filter", ALLOCSET_SMALL_SIZES);
	else
		MemoryContextReset(ring_filter_cxt);

	old = MemoryContextSwitchTo(ring_filter_cxt);
	for (i = 0; i < hdr->nchanges; i++)
	{
		KyberRingChangeHeader ch;
		const char *old_ptr;
		const char *new_ptr;
		KyberHybridFilter *f;
		const RingCandidates *cands;

		if (p + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
		{
			matched = true;
			break;
		}
		memcpy(&ch, p, sizeof(ch));
		p += MAXALIGN(sizeof(KyberRingChangeHeader));
		if (p + MAXALIGN(ch.old_len) > txn_end)
		{
			matched = true;
			break;
		}
		old_ptr = p;
		p += MAXALIGN(ch.old_len);
		if (p + MAXALIGN(ch.new_len) > txn_end)
		{
			matched = true;
			break;
		}
		new_ptr = p;
		p += MAXALIGN(ch.new_len);

		f = ring_filter_for(q, ch.relid, ch.relnumber);
		if (f == NULL)
		{
			if (ring_reads_rel(q, ch.relid))
			{
				matched = true;
				break;
			}
			continue;
		}
		saw_read = true;
		if (ch.op == KYBER_OP_COARSE)
		{
			matched = true;
			break;
		}
		cands = ring_filter_candidates(f, hdr, changes_ptr, txn_end);
		if (cands != NULL && !ring_candidate(cands, i))
			continue;
		if ((ch.op == KYBER_OP_INSERT && ch.new_len < SizeofHeapTupleHeader) ||
			(ch.op == KYBER_OP_DELETE && ch.old_len < SizeofHeapTupleHeader) ||
			(ch.op == KYBER_OP_UPDATE && (ch.old_len < SizeofHeapTupleHeader || ch.new_len < SizeofHeapTupleHeader)))
		{
			matched = true;
			break;
		}
		if (ch.old_len >= SizeofHeapTupleHeader)
		{
			HeapTupleData ht;

			memset(&ht, 0, sizeof(ht));
			ht.t_len = ch.old_len;
			ht.t_data = (HeapTupleHeader) old_ptr;
			if (kyber_hybrid_filter_matches_tuple(f, &ht))
			{
				matched = true;
				break;
			}
		}
		if (ch.new_len >= SizeofHeapTupleHeader)
		{
			HeapTupleData ht;

			memset(&ht, 0, sizeof(ht));
			ht.t_len = ch.new_len;
			ht.t_data = (HeapTupleHeader) new_ptr;
			if (kyber_hybrid_filter_matches_tuple(f, &ht))
			{
				matched = true;
				break;
			}
		}
	}
	MemoryContextSwitchTo(old);
	MemoryContextReset(ring_filter_cxt);
	return matched || (reached && !saw_read);
}

static bool
core_ring_hit_matches(int64 qid, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end)
{
	return core_ring_frame_matches(get_query(qid), hdr, changes_ptr, txn_end, true);
}
#endif
static MemoryContext delta_cxt = NULL;
static bool in_delta_check = false;

/*
 * A check gives way to a commit that arrives while it runs (check_should_yield). Every CHECK_LOOK_ROWS rows its receiver looks, and stops if one has; preloaded, on a primary from Postgres 15, a timeout looks every CHECK_LOOK_MS besides and cancels the check, which a plan that reads much before its first row (a bitmap, a sort, a hash) needs. A check changes nothing and sends nothing, so stopping costs what it read, and it comes again (check_gave_way): owed, as when it came due, until a pass has nothing else to do or it has waited its time (check_wait_ms), when it runs whole.
 */
#define CHECK_LOOK_ROWS 256
#define CHECK_LOOK_MS 1
#define CHECK_YIELD_MIN_MS 1000
static volatile bool check_may_yield = false;
static bool check_stopped = false;	/* its receiver stopped the run */
static volatile bool check_cancelled = false;	/* the timeout cancelled it */
static TimeoutId check_look_timeout = MAX_TIMEOUTS;
static uint32 check_rows = 0;
static uint64 commits_before_decoding = 0;	/* my_db->commits as the pass began to decode */
static dlist_head owed_checks = DLIST_STATIC_INIT(owed_checks);
#if HAVE_KYBER_CORE
static MemoryContext ring_dispatch_cxt = NULL;

/*
 * The changes one ring frame hands its queries, each made once for all the queries that read its row through one
 * tuple descriptor (a statement's), as logical decoding hands every query the one change it decoded: a family probe
 * tells its members' changes apart by pointer (probe_family). Each holds a reference until the frame is done
 * (ring_changes_release).
 */
typedef struct RingChangeKey
{
	uint32		i;				/* its place in the frame */
	TupleDesc	desc;
} RingChangeKey;

typedef struct RingChangeEntry
{
	RingChangeKey key;
	KyberChange *kc;
} RingChangeEntry;

static HTAB *ring_changes = NULL;

typedef struct RingQidSet
{
	int64	   *ids;
	int			n;
	int			cap;
} RingQidSet;

static bool
ring_qid_contains(const RingQidSet *s, int64 id)
{
	int			i;

	for (i = 0; i < s->n; i++)
		if (s->ids[i] == id)
			return true;
	return false;
}

static void
ring_qid_add(RingQidSet *s, int64 id, MemoryContext cxt)
{
	if (ring_qid_contains(s, id))
		return;
	if (s->n >= s->cap)
	{
		MemoryContext old = MemoryContextSwitchTo(cxt);

		s->cap = s->cap ? s->cap * 2 : 16;
		s->ids = s->ids ? repalloc(s->ids, sizeof(int64) * s->cap) : palloc(sizeof(int64) * s->cap);
		MemoryContextSwitchTo(old);
	}
	s->ids[s->n++] = id;
}
/*
 * Gear 2 delta key index: maps (relid, keyhash) -> each LiveQuery holding a row under that key (driving or secondary),
 * or whose driving table's row under it a change named since the query's last run (ring_delta_note_key). A row's next
 * version is on no WatchLock a run took unless that run read it: the index is what brings a change to a row the query
 * holds, or to one the delta path looked at since, a HOT update's above all, which touches no index. O(1) per ring
 * change, with no catalog read outside a transaction.
 */
typedef struct RingKeyKey
{
	Oid			relid;
	uint64		hash;
} RingKeyKey;

typedef struct RingKeyBucket
{
	RingKeyKey	key;
	dlist_head	entries;
} RingKeyBucket;

typedef struct RingKeyEntry
{
	RingKeyKey	bucket_key;
	LiveQuery  *q;
	int			rows;			/* the query's rows whose key on the relation hashes to it: it goes with the last of them */
	bool		noted;			/* a change named it since the query's last run: it stays, held or not, until a run's WatchLocks cover its row */
	dlist_node	bnode;			/* in RingKeyBucket.entries */
	dlist_node	qnode;			/* in DeltaQuery.ring_keys */
} RingKeyEntry;

typedef struct RingRelBucket
{
	Oid			relid;
	dlist_head	refs;
} RingRelBucket;

typedef struct RingRelRef
{
	Oid			relid;
	LiveQuery  *q;
	int			sec_idx;		/* -1 for driving, 0..nsec-1 for secondary, RING_SEC_PROBED for a table its probes read (ring_delta_note_probed) */
	dlist_node	rnode;			/* in RingRelBucket.refs */
	dlist_node	qnode;			/* in DeltaQuery.ring_rels */
} RingRelRef;

#define RING_SEC_PROBED (-2)
/* The keys a query's changes may name between its runs (ring_delta_note_key): past it, a change runs it. */
#define RING_NOTED_MAX 4096

static HTAB *ring_delta_keys = NULL;
static HTAB *ring_delta_rels = NULL;

/*
 * ring_delta_keys, its buckets and its entries, in a context of their own: a table never gives back a removed
 * bucket's room, nor a context a freed entry's, so ring_delta_settle makes them again once they are mostly room.
 * How many entries it holds, and the most it has held since.
 */
static MemoryContext ring_keys_cxt = NULL;
static int64 ring_nkeys = 0;
static int64 ring_nkeys_peak = 0;

/* What an entry of ring_delta_keys takes, with its bucket's element in the table: the room a query's keys hold. */
#define RING_KEY_BYTES (MAXALIGN(sizeof(RingKeyEntry)) + MAXALIGN(sizeof(HASHELEMENT)) + MAXALIGN(sizeof(RingKeyBucket)) + 2 * sizeof(void *))

static Size
ring_key_bytes(LiveQuery *q)
{
	return q->delta != NULL ? (Size) q->delta->nring_keys * RING_KEY_BYTES : 0;
}

static HTAB *
ring_keys_create(MemoryContext cxt, long nelem)
{
	HASHCTL		ctl;

	memset(&ctl, 0, sizeof(ctl));
	ctl.keysize = sizeof(RingKeyKey);
	ctl.entrysize = sizeof(RingKeyBucket);
	ctl.hcxt = cxt;
	return hash_create("kyber ring delta keys", nelem, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
}

static void
ring_delta_ensure(void)
{
	HASHCTL		ctl;

	if (ring_delta_keys != NULL)
		return;
	ring_keys_cxt = AllocSetContextCreate(delta_cxt, "kyber ring delta keys", ALLOCSET_DEFAULT_SIZES);
	ring_delta_keys = ring_keys_create(ring_keys_cxt, 1024);
	memset(&ctl, 0, sizeof(ctl));
	ctl.keysize = sizeof(Oid);
	ctl.entrysize = sizeof(RingRelBucket);
	ctl.hcxt = delta_cxt;
	ring_delta_rels = hash_create("kyber ring delta rels", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
}

static void
ring_delta_unindex(LiveQuery *q)
{
	DeltaQuery *d = q->delta;
	dlist_mutable_iter iter;

	if (d == NULL)
		return;
	d->ring_plan = NULL;
	dlist_foreach_modify(iter, &d->ring_keys)
	{
		RingKeyEntry *e = dlist_container(RingKeyEntry, qnode, iter.cur);
		RingKeyBucket *b;

		dlist_delete(&e->bnode);
		dlist_delete(&e->qnode);
		b = ring_delta_keys ? hash_search(ring_delta_keys, &e->bucket_key, HASH_FIND, NULL) : NULL;
		if (b && dlist_is_empty(&b->entries))
			hash_search(ring_delta_keys, &e->bucket_key, HASH_REMOVE, NULL);
		pfree(e);
		ring_nkeys--;
	}
	d->nring_noted = 0;
	d->nring_keys = 0;
	dlist_foreach_modify(iter, &d->ring_rels)
	{
		RingRelRef *r = dlist_container(RingRelRef, qnode, iter.cur);
		RingRelBucket *b;

		dlist_delete(&r->rnode);
		dlist_delete(&r->qnode);
		b = ring_delta_rels ? hash_search(ring_delta_rels, &r->relid, HASH_FIND, NULL) : NULL;
		if (b && dlist_is_empty(&b->refs))
			hash_search(ring_delta_rels, &r->relid, HASH_REMOVE, NULL);
		pfree(r);
	}
}

static void
ring_delta_add_rel(LiveQuery *q, Oid relid, int sec_idx)
{
	RingRelBucket *b;
	RingRelRef *r;
	bool		found;

	b = hash_search(ring_delta_rels, &relid, HASH_ENTER, &found);
	if (!found)
		dlist_init(&b->refs);
	r = MemoryContextAlloc(delta_cxt, sizeof(RingRelRef));
	r->relid = relid;
	r->q = q;
	r->sec_idx = sec_idx;
	dlist_push_head(&b->refs, &r->rnode);
	dlist_push_head(&q->delta->ring_rels, &r->qnode);
}

static uint64 ring_watch_rel(Oid relid);

/* Whether q's probes read relid since its last run (ring_delta_note_probed). */
static bool
ring_delta_probed(LiveQuery *q, Oid relid)
{
	DeltaQuery *d = q->delta;

	for (int i = 0; d != NULL && i < d->nring_probed; i++)
		if (d->ring_probed[i] == relid)
			return true;
	return false;
}

/*
 * A table beside its driving tables that a probe of q read. A run's WatchLocks cover what that run
 * read, and a probe records none, so what a probe read for a key no run had (a partner its filter
 * refused, a sublink's table under a value no run read, a table a policy or a function reads) would
 * change unheard. Until its next run records them, every change to the table reaches q: a joined
 * table's by its key as ever, any other's as a run. False where q holds as many as it may.
 */
static bool
ring_delta_note_probed(LiveQuery *q, Oid relid)
{
	DeltaQuery *d = q->delta;

	if (ring_delta_probed(q, relid))
		return true;
	if (d->nring_probed == RING_PROBED_MAX)
		return false;
	/* The ring keeps the rows of the tables a run watched: this one's too, now. */
	if (IsTransactionState())
		ring_watch_rel(relid);
	ring_delta_ensure();
	ring_delta_add_rel(q, relid, RING_SEC_PROBED);
	d->ring_probed[d->nring_probed++] = relid;
	return true;
}

/* As ring_delta_note_probed, for the tables the capture under way read beside q's driving tables. */
static bool
ring_delta_note_captured(LiveQuery *q, const Oid *driving, int ndriving)
{
	List	   *rels = kyber_capture_relids(driving, ndriving);
	ListCell   *lc;
	bool		ok = true;

	foreach(lc, rels)
		if (!(ok = ring_delta_note_probed(q, lfirst_oid(lc))))
			break;
	list_free(rels);
	return ok;
}

/*
 * As ring_delta_note_probed, for every table of p's secondaries and its driving tables: what a secondary probe, which
 * captures nothing, may have read. It reads driving rows by a partner's values, not by their keys, and a run need have
 * locked none of them (a hash join whose other side was empty reads nothing of the driving table).
 */
static bool
ring_delta_note_secondaries(LiveQuery *q, DeltaPlan *p)
{
	const Oid  *drels;
	int			ndrels = kyber_delta_driving(p, &drels);

	for (int j = 0; j < ndrels; j++)
		if (!ring_delta_note_probed(q, drels[j]))
			return false;
	for (int s = 0; s < kyber_delta_nsec(p); s++)
	{
		const Oid  *srels;
		int			nsrels = kyber_delta_sec_rels(p, s, &srels);

		for (int j = 0; j < nsrels; j++)
			if (!ring_delta_note_probed(q, srels[j]))
				return false;
	}
	return true;
}

static void
ring_delta_add_key(LiveQuery *q, Oid relid, uint64 h)
{
	RingKeyKey	kk;
	RingKeyBucket *b;
	RingKeyEntry *e;
	bool		found;

	memset(&kk, 0, sizeof(kk));
	kk.relid = relid;
	kk.hash = h;
	b = hash_search(ring_delta_keys, &kk, HASH_ENTER, &found);
	if (!found)
		dlist_init(&b->entries);
	else
	{
		dlist_iter	iter;

		dlist_foreach(iter, &b->entries)
		{
			RingKeyEntry *existing = dlist_container(RingKeyEntry, bnode, iter.cur);

			if (existing->q == q)
			{
				existing->rows++;
				return;
			}
		}
	}
	e = MemoryContextAlloc(ring_keys_cxt, sizeof(RingKeyEntry));
	e->bucket_key = kk;
	e->q = q;
	e->rows = 1;
	e->noted = false;
	dlist_push_head(&b->entries, &e->bnode);
	dlist_push_head(&q->delta->ring_keys, &e->qnode);
	q->delta->nring_keys++;
	if (++ring_nkeys > ring_nkeys_peak)
		ring_nkeys_peak = ring_nkeys;
}

/* A row of q's whose key on the relation hashes to `h` is gone: the entry goes with the last such row. */
static void
ring_delta_drop_key(LiveQuery *q, Oid relid, uint64 h)
{
	RingKeyKey	kk;
	RingKeyBucket *b;
	dlist_mutable_iter iter;

	memset(&kk, 0, sizeof(kk));
	kk.relid = relid;
	kk.hash = h;
	b = hash_search(ring_delta_keys, &kk, HASH_FIND, NULL);
	Assert(b != NULL);
	if (b == NULL)
		return;
	dlist_foreach_modify(iter, &b->entries)
	{
		RingKeyEntry *e = dlist_container(RingKeyEntry, bnode, iter.cur);

		if (e->q != q)
			continue;
		Assert(e->rows > 0);
		if (--e->rows > 0 || e->noted)
			return;
		dlist_delete(&e->bnode);
		dlist_delete(&e->qnode);
		pfree(e);
		ring_nkeys--;
		q->delta->nring_keys--;
		break;
	}
	if (dlist_is_empty(&b->entries))
		hash_search(ring_delta_keys, &kk, HASH_REMOVE, NULL);
}

/*
 * A key of q's driving table that a change named, from either of its rows. The change reached q by a WatchLock or a key
 * it holds, and what the delta path makes of it (a probe that refuses the row, or one it never needs, past a window's
 * last row) records no WatchLock: the row's next version is on no lock a run took, and a HOT update of it touches no
 * index. So the key stays in the index, held or not, and the row's next change reaches q, until its next run records
 * WatchLocks (ring_delta_clear_noted). False where q has noted as many as it may, which a run answers.
 */
static bool
ring_delta_note_key(LiveQuery *q, Oid relid, uint64 h)
{
	DeltaQuery *d = q->delta;
	RingKeyKey	kk;
	RingKeyBucket *b;
	RingKeyEntry *e;
	dlist_iter	iter;
	bool		found;

	memset(&kk, 0, sizeof(kk));
	kk.relid = relid;
	kk.hash = h;
	b = hash_search(ring_delta_keys, &kk, HASH_ENTER, &found);
	if (!found)
		dlist_init(&b->entries);
	else
		dlist_foreach(iter, &b->entries)
		{
			e = dlist_container(RingKeyEntry, bnode, iter.cur);
			if (e->q == q)
			{
				if (!e->noted)
				{
					e->noted = true;
					d->nring_noted++;
				}
				return true;
			}
		}
	if (d->nring_noted >= RING_NOTED_MAX)
	{
		if (!found)
			hash_search(ring_delta_keys, &kk, HASH_REMOVE, NULL);
		return false;
	}
	e = MemoryContextAlloc(ring_keys_cxt, sizeof(RingKeyEntry));
	e->bucket_key = kk;
	e->q = q;
	e->rows = 0;
	e->noted = true;
	dlist_push_head(&b->entries, &e->bnode);
	dlist_push_head(&d->ring_keys, &e->qnode);
	d->nring_noted++;
	d->nring_keys++;
	if (++ring_nkeys > ring_nkeys_peak)
		ring_nkeys_peak = ring_nkeys;
	return true;
}

/* q's run recorded WatchLocks, which cover every row it read: the keys its changes named since the last go, but those it holds. */
static void
ring_delta_clear_noted(LiveQuery *q)
{
	DeltaQuery *d = q->delta;
	dlist_mutable_iter iter;

	if (d == NULL || d->nring_noted == 0)
		return;
	dlist_foreach_modify(iter, &d->ring_keys)
	{
		RingKeyEntry *e = dlist_container(RingKeyEntry, qnode, iter.cur);
		RingKeyBucket *b;

		if (!e->noted)
			continue;
		e->noted = false;
		if (e->rows > 0)
			continue;
		dlist_delete(&e->bnode);
		dlist_delete(&e->qnode);
		b = hash_search(ring_delta_keys, &e->bucket_key, HASH_FIND, NULL);
		if (b != NULL && dlist_is_empty(&b->entries))
			hash_search(ring_delta_keys, &e->bucket_key, HASH_REMOVE, NULL);
		pfree(e);
		ring_nkeys--;
		d->nring_keys--;
	}
	d->nring_noted = 0;
}

/*
 * ring_delta_keys made again, buckets and entries, once a quarter of the most it has held since it was last made:
 * what the queries that grew it held goes back once they close, as the decoder's dictionaries give theirs back. Every
 * entry moves, each query's list of its own entries with it, so nothing may hold a bucket or an entry across this:
 * it runs between turns.
 */
static void
ring_delta_settle(void)
{
	MemoryContext cxt;
	HTAB	   *keys;
	HASH_SEQ_STATUS seq;
	RingKeyBucket *ob;

	if (ring_delta_keys == NULL || ring_nkeys_peak < 1024 || ring_nkeys * 4 > ring_nkeys_peak)
		return;
	cxt = AllocSetContextCreate(delta_cxt, "kyber ring delta keys", ALLOCSET_DEFAULT_SIZES);
	keys = ring_keys_create(cxt, Max(ring_nkeys, 1024));
	hash_seq_init(&seq, ring_delta_keys);
	while ((ob = hash_seq_search(&seq)) != NULL)
	{
		RingKeyBucket *nb = hash_search(keys, &ob->key, HASH_ENTER, NULL);
		dlist_iter	iter;

		dlist_init(&nb->entries);
		dlist_foreach(iter, &ob->entries)
		{
			RingKeyEntry *oe = dlist_container(RingKeyEntry, bnode, iter.cur);
			RingKeyEntry *ne = MemoryContextAlloc(cxt, sizeof(RingKeyEntry));

			ne->bucket_key = oe->bucket_key;
			ne->q = oe->q;
			ne->rows = oe->rows;
			ne->noted = oe->noted;
			dlist_push_tail(&nb->entries, &ne->bnode);
			dlist_insert_after(&oe->qnode, &ne->qnode);
			dlist_delete(&oe->qnode);
		}
	}
	MemoryContextDelete(ring_keys_cxt);
	ring_keys_cxt = cxt;
	ring_delta_keys = keys;
	ring_nkeys_peak = ring_nkeys;
}

/* Rebuilds the Gear 2 ring delta key index entries for q from its current KeptResult. */
static void
ring_delta_reindex(LiveQuery *q)
{
	DeltaPlan  *p;
	KeptResult *r = q->result;
	const Oid  *rels;
	int			nrels;
	int			nsec;
	StringInfoData text;
	int			i,
				j,
				s;

	RingKeyKey *noted = NULL;
	int			nnoted = 0;

	if (!using_core_ring || q->delta == NULL)
		return;
	/* The keys its changes named since its last run stay: only a run's WatchLocks let them go (ring_delta_clear_noted). */
	if (q->delta->nring_noted > 0)
	{
		dlist_iter	iter;

		noted = palloc(sizeof(RingKeyKey) * q->delta->nring_noted);
		dlist_foreach(iter, &q->delta->ring_keys)
		{
			RingKeyEntry *e = dlist_container(RingKeyEntry, qnode, iter.cur);

			if (e->noted)
				noted[nnoted++] = e->bucket_key;
		}
	}
	ring_delta_unindex(q);
	ring_delta_ensure();
	for (i = 0; i < q->delta->nring_probed; i++)
		ring_delta_add_rel(q, q->delta->ring_probed[i], RING_SEC_PROBED);
	for (i = 0; i < nnoted; i++)
		(void) ring_delta_note_key(q, noted[i].relid, noted[i].hash);
	if (noted != NULL)
		pfree(noted);
	if (r == NULL || r->keys == NULL || q->kept == NULL || q->kept->delta == NULL)
		return;
	p = q->kept->delta;
	nrels = kyber_delta_driving(p, &rels);
	initStringInfo(&text);
	for (j = 0; j < nrels; j++)
	{
		ring_delta_add_rel(q, rels[j], -1);
		/* Every slot a row is in: changes leave let-go slots among them. */
		for (i = 0; i < r->nslots; i++)
			if (kyber_delta_key_held(r->keys, i))
				ring_delta_add_key(q, rels[j], kyber_delta_key_ring_hash(r->keys, i, &text));
	}
	nsec = kyber_delta_nsec(p);
	for (s = 0; s < nsec; s++)
	{
		const Oid  *srels;
		int			nsrels = kyber_delta_sec_rels(p, s, &srels);

		/* The ring finds a secondary's queries by the keys their rows hold, which a sublink's table has none of, nor a UNION ALL arm's, whose new rows hold keys no row did: a change there runs. */
		if (kyber_delta_sec_sublink(p, s) || kyber_delta_sec_arm(p, s))
			continue;
		for (j = 0; j < nsrels; j++)
		{
			ring_delta_add_rel(q, srels[j], s);
			if (r->sec_keys != NULL)
			{
				for (i = 0; i < r->nslots; i++)
				{
					const char *sk = r->sec_keys[i * nsec + s];

					if (sk != NULL)
						ring_delta_add_key(q, srels[j], hash_bytes_extended((const unsigned char *) sk, strlen(sk), 0));
				}
			}
		}
	}
	pfree(text.data);
	q->delta->ring_plan = p;
}

/*
 * The ring's index by key follows a turn's rows, as the rows' own index does (kyber_delta_apply): a
 * turn costs its changed rows, not every row held. `add` false, before the merge is applied to `held`:
 * the rows it removes, by their slots. True, once it is: the rows it adds, whose secondary keys `held`
 * keeps only where it keeps any.
 */
static void
ring_delta_follow(LiveQuery *q, const DeltaMerge *m, const DeltaRows *held, bool add)
{
	DeltaPlan  *p = q->kept->delta;
	const Oid  *rels;
	int			nrels = kyber_delta_driving(p, &rels);
	int			nsec = kyber_delta_nsec(p);
	int			n = add ? m->nadd : m->nremove;
	StringInfoData text;
	int			i,
				j,
				s;

	initStringInfo(&text);
	for (i = 0; i < n; i++)
	{
		uint64		h;

		if (add)
			h = hash_bytes_extended((const unsigned char *) m->add[i].key, strlen(m->add[i].key), 0);
		else
			h = kyber_delta_key_ring_hash(held->keys, m->remove_slot[i], &text);
		for (j = 0; j < nrels; j++)
			add ? ring_delta_add_key(q, rels[j], h) : ring_delta_drop_key(q, rels[j], h);
		for (s = 0; s < nsec; s++)
		{
			const char *sk;
			const Oid  *srels;
			int			nsrels;

			/* As ring_delta_reindex: a sublink's table and a UNION ALL arm hold no keys of the ring's. */
			if (kyber_delta_sec_sublink(p, s) || kyber_delta_sec_arm(p, s))
				continue;
			if (held->sec_keys == NULL)
				break;
			sk = add ? (m->add[i].sec_keys ? m->add[i].sec_keys[s] : NULL) : held->sec_keys[m->remove_slot[i] * nsec + s];
			if (sk == NULL)
				continue;
			h = hash_bytes_extended((const unsigned char *) sk, strlen(sk), 0);
			nsrels = kyber_delta_sec_rels(p, s, &srels);
			for (j = 0; j < nsrels; j++)
				add ? ring_delta_add_key(q, srels[j], h) : ring_delta_drop_key(q, srels[j], h);
		}
	}
	pfree(text.data);
}

#ifdef USE_ASSERT_CHECKING
typedef struct RingKeyCount
{
	RingKeyKey	key;
	int			rows;
} RingKeyCount;

static void
ring_count_key(HTAB *counts, Oid relid, uint64 h)
{
	RingKeyKey	kk;
	RingKeyCount *c;
	bool		found;

	memset(&kk, 0, sizeof(kk));
	kk.relid = relid;
	kk.hash = h;
	c = hash_search(counts, &kk, HASH_ENTER, &found);
	c->rows = found ? c->rows + 1 : 1;
}

/* Whether q's entries are what ring_delta_reindex would build from its rows now, each with as many rows. */
static void
ring_delta_check(LiveQuery *q)
{
	KeptResult *r = q->result;
	DeltaPlan  *p = q->kept->delta;
	const Oid  *rels;
	int			nrels = kyber_delta_driving(p, &rels);
	int			nsec = kyber_delta_nsec(p);
	HASHCTL		ctl;
	HTAB	   *counts;
	HASH_SEQ_STATUS seq;
	RingKeyCount *c;
	StringInfoData text;
	dlist_iter	iter;
	int			i,
				j,
				s;

	memset(&ctl, 0, sizeof(ctl));
	ctl.keysize = sizeof(RingKeyKey);
	ctl.entrysize = sizeof(RingKeyCount);
	ctl.hcxt = CurrentMemoryContext;
	counts = hash_create("kyber ring key check", 1024, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	initStringInfo(&text);
	for (i = 0; i < r->nslots; i++)
		if (kyber_delta_key_held(r->keys, i))
		{
			uint64		h = kyber_delta_key_ring_hash(r->keys, i, &text);

			for (j = 0; j < nrels; j++)
				ring_count_key(counts, rels[j], h);
		}
	for (s = 0; s < nsec && r->sec_keys != NULL; s++)
	{
		const Oid  *srels;
		int			nsrels = kyber_delta_sec_rels(p, s, &srels);

		if (kyber_delta_sec_sublink(p, s) || kyber_delta_sec_arm(p, s))
			continue;
		for (i = 0; i < r->nslots; i++)
		{
			const char *sk = r->sec_keys[i * nsec + s];

			if (sk != NULL)
				for (j = 0; j < nsrels; j++)
					ring_count_key(counts, srels[j], hash_bytes_extended((const unsigned char *) sk, strlen(sk), 0));
		}
	}
	dlist_foreach(iter, &q->delta->ring_keys)
	{
		RingKeyEntry *e = dlist_container(RingKeyEntry, qnode, iter.cur);

		c = hash_search(counts, &e->bucket_key, HASH_FIND, NULL);
		/* A key a change named and no row holds stays for that change (ring_delta_note_key). */
		if (c == NULL && e->rows == 0 && e->noted)
			continue;
		Assert(c != NULL && c->rows == e->rows);
		c->rows = -1;
	}
	hash_seq_init(&seq, counts);
	while ((c = hash_seq_search(&seq)) != NULL)
		Assert(c->rows == -1);
	hash_destroy(counts);
	pfree(text.data);
}
#endif
#endif
static XLogRecPtr ring_lsn = InvalidXLogRecPtr;
/* The ring brought a frame of DDL this pass, and the last such commit (ring_ddl_reach). */
static bool ring_ddl = false;
static TransactionId ring_ddl_xid = InvalidTransactionId;
static XLogRecPtr ring_ddl_lsn = InvalidXLogRecPtr;
static uint64 ring_commits = 0;
#define KYBER_WORKER_RING_BUF (2 * 1024 * 1024)

static inline XLogRecPtr
decoded_lsn(void)
{
	if (using_core_ring)
		return ring_lsn;
	return dctx ? dctx->reader->EndRecPtr : InvalidXLogRecPtr;
}
static ReplicationSlot *worker_slot = NULL;
static XLogRecPtr confirmed = InvalidXLogRecPtr;
static uint64 reruns = 0;
static uint64 parallel_runs = 0;
static uint64 families = 0;
static uint64 family_queries = 0;
static uint64 batch_number = 0;
/* The transactions batches have run in (batch_begin). */
static uint64 turn_number = 0;
static int	nkept = 0;
static uint64 conflicts = 0;
static uint64 replay_waits = 0;
static uint64 replay_misses = 0;
/* On a standby: decoding reads what was replayed, and a recovery conflict must not meet a subtransaction. */
static bool in_recovery = false;
static uint64 deltas = 0;
static uint64 probes = 0;
static uint64 maintained = 0;
static uint64 folds = 0;
static uint64 member_seeds = 0;
static uint64 whole_folds = 0;
static double probe_ms = 0;
static double probe_wait_ms = 0;
static double run_ms = 0;
static double run_wait_ms = 0;
static int	on_path = 0;
static uint64 delta_breaks = 0;
static uint64 delta_rests = 0;
static uint64 delta_rest_holds = 0;
static uint64 delta_returns = 0;
static uint64 delta_checks = 0;
static uint64 delta_mismatches = 0;
static uint64 delta_revalidations = 0;
static uint64 classifications = 0;
static uint64 probation_passes = 0;
static uint64 probation_failures = 0;
static uint64 kept_results = 0;	/* results runs kept: tells a turn that ran from one that failed or waited */
/* This database's statements off the path, as read from shared memory when the worker started, with those it added since. */
static uint64 off_path[KYBER_OFF_PATH];
static int	noff_path = -1;
static dlist_head check_queue = DLIST_STATIC_INIT(check_queue);
/* Every query that has taken a change on the path, the one checked longest ago first: the scrub's rounds. */
static dlist_head scrub_rounds = DLIST_STATIC_INIT(scrub_rounds);
static List *suspects = NIL;
static HTAB *kept_plans = NULL;
static HTAB *kept_statements = NULL;	/* the same plans, by the hash of their statement, role and settings alone */
static int32 ncoarse = 0;
static bool coarse_changed = false;
static TimestampTz coarse_reported = 0;
static MemoryContext row_cxt = NULL;

/*
 * Counts the cache invalidations this process has taken in: every kind that can make the plan cache
 * parse a kept statement again. A run of a kept plan during which it moved may have been parsed
 * again with the parameter types inferred before, so it is run again from a fresh parse.
 */
static uint64 invalidations = 1;

/*
 * What each of the last invalidations named, by the count it brought `invalidations` to: a relation, nothing a probe reads (a message of a name no run watched, which the relation's own message comes with), or anything at all (a relcache reset, a type, function, role or other catalog row, a setting). A probe gives way to what came since its batch's snapshot only where it can change what the probe reads, so that a table it does not read, analyzed or vacuumed, costs it nothing.
 */
#define NAMED_RING 1024
#define NAMES_NOTHING ((int64) 0)
#define NAMES_ANYTHING ((int64) -1)
static int64 named[NAMED_RING];

static void
count_invalidation(int64 what)
{
	invalidations++;
	named[invalidations % NAMED_RING] = what;
}

/*
 * One process decodes and reruns, and the two see the catalogs at different times: decoding as of each
 * commit it replays, a rerun as of now. Their caches agree except while a catalog change is committed
 * and not yet decoded, when a relation cached under one would be wrong under the other: a rerun could
 * read a table with the descriptor from before a column was dropped, and nothing would invalidate it,
 * since the message was taken in already. So from an invalidation until decoding has passed the WAL as
 * it stood then, the caches are emptied between decoding and rerunning (the SQL functions that decode
 * empty them at each end for this reason). Nothing else pays for this: it costs the plans kept across
 * reruns, only around a catalog change.
 */
static bool catalog_moved = true;
static XLogRecPtr catalog_moved_at = InvalidXLogRecPtr;
static bool emptying_caches = false;

/*
 * A result can follow a catalog no relation's cache invalidation speaks for: a function's body, a
 * role's membership. A message on one of these makes every query run again, since no read set says
 * which of them a query reached: a PL/pgSQL body calls functions no plan names. They are DDL, so
 * rare, and a transaction of them is one sweep. A function's message is the exception
 * (function_caches): it reaches every query whose statement can call code no parse names, and of
 * the rest only those that call the function or one of its name. The relation's own DDL needs none
 * of this: its invalidation reaches the queries that depend on it through decoding (decoder.c).
 *
 * The caches that CREATE TEMP TABLE and the like write on every run (pg_type, pg_class) are not
 * among them: those are watched by value, for what a run said it depends on (catalog_watches).
 */
static const int catalog_caches[] = {
	NAMESPACEOID,						/* a schema's grants, or a new one on a search path */
	OPEROID, AMOPOPID, AMPROCNUM, CASTSOURCETARGET, COLLOID, RANGETYPE,	/* how a statement parses, what its operators do */
	ENUMOID,							/* a label's text */
	TSCONFIGOID, TSCONFIGMAP, TSDICTOID, TSPARSEROID, TSTEMPLATEOID,	/* what text search returns */
};
static const int role_caches[] = {AUTHOID, AUTHMEMROLEMEM};

/*
 * A function's body, its grants, a new overload, and a language's: these reach only the kept plans
 * whose statements can call what changed (functions_reach), and every other on the next sweep that
 * is every query's. A message names a function by the hash of its OID in its cache.
 */
static const int function_caches[] = {PROCOID, AGGFNOID, LANGOID};

#define FUNCTION_CHANGES 64
typedef struct FunctionChange
{
	int			cacheid;
	uint32		hash;
} FunctionChange;
static FunctionChange function_changes[FUNCTION_CHANGES];
static int	nfunction_changes = 0;
static bool languages_changed = false;
static const int watched_caches[] = {TYPEOID, RELNAMENSP};
static const int plan_caches[] = {FOREIGNSERVEROID, FOREIGNDATAWRAPPEROID};

/* Which of these this process has heard of, for the next pass. */
static bool catalog_changed = false;
static bool roles_changed = false;
static bool database_changed = false;

#if HAVE_KYBER_CORE
/* Whether a sweep is owed for anything a plan can depend on: a function's message counts, though it reaches only the plans that can call one. */
static inline bool
catalog_pending(void)
{
	return catalog_changed || nfunction_changes > 0 || languages_changed;
}
#endif

/* The position in the queue of messages other sessions sent, at the last message handled. */
static uint64 messages_seen = 0;
static uint32 database_hash = 0;
static Oid	database_owner = InvalidOid;

/* A sweep, while a client that asked for a position by `asked` waits for what it queued, up to `queued`. */
typedef struct Sweep
{
	bool		active;
	uint64		asked;
	uint64		queued;
} Sweep;

static Sweep sweep_waited = {false, 0, 0};
static Sweep sweep_next = {false, 0, 0};
static uint64 sync_read = 0;	/* the clients that had asked when this pass took in the queue */
static uint64 sync_done = 0;	/* those it has answered */

/* What a run said it depends on, by cache and hash value, kept while the worker lives: one nobody depends on any more costs at most a sweep. */
static HTAB *catalog_watches = NULL;

static inline uint64
watch_key(int cacheid, uint32 hash)
{
	return ((uint64) (uint32) cacheid << 32) | hash;
}

static void
add_catalog_watch(int cacheid, uint32 hash)
{
	uint64		key = watch_key(cacheid, hash);

	(void) hash_search(catalog_watches, &key, HASH_ENTER, NULL);
}

/*
 * What the ring's frames of DDL said since it last reached its queries (ring_ddl_frame, ring_ddl_reach): the relations
 * their relcache messages named, or that one named every relation, or more than these were named; that a type there
 * before changed, or a table's row type.
 */
static Oid	ring_inval_rels[256];
static int	ring_ninval = 0;
static bool ring_inval_all = false;
static bool ring_types_all = false;
static bool ring_types_bodies = false;

static void
count_relcache_invalidation(Datum arg, Oid relid)
{
	/* Emptying the caches changes no catalog: what changed one came as its own message. */
	if (emptying_caches)
		return;
	count_invalidation(OidIsValid(relid) ? (int64) relid : NAMES_ANYTHING);
	catalog_moved = true;
}

/*
 * Decoding replays each message again as it replays the DDL's transaction, from the commit record,
 * which can be before the commit is visible. Only the queue's say anything here: a backend sends them
 * after its commit is visible and before it reports the commit, so a snapshot taken after one shows
 * the change, and a client that has seen the commit finds it here. A message from the queue moves
 * the counter; a replayed one does not, so it is ignored. Messages no callback here hears move it too
 * (another database's, a snapshot's, a cache nothing watches), so decoding marks the counter seen
 * where only a replay can come next (kyber_invalidations_seen): taken for the queue's, a replay ran
 * every query its message reaches again, after the sweep its own commit's message had already made.
 */
static void
catalog_invalidation(Datum arg, int cacheid, uint32 hashvalue)
{
	bool		queued = SharedInvalidMessageCounter != messages_seen;
	int			i;
	uint64		name_key = watch_key(RELNAMENSP, hashvalue);

	if (emptying_caches)
		return;
	/*
	 * Another database's row, which every CREATE, DROP and ALTER DATABASE on the server writes, and every VACUUM that moves a database's frozen xid: nothing here parses or reads it, so it moves no count and empties no cache. Counted, it sent every check and probe under way in every database to a run.
	 */
	if (cacheid == DATABASEOID && hashvalue != 0 && hashvalue != database_hash)
	{
		if (queued)
			messages_seen = SharedInvalidMessageCounter;
		return;
	}
	/* A relation's name comes with the relation's own message, which says what a probe needs; one a run watched can change what a statement reads, as any other catalog row can. */
	count_invalidation(cacheid == RELNAMENSP && hashvalue != 0 && catalog_watches != NULL && hash_search(catalog_watches, &name_key, HASH_FIND, NULL) == NULL ? NAMES_NOTHING : NAMES_ANYTHING);
	catalog_moved = true;
	if (!queued)
		return;
	messages_seen = SharedInvalidMessageCounter;
	/* Hash value 0: the queue overflowed, and every cache was reset. */
	if (hashvalue == 0)
	{
		catalog_changed = roles_changed = true;
		return;
	}
	if (cacheid == DATABASEOID)
	{
		if (hashvalue == database_hash)
			database_changed = true;
		return;
	}
	for (i = 0; i < lengthof(role_caches); i++)
		if (cacheid == role_caches[i])
			roles_changed = true;
	for (i = 0; i < lengthof(catalog_caches); i++)
		if (cacheid == catalog_caches[i])
			catalog_changed = true;
	for (i = 0; i < lengthof(function_caches); i++)
		if (cacheid == function_caches[i])
		{
			if (cacheid == LANGOID)
				languages_changed = true;
			else if (nfunction_changes < FUNCTION_CHANGES)
				function_changes[nfunction_changes++] = (FunctionChange) {cacheid, hashvalue};
			else
				catalog_changed = true;
		}
	for (i = 0; i < lengthof(watched_caches); i++)
		if (cacheid == watched_caches[i])
		{
			uint64		key = watch_key(cacheid, hashvalue);

			if (hash_search(catalog_watches, &key, HASH_FIND, NULL) != NULL)
				catalog_changed = true;
		}
}

/*
 * Every message taken in from the queue by now was handled as it came, or needed nothing: called
 * where decoding may replay messages next and nothing between can take in the queue (decode_to,
 * decoder.c). A message from the queue still moves the counter past this before its callback runs.
 */
void
kyber_invalidations_seen(void)
{
	if (my_db != NULL)
		messages_seen = SharedInvalidMessageCounter;
}

/*
 * Empties the caches. The transaction's start takes in the queue of messages, whose handling must
 * count as ever; emptying itself calls the callbacks as if the queue had overflowed, which must not
 * read as a catalog change.
 */
static uint64 caches_emptied = 0;	/* how often, for the helpers to follow (HelperRequest.caches) */

static void
empty_caches(void)
{
	caches_emptied++;
	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	emptying_caches = true;
	InvalidateSystemCaches();
	emptying_caches = false;
	CommitTransactionCommand();
}

/* The same inside a replay, whose transaction is open and whose catalog reads are historic: what it read of the catalog may not be what is true now. */
void
kyber_empty_caches_in_replay(void)
{
	caches_emptied++;
	emptying_caches = true;
	InvalidateSystemCaches();
	emptying_caches = false;
}

/*
 * The commits the plugin found to change a type (decoder.c, changes_a_type), each until a batch's snapshot shows it. Such a commit reaches every query, and the run that answers for it must find none of the worker's caches older than the commit: the type's shape in the type cache, a function's compiled body, a plan kept in a function. Nothing locks a type against its DDL as a relation is locked, so the commit's own messages are no guarantee: decoding executes them when it replays the commit, which can be before the commit is visible, and a run in between fills the caches again from the catalog as it was. The messages come again from the queue only once the commit's backend sends them, a moment after the commit is visible, and a run can start in that moment. So the first batch whose snapshot shows the commit empties the caches itself, and whatever fills them afterwards reads a catalog that has the commit.
 */
static List *type_changes = NIL;

void
kyber_types_changed(TransactionId xid)
{
	MemoryContext old;

	/* A session decoding by hand runs nothing. */
	if (my_db == NULL)
		return;
	old = MemoryContextSwitchTo(worker_cxt);
	type_changes = lappend_int(type_changes, (int) xid);
	MemoryContextSwitchTo(old);
}

/* With the batch's snapshot taken, before anything runs under it. */
static void
empty_caches_for_types(Snapshot snap)
{
	List	   *unseen = NIL;
	ListCell   *lc;
	MemoryContext old;

	if (type_changes == NIL)
		return;
	old = MemoryContextSwitchTo(worker_cxt);
	foreach(lc, type_changes)
		if (XidInMVCCSnapshot((TransactionId) lfirst_int(lc), snap))
			unseen = lappend_int(unseen, lfirst_int(lc));
	MemoryContextSwitchTo(old);
	if (list_length(unseen) < list_length(type_changes))
		kyber_empty_caches_in_replay();
	list_free(type_changes);
	type_changes = unseen;
}

static void
count_invalidations(void)
{
	int			i;

	CacheRegisterRelcacheCallback(count_relcache_invalidation, (Datum) 0);
	for (i = 0; i < lengthof(catalog_caches); i++)
		CacheRegisterSyscacheCallback(catalog_caches[i], catalog_invalidation, (Datum) 0);
	for (i = 0; i < lengthof(function_caches); i++)
		CacheRegisterSyscacheCallback(function_caches[i], catalog_invalidation, (Datum) 0);
	for (i = 0; i < lengthof(role_caches); i++)
		CacheRegisterSyscacheCallback(role_caches[i], catalog_invalidation, (Datum) 0);
	for (i = 0; i < lengthof(watched_caches); i++)
		CacheRegisterSyscacheCallback(watched_caches[i], catalog_invalidation, (Datum) 0);
	for (i = 0; i < lengthof(plan_caches); i++)
		CacheRegisterSyscacheCallback(plan_caches[i], catalog_invalidation, (Datum) 0);
	/* A database's owner is a member of pg_database_owner. Vacuum writes the row too, so its owner is compared. */
	CacheRegisterSyscacheCallback(DATABASEOID, catalog_invalidation, (Datum) 0);
	/* The cache opens its catalog the first time it is used, which takes a transaction. */
	StartTransactionCommand();
	database_hash = GetSysCacheHashValue1(DATABASEOID, ObjectIdGetDatum(MyDatabaseId));
	CommitTransactionCommand();
}

/*
 * Wakes this database's worker when a transaction that wrote commits, so that it reads the WAL as
 * soon as there is something in it, rather than on a timer. It runs in every backend at every
 * commit, so it reads the table without the lock: a stale latch only wakes a process for nothing,
 * which a latch's waiter allows for.
 */
static void
wake_callback(XactEvent event, void *arg)
{
	static KyberDb *commit_db = NULL;
	static uint64 commit_claims = 0;
	static KyberDb *counted_db = NULL;
	static bool counted_unbounded = false;
	uint64		claims;
	int			i;

	if (shared == NULL || my_db != NULL)
		return;
	/* A transaction counted at its pre-commit is counted done however it ends, so that the worker waits on no commit that never comes. */
	if ((event == XACT_EVENT_COMMIT || event == XACT_EVENT_ABORT) && counted_db != NULL)
	{
		pg_atomic_fetch_add_u64(&counted_db->async_done, 1);
		if (counted_unbounded)
			pg_atomic_fetch_add_u64(&counted_db->unbounded_done, 1);
		counted_db = NULL;
		counted_unbounded = false;
	}
	if (event != XACT_EVENT_COMMIT && event != XACT_EVENT_PRE_COMMIT)
		return;
	if (!TransactionIdIsValid(GetTopTransactionIdIfAny()))
		return;
	/* Every commit in every backend comes here, and there may be thousands of slots: each backend remembers its database's until a slot changes hands. */
	claims = pg_atomic_read_u64(&shared->claims);
	if (claims != commit_claims)
	{
		commit_db = NULL;
		for (i = 0; i < kyber_max_databases && commit_db == NULL; i++)
			if (shared->dbs[i].dboid == MyDatabaseId)
				commit_db = &shared->dbs[i];
		commit_claims = claims;
	}
	if (commit_db != NULL)
	{
		Latch	   *latch = commit_db->latch;

		/*
		 * A commit record a synchronous commit wrote is flushed before it is visible; one with this off
		 * is not. The counts tell the worker when it must flush for itself: before a batch's runs, for
		 * every such commit, and at its next pass for one with no loss window, whose flusher would
		 * otherwise be the WAL writer.
		 */
		if (event == XACT_EVENT_PRE_COMMIT && synchronous_commit == SYNCHRONOUS_COMMIT_OFF)
		{
			counted_db = commit_db;
			counted_unbounded = !kyber_tick_windowed();
			pg_atomic_fetch_add_u64(&commit_db->async_started, 1);
			if (counted_unbounded)
				pg_atomic_fetch_add_u64(&commit_db->unbounded_started, 1);
		}
		if (event == XACT_EVENT_COMMIT)
		{
			pg_atomic_fetch_add_u64(&commit_db->commits, 1);
			if (latch)
				SetLatch(latch);
		}
	}
}

/* Wakes a database's worker, for a channel with room again or, with `sweep`, one that lost its lease. */
void
kyber_worker_wake(Oid dboid, bool sweep)
{
	Latch	   *latch = NULL;
	int			i;

	SpinLockAcquire(&shared->mutex);
	for (i = 0; i < kyber_max_databases; i++)
		if (shared->dbs[i].dboid == dboid)
		{
			if (sweep)
				shared->dbs[i].sweep = true;
			latch = shared->dbs[i].latch;
			break;
		}
	SpinLockRelease(&shared->mutex);
	if (latch)
		SetLatch(latch);
}

/*
 * Wakes every database's worker, for WAL the flusher has just flushed (tick.c): decoding reads only
 * flushed WAL, and before Postgres 16, or with max_wal_senders at 0, no flush wakes the worker
 * otherwise. It reads the table without the lock, as the commit callback does.
 */
void
kyber_worker_wake_all(void)
{
	int			i;

	if (shared == NULL)
		return;
	for (i = 0; i < kyber_max_databases; i++)
	{
		Latch	   *latch = shared->dbs[i].latch;

		if (latch)
			SetLatch(latch);
	}
}

static Sub *
get_sub(int64 id)
{
	SubEntry   *e = hash_search(subs, &id, HASH_FIND, NULL);

	return e ? e->sub : NULL;
}

static LiveQuery *
get_query(int64 id)
{
	QueryEntry *e = hash_search(queries, &id, HASH_FIND, NULL);

	return e ? e->query : NULL;
}

/*
 * The budget, kyber.max_worker_memory: what the worker's memory contexts hold, the allocator's blocks with their free space, as the operator's limit on one database's worker. Each query's own memory is counted as it changes, at the cost of two contexts' sizes per run; everything else (the catalog caches, the subscriptions, the indexes of read sets, generic plans) is counted by a walk of every context, about 1 ms at 20,000 queries, once a second and each time the queries have grown by a thirty-second of the limit, which keeps a burst of subscriptions from passing it by more than a few percent; and between walks a kept plan is added as it is made. The decoding of transactions is left out and shown beside it: logical_decoding_work_mem bounds it, and a large transaction no live query read must not end one that grows.
 */
static Size held = 0;			/* every query's bytes */
static Size rest = 0;			/* every other byte, as of the last walk */
static Size grown = 0;			/* how much queries grew since the last walk */
static Size decoding = 0;
static bool recycle_now = false;	/* a run was refused for a budget full of Postgres's caches (caches_fill_budget) */

static bool caches_fill_budget(void);

static Size
budget_used(void)
{
	return held + rest + (dctx ? kyber_decoder_key_bytes(dctx) : 0);
}

static Size plan_bytes(SPIPlanPtr plan);
static bool off_the_path(LiveQuery *q);
static void statement_leaves_path(LiveQuery *failed);

/* A kept plan goes, and what the budget counted for it when it was made: a sweep frees every plan at once, and the reruns after it make each again. */
static void
free_kept_plan(SPIPlanPtr plan)
{
	Size		bytes = plan_bytes(plan);

	rest = rest > bytes ? rest - bytes : 0;
	SPI_freeplan(plan);
}

/* A kept plan's classification for the delta path, which lasts as the plan does: counted as it is made, as the plan is, and uncounted as it goes. */
static void
count_delta_plan(DeltaPlan *p)
{
	rest += kyber_delta_bytes(p);
}

static void
free_delta_plan(DeltaPlan *p)
{
	Size		bytes = kyber_delta_bytes(p);

	rest = rest > bytes ? rest - bytes : 0;
	kyber_delta_free(p);
}

/* What a plan says of the delta path (kyber_delta_classify), counted: each opens the tables it classifies by and their indexes, which a refusal held saves (refusal_holds). */
static DeltaPlan *
classify_plan(SPIPlanPtr plan, MemoryContext parent)
{
	classifications++;
	return kyber_delta_classify(plan, parent);
}

static bool refusal_holds(KeptPlan *k, SPIPlanPtr plan);
static void note_refused(KeptPlan *k, SPIPlanPtr plan, uint64 stamp);

/*
 * kyber.max_worker_memory at -1, its default: a sixteenth of the memory the server may use, at least 16 MB, the share the docs gave operators to set by hand. That memory is the machine's, or less where a cgroup limits it, a container's or a systemd unit's: on Linux, the lowest memory.max (version 2) or memory.limit_in_bytes (version 1) from this process's cgroup up to the root, as the JVM and Go's runtime read their limits. Read when the worker starts and at each reload, so a container resized while it runs takes effect at the next.
 */
#define AUTO_MEMORY_SHARE 16
#define AUTO_MEMORY_FLOOR ((uint64) 16 * 1024 * 1024)

static uint64 auto_limit = 0;

#ifdef __linux__
/* The lowest limit in the files `name` from `dir`, a cgroup's directory, up to `root`; 0 for none. */
static uint64
cgroup_limit(const char *root, const char *path, const char *name)
{
	char		dir[MAXPGPATH];
	uint64		lowest = 0;

	strlcpy(dir, path, sizeof(dir));
	for (;;)
	{
		char		file[MAXPGPATH];
		char		value[64];
		FILE	   *f;
		char	   *slash;

		snprintf(file, sizeof(file), "%s%s/%s", root, strcmp(dir, "/") == 0 ? "" : dir, name);
		if ((f = AllocateFile(file, "r")) != NULL)
		{
			if (fgets(value, sizeof(value), f) != NULL)
			{
				char	   *end;
				unsigned long long bytes = strtoull(value, &end, 10);

				/* "max" for none in version 2; version 1 writes a page-rounded LONG_MAX. */
				if (end != value && bytes > 0 && (lowest == 0 || bytes < lowest))
					lowest = bytes;
			}
			FreeFile(f);
		}
		if (strcmp(dir, "/") == 0 || (slash = strrchr(dir, '/')) == NULL)
			break;
		if (slash == dir)
			dir[1] = '\0';
		else
			*slash = '\0';
	}
	return lowest;
}

/* What the cgroups this process is in let it use: version 2's unified hierarchy, or version 1's memory controller; 0 for no limit. */
static uint64
cgroup_memory(void)
{
	FILE	   *f = AllocateFile("/proc/self/cgroup", "r");
	char		line[MAXPGPATH + 64];
	uint64		lowest = 0;

	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL)
	{
		char	   *controllers = strchr(line, ':');
		char	   *path = controllers ? strchr(controllers + 1, ':') : NULL;
		uint64		limit = 0;
		char	   *nl;

		if (path == NULL)
			continue;
		*path++ = '\0';
		controllers++;
		if ((nl = strchr(path, '\n')) != NULL)
			*nl = '\0';
		if (path[0] != '/')
			continue;
		if (controllers[0] == '\0')
			limit = cgroup_limit("/sys/fs/cgroup", path, "memory.max");
		else
		{
			char	   *c;
			bool		memory = false;

			for (c = strtok(controllers, ","); c != NULL && !memory; c = strtok(NULL, ","))
				memory = strcmp(c, "memory") == 0;
			if (memory)
				limit = cgroup_limit("/sys/fs/cgroup/memory", path, "memory.limit_in_bytes");
		}
		if (limit > 0 && (lowest == 0 || limit < lowest))
			lowest = limit;
	}
	FreeFile(f);
	return lowest;
}
#endif

/* The memory the server may use: the machine's, or a cgroup's limit below it; 0 where neither is known. */
static uint64
memory_available(void)
{
	uint64		bytes = 0;

#if defined(_SC_PHYS_PAGES) && defined(_SC_PAGESIZE)
	long		pages = sysconf(_SC_PHYS_PAGES);
	long		page = sysconf(_SC_PAGESIZE);

	if (pages > 0 && page > 0)
		bytes = (uint64) pages * (uint64) page;
#endif
#ifdef __linux__
	{
		uint64		limit = cgroup_memory();

		if (limit > 0 && (bytes == 0 || limit < bytes))
			bytes = limit;
	}
#endif
	return bytes;
}

static void
read_auto_limit(void)
{
	uint64		available = memory_available();
	uint64		share = available > 0 ? available / AUTO_MEMORY_SHARE : (uint64) 64 * 1024 * 1024;

	/* No more than the setting itself could say, nor than this build's address space holds. */
	share = Min(share, (uint64) PG_INT32_MAX * 1024);
	share = Min(share, (uint64) (SIZE_MAX / 2));
	auto_limit = Max(share, AUTO_MEMORY_FLOOR);
}

/* A plain load, which publish_progress reads under the spinlock: the share is read at the worker's start and at each reload. */
static Size
budget_limit(void)
{
	if (kyber_max_worker_memory >= 0)
		return (Size) kyber_max_worker_memory * 1024;
	return (Size) auto_limit;
}

/* The walk, with no run or batch in memory: a query refused by it is refused for what lasts. */
static void
budget_walk(void)
{
	Size		all = MemoryContextMemAllocated(TopMemoryContext, true);

	decoding = dctx ? MemoryContextMemAllocated(dctx->reorder->context, true) : 0;
#if HAVE_KYBER_CORE
	/* The commit ring's read buffer is how this worker reads commits, as decoding is the slot's way: its size is fixed. */
	if (ring_buf_cxt != NULL)
		decoding += MemoryContextMemAllocated(ring_buf_cxt, true);
#endif
	all = all > decoding ? all - decoding : 0;
	/* Shared dictionaries are charged as they grow, not again here. */
	if (dctx)
	{
		Size		keys = kyber_decoder_key_bytes(dctx);

		all = all > keys ? all - keys : 0;
	}
#if HAVE_KYBER_CORE
	/* So is the ring's index of keys, each query its own (ring_key_bytes): the room it has not given back is counted here. */
	if (ring_keys_cxt != NULL)
	{
		Size		keys = Min(MemoryContextMemAllocated(ring_keys_cxt, true), (Size) ring_nkeys * RING_KEY_BYTES);

		all = all > keys ? all - keys : 0;
	}
#endif
	rest = all > held ? all - held : 0;
	grown = 0;
}

/* Counts a query's own memory again. */
static void
budget_charge(LiveQuery *q)
{
	Size		now = MemoryContextMemAllocated(q->cxt, true) + (dctx ? kyber_decoder_bytes(dctx, q->id) : 0);

#if HAVE_KYBER_CORE
	/* Its keys in the commit ring's index, as decoding's dictionaries charge a query its keys. */
	now += ring_key_bytes(q);
#endif

	if (now > q->bytes)
		grown += now - q->bytes;
	held = held - q->bytes + now;
	q->bytes = now;
}

/*
 * Whether a run means the query grows: more rows to hash, or a read set longer by more than what the snapshot in it can add. Its bytes would not say: they move by a block from run to run with nothing changed, and a query that did not grow is not the one to end.
 */
#define READSET_SLACK 4096

static bool
budget_grew(LiveQuery *q, int nrows, int readset_len)
{
	bool		grew = q->result == NULL ? nrows > 0 : nrows > q->result->nrows;

	if (readset_len > q->readset_len + READSET_SLACK)
		grew = true;
	if (readset_len > q->readset_len + READSET_SLACK || readset_len < q->readset_len)
		q->readset_len = readset_len;
	return grew;
}

/* The walk, if the queries grew enough for one, at a moment no result is in memory, which would count as lasting until the next. */
static void
budget_walk_if_due(void)
{
	if (budget_limit() > 0 && grown > budget_limit() / 32)
		budget_walk();
}

/* Puts a query on the dirty queue, behind those already there; one already on it keeps its place. */
static void
mark_dirty(LiveQuery *q)
{
	if (q->dirty)
		return;
	q->dirty = true;
	q->dirty_since = GetCurrentTimestamp();
	q->queued = ++dirty_queued;
	dlist_push_tail(&dirty_queue, &q->dirty_node);
}

static void
clear_dirty(LiveQuery *q)
{
	if (!q->dirty)
		return;
	q->dirty = false;
	dlist_delete(&q->dirty_node);
}

static bool
delta_has_changes(DeltaQuery *d)
{
	int			s;

	if (d == NULL)
		return false;
	if (d->changes != NIL)
		return true;
	for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		if (d->sec_changes[s] != NIL)
			return true;
	return false;
}

/* The changes held for a query, let go of: a run answers for them. */
static void
delta_forget(LiveQuery *q)
{
	ListCell   *lc;
	int			s;

	if (q->delta == NULL)
		return;
	foreach(lc, q->delta->changes)
		kyber_change_release(lfirst(lc));
	list_free(q->delta->changes);
	q->delta->changes = NIL;
	foreach(lc, q->delta->answered)
		kyber_change_release(lfirst(lc));
	list_free(q->delta->answered);
	q->delta->answered = NIL;
	for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
	{
		foreach(lc, q->delta->sec_changes[s])
			kyber_change_release(lfirst(lc));
		list_free(q->delta->sec_changes[s]);
		q->delta->sec_changes[s] = NIL;
		foreach(lc, q->delta->corr_answered[s])
			kyber_change_release(lfirst(lc));
		list_free(q->delta->corr_answered[s]);
		q->delta->corr_answered[s] = NIL;
	}
}

/* A query leaves the delta path, or goes. */
static void offload_check_cancel(LiveQuery *q);

static void
delta_leave(LiveQuery *q)
{
	DeltaQuery *d = q->delta;

	if (d == NULL)
		return;
#if HAVE_KYBER_CORE
	ring_delta_unindex(q);
#endif
	delta_forget(q);
	if (d->check_queued)
		dlist_delete(&d->check_node);
	if (d->owed)
		dlist_delete(&d->owed_node);
	offload_check_cancel(q);
	if (d->in_rounds)
		dlist_delete(&d->rounds_node);
	if (d->suspect)
		suspects = list_delete_ptr(suspects, q);
	kyber_groups_free(d->groups);
	kyber_members_free(d->members);
	for (int s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		kyber_members_free(d->corr[s]);
	if (d->others)
		pfree(d->others);
	pfree(d);
	q->delta = NULL;
	on_path--;
}

/* One more read beside the driving table, by its keyed hash, among those a query's read set holds. */
static void
delta_add_other(DeltaQuery *d, RowHash h)
{
	if (d->nothers == d->maxothers)
	{
		d->maxothers = Max(8, d->maxothers * 2);
		d->others = d->others ? repalloc(d->others, sizeof(RowHash) * d->maxothers) : MemoryContextAlloc(delta_cxt, sizeof(RowHash) * d->maxothers);
	}
	d->others[d->nothers++] = h;
}

/*
 * Whether a probe's read beside the driving table, `len` bytes more on top of `pending` this turn's probes add, still fits the query's read set: what probes add since its last run may be as much as that run read, and at least EXTEND_FLOOR, so a read set grows by its join partners' reads to twice a run's at most before a run makes it again, and that run's cost is spread over as many probes as its read set has room for.
 */
#define EXTEND_FLOOR 8192

static bool
extend_room(DeltaQuery *d, int pending, int len)
{
	return (int64) d->extended + pending + len <= Max(d->query->readset_len, EXTEND_FLOOR);
}

static uint64
key_hash(const char *key, int len)
{
	return hash_bytes_extended((const unsigned char *) key, len, 0);
}

/* The statement with this text, made when no query runs it yet; the caller holds a reference to it. */
static Statement *
statement_ref(const char *text)
{
	Size		len = strlen(text);
	uint64		hash = key_hash(text, len);
	bool		found;
	StatementEntry *e = hash_search(statements, &hash, HASH_ENTER, &found);
	ListCell   *lc;
	MemoryContext old;
	Statement  *st;

	if (!found)
		e->statements = NIL;
	foreach(lc, e->statements)
	{
		st = lfirst(lc);
		if (strcmp(st->text, text) == 0)
		{
			st->refs++;
			return st;
		}
	}
	old = MemoryContextSwitchTo(worker_cxt);
	st = palloc(offsetof(Statement, text) + len + 1);
	st->hash = hash;
	st->refs = 1;
	st->logged[0] = st->logged[1] = 0;
	memcpy(st->text, text, len + 1);
	e->statements = lappend(e->statements, st);
	MemoryContextSwitchTo(old);
	return st;
}

static void
statement_unref(Statement *st)
{
	StatementEntry *e;

	if (--st->refs > 0)
		return;
	e = hash_search(statements, &st->hash, HASH_FIND, NULL);
	e->statements = list_delete_ptr(e->statements, st);
	if (e->statements == NIL)
		hash_search(statements, &st->hash, HASH_REMOVE, NULL);
	pfree(st);
}

static void key_part(StringInfo k, const char *v);
static bool statement_folds(SPIPlanPtr plan);
static void note_calls(KeptPlan *k, SPIPlanPtr fresh);

/* A query lets go of its kept plan; the last to hold one frees it. */
static void
release_kept(LiveQuery *q)
{
	KeptPlan   *k = q->kept;
	PlanBucket *b;

	if (k == NULL)
		return;
	q->kept = NULL;
	if (--k->refs > 0)
		return;
	if (k->plan)
		free_kept_plan(k->plan);
	if (k->wide)
		free_kept_plan(k->wide);
	if (k->delta)
		free_delta_plan(k->delta);
	nkept--;
	b = hash_search(kept_plans, &k->hash, HASH_FIND, NULL);
	if (b)
	{
		b->plans = list_delete_ptr(b->plans, k);
		if (b->plans == NIL)
			hash_search(kept_plans, &k->hash, HASH_REMOVE, NULL);
	}
	b = hash_search(kept_statements, &k->statement_hash, HASH_FIND, NULL);
	if (b)
	{
		b->plans = list_delete_ptr(b->plans, k);
		if (b->plans == NIL)
			hash_search(kept_statements, &k->statement_hash, HASH_REMOVE, NULL);
	}
	if (k->relations)
		pfree(k->relations);
	if (k->calls)
		pfree(k->calls);
	pfree(k->ptypes);
	pfree(k->key);
	pfree(k);
}

/* What identifies a kept plan's statement: its role, text and settings. With `any_identity`, a placeholder setting counts by its name; returns whether one did. */
static bool
statement_key(StringInfo key, LiveQuery *q, bool any_identity)
{
	bool		left_out = false;
	int			i;

	appendStringInfo(key, "%u;", q->role);
	key_part(key, q->query);
	for (i = 0; i + 1 < q->nsettings; i += 2)
	{
		/* A throttle says when a query runs, never how: queries of every throttle share a plan, and its families. */
		if (q->settings[i] && pg_strcasecmp(q->settings[i], "kyber.throttle") == 0)
			continue;
		key_part(key, q->settings[i]);
		if (any_identity && q->settings[i] && q->settings[i + 1] && (GetConfigOptionFlags(q->settings[i], true) & GUC_CUSTOM_PLACEHOLDER))
		{
			appendStringInfoString(key, "*;");
			left_out = true;
		}
		else
			key_part(key, q->settings[i + 1]);
	}
	return left_out;
}

/* What identifies a kept plan: its statement's key (statement_key), then the parameters' types. */
static void
types_key(StringInfo key, int n, Oid *types)
{
	int			i;

	appendStringInfo(key, "%d;", n);
	for (i = 0; i < n; i++)
		appendStringInfo(key, "%u;", types[i]);
}

/*
 * A fresh parse inferred these parameter types: the query keeps them, and holds the kept plan of its statement, role and settings with these types, made at its next run. `plan` is that fresh parse: where it could fold a setting's value, each value keeps a plan of its own.
 */
static void
keep_types(LiveQuery *q, int n, Oid *types, SPIPlanPtr plan)
{
	StringInfoData key;
	uint64		hash;
	PlanBucket *b;
	bool		found;
	ListCell   *lc;
	KeptPlan   *k = NULL;
	MemoryContext old;
	bool		any_identity;
	bool		folds = statement_folds(plan);
	int			statement_len;

	initStringInfo(&key);
	any_identity = statement_key(&key, q, true);
	if (any_identity && folds)
	{
		any_identity = false;
		resetStringInfo(&key);
		(void) statement_key(&key, q, false);
	}
	statement_len = key.len;
	types_key(&key, n, types);
	if (q->kept && q->kept->keylen == key.len && memcmp(q->kept->key, key.data, key.len) == 0)
	{
		q->kept->folds = folds;
		pfree(key.data);
		return;
	}
	release_kept(q);
	old = MemoryContextSwitchTo(q->cxt);
	if (q->ptypes)
		pfree(q->ptypes);
	q->nptypes = n;
	q->ptypes = palloc(sizeof(Oid) * Max(n, 1));
	memcpy(q->ptypes, types, sizeof(Oid) * n);
	MemoryContextSwitchTo(old);

	hash = hash_bytes_extended((const unsigned char *) key.data, key.len, 0);
	b = hash_search(kept_plans, &hash, HASH_ENTER, &found);
	if (!found)
		b->plans = NIL;
	foreach(lc, b->plans)
	{
		KeptPlan   *c = lfirst(lc);

		if (c->keylen == key.len && memcmp(c->key, key.data, key.len) == 0)
			k = c;
	}
	if (k == NULL)
	{
		k = MemoryContextAllocZero(worker_cxt, sizeof(KeptPlan));
		k->key = MemoryContextAlloc(worker_cxt, key.len);
		memcpy(k->key, key.data, key.len);
		k->keylen = key.len;
		k->hash = hash;
		k->statement_len = statement_len;
		k->statement_hash = hash_bytes_extended((const unsigned char *) key.data, statement_len, 0);
		k->nptypes = n;
		k->ptypes = MemoryContextAlloc(worker_cxt, sizeof(Oid) * Max(n, 1));
		memcpy(k->ptypes, types, sizeof(Oid) * n);
		k->any_identity = any_identity;
		nkept++;
		old = MemoryContextSwitchTo(worker_cxt);
		b->plans = lappend(b->plans, k);
		b = hash_search(kept_statements, &k->statement_hash, HASH_ENTER, &found);
		if (!found)
			b->plans = NIL;
		b->plans = lappend(b->plans, k);
		MemoryContextSwitchTo(old);
	}
	k->folds = folds;
	k->refs++;
	q->kept = k;
	pfree(key.data);
}

#if HAVE_KYBER_CORE
static void ring_filter_unlist(LiveQuery *q);
static void ring_pending_list(LiveQuery *q);
static void ring_pending_unlist(LiveQuery *q);
#endif

static void offload_cancel(LiveQuery *q);

/* A query and every subscription on it. */
static void
drop_query(LiveQuery *q)
{
	uint64		hash = key_hash(q->key, q->keylen);
	KeyEntry   *k = hash_search(keys, &hash, HASH_FIND, NULL);
	ListCell   *lc;

	foreach(lc, q->members)
	{
		Sub		   *s = lfirst(lc);

		hash_search(subs, &s->id, HASH_REMOVE, NULL);
		pfree(s);
	}
	if (k)
	{
		k->queries = list_delete_ptr(k->queries, q);
		if (k->queries == NIL)
			hash_search(keys, &hash, HASH_REMOVE, NULL);
	}
	clear_dirty(q);
	offload_cancel(q);
#if HAVE_KYBER_CORE
	clear_settle(q);
#endif
	delta_leave(q);
	release_kept(q);
	if (q->coarse)
	{
		ncoarse--;
		coarse_changed = true;
	}
#if HAVE_KYBER_CORE
	ring_filter_unlist(q);
	ring_pending_unlist(q);
	if (q->in_ring_coarse)
		dlist_delete(&q->ring_coarse_node);
	if (using_core_ring)
		KyberWatchUnregister((uint64) q->id);
	else
#endif
	if (dctx != NULL)
		kyber_decoder_drop(dctx, q->id);
	held -= q->bytes;
	hash_search(queries, &q->id, HASH_REMOVE, NULL);
	statement_unref(q->statement);
	MemoryContextDelete(q->cxt);
}

/* A subscription; its query goes with its last one. */
static void
drop_sub(Sub *s)
{
	LiveQuery	   *q = s->query;

	hash_search(subs, &s->id, HASH_REMOVE, NULL);
	q->members = list_delete_ptr(q->members, s);
	pfree(s);
	/* Who may read its statement in the report follows who subscribes. */
	if (q->coarse)
		coarse_changed = true;
	if (q->members == NIL)
		drop_query(q);
}

/*
 * The next xid when decoding last started reading. A 32-bit xid is only known relative to one near it, and a query on the delta path, or on a table no commit writes, can keep the snapshot of its one run for longer than that: 2^31 xids later, in any database of the server, a commit reads as older than the snapshot, as if the snapshot showed it, and no query would ever hear of it again. So snapshots are kept in 64 bits. The commits they are compared with are decoded now, and within 2^31 xids of this: a slot's catalog_xmin holds back wraparound.
 */
static uint64 xid_near = 0;

static inline uint64
full_xid(TransactionId xid)
{
	return xid_near + (int64) (int32) (xid - (TransactionId) xid_near);
}

static bool
snapshot_shows(LiveQuery *q, TransactionId xid)
{
	uint64		full = full_xid(xid);
	int			i;

	if (full < q->xmin)
		return true;
	if (full >= q->xmax)
		return false;
	for (i = 0; i < q->nxip; i++)
		if (q->xip[i] == xid)
			return false;
	return true;
}

/* A 32-bit xid as pg_current_xact_id() prints it. */
static void
append_full_xid(StringInfo s, TransactionId xid, FullTransactionId next)
{
	uint64		epoch = EpochFromFullTransactionId(next);

	if (xid > XidFromFullTransactionId(next) && epoch > 0)
		epoch--;
	appendStringInfoChar(s, '"');
	kyber_append_uint(s, (epoch << 32) | xid);
	appendStringInfoChar(s, '"');
}

/* How many passes in a row a batch waits for decoding to catch up with its snapshot (run_batch), and the most it waits before it runs all the same. */
#define CATCH_UP_PASSES 4
static int	catch_up_waits = 0;
/* Whether this batch's catch-up decoded every commit its snapshot shows, so that its runs name every commit they show. */
static bool batch_caught_up = false;

/*
 * A list of commits by xid, as a query's `txids` and `late` and a channel's queued ones are: in xid order, each once.
 * A query can wait through thousands of commits, and a list searched from the front made each of them cost a pass over
 * the ones before: the worker fell behind, its queries waited longer, and their lists grew. In order, adding one is a
 * search, and joining or meeting two is one walk. Commits come near xid order, so most go at the end. A list spans far
 * fewer than 2^31 xids, over which xids compare as TransactionIdPrecedes does.
 */
static inline int
xid_cmp(TransactionId a, TransactionId b)
{
	int32		d = (int32) (a - b);

	return d < 0 ? -1 : d > 0;
}

/*
 * Room for one more xid in `xids`: a full list doubles, as a List does on a release build. A Postgres built with
 * DEBUG_LIST_MEMORY_USAGE, as the crash hunt's is, grows a List by one cell at a time and copies it each time, so a query
 * holding thousands of commits made each one after them cost a copy of them all, and a worker behind its commits fell
 * further behind.
 */
static List *
xids_room(List *xids)
{
	ListCell   *cells;

	if (xids == NIL || xids->length < xids->max_length)
		return xids;
	cells = MemoryContextAlloc(GetMemoryChunkContext(xids), sizeof(ListCell) * xids->length * 2);
	memcpy(cells, xids->elements, sizeof(ListCell) * xids->length);
	if (xids->elements != xids->initial_elements)
		pfree(xids->elements);
	xids->elements = cells;
	xids->max_length = xids->length * 2;
	return xids;
}

/* Appends `xid` to `xids`, whatever is already there. */
static List *
xids_append(List *xids, TransactionId xid)
{
	return lappend_int(xids_room(xids), (int) xid);
}

/* Adds `xid` to `xids` unless it is there. */
static List *
xids_add(List *xids, TransactionId xid)
{
	int			lo = 0;
	int			hi = list_length(xids);

	if (hi > 0 && xid_cmp((TransactionId) llast_int(xids), xid) >= 0)
	{
		while (lo < hi)
		{
			int			mid = lo + (hi - lo) / 2;
			int			c = xid_cmp((TransactionId) list_nth_int(xids, mid), xid);

			if (c == 0)
				return xids;
			if (c < 0)
				lo = mid + 1;
			else
				hi = mid;
		}
		return list_insert_nth_int(xids_room(xids), lo, (int) xid);
	}
	return xids_append(xids, xid);
}

/* The xids of both: `a` itself where it holds every one of `b`, as it does for each query after the first that a commit reached on a channel, else a new list. */
static List *
xids_union(List *a, List *b)
{
	List	   *both;
	int			i = 0;
	int			j = 0;
	int			k = 0;
	int			na = list_length(a);
	int			nb = list_length(b);

	while (i < na && j < nb)
	{
		int			c = xid_cmp((TransactionId) list_nth_int(a, i), (TransactionId) list_nth_int(b, j));

		if (c > 0)
			break;
		i++;
		if (c == 0)
			j++;
	}
	if (j == nb)
		return a;
	/* Room for both, in one list, filled in again in order. */
	both = list_concat_copy(a, b);
	i = j = 0;
	while (i < na || j < nb)
	{
		int			c = i == na ? 1 : j == nb ? -1 : xid_cmp((TransactionId) list_nth_int(a, i), (TransactionId) list_nth_int(b, j));

		lfirst_int(list_nth_cell(both, k++)) = c <= 0 ? list_nth_int(a, i) : list_nth_int(b, j);
		if (c <= 0)
			i++;
		if (c >= 0)
			j++;
	}
	return list_truncate(both, k);
}

/* Whether a commit `snap` shows is in both. */
static bool
xids_meet_shown(List *a, List *b, Snapshot snap)
{
	int			i = 0;
	int			j = 0;
	int			na = list_length(a);
	int			nb = list_length(b);

	while (i < na && j < nb)
	{
		TransactionId x = (TransactionId) list_nth_int(a, i);
		int			c = xid_cmp(x, (TransactionId) list_nth_int(b, j));

		if (c == 0 && !XidInMVCCSnapshot(x, snap))
			return true;
		if (c <= 0)
			i++;
		if (c >= 0)
			j++;
	}
	return false;
}

/* The queries with commits to name in a delivery of their own (name_late), by id, in the worker's context. */
static List *late_queries = NIL;

/* A commit its last run showed, which decoding reached only after the run. */
static void
note_late(LiveQuery *q, TransactionId xid)
{
	MemoryContext old;

	if (q->late == NIL)
	{
		int64	   *id;

		old = MemoryContextSwitchTo(worker_cxt);
		id = palloc(sizeof(int64));
		*id = q->id;
		late_queries = lappend(late_queries, id);
		MemoryContextSwitchTo(old);
	}
	old = MemoryContextSwitchTo(q->cxt);
	q->late = xids_add(q->late, xid);
	MemoryContextSwitchTo(old);
}

/*
 * A commit reached a query: dirty, unless its last run already showed it. A commit is reported
 * again while a run's snapshot does not show it yet, so each is kept once. `delta` says the worker
 * holds every change of it that reached the query; any other commit only a run can answer.
 */
static void
on_hit(int64 id, TransactionId xid, XLogRecPtr lsn, bool delta)
{
	LiveQuery	   *q = get_query(id);
	MemoryContext old;


	if (q == NULL || q->dead)
		return;
	/* A commit a check had not decoded may be why it differed. */
	if (q->delta && q->delta->suspect && lsn <= q->delta->suspect_lsn)
		q->delta->suspect_hit = true;
	if (q->result != NULL && snapshot_shows(q, xid))
	{
		/*
		 * Its last run showed this commit, which reached it but was decoded after the run: the run did not name it. A
		 * batch decodes what its snapshot shows before its runs (probe_catch_up), so this is a commit that came when it
		 * could not, as while a catalog change is on its way through decoding.
		 */
		note_late(q, xid);
		return;
	}
	/* A subscription with a result may be waiting on this commit, so it no longer waits only for room. */
	q->held = false;
	mark_dirty(q);
	if (!delta && q->delta)
	{
		delta_forget(q);
		q->delta->rerun = q->delta->lost = true;
	}
#if HAVE_KYBER_CORE
	if (using_core_ring && !delta)
		ring_pending_list(q);
#endif
	if (XLogRecPtrIsInvalid(q->pending) || lsn < q->pending)
		q->pending = lsn;
	/*
	 * A commit decoded before this query's read set was registered, and reported now because its run
	 * did not show it (report_recent in decoder.c): the worker said it was past that commit, and a
	 * client that sees it now waits for this query's run. This comes before the run's result is
	 * delivered, so no client that has it reads the position from before.
	 */
	SpinLockAcquire(&shared->mutex);
	if (my_db->processed >= lsn)
		my_db->processed = lsn - 1;
	/* The floors were made from where it was: until the next are, no channel goes by them past this commit. */
	if (my_db->processed_free >= lsn)
		my_db->processed_free = lsn - 1;
	SpinLockRelease(&shared->mutex);
	old = MemoryContextSwitchTo(q->cxt);
	q->txids = xids_add(q->txids, xid);
	MemoryContextSwitchTo(old);
}

static void
worker_prepare_write(LogicalDecodingContext *ctx, XLogRecPtr lsn, TransactionId xid, bool last_write)
{
	resetStringInfo(ctx->out);
}

/* The plugin's lines, read in the same process: `H <xid> <lsn> <query>[d],<query>[d]`. */
static void
worker_write(LogicalDecodingContext *ctx, XLogRecPtr lsn, TransactionId xid, bool last_write)
{
	char	   *line = ctx->out->data;
	char	   *p;
	TransactionId hit;
	uint64		hi,
				lo;
	XLogRecPtr	end;

	if (line[0] != 'H')
		return;
	hit = (TransactionId) strtoul(line + 2, &p, 10);
	hi = strtoul(p + 1, &p, 16);
	lo = strtoul(p + 1, &p, 16);
	end = (XLogRecPtr) ((hi << 32) | lo);
	while (p && *p)
	{
		int64		id;
		bool		delta = false;

		while (*p == ' ' || *p == ',')
			p++;
		if (!*p)
			break;
		id = strtoll(p, &p, 10);
		if (*p == 'd')
		{
			delta = true;
			p++;
		}
		on_hit(id, hit, end, delta);
	}
}

/* How far decoding can read: what was flushed, or on a standby what was replayed, so a commit it reads is visible. */
static XLogRecPtr
flush_ptr(void)
{
	if (in_recovery)
		return GetXLogReplayRecPtr(NULL);
#if PG_VERSION_NUM >= 150000
	return GetFlushRecPtr(NULL);
#else
	return GetFlushRecPtr();
#endif
}

/*
 * Reads a page of WAL for decoding. A record can begin before the flush position and end past it: the
 * WAL writer flushes the pages it has filled, and a transaction still open wrote the rest. Postgres's
 * own reader would then wait for another backend to flush the rest, perhaps the very client that
 * waits on this worker inside that transaction, until the next record anyone logs. The worker flushes
 * the record itself, as kyber.position() does: every byte of it is reserved, so the flush comes at once
 * (and goes no further than what is reserved, which no flush can pass).
 * A standby's replay position is always at a record's end.
 */
static int
read_worker_page(XLogReaderState *state, XLogRecPtr targetPagePtr, int reqLen, XLogRecPtr targetRecPtr, char *cur_page)
{
	if (!in_recovery && targetPagePtr + reqLen > flush_ptr())
		XLogFlush(Min(targetPagePtr + reqLen, kyber_insert_end()));
#if PG_VERSION_NUM >= 170000
	/*
	 * The page the flushed WAL ends in is read again at every pass, as it fills. From 17 Postgres
	 * copies it from its WAL buffers, where it was just written, rather than from its file: up to
	 * what is flushed, on the timeline the reader's earlier pages settled (none on a standby, where
	 * WALReadFromBuffers declines), and only whole, the file being the answer otherwise.
	 *
	 * The reader takes a page it is given as one of the segment it names, and reads the next from
	 * its file by the segment it keeps open, which only WALRead moves on. A page from the buffers in
	 * another segment closes that file, or the next read from a file would take a page of the last
	 * segment for one of this.
	 */
	if (!in_recovery)
	{
		XLogRecPtr	upto = flush_ptr();

		if (targetPagePtr + reqLen <= upto && targetPagePtr + XLOG_BLCKSZ > upto)
		{
			Size		count = upto - targetPagePtr;

			if (WALReadFromBuffers(cur_page, targetPagePtr, count, state->currTLI) == count)
			{
				if (state->seg.ws_file >= 0 && !XLByteInSeg(targetPagePtr, state->seg.ws_segno, state->segcxt.ws_segsize))
					state->routine.segment_close(state);
				return (int) count;
			}
		}
	}
#endif
	return read_local_xlog_page(state, targetPagePtr, reqLen, targetRecPtr, cur_page);
}

static void clear_decoding_flag(void);

/*
 * Lets this process load the plugin for as long as it makes its decoding contexts, whatever the
 * server's output_plugin_libraries lists (the setting exists from the minor releases of 2026 on).
 * The list says what a user with the replication privilege may load, while this process has run this
 * library since it started, and only a superuser can create the extension, who could set the list anyway.
 * A reset ends it with nothing left over: a reload still reaches the list, and a rerun's query reads and is
 * held to the server's own.
 */
static void
allow_plugin(void)
{
	const char *list = GetConfigOption("output_plugin_libraries", true, false);

	if (list != NULL)
		SetConfigOption("output_plugin_libraries", list[0] ? psprintf("%s, kyber", list) : "kyber", PGC_SUSET, PGC_S_SESSION);
}

static void
disallow_plugin(void)
{
	if (GetConfigOption("output_plugin_libraries", true, false) != NULL)
		SetConfigOption("output_plugin_libraries", NULL, PGC_SUSET, PGC_S_SESSION);
}

/* What the worker does about its slot, for whoever asks. */
static void
set_slot_state(SlotState state)
{
	SpinLockAcquire(&shared->mutex);
	my_db->slot = state;
	my_db->slot_since = GetCurrentTimestamp();
	if (state == SLOT_READY)
		my_db->gear = using_core_ring ? 2 : 1;
	SpinLockRelease(&shared->mutex);
}

/*
 * Waits for the slot of the worker before this one to go, which it does on its way out; takes away one
 * nobody holds, which no worker leaves.
 */
static void
wait_for_old_slot(const char *name)
{
	for (;;)
	{
		ReplicationSlot *slot;
		bool		active = false;

		LWLockAcquire(ReplicationSlotControlLock, LW_SHARED);
		slot = SearchNamedReplicationSlot(name, false);
		if (slot != NULL)
		{
			SpinLockAcquire(&slot->mutex);
			active = SLOT_ACTIVE(slot);
			SpinLockRelease(&slot->mutex);
		}
		LWLockRelease(ReplicationSlotControlLock);
		if (slot == NULL)
			return;
		if (!active)
		{
			ReplicationSlotDrop(name, true);
			return;
		}
		(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 10, PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);
		CHECK_FOR_INTERRUPTS();
	}
}

/* A wait for a slot that no client has asked after for a lease ends: nobody wants it, and it holds WAL. */
static TimeoutId abandon_timeout;

static void
abandon_check(void)
{
	int			save_errno = errno;

	if (GetCurrentTimestamp() - (TimestampTz) pg_atomic_read_u64(&my_db->client_seen) > KYBER_LEASE_SECONDS * USECS_PER_SEC)
		kill(MyProcPid, SIGTERM);
	else
		enable_timeout_after(abandon_timeout, 1000);
	errno = save_errno;
}

/*
 * The reader routines a decoding context was made with, set again. A fork can swap them in every
 * context it starts: Neon's library does once its safekeepers are set, on a read replica as on a
 * primary, and its reader waits for a safekeeper that only a primary's WAL proposer names, so on a
 * replica a slot was never made. The worker's slot is temporary and made after this server started,
 * so every byte it decodes is in this server's pg_wal, which the slot holds.
 */
static void
keep_own_reader(XLogReaderState *reader, XLogPageReadCB page_read)
{
	reader->routine.page_read = page_read;
	reader->routine.segment_open = wal_segment_open;
	reader->routine.segment_close = wal_segment_close;
}

/*
 * The slot. Temporary: nothing of it outlives its worker, or is left for a server restarted without
 * kyber, with wal_level = replica, under pg_upgrade or as a copy of the cluster, and it holds WAL only
 * while its worker reads it. Making it waits for every transaction running now to end, which only a
 * transaction left open makes long, and clients can see. That wait is also why no commit behind where
 * decoding starts can be invisible to a first run: each has left the proc array by then.
 */
static void
make_slot(const char *name)
{
	LogicalDecodingContext *init;

	abandon_timeout = RegisterTimeout(USER_TIMEOUT, abandon_check);
	enable_timeout_after(abandon_timeout, 1000);
	wait_for_old_slot(name);
#if PG_VERSION_NUM >= 190000
	ReplicationSlotCreate(name, true, RS_TEMPORARY, false, false, false, false);
	/*
	 * At wal_level = replica the first logical slot switches logical WAL on, and nothing errors if it
	 * is not asked to: it waits for every process to absorb a barrier.
	 */
	set_slot_state(SLOT_ENABLING);
	EnsureLogicalDecodingEnabled();
#elif PG_VERSION_NUM >= 170000
	ReplicationSlotCreate(name, true, RS_TEMPORARY, false, false, false);
#else
	ReplicationSlotCreate(name, true, RS_TEMPORARY, false);
#endif
	set_slot_state(SLOT_MAKING);
#if PG_VERSION_NUM >= 190000
	init = CreateInitDecodingContext("kyber", NIL, false, false, InvalidXLogRecPtr,
									 XL_ROUTINE(.page_read = read_local_xlog_page,
												.segment_open = wal_segment_open,
												.segment_close = wal_segment_close),
									 NULL, NULL, NULL);
#else
	init = CreateInitDecodingContext("kyber", NIL, false, InvalidXLogRecPtr,
									 XL_ROUTINE(.page_read = read_local_xlog_page,
												.segment_open = wal_segment_open,
												.segment_close = wal_segment_close),
									 NULL, NULL, NULL);
#endif
	keep_own_reader(init->reader, read_local_xlog_page);
	DecodingContextFindStartpoint(init);
	FreeDecodingContext(init);
	disable_timeout(abandon_timeout, false);
}

static void
start_decoding(void)
{
	char		name[NAMEDATALEN];
	MemoryContext old;
	TransactionId settled_xmin;

#if HAVE_KYBER_CORE
	if (!in_recovery && pg_strcasecmp(kyber_core_mode, "logical") != 0)
	{
		old = MemoryContextSwitchTo(worker_cxt);
		ring_buf_cxt = AllocSetContextCreate(worker_cxt, "kyber ring buffer", ALLOCSET_SMALL_SIZES);
		ring_buf = MemoryContextAlloc(ring_buf_cxt, KYBER_WORKER_RING_BUF);
		MemoryContextSwitchTo(old);
		KyberRingSetEnabled(MyDatabaseId, true);
		ring_cursor = KyberRingWritePos();
		ring_lsn = kyber_insert_end();
		/* A transaction given its xid from here on commits with the ring on, and marks its slot (ring_unframed). */
		unframed_from = U64FromFullTransactionId(ReadNextFullTransactionId());
		using_core_ring = true;
		set_slot_state(SLOT_READY);
		return;
	}
#endif

#if PG_VERSION_NUM >= 190000
	CheckLogicalDecodingRequirements(false);
#else
	CheckLogicalDecodingRequirements();
#endif
	allow_plugin();
	snprintf(name, sizeof(name), SLOT_PREFIX "%u", MyDatabaseId);
	make_slot(name);
	old = MemoryContextSwitchTo(worker_cxt);
	dctx = CreateDecodingContext(InvalidXLogRecPtr, NIL, false,
								 XL_ROUTINE(.page_read = read_worker_page,
											.segment_open = wal_segment_open,
											.segment_close = wal_segment_close),
								 worker_prepare_write, worker_write, NULL);
	keep_own_reader(dctx->reader, read_worker_page);
	MemoryContextSwitchTo(old);
	disallow_plugin();
	confirmed = MyReplicationSlot->data.confirmed_flush;
	worker_slot = MyReplicationSlot;
	/*
	 * The oldest transaction running now, on a standby too: whatever the snapshot builder missed had ended before its consistent point, which took every transaction older than it ending.
	 */
	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	settled_xmin = GetLatestSnapshot()->xmin;
	CommitTransactionCommand();
	kyber_decoder_settle(dctx, settled_xmin, confirmed);
	XLogBeginRead(dctx->reader, MyReplicationSlot->data.restart_lsn);
	clear_decoding_flag();
	set_slot_state(SLOT_READY);
}

/*
 * Takes back the flag that creating a decoding context sets (PROC_IN_LOGICAL_DECODING). A process
 * with it is left out of the horizons vacuum goes by, so a rerun's snapshot would not hold back the
 * rows it reads. Decoding needs no flag (the SQL functions that decode never set it): the worker
 * holds no xmin while it decodes.
 */
static void
clear_decoding_flag(void)
{
	LWLockAcquire(ProcArrayLock, LW_EXCLUSIVE);
	MyProc->statusFlags &= ~PROC_IN_LOGICAL_DECODING;
	ProcGlobal->statusFlags[MyProc->pgxactoff] = MyProc->statusFlags;
	LWLockRelease(ProcArrayLock);
}

/*
 * Reads and decodes the WAL up to `end`. The reader keeps memory between records, allocated as it reads in whatever context is current: on 14 the buffers of a record's data, reused by every later record, and from 15 a record past its decode buffer. So it reads in the decoding context, which lasts as long as the reader, and never in a batch's, whose end would leave the next record written into freed memory. A standby decodes only outside a transaction (standby_caught_up).
 */
static void
decode_to(XLogRecPtr end)
{
	while (dctx->reader->EndRecPtr < end)
	{
		char	   *errm = NULL;
		MemoryContext old = MemoryContextSwitchTo(dctx->context);
		XLogRecord *record = XLogReadRecord(dctx->reader, &errm);

		MemoryContextSwitchTo(old);
		if (errm)
			elog(ERROR, "kyber: could not read the WAL: %s", errm);
		if (record != NULL)
		{
			Assert(!in_recovery || !IsTransactionState());
			/* A record can replay a transaction's messages: one it forgets does so with no callback around it. */
			kyber_invalidations_seen();
			LogicalDecodingProcessRecord(dctx, dctx->reader);
		}
		CHECK_FOR_INTERRUPTS();
	}
}

#if HAVE_KYBER_CORE
/*
 * The keys of a change to q's driving table, both its rows', stay in the ring's index until q's next run
 * (ring_delta_note_key). A key worked out only in a transaction (a type whose send function is not one of the
 * pure built-ins) cannot be here, between transactions: the whole table reaches q until then instead, as a table
 * its probes read does. False where q holds as many of either as it may, which a run answers.
 */
static bool
ring_delta_note_change(LiveQuery *q, DeltaPlan *plan, Oid relid, HeapTuple oldp, HeapTuple newp)
{
	HeapTuple	rows[2] = {oldp, newp};
	StringInfoData key;
	bool		ok = true;

	ring_delta_ensure();
	initStringInfo(&key);
	for (int t = 0; t < 2 && ok; t++)
	{
		if (rows[t] == NULL)
			continue;
		if (kyber_delta_tuple_key(plan, -1, rows[t], &key))
			ok = ring_delta_note_key(q, relid, hash_bytes_extended((const unsigned char *) key.data, key.len, 0));
		else
			ok = ring_delta_note_probed(q, relid);
	}
	pfree(key.data);
	return ok;
}

/*
 * Queries that a frame reached by a WatchLock with only rows a filter of theirs refuses (ring_filter_dropped), by the
 * file of the filter's table: until each one's next run, every change to the table reaches that filter, as a WatchLock
 * on the whole table would.
 */
typedef struct RingFilterWatch
{
	uint32		relnumber;
	int			n;
	int			room;
	int64	   *ids;
} RingFilterWatch;

static HTAB *ring_filter_watch = NULL;

/* q's filters let go of the lists they are on: it ended, or a run made them again. */
static void
ring_filter_unlist(LiveQuery *q)
{
	for (KyberHybridFilter *f = q->hybrid_filter; f != NULL; f = f->next)
	{
		RingFilterWatch *w;

		if (!f->listed)
			continue;
		w = ring_filter_watch ? hash_search(ring_filter_watch, &f->relnumber, HASH_FIND, NULL) : NULL;
		for (int i = 0; w != NULL && i < w->n; i++)
			if (w->ids[i] == q->id)
			{
				w->ids[i] = w->ids[--w->n];
				break;
			}
		f->listed = false;
		f->watched = false;
	}
}

static void
ring_filter_mark(LiveQuery *q, KyberHybridFilter *f)
{
	RingFilterWatch *w;
	bool		found;

	if (f->listed)
	{
		f->watched = true;
		return;
	}
	if (ring_filter_watch == NULL)
	{
		HASHCTL		ctl;

		memset(&ctl, 0, sizeof(ctl));
		ctl.keysize = sizeof(uint32);
		ctl.entrysize = sizeof(RingFilterWatch);
		ctl.hcxt = worker_cxt;
		ring_filter_watch = hash_create("kyber ring filter watch", 16, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	w = hash_search(ring_filter_watch, &f->relnumber, HASH_ENTER, &found);
	if (!found)
	{
		w->n = 0;
		w->room = 8;
		w->ids = MemoryContextAlloc(worker_cxt, sizeof(int64) * w->room);
	}
	else if (w->n == w->room)
	{
		w->room *= 2;
		w->ids = repalloc(w->ids, sizeof(int64) * w->room);
	}
	w->ids[w->n++] = q->id;
	f->listed = true;
	/* Last: a filter that says it is watched is listed. */
	f->watched = true;
}

/* Every filter of q's, where a frame could not be read whole. */
static void
ring_filter_mark_all(LiveQuery *q)
{
	for (KyberHybridFilter *f = q->hybrid_filter; f != NULL; f = f->next)
		if (!f->whole)
			ring_filter_mark(q, f);
}

/*
 * A frame reached q by a WatchLock, and every change it has to a table a filter of q's weighs is a row neither of whose
 * versions passes it: nothing to answer, but a WatchLock on a row's old version is not on its new one, and a HOT update
 * of that touches no index, so the row's next change would go unheard. Until q's next run records WatchLocks again,
 * each such row's key of a driving table reaches q on the delta path (ring_delta_note_change), and off it, past what
 * that holds, or on any other table, every change to the table reaches q's filter for it (ring_filter_mark). Nothing,
 * where its run locked the table whole, and nothing for a row its scan could not have read (hybrid_filter_read).
 */
static void
ring_filter_dropped(LiveQuery *q, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end)
{
	DeltaPlan  *plan = NULL;
	const Oid  *drels = NULL;
	int			ndrels = 0;
	const char *cp = changes_ptr;

	if (q == NULL || q->dead || q->hybrid_filter == NULL)
		return;
	if (q->delta != NULL && q->kept != NULL && q->kept->delta != NULL && q->result != NULL && q->result->keys != NULL)
	{
		plan = q->kept->delta;
		ndrels = kyber_delta_driving(plan, &drels);
	}
	for (uint32 i = 0; i < hdr->nchanges; i++)
	{
		KyberRingChangeHeader ch;
		HeapTupleData old_ht;
		HeapTupleData new_ht;
		HeapTuple	oldp;
		HeapTuple	newp;
		const char *old_ptr;
		const char *new_ptr;
		KyberHybridFilter *f;
		const RingCandidates *cands;
		bool		driving = false;

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
		{
			ring_filter_mark_all(q);
			return;
		}
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader));
		old_ptr = cp;
		if (cp + MAXALIGN(ch.old_len) > txn_end)
		{
			ring_filter_mark_all(q);
			return;
		}
		cp += MAXALIGN(ch.old_len);
		new_ptr = cp;
		if (cp + MAXALIGN(ch.new_len) > txn_end)
		{
			ring_filter_mark_all(q);
			return;
		}
		cp += MAXALIGN(ch.new_len);
		f = ring_filter_for(q, ch.relid, ch.relnumber);
		if (f == NULL || f->whole || f->watched)
			continue;
		/* Its scan never read a row that is not among them. */
		cands = ring_filter_candidates(f, hdr, changes_ptr, txn_end);
		if (cands != NULL && !ring_candidate(cands, i))
			continue;
		memset(&old_ht, 0, sizeof(old_ht));
		old_ht.t_len = ch.old_len;
		old_ht.t_data = (HeapTupleHeader) old_ptr;
		memset(&new_ht, 0, sizeof(new_ht));
		new_ht.t_len = ch.new_len;
		new_ht.t_data = (HeapTupleHeader) new_ptr;
		oldp = ch.old_len >= SizeofHeapTupleHeader ? &old_ht : NULL;
		newp = ch.new_len >= SizeofHeapTupleHeader ? &new_ht : NULL;
		if (!hybrid_filter_read(f, oldp, newp))
			continue;
		for (int j = 0; j < ndrels && !driving; j++)
			driving = drels[j] == f->relid;
		if (!driving || !ring_delta_note_change(q, plan, f->relid, oldp, newp))
			ring_filter_mark(q, f);
	}
}

static bool core_ring_try_delta(LiveQuery *q, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, XLogRecPtr ev_lsn, bool complete, bool *none);
static int	probe_cap_ms(LiveQuery *q);

/*
 * Queries a commit sent to a run, by the tables their last run read. A WatchLock is on the row version that run read,
 * and the next commit to that row writes the version after it, which no lock is on: the run to come shows that commit,
 * and nothing would name it there. Until each one's run records WatchLocks again (ring_keep_watches), every change to a
 * table it read names its commit to it, as decoding's read set, which holds keys and ranges rather than versions,
 * does. It costs the query nothing it was not owed: it runs once either way.
 */
static HTAB *ring_pending_watch = NULL;

static void
ring_pending_list(LiveQuery *q)
{
	if (q->ring_pending_rels != NULL || q->nwatched_rels == 0)
		return;
	if (ring_pending_watch == NULL)
	{
		HASHCTL		ctl;

		memset(&ctl, 0, sizeof(ctl));
		ctl.keysize = sizeof(uint32);
		ctl.entrysize = sizeof(RingFilterWatch);
		ctl.hcxt = worker_cxt;
		ring_pending_watch = hash_create("kyber ring pending watch", 16, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	/* Each list has room first: a query that says it is listed is listed under every table. */
	for (int i = 0; i < q->nwatched_rels; i++)
	{
		uint32		relid = q->watched_rels[i];
		bool		found;
		RingFilterWatch *w = hash_search(ring_pending_watch, &relid, HASH_ENTER, &found);

		if (!found)
		{
			w->n = 0;
			w->room = 0;
			w->ids = NULL;
		}
		if (w->n == w->room)
		{
			int			room = Max(8, w->room * 2);

			w->ids = w->ids ? repalloc(w->ids, sizeof(int64) * room) : MemoryContextAlloc(worker_cxt, sizeof(int64) * room);
			w->room = room;
		}
	}
	q->ring_pending_rels = MemoryContextAlloc(q->cxt, sizeof(Oid) * q->nwatched_rels);
	memcpy(q->ring_pending_rels, q->watched_rels, sizeof(Oid) * q->nwatched_rels);
	for (int i = 0; i < q->nwatched_rels; i++)
	{
		uint32		relid = q->watched_rels[i];
		RingFilterWatch *w = hash_search(ring_pending_watch, &relid, HASH_FIND, NULL);

		w->ids[w->n++] = q->id;
	}
	q->nring_pending_rels = q->nwatched_rels;
}

static void
ring_pending_unlist(LiveQuery *q)
{
	if (q->ring_pending_rels == NULL)
		return;
	for (int i = 0; i < q->nring_pending_rels; i++)
	{
		uint32		relid = q->ring_pending_rels[i];
		RingFilterWatch *w = hash_search(ring_pending_watch, &relid, HASH_FIND, NULL);

		for (int k = 0; w != NULL && k < w->n; k++)
			if (w->ids[k] == q->id)
			{
				w->ids[k] = w->ids[--w->n];
				break;
			}
		if (w != NULL && w->n == 0)
		{
			pfree(w->ids);
			hash_search(ring_pending_watch, &relid, HASH_REMOVE, NULL);
		}
	}
	pfree(q->ring_pending_rels);
	q->ring_pending_rels = NULL;
	q->nring_pending_rels = 0;
}

/* Every query a frame's changes name their commit to through ring_pending_watch, each once (`dispatched`). */
static void
ring_pending_hits(const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, XLogRecPtr ev_lsn, RingQidSet *dispatched)
{
	const char *cp = changes_ptr;

	for (uint32 i = 0; i < hdr->nchanges && hash_get_num_entries(ring_pending_watch) > 0; i++)
	{
		KyberRingChangeHeader ch;
		RingFilterWatch *w;
		uint32		relid;

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
			break;
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader));
		if (cp + MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len) > txn_end)
			break;
		cp += MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len);
		relid = ch.relid;
		w = hash_search(ring_pending_watch, &relid, HASH_FIND, NULL);
		for (int k = 0; w != NULL && k < w->n; k++)
		{
			int64		qid = w->ids[k];

			if (ring_qid_contains(dispatched, qid))
				continue;
			ring_qid_add(dispatched, qid, ring_dispatch_cxt);
			on_hit(qid, hdr->xid, ev_lsn, false);
		}
	}
}

/* Every query a frame's changes reach through ring_filter_watch, each once (`dispatched`), as a WatchLock's hit. */
static void
ring_filter_watch_hits(const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, XLogRecPtr ev_lsn, RingQidSet *dispatched)
{
	const char *cp = changes_ptr;

	for (uint32 i = 0; i < hdr->nchanges && hash_get_num_entries(ring_filter_watch) > 0; i++)
	{
		KyberRingChangeHeader ch;
		RingFilterWatch *w;
		uint32		relnumber;

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
			break;
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader));
		if (cp + MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len) > txn_end)
			break;
		cp += MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len);
		relnumber = (uint32) ch.relnumber;
		w = hash_search(ring_filter_watch, &relnumber, HASH_FIND, NULL);
		for (int k = 0; w != NULL && k < w->n;)
		{
			int64		qid = w->ids[k];
			LiveQuery  *q = get_query(qid);
			KyberHybridFilter *f = q != NULL ? ring_filter_for(q, InvalidOid, relnumber) : NULL;

			/* One that ended, or ran since, is let go of here. */
			if (q == NULL || q->dead || f == NULL || !f->watched)
			{
				if (f != NULL)
					f->listed = false;
				w->ids[k] = w->ids[--w->n];
				continue;
			}
			k++;
			if (ring_qid_contains(dispatched, qid))
				continue;
			ring_qid_add(dispatched, qid, ring_dispatch_cxt);
			if (core_ring_hit_matches(qid, hdr, changes_ptr, txn_end))
			{
				bool		none = false;
				bool		as_delta = core_ring_try_delta(q, hdr, changes_ptr, txn_end, ev_lsn, false, &none);

				if (!none)
					on_hit(qid, hdr->xid, ev_lsn, as_delta);
			}
		}
		if (w != NULL && w->n == 0)
		{
			pfree(w->ids);
			hash_search(ring_filter_watch, &relnumber, HASH_REMOVE, NULL);
		}
	}
}

/*
 * The queries whose WatchLocks found no room (ring_keep_watches): a frame's change to any table one read reaches it, as
 * a change its WatchLocks met would.
 */
static void
ring_coarse_hits(const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, XLogRecPtr ev_lsn, RingQidSet *dispatched)
{
	dlist_mutable_iter iter;

	dlist_foreach_modify(iter, &ring_coarse_queries)
	{
		LiveQuery  *q = dlist_container(LiveQuery, ring_coarse_node, iter.cur);
		const char *cp = changes_ptr;
		bool		touched = false;

		if (q->dead || ring_qid_contains(dispatched, q->id))
			continue;
		for (uint32 i = 0; i < hdr->nchanges && !touched; i++)
		{
			KyberRingChangeHeader ch;

			if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
				break;
			memcpy(&ch, cp, sizeof(ch));
			cp += MAXALIGN(sizeof(KyberRingChangeHeader)) + MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len);
			for (int k = 0; k < q->nwatched_rels && !touched; k++)
				touched = q->watched_rels[k] == ch.relid;
		}
		if (!touched)
			continue;
		ring_qid_add(dispatched, q->id, ring_dispatch_cxt);
		if (core_ring_hit_matches(q->id, hdr, changes_ptr, txn_end))
		{
			bool		none = false;
			bool		as_delta = core_ring_try_delta(q, hdr, changes_ptr, txn_end, ev_lsn, false, &none);

			if (!none)
				on_hit(q->id, hdr->xid, ev_lsn, as_delta);
		}
	}
}

/* The frame's change `i` as `desc` reads it (ring_changes). */
static KyberChange *
ring_change(uint32 i, TupleDesc desc, HeapTuple newp, HeapTuple oldp, bool insert, TransactionId xid, XLogRecPtr lsn)
{
	RingChangeKey key;
	RingChangeEntry *e;
	bool		found;

	if (ring_changes == NULL)
	{
		HASHCTL		ctl;

		if (ring_dispatch_cxt == NULL)
			ring_dispatch_cxt = AllocSetContextCreate(worker_cxt, "kyber ring dispatch", ALLOCSET_SMALL_SIZES);
		memset(&ctl, 0, sizeof(ctl));
		ctl.keysize = sizeof(RingChangeKey);
		ctl.entrysize = sizeof(RingChangeEntry);
		ctl.hcxt = ring_dispatch_cxt;
		ring_changes = hash_create("kyber ring changes", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	memset(&key, 0, sizeof(key));
	key.i = i;
	key.desc = desc;
	e = hash_search(ring_changes, &key, HASH_ENTER, &found);
	if (!found)
	{
		e->kc = NULL;
		e->kc = kyber_change_make(desc, newp, oldp, insert, true, xid, lsn);
	}
	return e->kc;
}

/* The frame is done: what its queries noted holds its own references. Before ring_dispatch_cxt is reset. */
static void
ring_changes_release(void)
{
	HASH_SEQ_STATUS seq;
	RingChangeEntry *e;

	if (ring_changes == NULL)
		return;
	hash_seq_init(&seq, ring_changes);
	while ((e = hash_seq_search(&seq)) != NULL)
		if (e->kc != NULL)
			kyber_change_release(e->kc);
	ring_changes = NULL;
}

/*
 * Tries to hand every change in Gear 2 ring frame `hdr` that touches `q` over to `q`'s delta path. False when only a
 * run can answer them. `*none` says the frame holds nothing of q's to answer at all: each change it has on q's driving
 * table is a row neither of whose versions passes q's hybrid filter, or, where `complete` says the frame holds every
 * row its transaction wrote of the tables q read, it has no change to any of them.
 */
static bool
core_ring_try_delta(LiveQuery *q, const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, XLogRecPtr ev_lsn, bool complete, bool *none)
{
	DeltaPlan  *plan;
	const Oid  *driving;
	int			ndriving;
	int			nsec;
	const char *cp = changes_ptr;
	uint32		i;
	bool		any_noted = false;
	bool		any_skipped = false;

	*none = false;

	if (catalog_pending() || q == NULL || q->dead || q->delta == NULL || q->delta->rerun || q->kept == NULL || q->kept->delta == NULL || q->kept->resting || q->result == NULL || q->result->keys == NULL)
		return false;
	if (snapshot_shows(q, hdr->xid))
		return true;
	if (hdr->flags & (KYBER_TXN_FLAG_DDL | KYBER_TXN_FLAG_OVERFLOW))
		return false;
	/* A probe of it ran past its bound: a run, until its runs have grown past that probe (probe_cap_ms). */
	if (q->delta->probe_overran_ms > 0)
	{
		if (probe_cap_ms(q) <= q->delta->probe_overran_ms)
			return false;
		q->delta->probe_overran_ms = 0;
	}
	plan = q->kept->delta;
	ndriving = kyber_delta_driving(plan, &driving);
	nsec = kyber_delta_nsec(plan);

	for (i = 0; i < hdr->nchanges; i++)
	{
		KyberRingChangeHeader ch;
		const char *old_ptr;
		const char *new_ptr;
		bool		is_driving = false;
		int			sec_idx = -1;
		bool		is_watched = false;
		int			j,
					s;

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
			return false;
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader));
		old_ptr = cp;
		if (cp + MAXALIGN(ch.old_len) > txn_end)
			return false;
		cp += MAXALIGN(ch.old_len);
		new_ptr = cp;
		if (cp + MAXALIGN(ch.new_len) > txn_end)
			return false;
		cp += MAXALIGN(ch.new_len);

		for (j = 0; j < ndriving; j++)
			if (driving[j] == ch.relid)
			{
				is_driving = true;
				break;
			}
		if (!is_driving)
		{
			/* Each old row is whole here, so a sublink's or an arm's change is a secondary's as on logical decoding; what woke the query for it is a WatchLock or ring_delta_note_probed. */
			for (s = 0; s < nsec && sec_idx < 0; s++)
			{
				const Oid  *srels;
				int			nsrels;

				nsrels = kyber_delta_sec_rels(plan, s, &srels);

				for (j = 0; j < nsrels; j++)
					if (srels[j] == ch.relid)
					{
						sec_idx = s;
						break;
					}
			}
		}
		for (j = 0; j < q->nwatched_rels; j++)
			if (q->watched_rels[j] == ch.relid)
			{
				is_watched = true;
				break;
			}
		if (!is_driving && sec_idx < 0)
		{
			if (kyber_delta_is_toast(plan, ch.relid))
				continue;
			/* A table it reads beside its driving and joined tables, as its last run did or a probe has since: a run answers it. */
			if (is_watched || ring_delta_probed(q, ch.relid))
				return false;
			continue;
		}
		if (ch.op == KYBER_OP_COARSE)
			return false;
		{
			HeapTupleData old_ht;
			HeapTupleData new_ht;
			HeapTuple	oldp = NULL;
			HeapTuple	newp = NULL;
			TupleDesc	desc = is_driving ? kyber_delta_desc(plan) : kyber_delta_sec_desc(plan, sec_idx);
			KyberChange *kc;
			KyberHybridFilter *f;
			const RingCandidates *cands;
			bool		ok;

			if (ch.old_len >= SizeofHeapTupleHeader)
			{
				memset(&old_ht, 0, sizeof(old_ht));
				old_ht.t_len = ch.old_len;
				old_ht.t_data = (HeapTupleHeader) old_ptr;
				oldp = &old_ht;
			}
			if (ch.new_len >= SizeofHeapTupleHeader)
			{
				memset(&new_ht, 0, sizeof(new_ht));
				new_ht.t_len = ch.new_len;
				new_ht.t_data = (HeapTupleHeader) new_ptr;
				newp = &new_ht;
			}
			if (oldp == NULL && newp == NULL)
				return false;
			if ((oldp != NULL && HeapTupleHeaderGetNatts(oldp->t_data) > desc->natts) ||
				(newp != NULL && HeapTupleHeaderGetNatts(newp->t_data) > desc->natts))
				return false;
			/*
			 * A row neither of whose versions passes the quals of the scan that read its table is in no result, before or
			 * after, as at a WatchLock's hit (core_ring_hit_matches): the commit's other rows on the table are not this
			 * query's to take. Its next version is on no WatchLock, and could pass: a driving table's key is noted, and
			 * any other table's every change reaches the filter until the next run (ring_filter_mark).
			 */
			f = ring_filter_for(q, ch.relid, ch.relnumber);
			/* One its scan never read (ring_filter_candidates). */
			if (f != NULL && (cands = ring_filter_candidates(f, hdr, changes_ptr, txn_end)) != NULL && !ring_candidate(cands, i))
			{
				any_skipped = true;
				continue;
			}
			if (f != NULL && (oldp == NULL || !hybrid_filter_matches(f, oldp)) && (newp == NULL || !hybrid_filter_matches(f, newp)))
			{
				if (hybrid_filter_read(f, oldp, newp))
				{
					if (is_driving)
					{
						if (!ring_delta_note_change(q, plan, ch.relid, oldp, newp))
							return false;
					}
					else if (!f->whole)
						ring_filter_mark(q, f);
				}
				any_skipped = true;
				continue;
			}
			kc = ring_change(i, desc, newp, oldp, ch.op == KYBER_OP_INSERT, hdr->xid, ev_lsn);
			ok = is_driving ? kyber_delta_note(q->id, kc, desc) : kyber_delta_note_sec(q->id, sec_idx, kc, desc);
			if (ok && is_driving)
				ok = ring_delta_note_change(q, plan, ch.relid, oldp, newp);
			if (!ok)
				return false;
			any_noted = true;
		}
	}
	/* Where the frame holds every row its transaction wrote of the tables q read (ring_complete_from), one with none of them is nothing of q's. */
	if (!any_noted && (any_skipped || complete))
	{
		*none = true;
		return true;
	}
	return any_noted;
}

/* Finds any Gear 2 delta queries holding a key matching a tuple in `hdr` (catches HOT updates / DELETEs on new heap pages). */
static void
core_ring_delta_key_hits(const KyberRingTxnHeader *hdr, const char *changes_ptr, const char *txn_end, RingQidSet *extra_qids)
{
	const char *cp = changes_ptr;
	uint32		i;

	if (ring_delta_rels == NULL || ring_delta_keys == NULL || hdr->nchanges == 0)
		return;
	if (ring_dispatch_cxt == NULL)
		ring_dispatch_cxt = AllocSetContextCreate(worker_cxt, "kyber ring dispatch", ALLOCSET_SMALL_SIZES);
	for (i = 0; i < hdr->nchanges; i++)
	{
		KyberRingChangeHeader ch;
		const char *old_ptr;
		const char *new_ptr;
		RingRelBucket *rb;

		if (cp + MAXALIGN(sizeof(KyberRingChangeHeader)) > txn_end)
			break;
		memcpy(&ch, cp, sizeof(ch));
		cp += MAXALIGN(sizeof(KyberRingChangeHeader));
		old_ptr = cp;
		if (cp + MAXALIGN(ch.old_len) > txn_end)
			break;
		cp += MAXALIGN(ch.old_len);
		new_ptr = cp;
		if (cp + MAXALIGN(ch.new_len) > txn_end)
			break;
		cp += MAXALIGN(ch.new_len);

		rb = hash_search(ring_delta_rels, &ch.relid, HASH_FIND, NULL);
		if (rb == NULL || dlist_is_empty(&rb->refs))
			continue;
		if (catalog_pending() || ch.op == KYBER_OP_COARSE)
		{
			dlist_iter	riter;

			dlist_foreach(riter, &rb->refs)
			{
				RingRelRef *ref = dlist_container(RingRelRef, rnode, riter.cur);

				ring_qid_add(extra_qids, ref->q->id, ring_dispatch_cxt);
			}
			continue;
		}
		{
			const char *ptrs[2] = {old_ptr, new_ptr};
			uint32		lens[2] = {ch.old_len, ch.new_len};
			dlist_iter	riter;
			DeltaPlan  *last_dp = NULL;
			int			last_sec = -2;
			MemoryContext old = MemoryContextSwitchTo(ring_dispatch_cxt);
			StringInfoData kbuf;

			initStringInfo(&kbuf);
			dlist_foreach(riter, &rb->refs)
			{
				RingRelRef *ref = dlist_container(RingRelRef, rnode, riter.cur);
				DeltaPlan  *dp = ref->q->kept ? ref->q->kept->delta : NULL;
				int			t;

				/* A table its probes read since its last run: every change to it reaches the query. */
				if (ref->sec_idx == RING_SEC_PROBED)
				{
					if (ring_delta_probed(ref->q, ch.relid))
						ring_qid_add(extra_qids, ref->q->id, ring_dispatch_cxt);
					continue;
				}
				if (dp == NULL)
				{
					ring_qid_add(extra_qids, ref->q->id, ring_dispatch_cxt);
					continue;
				}
				if (dp == last_dp && ref->sec_idx == last_sec)
					continue;
				last_dp = dp;
				last_sec = ref->sec_idx;
				for (t = 0; t < 2; t++)
				{
					HeapTupleData ht;
					RingKeyKey	kk;
					RingKeyBucket *kb;

					if (lens[t] < SizeofHeapTupleHeader)
						continue;
					memset(&ht, 0, sizeof(ht));
					ht.t_len = lens[t];
					ht.t_data = (HeapTupleHeader) ptrs[t];
					if (!kyber_delta_tuple_key(dp, ref->sec_idx, &ht, &kbuf))
					{
						ring_qid_add(extra_qids, ref->q->id, ring_dispatch_cxt);
						continue;
					}
					memset(&kk, 0, sizeof(kk));
					kk.relid = ch.relid;
					kk.hash = hash_bytes_extended((const unsigned char *) kbuf.data, kbuf.len, 0);
					kb = hash_search(ring_delta_keys, &kk, HASH_FIND, NULL);
					if (kb != NULL)
					{
						dlist_iter	eiter;

						dlist_foreach(eiter, &kb->entries)
							ring_qid_add(extra_qids, dlist_container(RingKeyEntry, bnode, eiter.cur)->q->id, ring_dispatch_cxt);
					}
				}
			}
			pfree(kbuf.data);
			MemoryContextSwitchTo(old);
		}
	}
}
#endif

static uint64 unbounded_flushed = 0;

/*
 * Flushes an asynchronous commit with no loss window, which woke the worker when it committed:
 * decoding reads only flushed WAL, and the WAL writer would bring it up to wal_writer_delay later.
 * One flush covers every such commit done by then, so it comes once a pass, as a group commit, and
 * kyber.pass_gap_ms trades its latency for fewer. A commit to a table with a loss window is the
 * flusher's, by its deadline.
 */
static void
flush_unbounded_commits(void)
{
	uint64		done;

	if (in_recovery || pg_atomic_read_u64(&my_db->unbounded_started) == unbounded_flushed)
		return;
	done = pg_atomic_read_u64(&my_db->unbounded_done);
	XLogFlush(kyber_insert_end());
	unbounded_flushed = done;
}

static TimestampTz tracked_swept = 0;

/* Once a second, the rows of tracked tables (track.c) that no transaction decoding still holds open can take: their transaction ended, or decoding skipped it. */
static void
sweep_tracked(void)
{
	TimestampTz now = GetCurrentTimestamp();
	ReorderBufferTXN *oldest;

	if (!TimestampDifferenceExceeds(tracked_swept, now, 1000))
		return;
	tracked_swept = now;
#if HAVE_KYBER_CORE
	/* The ring carries an unlogged table's changes itself, and nothing decodes the message that would take its rows: every row logged so far goes. */
	if (using_core_ring)
	{
		kyber_track_sweep(kyber_insert_end());
		return;
	}
#endif
	oldest = ReorderBufferGetOldestTXN(dctx->reorder);
	kyber_track_sweep(oldest != NULL ? oldest->first_lsn : dctx->reader->EndRecPtr);
}

#if HAVE_KYBER_CORE
/* Where the n change entries from p end. */
static const char *
ring_after_changes(const char *p, uint32 n, const char *end)
{
	for (uint32 i = 0; i < n && p + MAXALIGN(sizeof(KyberRingChangeHeader)) <= end; i++)
	{
		KyberRingChangeHeader ch;

		memcpy(&ch, p, sizeof(ch));
		p += MAXALIGN(sizeof(KyberRingChangeHeader)) + MAXALIGN(ch.old_len) + MAXALIGN(ch.new_len);
	}
	return Min(p, end);
}

/*
 * What a frame of DDL from this database changed, from the catalog rows it carries, asked as decoding asks it of a
 * commit (kyber_commit): unless the transaction wrote no catalog row but statistics, or changed only how tables are
 * stored, the relations its relcache messages named reach the queries that depend on them; a type there before changed
 * reaches every query, and a table's row type the queries that call a body of their own; either empties the caches
 * before the next batch runs anything, since a plan PL/pgSQL kept of a function's expression, or a value the planner
 * folded, holds the type as it was (kyber_types_changed). A frame the ring dropped changes of reaches every query
 * already. Its rows are read in a transaction of its own between batches, or in the batch's when it catches up.
 */
static void
ring_ddl_frame(const KyberRingTxnHeader *hdr, const char *catalog_ptr, const char *txn_end)
{
	KyberCatalogRow *rows;
	const char *p = catalog_ptr;
	const char *invals = ring_after_changes(catalog_ptr, hdr->ncatalog, txn_end);
	int			nrows = 0;
	bool		own = !IsTransactionState();
	bool		storage;
	int			types;
	MemoryContext old;

	/* Its changes were too many to carry: it reaches every query already (catalog_changed), and could have changed a type. */
	if (hdr->flags & KYBER_TXN_FLAG_OVERFLOW)
	{
		kyber_types_changed(hdr->xid);
		return;
	}
	if (hdr->ncatalog == 0)
		return;
	old = MemoryContextSwitchTo(ring_dispatch_cxt);
	rows = palloc(sizeof(KyberCatalogRow) * hdr->ncatalog * 2);
	for (uint32 i = 0; i < hdr->ncatalog && p + MAXALIGN(sizeof(KyberRingChangeHeader)) <= txn_end; i++)
	{
		KyberRingChangeHeader ch;
		const char *oldp;
		const char *newp;

		memcpy(&ch, p, sizeof(ch));
		oldp = p + MAXALIGN(sizeof(KyberRingChangeHeader));
		newp = oldp + MAXALIGN(ch.old_len);
		p = newp + MAXALIGN(ch.new_len);
		if (p > txn_end)
			break;
		if (ch.old_len > 0)
		{
			KyberCatalogRow *r = &rows[nrows++];

			memset(r, 0, sizeof(*r));
			r->catalog = ch.relid;
			r->row.t_len = ch.old_len;
			r->row.t_tableOid = ch.relid;
			ItemPointerSetInvalid(&r->row.t_self);
			r->row.t_data = (HeapTupleHeader) oldp;
		}
		if (ch.new_len > 0 || ch.old_len == 0)
		{
			KyberCatalogRow *r = &rows[nrows++];

			memset(r, 0, sizeof(*r));
			r->catalog = ch.relid;
			r->made = ch.op == KYBER_OP_INSERT;
			ItemPointerSetInvalid(&r->row.t_self);
			if (ch.new_len > 0)
			{
				r->row.t_len = ch.new_len;
				r->row.t_tableOid = ch.relid;
				r->row.t_data = (HeapTupleHeader) newp;
			}
		}
	}
	if (own)
	{
		SetCurrentStatementStartTimestamp();
		StartTransactionCommand();
	}
	storage = kyber_ring_changes_only_storage(rows, nrows);
	types = kyber_ring_changes_a_type(rows, nrows);
	if (own)
		CommitTransactionCommand();
	MemoryContextSwitchTo(old);
	if (!storage)
	{
		if (hdr->flags & KYBER_TXN_FLAG_INVAL_ALL)
			ring_inval_all = true;
		for (uint32 i = 0; i < hdr->ninval && !ring_inval_all && invals + (i + 1) * sizeof(Oid) <= txn_end; i++)
		{
			Oid			relid;
			int			j;

			memcpy(&relid, invals + i * sizeof(Oid), sizeof(Oid));
			for (j = 0; j < ring_ninval && ring_inval_rels[j] != relid; j++)
				;
			if (j == ring_ninval && ring_ninval == lengthof(ring_inval_rels))
				ring_inval_all = true;
			else if (j == ring_ninval)
				ring_inval_rels[ring_ninval++] = relid;
		}
	}
	if (types == KYBER_TYPE_CHANGE)
		ring_types_all = true;
	else if (types == KYBER_ROW_TYPE_CHANGE)
		ring_types_bodies = true;
	if (types != KYBER_NO_TYPE_CHANGE)
		kyber_types_changed(hdr->xid);
}

/*
 * The commits since the last pass that wrote no frame, for a proof to name as it names one whose frame the worker
 * read. Such a commit reached no query: a transaction publishes a frame for any query its writes hit, any row of a
 * table a query depends on, any DDL, and any commit a run's settle step waits on (AtCommit_KyberRing). It has finished
 * as a framed one has once its slot is clear, since its backend marks the slot before its commit record and clears it
 * after it has left the proc array, sent its messages, let go of its locks and published its frame if it had one. So
 * the commit log, read first, says which committed; the slots, read next, hold back every one from the oldest still
 * finishing on (KyberRingInflightXid); and the ring, read last, holds the frame of each of the rest. Returns how many
 * it found, in `found`.
 */
/* The oldest xid ring_unframed is still to settle is `to`. */
static void
unframed_advance(uint64 to)
{
	uint64		d = to - unframed_from;

	unframed_committed = d >= KYBER_PROOF_BITS ? 0 : unframed_committed >> d;
	unframed_from = to;
}

static int
ring_unframed(uint64 next, uint64 *found)
{
	uint64		from;
	uint64		settled_to;
	int			n = 0;

	if (next > KYBER_PROOF_BITS && unframed_from < next - KYBER_PROOF_BITS)
		unframed_advance(next - KYBER_PROOF_BITS);
	from = settled_to = unframed_from;
	for (uint64 x = from; x < next; x++)
	{
		uint64		bit = UINT64CONST(1) << (x - from);
		TransactionId xid = XidFromFullTransactionId(FullTransactionIdFromU64(x));
		bool		settled = !TransactionIdIsNormal(xid) || commit_proven(x);

		if (!settled && ((unframed_committed & bit) || TransactionIdDidCommit(xid)))
		{
			unframed_committed |= bit;
			found[n++] = x;
		}
		else if (!settled)
			settled = TransactionIdDidAbort(xid);
		/* Named already, or rolled back: no later pass looks at it again. */
		if (settled && settled_to == x)
			settled_to = x + 1;
	}
	unframed_advance(settled_to);
	return n;
}
#endif

/* Decodes the WAL flushed so far: each commit reaches the queries it touches. */
static void
decode_available(void)
{
#if HAVE_KYBER_CORE
	if (using_core_ring)
	{
		XLogRecPtr	flushed;
		uint64		unframed[KYBER_PROOF_BITS];
		int			nunframed;
		uint64		finishing;

		if (ring_dispatch_cxt == NULL)
			ring_dispatch_cxt = AllocSetContextCreate(worker_cxt, "kyber ring dispatch", ALLOCSET_SMALL_SIZES);
		/* An asynchronous commit with no loss window is flushed now, as decoding's is; one with a window waits for the flusher, by its deadline. */
		flush_unbounded_commits();
		flushed = GetFlushRecPtr(NULL);
		xid_near = U64FromFullTransactionId(ReadNextFullTransactionId());
		/* The commit log, then the slots, then the ring below: KyberRingInflightXid's barriers keep that order. */
		nunframed = ring_unframed(xid_near, unframed);
		finishing = nunframed > 0 ? KyberRingInflightXid(NULL, MyDatabaseId) : 0;
		for (;;)
		{
			bool		overrun = false;
			bool		held = false;
			Size		got;
			Size		off = 0;

			/* Frames a commit not yet flushed held back last time come first: they are older than any in the ring. */
			if (ring_held > 0)
			{
				got = ring_held;
				ring_held = 0;
			}
			else
				got = KyberRingRead(&ring_cursor, ring_buf, KYBER_WORKER_RING_BUF, &overrun);
			if (overrun)
			{
				catalog_changed = true;
				ring_commits++;
			}
			else if (got > 0)
			{
				while (off + sizeof(KyberRingTxnHeader) <= got)
				{
					KyberRingTxnHeader hdr;

					memcpy(&hdr, ring_buf + off, sizeof(hdr));
					if (hdr.magic != KYBER_RING_MAGIC || hdr.total_len == 0 || off + hdr.total_len > got)
						break;
					/*
					 * A commit is in the ring once it is visible, and an asynchronous one may not be flushed yet: a crash
					 * would take it back. As decoding reads only flushed WAL, it and every frame after it wait here until
					 * it is (a batch's flush, the loss window's flusher, the WAL writer), so that no query is reached by a
					 * commit the server could forget, and none for a table with a loss window brings its flush forward.
					 */
					if ((hdr.dboid == MyDatabaseId || (hdr.flags & KYBER_TXN_FLAG_DDL)) &&
						!XLogRecPtrIsInvalid(hdr.lsn) && hdr.lsn > flushed && hdr.lsn > (flushed = GetFlushRecPtr(NULL)))
					{
						memmove(ring_buf, ring_buf + off, got - off);
						ring_held = got - off;
						ring_held_lsn = hdr.lsn;
						held = true;
						break;
					}
					if (hdr.dboid == MyDatabaseId || (hdr.flags & KYBER_TXN_FLAG_DDL))
					{
						XLogRecPtr	ev_lsn = !XLogRecPtrIsInvalid(hdr.lsn) ? hdr.lsn : kyber_insert_end();
						const char *p = ring_buf + off + MAXALIGN(sizeof(KyberRingTxnHeader));
						const char *changes_ptr = p + MAXALIGN((Size) hdr.nhits * sizeof(uint64));
						const char *txn_end = ring_buf + off + hdr.total_len;
						RingQidSet	key_hits = {NULL, 0, 0};
						RingQidSet	dispatched = {NULL, 0, 0};
						uint32		i;
						int			ki;

						/* None of a frame an error ended is this one's. */
						ring_changes_release();
						ring_commits++;
						if (batch_open && TransactionIdIsValid(hdr.xid))
							ring_seen_note(&hdr, changes_ptr, txn_end, ev_lsn);
						/* Its backend published it once it had left the proc array, sent its messages and let go of its locks, so a proof can name it (collect_progress). */
						if (TransactionIdIsValid(hdr.xid) && !(hdr.flags & KYBER_TXN_FLAG_STANDBY))
							prove_commit(full_xid(hdr.xid));
						if (ev_lsn > ring_lsn)
							ring_lsn = ev_lsn;
						/* A frame the ring dropped changes of says nothing of what they were. */
						if (hdr.flags & KYBER_TXN_FLAG_OVERFLOW)
							catalog_changed = true;
						if (changes_ptr > txn_end)
							changes_ptr = txn_end;
						/* Its invalidations came before it, and this pass takes them in: what it changed reaches the queries it touches (ring_ddl_reach). */
						if (hdr.flags & KYBER_TXN_FLAG_DDL)
						{
							ring_ddl = true;
							ring_ddl_xid = hdr.xid;
							ring_ddl_lsn = ev_lsn;
							if (hdr.dboid == MyDatabaseId)
								ring_ddl_frame(&hdr, ring_after_changes(changes_ptr, hdr.nchanges, txn_end), txn_end);
						}
						for (i = 0; i < hdr.nhits; i++)
						{
							uint64		qid;

							if (p + (Size) (i + 1) * sizeof(uint64) > txn_end)
								break;
							memcpy(&qid, p + (Size) i * sizeof(uint64), sizeof(uint64));
							if (!core_ring_hit_matches((int64) qid, &hdr, changes_ptr, txn_end))
								ring_filter_dropped(get_query((int64) qid), &hdr, changes_ptr, txn_end);
							else
							{
								LiveQuery  *hq = get_query((int64) qid);
								bool		none = false;
								bool		as_delta = hq && core_ring_try_delta(hq, &hdr, changes_ptr, txn_end, ev_lsn, false, &none);

								if (!none)
									on_hit((int64) qid, hdr.xid, ev_lsn, as_delta);
								ring_qid_add(&dispatched, (int64) qid, ring_dispatch_cxt);
							}
						}
						if (ring_filter_watch != NULL && hdr.dboid == MyDatabaseId && hdr.nchanges > 0 && !(hdr.flags & KYBER_TXN_FLAG_OVERFLOW))
							ring_filter_watch_hits(&hdr, changes_ptr, txn_end, ev_lsn, &dispatched);
						if (ring_pending_watch != NULL && hdr.dboid == MyDatabaseId && hdr.nchanges > 0)
							ring_pending_hits(&hdr, changes_ptr, txn_end, ev_lsn, &dispatched);
						if (!dlist_is_empty(&ring_coarse_queries) && hdr.dboid == MyDatabaseId && hdr.nchanges > 0 && !(hdr.flags & KYBER_TXN_FLAG_OVERFLOW))
							ring_coarse_hits(&hdr, changes_ptr, txn_end, ev_lsn, &dispatched);
						if (hdr.dboid == MyDatabaseId && hdr.nchanges > 0 && !catalog_pending() && !(hdr.flags & KYBER_TXN_FLAG_OVERFLOW))
						{
							core_ring_delta_key_hits(&hdr, changes_ptr, txn_end, &key_hits);
							for (ki = 0; ki < key_hits.n; ki++)
							{
								int64		qid = key_hits.ids[ki];

								if (ring_qid_contains(&dispatched, qid))
									continue;
								{
									LiveQuery  *hq = get_query(qid);
									bool		none = false;
									bool		as_delta = hq && core_ring_try_delta(hq, &hdr, changes_ptr, txn_end, ev_lsn, false, &none);

									if (!none)
										on_hit(qid, hdr.xid, ev_lsn, as_delta);
									ring_qid_add(&dispatched, qid, ring_dispatch_cxt);
								}
							}
						}
						/* Another database's frame, which its DDL brings here, wrote nothing a query of this one read (RingSeen). */
						if (TransactionIdIsValid(hdr.xid) && hdr.dboid == MyDatabaseId && !dlist_is_empty(&settle_list))
						{
							uint64		fxid = full_xid(hdr.xid);
							dlist_iter	siter;

							dlist_foreach(siter, &settle_list)
							{
								LiveQuery  *sq = dlist_container(LiveQuery, settle_node, siter.cur);
								bool		complete;

								if (sq->dead || fxid >= sq->watch_settle_xid)
									continue;
								if (sq->result != NULL && snapshot_shows(sq, hdr.xid))
									continue;
								/*
								 * Its frame holds every row it wrote of what sq's last run depended on (ring_complete_from). What
								 * its DDL changed reaches sq as it reaches any query (ring_ddl_reach), a table rewritten with its
								 * relation's message, and its rows of sq's tables take a run (core_ring_try_delta).
								 */
								complete = sq->ring_complete_xid != 0 && fxid >= sq->ring_complete_xid && !(hdr.flags & KYBER_TXN_FLAG_OVERFLOW);
								/* A WatchLock or a key took the whole of it to sq already. */
								if (complete && ring_qid_contains(&dispatched, sq->id))
									continue;
								/* One that can lack rows of a table sq's run depended on reaches it, as settle_hit has it. */
								if (!complete)
									on_hit(sq->id, hdr.xid, ev_lsn, false);
								else if (hdr.nchanges == 0)
									continue;	/* It wrote none of those tables. */
								else if (core_ring_frame_matches(sq, &hdr, changes_ptr, txn_end, false))
								{
									bool		none = false;
									bool		as_delta = core_ring_try_delta(sq, &hdr, changes_ptr, txn_end, ev_lsn, true, &none);

									if (!none)
										on_hit(sq->id, hdr.xid, ev_lsn, as_delta);
								}
								else
									ring_filter_dropped(sq, &hdr, changes_ptr, txn_end);
							}
						}
						ring_changes_release();
						MemoryContextReset(ring_dispatch_cxt);
					}
					off += hdr.total_len;
				}
			}
			if (held || (got == 0 && !overrun))
				break;
			CHECK_FOR_INTERRUPTS();
		}
#ifdef KYBER_FAULTS
		/* The planted bug, as collect_progress's: a commit counts while it is still on its way to the ring, before it has left the proc array. */
		if (kyber_progress_faults == 1)
		{
			uint64		early = KyberRingInflightXid(NULL, MyDatabaseId);

			if (early != 0)
				prove_commit(early);
		}
#endif
		/* What no slot holds back, unless a frame still waits for its flush: the frames after it, which can be these, are unread. */
		unframed_waiting = false;
		for (int i = 0; i < nunframed; i++)
		{
			if (ring_held > 0 || (finishing != 0 && unframed[i] >= finishing))
				unframed_waiting = true;
			else
				prove_commit(unframed[i]);
		}
		/*
		 * Past the WAL no frame is still to come for: the insert position, or short of it the least position a commit
		 * not yet in the ring can start at (KyberRingInflightLSN, read after the insert position), so that sync() never
		 * passes a commit before its frame lands. Commits that never stop, to tables no query reads, hold it back by no
		 * more than the one each is in.
		 */
		{
			XLogRecPtr	cur = kyber_insert_end();
			XLogRecPtr	pending;

			pg_memory_barrier();
			pending = KyberRingInflightLSN(MyDatabaseId);
			if (!XLogRecPtrIsInvalid(pending) && pending < cur)
				cur = pending;
			if (KyberRingWritePos() == ring_cursor && ring_held == 0 && cur > ring_lsn)
				ring_lsn = cur;
		}
		ring_delta_settle();
		sweep_tracked();
		return;
	}
#endif
	{
		XLogRecPtr	end;
		bool		reads;
		bool		mixed;

		flush_unbounded_commits();
		end = flush_ptr();
		reads = dctx->reader->EndRecPtr < end;
		xid_near = U64FromFullTransactionId(ReadNextFullTransactionId());
		if (catalog_moved)
		{
			catalog_moved = false;
			catalog_moved_at = RecoveryInProgress() ? end : GetXLogInsertRecPtr();
		}
		mixed = reads && dctx->reader->EndRecPtr < catalog_moved_at;
		if (mixed)
			empty_caches();
		decode_to(end);
		if (mixed || (reads && catalog_moved))
			empty_caches();
		sweep_tracked();
		if (dctx->reader->EndRecPtr > confirmed)
		{
			LogicalConfirmReceivedLocation(dctx->reader->EndRecPtr);
			confirmed = dctx->reader->EndRecPtr;
		}
	}
}

static char **
copy_texts(MemoryContext cxt, int n, char **from)
{
	char	  **out = MemoryContextAllocZero(cxt, sizeof(char *) * Max(n, 1));
	int			i;

	for (i = 0; i < n; i++)
		out[i] = from[i] ? MemoryContextStrdup(cxt, from[i]) : NULL;
	return out;
}

static void
key_part(StringInfo k, const char *v)
{
	if (v == NULL)
		appendStringInfoString(k, "N;");
	else
		appendStringInfo(k, "%d:%s;", (int) strlen(v), v);
}

/* What makes two subscriptions one query, with their statement: the role, the limits on its result, its parameters and settings. */
static void
query_key(StringInfo k, Oid role, int max_rows, int max_bytes, int rerun_timeout, int rerun_share, Statement *statement, int nparams, char **params, int nsettings, char **settings)
{
	int			i;

	appendStringInfo(k, "%u;%d;%d;%d;%d;" UINT64_FORMAT ";", role, max_rows, max_bytes, rerun_timeout, rerun_share, statement->hash);
	appendStringInfo(k, "%d;", nparams);
	for (i = 0; i < nparams; i++)
		key_part(k, params[i]);
	appendStringInfo(k, "%d;", nsettings);
	for (i = 0; i < nsettings; i++)
		key_part(k, settings[i]);
}

/* The query with this key, made when no subscription has it yet. */
static LiveQuery *
find_query(Oid role, int max_rows, int max_bytes, int rerun_timeout, int rerun_share, const char *text, int nparams, char **params, int nsettings, char **settings)
{
	StringInfoData key;
	uint64		hash;
	KeyEntry   *k;
	bool		found;
	ListCell   *lc;
	LiveQuery	   *q;
	Statement  *statement = statement_ref(text);
	MemoryContext cxt,
				old;
	int			i;

	initStringInfo(&key);
	query_key(&key, role, max_rows, max_bytes, rerun_timeout, rerun_share, statement, nparams, params, nsettings, settings);
	hash = key_hash(key.data, key.len);
	k = hash_search(keys, &hash, HASH_ENTER, &found);
	if (!found)
		k->queries = NIL;
	foreach(lc, k->queries)
	{
		q = lfirst(lc);
		if (!q->dead && q->statement == statement && q->keylen == key.len && memcmp(q->key, key.data, key.len) == 0)
		{
			statement_unref(statement);
			return q;
		}
	}
	cxt = AllocSetContextCreate(worker_cxt, "kyber query", ALLOCSET_SMALL_SIZES);
	q = MemoryContextAllocZero(cxt, sizeof(LiveQuery));
	q->id = (int64) pg_atomic_fetch_add_u64(&shared->next_id, 1);
	q->cxt = cxt;
	q->key = MemoryContextAlloc(cxt, key.len);
	memcpy(q->key, key.data, key.len);
	q->keylen = key.len;
	q->role = role;
	q->max_rows = max_rows;
	q->max_bytes = max_bytes;
	q->rerun_timeout = rerun_timeout;
	q->rerun_share = rerun_share;
	q->statement = statement;
	q->query = statement->text;
	q->nparams = nparams;
	q->params = copy_texts(cxt, nparams, params);
	q->nsettings = nsettings;
	q->settings = copy_texts(cxt, nsettings, settings);
	for (i = 0; i + 1 < nsettings; i += 2)
	{
		bool		on;

		/* A value that is no boolean fails the query's first run, as it fails to apply. */
		if (settings[i] && settings[i + 1] && pg_strcasecmp(settings[i], "kyber.deliver_together") == 0 && parse_bool(settings[i + 1], &on))
			q->apart = !on;
		/* Checked as it was asked for (parse_throttle). A throttled query stands apart: its clients' other queries would otherwise wait out its ticks with it. */
		if (settings[i] && settings[i + 1] && pg_strcasecmp(settings[i], "kyber.throttle") == 0)
		{
			int			ms;

			if (parse_int(settings[i + 1], &ms, GUC_UNIT_MS, NULL) && ms > 0 && ms <= KYBER_THROTTLE_MAX_MS)
			{
				q->throttle_ms = ms;
				q->apart = true;
			}
			else
				q->throttle_ms = 0;
		}
	}
	((QueryEntry *) hash_search(queries, &q->id, HASH_ENTER, NULL))->query = q;
	old = MemoryContextSwitchTo(worker_cxt);
	k->queries = lappend(k->queries, q);
	MemoryContextSwitchTo(old);
	return q;
}

static void deliver_error(List *to, const char *message, int code);
static void wake_clients(void);

/* Postgres's own lookup of a zone's file, case-insensitively, under its time zone directory: exported, though declared in no header it installs. */
extern int	pg_open_tzfile(const char *name, char *canonname);

/* An offset as `+03`, `-05:30` or `+05:45:00`, in seconds east; false for anything else. */
static bool
parse_offset(const char **p, int *seconds)
{
	const char *s = *p;
	int			sign;
	int			parts[3] = {0, 0, 0};
	int			i;

	if (*s != '+' && *s != '-')
		return false;
	sign = *s++ == '-' ? -1 : 1;
	for (i = 0; i < 3; i++)
	{
		if (i > 0 && *s != ':')
			break;
		if (i > 0)
			s++;
		if (!isdigit((unsigned char) s[0]) || !isdigit((unsigned char) s[1]))
			return false;
		parts[i] = (s[0] - '0') * 10 + (s[1] - '0');
		s += 2;
	}
	*seconds = sign * (parts[0] * 3600 + parts[1] * 60 + parts[2]);
	*p = s;
	return true;
}

/*
 * The zones zone_refusal found a file for, by name upper-cased. Finding one lists each directory its name passes
 * through, a few hundred entries, for every subscription that names it: a quarter of what a new subscription cost the
 * worker. pg_open_tzfile matches each part of a name in its directory without regard to ASCII case, and matches nothing
 * for an empty part or one that begins with a dot, so an ASCII name upper-cased has the verdict of every name that
 * differs from it only in case, and the names kept are at most the zone files, a few hundred, whatever subscribers
 * name. A name with no file is not kept, and is looked up again each time, as is one with a byte past ASCII, which no
 * zone file's name has and a locale may fold otherwise.
 */
typedef struct KnownZone
{
	char		name[TZ_STRLEN_MAX + 1];
} KnownZone;

static HTAB *known_zones = NULL;

/*
 * Why a subscription's TimeZone is refused, or NULL. Postgres keeps every zone a process loads for its life, about 24 kB each, and a POSIX zone is any string, so a subscriber naming a new one each time would fill the worker for good. A zone with a file in the time zone directory is one of a few hundred, whatever its case (Postgres's cache knows a zone by its name upper-cased), and so is a fixed offset in whole quarter hours, as Postgres names one a session sets (`<+05:30>-05:30`): every real zone's offset is one.
 */
static const char *
zone_refusal(int nsettings, char **settings)
{
	int			i;

	for (i = 0; i + 1 < nsettings; i += 2)
	{
		const char *value = settings[i + 1];
		bool		known;

		if (settings[i] == NULL || value == NULL || pg_strcasecmp(settings[i], "timezone") != 0)
			continue;
		known = pg_strcasecmp(value, "UTC") == 0 || pg_strcasecmp(value, "GMT") == 0;
		if (!known && strlen(value) <= TZ_STRLEN_MAX)
		{
			char		upper[TZ_STRLEN_MAX + 1];
			bool		ascii = true;
			int			k;

			for (k = 0; value[k] != '\0'; k++)
			{
				ascii = ascii && !IS_HIGHBIT_SET(value[k]);
				upper[k] = pg_ascii_toupper((unsigned char) value[k]);
			}
			upper[k] = '\0';
			if (ascii && known_zones == NULL)
			{
				HASHCTL		ctl;

				ctl.keysize = sizeof(KnownZone);
				ctl.entrysize = sizeof(KnownZone);
				known_zones = hash_create("kyber known zones", 32, &ctl, HASH_ELEM | HASH_STRINGS);
			}
			known = ascii && hash_search(known_zones, upper, HASH_FIND, NULL) != NULL;
			/* With a buffer for the canonical name it looks each part up in its directory's listing, which no `..` is in. */
			if (!known)
			{
				char		canonical[TZ_STRLEN_MAX + 1];
				int			fd = pg_open_tzfile(value, canonical);

				if (fd >= 0)
				{
					close(fd);
					known = true;
					if (ascii)
						(void) hash_search(known_zones, upper, HASH_ENTER, NULL);
				}
			}
		}
		if (!known && value[0] == '<')
		{
			const char *p = value + 1;
			int			east;
			int			west;

			known = parse_offset(&p, &east) && *p++ == '>' && parse_offset(&p, &west) && *p == '\0' &&
				west == -east && east % 900 == 0 && east > -16 * 3600 && east < 16 * 3600;
		}
		if (!known)
			return psprintf("the live query's TimeZone \"%s\" is not a time zone Postgres knows by name (pg_timezone_names), nor an offset of whole quarter hours: kyber's worker keeps every zone it loads for its life, so it takes only those", value);
	}
	return NULL;
}

/*
 * On a standby, the new subscriptions held until replay reaches where the primary was when their clients
 * asked (KyberRequest.after), in the order they were committed. Taken before, a subscription's first run
 * could miss a write its client made just before asking, or not find a table it had just made.
 */
static List *held_requests = NIL;

/*
 * The requests clients committed, in the order they did: a new subscription joins the query it
 * shares with others, or starts one, and the query runs again so that its first result is as new as
 * the subscription; a dropped one leaves. On a standby a new one that names a position replay has not
 * reached waits for it, SUBSCRIBE_AFTER_MS at most, and is refused with the reason after that. Says
 * whether any was taken.
 */
static bool
read_requests(void)
{
	dsa_pointer p;
	List	   *newest_first = NIL;
	List	   *ordered;
	List	   *refused = NIL;
	MemoryContext cxt;
	MemoryContext old;
	XLogRecPtr	replayed = in_recovery ? GetXLogReplayRecPtr(NULL) : InvalidXLogRecPtr;
	TimestampTz now = GetCurrentTimestamp();
	bool		took = false;
	ListCell   *lc;
	int			i;

	SpinLockAcquire(&shared->mutex);
	p = my_db->requests;
	my_db->requests = InvalidDsaPointer;
	SpinLockRelease(&shared->mutex);
	if (!DsaPointerIsValid(p) && held_requests == NIL)
		return false;
	cxt = AllocSetContextCreate(worker_cxt, "kyber requests", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(cxt);
	while (DsaPointerIsValid(p))
	{
		KyberRequest *r = kyber_delivery_address(p);

		newest_first = lappend(newest_first, r);
		p = r->next;
	}
	ordered = list_copy(held_requests);
	for (i = list_length(newest_first) - 1; i >= 0; i--)
		ordered = lappend(ordered, list_nth(newest_first, i));
	MemoryContextSwitchTo(worker_cxt);
	list_free(held_requests);
	held_requests = NIL;
	MemoryContextSwitchTo(cxt);
	foreach(lc, ordered)
	{
		KyberRequest *r = lfirst(lc);

		if (!r->drop && in_recovery && r->after != InvalidXLogRecPtr && replayed < r->after)
		{
			if (TimestampDifferenceExceeds(r->asked, now, SUBSCRIBE_AFTER_MS))
			{
				Sub		   *s = palloc0(sizeof(Sub));

				s->id = r->id;
				s->channel = r->channel;
				s->owner = r->owner;
				s->lease = kyber_channel_lease(r->channel, r->owner);
				deliver_error(list_make1(s), replay_refusal(r->after), ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE);
				wake_clients();
				free_request(my_db, r);
				took = true;
			}
			else
			{
				MemoryContextSwitchTo(worker_cxt);
				held_requests = lappend(held_requests, r);
				MemoryContextSwitchTo(cxt);
			}
			continue;
		}
		took = true;
		if (r->drop)
		{
			Sub		   *s = get_sub(r->id);
			ListCell   *h;

			if (s && s->owner == r->owner)
				drop_sub(s);
			/* Dropped before replay let it start: it never does. */
			foreach(h, held_requests)
			{
				KyberRequest *held = lfirst(h);

				if (held->id == r->id && held->owner == r->owner)
				{
					MemoryContextSwitchTo(worker_cxt);
					held_requests = foreach_delete_current(held_requests, h);
					MemoryContextSwitchTo(cxt);
					free_request(my_db, held);
				}
			}
		}
		/* Past the budget, a new subscription is refused with the reason: what it would cost cannot be known until it has run. */
		else if (budget_limit() > 0 && budget_used() >= budget_limit())
		{
			Sub		   *s = palloc0(sizeof(Sub));

			s->id = r->id;
			s->channel = r->channel;
			s->owner = r->owner;
			s->lease = kyber_channel_lease(r->channel, r->owner);
			refused = lappend(refused, s);
		}
		else
		{
			const char *at = r->data;
			const char *query = at;
			char	  **params = palloc0(sizeof(char *) * Max(r->nparams, 1));
			char	  **settings = palloc0(sizeof(char *) * Max(r->nsettings, 1));
			LiveQuery  *q;
			Sub		   *s;
			int			n;

			at += strlen(at) + 1;
			for (n = 0; n < r->nparams + r->nsettings; n++)
			{
				char	  **to = n < r->nparams ? &params[n] : &settings[n - r->nparams];

				if (*at++ == 'v')
				{
					*to = (char *) at;
					at += strlen(at) + 1;
				}
			}
			{
				const char *why = zone_refusal(r->nsettings, settings);

				if (why != NULL)
				{
					s = palloc0(sizeof(Sub));
					s->id = r->id;
					s->channel = r->channel;
					s->owner = r->owner;
					s->lease = kyber_channel_lease(r->channel, r->owner);
					deliver_error(list_make1(s), why, ERRCODE_INVALID_PARAMETER_VALUE);
					wake_clients();
					free_request(my_db, r);
					continue;
				}
			}
			q = find_query(r->role, r->max_rows, r->max_bytes, r->rerun_timeout, r->rerun_share, query, r->nparams, params, r->nsettings, settings);
			s = MemoryContextAllocZero(worker_cxt, sizeof(Sub));
			s->id = r->id;
			s->channel = r->channel;
			s->owner = r->owner;
			s->lease = kyber_channel_lease(r->channel, r->owner);
			s->query = q;
			s->fresh = true;
			MemoryContextSwitchTo(q->cxt);
			q->members = lappend(q->members, s);
			MemoryContextSwitchTo(cxt);
			if (q->coarse)
				coarse_changed = true;
			q->throttle_fresh = q->throttle_ms > 0;
			mark_dirty(q);
			((SubEntry *) hash_search(subs, &r->id, HASH_ENTER, NULL))->sub = s;
			budget_charge(q);
		}
		free_request(my_db, r);
	}
	if (refused != NIL)
	{
		deliver_error(refused, psprintf("kyber's worker holds %zu kB of the %zu kB kyber.max_worker_memory allows, so it takes no new live query: close some, or raise the setting", budget_used() / 1024, budget_limit() / 1024), ERRCODE_CONFIGURATION_LIMIT_EXCEEDED);
		wake_clients();
	}
	MemoryContextSwitchTo(old);
	MemoryContextDelete(cxt);
	budget_walk_if_due();
	return took;
}

static int
compare_lease(const void *a, const void *b)
{
	uint64		x = *(const uint64 *) a;
	uint64		y = *(const uint64 *) b;

	return x < y ? -1 : x > y;
}

/*
 * Takes the leases of clients that stopped calling kyber.next(), and drops every subscription whose
 * channel lost the lease it joined under: silent, evicted, or lost to a full table. It runs every
 * second for the worker's life, so what it allocates is freed before it returns.
 */
static void
expire_channels(void)
{
	static uint64 *leases = NULL;
	TimestampTz cutoff = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), -KYBER_LEASE_SECONDS * 1000);
	int			nleases;
	List	   *dead = NIL;
	HASH_SEQ_STATUS seq;
	SubEntry   *e;
	ListCell   *lc;

	if (leases == NULL)
		leases = MemoryContextAlloc(worker_cxt, sizeof(uint64) * kyber_channels_max());
	nleases = kyber_channels_expire(cutoff, leases);
	qsort(leases, nleases, sizeof(uint64), compare_lease);
	hash_seq_init(&seq, subs);
	while ((e = hash_seq_search(&seq)) != NULL)
		if (bsearch(&e->sub->lease, leases, nleases, sizeof(uint64), compare_lease) == NULL)
			dead = lappend(dead, e->sub);
	foreach(lc, dead)
		drop_sub(lfirst(lc));
	list_free(dead);
}

/*
 * The parameters' types a parse infers. The parser enlarges the array where it was allocated, so
 * one allocated in the batch's memory outlives SPI's own, which a prepare resets as it returns.
 */
typedef struct VarParams
{
	Oid		   *types;
	int			n;
} VarParams;

static void
varparams_setup(ParseState *pstate, void *arg)
{
	VarParams  *v = arg;

#if PG_VERSION_NUM >= 150000
	setup_parse_variable_parameters(pstate, &v->types, &v->n);
#else
	parse_variable_parameters(pstate, &v->types, &v->n);
#endif
}

#define FNV_PRIME UINT64CONST(0x100000001b3)

static inline uint64
fnv_bytes(uint64 h, const unsigned char *b, size_t n)
{
	size_t		i;

	for (i = 0; i < n; i++)
	{
		h ^= b[i];
		h *= FNV_PRIME;
	}
	return h;
}

/*
 * A value's part of its row's hash: its length in four bytes, little-endian, then its bytes; NULL
 * the length 0xFFFFFFFF. The bytes are UTF-8's, whatever the database's encoding: that is what a
 * client reads and can hash, since postgres.js asks for UTF-8 and no client could know every server
 * encoding. A value that does not convert fails its run, as it fails a client reading it, except in
 * a SQL_ASCII database, whose server sends its bytes as they are: there, one that is not UTF-8 is
 * refused too, since a client would read another value.
 */
static uint64
fnv_value_len(uint64 h, const char *v, uint32 len)
{
	unsigned char prefix[4];
	const char *utf8 = v;

	if (v && GetDatabaseEncoding() != PG_UTF8 && !pg_is_ascii(v))
	{
		utf8 = pg_server_to_any(v, (int) len, PG_UTF8);
		len = (uint32) strlen(utf8);
	}
	prefix[0] = len & 0xff;
	prefix[1] = (len >> 8) & 0xff;
	prefix[2] = (len >> 16) & 0xff;
	prefix[3] = (len >> 24) & 0xff;
	h = fnv_bytes(h, prefix, 4);
	if (utf8)
		h = fnv_bytes(h, (const unsigned char *) utf8, len);
	if (utf8 != v)
		pfree(unconstify(char *, utf8));
	return h;
}

#define WORD_ONES UINT64CONST(0x0101010101010101)
#define WORD_HIGHS UINT64CONST(0x8080808080808080)

/*
 * Whether none of eight bytes is one a JSON string escapes: a control character, '"' or '\\'. Each
 * test sets a byte's high bit in its result where a byte is below 0x20, or equal to the character,
 * and none where no byte is; a borrow can set more only past a byte that sets one.
 */
static inline bool
json_plain_word(uint64 w)
{
	uint64		quote = w ^ (WORD_ONES * '"');
	uint64		backslash = w ^ (WORD_ONES * '\\');

	return (((w - WORD_ONES * 0x20) & ~w) | ((quote - WORD_ONES) & ~quote) | ((backslash - WORD_ONES) & ~backslash)) & WORD_HIGHS ? false : true;
}

/*
 * A value as a JSON string, escaped as Postgres's escape_json escapes it in every version: \b, \f,
 * \n, \r, \t, \" and \\, any other byte below a space as \u00XX, every other byte as it is. A run's
 * rows are mostly this, so the bytes are read eight at a time and copied in runs.
 */
static void
append_json_string(StringInfo s, const char *v, size_t len)
{
	size_t		i = 0;
	size_t		from = 0;

	enlargeStringInfo(s, (int) len + 2);
	appendStringInfoCharMacro(s, '"');
	while (i < len)
	{
		size_t		stop;

		while (i + 8 <= len)
		{
			uint64		w;

			memcpy(&w, v + i, 8);
			if (!json_plain_word(w))
				break;
			i += 8;
		}
		for (stop = Min(i + 8, len); i < stop; i++)
		{
			unsigned char c = (unsigned char) v[i];

			if (c >= 0x20 && c != '"' && c != '\\')
				continue;
			if (i > from)
				appendBinaryStringInfo(s, v + from, (int) (i - from));
			from = i + 1;
			switch (c)
			{
				case '\b':
					appendBinaryStringInfo(s, "\\b", 2);
					break;
				case '\f':
					appendBinaryStringInfo(s, "\\f", 2);
					break;
				case '\n':
					appendBinaryStringInfo(s, "\\n", 2);
					break;
				case '\r':
					appendBinaryStringInfo(s, "\\r", 2);
					break;
				case '\t':
					appendBinaryStringInfo(s, "\\t", 2);
					break;
				case '"':
					appendBinaryStringInfo(s, "\\\"", 2);
					break;
				case '\\':
					appendBinaryStringInfo(s, "\\\\", 2);
					break;
				default:
					appendStringInfo(s, "\\u%04x", (int) c);
					break;
			}
		}
	}
	if (len > from)
		appendBinaryStringInfo(s, v + from, (int) (len - from));
	appendStringInfoCharMacro(s, '"');
}

/*
 * One value of a row: added to the row's JSON text and folded into its hash. A run's rows and the
 * delta path's are both made by this, so a row built from a change prints as a run prints it.
 */
uint64
kyber_row_append(StringInfo s, uint64 h, const char *v, bool first)
{
	size_t		len;

	if (!first)
		appendStringInfoCharMacro(s, ',');
	if (v == NULL)
	{
		appendBinaryStringInfo(s, "null", 4);
		return fnv_value_len(h, NULL, UINT32_MAX);
	}
	len = strlen(v);
	append_json_string(s, v, len);
	return fnv_value_len(h, v, (uint32) len);
}

/* The key of this worker's row hashes, drawn when it starts: they live and die in its memory. */
static uint64 row_key[2];

#define SIP_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))
#define SIP_ROUND() \
	do { \
		v0 += v1; v1 = SIP_ROTL(v1, 13); v1 ^= v0; v0 = SIP_ROTL(v0, 32); \
		v2 += v3; v3 = SIP_ROTL(v3, 16); v3 ^= v2; \
		v0 += v3; v3 = SIP_ROTL(v3, 21); v3 ^= v0; \
		v2 += v1; v1 = SIP_ROTL(v1, 17); v1 ^= v2; v2 = SIP_ROTL(v2, 32); \
	} while (0)

/* SipHash-2-4 with 128 bits of output, as its authors' reference does it, little-endian on every machine; the delta path hashes the rows it builds with it too. */
KyberRowHash
kyber_row_hash(const char *text, size_t len)
{
	const unsigned char *p = (const unsigned char *) text;
	const unsigned char *end = p + (len & ~(size_t) 7);
	uint64		v0 = row_key[0] ^ UINT64CONST(0x736f6d6570736575);
	uint64		v1 = row_key[1] ^ UINT64CONST(0x646f72616e646f6d) ^ 0xee;
	uint64		v2 = row_key[0] ^ UINT64CONST(0x6c7967656e657261);
	uint64		v3 = row_key[1] ^ UINT64CONST(0x7465646279746573);
	uint64		m = (uint64) len << 56;
	RowHash		h;
	int			i;

	for (; p != end; p += 8)
	{
		uint64		w = 0;

		for (i = 0; i < 8; i++)
			w |= (uint64) p[i] << (i * 8);
		v3 ^= w;
		SIP_ROUND();
		SIP_ROUND();
		v0 ^= w;
	}
	for (i = 0; i < (int) (len & 7); i++)
		m |= (uint64) p[i] << (i * 8);
	v3 ^= m;
	SIP_ROUND();
	SIP_ROUND();
	v0 ^= m;
	v2 ^= 0xee;
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	h.a = v0 ^ v1 ^ v2 ^ v3;
	v1 ^= 0xdd;
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	SIP_ROUND();
	h.b = v0 ^ v1 ^ v2 ^ v3;
	return h;
}

/*
 * A value whose stored form is this many times kyber.max_result_bytes cannot print into the limit: no type's text is that much shorter than its binary form. It is refused before it is read back from TOAST, which would hold it whole.
 */
#define MAX_STORED_OVER_TEXT 8

/*
 * The receiver of a run's rows: each becomes its JSON text and its hashes as it arrives, and the executor's tuple goes, so a run holds one copy of its rows, and stops at kyber.max_result_bytes rather than holding them first and counting after. For a statement on the delta path it also takes what each row needs there, its key and its sort columns, from the slot it is handed, since nothing holds the tuples after.
 */
typedef struct RowsDest
{
	DestReceiver pub;
	LiveResult *result;
	MemoryContext keep;			/* what the result lives in */
	MemoryContext row;			/* what one row's values take, reset for each */
	FmgrInfo   *out;
	int			room;
	Size		bytes;			/* the JSON text of its rows */
	Size		max_bytes;		/* 0 for no limit */
	bool		over;			/* it passed max_bytes, and stopped */
	int			max_rows;		/* 0 where the executor counts: a count of its own keeps a plan from running in parallel */
	uint64		nrows;
	bool		rows_over;		/* it passed max_rows, and stopped */
	int			ncols;			/* of the descriptor `out` was made for */
	bool		want_seed;		/* the run seeds its rows for the delta path, under a classification current as it starts */
	DeltaPlan  *candidate;		/* the kept plan's, which serves if it is current for the plan that runs */
	DeltaPlan  *seed;			/* the classification each row is seeded for; NULL for none */
	SPIPlanPtr	plan;			/* the plan that runs, to classify once it has been made current */
	KeptPlan   *kept;			/* the kept plan `plan` is, whose refusal it may hold (refusal_holds); NULL for a fresh parse */
	uint64		seen;			/* the invalidations counted as the run began, which stamp a refusal */
	bool		classified;		/* seed was made here, in the run's memory */
#ifdef KYBER_FAULTS
	bool		fault;			/* a probe's: a build for tests builds a value wrong (kyber.delta_faults) */
#endif
	int			nsort;
	int			nsec;
	int			window;			/* a run that reads past its window (kyber_delta_reserve_stmt): the window's rows, which come as any run's do; 0 for none */
	int			ahead;			/* and the most rows past it, each kept as its key and sort values alone */
	bool		has_visible_ncols;
	int			visible_ncols;	/* when has_visible_ncols: serialize only first visible_ncols, seed from full slot */
	char	  **colnames;		/* what every run of this receiver shares: a family's are of one plan */
	Oid		   *coltypes;
} RowsDest;

/*
 * Whether work came while a check runs. Preloaded, on a primary, every transaction that writes here counts itself as it commits, so a count past the one read before the pass decoded is a commit decoding has not reached. Otherwise WAL past what was decoded is the sign, though it can be another table's or database's: a check that gives way to it too often runs whole.
 */
static bool
check_should_yield(void)
{
	if (kyber_preloaded && !in_recovery)
		return pg_atomic_read_u64(&my_db->commits) != commits_before_decoding;
	return flush_ptr() > decoded_lsn();
}

#ifdef KYBER_FAULTS
/*
 * A build for tests' pause (kyber.check_pause before a check reads its rows, kyber.family_pause after a family probe's pass reads its own), for its whole time. pg_usleep returns early at any signal: on x64 the pause of a check run right after another gave way often lasted a millisecond, so that check ended before a test could read that the change it gave way to was delivered first. A worker told to end stops pausing. A test sees it as kyber.probe_pause's: the setting's name as the activity, waiting as pg_sleep does.
 */
static void
fault_pause(int ms, const char *setting)
{
	TimestampTz until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), ms);
	long		left;

	if (ms <= 0)
		return;
	pgstat_report_activity(STATE_RUNNING, setting);
	pgstat_report_wait_start(WAIT_EVENT_PG_SLEEP);
	while (!ProcDiePending && (left = TimestampDifferenceMilliseconds(GetCurrentTimestamp(), until)) > 0)
		pg_usleep(left * 1000L);
	pgstat_report_wait_end();
}
#endif

/*
 * The timeout's look, in its signal handler: an atomic read, and a cancel as a client's would raise it, with the latch set. The run is cancelled at the next place it looks for interrupts, which a scan does page by page, and its subtransaction ends as a canceled run's does. Only while a check may give way: a cancel held off outside a run is dropped (hold_cancel).
 */
static void
check_look(void)
{
	if (check_may_yield && pg_atomic_read_u64(&my_db->commits) != commits_before_decoding)
	{
		check_cancelled = true;
		InterruptPending = true;
		QueryCancelPending = true;
		/* A run waiting on a lock wakes for it, as for a client's cancel. */
		SetLatch(MyLatch);
	}
}

/* Whether a check that runs alone gives way to a commit within CHECK_LOOK_MS, whatever its plan reads before its first row. */
static bool
check_can_cancel(void)
{
#if PG_VERSION_NUM >= 150000
	return kyber_preloaded && !in_recovery && check_look_timeout != MAX_TIMEOUTS;
#else
	return false;
#endif
}

static void
check_look_arm(void)
{
	if (check_can_cancel())
	{
#if PG_VERSION_NUM >= 150000
		enable_timeout_every(check_look_timeout, TimestampTzPlusMilliseconds(GetCurrentTimestamp(), CHECK_LOOK_MS), CHECK_LOOK_MS);
#endif
	}
}

static void
check_look_disarm(void)
{
	if (check_can_cancel())
		disable_timeout(check_look_timeout, false);
	/* A look after the run held cancels off again (disarm_rerun_limits) leaves one pending, which, like any outside a run, is dropped. */
	QueryCancelPending = false;
}

static void
rows_startup(DestReceiver *self, int operation, TupleDesc desc)
{
	RowsDest   *d = (RowsDest *) self;
	MemoryContext old = MemoryContextSwitchTo(d->keep);
	LiveResult *r = palloc0(sizeof(LiveResult));
	int			i;

	r->ncols = (d->has_visible_ncols && d->visible_ncols <= desc->natts) ? d->visible_ncols : desc->natts;
	if (d->out == NULL)
	{
		d->colnames = palloc(sizeof(char *) * Max(r->ncols, 1));
		d->coltypes = palloc(sizeof(Oid) * Max(r->ncols, 1));
		d->out = palloc(sizeof(FmgrInfo) * Max(r->ncols, 1));
		for (i = 0; i < r->ncols; i++)
		{
			Form_pg_attribute att = TupleDescAttr(desc, i);
			Oid			out;
			bool		varlena;

			d->colnames[i] = pstrdup(NameStr(att->attname));
			/* A domain by its base type, as a server's RowDescription names it, so that a column reads here as it does in a query. */
			d->coltypes[i] = getBaseType(att->atttypid);
			getTypeOutputInfo(att->atttypid, &out, &varlena);
			fmgr_info_cxt(out, &d->out[i], d->keep);
		}
		d->ncols = r->ncols;
	}
	else
	{
		/* Another descriptor's values read with these output functions would be misread, a pointer taken for a number or a number for a pointer. */
		bool		same = d->ncols == r->ncols;

		for (i = 0; same && i < r->ncols; i++)
			same = d->coltypes[i] == getBaseType(TupleDescAttr(desc, i)->atttypid) && strcmp(d->colnames[i], NameStr(TupleDescAttr(desc, i)->attname)) == 0;
		if (!same)
			ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("a live query is one SELECT")));
	}
	r->colnames = d->colnames;
	r->coltypes = d->coltypes;
	/* The executor starts the receiver once the plan cache has made the plan current: its query tree is the one that runs. A refusal held is asked first, for a kept plan's last classification that is no longer current is one a refusal followed. */
	if (d->want_seed && d->seed == NULL && !refusal_holds(d->kept, d->plan))
	{
		if (d->candidate && kyber_delta_current(d->candidate, d->plan))
			d->seed = d->candidate;
		else
		{
			d->seed = classify_plan(d->plan, d->keep);
			d->classified = d->seed != NULL;
			if (d->seed == NULL)
				note_refused(d->kept, d->plan, d->seen);
		}
	}
	d->nsort = d->seed ? kyber_delta_nsort(d->seed) : 0;
	d->nsec = d->seed ? kyber_delta_nsec(d->seed) : 0;
	d->room = 16;
	r->rows = palloc(sizeof(char *) * d->room);
	r->hashes = palloc(sizeof(RowHash) * d->room);
	r->digests = palloc(sizeof(uint64) * d->room);
	if (d->seed)
	{
		/* If extra hidden columns were needed but not present in this descriptor (e.g. unmodified SPI run), skip seeding cleanly. */
		if (kyber_delta_extra_ncols(d->seed) > 0 && desc->natts < kyber_delta_visible_ncols(d->seed) + kyber_delta_extra_ncols(d->seed))
			r->seed_failed = true;
		else
		{
			r->keys = palloc(sizeof(char *) * d->room);
			r->sort = palloc(sizeof(Datum) * (d->room * d->nsort + 1));
			r->sortnull = palloc(sizeof(bool) * (d->room * d->nsort + 1));
			if (d->nsec > 0)
				r->sec_keys = palloc0(sizeof(char *) * (d->room * d->nsec + 1));
		}
	}
	d->result = r;
	d->bytes = 0;
	MemoryContextSwitchTo(old);
}

static bool
rows_receive(TupleTableSlot *slot, DestReceiver *self)
{
	RowsDest   *d = (RowsDest *) self;
	LiveResult *r = d->result;
	MemoryContext old = MemoryContextSwitchTo(d->row);
	TupleDesc	desc = slot->tts_tupleDescriptor;
	StringInfoData row;
	uint64		h = KYBER_ROW_HASH_START;
	int			c;
	bool		seeding;
#ifdef KYBER_FAULTS
	bool		faulted = false;
#endif

	if (check_may_yield && ++check_rows % CHECK_LOOK_ROWS == 0 && check_should_yield())
	{
		check_stopped = true;
		MemoryContextSwitchTo(old);
		return false;
	}
	/* One row past the limit is enough to know it was passed. */
	if (d->max_rows > 0 && ++d->nrows > (uint64) d->max_rows)
	{
		d->rows_over = true;
		MemoryContextSwitchTo(old);
		return false;
	}
	MemoryContextReset(d->row);
	/*
	 * A row past the window, which no client is shown: its key and sort values, and nothing printed or detoasted. A key that cannot be made, or a classification that sorts by anything but the two, ends the read there, and the run keeps no reserve.
	 */
	if (d->window > 0 && r->nrows == d->window)
	{
		int			at = r->nrows + r->ahead;
		int			room = d->window + d->ahead;

		if (d->seed == NULL || d->nsort != 2 || d->nsec != 0 || r->seed_failed || r->ahead >= d->ahead)
		{
			r->ahead = 0;
			MemoryContextSwitchTo(old);
			return false;
		}
		MemoryContextSwitchTo(d->keep);
		if (r->ahead == 0 && room > d->room)
		{
			r->keys = repalloc(r->keys, sizeof(char *) * room);
			r->sort = repalloc(r->sort, sizeof(Datum) * 2 * room);
			r->sortnull = repalloc(r->sortnull, sizeof(bool) * 2 * room);
		}
		if (!kyber_delta_seed_row(d->seed, slot, &r->keys[at], &r->sort[2 * at], &r->sortnull[2 * at], NULL))
		{
			r->ahead = 0;
			MemoryContextSwitchTo(old);
			return false;
		}
		r->ahead++;
		MemoryContextSwitchTo(old);
		return true;
	}
	slot_getallattrs(slot);
	initStringInfo(&row);
	appendStringInfoChar(&row, '[');
	for (c = 0; c < r->ncols; c++)
	{
		char	   *v = NULL;

		if (!slot->tts_isnull[c])
		{
			if (d->max_bytes > 0 && TupleDescAttr(desc, c)->attlen == -1 &&
				toast_raw_datum_size(slot->tts_values[c]) / MAX_STORED_OVER_TEXT > d->max_bytes)
			{
				d->over = true;
				MemoryContextSwitchTo(old);
				return false;
			}
			v = OutputFunctionCall(&d->out[c], slot->tts_values[c]);
#ifdef KYBER_FAULTS
			/* A build for tests only: a planted bug, one text value built wrong with a digest that agrees, which only the check can find. */
			if (d->fault && !faulted && kyber_delta_faults_left > 0 && (d->coltypes[c] == TEXTOID || d->coltypes[c] == VARCHAROID))
			{
				v = psprintf("%s~", v);
				faulted = true;
				kyber_delta_faults_left--;
			}
#endif
		}
		h = kyber_row_append(&row, h, v, c == 0);
	}
	appendStringInfoChar(&row, ']');
	d->bytes += row.len;
	if (d->max_bytes > 0 && d->bytes > d->max_bytes)
	{
		d->over = true;
		MemoryContextSwitchTo(old);
		return false;
	}
	MemoryContextSwitchTo(d->keep);
	seeding = d->seed != NULL && !r->seed_failed;
	if (r->nrows == d->room)
	{
		d->room = Max(d->room * 2, 16);
		r->rows = repalloc(r->rows, sizeof(char *) * d->room);
		r->hashes = repalloc(r->hashes, sizeof(RowHash) * d->room);
		r->digests = repalloc(r->digests, sizeof(uint64) * d->room);
		if (seeding)
		{
			r->keys = repalloc(r->keys, sizeof(char *) * d->room);
			r->sort = repalloc(r->sort, sizeof(Datum) * (d->room * d->nsort + 1));
			r->sortnull = repalloc(r->sortnull, sizeof(bool) * (d->room * d->nsort + 1));
			if (d->nsec > 0)
				r->sec_keys = repalloc(r->sec_keys, sizeof(char *) * (d->room * d->nsec + 1));
		}
	}
	r->rows[r->nrows] = pnstrdup(row.data, row.len);
	r->hashes[r->nrows] = kyber_row_hash(row.data, row.len);
	r->digests[r->nrows] = h;
	if (seeding && !kyber_delta_seed_row(d->seed, slot, &r->keys[r->nrows], &r->sort[r->nrows * d->nsort], &r->sortnull[r->nrows * d->nsort], d->nsec > 0 ? &r->sec_keys[r->nrows * d->nsec] : NULL))
		r->seed_failed = true;
	r->xor ^= h;
	if (r->nrows == 0)
		r->first = h;
	r->last = h;
	r->nrows++;
	MemoryContextSwitchTo(old);
	return true;
}

/* The last row's values go with the run: one large value would otherwise stay in memory until the next. */
static void
rows_shutdown(DestReceiver *self)
{
	MemoryContextReset(((RowsDest *) self)->row);
}

/*
 * The receiver of a family probe's rows (probe_family): each row is a probe's, with its query's place in the family as one more column after the probe's own, which the rows' receiver reads past. The places go beside the rows, in the order the rows came.
 */
typedef struct FamilyDest
{
	DestReceiver pub;
	RowsDest   *rows;
	int		   *ords;			/* each row's query, 0-based */
	int			room;
	int			nmembers;
	bool		stray;			/* a place no query of the family has, which only a plan gone wrong returns */
} FamilyDest;

static void
family_startup(DestReceiver *self, int operation, TupleDesc desc)
{
	FamilyDest *f = (FamilyDest *) self;

	rows_startup(&f->rows->pub, operation, desc);
	f->room = 64;
	f->ords = MemoryContextAlloc(f->rows->keep, sizeof(int) * f->room);
	f->stray = false;
}

static bool
family_receive(TupleTableSlot *slot, DestReceiver *self)
{
	FamilyDest *f = (FamilyDest *) self;
	int			last = slot->tts_tupleDescriptor->natts - 1;
	int			at = f->rows->result->nrows;
	int64		ord;

	slot_getallattrs(slot);
	ord = slot->tts_isnull[last] ? 0 : DatumGetInt64(slot->tts_values[last]);
	if (ord < 1 || ord > f->nmembers)
	{
		f->stray = true;
		return false;
	}
	if (!rows_receive(slot, &f->rows->pub))
		return false;
	if (at == f->room)
	{
		f->room *= 2;
		f->ords = repalloc(f->ords, sizeof(int) * f->room);
	}
	f->ords[at] = (int) ord - 1;
	return true;
}

static void
family_shutdown(DestReceiver *self)
{
	rows_shutdown(&((FamilyDest *) self)->rows->pub);
}

static void
rows_noop(DestReceiver *self)
{
}

/*
 * Whether planning this statement could fold a function's result into the plan: a function of the database's own that says it is IMMUTABLE, which the planner calls once and replaces by what it returned. One that reads a setting makes a plan made for one identity answer for another (keep_types), and one whose body holds a table's row type leaves no plan that names it (kyber_capture_note_bodies). Nothing shows that the planner did, so any such function reachable from the statement counts: in its rewritten form, so views and row-level security policies are in it, and through the bodies of SQL functions, which the planner inlines. An extension's function is taken at its word. A body that cannot be read counts too, and so does any on a standby, where a run may take no subtransaction to read one in.
 */
typedef struct FoldCheck
{
	List	   *seen;			/* the SQL functions already read */
} FoldCheck;

static bool fold_walker(Node *node, void *context);

static bool
sql_body_folds(HeapTuple proc, FoldCheck *check)
{
	MemoryContext old = CurrentMemoryContext;
	ResourceOwner owner = CurrentResourceOwner;
	uint32		interrupts = InterruptHoldoffCount;
	uint32		cancels = QueryCancelHoldoffCount;
	volatile bool folds = true;

	if (in_recovery)
		return true;
	/* A body is read as the planner would read it, and reading one can fail: a subtransaction undoes it. */
	BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(old);
	PG_TRY();
	{
		bool		isnull;
		Datum		body = SysCacheGetAttr(PROCOID, proc, Anum_pg_proc_prosqlbody, &isnull);

		if (!isnull)
			folds = fold_walker(stringToNode(TextDatumGetCString(body)), check);
		else
		{
			char	   *src = TextDatumGetCString(SysCacheGetAttr(PROCOID, proc, Anum_pg_proc_prosrc, &isnull));
			SQLFunctionParseInfoPtr pinfo = prepare_sql_fn_parse_info(proc, NULL, InvalidOid);
			ListCell   *lc;
			bool		any = false;

			foreach(lc, pg_parse_query(src))
			{
				RawStmt    *raw = lfirst_node(RawStmt, lc);
				List	   *rewritten;

#if PG_VERSION_NUM >= 150000
				rewritten = pg_analyze_and_rewrite_withcb(raw, src, (ParserSetupHook) sql_fn_parser_setup, pinfo, NULL);
#else
				rewritten = pg_analyze_and_rewrite_params(raw, src, (ParserSetupHook) sql_fn_parser_setup, pinfo, NULL);
#endif
				any = fold_walker((Node *) rewritten, check) || any;
			}
			folds = any;
		}
		RollbackAndReleaseCurrentSubTransaction();
		MemoryContextSwitchTo(old);
		CurrentResourceOwner = owner;
	}
	PG_CATCH();
	{
		/* The error zeroed both, and this runs after a run as well as in one (keep_types): outside one, the worker holds cancels off. */
		InterruptHoldoffCount = interrupts;
		QueryCancelHoldoffCount = cancels;
		FlushErrorState();
		RollbackAndReleaseCurrentSubTransaction();
		MemoryContextSwitchTo(old);
		CurrentResourceOwner = owner;
		folds = true;
	}
	PG_END_TRY();
	return folds;
}

static bool
function_folds(Oid func, void *context)
{
	FoldCheck  *check = context;
	HeapTuple	proc;
	Form_pg_proc form;
	bool		folds = false;

	if (func < FirstNormalObjectId || list_member_oid(check->seen, func))
		return false;
	proc = SearchSysCache1(PROCOID, ObjectIdGetDatum(func));
	if (!HeapTupleIsValid(proc))
		return true;
	form = (Form_pg_proc) GETSTRUCT(proc);
	check->seen = lappend_oid(check->seen, func);
	if (!OidIsValid(getExtensionOfObject(ProcedureRelationId, func)))
	{
		if (form->provolatile == PROVOLATILE_IMMUTABLE)
			folds = true;
		else if (form->prolang == SQLlanguageId)
			folds = sql_body_folds(proc, check);
	}
	ReleaseSysCache(proc);
	return folds;
}

static bool
fold_walker(Node *node, void *context)
{
	if (node == NULL)
		return false;
	if (check_functions_in_node(node, function_folds, context))
		return true;
	if (IsA(node, Query))
		return query_tree_walker((Query *) node, fold_walker, context, 0);
	return expression_tree_walker(node, fold_walker, context);
}

static bool
statement_folds(SPIPlanPtr plan)
{
	FoldCheck	check = {NIL};
	ListCell   *lc;

	foreach(lc, SPI_plan_get_plan_sources(plan))
	{
		CachedPlanSource *ps = lfirst(lc);

		if (fold_walker((Node *) ps->query_list, &check))
			return true;
	}
	return false;
}

/* What a fresh parse of a kept plan's statement calls (kyber_query_calls), which the kept plan's own parse is. */
static void
note_calls(KeptPlan *k, SPIPlanPtr fresh)
{
	List	   *queries = NIL;
	List	   *fns;
	bool		open;
	ListCell   *lc;

	foreach(lc, SPI_plan_get_plan_sources(fresh))
		queries = list_concat(queries, ((CachedPlanSource *) lfirst(lc))->query_list);
	fns = kyber_query_calls(queries, &open);
	if (k->calls)
		pfree(k->calls);
	k->calls = NULL;
	k->ncalls = 0;
	k->calls_known = !open;
	if (!open && fns != NIL)
	{
		k->calls = MemoryContextAlloc(worker_cxt, sizeof(Oid) * list_length(fns));
		foreach(lc, fns)
			k->calls[k->ncalls++] = lfirst_oid(lc);
	}
	list_free(fns);
	list_free(queries);
}

/*
 * Refuses a statement that writes (a data-modifying statement or WITH, or SELECT FOR UPDATE) with the
 * error a read-only transaction gives, before SPI's read-only execution refuses it in terms of
 * non-volatile functions. A write inside a function is refused by the executor, the run being
 * read-only (run_one).
 */
static void
refuse_writes(SPIPlanPtr plan)
{
	ListCell   *lc;

	foreach(lc, SPI_plan_get_plan_sources(plan))
	{
		CachedPlanSource *ps = lfirst(lc);
		ListCell   *qc;

		foreach(qc, ps->query_list)
		{
			Query	   *query = lfirst_node(Query, qc);

			if (query->commandType != CMD_SELECT || query->hasModifyingCTE || query->rowMarks != NIL)
				PreventCommandIfReadOnly(GetCommandTagName(CreateCommandTag((Node *) query)));
		}
	}
}

/* What a kept plan's statement holds, parsed and planned. */
static Size
plan_bytes(SPIPlanPtr plan)
{
	Size		bytes = 0;
	ListCell   *lc;

	foreach(lc, SPI_plan_get_plan_sources(plan))
		bytes += MemoryContextMemAllocated(((CachedPlanSource *) lfirst(lc))->context, true);
	return bytes;
}

/*
 * The transaction reruns run in. On a primary, one for a whole batch, with a subtransaction for each
 * run. A recovery conflict that meets a subtransaction ends the process, since Postgres cannot say
 * what a parent holds, so on a standby each run has a transaction of its own, whose conflict is an
 * error, and its own snapshot.
 */
static Snapshot batch_snapshot = NULL;
/* The batch's snapshot, once decoding has passed every commit it shows (probe_catch_up); NULL before, and in a batch that had no need. */
static Snapshot batch_caught = NULL;

/*
 * Counts the batch's snapshots: on a standby an error, or a run of its own, takes another within the batch (batch_begin), and an outcome is applied only on the snapshot it was worked out on. On a standby too, the end of the record replay began last when the snapshot was taken, and the snapshot decoding last caught up with.
 */
static uint64 snapshot_number = 0;
/* On a primary, where the WAL's inserts stood just after the snapshot: every commit it shows ends before there (probe_catch_up). */
static XLogRecPtr batch_insert_end = InvalidXLogRecPtr;
#if PG_VERSION_NUM >= 160000
static XLogRecPtr batch_replay_end = InvalidXLogRecPtr;
static uint64 caught_up_snapshot = 0;
#endif

/*
 * The cache invalidations counted when the batch's snapshot was taken. TRUNCATE and a table rewrite are not MVCC-safe: once one commits, a scan under an older snapshot reads the table's new storage, as if the rows had always been so. A probe works a change out against the rows held, so it must read nothing such a commit left since the snapshot: one that took in an invalidation since of a relation it reads, or one no relation names, gives way to a run, whose result is what Postgres returns (probe_invalidated).
 */
static uint64 batch_invalidations = 0;

/*
 * `rels` with every relation whose storage a TRUNCATE or a rewrite of one of them can swap under the batch's snapshot: each one's indexes and TOAST and, for a partition, its ancestors.
 */
static List *
with_storage(List *rels)
{
	int			n = list_length(rels);
	int			i;

	for (i = 0; i < n; i++)
	{
		Oid			relid = list_nth_oid(rels, i);
		Relation	rel = RelationIdGetRelation(relid);

		if (!RelationIsValid(rel))
			continue;
		rels = list_concat_unique_oid(rels, RelationGetIndexList(rel));
		if (OidIsValid(rel->rd_rel->reltoastrelid))
		{
			Relation	toast = RelationIdGetRelation(rel->rd_rel->reltoastrelid);

			rels = list_append_unique_oid(rels, rel->rd_rel->reltoastrelid);
			if (RelationIsValid(toast))
			{
				rels = list_concat_unique_oid(rels, RelationGetIndexList(toast));
				RelationClose(toast);
			}
		}
		if (rel->rd_rel->relispartition)
			rels = list_concat_unique_oid(rels, get_partition_ancestors(relid));
		RelationClose(rel);
	}
	return rels;
}

/*
 * The relations the probe of `stmt` reads, with their storage (with_storage). A view's relation is among them, and so is each partition the plan kept. And the relations of the composite types in its values and its parameters', which ALTER TYPE writes: a probe after one would return its rows in the type's new shape, beside rows kept in the old one.
 */
static List *
probe_relations(PlannedStmt *stmt, const Oid *ptypes, int nptypes)
{
	List	   *rels = NIL;
	ListCell   *lc;

	foreach(lc, stmt->rtable)
	{
		RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

		if (rte->rtekind == RTE_RELATION || (rte->rtekind == RTE_SUBQUERY && OidIsValid(rte->relid)))
			rels = list_append_unique_oid(rels, rte->relid);
	}
	foreach(lc, stmt->relationOids)
		rels = list_append_unique_oid(rels, lfirst_oid(lc));
	return list_concat_unique_oid(with_storage(rels), kyber_plan_type_relations(stmt, ptypes, nptypes));
}

/*
 * What the invalidations counted since `from` can change, at most. Each names a relation, nothing a statement reads (a name no run watched, whose relation's own message comes with it), or anything at all (named), and the ring forgets the oldest.
 */
typedef enum InvalidatedSince
{
	SINCE_NOTHING,				/* none, or only names no run watched */
	SINCE_RELATIONS,			/* what the relations they name are part of */
	SINCE_ANYTHING,				/* anything: one names no relation, or the ring no longer holds them all */
} InvalidatedSince;

static InvalidatedSince
invalidated_since(uint64 from)
{
	uint64		c;
	bool		names_one = false;

	if (invalidations <= from)
		return SINCE_NOTHING;
	if (invalidations - from >= NAMED_RING)
		return SINCE_ANYTHING;
	for (c = from + 1; c <= invalidations; c++)
	{
		int64		what = named[c % NAMED_RING];

		if (what == NAMES_ANYTHING)
			return SINCE_ANYTHING;
		names_one |= what != NAMES_NOTHING;
	}
	return names_one ? SINCE_RELATIONS : SINCE_NOTHING;
}

/* Whether an invalidation counted since `from` names one of `rels`, or anything: finding `rels` can take in more. */
static bool
invalidated_any_of(uint64 from, List *rels)
{
	uint64		c;

	if (invalidations - from >= NAMED_RING)
		return true;
	for (c = from + 1; c <= invalidations; c++)
	{
		int64		what = named[c % NAMED_RING];

		if (what == NAMES_ANYTHING || (what > 0 && list_member_oid(rels, (Oid) what)))
			return true;
	}
	return false;
}

/*
 * Whether an invalidation counted since `from` can change what the probe of `stmt` reads: one that names a relation it reads, or any relation once `nested` (a function's own executor ran under it, reading what no plan names), or one that names none. `*rels` keeps its relations once a message that names one asks for them. Those the ring no longer holds count.
 */
static bool
probe_invalidated(uint64 from, PlannedStmt *stmt, const Oid *ptypes, int nptypes, bool nested, List **rels)
{
	switch (invalidated_since(from))
	{
		case SINCE_NOTHING:
			return false;
		case SINCE_ANYTHING:
			return true;
		case SINCE_RELATIONS:
			break;
	}
	if (nested)
		return true;
	if (*rels == NIL)
		*rels = probe_relations(stmt, ptypes, nptypes);
	return invalidated_any_of(from, *rels);
}

/*
 * Whether an invalidation counted since `from` can change what a run returned, from what it depended on (LiveResult's depends: every relation its plans named, a function's own plans among them, and its values' composite types): one that names one of those or their storage (with_storage), any relation once they are not all of them, or one that names none. An autovacuum of a table the run did not read, or of a catalog, costs it nothing, as it costs a probe nothing.
 */
static bool
run_invalidated(uint64 from, List *depends, bool complete)
{
	List	   *rels;
	bool		moved;

	switch (invalidated_since(from))
	{
		case SINCE_NOTHING:
			return false;
		case SINCE_ANYTHING:
			return true;
		case SINCE_RELATIONS:
			break;
	}
	if (!complete)
		return true;
	rels = with_storage(list_copy(depends));
	moved = invalidated_any_of(from, rels);
	list_free(rels);
	return moved;
}

/*
 * Whether a kept plan is still what a fresh parse of its statement would make: verified (verify_kept_types) since every invalidation that can change that parse. One that names a relation the statement does not depend on changes nothing a parse reads, so the plan stays verified past it. The relations are the plan cache's own, those it parses the statement again for, as of its last parse, and the relations of the composite types its values have (kyber_query_type_relations), which no plan depends on: the plan cache parses again after the worker empties its caches (catalog_moved), but with the parameters' types as they were, and a fresh parse can infer another from an attribute's. Whatever else makes the plan cache parse again is counted here too (a function, a type, an operator, a name a run watched, a role, a setting), but for that emptying, which changes no catalog.
 */
static bool
kept_verified(KeptPlan *k)
{
	uint64		now = invalidations;
	List	   *rels = NIL;
	ListCell   *lc;
	bool		moved;

	if (k->verified == 0 || k->plan == NULL)
		return false;
	if (k->verified == now)
		return true;
	switch (invalidated_since(k->verified))
	{
		case SINCE_ANYTHING:
			return false;
		case SINCE_NOTHING:
			k->verified = now;
			return true;
		case SINCE_RELATIONS:
			break;
	}
	moved = false;
	foreach(lc, SPI_plan_get_plan_sources(k->plan))
	{
		CachedPlanSource *ps = lfirst(lc);
		List	   *types;
		bool		over;

		/* A parse that failed when the plan cache tried it again leaves no queries, and no relations to say what it read. */
		moved |= ps->query_list == NIL;
		types = kyber_query_type_relations(ps->query_list, ps->param_types, ps->num_params, &over);
		rels = list_concat_unique_oid(list_concat_unique_oid(rels, ps->relationOids), types);
		list_free(types);
		moved |= over;
	}
	moved = moved || invalidated_any_of(k->verified, rels) || invalidations != now;
	list_free(rels);
	if (moved)
		return false;
	k->verified = now;
	return true;
}

/*
 * Whether a kept plan's last classification, which refused it the delta path (a unique key's lookup, a volatile function, a shape the path does not take), still says so, so that a run of it need not classify it again: each classification opens the tables it reads and their indexes, which for a cheap statement on runs was a third of what its run took. A classification is a function of the plan cache's analysis of the statement, of the catalog as the query's role reads it (a table's indexes and the NOT NULL of their columns, its replica identity, policies, triggers, partitions and persistence, a function's body or volatility, a type, an operator's class) and of settings. The kept plan fixes the role and the subscriber's settings (kept_key); every change to the rest comes with a message this process counts: the plan cache parses again only for one, a role's or a database's settings and a reload are counted as one (sweep_catalog_changes), and the relation, function, type and operator caches all count theirs (count_invalidation). So a refusal holds while every message since the count its run read as it began names nothing (SINCE_NOTHING): one taken in after that, during the classification itself among them, forgets it. One that names any relation forgets it too, not only one of the statement's: a classification reads tables its statement names nowhere, inside a function it inlines, and another classification costs less than working out which. A refusal held past its time costs no result anything, since its queries run, and a run is always right: only the path waits for the next classification.
 *
 * A kept plan whose classification on the path the catalog has since made stale (kyber_delta_current) keeps it while its runs refuse the path: the refusal is asked first, so that neither is worked out again. A classification on the path clears the refusal (delta_after_run).
 */
static bool
refusal_holds(KeptPlan *k, SPIPlanPtr plan)
{
	List	   *sources;

	if (k == NULL || k->refused == 0 || plan == NULL || plan != k->plan)
		return false;
	sources = SPI_plan_get_plan_sources(plan);
	/* A plan the plan cache is to analyze again took in a message since, or had its caches emptied: classified again, it costs one call. */
	if (invalidated_since(k->refused) != SINCE_NOTHING || list_length(sources) != 1 || !((CachedPlanSource *) linitial(sources))->is_valid)
	{
		k->refused = 0;
		return false;
	}
	k->refused = invalidations;
	return true;
}

/* A classification of a kept plan refused it the path, as of the count its run read as it began: a fresh parse's refusal is its own, and keeps nothing. */
static void
note_refused(KeptPlan *k, SPIPlanPtr plan, uint64 stamp)
{
	if (k != NULL && plan != NULL && plan == k->plan)
		k->refused = stamp;
}

#ifdef KYBER_FAULTS
/* What is left of kyber.probe_faults and kyber.sec_probe_faults since the worker started or reloaded. */
static int	probe_faults_left = 0;
static int	sec_probe_faults_left = 0;
#endif

static uint64 async_flushed = 0;

/*
 * Flushes every commit visible now. A synchronous commit's record is flushed before it is visible,
 * and an asynchronous one's, a loss window's among them, may not be. Only with one about, begun
 * since the last flush that followed all those then done, is a flush needed.
 */
static void
flush_async_commits(void)
{
	if (kyber_preloaded && pg_atomic_read_u64(&my_db->async_started) != async_flushed)
	{
		uint64		done = pg_atomic_read_u64(&my_db->async_done);

		XLogFlush(kyber_insert_end());
		async_flushed = done;
	}
	/* Without the preload no backend counts its asynchronous commits, so whatever is not yet flushed is: nothing is done when nothing is. A standby's records are replayed, each one flushed. */
	else if (!kyber_preloaded && !RecoveryInProgress())
		XLogFlush(kyber_insert_end());
}

/*
 * Begins a batch, whose runs and probes read as of one snapshot. Every commit it shows is flushed
 * before any of them reads: decoding reads only flushed WAL, and a state built from a commit a
 * crash could take back would show a client something the server then forgets.
 */
static void
batch_begin(MemoryContext batch)
{
	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	SPI_connect();
#ifdef KYBER_FAULTS
	/* On a standby, a commit a test makes now is replayed before the snapshot and decoded after it. */
	if (in_recovery && kyber_decode_pause > 0)
		DirectFunctionCall1(pg_sleep, Float8GetDatum(kyber_decode_pause / 1000.0));
	/* On a primary, a commit a test makes now is shown by the snapshot and decoded after it. The activity counts the stops, so that a test can tell one from the next. */
	if (!in_recovery && kyber_snapshot_pause > 0)
	{
		static int	pauses = 0;
		char		activity[64];

		snprintf(activity, sizeof(activity), "kyber.snapshot_pause %d", ++pauses);
		pgstat_report_activity(STATE_RUNNING, activity);
		DirectFunctionCall1(pg_sleep, Float8GetDatum(kyber_snapshot_pause / 1000.0));
	}
#endif
	batch_snapshot = GetTransactionSnapshot();
	if (!in_recovery)
		batch_insert_end = GetXLogInsertRecPtr();
	batch_caught = NULL;
	snapshot_number++;
#if HAVE_KYBER_CORE
	if (ring_seen != NULL)
	{
		hash_destroy(ring_seen);
		ring_seen = NULL;
	}
#endif
	turn_number++;
	kyber_turn_tainted = false;
#if PG_VERSION_NUM >= 160000
	/* Read after the snapshot: no commit it shows ends past the record replay began last (standby_caught_up). */
	if (in_recovery)
		batch_replay_end = GetCurrentReplayRecPtr(NULL);
#endif
	PushActiveSnapshot(batch_snapshot);
#if HAVE_KYBER_CORE
	if (using_core_ring && !dlist_is_empty(&settle_list))
	{
		uint64		sxmin = full_xid(batch_snapshot->xmin);
		/* A transaction of a run's window that has ended can still be on its way to the ring: the least of those. */
		uint64		pending = KyberRingInflightXid(NULL, MyDatabaseId);
		bool		read_all = KyberRingWritePos() == ring_cursor;
		dlist_mutable_iter siter;

		dlist_foreach_modify(siter, &settle_list)
		{
			LiveQuery  *sq = dlist_container(LiveQuery, settle_node, siter.cur);

			if (sq->dead || (read_all && sxmin >= sq->watch_settle_xid && (pending == 0 || pending >= sq->watch_settle_xid)))
				clear_settle(sq);
		}
	}
#endif
	empty_caches_for_types(batch_snapshot);
	flush_async_commits();
	batch_invalidations = invalidations;
#if HAVE_KYBER_CORE
	batch_open = true;
#endif
	MemoryContextSwitchTo(batch);
}

/* Whether an error is a recovery conflict's, which a run takes again; one a query raises with the same code is the query's. */
static bool
is_recovery_conflict(ErrorData *e)
{
	if (!in_recovery || e->funcname == NULL)
		return false;
	if (e->sqlerrcode == ERRCODE_T_R_SERIALIZATION_FAILURE)
		return strcmp(e->funcname, "ProcessInterrupts") == 0 || strcmp(e->funcname, "ProcessRecoveryConflictInterrupt") == 0 || strcmp(e->funcname, "report_recovery_conflict") == 0;
	return e->sqlerrcode == ERRCODE_T_R_DEADLOCK_DETECTED && strcmp(e->funcname, "CheckRecoveryConflictDeadlock") == 0;
}

/*
 * Ends the batch's transaction. On a standby, a conflict that arrived since the last run is taken
 * here, where nothing is lost by it, rather than after the transaction, where it would end the
 * worker.
 */
static void
batch_end(MemoryContext batch)
{
#if HAVE_KYBER_CORE
	batch_open = false;
#endif
	if (in_recovery)
	{
		PG_TRY();
		{
			CHECK_FOR_INTERRUPTS();
		}
		PG_CATCH();
		{
			ErrorData  *e;

			MemoryContextSwitchTo(batch);
			e = CopyErrorData();
			if (!is_recovery_conflict(e))
				PG_RE_THROW();
			FlushErrorState();
		}
		PG_END_TRY();
		/* A function can issue SET even in a read-only transaction.
		 * A standby has no enclosing subtransaction to undo it. */
		AbortCurrentTransaction();
		MemoryContextSwitchTo(batch);
		return;
	}
	PopActiveSnapshot();
	SPI_finish();
	CommitTransactionCommand();
	MemoryContextSwitchTo(batch);
}

/*
 * Whether someone waits for this worker's slot to be released. Replay that must invalidate a slot
 * blocks on its condition variable until its holder lets go, having signalled the holder only once,
 * so a worker that took the signal for an ordinary conflict, or was between transactions, would
 * stop replay for good. Nobody else waits there but a client dropping the slot by name.
 */
static bool
slot_wanted(void)
{
	bool		wanted;

	if (MyReplicationSlot == NULL)
		return false;
	SpinLockAcquire(&MyReplicationSlot->active_cv.mutex);
	wanted = !proclist_is_empty(&MyReplicationSlot->active_cv.wakeup);
	SpinLockRelease(&MyReplicationSlot->active_cv.mutex);
	return wanted;
}

static void
leave_if_slot_wanted(void)
{
	if (in_recovery && slot_wanted())
		ereport(FATAL,
				(errcode(ERRCODE_T_R_SERIALIZATION_FAILURE),
				 errmsg("kyber's worker gives up its slot, which recovery must invalidate; clients subscribe again")));
}

/*
 * A cancel may only end a rerun. Outside one an error would have nothing to catch it and would end the worker, for every subscriber, so the worker holds cancels off for its whole life but for the reruns themselves, and one that arrives meanwhile (pg_cancel_backend on an idle worker) is dropped. An error zeroes the holdoff count on its way out, so the count is assigned here rather than counted.
 */
static inline void
allow_cancel(void)
{
	QueryCancelPending = false;
	QueryCancelHoldoffCount = 0;
}

static inline void
hold_cancel(void)
{
	QueryCancelHoldoffCount = 1;
	QueryCancelPending = false;
}

/* The query running now, and its limit: when it passes it, 0 for no limit, and which setting that is. */
static LiveQuery *rerun_query = NULL;
static TimestampTz rerun_started = 0;
static TimestampTz rerun_deadline = 0;
static int	rerun_limit_ms = 0;
static const char *rerun_limit_name = NULL;
static bool rerun_capped = false;	/* that limit is a probe's bound, not a setting's */

/* A run in an ordinary session, kyber.watch_exec's (kyber_session_run_begin): the hooks below hold it to what they hold the worker's runs to. */
static bool session_rerun = false;

static inline bool
rerunning(void)
{
	return rerun_query != NULL || session_rerun;
}

/* The lock_timeout outside a rerun, and in the one running; and until when reruns look before they wait. */
static int	session_lock_timeout = 0;
static int	rerun_lock_timeout = 0;
static TimestampTz lock_wary_until = 0;

/* A query that took no notice of its limit or broke the worker: it ended this worker, and the next refuses it. */
static uint64 overran_key = 0;
static uint64 refused_key = 0;

/*
 * A function in a rerun set what makes an error, or a transaction's age, end the session, as a subscriber's settings cannot, and the worker starts with neither. Without a mark, its client's next subscribe would end the next worker too. Runs before the transaction's abort, which puts what it set back: it is registered after the connection, whose own callback aborts it.
 */
static void
note_session_ended(int code, Datum arg)
{
	bool		ending = ExitOnAnyError;

#if PG_VERSION_NUM >= 170000
	ending = ending || TransactionTimeout > 0;
#endif
	if (overran_key == 0 && rerun_query != NULL && ending)
		overran_key = key_hash(rerun_query->key, rerun_query->keylen);
}

/*
 * A function may catch a timeout's error (`EXCEPTION WHEN query_canceled`) and carry on, and only an end to the process stops it then. It is the signal `die` takes, so the error takes effect where any other would.
 */
static void
rerun_overran(void)
{
	overran_key = rerun_query ? key_hash(rerun_query->key, rerun_query->keylen) : 0;
	kill(MyProcPid, SIGTERM);
}

/*
 * The limits of a rerun, armed after the subscriber's settings so that none of them can lift it: kyber.rerun_timeout, or the subscriber's statement_timeout where that is lower, which nothing else would apply to a background worker's SPI.
 */
/*
 * What a login to this database applies from pg_db_role_setting (process_settings), kept per role, the role InvalidOid for everyone: the catalog's rows for this database and for all, in the index's order, which is the order a later one overrides an earlier in. A run is a session of its query's role, whichever role the worker logged in as.
 */
typedef struct RoleSettings
{
	Oid			role;
	List	   *settings;		/* name, value, name, value, in settings_cxt */
	int			rerun_timeout;	/* its kyber.rerun_timeout, 0 for none: the limits it sets tighten the worker's for every query that runs as it */
	int			rerun_share;	/* its kyber.rerun_max_share, 0 for none */
} RoleSettings;

static MemoryContext settings_cxt = NULL;
static HTAB *role_settings = NULL;

/* The tighter of two limits, 0 being none. */
static int
tighter(int a, int b)
{
	return a == 0 ? b : b == 0 ? a : Min(a, b);
}

static RoleSettings *
settings_of(Oid role)
{
	return role_settings ? hash_search(role_settings, &role, HASH_FIND, NULL) : NULL;
}

/*
 * A query's kyber.rerun_timeout and kyber.rerun_max_share: the tightest of the worker's own (the server's, the database's), the session's that subscribed (its role's, by ALTER ROLE … SET, and its database's), and those ALTER ROLE … SET gives the role it runs as. Only a superuser sets either, so a role cannot lift what an administrator gave it, and each only tightens.
 */
static int
query_timeout(LiveQuery *q)
{
	RoleSettings *rs = settings_of(q->role);

	return tighter(tighter(kyber_rerun_timeout, q->rerun_timeout), rs ? rs->rerun_timeout : 0);
}

static int
query_share(LiveQuery *q)
{
	RoleSettings *rs = settings_of(q->role);

	return tighter(tighter(kyber_rerun_max_share, q->rerun_share), rs ? rs->rerun_share : 0);
}

/* How long the worker runs a query before a helper takes it, in ms (run_alone); 0 for as long as it takes. */
static int	run_cap_ms = 0;

/* Its limits, and with `cap_ms` above 0 no longer than that. */
static void
arm_rerun_limits_within(LiveQuery *q, int cap_ms)
{
	int			ms = query_timeout(q);
	int			overran_ms;

	rerun_limit_name = "kyber.rerun_timeout";
	rerun_capped = false;
	if (StatementTimeout > 0 && (ms == 0 || StatementTimeout < ms))
	{
		ms = StatementTimeout;
		rerun_limit_name = "statement_timeout";
	}
	overran_ms = ms;
	if (cap_ms > 0 && (ms == 0 || cap_ms < ms))
	{
		ms = cap_ms;
		rerun_limit_name = "a probe's bound";
		rerun_capped = true;
		/* A run stopped for a helper to take may go on past a cancel it caught, as long as its own limit lets it. */
		if (run_cap_ms == 0)
			overran_ms = ms;
	}
	rerun_query = q;
	rerun_limit_ms = ms;
	rerun_deadline = 0;
	rerun_started = GetCurrentTimestamp();
	/* The variable itself, not the setting: it is read at each wait, and this costs a rerun nothing. */
	if (kyber_rerun_lock_timeout > 0)
		LockTimeout = rerun_started < lock_wary_until ? Min(kyber_rerun_lock_timeout, LOCK_WARY_TIMEOUT_MS) : kyber_rerun_lock_timeout;
	rerun_lock_timeout = LockTimeout;
	allow_cancel();
	if (ms > 0)
	{
		EnableTimeoutParams timeouts[2];

		timeouts[0].id = STATEMENT_TIMEOUT;
		timeouts[0].type = TMPARAM_AFTER;
		timeouts[0].delay_ms = ms;
		timeouts[1].id = USER_TIMEOUT;
		timeouts[1].type = TMPARAM_AFTER;
		timeouts[1].delay_ms = (overran_ms > PG_INT32_MAX - RERUN_GRACE_MS - overran_ms) ? PG_INT32_MAX : overran_ms + Max(overran_ms, RERUN_GRACE_MS);
		rerun_deadline = TimestampTzPlusMilliseconds(rerun_started, ms);
		enable_timeouts(timeouts, overran_ms > 0 ? 2 : 1);
	}
}

static void
arm_rerun_limits(LiveQuery *q)
{
	arm_rerun_limits_within(q, run_cap_ms);
}

/* The run that just failed was stopped for a helper to take. */
static bool
run_was_cut(ErrorData *error)
{
	return run_cap_ms > 0 && rerun_capped && error != NULL && error->sqlerrcode == ERRCODE_QUERY_CANCELED && rerun_deadline != 0 && GetCurrentTimestamp() >= rerun_deadline;
}

/*
 * A probe's bound on the commit ring. Nothing there weighs a changed row before its probe does, as decoding's terms do,
 * and a probe by key can read a row its statement's index would have passed over, asking a function of it that takes
 * years (a jsonpath over deep arrays). Stopped once it has taken a second, or ten of the statement's last runs if that
 * is longer, the probe gives way to a run, and the query's changes go to runs from then on, until ten of its runs take
 * longer than the probe did, as a term that takes too long stays a match (decoder.c, TERM_MS). The second is for a probe
 * that only works out what a run would, a value it takes hundreds of milliseconds to make, which giving way would make
 * twice.
 */
#define PROBE_FLOOR_MS 1000
#define PROBE_RUN_TIMES 10

static int
probe_cap_ms(LiveQuery *q)
{
	double		run_ms = q->delta != NULL ? q->delta->run_cost / 1000.0 : 0;

	return (int) Min(Max((double) PROBE_FLOOR_MS, PROBE_RUN_TIMES * run_ms), (double) PG_INT32_MAX);
}

static void
arm_probe_limits(LiveQuery *q)
{
	arm_rerun_limits_within(q, using_core_ring ? probe_cap_ms(q) : 0);
}

static void
disarm_rerun_limits(void)
{
	hold_cancel();
	if (rerun_deadline != 0)
	{
		DisableTimeoutParams timeouts[2];

		timeouts[0].id = STATEMENT_TIMEOUT;
		timeouts[0].keep_indicator = false;
		timeouts[1].id = USER_TIMEOUT;
		timeouts[1].keep_indicator = false;
		disable_timeouts(timeouts, 2);
	}
	rerun_query = NULL;
	LockTimeout = session_lock_timeout;
	QueryCancelPending = false;
}

/* The rerun passed its limit: so it fails, even if it finished, a function having caught the cancel. */
static void
check_rerun_limit(void)
{
	if (rerun_deadline != 0 && GetCurrentTimestamp() >= rerun_deadline)
		ereport(ERROR,
				(errcode(ERRCODE_QUERY_CANCELED),
				 errmsg("The live query ran past %s (%d ms)", rerun_limit_name, rerun_limit_ms)));
}

/* The cancel an error came from: its limit, by name, rather than Postgres's words for its own timeout. */
static void
describe_cancel(ErrorData *error)
{
	if (error->sqlerrcode == ERRCODE_QUERY_CANCELED && rerun_deadline != 0 && GetCurrentTimestamp() >= rerun_deadline)
		error->message = psprintf("The live query ran past %s (%d ms)", rerun_limit_name, rerun_limit_ms);
}

/*
 * What a rerun leaves in this process that rolling its subtransaction back does not undo. The worker is one session shared by every subscriber, so all of it would reach the next subscriber's rerun: session advisory locks, prepared statements (EXECUTE runs one as whoever calls it, and pg_prepared_statements shows its text), and random()'s seed. The settings a query changes, its cursors, its xact-level locks and its LISTEN go with the rollback.
 *
 * A function that takes the process's replication slot (pg_logical_slot_peek_changes, for a role with REPLICATION) leaves the worker unable to decode: the worker ends rather than crash, and the next one refuses that query.
 */
static void
reset_session_state(LiveQuery *q)
{
	if (MyReplicationSlot != worker_slot)
	{
		overran_key = key_hash(q->key, q->keylen);
		ereport(FATAL, (errmsg("a live query took kyber's replication slot")));
	}
	LockReleaseSession(USER_LOCKMETHOD);
	DropAllPreparedStatements();
	(void) DirectFunctionCall1(setseed, Float8GetDatum((double) (GetCurrentTimestamp() % 2000000) / 1000000.0 - 1.0));
}

/*
 * A rerun runs as the query's role, and its session as that role too: session_user and is_superuser read what they would in the subscriber's own session, not the worker's superuser, whom a policy or a SECURITY DEFINER function that asks would take it for. Under SECURITY_LOCAL_USERID_CHANGE, Postgres refuses to let the query change either, with SET ROLE or SET SESSION AUTHORIZATION.
 */
static void
enter_role(LiveQuery *q, Oid *save_user, int *save_sec)
{
	GetUserIdAndSecContext(save_user, save_sec);
	SetSessionAuthorization(q->role, superuser_arg(q->role));
	SetUserIdAndSecContext(q->role, *save_sec | SECURITY_LOCAL_USERID_CHANGE);
}

/*
 * Back to the worker's own session: its user and security context first, since Postgres changes the session's user only outside a security-restricted context (an assertion in a build with them), then the session's user.
 */
static void
leave_role(void)
{
	SetUserIdAndSecContext(GetAuthenticatedUserId(), 0);
	SetSessionAuthorization(GetAuthenticatedUserId(), true);
}

/*
 * dblink is refused where it is called, since it runs with no executor to watch it inside a PL/pgSQL expression. A connection it opens outlives the rollback, in the one process every subscriber shares: the next subscriber's dblink('name', …) would run as whoever logged that connection in. And what it reads, no commit here reports.
 */
static needs_fmgr_hook_type prev_needs_fmgr_hook = NULL;

static bool
refuse_at_call(Oid fn)
{
	if (rerunning())
	{
		HeapTuple	tup = SearchSysCache1(PROCOID, ObjectIdGetDatum(fn));

		if (HeapTupleIsValid(tup))
		{
			Form_pg_proc p = (Form_pg_proc) GETSTRUCT(tup);
			bool		isnull = true;
			Datum		bin = p->prolang == ClanguageId ? SysCacheGetAttr(PROCOID, tup, Anum_pg_proc_probin, &isnull) : (Datum) 0;

			if (!isnull && strstr(TextDatumGetCString(bin), "dblink") != NULL)
				ereport(ERROR,
						(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
						 errmsg("The query calls %s(), which reads another server: no commit here reports its changes, and its connection would reach other subscribers", NameStr(p->proname))));
			/* The planner asks this of a SQL function before it inlines it; a BEGIN ATOMIC body was parsed when it was made, so its constants do not move. */
			if (p->prolang == SQLlanguageId)
			{
				(void) SysCacheGetAttr(PROCOID, tup, Anum_pg_proc_prosqlbody, &isnull);
				if (isnull)
				{
					char	   *literal = kyber_sql_body_clock_literal(TextDatumGetCString(SysCacheGetAttr(PROCOID, tup, Anum_pg_proc_prosrc, &isnull)));

					if (literal != NULL)
						ereport(ERROR,
								(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
								 errmsg("The query calls %s(), whose body reads the clock through the literal '%s', which Postgres turns into a time as it plans the statement, so no commit can say when its result changes", NameStr(p->proname), literal)));
				}
			}
			ReleaseSysCache(tup);
		}
	}
	return prev_needs_fmgr_hook ? prev_needs_fmgr_hook(fn) : false;
}

/*
 * What planning a statement will copy, by inlining its CTEs: each CTE is one, and NOT MATERIALIZED makes as many copies as it has references, each with the copies inside it. A chain of 1,000 takes minutes and gigabytes, and 30 that each read the last one twice take far longer, on a path of the planner that checks for no interrupt: no timeout, cancel or SIGTERM ends it, and only SIGKILL, which restarts the server, would. MATERIALIZED plans such a chain in milliseconds and changes no result.
 */
typedef struct CteCopies
{
	int			ctes;
	double		copies;
	bool		materialize;
} CteCopies;

static bool
cte_walker(Node *node, void *arg)
{
	CteCopies  *c = arg;

	if (node == NULL)
		return false;
	if (IsA(node, CommonTableExpr))
	{
		CommonTableExpr *cte = (CommonTableExpr *) node;

		c->ctes++;
		if (cte->ctematerialized == CTEMaterializeNever && cte->cterefcount > 1)
			c->copies *= cte->cterefcount;
		if (c->materialize)
			cte->ctematerialized = CTEMaterializeAlways;
	}
	if (IsA(node, Query))
		return query_tree_walker((Query *) node, cte_walker, arg, 0);
	return expression_tree_walker(node, cte_walker, arg);
}

static planner_hook_type prev_planner_hook = NULL;

/* The function a statement being planned is in, for a refusal to name: the innermost line of the error context stack that is not the text of a statement or expression, which end in a quote. */
static const char *
refused_in(void)
{
	char	   *line = GetErrorContextStack();

	while (line != NULL && *line)
	{
		char	   *end = strchr(line, '\n');
		size_t		n = end ? (size_t) (end - line) : strlen(line);

		if (n > 0 && line[n - 1] != '"')
			return psprintf(" (in %.*s)", (int) n, line);
		line = end ? end + 1 : NULL;
	}
	return "";
}

/* Work a statement does once rather than for each change: a plan made, a parse that verifies its types, a kept plan prepared. A run's or a probe's cost measured across one is not what the next would cost, so the cost rule does not take it. */
static uint64 one_offs = 0;

/*
 * How many executors are running in the worker, one inside another: a plan made while one runs is a function's own query, planned as the function is called. Its plan cache can plan it again at every call, where it keeps custom plans, and then every run and probe of the statement plans: a plan made there is part of what each costs, not a one-off, or the cost rule would never measure that statement again. Counted around each executor's run and finish, as pg_stat_statements counts its nesting, so that an error unwinds the count.
 */
static int	exec_nesting = 0;
static ExecutorRun_hook_type prev_executor_run = NULL;
static ExecutorFinish_hook_type prev_executor_finish = NULL;

static void
#if PG_VERSION_NUM >= 180000
nesting_executor_run(QueryDesc *queryDesc, ScanDirection direction, uint64 count)
#else
nesting_executor_run(QueryDesc *queryDesc, ScanDirection direction, uint64 count, bool execute_once)
#endif
{
	exec_nesting++;
	PG_TRY();
	{
#if PG_VERSION_NUM >= 180000
		if (prev_executor_run)
			prev_executor_run(queryDesc, direction, count);
		else
			standard_ExecutorRun(queryDesc, direction, count);
#else
		if (prev_executor_run)
			prev_executor_run(queryDesc, direction, count, execute_once);
		else
			standard_ExecutorRun(queryDesc, direction, count, execute_once);
#endif
	}
	PG_FINALLY();
	{
		exec_nesting--;
	}
	PG_END_TRY();
}

static void
nesting_executor_finish(QueryDesc *queryDesc)
{
	exec_nesting++;
	PG_TRY();
	{
		if (prev_executor_finish)
			prev_executor_finish(queryDesc);
		else
			standard_ExecutorFinish(queryDesc);
	}
	PG_FINALLY();
	{
		exec_nesting--;
	}
	PG_END_TRY();
}

static PlannedStmt *
#if PG_VERSION_NUM >= 190000
rerun_planner(Query *parse, const char *query_string, int cursor_options, ParamListInfo bound_params, ExplainState *es)
#else
rerun_planner(Query *parse, const char *query_string, int cursor_options, ParamListInfo bound_params)
#endif
{
	PlannedStmt *stmt;

	if (exec_nesting == 0)
		one_offs++;
	if (rerunning())
	{
		char	   *literal = kyber_clock_literal(parse, query_string);

		if (literal != NULL)
			ereport(ERROR,
					(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
					 errmsg("The query reads the clock through the literal '%s', which Postgres turns into a time as it plans the statement, so no commit can say when its result changes%s", literal, refused_in())));
	}
	if (rerunning() && parse->commandType == CMD_SELECT)
	{
		CteCopies	c = {0, 1, false};

		(void) cte_walker((Node *) parse, &c);
		if (c.ctes > MAX_CTE_COPIES || c.copies > MAX_CTE_COPIES)
		{
			/* The planner's copy of the statement, its own to scribble on. */
			c.materialize = true;
			(void) cte_walker((Node *) parse, &c);
		}
	}
#if PG_VERSION_NUM >= 190000
	stmt = prev_planner_hook ? prev_planner_hook(parse, query_string, cursor_options, bound_params, es) : standard_planner(parse, query_string, cursor_options, bound_params, es);
#else
	stmt = prev_planner_hook ? prev_planner_hook(parse, query_string, cursor_options, bound_params) : standard_planner(parse, query_string, cursor_options, bound_params);
#endif
	/* A built-in function never reaches a call-time hook, and a PL/pgSQL simple expression never reaches the executor, but every plan comes through here. */
	if (rerunning())
	{
		bool		emits = false;
		char	   *unobserved = NULL;
		const char *slot_call = kyber_plan_refused_call(stmt, &emits, &unobserved);

		if (emits)
			ereport(ERROR, (errcode(ERRCODE_READ_ONLY_SQL_TRANSACTION), errmsg("cannot execute pg_logical_emit_message() in a read-only transaction")));
		if (slot_call)
			ereport(ERROR,
					(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
					 errmsg("The query calls %s(), which works on replication slots: the worker that runs live queries holds one", slot_call)));
		/* Raised here, the plan is never kept, so a PL/pgSQL function's cached expression cannot read the clock unseen in a later run. */
		if (unobserved)
			ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("%s%s", unobserved, refused_in())));
	}
	return stmt;
}

/* The hooks above, in the worker from its start and in an ordinary session from its first run (kyber_session_run_begin). Each does nothing but outside a run. */
static bool rerun_hooks_installed = false;

static void
install_rerun_hooks(void)
{
	if (rerun_hooks_installed)
		return;
	rerun_hooks_installed = true;
	prev_needs_fmgr_hook = needs_fmgr_hook;
	needs_fmgr_hook = refuse_at_call;
	prev_planner_hook = planner_hook;
	planner_hook = rerun_planner;
}

/*
 * A statement prepared in a run outlives its rollback. The worker drops every one after a run (reset_session_state), having none of its own; an ordinary session has its own, among them the statement kyber.watch_exec itself is running in, which dropping would free under it. So a run there may not prepare or deallocate one.
 */
static ProcessUtility_hook_type prev_session_utility = NULL;
static bool session_utility_installed = false;

static void
session_run_utility(PlannedStmt *pstmt, const char *queryString, bool readOnlyTree, ProcessUtilityContext context, ParamListInfo params, QueryEnvironment *queryEnv, DestReceiver *dest, QueryCompletion *qc)
{
	if (session_rerun && (IsA(pstmt->utilityStmt, PrepareStmt) || IsA(pstmt->utilityStmt, DeallocateStmt)))
		ereport(ERROR,
				(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
				 errmsg("A live query cannot prepare or deallocate a statement: it would outlive the run, in a session other subscribers' runs share")));
	if (prev_session_utility)
		prev_session_utility(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
	else
		standard_ProcessUtility(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
}

/*
 * What the worker does around each run, for a run in an ordinary session: read-only, in a subtransaction, as its role, under the worker's hooks. kyber-proxy runs every subscriber's live queries on a few such sessions, as the worker runs them in its one, so what a run leaves behind would reach the next subscriber's: a cursor held open on its rows, a temporary table, a setting.
 */
void
kyber_session_run_begin(KyberSessionRun *run, Oid role)
{
	install_rerun_hooks();
	if (!session_utility_installed)
	{
		session_utility_installed = true;
		prev_session_utility = ProcessUtility_hook;
		ProcessUtility_hook = session_run_utility;
	}
	run->was_read_only = XactReadOnly;
	run->owner = CurrentResourceOwner;
	run->cxt = CurrentMemoryContext;
	GetUserIdAndSecContext(&run->save_user, &run->save_sec);
	XactReadOnly = true;
	BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(run->cxt);
	if (OidIsValid(role))
		SetUserIdAndSecContext(role, run->save_sec | SECURITY_LOCAL_USERID_CHANGE);
	session_rerun = true;
}

/*
 * The run's end, on its error path too: its subtransaction rolls back, taking its cursors, temporary tables, settings and transaction locks. Session advisory locks outlive a rollback, so they are released, as the worker releases them: a session kyber.watch_exec runs in holds none of its own between runs.
 */
void
kyber_session_run_end(KyberSessionRun *run)
{
	session_rerun = false;
	SetUserIdAndSecContext(run->save_user, run->save_sec);
	RollbackAndReleaseCurrentSubTransaction();
	CurrentResourceOwner = run->owner;
	MemoryContextSwitchTo(run->cxt);
	LockReleaseSession(USER_LOCKMETHOD);
	XactReadOnly = run->was_read_only;
}

#if HAVE_KYBER_CORE
/* A transaction a run's snapshot did not show, committed since: the worker's query takes it as a hit. */
typedef struct SettleHit
{
	LiveQuery  *q;
	XLogRecPtr	lsn;
	bool		owed;			/* a frame still to be read answers one of them */
} SettleHit;

static void
settle_hit(TransactionId xid, void *arg)
{
	SettleHit  *h = arg;
	RingSeen   *elsewhere = ring_seen_find(xid);

	/* Another database's commit, read in this batch: it wrote nothing here (RingSeen). */
	if (elsewhere != NULL && elsewhere->elsewhere)
		return;
	/*
	 * Its frame holds every row it wrote of what the run depended on. Still to be read, the settle list takes it to the
	 * query from there, as the delta path can (decode_available). Read in this batch, before the run's WatchLocks were,
	 * it reaches the query if it wrote a table the run read.
	 */
	if (h->q->ring_complete_xid != 0 && full_xid(xid) >= h->q->ring_complete_xid)
	{
		RingSeen   *seen = ring_seen_find(xid);

		if (seen == NULL)
		{
			h->owed = true;
			return;
		}
		if (!ring_seen_touches(seen, h->q))
			return;
	}
	on_hit(h->q->id, xid, h->lsn, false);
}

static inline TransactionId
settle_top_xid(TransactionId xid)
{
	if (TransactionIdIsNormal(xid) && TransactionIdIsValid(TransactionXmin) &&
		TransactionIdFollowsOrEquals(xid, TransactionXmin))
		return SubTransGetTopmostTransaction(xid);
	return xid;
}

bool
kyber_settle_unshown(const TransactionId *xip, int nxip, uint64 xmax, uint64 after, uint64 complete_from, void (*committed) (TransactionId xid, void *arg), void *arg, bool *rerun)
{
	bool		in_progress = false;
	int			xi;

	*rerun = false;

	/*
	 * Told before anything is looked at: any concurrent xid below `after` either has committed already
	 * (caught below) or will publish a settle commit frame when it commits later.
	 */
	KyberRingNoteSettleXid(after);
	pg_memory_barrier();

	for (xi = 0; xi < nxip; xi++)
	{
		TransactionId cx = settle_top_xid(xip[xi]);

		if (TransactionIdDidCommit(cx))
			committed(cx, arg);
		else if (TransactionIdIsInProgress(cx))
			in_progress = true;
	}
	if (after > xmax)
	{
		if (after - xmax > 1024 && complete_from != 0 && complete_from <= xmax)
		{
			HASH_SEQ_STATUS seq;
			RingSeen   *seen;

			/*
			 * Too many to look up one by one. Every one of them that writes a table the run read puts the rows in its
			 * frame (complete_from): a frame still to be read reaches the query through the settle list, and one read
			 * already is among ring_seen.
			 */
			in_progress = true;
			if (ring_seen != NULL)
			{
				hash_seq_init(&seq, ring_seen);
				while ((seen = hash_seq_search(&seq)) != NULL)
				{
					uint64		fx = full_xid(seen->xid);

					if (fx >= xmax && fx < after)
						committed(seen->xid, arg);
				}
			}
		}
		else if (after - xmax > 1024)
		{
			*rerun = true;
			in_progress = true;
		}
		else
		{
			uint64		fx;

			for (fx = xmax; fx < after; fx++)
			{
				TransactionId cx = (TransactionId) fx;
				TransactionId top;

				if (!TransactionIdIsNormal(cx))
					continue;
				top = settle_top_xid(cx);
				if (TransactionIdDidCommit(top))
					committed(top, arg);
				else if (TransactionIdIsInProgress(top))
					in_progress = true;
			}
		}
	}
	return in_progress;
}
#endif

/* The run being finished was a helper's, which met a lock's. */
static bool helper_met_lock = false;

/* The error is the rerun's own lock_timeout, not one a function raised or a NOWAIT that fails at once. */
static bool
met_lock_timeout(ErrorData *error, TimestampTz started)
{
	if (helper_met_lock)
		return true;
	return error != NULL && error->sqlerrcode == ERRCODE_LOCK_NOT_AVAILABLE && rerun_lock_timeout > 0 && TimestampDifferenceExceeds(started, GetCurrentTimestamp(), rerun_lock_timeout);
}

/*
 * Whether a table the query's plan depends on has a lock it would queue behind. While a migration waits for its lock every query on the table queues behind it, so a thousand queries on that table would each wait out their lock_timeout and the worker would do nothing else: after one has met it, the rest look first, which costs them no wait.
 */
static bool
rerun_blocked(LiveQuery *q)
{
	int			i;

	if (q->kept == NULL)
		return false;
	for (i = 0; i < q->kept->nrelations; i++)
	{
		if (!ConditionalLockRelationOid(q->kept->relations[i], AccessShareLock))
			return true;
		UnlockRelationOid(q->kept->relations[i], AccessShareLock);
	}
	return false;
}

/* The tables a fresh parse's plan depends on, which every query sharing the kept plan looks at. */
static void
keep_relations(KeptPlan *k, SPIPlanPtr plan)
{
	ListCell   *lc;

	if (k->relations)
		return;
	k->relations = MemoryContextAlloc(worker_cxt, sizeof(Oid));
	foreach(lc, SPI_plan_get_plan_sources(plan))
	{
		CachedPlanSource *ps = lfirst(lc);
		ListCell   *rc;

		foreach(rc, ps->relationOids)
		{
			k->relations = repalloc(k->relations, sizeof(Oid) * (k->nrelations + 1));
			k->relations[k->nrelations++] = lfirst_oid(rc);
		}
	}
}

/* What the read past a run's window found: whether its row ties with the run's last. */
typedef struct EdgeDest
{
	DestReceiver pub;
	DeltaPlan  *plan;
	const Datum *sort;
	const bool *sortnull;
	bool		tied;
} EdgeDest;

static bool
edge_receive(TupleTableSlot *slot, DestReceiver *self)
{
	EdgeDest   *d = (EdgeDest *) self;

	d->tied = kyber_delta_edge_tied(d->plan, slot, d->sort, d->sortnull);
	return true;
}

static void
edge_startup(DestReceiver *self, int operation, TupleDesc desc)
{
}

static void
edge_noop(DestReceiver *self)
{
}

/* Reads the row just past a run's window into the receiver, at the run's snapshot, as its role, in a time limit of its own. */
static void
edge_read(LiveQuery *q, PlannedStmt *stmt, EdgeDest *dest)
{
	ParamListInfo params = q->nptypes > 0 ? makeParamList(q->nptypes) : NULL;
	QueryDesc  *qd;
	int			i;

	if (params != NULL)
		params->numParams = q->nptypes;
	for (i = 0; i < q->nptypes; i++)
	{
		Oid			input;
		Oid			ioparam;

		getTypeInputInfo(q->ptypes[i], &input, &ioparam);
		params->params[i].ptype = q->ptypes[i];
		params->params[i].pflags = PARAM_FLAG_CONST;
		params->params[i].isnull = q->params[i] == NULL;
		params->params[i].value = q->params[i] ? OidInputFunctionCall(input, q->params[i], ioparam, -1) : (Datum) 0;
	}
	arm_rerun_limits(q);
	qd = CreateQueryDesc(stmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &dest->pub, params, NULL, 0);
	ExecutorStart(qd, 0);
	ExecutorRun(qd, ForwardScanDirection, 0
#if PG_VERSION_NUM < 180000
				,false
#endif
		);
	ExecutorFinish(qd);
	ExecutorEnd(qd);
	FreeQueryDesc(qd);
	disarm_rerun_limits();
}

/*
 * Whether a run's window is the same rows however the run broke ties among rows its ORDER BY cannot
 * tell apart: its ORDER BY leaves none (kyber_delta_edge_unknown), it returned fewer rows than its
 * LIMIT, or the row just past its last sorts after it (kyber_delta_edge_stmt). Where that row ties,
 * which of the tied rows a run shows is the run's to say, and a check's run can show another: the
 * result keeps no rows for the path, and its changes run until a run finds its edge clear.
 *
 * The read past evaluates a row the run never did, so nothing it raises may become the run's: on a
 * primary it reads in a subtransaction of its own, and any error, its time limit's among them, counts
 * as a tie. A standby has no subtransaction to give it (a recovery conflict that met one would end the
 * worker), so there it reads only a statement in which nothing can raise on a row's values, and
 * counts any other as tied. A run that took half of its own time limit is not read past, and counts
 * as tied. A query whose edge has tied at four reads in a row is read past at doubling intervals, up
 * to every 64th run, each run between counting as tied; one whose read failed waits the longest.
 */
static bool
window_clear(LiveQuery *q, SPIPlanPtr plan, LiveResult *result)
{
	KeptPlan   *k = q->kept;
	DeltaPlan  *p = k->delta;
	int64		limit = kyber_delta_limit_const(p);
	int			nsort = kyber_delta_nsort(p);
	MemoryContext cxt = CurrentMemoryContext;
	ResourceOwner owner = CurrentResourceOwner;
	EdgeDest	dest;
	bool		safe;
	bool		was_capturing;
	int			saved_starts;
	volatile bool failed = false;

	if (!kyber_delta_edge_unknown(p) || result->nrows == 0 || (limit >= 0 && result->nrows < limit))
		return true;
	if (q->edge_wait > 0)
	{
		q->edge_wait--;
		return false;
	}
	if (rerun_limit_ms > 0 && TimestampDifferenceExceeds(rerun_started, GetCurrentTimestamp(), rerun_limit_ms / 2))
		return false;
	memset(&dest, 0, sizeof(dest));
	dest.pub.receiveSlot = edge_receive;
	dest.pub.rStartup = edge_startup;
	dest.pub.rShutdown = edge_noop;
	dest.pub.rDestroy = edge_noop;
	dest.pub.mydest = DestTuplestore;
	dest.plan = p;
	dest.sort = &result->sort[(result->nrows - 1) * nsort];
	dest.sortnull = &result->sortnull[(result->nrows - 1) * nsort];
	was_capturing = kyber_capture_pause(&saved_starts);
	if (in_recovery)
	{
		PlannedStmt *stmt = kyber_delta_edge_stmt(p, plan, plan == k->plan, &safe);

		if (safe)
			edge_read(q, stmt, &dest);
		kyber_capture_resume(was_capturing, saved_starts);
		if (!safe)
			return false;
	}
	else
	{
		BeginInternalSubTransaction(NULL);
		MemoryContextSwitchTo(cxt);
		PG_TRY();
		{
			edge_read(q, kyber_delta_edge_stmt(p, plan, plan == k->plan, &safe), &dest);
			ReleaseCurrentSubTransaction();
		}
		PG_CATCH();
		{
			MemoryContextSwitchTo(cxt);
			FlushErrorState();
			disarm_rerun_limits();
			RollbackAndReleaseCurrentSubTransaction();
			failed = true;
		}
		PG_END_TRY();
		MemoryContextSwitchTo(cxt);
		CurrentResourceOwner = owner;
		kyber_capture_resume(was_capturing, saved_starts);
		if (failed)
		{
			q->edge_ties = 16;
			q->edge_wait = 64;
			return false;
		}
	}
	q->edge_ties = dest.tied ? Min(q->edge_ties + 1, 16) : 0;
	q->edge_wait = q->edge_ties < 4 ? 0 : 1 << Min(q->edge_ties - 4, 6);
	return !dest.tied;
}

/*
 * After a run that succeeded, as the query's role, its plan current: the statement's classification, and whether the rows this run seeded serve it. The kept plan's is made from the kept plan itself, once for every query that shares it, and lasts while the plan cache holds that plan's analysis the same (kyber_delta_current); a fresh parse's serves only where it says what the kept plan's says. A run met by an invalidation that can change what it returned (run_invalidated) proves nothing of the catalog as it is now, so it classifies nothing and keeps no seed; one of a relation it did not depend on, an autovacuum's elsewhere, leaves it its seed. Seeds serve only where the run read its driving table once and returned its rows in an order the statement's sort operators make total.
 */
static void
delta_after_run(LiveQuery *q, SPIPlanPtr plan, LiveResult *result, uint64 stamp, DeltaPlan *seeded)
{
	KeptPlan   *k = q->kept;
	bool		own;
	bool		own_same;

	/* A run that follows one an invalidation met is one the invalidation cost, as a classification made stale costs one. */
	if (q->unseeded)
	{
		delta_revalidations++;
		q->unseeded = false;
	}
	if (k == NULL || seeded == NULL || run_invalidated(stamp, result->depends, result->depends_complete))
	{
		q->unseeded = k != NULL && seeded != NULL;
		result->keys = NULL;
		return;
	}
	if ((plan == k->plan && (k->delta == NULL || !kyber_delta_tie(k->delta, plan))) || (plan != k->plan && k->delta == NULL))
	{
		bool		classifies = !off_the_path(q) && !refusal_holds(k, plan);
		DeltaPlan  *fresh = classifies ? classify_plan(plan, worker_cxt) : NULL;

		if (classifies && fresh == NULL)
			note_refused(k, plan, stamp);
		/* A fresh parse's waits to be tied to the plan when one is made. */
		if (fresh && plan != k->plan)
			kyber_delta_untie(fresh);
		/* The same again keeps its identity: the rows the queries on it hold still serve. */
		if (fresh && k->delta && kyber_delta_same(k->delta, fresh))
			kyber_delta_succeed(fresh, k->delta);
		else if (k->delta)
			delta_revalidations++;
		if (k->delta)
			free_delta_plan(k->delta);
		k->delta = fresh;
		if (fresh)
		{
			count_delta_plan(fresh);
			/* A classification on the path is the plan's last: no refusal before it holds. */
			k->refused = 0;
		}
	}
	/* A run that classified the statement on its own marked that classification (note_probe_run): what it found holds for the kept plan's, which says the same. */
	own = k->delta != NULL && seeded != k->delta;
	own_same = own && kyber_delta_same(seeded, k->delta);
	if (own_same)
		kyber_delta_take_marks(k->delta, seeded);
	if (k->delta == NULL || !kyber_delta_probeable(k->delta) || result->keys == NULL || result->seed_failed || (own && !own_same) ||
		result->driving_scans != 1 || !kyber_delta_rows_ordered(k->delta, result->nrows, result->sort, result->sortnull) || !window_clear(q, plan, result))
		result->keys = NULL;
	else
		result->delta_gen = kyber_delta_gen(k->delta);
}

/*
 * Settings a subscriber's array does not change. A value's binary form follows the client's encoding, and read sets, rows and the delta path's keys are compared in the server's: client_encoding stays as the worker set it, and nothing here reaches a client but through kyber.next. transaction_timeout and exit_on_error end the session, which here is the worker every subscriber in the database shares; its own limits on a run are kyber.rerun_timeout and a statement_timeout.
 */
static bool
setting_stays_the_workers(const char *name)
{
	return pg_strcasecmp(name, "client_encoding") == 0 || pg_strcasecmp(name, "transaction_timeout") == 0 || pg_strcasecmp(name, "exit_on_error") == 0;
}

static uint64 settings_counter = 0;	/* the queue's position at the last read */
static char *settings_read = NULL;	/* the rows as read, to compare the next read with */
static Size settings_read_len = 0;

/*
 * Settings a run does not take from a role or database, besides those no subscriber's array changes. Kyber's own limit the worker, as a database's are read at its login, not a session; a subscribing role's are read by kyber.subscribe. The role is the query's own, which a subscriber who logged in with `ALTER ROLE … SET role` already has.
 */
static bool
setting_not_taken(const char *name)
{
	return kyber_setting_skipped(name);
}

/* Reads pg_db_role_setting: true when what this database's logins take from it is not what the last read found. */
static bool
read_role_settings(void)
{
	typedef struct Row
	{
		Oid			role;
		ArrayType  *config;
	} Row;
	Relation	rel;
	Snapshot	snapshot;
	SysScanDesc scan;
	HeapTuple	tup;
	StringInfoData raw;
	List	   *rows = NIL;
	ListCell   *lc;
	bool		changed;

	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	initStringInfo(&raw);
	rel = table_open(DbRoleSettingRelationId, AccessShareLock);
	snapshot = RegisterSnapshot(GetCatalogSnapshot(DbRoleSettingRelationId));
	scan = systable_beginscan(rel, DbRoleSettingDatidRolidIndexId, true, snapshot, 0, NULL);
	while (HeapTupleIsValid(tup = systable_getnext(scan)))
	{
		Form_pg_db_role_setting form = (Form_pg_db_role_setting) GETSTRUCT(tup);
		bool		isnull;
		Datum		config;
		Row		   *row;

		if (OidIsValid(form->setdatabase) && form->setdatabase != MyDatabaseId)
			continue;
		config = heap_getattr(tup, Anum_pg_db_role_setting_setconfig, RelationGetDescr(rel), &isnull);
		if (isnull)
			continue;
		row = palloc(sizeof(Row));
		row->role = form->setrole;
		row->config = DatumGetArrayTypePCopy(config);
		rows = lappend(rows, row);
		appendBinaryStringInfo(&raw, (char *) &row->role, sizeof(Oid));
		appendBinaryStringInfo(&raw, (char *) row->config, VARSIZE(row->config));
	}
	systable_endscan(scan);
	UnregisterSnapshot(snapshot);
	table_close(rel, AccessShareLock);
	changed = settings_read == NULL || settings_read_len != (Size) raw.len || memcmp(settings_read, raw.data, raw.len) != 0;
	if (changed)
	{
		HASHCTL		ctl;
		MemoryContext old;

		if (settings_cxt)
			MemoryContextDelete(settings_cxt);
		settings_cxt = AllocSetContextCreate(worker_cxt, "kyber role settings", ALLOCSET_SMALL_SIZES);
		old = MemoryContextSwitchTo(settings_cxt);
		ctl.keysize = sizeof(Oid);
		ctl.entrysize = sizeof(RoleSettings);
		ctl.hcxt = settings_cxt;
		role_settings = hash_create("kyber role settings", 16, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
		settings_read = palloc(Max(raw.len, 1));
		memcpy(settings_read, raw.data, raw.len);
		settings_read_len = raw.len;
		foreach(lc, rows)
		{
			Row		   *row = lfirst(lc);
			Datum	   *elems;
			bool	   *nulls;
			int			n;
			int			i;
			bool		found;
			RoleSettings *rs = hash_search(role_settings, &row->role, HASH_ENTER, &found);

			if (!found)
			{
				rs->settings = NIL;
				rs->rerun_timeout = 0;
				rs->rerun_share = 0;
			}
			deconstruct_array(row->config, TEXTOID, -1, false, TYPALIGN_INT, &elems, &nulls, &n);
			for (i = 0; i < n; i++)
			{
				char	   *name;
				char	   *value;

				if (nulls[i])
					continue;
				ParseLongOption(TextDatumGetCString(elems[i]), &name, &value);
				if (value == NULL)
					continue;
				/* A later row overrides an earlier, the role in this database over the role everywhere, as a login takes them; a value that does not parse sets nothing. */
				if (pg_strcasecmp(name, "kyber.rerun_timeout") == 0)
					(void) parse_int(value, &rs->rerun_timeout, GUC_UNIT_MS, NULL);
				else if (pg_strcasecmp(name, "kyber.rerun_max_share") == 0)
					(void) parse_int(value, &rs->rerun_share, 0, NULL);
				if (setting_not_taken(name))
					continue;
				rs->settings = lappend(rs->settings, name);
				rs->settings = lappend(rs->settings, value);
			}
		}
		MemoryContextSwitchTo(old);
	}
	CommitTransactionCommand();
	return changed;
}

/*
 * Whether a setting already reads as this value, which setting it would only repeat: a client sends the zone and DateStyle the server reported to it, which are most often the worker's own, and setting the zone looks it up and checks it each time. A value written otherwise than the setting shows it is set.
 */
static bool
setting_reads(const char *name, const char *value)
{
#if PG_VERSION_NUM >= 160000
	struct config_generic *g = find_option(name, false, true, DEBUG1);
	const char *current;

	/* A real number shows rounded, so one that shows as this value may hold another. Before Postgres 16 the type cannot be read, and every setting is set. */
	if (g == NULL || g->vartype == PGC_REAL)
		return false;
	current = GetConfigOption(name, true, false);
	return current != NULL && value[0] != '\0' && strcmp(current, value) == 0;
#else
	return false;
#endif
}

/* As a login does: a value no longer valid is passed over, where a login warns, and the run goes on. */
static void
apply_role_settings(Oid role)
{
	RoleSettings *rs = role_settings ? hash_search(role_settings, &role, HASH_FIND, NULL) : NULL;
	ListCell   *lc;

	if (rs == NULL)
		return;
	for (lc = list_head(rs->settings); lc; lc = lnext(rs->settings, lnext(rs->settings, lc)))
		if (!setting_reads(lfirst(lc), lfirst(lnext(rs->settings, lc))))
			(void) set_config_option(lfirst(lc), lfirst(lnext(rs->settings, lc)), PGC_SUSET, PGC_S_SESSION, GUC_ACTION_LOCAL, true, DEBUG1, false);
}

/* A role's max_parallel_workers_per_gather in this database, over `workers`: InvalidOid for the database's own. */
static int
role_workers(Oid role, int workers)
{
	RoleSettings *rs = role_settings ? hash_search(role_settings, &role, HASH_FIND, NULL) : NULL;
	ListCell   *lc;

	if (rs != NULL)
		for (lc = list_head(rs->settings); lc; lc = lnext(rs->settings, lnext(rs->settings, lc)))
			if (pg_strcasecmp(lfirst(lc), "max_parallel_workers_per_gather") == 0)
				(void) parse_int(lfirst(lnext(rs->settings, lc)), &workers, 0, NULL);
	return workers;
}

/*
 * The workers a run in parallel plans each Gather with (kyber_capture_widen): what a login of the query's role to this database would take, the server's value under the database's and the role's, or fewer where its subscriber set fewer. As with work_mem, a subscriber's setting can only tighten what the worker allows.
 */
static int
run_parallel_workers(LiveQuery *q)
{
	const char *server = GetConfigOptionResetString("max_parallel_workers_per_gather");
	int			workers = role_workers(q->role, role_workers(InvalidOid, server ? atoi(server) : 0));
	int			i;

	for (i = 0; i + 1 < q->nsettings; i += 2)
	{
		int			own;

		if (q->settings[i] && q->settings[i + 1] && pg_strcasecmp(q->settings[i], "max_parallel_workers_per_gather") == 0 && parse_int(q->settings[i + 1], &own, 0, NULL))
			workers = Min(workers, own);
	}
	return workers;
}

/*
 * A query's settings, for the subtransaction a run or the delta path works in: what a login of its role to this database would take, then the subscriber's own over them.
 */
static void
apply_settings(LiveQuery *q)
{
	int			worker_work_mem = work_mem;
	double		worker_hash_mem = hash_mem_multiplier;
	int			i;

	apply_role_settings(InvalidOid);
	apply_role_settings(q->role);
	for (i = 0; i + 1 < q->nsettings; i += 2)
		if (q->settings[i] && q->settings[i + 1] && !setting_stays_the_workers(q->settings[i]) && !setting_reads(q->settings[i], q->settings[i + 1]))
			(void) set_config_option(q->settings[i], q->settings[i + 1], PGC_USERSET, PGC_S_SESSION, GUC_ACTION_LOCAL, true, ERROR, false);
	/*
	 * As with a timeout, a subscriber's settings can only tighten: this one process is every subscriber's, and one run in progress is outside kyber.max_worker_memory.
	 */
	if (work_mem > worker_work_mem)
		(void) set_config_option("work_mem", psprintf("%d", worker_work_mem), PGC_USERSET, PGC_S_SESSION, GUC_ACTION_LOCAL, true, ERROR, false);
	if (hash_mem_multiplier > worker_hash_mem)
		(void) set_config_option("hash_mem_multiplier", psprintf("%.17g", worker_hash_mem), PGC_USERSET, PGC_S_SESSION, GUC_ACTION_LOCAL, true, ERROR, false);
}

/*
 * A live query is one SELECT, known before any of it runs: SPI runs every statement of a text through one receiver, and a utility statement does what it does whatever comes back. Rules leave a SELECT one SELECT, so a text that is one stays one each time the plan cache parses it again.
 */
static void
refuse_but_one_select(SPIPlanPtr plan)
{
	List	   *sources = SPI_plan_get_plan_sources(plan);
	CachedPlanSource *ps = list_length(sources) == 1 ? linitial(sources) : NULL;
	bool		one = ps != NULL && list_length(ps->query_list) == 1;

	/* One write is refused as a write, by refuse_writes. */
	if (one)
	{
		CmdType		command = linitial_node(Query, ps->query_list)->commandType;

		one = command != CMD_UTILITY && command != CMD_NOTHING;
	}
	if (!one)
		ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("a live query is one SELECT")));
}

/* What a run says of the probe path: what it read beside the driving table, and how many scans read that table. */
static void
note_probe_run(LiveResult *r, DeltaPlan *seed)
{
	StringInfoData others;
	const Oid  *driving;
	int			ndriving;

	if (seed == NULL)
		return;
	ndriving = kyber_delta_driving(seed, &driving);
	initStringInfo(&others);
	kyber_capture_others(&others, driving, ndriving);
	if (others.len > 0)
		r->others = kyber_row_hash(others.data, others.len);
	pfree(others.data);
	r->driving_scans = kyber_capture_scans(driving, ndriving);
	/* If an inlined SQL function or subquery also scanned a classified secondary table, disqualify secondary probing for it. */
	{
		int			nsec = kyber_delta_nsec(seed);
		int			s;

		for (s = 0; s < nsec; s++)
		{
			const Oid  *srels;
			int			nsrels = kyber_delta_sec_rels(seed, s, &srels);

			if (kyber_capture_scans(srels, nsrels) > 1)
				kyber_delta_sec_unprobeable(seed, s);
		}
	}
}

/*
 * Since an invalidation, the parameters' types are inferred again before the kept plan runs or is probed: when a fresh parse still infers these, the plan cache's own parse with them (if the plan is stale) is the fresh parse. Once per invalidation for every query that shares the plan. An error says the kept plan does not serve: a run then goes fresh.
 */
static void
verify_kept_types(LiveQuery *q, MemoryContext batch, uint64 seen)
{
	KeptPlan   *k = q->kept;
	SPIPrepareOptions opts;
	SPIPlanPtr	fresh;
	VarParams	vp = {NULL, 0};

	one_offs++;
	memset(&opts, 0, sizeof(opts));
	opts.parserSetup = varparams_setup;
	opts.parserSetupArg = &vp;
	vp.types = MemoryContextAllocZero(batch, sizeof(Oid));
	vp.n = 0;
	opts.parseMode = RAW_PARSE_DEFAULT;
	fresh = SPI_prepare_extended(q->query, &opts);
	if (fresh == NULL)
		elog(ERROR, "kyber: could not prepare the query: %s", SPI_result_code_string(SPI_result));
	refuse_but_one_select(fresh);
	if (vp.n != q->nptypes || (vp.n > 0 && memcmp(vp.types, q->ptypes, sizeof(Oid) * vp.n) != 0))
		elog(ERROR, "kyber: the parameters' types changed");
	/* A function redefined since may now fold a setting: each value gets its own plan. */
	k->folds = statement_folds(fresh);
	note_calls(k, fresh);
	if (k->any_identity && k->folds)
		elog(ERROR, "kyber: the statement now folds a setting");
	SPI_freeplan(fresh);
	k->verified = seen;
	k->plan_mode = plan_cache_mode;
}

/* The kept plan, made where a run or a probe needs it first: it lasts, so it is counted now, not at the next walk, since a batch can make hundreds. */
static void
prepare_kept_plan(LiveQuery *q)
{
	KeptPlan   *k = q->kept;
	SPIPlanPtr	plan;

	if (k->plan != NULL)
		return;
	one_offs++;
	plan = SPI_prepare(q->query, q->nptypes, q->ptypes);
	if (plan == NULL)
		elog(ERROR, "kyber: could not prepare the query: %s", SPI_result_code_string(SPI_result));
	refuse_but_one_select(plan);
	SPI_keepplan(plan);
	k->plan = plan;
	rest += plan_bytes(plan);
}

/* Whether the plan cache has chosen between the kept plan's generic plan and custom ones, which it does on the run after five custom plans, by making the generic plan to cost it (choose_custom_plan): until then each run alone of it counts toward the choice that lets a family run on it (generic_plan_chosen). */
static bool
kept_plan_settled(KeptPlan *k)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(k->plan));

	return ps->num_params == 0 || plan_cache_mode != PLAN_CACHE_MODE_AUTO || (ps->num_custom_plans >= 5 && ps->generic_cost >= 0);
}

/* The kept plan's statement as a client's own query would plan it, in parallel where the planner finds that pays (kyber_capture_widen): for a run alone, which nothing runs again with other parameters, as a family and a probe do. Made as the kept plan is, beside it. */
static void
prepare_wide_plan(LiveQuery *q)
{
	KeptPlan   *k = q->kept;
	SPIPlanPtr	plan;

	if (k->wide != NULL)
		return;
	one_offs++;
	plan = SPI_prepare_cursor(q->query, q->nptypes, q->ptypes, CURSOR_OPT_PARALLEL_OK);
	if (plan == NULL)
		elog(ERROR, "kyber: could not prepare the query: %s", SPI_result_code_string(SPI_result));
	refuse_but_one_select(plan);
	SPI_keepplan(plan);
	k->wide = plan;
	rest += plan_bytes(plan);
}

#if HAVE_KYBER_CORE
/*
 * Since when the commit ring has kept every row written to a table, as far as this worker knows: the next full xid
 * right after it first had the ring watch the table. A transaction given its xid after that read the ring's tables
 * after it, since XidGenLock orders the two, so its frame holds every row it wrote of the table. The ring never stops
 * watching a table, and a table that takes a dropped one's OID is watched from the start.
 */
typedef struct RingRelSince
{
	Oid			relid;
	uint64		since;
} RingRelSince;

static HTAB *ring_rel_since = NULL;

#define RING_SINCE_MAX 65536

/* Has the commit ring watch a table's writes, if the table is still there, and says since when it has (RingRelSince); 0 where the table is gone. */
static uint64
ring_watch_rel(Oid relid)
{
	Relation	rel = try_relation_open(relid, AccessShareLock);
	RingRelSince *e;
	bool		found;

	if (rel == NULL)
		return 0;
	KyberRingWatchRel(MyDatabaseId, rel->rd_id, rel->rd_locator.relNumber);
	relation_close(rel, AccessShareLock);
	/* Tables come and go: past this many, what it knew goes, and each table's time starts again from now, which is later than it was. */
	if (ring_rel_since != NULL && hash_get_num_entries(ring_rel_since) >= RING_SINCE_MAX)
	{
		hash_destroy(ring_rel_since);
		ring_rel_since = NULL;
	}
	if (ring_rel_since == NULL)
	{
		HASHCTL		ctl;

		ctl.keysize = sizeof(Oid);
		ctl.entrysize = sizeof(RingRelSince);
		ctl.hcxt = worker_cxt;
		ring_rel_since = hash_create("kyber ring tables", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	e = hash_search(ring_rel_since, &relid, HASH_ENTER, &found);
	if (!found)
		e->since = U64FromFullTransactionId(ReadNextFullTransactionId());
	return e->since;
}

/*
 * The first full xid whose ring frame holds every row it writes of the tables the run under way depended on, having
 * the ring watch each: 0 where a table is one the ring keeps no rows of, or the capture could not name them all. A
 * function's body runs its plans through the executor the capture watches, so the tables they read are among the run's;
 * what a body leaves unseen is a table's shape, which a frame's DDL reaches (ring_ddl_reach), not its rows.
 */
static uint64
ring_complete_from(void)
{
	bool		complete;
	bool		bodies;
	List	   *depends = kyber_capture_depends(CurrentMemoryContext, &complete);
	uint64		from = 1;
	ListCell   *lc;

	kyber_capture_depends_shape(&complete, &bodies);

	foreach(lc, depends)
	{
		Oid			relid = lfirst_oid(lc);
		char		kind = get_rel_relkind(relid);
		uint64		since;

		/* Rows are written to a view's tables, a partitioned table's partitions, and no table at all of a row type. */
		if (kind == RELKIND_VIEW || kind == RELKIND_PARTITIONED_TABLE || kind == RELKIND_COMPOSITE_TYPE)
			continue;
		if (kind != RELKIND_RELATION && kind != RELKIND_MATVIEW)
		{
			complete = false;
			continue;
		}
		since = ring_watch_rel(relid);
		if (since == 0)
			complete = false;
		from = Max(from, since);
	}
	list_free(depends);
	return complete ? from : 0;
}

/* The filters q's run read its tables by (kyber_capture_hybrid_filter), in place of its last run's, whose watch ends. */
static void
ring_capture_filters(LiveQuery *q)
{
	ring_filter_unlist(q);
	if (q->hybrid_cxt == NULL)
		q->hybrid_cxt = AllocSetContextCreate(q->cxt, "kyber hybrid filter", ALLOCSET_SMALL_SIZES);
	else
		MemoryContextReset(q->hybrid_cxt);
	q->hybrid_filter = kyber_capture_hybrid_filter(q->hybrid_cxt);
	for (KyberHybridFilter *f = q->hybrid_filter; f != NULL; f = f->next)
		f->whole = kyber_capture_whole(f->relid);
}

/*
 * Installs the WatchLocks a run of `q` recorded, from KyberWatchBeginRecord on, as what reaches it from now on. A
 * scan's locks cover what it read only where it took them: a TID scan takes them only on the rows it found, and a
 * sequential scan, or an index whose access method has no page locks, only as it starts, which a family's later runs
 * (`rescanned`) rescan without. Those tables are taken whole (kyber_capture_whole_rels).
 */
static void
ring_keep_watches(LiveQuery *q, DeltaPlan *seed, bool rescanned)
{
	Oid		   *whole;
	int			nwhole = kyber_capture_whole_rels(rescanned, &whole);
	Oid		   *wrels = NULL;
	int			nwrels = 0;
	int			i;
	uint64		complete;
	List	   *read;
	Oid		   *watched;
	ListCell   *lc;
	int			recorded;

	/* Before the WatchLocks: a write they meet is one the ring keeps the rows of. */
	q->ring_complete_xid = 0;
	complete = ring_complete_from();
	for (i = 0; i < nwhole; i++)
	{
		Relation	rel = try_relation_open(whole[i], AccessShareLock);

		if (rel != NULL)
		{
			KyberWatchRecordRelation(rel);
			relation_close(rel, AccessShareLock);
		}
	}
	recorded = KyberWatchCommitRecord((uint64) q->id, MyDatabaseId, &wrels, &nwrels);
	q->ring_watch_count = Max(recorded, 0);
	q->ring_appended = 0;
#ifdef KYBER_FAULTS
	/* As if shared memory had room for none of them. */
	if (kyber_watch_faults)
	{
		KyberWatchUnregister((uint64) q->id);
		recorded = -1;
	}
#endif
	/*
	 * The tables it read, for a change to one beside its driving and joined tables to be a run's (core_ring_try_delta):
	 * every table it scanned, and each its WatchLocks name, an index's table among them, since a scan of an index that
	 * found nothing locks the index alone.
	 */
	read = kyber_capture_relids(NULL, 0);
	for (i = 0; i < nwrels; i++)
	{
		Oid			table = get_rel_relkind(wrels[i]) == RELKIND_INDEX ? IndexGetRelation(wrels[i], true) : InvalidOid;

		read = list_append_unique_oid(read, wrels[i]);
		if (OidIsValid(table))
			read = list_append_unique_oid(read, table);
	}
	watched = MemoryContextAlloc(q->cxt, sizeof(Oid) * Max(list_length(read), 1));
	foreach(lc, read)
		watched[foreach_current_index(lc)] = lfirst_oid(lc);
	/* Its WatchLocks now cover what this run read, which is everything its result depends on. */
	for (KyberHybridFilter *f = q->hybrid_filter; f != NULL; f = f->next)
		f->watched = false;
	ring_pending_unlist(q);
	if (q->delta)
	{
		q->delta->nring_probed = 0;
		ring_delta_clear_noted(q);
	}
	if (q->watched_rels)
		pfree(q->watched_rels);
	q->watched_rels = watched;
	q->nwatched_rels = list_length(read);
	for (i = 0; i < nwrels; i++)
		ring_watch_rel(wrels[i]);
	/*
	 * Shared memory had no room for all its WatchLocks, so they cover part of what it read: every change to a table it
	 * read reaches it instead, until a run's find room. The ring keeps those tables' rows from now on, and a write in
	 * flight before that is the settle step's.
	 */
	if (recorded < 0)
	{
		foreach(lc, read)
			if (get_rel_relkind(lfirst_oid(lc)) != RELKIND_INDEX)
				ring_watch_rel(lfirst_oid(lc));
		if (!q->in_ring_coarse)
			dlist_push_tail(&ring_coarse_queries, &q->ring_coarse_node);
		q->in_ring_coarse = true;
		watch_fallbacks++;
		if (TimestampDifferenceExceeds(watch_fallback_logged, GetCurrentTimestamp(), 60000))
		{
			watch_fallback_logged = GetCurrentTimestamp();
			ereport(LOG,
					(errmsg("kyber: the commit ring's WatchLocks are full, so %llu runs so far watch every table they read whole until a run finds room",
							(unsigned long long) watch_fallbacks),
					 errhint("Close live queries, or start the server with more room for them.")));
		}
	}
	else if (q->in_ring_coarse)
	{
		dlist_delete(&q->ring_coarse_node);
		q->in_ring_coarse = false;
	}
	/* Ensure driving & secondary heap relations are also watched in KyberRing even when an empty Index Scan or Index-Only Scan touched only the index. */
	if (seed != NULL)
	{
		const Oid  *rels;
		int			n = kyber_delta_driving(seed, &rels);
		int			s;

		for (i = 0; i < n; i++)
			ring_watch_rel(rels[i]);
		for (s = 0; s < kyber_delta_nsec(seed); s++)
		{
			n = kyber_delta_sec_rels(seed, s, &rels);
			for (i = 0; i < n; i++)
				ring_watch_rel(rels[i]);
		}
	}
	pg_memory_barrier();
	q->watch_after_xid = U64FromFullTransactionId(ReadNextFullTransactionId());
	q->ring_complete_xid = complete;
}

#if RING_PROBE_WATCHES
/* The WatchLocks a query's probes may add between its runs before it runs, where its last run took fewer (ring_probe_watches). */
#define RING_APPENDED_MIN 256

/* A scan that locks only the rows it finds (a TID scan), or none of its own (a TID range or a custom scan): its table is taken whole. */
static bool
probe_lock_rowless(PlanState *ps, void *context)
{
	if (ps == NULL)
		return false;
	if ((IsA(ps, TidScanState) || IsA(ps, TidRangeScanState) || IsA(ps, CustomScanState)) && ((ScanState *) ps)->ss_currentRelation != NULL)
		KyberWatchRecordRelation(((ScanState *) ps)->ss_currentRelation);
	return planstate_tree_walker(ps, probe_lock_rowless, context);
}

/* Leaves a table and its indexes out of what a probe's WatchLocks cover (ring_probe_watches). */
static void
probe_forget_rel(Oid relid)
{
	Relation	rel = try_relation_open(relid, AccessShareLock);
	List	   *indexes;
	ListCell   *lc;

	KyberWatchRecordForget(relid);
	if (rel == NULL)
		return;
	indexes = RelationGetIndexList(rel);
	foreach(lc, indexes)
		KyberWatchRecordForget(lfirst_oid(lc));
	list_free(indexes);
	relation_close(rel, AccessShareLock);
}

/*
 * Installs, beside m's WatchLocks, those its probes took this turn on what they read (KyberWatchBeginRecord on), so
 * that a later commit that writes a row a probe read and no run did, a joined table's partner among them, reaches m as
 * one that writes what its last run read does, and no other commit to that table does. What the probe's executor
 * began for an earlier query's keys, a sequential scan's table and an index whose access method locks it only as its
 * scan starts, and a TID scan's table (kyber_capture_whole_rels), is taken whole. A commit the batch's snapshot does not
 * show that wrote before they were installed met none of them: the settle step takes it to m (ring_probe_settle). Where
 * shared memory has no room for them all, what its probes read reaches m by ring_delta_note_probed until its next run,
 * as it did before probes took WatchLocks. False where that has no room either, or where its probes have added as many
 * as it may before a run takes them anew.
 */
static bool
ring_probe_watches(LiveQuery *m, const Oid *driving, int ndriving, DeltaPlan *secondaries)
{
	Oid		   *whole;
	int			nwhole = kyber_capture_whole_rels(true, &whole);
	Oid		   *wrels = NULL;
	int			nwrels = 0;
	int			added;
	List	   *read = NIL;
	uint64		complete = m->ring_complete_xid;
	int			i;
	ListCell   *lc;

	for (i = 0; i < nwhole; i++)
	{
		Relation	rel = try_relation_open(whole[i], AccessShareLock);

		if (rel != NULL)
		{
			KyberWatchRecordRelation(rel);
			relation_close(rel, AccessShareLock);
		}
	}
	/*
	 * The driving rows a probe reads by key reach m by the ring's index of its keys (ring_delta_note_key), whichever
	 * partition holds them, and a probe of a partitioned table reads every partition for each key: its WatchLocks there
	 * would reach m with every write to a partition its statement prunes. A secondary probe reads driving rows by a
	 * partner's values instead, which its WatchLocks keep.
	 */
	if (secondaries == NULL)
		for (i = 0; i < ndriving; i++)
			probe_forget_rel(driving[i]);
	added = KyberWatchAppendRecord((uint64) m->id, MyDatabaseId, &wrels, &nwrels);
#ifdef KYBER_FAULTS
	/* As if shared memory had room for none of them. */
	if (kyber_watch_faults)
		added = -1;
#endif
	if (added < 0)
	{
		if (!ring_delta_note_captured(m, driving, ndriving) || (secondaries != NULL && !ring_delta_note_secondaries(m, secondaries)))
			return false;
		for (i = 0; i < nwrels; i++)
		{
			Oid			table = get_rel_relkind(wrels[i]) == RELKIND_INDEX ? IndexGetRelation(wrels[i], true) : wrels[i];

			if (OidIsValid(table) && !ring_delta_note_probed(m, table))
				return false;
		}
		return true;
	}
	/* The tables it now reads, for a change to one beside its driving and joined tables to be a run's (core_ring_try_delta), as a run's are. */
	for (i = 0; i < m->nwatched_rels; i++)
		read = lappend_oid(read, m->watched_rels[i]);
	for (i = 0; i < nwrels; i++)
	{
		Oid			table = get_rel_relkind(wrels[i]) == RELKIND_INDEX ? IndexGetRelation(wrels[i], true) : InvalidOid;
		uint64		since;

		if (!list_member_oid(read, wrels[i]))
		{
			read = lappend_oid(read, wrels[i]);
			/* The ring keeps the rows of the tables a WatchLock names: a frame holds every row it writes of one only from when it does. */
			since = ring_watch_rel(wrels[i]);
			complete = since == 0 ? 0 : complete == 0 ? 0 : Max(complete, since);
		}
		if (OidIsValid(table) && !list_member_oid(read, table))
		{
			read = lappend_oid(read, table);
			since = ring_watch_rel(table);
			complete = since == 0 ? 0 : complete == 0 ? 0 : Max(complete, since);
		}
	}
	if (list_length(read) > m->nwatched_rels)
	{
		Oid		   *watched = MemoryContextAlloc(m->cxt, sizeof(Oid) * list_length(read));

		foreach(lc, read)
			watched[foreach_current_index(lc)] = lfirst_oid(lc);
		if (m->watched_rels)
			pfree(m->watched_rels);
		m->watched_rels = watched;
		m->nwatched_rels = list_length(read);
	}
	list_free(read);
	m->ring_complete_xid = complete;
	pg_memory_barrier();
	m->delta->ring_probe_after = U64FromFullTransactionId(ReadNextFullTransactionId());
	/*
	 * Once its probes have added as many as its last run took, and RING_APPENDED_MIN at least, it runs, which takes them
	 * anew, as a read set that has grown as much sends its query to a run on logical decoding: a lock on a row its result
	 * has let go, or on a version a later commit replaced, stays until then.
	 */
	m->ring_appended += added;
	return m->ring_appended <= Max(m->ring_watch_count, RING_APPENDED_MIN);
}
#endif
#endif

/*
 * One attempt at a run, inside the batch's transaction, as the query's role, with its settings; the
 * observer captures what it read. Fresh, it parses the statement and infers its parameters' types,
 * as the extended protocol does, and keeps the types. Kept, it runs the plan kept for those types,
 * once a fresh parse since the last invalidation inferred the same; when it infers others, the run
 * fails, or an invalidation arrived during it (the plan cache may then have parsed the statement
 * again with the old types), *redo is set: the caller runs it fresh.
 */
static LiveResult *
run_attempt(LiveQuery *q, MemoryContext batch, StringInfo readset, ErrorData **error, bool kept, bool *redo)
{
	MemoryContext old = CurrentMemoryContext;
	ResourceOwner owner = CurrentResourceOwner;
	LiveResult	   *result = NULL;
	int			level = 0;

	*redo = false;
	/* A standby has no subtransaction to take a run (a recovery conflict that met one would end the worker): the run's settings are undone at a nest level of their own, and an error ends the batch's transaction. */
	if (in_recovery)
		level = NewGUCNestLevel();
	else
	{
		BeginInternalSubTransaction(NULL);
		MemoryContextSwitchTo(old);
	}
	PG_TRY();
	{
		Oid			save_user;
		int			save_sec;
		VarParams	vp = {NULL, 0};
		SPIPlanPtr	plan;
		Oid		   *types;
		int			ntypes;
		uint64		seen;
		int			i;
		char	   *coarse = NULL;
		RowsDest	dest;
		uint64		offs = one_offs;
		/*
		 * A run alone of a query whose last read every table whole may plan as a client's would: a scan a parallel worker runs is read whole, so its read set is what a serial run's would be. Not a check, which compares rows in order with a state a serial run ordered, ties and all; not a run that seeds the delta path, whose classification is the kept plan's, which a run of the other leaves as it was; and not before the plan cache has settled the kept plan (kept_plan_settled), since only a run of that plan counts toward the choice a family reads.
		 */
		bool		wide = kept && q->wide && !using_core_ring && !in_delta_check;
		bool		ran_wide = false;
		int			workers = 0;

#ifdef KYBER_FAULTS
		if (kyber_parallel_always)
			wide = kept && !using_core_ring && !in_delta_check;
#endif
		enter_role(q, &save_user, &save_sec);
		apply_settings(q);

		/* The last run's limit, which a refusal is not to be taken for (describe_cancel). */
		rerun_deadline = 0;
		if (refused_key != 0 && key_hash(q->key, q->keylen) == refused_key)
			ereport(ERROR,
					(errcode(ERRCODE_QUERY_CANCELED),
					 errmsg("The live query ended kyber's last worker or helper, by taking no notice of kyber.rerun_timeout, by taking its replication slot or by what its functions set (transaction_timeout, exit_on_error), so this one refuses it")));
		arm_rerun_limits(q);
		if (using_core_ring)
			kyber_capture_begin_core();
		else
			kyber_capture_begin();
		AcceptInvalidationMessages();
		seen = invalidations;
		if (kept)
		{
			KeptPlan   *k = q->kept;

			*redo = true;		/* until it has run on a plan known to be current */
			/*
			 * Since an invalidation, the parameters' types are inferred again before the kept plan
			 * runs: when a fresh parse still infers these, the plan cache's own parse with them
			 * (if the plan is stale) is the fresh parse. Once per invalidation for every query that
			 * shares the plan.
			 */
			if (!kept_verified(k))
				verify_kept_types(q, batch, seen);
			prepare_kept_plan(q);
			wide = wide && kept_plan_settled(k);
			if (wide)
			{
				kyber_capture_widen(run_parallel_workers(q));
				prepare_wide_plan(q);
			}
			plan = k->plan;
			types = q->ptypes;
			ntypes = q->nptypes;
		}
		else
		{
			SPIPrepareOptions opts;

			memset(&opts, 0, sizeof(opts));
			opts.parserSetup = varparams_setup;
			opts.parserSetupArg = &vp;
			opts.parseMode = RAW_PARSE_DEFAULT;
			vp.types = MemoryContextAllocZero(batch, sizeof(Oid));
			vp.n = 0;
			plan = SPI_prepare_extended(q->query, &opts);
			if (plan == NULL)
				elog(ERROR, "kyber: could not prepare the query: %s", SPI_result_code_string(SPI_result));
			refuse_but_one_select(plan);
			/* The parameters' types are the ones the parse inferred, as the extended protocol infers them. */
			if (vp.n != q->nparams)
				ereport(ERROR, (errmsg("the query takes %d parameters, and %d were given", vp.n, q->nparams)));
			for (i = 0; i < vp.n; i++)
				if (q->params[i] && kyber_value_reads_clock(vp.types[i], q->params[i]))
					ereport(ERROR,
							(errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
							 errmsg("The query's parameter $%d is '%s', which Postgres reads as a time each time it binds it, so no commit can say when its result changes", i + 1, q->params[i])));
			types = vp.types;
			ntypes = vp.n;
			/* A parameter's domain is checked as its value is read, which no plan names. */
			for (i = 0; i < ntypes; i++)
				add_catalog_watch(TYPEOID, GetSysCacheHashValue1(TYPEOID, ObjectIdGetDatum(types[i])));
		}
		/* A function the planner folded is in no plan this run starts. */
		if (kept ? q->kept->folds : statement_folds(plan))
			kyber_capture_note_bodies();
		{
			ParamListInfo params = ntypes > 0 ? makeParamList(ntypes) : NULL;
			SPIExecuteOptions eo;

			if (params != NULL)
				params->numParams = ntypes;
			for (i = 0; i < ntypes; i++)
			{
				Oid			type = types[i];
				Oid			input,
							ioparam;

				if (type == UNKNOWNOID || !OidIsValid(type))
					ereport(ERROR, (errmsg("could not determine the type of parameter $%d", i + 1)));
				params->params[i].ptype = type;
				params->params[i].pflags = PARAM_FLAG_CONST;
				params->params[i].isnull = q->params[i] == NULL;
				params->params[i].value = (Datum) 0;
				if (q->params[i])
				{
					getTypeInputInfo(type, &input, &ioparam);
					params->params[i].value = OidInputFunctionCall(input, q->params[i], ioparam, -1);
				}
			}
			refuse_writes(plan);
			memset(&dest, 0, sizeof(dest));
			dest.pub.receiveSlot = rows_receive;
			dest.pub.rStartup = rows_startup;
			dest.pub.rShutdown = rows_shutdown;
			dest.pub.rDestroy = rows_noop;
			/* Any but DestNone, which SPI takes for a discarded result, and DestSPI, which it reads a table of tuples from. */
			dest.pub.mydest = DestTuplestore;
			dest.keep = batch;
			dest.row = row_cxt;
			dest.max_bytes = (Size) q->max_bytes;
			/* Each row is seeded for the delta path as it arrives, under the kept plan's classification while it is current, else under one made as the run starts. */
			dest.plan = plan;
			dest.kept = kept ? q->kept : NULL;
			dest.seen = seen;
			dest.want_seed = !in_delta_check && kyber_delta_path && !off_the_path(q) && !q->seeds_over && !(q->kept && q->kept->resting);
			dest.candidate = q->kept ? q->kept->delta : NULL;
			{
				PlannedStmt *seed_stmt = NULL;
				CachedPlan *seed_cplan = NULL;
				uint64		run_rows = 0;

				/* A kept plan its last classification refused, with nothing since that can change that, is neither classified nor made current for one: the receiver asks the same as the rows start (rows_startup). */
				if (dest.want_seed && !refusal_holds(dest.kept, plan))
				{
					DeltaPlan  *cand = NULL;

					/* Revalidate a kept plan FIRST so kyber_delta_current/classify sees any post-DDL or post-RLS rewritten query tree. */
					if (kept)
						seed_cplan = SPI_plan_get_cached_plan(plan);
					if (dest.candidate && kyber_delta_current(dest.candidate, plan))
						cand = dest.candidate;
					else
					{
						cand = classify_plan(plan, batch);
						if (cand != NULL)
							dest.classified = true;
						else
							note_refused(dest.kept, plan, seen);
					}
					if (cand != NULL)
					{
						dest.seed = cand;
						if (kyber_delta_extra_ncols(cand) > 0 && (!kept || seed_cplan != NULL))
						{
							seed_stmt = kyber_delta_seed_stmt(cand, plan);
							if (seed_stmt != NULL)
							{
								dest.has_visible_ncols = true;
								dest.visible_ncols = kyber_delta_visible_ncols(cand);
							}
						}
					}
				}
#if HAVE_KYBER_CORE
				if (using_core_ring && !in_delta_check)
					KyberWatchBeginRecord((uint64) q->id, MyDatabaseId);
#endif
				/*
				 * A full window a change left short, which only a run filled: its runs read past the window where the plan lets them (kyber_delta_reserve_stmt), and the next change that leaves it short takes the rows from what they read. The plan read is a copy of the kept plan's, in the batch's memory; not a check's, which changes nothing, nor on the commit ring, whose watermark is a filter of its own.
				 */
				if (dest.seed != NULL && q->short_by > 0 && !q->reserve_over && seed_cplan != NULL && !using_core_ring && !in_delta_check &&
					(seed_stmt != NULL || list_length(seed_cplan->stmt_list) == 1))
				{
					PlannedStmt *ahead = kyber_delta_reserve_stmt(dest.seed, seed_stmt != NULL ? seed_stmt : linitial_node(PlannedStmt, seed_cplan->stmt_list),
																q->max_rows, q->short_by, &dest.window, &dest.ahead);

					if (ahead != NULL)
						seed_stmt = ahead;
				}
				if (seed_stmt != NULL)
				{
					QueryDesc  *sqd = CreateQueryDesc(seed_stmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &dest.pub, params, NULL, 0);

					ExecutorStart(sqd, 0);
					ExecutorRun(sqd, ForwardScanDirection, q->max_rows > 0 ? (uint64) q->max_rows + 1 : 0
#if PG_VERSION_NUM < 180000
								,false
#endif
						);
					run_rows = sqd->estate->es_processed;
					ExecutorFinish(sqd);
					ExecutorEnd(sqd);
					FreeQueryDesc(sqd);
					/* The rows past the window follow its last in the statement's own order, or none is kept. */
					if (dest.result->ahead > 0 &&
						(dest.result->nrows != dest.window || !kyber_delta_rows_ordered(dest.seed, dest.result->nrows + dest.result->ahead, dest.result->sort, dest.result->sortnull)))
						dest.result->ahead = 0;
					if (seed_cplan != NULL)
						ReleaseCachedPlan(seed_cplan, CurrentResourceOwner);
				}
				else
				{
					if (seed_cplan != NULL)
						ReleaseCachedPlan(seed_cplan, CurrentResourceOwner);
					memset(&eo, 0, sizeof(eo));
					eo.params = params;
					eo.read_only = true;
					eo.dest = (DestReceiver *) &dest;
					/* One row past the limit is enough to know it was passed. Counted by the executor, it would run no plan in parallel: the receiver counts instead. */
					ran_wide = wide && dest.seed == NULL;
					if (ran_wide)
					{
						dest.want_seed = false;
						dest.max_rows = q->max_rows;
					}
					else
						eo.tcount = q->max_rows > 0 ? (uint64) q->max_rows + 1 : 0;
					if (SPI_execute_plan_extended(ran_wide ? q->kept->wide : plan, &eo) != SPI_OK_SELECT)
						ereport(ERROR, (errmsg("a live query is one SELECT")));
					run_rows = SPI_processed;
				}
#if HAVE_KYBER_CORE
				if (using_core_ring && !in_delta_check)
					ring_keep_watches(q, dest.seed, false);
#endif
				check_rerun_limit();
				if (kept)
				{
					bool		complete;
					List	   *depends = kyber_capture_depends(CurrentMemoryContext, &complete);
					bool		moved = run_invalidated(seen, depends, complete);

					list_free(depends);
					if (moved)
						elog(ERROR, "kyber: an invalidation arrived during the run");
				}
				*redo = false;
				if (q->max_rows > 0 && (run_rows > (uint64) q->max_rows || dest.rows_over))
					ereport(ERROR,
							(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
							 errmsg("the live query's result has more than %d rows, the most kyber.max_result_rows allows", q->max_rows)));
				if (dest.over)
					ereport(ERROR,
							(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
							 errmsg("the live query's result has more than %d bytes of rows, the most kyber.max_result_bytes allows", q->max_bytes)));
			}
		}
		/* SPI left its own memory current, which lasts until the batch ends. */
		MemoryContextSwitchTo(batch);
		{
			bool		refused = kyber_capture_refused();
			char	   *why = refused ? kyber_capture_refusal() : NULL;
			StringInfoData capture;

			initStringInfo(&capture);
			/* In parallel, it stays so while no scan below a Gather returned few enough rows to keep the keys of; serial, it may go once a run read every table whole. */
			workers = kyber_capture_wide_workers();
			q->wide = ran_wide ? !kyber_capture_wide_lost() : kyber_capture_reads_whole();
			kyber_capture_watches(add_catalog_watch);
			dest.result->depends = kyber_capture_depends(batch, &dest.result->depends_complete);
			kyber_capture_depends_shape(&dest.result->depends_held, &dest.result->calls_bodies);
			note_probe_run(dest.result, dest.seed);
#if HAVE_KYBER_CORE
			if (using_core_ring && !in_delta_check)
				ring_capture_filters(q);
			coarse = kyber_capture_coarse(batch, using_core_ring ? q->hybrid_filter : NULL);
#else
			coarse = kyber_capture_coarse(batch, NULL);
#endif
			kyber_capture_end(&capture);
			kyber_capture_reset();
			if (refused)
				ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("%s", why)));
			appendBinaryStringInfo(readset, capture.data, capture.len);
		}
		result = dest.result;
		result->coarse = coarse;
		result->workers = workers;
		result->bytes = dest.bytes;
		result->cold = one_offs != offs;
		MemoryContextSwitchTo(old);
		disarm_rerun_limits();
		/* A fresh parse's types are kept, for the kept plan to run with from the next run. */
		if (!kept)
		{
			keep_types(q, ntypes, types, plan);
			keep_relations(q->kept, plan);
			/* This parse inferred the kept plan's types, with nothing since that could change them: the kept plan needs no parse of its own to say so. */
			if (!run_invalidated(seen, result->depends, result->depends_complete))
			{
				q->kept->verified = invalidations;
				q->kept->plan_mode = plan_cache_mode;
				note_calls(q->kept, plan);
			}
		}
		delta_after_run(q, plan, result, seen, dest.seed);
		if (dest.classified)
			kyber_delta_free(dest.seed);
		/* Unsaved, a fresh run's plan would last until the batch ends: a batch of first runs holds no plan of each. */
		if (!kept)
			SPI_freeplan(plan);
		leave_role();
		SetUserIdAndSecContext(save_user, save_sec);
		/* Nothing is kept of the subtransaction: its role and settings go with it. */
		if (in_recovery)
			AtEOXact_GUC(false, level);
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(old);
		MemoryContextSwitchTo(old);
		reset_session_state(q);
	}
	PG_CATCH();
	{
#if HAVE_KYBER_CORE
		if (using_core_ring)
			KyberWatchAbortRecord();
#endif
		hold_cancel();
		MemoryContextSwitchTo(batch);
		*error = CopyErrorData();
		FlushErrorState();
		describe_cancel(*error);
		disarm_rerun_limits();
		/* Canceled or blocked, it is not run again now: the kept plan is not in doubt, and it has had its time. */
		if ((*error)->sqlerrcode == ERRCODE_QUERY_CANCELED || (*error)->sqlerrcode == ERRCODE_LOCK_NOT_AVAILABLE || is_recovery_conflict(*error))
			*redo = false;
		kyber_capture_reset();
		leave_role();
		if (in_recovery)
		{
			AbortCurrentTransaction();
			batch_begin(batch);
		}
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(old);
		MemoryContextSwitchTo(old);
		reset_session_state(q);
		result = NULL;
	}
	PG_END_TRY();
	return result;
}

/*
 * A query that has not run takes the kept plan another query of its statement, role and settings holds, where that plan is still what a fresh parse would make (kept_verified), or, made by no run yet, where nothing has been counted since the fresh parse that inferred its types: its types are then the ones a fresh parse of this query would infer, which a parse infers from the statement and the catalog and never from a parameter's value, so its first run is the run its second would be, with no parse, classification or seed plan of its own. The fresh parse that inferred them watched their types (catalog_watches), for as long as the worker lives. A plan whose statement may fold a setting is left to the queries of that setting's value, and a query a fresh parse may refuse, for its count of parameters or a parameter that names the time, to the fresh parse that says. The run itself takes in invalidations and infers the types again first where the plan is no longer verified, as any kept run does.
 */
static void
adopt_kept(LiveQuery *q)
{
	StringInfoData key;
	uint64		hash;
	PlanBucket *b;
	ListCell   *lc;
	KeptPlan   *k = NULL;
	MemoryContext old;
	int			i;

	initStringInfo(&key);
	(void) statement_key(&key, q, true);
	hash = hash_bytes_extended((const unsigned char *) key.data, key.len, 0);
	b = hash_search(kept_statements, &hash, HASH_FIND, NULL);
	if (b != NULL)
		foreach(lc, b->plans)
		{
			KeptPlan   *c = lfirst(lc);

			/* A plan no run has made yet is verified only as of the fresh parse that inferred its types, with nothing counted since. */
			if (c->statement_len == key.len && memcmp(c->key, key.data, key.len) == 0 && !c->folds && c->nptypes == q->nparams &&
				(c->plan != NULL ? kept_verified(c) : c->verified == invalidations))
			{
				k = c;
				break;
			}
		}
	pfree(key.data);
	if (k == NULL)
		return;
	/* Asked by the words alone: which types hold a date is a catalog read, which may raise outside a run. */
	for (i = 0; i < k->nptypes; i++)
		if (q->params[i] && kyber_value_names_clock(q->params[i]))
			return;
	old = MemoryContextSwitchTo(q->cxt);
	if (q->ptypes)
		pfree(q->ptypes);
	q->nptypes = k->nptypes;
	q->ptypes = palloc(sizeof(Oid) * Max(k->nptypes, 1));
	memcpy(q->ptypes, k->ptypes, sizeof(Oid) * k->nptypes);
	MemoryContextSwitchTo(old);
	k->refs++;
	q->kept = k;
}

/*
 * Runs one query: on its kept plan when it has one, else, or when the kept plan cannot say for
 * certain, from a fresh parse, so that every result and every error is the one a fresh parse gives.
 * Returns the result, or NULL with *error set.
 */
static LiveResult *
run_kept_or_fresh(LiveQuery *q, MemoryContext batch, StringInfo readset, ErrorData **error)
{
	bool		redo = false;
	LiveResult *result;

	if (q->kept == NULL)
		adopt_kept(q);
	if (q->kept)
	{
		result = run_attempt(q, batch, readset, error, true, &redo);
		if (result != NULL || !redo)
			return result;
		/*
		 * Failed, or perhaps parsed again with the old types: this run is a fresh one, and the next
		 * kept run infers the types again first. A fresh parse that infers other types moves the
		 * query to the plan for those.
		 */
		q->kept->verified = 0;
		resetStringInfo(readset);
		*error = NULL;
	}
	return run_attempt(q, batch, readset, error, false, &redo);
}

/*
 * Runs one query read-only: Postgres itself refuses any write it makes, in a function's body
 * (which the observer sees only once the write has started) and through nextval() too.
 */
static LiveResult *
run_one(LiveQuery *q, MemoryContext batch, StringInfo readset, ErrorData **error)
{
	bool		was_read_only = XactReadOnly;
	LiveResult *volatile result = NULL;

	XactReadOnly = true;
	PG_TRY();
	{
		result = run_kept_or_fresh(q, batch, readset, error);
	}
	PG_FINALLY();
	{
		XactReadOnly = was_read_only;
	}
	PG_END_TRY();
	return result;
}

/*
 * The rows of a diff, grouped by content: an open-addressed table from a row's keyed hash to its group, and each group's counts and queue. The hash is the row's identity: the kept result has no text to confirm it by.
 */
typedef struct DiffGroup
{
	RowHash		hash;
	int			unclaimed;		/* rows of this content in the new list that no old row kept yet */
	int			front;			/* the first kept row of this content not placed yet, -1 for none */
} DiffGroup;

typedef struct DiffTable
{
	int		   *slots;			/* a group's number, -1 for an empty slot */
	uint64		mask;
	DiffGroup  *groups;
	int			ngroups;
} DiffTable;

/* The group of a row's content: a new one when `add`, else -1 when there is none. */
static int
diff_group(DiffTable *t, RowHash hash, bool add)
{
	uint64		i;

	/* Keyed, every bit of it is as good as random: its low bits pick the slot. */
	for (i = hash.a & t->mask;; i = (i + 1) & t->mask)
	{
		int			g = t->slots[i];

		if (g < 0)
		{
			if (!add)
				return -1;
			g = t->ngroups++;
			t->groups[g].hash = hash;
			t->groups[g].unclaimed = 0;
			t->groups[g].front = -1;
			t->slots[i] = g;
			return g;
		}
		if (t->groups[g].hash.a == hash.a && t->groups[g].hash.b == hash.b)
			return g;
	}
}

/* How many of the first `n` kept rows are not moved yet: a Fenwick tree over them, 1-based. */
static int
fenwick_prefix(const int *tree, int n)
{
	int			sum = 0;

	for (; n > 0; n -= n & -n)
		sum += tree[n];
	return sum;
}

static void
fenwick_remove(int *tree, int size, int k)
{
	for (k++; k <= size; k += k & -k)
		tree[k]--;
}

/*
 * The edits that turn the kept result's rows into a run's, rows matched by their keyed hashes, a
 * repeated row by its occurrence: removals from the end, so each index is still the old one; then each new
 * position in order, the old row of that content that comes first moved there, or the row added.
 *
 * Rows are matched through a hash table of their contents, and the rows kept wait in one queue
 * per content, so each new position finds its row at once: linear in the rows, but for a moved
 * row's index, the rows not placed yet before it, which a Fenwick tree counts in log n.
 *
 * Returns the rows removed: the old rows whose content no new row has.
 */
static int
edits_json(StringInfo s, KeptResult *before, LiveResult *after)
{
	int			nb = before->nrows;
	int			na = after->nrows;
	DiffTable	t;
	uint64		size = 16;
	int		   *after_group = palloc(sizeof(int) * Max(na, 1));
	int		   *kept_group = palloc(sizeof(int) * Max(nb, 1));	/* the kept rows' groups, in the old order */
	int		   *next_kept;		/* the next kept row of the same content */
	int		   *tree;
	int			nkept = 0;
	int			head = 0;		/* the first kept row not placed yet, but for those moved */
	bool		first = true;
	int			i;

	while (size < 2 * (uint64) (nb + na))
		size <<= 1;
	t.slots = palloc(sizeof(int) * size);
	memset(t.slots, -1, sizeof(int) * size);
	t.mask = size - 1;
	t.groups = palloc(sizeof(DiffGroup) * Max(nb + na, 1));
	t.ngroups = 0;
	for (i = 0; i < na; i++)
	{
		after_group[i] = diff_group(&t, after->hashes[i], true);
		t.groups[after_group[i]].unclaimed++;
	}

	appendStringInfoChar(s, '[');
	/* From the end, each old row claims a new row of its content while one is left, else goes. */
	for (i = nb - 1; i >= 0; i--)
	{
		int			g = diff_group(&t, before->hashes[i], false);

		if (g >= 0 && t.groups[g].unclaimed > 0)
		{
			t.groups[g].unclaimed--;
			kept_group[i] = g;
		}
		else
		{
			kept_group[i] = -1;
			appendStringInfo(s, "%s[\"r\",%d]", first ? "" : ",", i);
			first = false;
		}
	}
	for (i = 0; i < nb; i++)
		if (kept_group[i] >= 0)
			kept_group[nkept++] = kept_group[i];

	/* Each content's kept rows, first to last; and every kept row counted as not moved. */
	next_kept = palloc(sizeof(int) * Max(nkept, 1));
	for (i = nkept - 1; i >= 0; i--)
	{
		next_kept[i] = t.groups[kept_group[i]].front;
		t.groups[kept_group[i]].front = i;
	}
	tree = palloc(sizeof(int) * (nkept + 1));
	for (i = 1; i <= nkept; i++)
		tree[i] = i & -i;

	/*
	 * Position i of the new list: every position before it holds its row already, and the kept rows
	 * not placed yet follow from i in their old order, starting at `head`. The one at i stays when
	 * it is this content; else the first kept row of this content moves here from its place, or the
	 * row is added.
	 */
	for (i = 0; i < na; i++)
	{
		int			g = after_group[i];
		int			k;

		while (head < nkept && kept_group[head] < 0)
			head++;
		if (head < nkept && kept_group[head] == g)
		{
			t.groups[g].front = next_kept[head];
			head++;
			continue;
		}
		k = t.groups[g].front;
		if (k >= 0)
		{
			int			from = i + fenwick_prefix(tree, k) - fenwick_prefix(tree, head);

			appendStringInfo(s, "%s[\"m\",%d,%d]", first ? "" : ",", from, i);
			t.groups[g].front = next_kept[k];
			kept_group[k] = -1;	/* moved */
			fenwick_remove(tree, nkept, k);
		}
		else
			appendStringInfo(s, "%s[\"a\",%d,%s]", first ? "" : ",", i, after->rows[i]);
		first = false;
	}
	appendStringInfoChar(s, ']');
	pfree(after_group);
	pfree(kept_group);
	pfree(next_kept);
	pfree(tree);
	pfree(t.slots);
	pfree(t.groups);
	return nb - nkept;
}

/* An array put in the order `order` names, in the memory it is in. */
static void *
reordered(void *from, Size width, const int *order, int n, int stride)
{
	char	   *to = MemoryContextAlloc(GetMemoryChunkContext(from), width * stride * Max(n, 1));
	int			i;

	for (i = 0; i < n; i++)
		memcpy(to + width * stride * i, (char *) from + width * stride * order[i], width * stride);
	return to;
}

/*
 * A run of a statement with no ORDER BY, whose order SQL leaves unspecified, in the order of the state before it: each row it shares with that state, by content, takes that state's place for it, a row of new content takes the place of a row of its key that did not come back, as the delta path places it (bag_replace), and any other row goes last, in the order Postgres returned it. Its edits then move no row that stayed. The result's arrays are put in that order, its first and last digests with them.
 */
static void
keep_order(KeptResult *before, LiveResult *after, int nsec)
{
	int			nb = before->nrows;
	int			na = after->nrows;
	DiffTable	t;
	uint64		size = 16;
	int		   *back;
	int		   *next;
	int		   *took;
	bool	   *placed;
	int		   *order;
	int			n = 0;
	bool		same = true;
	int			i,
				j;

	if (na == 0 || nb == 0 || after->digests == NULL)
		return;
	while (size < 2 * (uint64) (nb + na))
		size <<= 1;
	t.slots = palloc(sizeof(int) * size);
	memset(t.slots, -1, sizeof(int) * size);
	t.mask = size - 1;
	t.groups = palloc(sizeof(DiffGroup) * na);
	t.ngroups = 0;
	back = palloc(sizeof(int) * na);
	next = palloc(sizeof(int) * na);
	/* Each content's rows of the run, in its order. */
	for (i = 0; i < na; i++)
	{
		int			g = diff_group(&t, after->hashes[i], true);

		next[i] = -1;
		if (t.groups[g].front < 0)
			t.groups[g].front = i;
		else
			next[back[g]] = i;
		back[g] = i;
	}
	took = palloc(sizeof(int) * nb);
	placed = palloc0(sizeof(bool) * na);
	for (j = 0; j < nb; j++)
	{
		int			g = diff_group(&t, before->hashes[j], false);

		took[j] = -1;
		if (g >= 0 && t.groups[g].front >= 0)
		{
			took[j] = t.groups[g].front;
			t.groups[g].front = next[took[j]];
			placed[took[j]] = true;
		}
	}
	/* A row of new content, under a key whose row did not come back: the first such place of its key. */
	if (before->keys != NULL && after->keys != NULL)
		kyber_delta_match_keys(before->keys, nb, took, after->keys, na, placed);
	order = palloc(sizeof(int) * na);
	for (j = 0; j < nb; j++)
		if (took[j] >= 0)
			order[n++] = took[j];
	for (i = 0; i < na; i++)
		if (!placed[i])
			order[n++] = i;
	Assert(n == na);
	for (i = 0; i < na && same; i++)
		same = order[i] == i;
	if (!same)
	{
		after->rows = reordered(after->rows, sizeof(char *), order, na, 1);
		after->hashes = reordered(after->hashes, sizeof(RowHash), order, na, 1);
		after->digests = reordered(after->digests, sizeof(uint64), order, na, 1);
		if (after->keys)
			after->keys = reordered(after->keys, sizeof(char *), order, na, 1);
		if (after->sec_keys && nsec > 0)
			after->sec_keys = reordered(after->sec_keys, sizeof(char *), order, na, nsec);
		after->first = after->digests[0];
		after->last = after->digests[na - 1];
	}
	pfree(order);
	pfree(t.slots);
	pfree(t.groups);
	pfree(back);
	pfree(next);
	pfree(took);
	pfree(placed);
}

static bool
same_columns(KeptResult *a, LiveResult *b)
{
	int			i;

	if (a->ncols != b->ncols)
		return false;
	for (i = 0; i < a->ncols; i++)
		if (a->coltypes[i] != b->coltypes[i] || strcmp(a->colnames[i], b->colnames[i]) != 0)
			return false;
	return true;
}

static void
txids_json(StringInfo s, List *txids)
{
	ListCell   *lc;
	bool		first = true;
	FullTransactionId next = ReadNextFullTransactionId();

	appendStringInfoString(s, "\"txids\":[");
	foreach(lc, txids)
	{
		if (!first)
			appendStringInfoChar(s, ',');
		append_full_xid(s, (TransactionId) lfirst_int(lc), next);
		first = false;
	}
	appendStringInfoChar(s, ']');
}

/* A whole result: its columns and rows. */
static void
result_json(StringInfo body, LiveResult *result, List *txids)
{
	int			i;

	appendStringInfoString(body, "{\"cols\":[");
	for (i = 0; i < result->ncols; i++)
	{
		appendStringInfoString(body, i ? ",[" : "[");
		escape_json(body, result->colnames[i]);
		appendStringInfo(body, ",%u]", result->coltypes[i]);
	}
	appendStringInfoString(body, "],\"rows\":[");
	for (i = 0; i < result->nrows; i++)
		appendStringInfo(body, "%s%s", i ? "," : "", result->rows[i]);
	appendStringInfoString(body, "],");
	txids_json(body, txids);
}

/* One body's text in shared memory, shared by the subscriptions it goes to with the same delivery number. */
typedef struct SharedBody
{
	dsa_pointer text;
	Size		len;
	int64		n;
	bool		hashed;			/* body and digest hashed, for aliases */
	KyberRowHash body_hash;
	KyberRowHash tail_hash;
} SharedBody;

#define NO_SHARED_BODY {InvalidDsaPointer, 0, 0}

static void
release_body(SharedBody *shared)
{
	kyber_text_let_go(shared->text, shared->len);
	shared->text = InvalidDsaPointer;
}


/* The commits named by results this worker queued to each channel since it last woke its clients, those whose wake is `wakes` (joins_turn). */
typedef struct ChannelOf
{
	int64		channel;
	Oid			owner;
} ChannelOf;
typedef struct QueuedChannel
{
	ChannelOf	key;
	uint64		wake;
	List	   *txids;
} QueuedChannel;
static HTAB *queued_channels = NULL;
static uint64 wakes = 1;

/* A query that neither waits for nor holds back the others a commit reached on its clients: kyber.deliver_together off. */
static bool
stands_apart(LiveQuery *q)
{
	return q->apart;
}

static void
note_commits(const Sub *s, List *txids)
{
	ChannelOf	key;
	QueuedChannel *e;
	bool		found;
	MemoryContext old;
	List	   *both;

	/* A query apart from its client's others brings none of them into its turn. */
	if (txids == NIL || stands_apart(s->query))
		return;
	if (queued_channels == NULL)
	{
		HASHCTL		ctl;

		ctl.keysize = sizeof(ChannelOf);
		ctl.entrysize = sizeof(QueuedChannel);
		ctl.hcxt = worker_cxt;
		queued_channels = hash_create("kyber queued channels", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	memset(&key, 0, sizeof(key));
	key.channel = s->channel;
	key.owner = s->owner;
	e = hash_search(queued_channels, &key, HASH_ENTER, &found);
	if (!found)
		e->txids = NIL;
	if (!found || e->wake != wakes)
	{
		list_free(e->txids);
		e->txids = NIL;
		e->wake = wakes;
	}
	old = MemoryContextSwitchTo(worker_cxt);
	both = xids_union(e->txids, txids);
	MemoryContextSwitchTo(old);
	if (both != e->txids)
		list_free(e->txids);
	e->txids = both;
}

/* Whether a commit `snap` shows that reached q also reached a query whose result this batch queued to one of q's channels. */
static bool
shares_queued_commit(LiveQuery *q, Snapshot snap)
{
	ListCell   *lc;

	if (queued_channels == NULL)
		return false;
	foreach(lc, q->members)
	{
		Sub		   *s = lfirst(lc);
		ChannelOf	key;
		QueuedChannel *e;

		memset(&key, 0, sizeof(key));
		key.channel = s->channel;
		key.owner = s->owner;
		e = hash_search(queued_channels, &key, HASH_FIND, NULL);
		if (e == NULL || e->wake != wakes)
			continue;
		if (xids_meet_shown(q->txids, e->txids, snap))
			return true;
	}
	return false;
}

/*
 * The result bodies queued to each channel since the last wake, by their text but for the delivery number: another
 * query's body the same word for word goes as an alias, which the client reads as that body with its own number. Both
 * are in one publication, sealed together. A body is known by the keyed SipHash-128 of its text and of its digest, which
 * the diff already trusts to tell rows apart, so nothing of its text is kept.
 */
typedef struct AliasKey
{
	ChannelOf	channel;
	uint64		lease;
	KyberRowHash body;
	KyberRowHash tail;
} AliasKey;
typedef struct AliasEntry
{
	AliasKey	key;
	int64		seq;
} AliasEntry;
static HTAB *aliases = NULL;
static MemoryContext alias_cxt = NULL;

/* The bodies one wake keeps for aliases, past which they go whole: an entry is 72 bytes, under the worker's budget. */
#define ALIAS_MAX_BODIES 16384

/*
 * A channel's aliases until the wake, which queues them as one body under subscription -2 just before it seals:
 * {"same":"<seq> <sub>:<n> <sub>:<n>;<seq> <sub>:<n>"}, each run of subscriptions after the body they name.
 */
typedef struct ChannelAliases
{
	ChannelOf	key;
	uint64		lease;
	int64		last;			/* the body the list's last run names */
	StringInfoData list;
} ChannelAliases;
static HTAB *channel_aliases = NULL;

static void
alias_key(AliasKey *key, const Sub *s, const char *body, const char *tail, SharedBody *one)
{
	if (!one->hashed)
	{
		one->body_hash = kyber_row_hash(body, strlen(body));
		one->tail_hash = kyber_row_hash(tail, strlen(tail));
		one->hashed = true;
	}
	memset(key, 0, sizeof(*key));
	key->channel.channel = s->channel;
	key->channel.owner = s->owner;
	key->lease = s->lease;
	key->body = one->body_hash;
	key->tail = one->tail_hash;
}

static int64
alias_of(const AliasKey *key)
{
	AliasEntry *e;

	if (aliases == NULL)
		return 0;
	e = hash_search(aliases, key, HASH_FIND, NULL);
	return e != NULL ? e->seq : 0;
}

static void
alias_note(const AliasKey *key, int64 seq)
{
	AliasEntry *e;
	bool		found;

	if (alias_cxt == NULL)
		alias_cxt = AllocSetContextCreate(worker_cxt, "kyber aliases", ALLOCSET_DEFAULT_SIZES);
	if (aliases == NULL)
	{
		HASHCTL		ctl;

		ctl.keysize = sizeof(AliasKey);
		ctl.entrysize = sizeof(AliasEntry);
		ctl.hcxt = alias_cxt;
		aliases = hash_create("kyber aliases", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	if (hash_get_num_entries(aliases) >= ALIAS_MAX_BODIES)
		return;
	e = hash_search(aliases, key, HASH_ENTER, &found);
	if (!found)
		e->seq = seq;
}

/* Puts a subscription on its channel's list for the wake, as body `same` with number `n`. */
static KyberQueued
alias_queue(const Sub *s, int64 same, int64 n)
{
	ChannelOf	key;
	ChannelAliases *e;
	bool		found;
	MemoryContext old;

	memset(&key, 0, sizeof(key));
	key.channel = s->channel;
	key.owner = s->owner;
	if (channel_aliases == NULL)
	{
		HASHCTL		ctl;

		ctl.keysize = sizeof(ChannelOf);
		ctl.entrysize = sizeof(ChannelAliases);
		ctl.hcxt = alias_cxt;
		channel_aliases = hash_create("kyber channel aliases", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	e = hash_search(channel_aliases, &key, HASH_ENTER, &found);
	old = MemoryContextSwitchTo(alias_cxt);
	if (!found)
	{
		e->lease = s->lease;
		e->last = 0;
		initStringInfo(&e->list);
	}
	/* A subscription of another lease is gone, as kyber_channel_queue would find it. */
	if (e->lease != s->lease)
	{
		MemoryContextSwitchTo(old);
		return KYBER_GONE;
	}
	if (e->last != same)
	{
		if (e->list.len > 0)
			appendStringInfoChar(&e->list, ';');
		kyber_append_int(&e->list, same);
		e->last = same;
	}
	appendStringInfoChar(&e->list, ' ');
	kyber_append_int(&e->list, s->id);
	appendStringInfoChar(&e->list, ':');
	kyber_append_int(&e->list, n);
	MemoryContextSwitchTo(old);
	return KYBER_QUEUED;
}

/*
 * Queues each channel's aliases, after every body they name, before the wake seals them into one publication. One that
 * no longer fits takes its channel's subscriptions with it, as a body past a channel's room does: its client subscribes
 * again.
 */
static void
alias_flush(void)
{
	HASH_SEQ_STATUS seq;
	ChannelAliases *e;

	if (channel_aliases == NULL)
		return;
	hash_seq_init(&seq, channel_aliases);
	while ((e = hash_seq_search(&seq)) != NULL)
	{
		StringInfoData b;
		dsa_pointer text = InvalidDsaPointer;

		initStringInfo(&b);
		appendStringInfoString(&b, "{\"same\":\"");
		appendBinaryStringInfo(&b, e->list.data, e->list.len);
		appendStringInfoString(&b, "\"}");
		(void) kyber_channel_queue(e->key.channel, e->key.owner, e->lease, (int64) pg_atomic_fetch_add_u64(&shared->next_id, 1), -2, b.data, b.len, false, &text);
		if (DsaPointerIsValid(text))
			kyber_text_let_go(text, b.len);
		pfree(b.data);
	}
}

/*
 * Queues a body for a subscription, its delivery number and, for a result, the result's digest
 * added: `body` is the JSON object without its closing brace. Says what became of it (delivery.c);
 * only a body queued takes the number. The same body at the same number is the same text, which
 * goes into shared memory once.
 */
static KyberQueued
deliver(Sub *s, const char *body, LiveResult *result, bool first, SharedBody *one)
{
	int64		n = s->delivered + 1;
	int64		seq = (int64) pg_atomic_fetch_add_u64(&shared->next_id, 1);
	KyberQueued queued;
	StringInfoData tail;
	AliasKey	key;

	initStringInfo(&tail);
	if (result)
	{
		/* "digest":"<rows>:<xor>:<first>:<last>", each hash in 16 hexadecimal digits */
		appendStringInfoString(&tail, ",\"digest\":\"");
		kyber_append_int(&tail, result->nrows);
		appendStringInfoChar(&tail, ':');
		kyber_append_hex16(&tail, result->xor);
		appendStringInfoChar(&tail, ':');
		kyber_append_hex16(&tail, result->first);
		appendStringInfoChar(&tail, ':');
		kyber_append_hex16(&tail, result->last);
		appendStringInfoChar(&tail, '"');
		/* Another query's result on this channel since the last wake, word for word but its number: this one names it. */
		alias_key(&key, s, body, tail.data, one);
		{
			int64		same = alias_of(&key);

			if (same != 0)
			{
				pfree(tail.data);
				queued = alias_queue(s, same, n);
				if (queued == KYBER_QUEUED)
					s->delivered++;
				return queued;
			}
		}
	}
	if (DsaPointerIsValid(one->text) && one->n != n)
		release_body(one);
	if (DsaPointerIsValid(one->text))
		queued = kyber_channel_queue(s->channel, s->owner, s->lease, seq, s->id, NULL, one->len, first, &one->text);
	else
	{
		StringInfoData b;

		initStringInfo(&b);
		appendStringInfoString(&b, body);
		appendStringInfoString(&b, ",\"n\":");
		kyber_append_int(&b, n);
		appendStringInfoString(&b, tail.data);
		appendStringInfoChar(&b, '}');
		queued = kyber_channel_queue(s->channel, s->owner, s->lease, seq, s->id, b.data, b.len, first, &one->text);
		one->len = b.len;
		one->n = n;
		pfree(b.data);
	}
	if (queued == KYBER_QUEUED)
	{
		s->delivered++;
		if (result)
			alias_note(&key, seq);
	}
	pfree(tail.data);
	return queued;
}

/* A subscription's body did not fit in all of shared memory: it ends, with the reason. */
static void
refuse_too_big(Sub *s, Size len)
{
	StringInfoData body;

	initStringInfo(&body);
	appendStringInfoString(&body, "{\"error\":");
	escape_json(&body, psprintf("the live query's result needs %zu bytes, more than kyber's shared memory has room for (kyber.delivery_memory is %d MB)", len, kyber_delivery_memory));
	appendStringInfoString(&body, ",\"code\":\"54000\"");
	{
		SharedBody	one = NO_SHARED_BODY;

		(void) deliver(s, body.data, NULL, false, &one);
		release_body(&one);
	}
	s->lease = 0;
	kyber_worker_wake(MyDatabaseId, true);
}

static DeltaRows rows_of(KeptResult *r);

/* Lets go of the rows a result keeps past its window. */
static void
drop_reserve(KeptResult *kept)
{
	if (kept->reserve_cxt != NULL)
		MemoryContextDelete(kept->reserve_cxt);
	kept->reserve_cxt = NULL;
	kept->reserve = NULL;
	kept->nreserve = 0;
	kept->reserve_gen++;
}

/*
 * Lets go of the delta path's seeds a result holds. Its keyed hashes stay, which a run's diff reads by
 * place: put back in the result's order where changes left the rows in other slots, unless the caller
 * is about to write them over (`reorder` false).
 */
static void
drop_seeds(KeptResult *kept, bool reorder)
{
	/* The reserve serves only the rows it follows. */
	drop_reserve(kept);
	if (kept->seed_cxt == NULL)
		return;
	if (kept->index != NULL && reorder)
	{
		DeltaRows	v = rows_of(kept);
		RowHash    *hashes = MemoryContextAlloc(GetMemoryChunkContext(kept->hashes), sizeof(RowHash) * Max(kept->capacity, 1));

		kyber_delta_keyed_in_order(&v, hashes);
		pfree(kept->hashes);
		kept->hashes = hashes;
	}
	MemoryContextDelete(kept->seed_cxt);
	kept->seed_cxt = NULL;
	kept->digests = NULL;
	kept->keys = NULL;
	kept->sort = NULL;
	kept->sortnull = NULL;
	kept->sec_keys = NULL;
	kept->index = NULL;
	kept->nslots = kept->nrows;
}

/* Keeps what the next diff needs of a result, in the query's own memory, in place of the last. */
static void
keep_result(LiveQuery *q, LiveResult *result)
{
	MemoryContext old = MemoryContextSwitchTo(q->cxt);
	KeptResult *kept = q->result;
	int			i;

	kept_results++;
	if (kept == NULL)
		kept = q->result = palloc0(sizeof(KeptResult));
	if (kept->hashes == NULL || kept->capacity != Max(result->nrows, 1))
	{
		if (kept->hashes)
			pfree(kept->hashes);
		kept->capacity = Max(result->nrows, 1);
		kept->hashes = palloc(sizeof(RowHash) * kept->capacity);
	}
	kept->nrows = result->nrows;
	kept->bytes = result->bytes;
	memcpy(kept->hashes, result->hashes, sizeof(RowHash) * result->nrows);
	if (!same_columns(kept, result))
	{
		for (i = 0; i < kept->ncols; i++)
			pfree(kept->colnames[i]);
		if (kept->colnames)
		{
			pfree(kept->colnames);
			pfree(kept->coltypes);
		}
		kept->ncols = result->ncols;
		kept->colnames = palloc(sizeof(char *) * Max(result->ncols, 1));
		kept->coltypes = palloc(sizeof(Oid) * Max(result->ncols, 1));
		for (i = 0; i < result->ncols; i++)
		{
			kept->colnames[i] = pstrdup(result->colnames[i]);
			kept->coltypes[i] = result->coltypes[i];
		}
	}
	/* Its digest, which a body that leaves the result as it was carries too (name_late), and which the delta path keeps from here row by row. */
	kept->xor = result->xor;
	kept->first = result->first;
	kept->last = result->last;
	/* The delta path's seeds come out of the run's memory, which the next run resets, into the query's own, each row in the slot of its place. */
	drop_seeds(kept, false);
	kept->nslots = kept->nrows;
	if (result->keys)
	{
		kept->seed_cxt = AllocSetContextCreate(q->cxt, "kyber delta rows", ALLOCSET_SMALL_SIZES);
		MemoryContextSwitchTo(kept->seed_cxt);
		kept->digests = palloc(sizeof(uint64) * kept->capacity);
		memcpy(kept->digests, result->digests, sizeof(uint64) * result->nrows);
		kyber_delta_copy_seed(q->kept->delta, result->nrows, result->keys, result->sort, result->sortnull, result->sec_keys, &kept->keys, &kept->sort, &kept->sortnull, &kept->sec_keys);
		/* The rows the run read past its window, in a context of their own, which a query past the budget lets go of first (finish_run). */
		if (result->ahead > 0 && kyber_delta_nsort(q->kept->delta) == 2)
		{
			kept->reserve_cxt = AllocSetContextCreate(q->cxt, "kyber delta reserve", ALLOCSET_SMALL_SIZES);
			MemoryContextSwitchTo(kept->reserve_cxt);
			kept->reserve = palloc(sizeof(DeltaSpare) * result->ahead);
			for (i = 0; i < result->ahead; i++)
			{
				int			at = result->nrows + i;

				kept->reserve[i].key = pstrdup(result->keys[at]);
				memcpy(kept->reserve[i].sort, &result->sort[2 * at], sizeof(Datum) * 2);
				memcpy(kept->reserve[i].sortnull, &result->sortnull[2 * at], sizeof(bool) * 2);
			}
			kept->nreserve = result->ahead;
			MemoryContextSwitchTo(kept->seed_cxt);
		}
		kept->delta_gen = result->delta_gen;
		kept->bag = kyber_delta_nsort(q->kept->delta) == 0;
	}
	MemoryContextSwitchTo(old);
#if HAVE_KYBER_CORE
	if (using_core_ring && q->delta != NULL)
		ring_delta_reindex(q);
#endif
}

/* Whether `snap` shows any of these committed xids. */
static bool
shows_any(Snapshot snap, List *xids)
{
	ListCell   *lc;

	foreach(lc, xids)
		if (!XidInMVCCSnapshot((TransactionId) lfirst_int(lc), snap))
			return true;
	return false;
}

/* Whether a subscription to the query has no result yet. */
static bool
has_fresh(LiveQuery *q)
{
	ListCell   *lc;

	foreach(lc, q->members)
		if (((Sub *) lfirst(lc))->fresh)
			return true;
	return false;
}

/* A channel found full in this batch, which is full for the rest of it: a thousand queries waiting on one channel ask once. */
static int64 full_channel = 0;
static Oid	full_owner = InvalidOid;

/*
 * The first result each role has waited longest for the area's room, as this batch began. The room
 * the area frees goes to it before any first result its role asked for later, whichever the batch
 * lists first, so that first results that do not fit at once come in the order they were asked
 * for. Else a cheap query asked for later took the room, and a client that reads its channels one
 * at a time, in the order it subscribed, waited for a first result held until it read the later
 * one. A first result its own channel has no room for is no role's to wait for: its client makes
 * the room by reading. In the batch's memory.
 */
typedef struct RoomOwed
{
	Oid			owner;
	int64		sub;			/* its subscription */
	int64		query;			/* its query's id */
	Size		need;			/* its size, as its last run found it; 0 before one */
	bool		guessed;		/* that is a guess: a helper runs it for the first time */
} RoomOwed;

static List *room_owed = NIL;

/* Each role's oldest subscription whose first result waits for the area's room (room_owed), from the queries held for room. */
static void
owe_room(MemoryContext batch)
{
	MemoryContext old = MemoryContextSwitchTo(batch);
	dlist_iter	iter;

	room_owed = NIL;
	dlist_foreach(iter, &dirty_queue)
	{
		LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);
		ListCell   *lc;

		/* One a helper runs is owed its room too: until its first run ends nothing says how much, and a quarter of the area is kept for it. */
		if ((!q->held && q->job == 0) || q->dead)
			continue;
		foreach(lc, q->members)
		{
			Sub		   *s = lfirst(lc);
			RoomOwed   *o = NULL;
			ListCell   *oc;

			foreach(oc, room_owed)
			{
				if (((RoomOwed *) lfirst(oc))->owner == s->owner)
				{
					o = lfirst(oc);
					break;
				}
			}
			if (!s->fresh || (o != NULL && o->sub < s->id) || !kyber_channel_holds(s->channel, s->owner, s->lease, q->need))
				continue;
			if (o == NULL)
			{
				o = palloc(sizeof(RoomOwed));
				o->owner = s->owner;
				room_owed = lappend(room_owed, o);
			}
			o->sub = s->id;
			o->query = q->id;
			o->guessed = q->job != 0 && q->need == 0;
			o->need = o->guessed ? kyber_delivery_limit() / 4 : q->need;
		}
	}
	MemoryContextSwitchTo(old);
}

/* The first result s's role is owed room for, where that is another query's, asked for before s; NULL for none. */
static RoomOwed *
room_owed_before(LiveQuery *q, Sub *s)
{
	ListCell   *lc;

	foreach(lc, room_owed)
	{
		RoomOwed   *o = lfirst(lc);

		if (o->owner == s->owner)
			return o->sub < s->id && o->query != q->id ? o : NULL;
	}
	return NULL;
}

/*
 * Whether q goes in this batch so that a commit's results reach each client together: a commit the
 * batch's snapshot shows reached q and a query whose result this batch queued to one of q's
 * channels, which shows it beside q's held result, which does not. Cheap queries only: an
 * expensive one, one not yet run and one put off keep their own turn. Expensive is two runs in a
 * row: one says little of a query that was cheap until then (the machine stalled). And only one
 * the batch weighed, the first KYBER_BATCH_MAX_QUERIES on its list: one past them was put in no
 * family, so it would run alone where its turn was one of its family's probe or run. A commit that
 * reached 10,000 queries of one statement on one client then ran some 3,000 of them one by one, a
 * write's last result three times as late; waiting, they take their turns with their families in
 * the batches after. One the batch's catch-up reached joins: it came too late for this batch's
 * families, and waiting would part it from the commit's other results.
 */
static bool
turn_cheap(LiveQuery *q)
{
	return q->last_ms > 0 && !(q->last_ms >= EXPENSIVE_RERUN_MS && q->prev_ms >= EXPENSIVE_RERUN_MS);
}

static bool
joins_turn(LiveQuery *q, Snapshot snap, TimestampTz now)
{
	return q->weighed == batch_number && !q->dead && !stands_apart(q) && q->txids != NIL && turn_cheap(q) && q->not_before <= now && shares_queued_commit(q, snap);
}

static bool check_turn(LiveQuery *q);

/* The queries of a batch's list by the channels of their subscriptions (hold_back). */
typedef struct ChannelQueries
{
	ChannelOf	key;
	List	   *queries;
} ChannelQueries;

/* Whether a commit `snap` shows reached both p and q. */
static bool
share_shown_commit(LiveQuery *p, LiveQuery *q, Snapshot snap)
{
	return xids_meet_shown(q->txids, p->txids, snap);
}

/*
 * A cheap query put off by its share for no longer than PUT_OFF_MS holds back, until its time, the
 * queries that a commit the snapshot shows reached with it on one of its clients: run now, they
 * would show that commit beside its result that does not. Each one held back holds back others the
 * same way. Put off for longer, or expensive, a query has its own turn.
 */
static void
hold_back(List *dirty, Snapshot snap, TimestampTz now)
{
	TimestampTz until = TimestampTzPlusMilliseconds(now, PUT_OFF_MS);
	List	   *waiting = NIL;
	HTAB	   *by_channel;
	HASHCTL		ctl;
	dlist_iter	iter;
	ListCell   *lc;
	int			i;

	dlist_foreach(iter, &dirty_queue)
	{
		LiveQuery  *p = dlist_container(LiveQuery, dirty_node, iter.cur);

		if (!p->dead && !stands_apart(p) && p->txids != NIL && p->not_before > now && p->not_before <= until && turn_cheap(p) && !check_turn(p) && shows_any(snap, p->txids))
			waiting = lappend(waiting, p);
	}
	if (waiting == NIL)
		return;
	ctl.keysize = sizeof(ChannelOf);
	ctl.entrysize = sizeof(ChannelQueries);
	ctl.hcxt = CurrentMemoryContext;
	by_channel = hash_create("kyber queries by channel", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	foreach(lc, dirty)
	{
		LiveQuery  *q = lfirst(lc);
		ListCell   *mc;

		if (q->dead || stands_apart(q) || q->txids == NIL || q->not_before > now || check_turn(q))
			continue;
		foreach(mc, q->members)
		{
			Sub		   *sub = lfirst(mc);
			ChannelOf	key;
			ChannelQueries *e;
			bool		found;

			memset(&key, 0, sizeof(key));
			key.channel = sub->channel;
			key.owner = sub->owner;
			e = hash_search(by_channel, &key, HASH_ENTER, &found);
			if (!found)
				e->queries = NIL;
			e->queries = lappend(e->queries, q);
		}
	}
	for (i = 0; i < list_length(waiting); i++)
	{
		LiveQuery  *p = list_nth(waiting, i);
		ListCell   *mc;

		foreach(mc, p->members)
		{
			Sub		   *sub = lfirst(mc);
			ChannelOf	key;
			ChannelQueries *e;
			ListCell   *qc;

			memset(&key, 0, sizeof(key));
			key.channel = sub->channel;
			key.owner = sub->owner;
			e = hash_search(by_channel, &key, HASH_FIND, NULL);
			if (e == NULL)
				continue;
			foreach(qc, e->queries)
			{
				LiveQuery  *q = lfirst(qc);

				/* One put off already, by its share or by another here, waits as it is. */
				if (q == p || q->not_before > now || !share_shown_commit(p, q, snap))
					continue;
				q->not_before = p->not_before;
				q->share_charged_ms = p->share_charged_ms;
				q->share_wait = 0;
				waiting = lappend(waiting, q);
			}
		}
	}
	hash_destroy(by_channel);
	list_free(waiting);
}

/*
 * Whether a run of a dirty query would reach anyone: a subscription with a result that a run is owed
 * to, or a new one whose channel has room for its first result. A client reads first results at its
 * own pace: one that subscribes to more than a channel holds gets them as it acknowledges the last.
 * A commit owes a run (txids), and so does a catalog change, which names no commit: the sweep gives
 * every query a pending position.
 */
static bool
can_run(LiveQuery *q)
{
	ListCell   *lc;

	foreach(lc, q->members)
	{
		Sub		   *s = lfirst(lc);
		RoomOwed   *owed;

		if (!s->fresh)
		{
			if (q->txids != NIL || !XLogRecPtrIsInvalid(q->pending))
				return true;
			continue;
		}
		if (s->channel == full_channel && s->owner == full_owner)
			continue;
		/* Beside an older one the area owes room to, it fits only where both do: of a size not known yet, either could take what the other needs. */
		owed = room_owed_before(q, s);
		if (owed != NULL && (owed->need == 0 || (q->need == 0 && !owed->guessed)))
			continue;
		/* Beside an older one whose size is a guess, the area keeps as much again for this one: of the area alone, since a quarter of it fits no channel that holds anything, and first runs would go one at a time. */
		switch (kyber_channel_room(s->channel, s->owner, s->lease, q->need, owed ? owed->need + (q->need == 0 ? owed->need : 0) : 0))
		{
			case KYBER_ROOM:
				return true;
			case KYBER_ROOM_NONE:
				/* Full beside what an older one is owed, the channel may still have room for that one. */
				if (owed == NULL)
				{
					full_channel = s->channel;
					full_owner = s->owner;
				}
				break;
			default:
				break;
		}
	}
	return false;
}

/* Wakes the clients waiting on what this worker queued: on their channels, and any that wait for a position. */
static void
wake_clients(void)
{
	bool		woke;

	alias_flush();
	woke = kyber_channels_wake();
	/* What was queued is published: an alias names only a body of its own publication. */
	if (alias_cxt != NULL)
	{
		MemoryContextReset(alias_cxt);
		aliases = NULL;
		channel_aliases = NULL;
	}
	if (!woke)
		return;
	wakes++;
	/* Every entry is from before this wake now: past twice the channels the server holds (4,096), start over rather than keep the departed, whose lists go with their context. */
	if (queued_channels != NULL && hash_get_num_entries(queued_channels) > 8192)
	{
		HASH_SEQ_STATUS seq;
		QueuedChannel *e;

		hash_seq_init(&seq, queued_channels);
		while ((e = hash_seq_search(&seq)) != NULL)
			list_free(e->txids);
		hash_destroy(queued_channels);
		queued_channels = NULL;
	}
	/* Progress listeners sleep here for deliveries as well as commits with no delivery. */
	ConditionVariableBroadcast(&my_db->cv);
}

/*
 * Names the commits a query's last run showed before decoding reached them (note_late), in a change of their own with no
 * edits, to each subscription that has a result: a client waiting on one, or confirming its own write by it, hears of it.
 * It carries the digest of the result the query holds, which it leaves as it was, as every result body does.
 */
static void
name_late(void)
{
	ListCell   *lc;
	bool		wrote = false;

	foreach(lc, late_queries)
	{
		LiveQuery  *q = get_query(*(int64 *) lfirst(lc));
		StringInfoData body;
		SharedBody	one = NO_SHARED_BODY;
		ListCell   *mc;

		if (q == NULL || q->late == NIL)
			continue;
		if (!q->dead)
		{
			LiveResult	held;
			LiveResult *digest = NULL;

			if (q->result)
			{
				memset(&held, 0, sizeof(held));
				held.nrows = q->result->nrows;
				held.xor = q->result->xor;
				held.first = q->result->first;
				held.last = q->result->last;
				digest = &held;
			}
			initStringInfo(&body);
			appendStringInfoString(&body, "{\"edits\":[],");
			txids_json(&body, q->late);
			foreach(mc, q->members)
			{
				Sub		   *s = lfirst(mc);

				/* One with no result yet gets its first from a run, which shows these. */
				if (s->fresh)
					continue;
				(void) deliver(s, body.data, digest, false, &one);
				wrote = true;
			}
			release_body(&one);
			pfree(body.data);
		}
		list_free(q->late);
		q->late = NIL;
	}
	list_free_deep(late_queries);
	late_queries = NIL;
	if (wrote)
		wake_clients();
}

/* The soonest a query put off is due, 0 for none: the worker's wait ends then. */
static TimestampTz next_due = 0;

/* The timer that ends the worker's wait at next_due (wait_latch); MAX_TIMEOUTS before it is registered. */
static TimeoutId due_timeout = MAX_TIMEOUTS;

/* The timer's handler, in its signal handler: the latch it is for is set before any handler runs (handle_sig_alarm). */
static void
due_wake(void)
{
}

/*
 * The worker's wait for its latch, `ms` at most, and until `due` too (0 for none), the soonest a query its share put off
 * may run. WaitLatch counts whole milliseconds: a query put off by 135 µs, after a run of 15 µs at 10 percent, waited at
 * least 1 ms in them, rounded up, seven times what its share asks, and a commit that landed meanwhile was shown that late.
 * A timer ends the wait at `due` instead, to the microsecond setitimer takes: its signal sets the latch. The wait in whole
 * milliseconds stays as a backstop. Sleeping out what is left under a millisecond (pg_usleep) would hold off every commit
 * that sets the latch meanwhile, every other query's run and every signal with it, and nothing but its time could end it:
 * with the timer the wait is ended as soon by a commit, a request, a reload, a shutdown or the postmaster's death. The timer
 * is disarmed after the wait, but from Postgres 14 a disarmed timer's signal still comes, at `due`, and is ignored: after a
 * wait a commit ended, it comes in the middle of whatever the worker does then. It sets the latch, which sends the next
 * wait round once more, at about the time the query put off is due anyway, and it ends a pg_usleep early, as any of the
 * signals a backend takes does: the worker's sleeps that must last their whole time loop until it has passed
 * (fault_pause, the probe's pause).
 */
static void
wait_latch(long ms, TimestampTz due)
{
	bool		timed = false;

	if (due != 0 && due_timeout != MAX_TIMEOUTS)
	{
		if (due <= GetCurrentTimestamp())
			ms = 0;
		else
		{
			enable_timeout_at(due_timeout, due);
			timed = true;
		}
	}
	(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, ms, PG_WAIT_EXTENSION);
	if (timed)
		disable_timeout(due_timeout, false);
}

/*
 * When a dirty query may take its turn: once its share or a lock lets it (not_before), and once its throttle's next tick has come. A subscription waiting for its first result is never held by a throttle.
 */
static TimestampTz
query_due(LiveQuery *q)
{
	/* With a helper: it is due when that is done, which wakes the worker itself. */
	if (q->job)
		return PG_INT64_MAX;
	if (q->throttle_ms > 0 && !q->throttle_fresh && q->throttle_due > q->not_before)
		return q->throttle_due;
	return q->not_before;
}

/*
 * A throttled query took its turn: the next waits for the next tick. Ticks are multiples of the throttle on the server's clock, the same for every query with that throttle, so that those a commit reached come due together and take one batch, and one family probe where they share a plan. A commit after a quiet tick is delivered at once; under constant commits a query takes one turn a tick.
 */
static void
throttle_turn(LiveQuery *q)
{
	TimestampTz tick;

	q->throttle_fresh = false;
	if (q->throttle_ms <= 0)
		return;
	tick = (TimestampTz) q->throttle_ms * 1000;
	q->throttle_due = (GetCurrentTimestamp() / tick + 1) * tick;
}

/* Whether a dirty query's time has not come. */
static bool
rerun_deferred(LiveQuery *q, TimestampTz now)
{
	TimestampTz due = query_due(q);

	if (due <= now)
		return false;
	if (!q->job && (next_due == 0 || due < next_due))
		next_due = due;
	return true;
}

#ifdef KYBER_PROBATION
/* A probation turn's run is on (probation_turn): it answers one change, which its probes answered too. */
static bool probation_run = false;
#endif

/*
 * A query's reruns take at most kyber.rerun_max_share of the worker's time: after one, it waits until the share holds. The commits that reach it meanwhile make it dirty once, so one expensive query under constant writes runs at most this often, however many there are. It is charged `charged_ms`, what the run took less the time the machine kept the worker from the CPU (undelayed_us), and `elapsed_ms` stays its measure for everything else. A cheap one waits only while another query waits for the worker (share_waived).
 */
static void
charge_rerun(LiveQuery *q, double elapsed_ms, double charged_ms)
{
	/* One long run says little of a query that was cheap until now (the machine stalled, or it met a lock): it is charged twice its last at most, so a stall does not cost it nine times over. */
	double		charged = Min(charged_ms, 2 * q->last_ms + 10);
	double		cheapest = Min(charged, q->last_charged_ms);
	int			share = query_share(q);
	TimestampTz wait;

	throttle_turn(q);
	q->last_charged_ms = charged;
	q->prev_ms = q->last_ms;
	q->last_ms = elapsed_ms;
	if (q->kept)
		q->kept->run_ms = elapsed_ms;
	q->lock_deferred = false;
	run_ms += elapsed_ms;
	if (share >= 100)
	{
		q->not_before = 0;
		return;
	}
	/*
	 * A run on probation is charged nothing: a kept plan has kyber.delta_probation of them, one a change, and charged nine times over at 10 percent they would put each change of a burst a large result takes on probation off by nine times its run, where the next change on the path costs a probe. What its probes took is charged as ever.
	 */
#ifdef KYBER_PROBATION
	if (probation_run)
		return;
#endif
	wait = (TimestampTz) (charged * 1000 * (100 - share) / share);
	q->not_before = GetCurrentTimestamp() + wait;
	q->share_charged_ms = cheapest;
	q->share_wait = 'r';
	run_wait_ms += wait / 1000.0;
}

/*
 * A query's probes are held to the same share, apart from its runs: a probe turn waits off nine times what it took at 10 percent, capped at twice the last probe turn's plus 10 ms as a run is at its last run's. What a run took stays the query's measure for everything that judges its runs (which batch, which family, whether the scrub takes it), and for the next run's cap: a cheap probe turn says nothing of a run.
 */
static void
charge_probe(LiveQuery *q, double elapsed_ms, double charged_ms)
{
	double		charged = Min(charged_ms, 2 * q->last_probe_ms + 10);
	double		cheapest = Min(charged, q->last_charged_ms);
	int			share = query_share(q);
	TimestampTz now;
	TimestampTz until;

	throttle_turn(q);
	q->last_charged_ms = charged;
	q->last_probe_ms = elapsed_ms;
	probe_ms += elapsed_ms;
	if (share >= 100)
		return;
	now = GetCurrentTimestamp();
	until = now + (TimestampTz) (charged * 1000 * (100 - share) / share);
	if (until > q->not_before)
	{
		q->not_before = until;
		q->share_charged_ms = cheapest;
		q->share_wait = 'p';
		probe_wait_ms += (until - now) / 1000.0;
	}
}

/*
 * Whether a dirty query its share put off runs now after all: one its share charged less than SHARE_IDLE_MS for either of its last two runs or probe turns, while no other dirty query waits for the worker (run_batch). One slow run says little of a query that was cheap until then, as for turn_cheap: a cold first run of 9 ms, at a share of 1 percent, held a 0.1 ms query's results back for 900 ms. A first counts as cheap, so a query that is not is waived once. The share keeps one query's reruns from crowding out the others'. With nothing else to run it would only leave the worker idle and the query's result behind its commits: a query whose run takes 0.1 ms, under commits a millisecond apart, would fold two of them into one result whenever a run took a little longer. A lock's wait is never waived, and neither is a query whose runs cost more, which the share still holds to its part of the server's time. The wait it does not take comes back out of its count.
 */
static bool
share_waived(LiveQuery *q, TimestampTz now)
{
	if (q->not_before <= now || q->share_charged_ms < 0 || q->share_charged_ms >= SHARE_IDLE_MS)
		return false;
	if (q->share_wait == 'r')
		run_wait_ms -= (q->not_before - now) / 1000.0;
	else if (q->share_wait == 'p')
		probe_wait_ms -= (q->not_before - now) / 1000.0;
	q->not_before = 0;
	q->share_wait = 0;
	return true;
}

static void
defer_rerun(LiveQuery *q, int ms)
{
	q->not_before = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), ms);
	q->share_charged_ms = -1;
	q->share_wait = 0;
	if (next_due == 0 || q->not_before < next_due)
		next_due = q->not_before;
}

/*
 * What a run of a query takes over: the commits that reached it, now the run's to answer. A query on the delta path that runs lets go of the changes held for it.
 */
typedef struct RunTurn
{
	List	   *txids;
	XLogRecPtr	pending;
	TimestampTz dirty_since;
} RunTurn;

/*
 * A run the budget would refuse while what fills it is Postgres's caches (caches_fill_budget), which no successor holds: the query waits, still dirty, with the commits its turn was to answer (`turn` and `txids`, none on the delta path, which has not let go of them), and the worker ends after this batch (recycle_if_due), its successor taking the query whole. What the run left in this worker goes with it. Whether it waits; if not, the budget refuses it.
 */
static bool
wait_for_successor(LiveQuery *q, RunTurn *turn, List *txids)
{
	MemoryContext old;

	if (!recycle_now && !caches_fill_budget())
		return false;
	recycle_now = true;
	if (turn)
	{
		List	   *both;

		old = MemoryContextSwitchTo(q->cxt);
		both = xids_union(q->txids, txids);
		MemoryContextSwitchTo(old);
		if (both != q->txids)
			list_free(q->txids);
		q->txids = both;
		if (!XLogRecPtrIsInvalid(turn->pending) && (XLogRecPtrIsInvalid(q->pending) || turn->pending < q->pending))
			q->pending = turn->pending;
	}
	if (q->delta)
		q->delta->rerun = q->delta->lost = true;
	if (!q->dirty)
	{
		mark_dirty(q);
		if (turn)
			q->dirty_since = turn->dirty_since;
	}
	return true;
}

/* What a run read whole, if it is not what the last run read: a plan can change, and cost a query its precision. */
static void
note_coarse(LiveQuery *q, const char *coarse)
{
	if (q->coarse == NULL ? coarse == NULL : (coarse != NULL && strcmp(q->coarse, coarse) == 0))
		return;
	ncoarse += (coarse != NULL) - (q->coarse != NULL);
	if (q->coarse)
		pfree(q->coarse);
	q->coarse = coarse ? MemoryContextStrdup(q->cxt, coarse) : NULL;
	coarse_changed = true;
}

/*
 * The report kyber.server() reads: the most common statements read whole, with their tables and how
 * many queries run each, as many as fit. It costs a pass over the queries, so it follows a change, at
 * most once a second. The queries are in the worker's memory, where no other process can read them.
 */
static void
report_coarse(void)
{
	typedef struct Row
	{
		const char *statement;
		const char *tables;
		int			queries;
		int			nowners;
		Oid			owners[COARSE_ROW_OWNERS];
	} Row;
	Row			rows[COARSE_ROWS];
	CoarseRow	out[COARSE_ROWS];
	int			nout = 0;
	int			nrows = 0;
	HASH_SEQ_STATUS seq;
	QueryEntry *qe;
	StringInfoData json;
	int			i;

	if (!coarse_changed || !TimestampDifferenceExceeds(coarse_reported, GetCurrentTimestamp(), COARSE_REPORT_MS))
		return;
	coarse_changed = false;
	coarse_reported = GetCurrentTimestamp();
	hash_seq_init(&seq, queries);
	while ((qe = hash_seq_search(&seq)) != NULL)
	{
		LiveQuery  *q = qe->query;
		ListCell   *lc;

		if (q->coarse == NULL || q->dead)
			continue;
		for (i = 0; i < nrows; i++)
			if (strcmp(rows[i].statement, q->query) == 0 && strcmp(rows[i].tables, q->coarse) == 0)
				break;
		if (i == nrows)
		{
			if (nrows == lengthof(rows))
				continue;
			rows[nrows++] = (Row) {q->query, q->coarse, 0, 0};
		}
		rows[i].queries++;
		foreach(lc, q->members)
		{
			Oid			owner = ((Sub *) lfirst(lc))->owner;
			int			j;

			for (j = 0; j < rows[i].nowners; j++)
				if (rows[i].owners[j] == owner)
					break;
			if (rows[i].nowners >= 0 && j == rows[i].nowners)
			{
				if (j == COARSE_ROW_OWNERS)
					rows[i].nowners = -1;
				else
					rows[i].owners[rows[i].nowners++] = owner;
			}
		}
	}
	initStringInfo(&json);
	for (i = 0; i < nrows; i++)
	{
		Row			row = rows[i];
		int			best = i;
		int			j;
		int			before = json.len;
		char	   *statement;

		for (j = i + 1; j < nrows; j++)
			if (rows[j].queries > rows[best].queries)
				best = j;
		rows[i] = rows[best];
		rows[best] = row;
		statement = pnstrdup(rows[i].statement, pg_mbcliplen(rows[i].statement, strlen(rows[i].statement), COARSE_STATEMENT_BYTES));
		appendStringInfoString(&json, "{\"statement\":");
		escape_json(&json, statement);
		appendStringInfoString(&json, ",\"tables\":");
		escape_json(&json, rows[i].tables);
		appendStringInfo(&json, ",\"queries\":%d}", rows[i].queries);
		pfree(statement);
		if (json.len > COARSE_REPORT_SIZE)
		{
			json.len = before;
			break;
		}
		out[nout].off = before;
		out[nout].len = json.len - before;
		out[nout].queries = rows[i].queries;
		out[nout].nowners = rows[i].nowners;
		memcpy(out[nout].owners, rows[i].owners, sizeof(rows[i].owners));
		nout++;
	}
	SpinLockAcquire(&shared->mutex);
	memcpy(my_db->coarse, json.data, json.len);
	memcpy(my_db->coarse_rows, out, sizeof(CoarseRow) * nout);
	my_db->ncoarse_rows = nout;
	SpinLockRelease(&shared->mutex);
	pfree(json.data);
}

/* kyber.subscribe, whose EXECUTE says who may start a live query; InvalidOid where it cannot be found. */
static Oid
subscribe_function(void)
{
	Oid			args[5] = {INT8OID, TEXTOID, TEXTARRAYOID, TEXTARRAYOID, REGROLEOID};

	return LookupFuncName(list_make2(makeString("kyber"), makeString("subscribe")), 5, args, true);
}

static bool
may_execute(Oid role, Oid fn)
{
#if PG_VERSION_NUM >= 160000
	return object_aclcheck(ProcedureRelationId, fn, role, ACL_EXECUTE) == ACLCHECK_OK;
#else
	return pg_proc_aclcheck(fn, role, ACL_EXECUTE) == ACLCHECK_OK;
#endif
}

/*
 * A role or a grant changed. A subscriber keeps a live query only while it could still subscribe as the query's role, and its own role may still start one (EXECUTE on kyber.subscribe, which a lock-down revokes from PUBLIC): one that no longer can gets the reason, once, and nothing more. Returns false when none is left.
 */
static bool
recheck_subscribers(LiveQuery *q)
{
	bool		exists = SearchSysCacheExists1(AUTHOID, ObjectIdGetDatum(q->role));
	Oid			subscribe = subscribe_function();
	int			kept = 0;
	List	   *revoked = NIL;
	ListCell   *lc;

	foreach(lc, q->members)
	{
		Sub		   *s = lfirst(lc);
		const char *why = NULL;
		StringInfoData body;
		SharedBody	one = NO_SHARED_BODY;

		if (!exists)
			why = "the role this live query runs as no longer exists";
		else if (!may_subscribe_as(s->owner, q->role))
			why = psprintf("permission to subscribe as role \"%s\" denied", GetUserNameFromId(q->role, false));
		else if (OidIsValid(subscribe) && !may_execute(s->owner, subscribe))
			why = psprintf("permission denied for function subscribe: role \"%s\" may no longer start live queries, so the ones it started end. GRANT EXECUTE ON FUNCTION kyber.subscribe TO %s allows it again",
						   GetUserNameFromId(s->owner, false), quote_identifier(GetUserNameFromId(s->owner, false)));
		if (why == NULL)
		{
			kept++;
			continue;
		}
		initStringInfo(&body);
		appendStringInfoString(&body, "{\"error\":");
		escape_json(&body, why);
		appendStringInfoString(&body, ",\"code\":");
		escape_json(&body, unpack_sql_state(ERRCODE_INSUFFICIENT_PRIVILEGE));
		(void) deliver(s, body.data, NULL, false, &one);
		release_body(&one);
		pfree(body.data);
		revoked = lappend(revoked, s);
	}
	if (revoked == NIL)
		return true;
	if (kept == 0)
		return false;
	foreach(lc, revoked)
		drop_sub(lfirst(lc));
	return true;
}

/* An error body to each of these subscriptions, after which each is gone. */
static void
deliver_error(List *to, const char *message, int code)
{
	StringInfoData body;
	SharedBody	one = NO_SHARED_BODY;
	ListCell   *lc;

	initStringInfo(&body);
	appendStringInfoString(&body, "{\"error\":");
	escape_json(&body, message);
	appendStringInfoString(&body, ",\"code\":");
	escape_json(&body, unpack_sql_state(code));
	foreach(lc, to)
		(void) deliver(lfirst(lc), body.data, NULL, false, &one);
	release_body(&one);
}

typedef enum WarningKind
{
	WARN_SLOW,
	WARN_DELAYED,
} WarningKind;

/*
 * A warning to each of a query's subscriptions: `{"warning":{"kind":…,"ms":…,"message":…}}`, which takes no delivery number and holds no result, so the numbering and the digest go on as before and a client that does not know it skips it. It waits for no room and evicts no channel: one that has none goes without.
 */
static void
deliver_warning(LiveQuery *q, WarningKind kind, int64 ms, const char *message)
{
	StringInfoData body;
	ListCell   *lc;
	TimestampTz now = GetCurrentTimestamp();

	initStringInfo(&body);
	appendStringInfo(&body, "{\"warning\":{\"kind\":\"%s\",\"ms\":" INT64_FORMAT ",\"message\":", kind == WARN_SLOW ? "slow" : "delayed", ms);
	escape_json(&body, message);
	appendStringInfoString(&body, "}}");
	foreach(lc, q->members)
	{
		Sub		   *s = lfirst(lc);
		dsa_pointer text = InvalidDsaPointer;

		/* Each subscription once a minute for each kind: for every rerun, a query under constant writes would say it ten times a second. */
		if (s->warned[kind] != 0 && !TimestampDifferenceExceeds(s->warned[kind], now, 60000))
			continue;
		s->warned[kind] = now;
		(void) kyber_channel_queue(s->channel, s->owner, s->lease, (int64) pg_atomic_fetch_add_u64(&shared->next_id, 1), s->id, body.data, body.len, true, &text);
		if (DsaPointerIsValid(text))
			kyber_text_let_go(text, body.len);
	}
	pfree(body.data);
}

/* The statement as the server's log names it: its hash, which means the same to the next worker, and the start of its text, cut between characters. */
#define LOGGED_TEXT 200

static int
logged_length(const char *text)
{
	return pg_mbcliplen(text, strlen(text), LOGGED_TEXT);
}

/* Whether the server's log is to be told of this statement now: once a minute for each kind. */
static bool
log_due(Statement *st, WarningKind kind, TimestampTz now)
{
	if (st->logged[kind] != 0 && !TimestampDifferenceExceeds(st->logged[kind], now, 60000))
		return false;
	st->logged[kind] = now;
	return true;
}

/*
 * A rerun took kyber.rerun_warn_after or longer. With one worker per database, every other live query in it waited as long, so its subscribers are told, each at most once a minute, and the server's log, at most once a minute for each statement.
 */
static void
warn_if_slow(LiveQuery *q, double elapsed_ms)
{
	TimestampTz now;

	if (kyber_rerun_warn_after <= 0 || elapsed_ms < kyber_rerun_warn_after)
		return;
	now = GetCurrentTimestamp();
	deliver_warning(q, WARN_SLOW, (int64) elapsed_ms, psprintf("Its rerun took %ld ms, and no other live query in its database reruns while one does (kyber.rerun_warn_after is %d ms).", (long) elapsed_ms, kyber_rerun_warn_after));
	if (log_due(q->statement, WARN_SLOW, now))
	{
		ereport(WARNING,
				(errmsg("kyber: a rerun of statement %016llx took %ld ms, and no other live query in its database reruns while one does", (unsigned long long) q->statement->hash, (long) elapsed_ms),
				 errdetail("Statement %016llx: %.*s", (unsigned long long) q->statement->hash, logged_length(q->statement->text), q->statement->text),
				 errhint("kyber.rerun_warn_after is %d ms. kyber.rerun_timeout ends a rerun that runs too long, and kyber.rerun_max_share runs it less often.", kyber_rerun_warn_after)));
	}
}

/*
 * A query a commit reached has been put off for kyber.rerun_delay_warn_after or longer, by its share (kyber.rerun_max_share) or a lock: its result is that far behind, which its subscribers hear while it waits, rather than with the late result.
 */
static void
warn_if_delayed(LiveQuery *q, TimestampTz now)
{
	long		waited;
	char	   *why;

	if (kyber_rerun_delay_warn_after <= 0 || q->held || q->dirty_since == 0 || !TimestampDifferenceExceeds(q->dirty_since, now, kyber_rerun_delay_warn_after))
		return;
	/* Its subscriber asked for the wait its throttle makes. */
	if (q->not_before <= now)
		return;
	/* Each pass meets it while it waits: its subscriptions are looked at once a second, not at every pass. */
	if (q->delay_checked != 0 && !TimestampDifferenceExceeds(q->delay_checked, now, 1000))
		return;
	q->delay_checked = now;
	waited = (long) ((now - q->dirty_since) / 1000);
	why = q->lock_deferred
		? psprintf("for a lock on a table it reads (a migration waits for one, or a transaction holds one)")
		: psprintf("because its reruns take long, and kyber.rerun_max_share (%d%%) runs it at most this often", query_share(q));
	deliver_warning(q, WARN_DELAYED, waited, psprintf("It has waited %ld ms to rerun, %s, so its result is that far behind its commits (kyber.rerun_delay_warn_after is %d ms).", waited, why, kyber_rerun_delay_warn_after));
	wake_clients();
	if (log_due(q->statement, WARN_DELAYED, now))
		ereport(WARNING,
				(errmsg("kyber: a live query of statement %016llx has waited %ld ms to rerun, %s", (unsigned long long) q->statement->hash, waited, why),
				 errdetail("Statement %016llx: %.*s", (unsigned long long) q->statement->hash, logged_length(q->statement->text), q->statement->text),
				 errhint("kyber.rerun_delay_warn_after is %d ms.", kyber_rerun_delay_warn_after)));
}

/* Ends a query: each of its subscriptions gets the reason, and the batch drops it once it commits. */
static void
fail_query(LiveQuery *q, const char *message, int code)
{
	deliver_error(q->members, message, code);
	q->dead = true;
}

/* ---------------------------------------------------------------------------------------------
 * The delta path: what a run would have found, from the change alone (delta.c)
 *
 * Decoding hands a query on the path every change that reaches it, in commit order; the commit
 * makes it dirty, as for any query, so its place on the queue, `pending` and `processed` hold as
 * they do for a run. Its turn in a batch applies the changes of the commits the batch's snapshot
 * shows, as one state, and the rest wait, still dirty, as a run waits for a commit it cannot show
 * yet. A commit that is not applied that way (DDL, TRUNCATE, a change that could not be handed
 * over or applied, a subscription that needs a whole result, a classification an invalidation made
 * stale) makes it run instead: the run's snapshot shows every commit it answers for, and one it does
 * not show is reported to it again by its new read set. So a run and a delta never disagree on what
 * a result holds, and no commit is applied twice: a commit a run showed is skipped when decoded.
 *
 * Applying is two steps around the subtransaction: a query's rows are worked out inside it, as its
 * role and with its settings, where any failure leaves its result as it was and sends it to a run;
 * and outside it the new result is installed and delivered. The first is done for every query of
 * one kept plan at once, since they share a role, settings and compiled expressions, under one rerun
 * limit: what it may cost the worker is what one run may. A limit reached sends the query it reached
 * to a run, whose own limit says whether that query is what is slow; the rest take their turns.
 */

/* The fewest changes a query on the path takes in for one turn, and the most. */
#define DELTA_MAX_CHANGES 64
/* The most groups one query holds aggregate states for, and the most memory they take: past either they are dropped, and made again as changes reach groups. */
#define DELTA_MAX_GROUPS 100000
#define DELTA_MAX_GROUP_BYTES ((Size) 64 * 1024 * 1024)
#define DELTA_MAX_KEYS 16384
/* What moving a kept state by one change is taken to cost before a turn has measured it, in microseconds. */
#define MOVE_COST_GUESS 2.0
/* The fewest changes in a turn that say what one more costs. */
#define MOVE_COST_CHANGES 16
/* What a fold of every group is taken to cost before one has been measured, in runs of the statement: it reads the rows a run reads, and hands each to the worker. */
#define WHOLE_FOLD_RUNS 2
/* The folds of one turn that have taken this many runs' time end it, for a run: what a fold costs was not known, or has grown. */
#define FOLD_GIVE_UP_RUNS 2
/* The changes held at once for all queries. Past it, queries run instead. */
#define DELTA_MAX_BYTES (64 * 1024 * 1024)

/*
 * The most changes, or keys, a query on the path takes in for one turn, each joined table's apart: twice what the breaker would probe once it has measured a key and a run (the batch's turn), so that the breaker still weighs a turn near its line, and before that an eighth of the rows the query holds, which probes by key read for less than a run that reads them all. Past it, the query runs.
 */
static int
delta_cap(LiveQuery *q)
{
	DeltaQuery *d = q->delta;
	double		cap;

	if (d->change_cost > 0 && d->run_cost > 0 && d->cost_probes >= 3)
		cap = 2 * d->run_cost / d->change_cost;
	else
		cap = q->result ? q->result->nrows / 8 : 0;
	/* Kept states are moved by a change for a fraction of what a key's probe costs: as many changes as two runs' worth of moves, for the breaker to weigh by what they would read. */
	if (q->kept != NULL && q->kept->delta != NULL && kyber_delta_maintain(q->kept->delta) != NULL && d->run_cost > 0)
		cap = Max(cap, 2 * d->run_cost / (d->move_cost > 0 ? d->move_cost : MOVE_COST_GUESS));
	return (int) Max(DELTA_MAX_CHANGES, Min(DELTA_MAX_KEYS, cap));
}
/* Whether a query's changes are weighed as moves of the states it keeps: its turns keep them, and each change says its rows whole, an insert its new row and any other its old one. */
static bool
moves_weighed(LiveQuery *q)
{
	DeltaQuery *d = q->delta;
	ListCell   *lc;
	int			s;

	if (d->run_cost <= 0 || !d->keeps || kyber_delta_maintain(q->kept->delta) == NULL)
		return false;
	/* Groups kept over joins are moved by the join rows a changed row is in, where one table alone changed and each change says its row whole (probe_prepare). */
	if (kyber_delta_keeps_joins(q->kept->delta))
	{
		int			which = -1;
		int			tables = d->changes != NIL;

		for (s = 0; s < kyber_delta_nsec(q->kept->delta); s++)
			if (d->sec_changes[s] != NIL)
			{
				which = s;
				tables++;
			}
		return tables == 1 && kyber_image_whole(q->kept->delta, which, which < 0 ? d->changes : d->sec_changes[which]);
	}
	for (s = 0; s < kyber_delta_nsec(q->kept->delta); s++)
		if (d->sec_changes[s] != NIL)
			return false;
	foreach(lc, d->changes)
	{
		KyberChange *c = lfirst(lc);

		if (!c->insert && !(c->oldt != NULL && c->whole_old))
			return false;
	}
	return true;
}

/* The turns in a row that put a kept plan's queries to rest off the path, and the runs in a row that bring them back (weigh_whole_turn). */
#define REST_TURNS 16
/* What a run on the path may cost, at most, against probing every row it held, for a whole turn to count toward a rest: the run seeds the path as well, which a run off it does not. */
#define REST_RUN_PROBES 4
/* The longest a rest lasts before its queries come back to be weighed again, in ms. */
#define REST_MAX_MS (10 * 60 * 1000)

/* The time the parallel workers of runs alone took, each as long as its run: no clock of this process sees their CPU (run_alone). */
static double parallel_us = 0;

/*
 * This process's CPU time, in microseconds, with its runs' parallel workers'. The delta path's breaker weighs a change against a run by this: what it weighs is the worker's work, and a process descheduled mid-run, or waiting for a lock, says nothing of that.
 */
static double
worker_cpu_us(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) != 0)
		return parallel_us;
	return ts.tv_sec * 1000000.0 + ts.tv_nsec / 1000.0 + parallel_us;
}

#ifdef KYBER_FAULTS
/* The time kyber.preempt_pause has stood for the machine keeping the worker from the CPU (run_delay_us). */
static double preempt_paused_us = 0;
#endif

/*
 * How long, in microseconds, the kernel has kept this process waiting for a CPU while it was ready to run: Linux's run delay, the second field of /proc/self/schedstat. kyber.rerun_max_share charges a run or a probe what it took less this (charge_rerun): on a machine short of cores, a 0.1 ms run kept waiting 10 ms would otherwise put its query off for 90 ms. Time spent waiting on I/O, a lock or a sleep is no run delay, and is charged as before. -1 where the kernel says nothing of it, and the share charges the whole time. The file stays open, read with one pread, which costs about what reading the CPU clock does.
 */
static double
run_delay_us(void)
{
	double		delay = -1;
#ifdef __linux__
	static int	fd = -2;
	char		buf[128];
	ssize_t		n;
	unsigned long long on_cpu;
	unsigned long long waited;

	if (fd == -2)
	{
		fd = -1;
		if (AcquireExternalFD())
		{
			fd = open("/proc/self/schedstat", O_RDONLY | O_CLOEXEC);
			if (fd < 0)
				ReleaseExternalFD();
		}
	}
	if (fd >= 0 && (n = pread(fd, buf, sizeof(buf) - 1, 0)) > 0)
	{
		buf[n] = '\0';
		if (sscanf(buf, "%llu %llu", &on_cpu, &waited) == 2)
			delay = waited / 1000.0;
	}
#endif
#ifdef KYBER_FAULTS
	delay = Max(delay, 0) + preempt_paused_us;
#endif
	return delay;
}

/* What a run or a probe that took `elapsed_us` is charged, the run delay having been `delay_started` as it began (run_delay_us): the time less the delay since, and the whole time where there is no telling. */
static double
undelayed_us(double elapsed_us, double delay_started)
{
	double		delayed;

	if (delay_started < 0)
		return elapsed_us;
	delayed = run_delay_us() - delay_started;
	return Max(elapsed_us - Max(delayed, 0), 0);
}

typedef struct DeltaOutcome
{
	uint64		snapshot_number;	/* aborts and standalone runs replace a standby snapshot */
	DeltaMerge	merge;			/* what these commits do to the result held, made so when its turn writes it */
	StringInfoData edits;
	List	   *touched;		/* every key they named */
	uint64		seen;			/* the invalidations the probes ran under */
	double		elapsed_ms;		/* what its probes and merge took, with its share of what the batch's probes shared */
	double		delayed_ms;		/* of that, its part of the time the machine kept the worker from the CPU (run_delay_us): kyber.rerun_max_share charges the rest */
	bool		family;			/* its rows came from a family probe (probe_family) */
	uint64		reserve_gen;	/* the reserve its merge was worked out against (KeptResult.reserve_gen) */
} DeltaOutcome;

/* A statement's text hashed, as the list of those off the path knows it. */
static uint64
statement_hash(LiveQuery *q)
{
	return hash_bytes_extended((const unsigned char *) q->query, strlen(q->query), 0);
}

/* Whether a probation failure took this statement off the path while the server is up. */
static bool
off_the_path(LiveQuery *q)
{
	uint64		h;
	int			i;

	/* The worker said so in what it asked (helper_run). */
	if (my_helper != NULL)
		return false;

	if (noff_path < 0)
	{
		SpinLockAcquire(&shared->mutex);
		noff_path = my_db->noff_path;
		memcpy(off_path, my_db->off_path, sizeof(uint64) * Min(noff_path, KYBER_OFF_PATH));
		SpinLockRelease(&shared->mutex);
	}
	if (noff_path == 0)
		return false;
	h = statement_hash(q);
	for (i = 0; i < Min(noff_path, KYBER_OFF_PATH); i++)
		if (off_path[i] == h)
			return true;
	return false;
}

/* Takes a statement off the path while the server is up, for this worker and any after it, saying what found a result built wrong for it. */
static void
put_off_path(LiveQuery *q, const char *why)
{
	uint64		h = statement_hash(q);
	int			len = pg_mbcliplen(q->query, strlen(q->query), COARSE_STATEMENT_BYTES);
	int			shown;
	int			nowners = 0;
	Oid			owners[COARSE_ROW_OWNERS] = {0};
	ListCell   *lc;

	if (off_the_path(q))
		return;
	/* Who may read its text in kyber.server(): the roles that subscribed to it now. */
	foreach(lc, q->members)
	{
		Oid			owner = ((Sub *) lfirst(lc))->owner;
		int			j;

		for (j = 0; j < nowners && owners[j] != owner; j++)
			;
		if (j < nowners)
			continue;
		if (nowners == COARSE_ROW_OWNERS)
		{
			nowners = -1;
			break;
		}
		owners[nowners++] = owner;
	}
	off_path[noff_path % KYBER_OFF_PATH] = h;
	noff_path++;
	shown = (noff_path - 1) % KYBER_OFF_PATH_SHOWN;
	SpinLockAcquire(&shared->mutex);
	my_db->off_path[my_db->noff_path % KYBER_OFF_PATH] = h;
	my_db->noff_path = noff_path;
	strlcpy(my_db->off_path_shown[shown].why, why, sizeof(my_db->off_path_shown[shown].why));
	memcpy(my_db->off_path_shown[shown].statement, q->query, len);
	my_db->off_path_shown[shown].statement[len] = '\0';
	my_db->off_path_shown[shown].nowners = nowners;
	memcpy(my_db->off_path_shown[shown].owners, owners, sizeof(owners));
	SpinLockRelease(&shared->mutex);
}

/* A change reached a query on the path. False when only a run can answer it; the commit then says so. */
bool
kyber_delta_note(int64 id, KyberChange *change, TupleDesc desc)
{
	LiveQuery  *q = get_query(id);
	DeltaPlan  *plan;
	MemoryContext old;

	if (q == NULL || q->dead)
		return true;
	if (q->delta == NULL || q->delta->rerun || (q->kept && q->kept->resting))
		return false;
	if (q->result != NULL && snapshot_shows(q, change->xid))
		return true;
	plan = q->kept ? q->kept->delta : NULL;
	/* A row too large for the limit is not printed to find that out, as a run's is not. */
	if (q->max_bytes > 0 && change->size / MAX_STORED_OVER_TEXT > (Size) q->max_bytes)
		return false;
	if (plan == NULL || q->result == NULL || q->result->keys == NULL || q->result->delta_gen != kyber_delta_gen(plan) ||
		!kyber_delta_desc_ok(plan, desc) || list_length(q->delta->changes) >= delta_cap(q) || kyber_change_bytes() > DELTA_MAX_BYTES)
		return false;
	old = MemoryContextSwitchTo(delta_cxt);
	q->delta->changes = lappend(q->delta->changes, change);
	MemoryContextSwitchTo(old);
	change->refs++;
	return true;
}

/* A change to secondary joined table `sec_idx` reached a query on the path. */
bool
kyber_delta_note_sec(int64 id, int sec_idx, KyberChange *change, TupleDesc desc)
{
	LiveQuery  *q = get_query(id);
	DeltaPlan  *plan;
	MemoryContext old;

	if (q == NULL || q->dead)
		return true;
	if (q->delta == NULL || q->delta->rerun || (q->kept && q->kept->resting) || sec_idx < 0 || sec_idx >= KYBER_DELTA_MAX_SEC)
		return false;
	if (q->result != NULL && snapshot_shows(q, change->xid))
		return true;
	plan = q->kept ? q->kept->delta : NULL;
	if (q->max_bytes > 0 && change->size / MAX_STORED_OVER_TEXT > (Size) q->max_bytes)
		return false;
	if (plan == NULL || q->result == NULL || q->result->keys == NULL || q->result->delta_gen != kyber_delta_gen(plan) ||
		!kyber_delta_sec_probeable(plan, sec_idx) || !kyber_delta_sec_desc_ok(plan, sec_idx, desc) ||
		list_length(q->delta->sec_changes[sec_idx]) >= delta_cap(q) || kyber_change_bytes() > DELTA_MAX_BYTES)
		return false;
	old = MemoryContextSwitchTo(delta_cxt);
	q->delta->sec_changes[sec_idx] = lappend(q->delta->sec_changes[sec_idx], change);
	MemoryContextSwitchTo(old);
	change->refs++;
	return true;
}

/* Whether this query's turn can apply changes rather than run. */
static bool
delta_usable(LiveQuery *q)
{
	KeptPlan   *k = q->kept;

	if (q->delta == NULL || q->delta->rerun || !delta_has_changes(q->delta) || k == NULL || k->delta == NULL || k->resting || q->result == NULL || q->result->keys == NULL || has_fresh(q))
		return false;
	return q->result->delta_gen == kyber_delta_gen(k->delta);
}

/*
 * Where every commit that reaches a statement's queries changes every row they hold (a tick that moves every position, one row read alone), the path probes a key for each row, which a run reads about as cheaply, and pays besides for each change handed over, each merge, and the seeds each run keeps: a quarter to a third of the worker's time, measured on ticks of 1,000 rows. So after REST_TURNS turns in a row like that among the queries of one kept plan, they rest: off the path, each query's next turn is a run that seeds nothing, and from then on they run as any other, in families. A run's result is what Postgres returned, so a rest risks nothing.
 *
 * A turn counts once three of its query's probes are measured, and only where its cheapest run on the path cost at most REST_RUN_PROBES times what probing its rows did: a run that reads far more than it returns ends the count. The cheapest, as probing's cost is its least of late: a run's CPU time only grows with what else the machine runs, and no run on the path follows the last to correct one that a busy moment slowed, which alone kept a plan that should rest from ever resting. A run that planned costs more than the next will, so it stands for one that did not only where it is cheap enough itself; dearer, it ends nothing, and the query's next turn runs to measure one that does not plan: its probes never would, and a first run a busy machine slowed would keep the plan on the path for good. The runs after it plan too until the plan cache has chosen its generic plan (kept_plan_may_warm), each one bringing that choice nearer; where the cache plans every run, planning is part of what a run costs, and no turn runs for this.
 *
 * One turn on the path: its commits changed `gone` of the `had` rows the query held.
 */
static bool generic_plan_chosen(CachedPlanSource *ps, int mode);

/* Whether a run of the kept plan may yet not plan: the plan cache has not chosen between its generic plan and custom ones, or has chosen the generic one. */
static bool
kept_plan_may_warm(KeptPlan *k)
{
	return k->plan != NULL && (!kept_plan_settled(k) || generic_plan_chosen(linitial(SPI_plan_get_plan_sources(k->plan)), k->plan_mode));
}

static void
weigh_whole_turn(LiveQuery *q, int had, int gone)
{
	KeptPlan   *k = q->kept;
	DeltaQuery *d = q->delta;

	if (k == NULL || d == NULL || k->resting)
		return;
	if (had == 0 || gone < had)
	{
		k->whole_turns = 0;
		return;
	}
	if (d->cost_probes < 3 || d->change_cost <= 0)
		return;
	if (d->run_least > REST_RUN_PROBES * had * d->change_cost)
	{
		delta_rest_holds++;
		if (!d->run_least_cold)
			k->whole_turns = 0;
		else if (kept_plan_may_warm(k))
			d->measure = true;
		return;
	}
	if (++k->whole_turns < REST_TURNS)
		return;
	k->resting = true;
	k->whole_turns = 0;
	k->partial_runs = 0;
	k->rest_since = GetCurrentTimestamp();
	delta_rests++;
}

/*
 * A resting plan's query ran for commits that changed `gone` of the `had` rows it held. Its queries come back to the path after REST_TURNS such runs in a row that left a row as it was, or once the rest is REST_MAX_MS old, to be weighed again: a table that grew under a run that reads all of it makes the run dear, which probes are not. Where probation is compiled in (KYBER_PROBATION), they come back through it, as a new classification does.
 */
static void
weigh_rest(LiveQuery *q, int had, int gone)
{
	KeptPlan   *k = q->kept;
	int			most = REST_MAX_MS;

	if (k == NULL || !k->resting)
		return;
#ifdef KYBER_FAULTS
	if (kyber_rest_ms > 0)
		most = kyber_rest_ms;
#endif
	if (had == 0 || gone < had)
		k->partial_runs++;
	else
		k->partial_runs = 0;
	if (k->partial_runs < REST_TURNS && !TimestampDifferenceExceeds(k->rest_since, GetCurrentTimestamp(), most))
		return;
	k->resting = false;
	k->whole_turns = 0;
#ifdef KYBER_PROBATION
	if (k->delta)
		kyber_delta_reprobe(k->delta);
#endif
	delta_returns++;
}

static DeltaRows
rows_of(KeptResult *r)
{
	DeltaRows	v;

	v.nrows = r->nrows;
	v.nslots = r->nslots;
	v.keyed = r->hashes;
	v.hashes = r->digests;
	v.keys = r->keys;
	v.sort = r->sort;
	v.sortnull = r->sortnull;
	v.sec_keys = r->sec_keys;
	v.index = r->index;
	v.xor = r->xor;
	v.first = r->first;
	v.last = r->last;
	return v;
}

/* The rows held as a change, an index or putting them back in order left them. */
static void
rows_put(KeptResult *r, const DeltaRows *v)
{
	r->nrows = v->nrows;
	r->nslots = v->nslots;
	r->hashes = v->keyed;
	r->digests = v->hashes;
	r->keys = v->keys;
	r->sort = v->sort;
	r->sortnull = v->sortnull;
	r->sec_keys = v->sec_keys;
	r->index = v->index;
	r->xor = v->xor;
	r->first = v->first;
	r->last = v->last;
}

/* A query's rows found by key and by place, for a change to be merged: made from them once after a run, then kept by every change applied. */
static void
kept_index(LiveQuery *q)
{
	DeltaRows	v;

	if (q->result == NULL || q->result->keys == NULL || q->result->index != NULL || q->kept == NULL || q->kept->delta == NULL)
		return;
	v = rows_of(q->result);
	kyber_delta_index(q->kept->delta, &v, q->result->seed_cxt, q->result->capacity);
	q->result->index = v.index;
}

/* A query's rows back in the result's order, slot i its row i, for what reads them by place: a run's diff, a check. */
static void
kept_in_order(KeptResult *r)
{
	DeltaRows	v;

	if (r == NULL || r->index == NULL)
		return;
	v = rows_of(r);
	kyber_delta_flatten(&v, r->capacity);
	rows_put(r, &v);
}

#if HAVE_KYBER_CORE
/*
 * The commits this batch read the frames of that its snapshot does not show (ring_seen): a probe of q at that snapshot
 * read none of them, and each reached q only if a WatchLock or a key took it there, since what the probe read took its
 * WatchLocks (ring_probe_watches), or was marked (ring_delta_note_probed), only after. One that wrote a table q reads,
 * which its last run read or its probes have, and is not among q's commits already, reaches q now as a run's: the probe
 * may have read a row of it that no WatchLock covered when it wrote, a joined table's partner no run read among them.
 */
static void
ring_seen_after_probe(LiveQuery *q, Snapshot snap)
{
	HASH_SEQ_STATUS seq;
	RingSeen   *seen;

	if (ring_seen == NULL || q->dead)
		return;
	hash_seq_init(&seq, ring_seen);
	while ((seen = hash_seq_search(&seq)) != NULL)
	{
		bool		touches = ring_seen_touches(seen, q);

		for (int i = 0; !touches && i < seen->nrels; i++)
			touches = ring_delta_probed(q, seen->rels[i]);
		if (touches && XidInMVCCSnapshot(seen->xid, snap) && !list_member_int(q->txids, (int) seen->xid))
			on_hit(q->id, seen->xid, seen->lsn, false);
	}
}

#if RING_PROBE_WATCHES
/*
 * A commit the batch's snapshot does not show, which wrote what q's probes read before their WatchLocks were installed
 * (ring_probe_watches), met none of them. The settle step takes it to q as it does for a run's WatchLocks
 * (kyber_settle_unshown), by the batch's snapshot: read in this batch, as ring_seen_after_probe has, and still to be
 * read, through the settle list.
 */
static void
ring_probe_settle(LiveQuery *q, Snapshot snap)
{
	uint64		after = q->delta->ring_probe_after;
	SettleHit	hit = {q, !XLogRecPtrIsInvalid(q->pending) ? q->pending : (XLogRecPtr) 1, false};
	bool		need_rerun = false;
	bool		need_settle;

	if (after == 0 || q->dead)
		return;
	q->delta->ring_probe_after = 0;
	need_settle = kyber_settle_unshown(snap->xip, (int) snap->xcnt, full_xid(snap->xmax), after, q->ring_complete_xid, settle_hit, &hit, &need_rerun);
	/* Too many to look up, with no frame known to hold their rows: a run says what is so. */
	if (need_rerun)
	{
		mark_dirty(q);
		delta_forget(q);
		q->delta->rerun = q->delta->lost = true;
		if (XLogRecPtrIsInvalid(q->pending) || hit.lsn < q->pending)
			q->pending = hit.lsn;
	}
	if (need_settle || hit.owed)
		add_settle(q, Max(q->watch_settle_xid, after));
}
#endif
#endif

/*
 * Installs a query's next state and writes it to its subscriptions: the edits, with the commits it
 * applied. The commits the snapshot did not show stay, the query still dirty, until one is visible.
 */
static void
delta_finish(LiveQuery *q, Snapshot snap)
{
	DeltaQuery *d = q->delta;
	DeltaOutcome *o = d->outcome;
	KeptResult *r = q->result;
	DeltaRows	held = rows_of(r);
	int			had = r->nrows;
	LiveResult	digest;
	List	   *waiting = NIL;
	List	   *named = NIL;
	List	   *unnamed = NIL;
	XLogRecPtr	pending = InvalidXLogRecPtr;
	StringInfoData body;
	ListCell   *lc;
	MemoryContext old;
	bool		over;
	bool		shed;
	Size		seeds;

	d->outcome = NULL;
	d->weighed = false;
	q->lock_waits = 0;
	charge_probe(q, o->elapsed_ms, o->elapsed_ms - o->delayed_ms);
#if HAVE_KYBER_CORE
	if (using_core_ring && d->ring_plan == q->kept->delta)
		ring_delta_follow(q, &o->merge, &held, false);
#endif
	old = MemoryContextSwitchTo(r->seed_cxt);
	kyber_delta_apply(q->kept->delta, &o->merge, &held, &r->capacity);
	MemoryContextSwitchTo(old);
	/* The reserve the turn was worked out against, less the rows the window took from it, and those the turn left out of place; any other turn leaves none. */
	if (r->reserve != NULL && o->reserve_gen == r->reserve_gen && o->merge.reserve_left > 0 &&
		o->merge.promoted + o->merge.reserve_left <= r->nreserve)
	{
		r->reserve += o->merge.promoted;
		r->nreserve = o->merge.reserve_left;
		r->reserve_gen++;
	}
	else
		drop_reserve(r);
	r->bytes += o->edits.len;
	rows_put(r, &held);
#if HAVE_KYBER_CORE
	if (using_core_ring)
	{
		if (d->ring_plan == q->kept->delta)
			ring_delta_follow(q, &o->merge, &held, true);
		else
			ring_delta_reindex(q);
#ifdef USE_ASSERT_CHECKING
		if (d->ring_plan != NULL)
			ring_delta_check(q);
#endif
	}
#endif
	weigh_whole_turn(q, had, o->merge.nremove);

	/* What the changes added is counted as a run's rows are: a query that grows past the budget ends, here as at a run, unless letting go of its seeds would keep it under, which it does once this state is out. */
	budget_charge(q);
	over = r->nrows > had && budget_limit() > 0 && budget_used() > budget_limit();
	seeds = MemoryContextMemAllocated(r->seed_cxt, true);
#if HAVE_KYBER_CORE
	seeds += ring_key_bytes(q);
#endif
	shed = over && budget_used() - Min(seeds, budget_used()) <= budget_limit();
	if (over && !shed)
	{
		if (wait_for_successor(q, NULL, NIL))
			return;
		fail_query(q, psprintf("the live query would take kyber's worker past kyber.max_worker_memory (%zu kB, %zu kB in use): raise the setting, close other live queries, or read fewer rows", budget_limit() / 1024, budget_used() / 1024), ERRCODE_CONFIGURATION_LIMIT_EXCEEDED);
		return;
	}

	/* Its members follow the changes the result now shows, in their order. */
	if (d->members != NULL)
		foreach(lc, d->changes)
		{
			KyberChange *c = lfirst(lc);

			if (!XidInMVCCSnapshot(c->xid, snap) && !kyber_members_change(q->kept->delta, d->members, c))
			{
				kyber_members_free(d->members);
				d->members = NULL;
				d->members_full = true;
				break;
			}
		}
	/* And its maps of sublink tables follow their changes. */
	for (int s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		if (d->corr[s] != NULL)
			foreach(lc, d->sec_changes[s])
			{
				KyberChange *c = lfirst(lc);

				if (!XidInMVCCSnapshot(c->xid, snap) && !kyber_corr_change(q->kept->delta, s, d->corr[s], c))
				{
					kyber_members_free(d->corr[s]);
					d->corr[s] = NULL;
					d->corr_full = true;
					break;
				}
			}
	old = MemoryContextSwitchTo(delta_cxt);
	foreach(lc, d->changes)
	{
		KyberChange *c = lfirst(lc);

		if (XidInMVCCSnapshot(c->xid, snap))
		{
			waiting = lappend(waiting, c);
			if (XLogRecPtrIsInvalid(pending) || c->lsn < pending)
				pending = c->lsn;
		}
		else
			kyber_change_release(c);
	}
	{
		int			s;

		for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		{
			List	   *swait = NIL;

			foreach(lc, d->sec_changes[s])
			{
				KyberChange *c = lfirst(lc);

				if (XidInMVCCSnapshot(c->xid, snap))
				{
					swait = lappend(swait, c);
					if (XLogRecPtrIsInvalid(pending) || c->lsn < pending)
						pending = c->lsn;
				}
				else
					kyber_change_release(c);
			}
			list_free(d->sec_changes[s]);
			d->sec_changes[s] = swait;
		}
	}
	/* The changes its groups' aggregates were moved by are the ones just let go of. */
	kyber_groups_commit(d->groups);
	MemoryContextSwitchTo(q->cxt);
	foreach(lc, q->txids)
		if (XidInMVCCSnapshot((TransactionId) lfirst_int(lc), snap))
			unnamed = xids_append(unnamed, (TransactionId) lfirst_int(lc));
		else
			named = xids_append(named, (TransactionId) lfirst_int(lc));
	MemoryContextSwitchTo(old);
	list_free(d->changes);
	list_free(q->txids);
	d->changes = waiting;
	q->txids = unnamed;
	q->pending = pending;
	if (!delta_has_changes(d))
		clear_dirty(q);
#if HAVE_KYBER_CORE
	if (using_core_ring)
		ring_seen_after_probe(q, snap);
#endif
#if RING_PROBE_WATCHES
	if (using_core_ring)
		ring_probe_settle(q, snap);
#endif

	/*
	 * A key the result does not hold goes from the read set: a later change to that row need not
	 * reach it. Changes still waiting may be about one, so it stays until they are applied.
	 */
	if (!using_core_ring && dctx != NULL && !delta_has_changes(d) && !kyber_delta_grouped(q->kept->delta) && o->touched != NIL)
	{
		/* Each key is looked up in the rows' index by key. */
		foreach(lc, o->touched)
		{
			const char *key = lfirst(lc);

			if (!kyber_delta_holds(&held, key) && kyber_decoder_drop_key(dctx, q->id, key))
				d->drop_gen++;
		}
	}

	initStringInfo(&body);
	appendStringInfo(&body, "{\"edits\":%s,", o->edits.data);
	txids_json(&body, named);
	/*
	 * Changes that left the result as it was write nothing: no state is new, and a client waiting on
	 * one of these commits learns of it by how far the worker has gotten.
	 */
	memset(&digest, 0, sizeof(digest));
	digest.nrows = r->nrows;
	digest.xor = r->xor;
	digest.first = r->first;
	digest.last = r->last;
	if (strcmp(o->edits.data, "[]") != 0)
	{
		SharedBody	one = NO_SHARED_BODY;

		foreach(lc, q->members)
		{
			Sub		   *s = lfirst(lc);
			KyberQueued queued = deliver(s, body.data, &digest, false, &one);

			if (queued == KYBER_QUEUED)
				note_commits(s, named);
			else if (queued == KYBER_TOO_BIG)
				refuse_too_big(s, body.len);
		}
		release_body(&one);
	}
	list_free(named);
	deltas++;
	if (!d->in_rounds)
	{
		d->in_rounds = true;
		d->checked = GetCurrentTimestamp();
		dlist_push_tail(&scrub_rounds, &d->rounds_node);
	}
	if (kyber_delta_check_seconds > 0 && !d->check_queued)
	{
		d->check_due = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), kyber_delta_check_seconds * (int64) 1000);
		d->check_queued = true;
		dlist_push_tail(&check_queue, &d->check_node);
	}
	/* Changes still waiting are a run's to answer once it leaves, the query still dirty for them. */
	if (shed)
	{
#if HAVE_KYBER_CORE
		/* What its probes read since its last run, and the rows its changes named, would go unheard off the path, which only a run's WatchLocks cover: one comes. */
		if (d->nring_probed > 0 || d->nring_noted > 0)
			mark_dirty(q);
#endif
		drop_seeds(r, true);
		q->seeds_over = true;
		delta_leave(q);
		budget_charge(q);
	}
}

static void delta_check_judge(LiveQuery *q, LiveResult *result, uint64 before);
static bool check_can_yield(LiveQuery *q);
static void check_gave_way(LiveQuery *q);
static void check_owe(DeltaQuery *d, TimestampTz since);

/* A row as a check compares it: its keyed hash, and on probation its digest too. */
typedef struct CheckedRow
{
	RowHash		row;
	uint64		digest;
} CheckedRow;

static int
checked_cmp(const void *a, const void *b)
{
	const CheckedRow *x = a;
	const CheckedRow *y = b;
	int			cmp = memcmp(&x->row, &y->row, sizeof(RowHash));

	return cmp ? cmp : (x->digest > y->digest) - (x->digest < y->digest);
}

/*
 * Puts rows in an order of their own, the same for any two equal multisets: by the top bits of their keyed hashes, which are as good as random, into about one row a bucket, then by checked_cmp within each. That is linear, five times quicker than qsort from 20,000 rows, which took about a fifth of a check's time, and a commit that comes while a check judges waits for it.
 */
static void
checked_sort(CheckedRow *x, int n)
{
	int			bits;
	int			nb;
	int		   *end;
	CheckedRow *sorted;
	int			lo;
	int			i;

	if (n < 256)
	{
		qsort(x, n, sizeof(CheckedRow), checked_cmp);
		return;
	}
	bits = Min(pg_leftmost_one_pos32((uint32) n) + 1, 24);
	nb = 1 << bits;
	end = palloc0(sizeof(int) * (nb + 1));
	sorted = palloc(sizeof(CheckedRow) * n);
	for (i = 0; i < n; i++)
		end[(x[i].row.a >> (64 - bits)) + 1]++;
	for (i = 0; i < nb; i++)
		end[i + 1] += end[i];
	/* Each bucket's next place, from its start: once every row is placed, end[b] is where bucket b ends. */
	for (i = 0; i < n; i++)
		sorted[end[x[i].row.a >> (64 - bits)]++] = x[i];
	lo = 0;
	for (int b = 0; b < nb; b++)
	{
		for (i = lo + 1; i < end[b]; i++)
		{
			CheckedRow	row = sorted[i];
			int			j = i;

			for (; j > lo && checked_cmp(&sorted[j - 1], &row) > 0; j--)
				sorted[j] = sorted[j - 1];
			sorted[j] = row;
		}
		lo = end[b];
	}
	memcpy(x, sorted, sizeof(CheckedRow) * n);
	pfree(sorted);
	pfree(end);
}

/*
 * Whether two results of n rows each are the same, by their rows' keyed hashes and, where both are given, their digests (a run that let its seeds go keeps none): in order, or for a statement with no ORDER BY as multisets, each row as often as it occurs, since a run of one can return the same rows in another order. The results are left as they are.
 */
static bool
same_rows(bool bag, int n, const RowHash *a, const RowHash *b, const uint64 *ad, const uint64 *bd)
{
	CheckedRow *x;
	CheckedRow *y;
	bool		same = true;
	int			i;

	if (ad == NULL || bd == NULL)
		ad = bd = NULL;
	if (memcmp(a, b, sizeof(RowHash) * n) == 0 && (ad == NULL || memcmp(ad, bd, sizeof(uint64) * n) == 0))
		return true;
	if (!bag)
		return false;
	x = palloc(sizeof(CheckedRow) * Max(n, 1));
	y = palloc(sizeof(CheckedRow) * Max(n, 1));
	for (i = 0; i < n; i++)
	{
		x[i].row = a[i];
		y[i].row = b[i];
		x[i].digest = ad ? ad[i] : 0;
		y[i].digest = bd ? bd[i] : 0;
	}
	checked_sort(x, n);
	checked_sort(y, n);
	for (i = 0; i < n && same; i++)
		same = checked_cmp(&x[i], &y[i]) == 0;
	pfree(x);
	pfree(y);
	return same;
}

/*
 * A delivered state on the delta path is a result worked out, not one Postgres returned, so every
 * so often a run says whether they agree. It is a run like any other and changes nothing: the read
 * set and the result stay as they are, and no client hears of it. Its snapshot can show a commit not
 * decoded yet, and then it rightly differs from what was built, so a difference says nothing until
 * decoding has passed the check's position: a commit that reached the query from before there is a
 * reason, and the check comes again; with none, the result built is not the result, which is a bug
 * or a change no commit reports (an enum's value renamed), and the query runs as the repair.
 */
static void
delta_check(LiveQuery *q, MemoryContext batch)
{
	StringInfoData readset;
	ErrorData  *error = NULL;
	LiveResult *result;
	uint64		before;
	bool		may_yield = check_can_yield(q);	/* as it starts: the pause below stands for the time it reads */

	AcceptInvalidationMessages();
	before = q->delta->check_from != 0 ? q->delta->check_from : invalidations;
#ifdef KYBER_FAULTS
	fault_pause(kyber_check_pause, "kyber.check_pause");
#endif
	initStringInfo(&readset);
	in_delta_check = true;
	check_stopped = false;
	check_cancelled = false;
	check_rows = 0;
	check_may_yield = may_yield;
	if (check_may_yield)
		check_look_arm();
	result = run_one(q, batch, &readset, &error);
	if (check_may_yield)
		check_look_disarm();
	check_may_yield = false;
	in_delta_check = false;
	/* A run the timeout cancelled after it ended is a check like any other. */
	/*
	 * A commit that came after its last look waits for nothing more, judging a large result taking milliseconds of its own; but a run that took in an invalidation of what it read is judged, which sends its query to a run (delta_check_judge). A run stopped can have stopped before its locks took in what came while it began, and has no result to say what it read: its next check judges from the count this one began with.
	 */
	if (check_stopped || (result == NULL && check_cancelled))
	{
		if (q->delta->check_from == 0)
			q->delta->check_from = before;
		check_gave_way(q);
		return;
	}
	if (may_yield && result != NULL && check_should_yield() && !run_invalidated(before, result->depends, result->depends_complete))
	{
		check_gave_way(q);
		return;
	}
	delta_check_judge(q, result, before);
}

/*
 * How long a check may wait for a pass with nothing else to do, and give way to commits, before it runs whole: what a run of its query may wait under kyber.rerun_max_share, and CHECK_YIELD_MIN_MS at least. Commits that come faster than it can read the query's rows put it off no longer than that, and it then takes no more of the worker than the query's share.
 */
static double
check_wait_ms(LiveQuery *q)
{
	int			share = query_share(q);
	double		wait_ms = share >= 100 ? 0 : q->last_ms * (100 - share) / share;

	return Max(wait_ms, CHECK_YIELD_MIN_MS);
}

/* Whether a check of q may give way to a commit now: a scrub's always, since it comes early; any other until it has waited its time. */
static bool
check_can_yield(LiveQuery *q)
{
	DeltaQuery *d = q->delta;

	return d->scrub_turn || !TimestampDifferenceExceeds(d->check_since, GetCurrentTimestamp(), (int) check_wait_ms(q));
}

/* A check is owed, due since `since`: it waits for a pass with nothing else to do, or for its time (owed_checks_take). The list is in the order of the times they came due, most often a new one's last. */
static void
check_owe(DeltaQuery *d, TimestampTz since)
{
	dlist_iter	iter;

	if (d->owed)
		return;
	d->owed = true;
	d->check_since = since;
	dlist_reverse_foreach(iter, &owed_checks)
	{
		DeltaQuery *o = dlist_container(DeltaQuery, owed_node, iter.cur);

		if (o->check_since <= since)
		{
			dlist_insert_after(iter.cur, &d->owed_node);
			return;
		}
	}
	dlist_push_head(&owed_checks, &d->owed_node);
}

/*
 * The checks owed whose time has come, or every one when the worker is idle: each check runs in its query's next turn, and its query is dirty for it. Only one that has waited its time cannot give way to a commit (check_can_yield).
 */
static bool
owed_checks_take(bool idle)
{
	dlist_mutable_iter iter;
	TimestampTz now;
	bool		took = false;

	if (dlist_is_empty(&owed_checks))
		return false;
	now = GetCurrentTimestamp();
	dlist_foreach_modify(iter, &owed_checks)
	{
		DeltaQuery *d = dlist_container(DeltaQuery, owed_node, iter.cur);
		LiveQuery  *q = d->query;

		if (d->check_waits)
			continue;
		/* None owed for less than the least any waits is due, nor any after it. */
		if (!idle && !TimestampDifferenceExceeds(d->check_since, now, CHECK_YIELD_MIN_MS))
			break;
		if (!idle && !TimestampDifferenceExceeds(d->check_since, now, (int) check_wait_ms(q)))
			continue;
		dlist_delete(&d->owed_node);
		d->owed = false;
		if (q->dead)
			continue;
		d->check = true;
		d->scrub_turn = false;
		mark_dirty(q);
		if (XLogRecPtrIsInvalid(q->pending))
			q->pending = decoded_lsn();
		took = true;
	}
	return took;
}

/* A check due in its time goes back on the queue in that place: the queue is in the order of the checks' times. */
static void
check_queue_insert(DeltaQuery *d)
{
	dlist_iter	iter;

	d->check_queued = true;
	dlist_foreach(iter, &check_queue)
	{
		DeltaQuery *o = dlist_container(DeltaQuery, check_node, iter.cur);

		if (o->check_due > d->check_due)
		{
			dlist_insert_before(iter.cur, &d->check_node);
			return;
		}
	}
	dlist_push_tail(&check_queue, &d->check_node);
}

/*
 * A check that gave way to a commit. A scrub's waits for the next free time, still first on the rounds, and a check in its time that it stood in for goes back on the queue. Any other is owed again, from when it first came due: if the commit reached its query, the change is applied first, and the check that follows reads the state after it.
 */
static void
check_gave_way(LiveQuery *q)
{
	DeltaQuery *d = q->delta;

	if (d->scrub_turn)
	{
		d->check = false;
		d->scrub_turn = false;
		if (d->scrub_had_check && !d->check_queued)
			check_queue_insert(d);
		d->scrub_had_check = false;
		return;
	}
	d->check = false;
	check_owe(d, d->check_since);
}

/*
 * A check due when its query took a change in this batch does not run after it: what the batch delivered would wait for it, and so would every position published after it. One that may still give way does, as to a commit; one that has waited its time is the query's next turn, a check's alone.
 */
static void
check_after_change(LiveQuery *q)
{
	if (check_can_yield(q))
	{
		check_gave_way(q);
		return;
	}
	mark_dirty(q);
	if (XLogRecPtrIsInvalid(q->pending))
		q->pending = decoded_lsn();
}

/* What a check's run says of the result held: the same, or a difference that waits until decoding has passed where the check ran. */
static void
delta_check_judge(LiveQuery *q, LiveResult *result, uint64 before)
{
	KeptResult *held = q->result;
	DeltaQuery *d = q->delta;
	bool		by_scrub = d->scrub_turn;
	bool		moved;

	d->check = false;
	d->check_from = 0;
	d->scrub_turn = false;
	d->scrub_had_check = false;
	/* A check that ran whole answers one owed: what it read is the state now. */
	if (d->owed)
	{
		dlist_delete(&d->owed_node);
		d->owed = false;
	}
	delta_checks++;
	d->checked = GetCurrentTimestamp();
	if (d->in_rounds)
	{
		dlist_delete(&d->rounds_node);
		dlist_push_tail(&scrub_rounds, &d->rounds_node);
	}
	/* It fails, or what it depended on moved under it (run_invalidated): the query's own run says what is true now. One an invalidation met is a run the invalidation cost, as a probe's is. */
	moved = result != NULL ? run_invalidated(before, result->depends, result->depends_complete) : invalidations != before;
	if (result == NULL || moved)
	{
		if (moved)
			delta_revalidations++;
		d->check_here = false;
		d->rerun = d->lost = true;
		mark_dirty(q);
		if (XLogRecPtrIsInvalid(q->pending))
			q->pending = decoded_lsn();
		return;
	}
	/* Rows are their keyed hashes here as in a run's diff, in the result's order: the result held has no text to compare. */
	if (held != NULL && same_columns(held, result) && held->nrows == result->nrows)
	{
		RowHash    *keyed = held->hashes;
		bool		same;

		if (held->index != NULL)
		{
			DeltaRows	v = rows_of(held);

			keyed = palloc(sizeof(RowHash) * Max(held->nrows, 1));
			kyber_delta_keyed_in_order(&v, keyed);
		}
		same = same_rows(held->keys != NULL && held->bag, held->nrows, keyed, result->hashes, NULL, NULL);
		if (keyed != held->hashes)
			pfree(keyed);
		if (same)
		{
			d->check_retries = 0;
			d->scrub_found = false;
			d->check_here = false;
			return;
		}
	}
	/* What found it is the check that began these differences, not one that came again to see whether a commit explains them. */
	if (d->check_retries == 0)
		d->scrub_found = by_scrub;
#if PG_VERSION_NUM >= 160000
	if (in_recovery)
		d->suspect_lsn = GetCurrentReplayRecPtr(NULL);
	else
#endif
	{
		d->suspect_lsn = kyber_insert_end();
		XLogFlush(d->suspect_lsn);
	}
	d->suspect_hit = false;
	if (!d->suspect)
	{
		MemoryContext old = MemoryContextSwitchTo(worker_cxt);

		d->suspect = true;
		suspects = lappend(suspects, q);
		MemoryContextSwitchTo(old);
	}
}

/* The checks whose time has come: each happens at the query's next turn, one that makes it now. */
static void
delta_checks_due(void)
{
	TimestampTz now;

	if (dlist_is_empty(&check_queue))
		return;
	now = GetCurrentTimestamp();
	while (!dlist_is_empty(&check_queue))
	{
		DeltaQuery *d = dlist_container(DeltaQuery, check_node, dlist_head_node(&check_queue));
		LiveQuery  *q = d->query;

		if (d->check_due > now)
			break;
		dlist_delete(&d->check_node);
		d->check_queued = false;
		if (q->dead)
			continue;
		check_owe(d, d->check_due);
	}
}

/*
 * Scrubbing: while the worker has nothing else to do, queries on the path are checked before their time, within kyber.delta_scrub_share of the worker's time, so a wrong state lasts milliseconds on a quiet server rather than a check period. Those that took a change since their last check go first, oldest first. When none waits, the scrub goes on round every query that has ever taken a change, the one checked longest ago first, each at most once a check period: a change no commit reported (a miss of the path's or the decoder's) leaves no change to queue a check by, and a query found right once can go wrong later. Each turn takes queries of one statement, those of its kept plan the turn finds, which then run as one family (run_batch), until their last runs add up to KYBER_SCRUB_SLICE_MS: a family cannot give way to a commit as a check alone does (delta_check), so a statement of many queries is checked over several turns. A query whose last run took a batch's time (KYBER_BATCH_MAX_MS) or more waits for its time.
 */
static double scrub_tokens_us = 0;
static TimestampTz scrub_last = 0;
static bool scrubbing = false;
static uint64 scrubs = 0;

/* A query the scrub may take now, whatever plan it is on. */
static bool
scrubbable(LiveQuery *q)
{
	return !q->dead && !q->dirty && !q->delta->suspect && q->last_ms < KYBER_BATCH_MAX_MS;
}

static void
scrub_take(LiveQuery *q)
{
	DeltaQuery *d = q->delta;

	d->scrub_had_check = d->check_queued;
	if (d->check_queued)
	{
		dlist_delete(&d->check_node);
		d->check_queued = false;
	}
	d->check = true;
	d->scrub_turn = true;
	d->check_since = GetCurrentTimestamp();
	mark_dirty(q);
	if (XLogRecPtrIsInvalid(q->pending))
		q->pending = decoded_lsn();
	scrubs++;
}

static bool
scrub_due(void)
{
	TimestampTz now;
	dlist_mutable_iter iter;
	KeptPlan   *k = NULL;
	int			n = 0;
	int			looked = 0;
	double		slice_ms = 0;

	if (kyber_delta_scrub_share <= 0 || kyber_delta_check_seconds <= 0 || (dlist_is_empty(&check_queue) && dlist_is_empty(&scrub_rounds)))
		return false;
	now = GetCurrentTimestamp();
	/* Time earns a share of itself, up to 50 ms of it; a scrub's batch spends what it cost. */
	if (scrub_last != 0)
		scrub_tokens_us = Min(scrub_tokens_us + (double) (now - scrub_last) * kyber_delta_scrub_share / 100.0, 50000.0);
	scrub_last = now;
	if (scrub_tokens_us <= 0)
		return false;
	dlist_foreach_modify(iter, &check_queue)
	{
		DeltaQuery *d = dlist_container(DeltaQuery, check_node, iter.cur);

		if (!scrubbable(d->query) || (k != NULL && d->query->kept != k))
			continue;
		k = d->query->kept;
		slice_ms += d->query->last_ms;
		scrub_take(d->query);
		if (++n == KYBER_FAMILY_MAX_QUERIES || k == NULL || slice_ms >= KYBER_SCRUB_SLICE_MS)
			break;
	}
	/*
	 * The rounds, checked longest ago first: a query checked within the period is not due, nor is any after it. One the scrub cannot take (slow, suspect, or about to take its own turn) has had its round, and goes to the back as if checked, so that queries it will not take never stand between the scrub and those it would.
	 */
	if (n == 0)
		dlist_foreach_modify(iter, &scrub_rounds)
		{
			DeltaQuery *d = dlist_container(DeltaQuery, rounds_node, iter.cur);

			if (d->checked > TimestampTzPlusMilliseconds(now, -(int64) kyber_delta_check_seconds * 1000) || ++looked > KYBER_SCRUB_LOOK)
				break;
			if (!scrubbable(d->query))
			{
				d->checked = now;
				dlist_delete(&d->rounds_node);
				dlist_push_tail(&scrub_rounds, &d->rounds_node);
				continue;
			}
			if (k != NULL && d->query->kept != k)
				continue;
			k = d->query->kept;
			slice_ms += d->query->last_ms;
			scrub_take(d->query);
			if (++n == KYBER_FAMILY_MAX_QUERIES || k == NULL || slice_ms >= KYBER_SCRUB_SLICE_MS)
				break;
		}
	scrubbing = n > 0;
	return scrubbing;
}

/*
 * The pass gap: each pass has a cost of its own (a transaction, a snapshot, the catch-up, each kept plan's revalidation) that the commits in it share. While commits come at two or more to kyber.pass_gap_ms, a pass that did something waits until that long after it began, so that those arriving meanwhile share the next; each waits at most that long more to be reflected. With fewer, there is nothing to gather, and nothing waits. The rate is of the transactions with changes decoded, as a count that decays over ten gaps, so that it follows the commits' arrival, not how often the worker passes.
 */
static double recent_commits = 0;
static uint64 commits_seen = 0;
static uint64 gap_waits = 0;
static TimestampTz commits_at = 0;

/*
 * At -1, kyber.pass_gap_ms's default, the worker chooses: AUTO_GAP_MS while its passes take a fifth of its core or more and some of them take in more than one commit, and none once they take less than AUTO_GAP_OFF or each takes in one. A gap halves the worker's CPU a write and adds about the gap to each commit's delay (docs/design.md, the pass gap), so it is worth taking only once that CPU is worth saving: below a fifth of a core a gap would only delay commits. The worker's share of its core reads the machine's speed and its queries' cost in one number, where a rate of commits reads neither. A gap halves that share, so one on stays on until the share is under AUTO_GAP_OFF, below half of AUTO_GAP_ON, and the gap does not change from pass to pass.
 *
 * A gap saves CPU only by gathering commits that arrive while it waits. A writer that waits for each commit to be reflected before it commits again keeps the worker as busy as one that does not, yet sends it one commit a pass, gap or no gap: there a gap gathers nothing and delays every commit. So the worker also follows the share of its passes that decoded commits that took in two or more (gathering), and waits only while that is AUTO_GAP_GATHERS or more. Without a gap, writers that do not wait for each other bring it there, as commits arrive while a pass runs: about one pass in six at 5,000 commits a second, though most passes still take in one. A gap's own gathering then keeps it near all of them. A writer that waits for each commit keeps it at none.
 */
#define AUTO_GAP_MS 5
#define AUTO_GAP_ON 0.20
#define AUTO_GAP_OFF 0.08
#define AUTO_GAP_GATHERS 0.05
static bool auto_gap_on = false;
static double gathering = 0;	/* the share of the passes that decoded commits that took in two or more, over about the last fifty */
static double cpu_share = 0;	/* the worker's share of its core, over about the last second */
static double cpu_seen_us = 0;
static TimestampTz cpu_at = 0;

/* The gap in force: kyber.pass_gap_ms, or at -1 what the worker chose. */
static int
gap_in_force(void)
{
	if (kyber_pass_gap_ms >= 0)
		return kyber_pass_gap_ms;
	return auto_gap_on ? AUTO_GAP_MS : 0;
}

static void
pass_gap(TimestampTz pass_started)
{
	uint64		commits = dctx ? kyber_decoder_commits(dctx) : ring_commits;
	TimestampTz now = GetCurrentTimestamp();
	int			gap_ms;
	double		window_us = 10000.0 * Max(kyber_pass_gap_ms < 0 ? AUTO_GAP_MS : kyber_pass_gap_ms, 1);
	TimestampTz until;

	recent_commits = recent_commits * (commits_at == 0 ? 0 : exp(-(double) (now - commits_at) / window_us)) + (double) (commits - commits_seen);
	if (commits > commits_seen)
		gathering = gathering * 0.98 + (commits - commits_seen >= 2 ? 0.02 : 0);
	commits_seen = commits;
	commits_at = now;
	if (kyber_pass_gap_ms < 0)
	{
		double		cpu = worker_cpu_us();

		/* A mean over about a second, weighted for the time since the last look, which an idle stretch makes long. */
		if (cpu_at != 0 && now > cpu_at)
		{
			double		kept = exp(-(double) (now - cpu_at) / 1e6);

			cpu_share = cpu_share * kept + (1 - kept) * Min((cpu - cpu_seen_us) / (double) (now - cpu_at), 1.0);
		}
		cpu_seen_us = cpu;
		cpu_at = now;
		auto_gap_on = cpu_share >= (auto_gap_on ? AUTO_GAP_OFF : AUTO_GAP_ON) && gathering >= AUTO_GAP_GATHERS;
	}
	gap_ms = gap_in_force();
	/* Commits to a gap: the recent count is about a window's worth, ten gaps. */
	if (gap_ms <= 0 || in_recovery || recent_commits / 10.0 < 2)
		return;
	until = TimestampTzPlusMilliseconds(pass_started, gap_ms);
	if (now < until)
		gap_waits++;
	while (now < until && !ConfigReloadPending && !ProcDiePending)
	{
		(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, Max((until - now + 999) / 1000, 1), PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);
		CHECK_FOR_INTERRUPTS();
		now = GetCurrentTimestamp();
	}
}

/*
 * Decoding got past the position of a check that differed: what the difference was is known now. With no commit to explain it, a wrong state was delivered, so the statement leaves the path as on a probation failure (statement_leaves_path), and the query runs, which repairs every client.
 */
static void
delta_settle_suspects(XLogRecPtr decoded)
{
	ListCell   *lc;
	List	   *wrong = NIL;
	MemoryContext old;

	foreach(lc, suspects)
	{
		LiveQuery  *q = lfirst(lc);
		DeltaQuery *d = q->delta;

		if (decoded < d->suspect_lsn)
			continue;
		suspects = foreach_delete_current(suspects, lc);
		d->suspect = false;
		if (q->dead)
			continue;
		if (d->suspect_hit)
		{
			/* Its own rows are busy. A check comes again soon, a few times, then in its time. */
			if (++d->check_retries <= 3)
			{
				d->check = true;
				d->scrub_turn = false;
				d->check_since = GetCurrentTimestamp();
				mark_dirty(q);
				if (XLogRecPtrIsInvalid(q->pending))
					q->pending = decoded;
			}
			else
				d->check_retries = 0;
			continue;
		}
		d->check_retries = 0;
		delta_mismatches++;
		ereport(WARNING,
				(errmsg("kyber: the result a live query's changes built is not the result a run of it returns; it is repaired by a run, and the statement stays on runs while the server is up"),
				 errdetail("Statement: %s", q->query),
				 errhint("Either a change no commit reports (an enum's value renamed) or a bug in kyber's delta path, which kyber.delta_path = off avoids.")));
		old = MemoryContextSwitchTo(worker_cxt);
		wrong = lappend(wrong, q);
		MemoryContextSwitchTo(old);
	}
	/* After the list is walked: a statement leaving the path takes its other queries off the list of suspects. */
	foreach(lc, wrong)
	{
		LiveQuery  *q = lfirst(lc);

		if (q->delta != NULL)
		{
			put_off_path(q, q->delta->scrub_found ? "scrub" : "check");
			statement_leaves_path(q);
		}
		mark_dirty(q);
		if (XLogRecPtrIsInvalid(q->pending))
			q->pending = decoded;
	}
	list_free(wrong);
}

/* Whether a query holds a map of any sublink table. */
static bool
corr_held(DeltaQuery *d)
{
	for (int s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		if (d->corr[s] != NULL)
			return true;
	return false;
}

/* Whether a change met a sublink table's row no map said, and a map of that table can be made after this run. */
static bool
corr_wanted(LiveQuery *q)
{
	DeltaQuery *d = q->delta;

	if (!d->want_corr || d->corr_full || kyber_delta_members <= 0 || q->kept == NULL || q->kept->delta == NULL)
		return false;
	for (int s = 0; s < kyber_delta_nsec(q->kept->delta); s++)
		if (d->corr[s] == NULL && d->corr_on[s] && !(d->eager_skip & (1 << (s + 1))) && kyber_delta_sec_mappable(q->kept->delta, s))
			return true;
	return false;
}

/*
 * Whether a query has a map it could hold, its members or a sublink table's, that no change has needed yet and that has not been weighed under its classification. Each is made right after the run, where it is cheap next to that run (eager_cheap): the first update or deletion that needs it then probes, where it would run and only then have the map made.
 */
static bool
eager_due(LiveQuery *q)
{
	DeltaQuery *d = q->delta;
	DeltaPlan  *p = q->kept ? q->kept->delta : NULL;

	if (p == NULL || kyber_delta_members <= 0 || (d->eager_plan == p && d->eager_gen == kyber_delta_gen(p)))
		return false;
#if HAVE_KYBER_CORE
	/* The ring holds every old row whole, and a sublink's changes there run: no map is read. */
	if (using_core_ring)
		return false;
#endif
	if (d->members == NULL && !d->want_members && !d->members_full && kyber_delta_remembers(p))
		return true;
	if (!d->want_corr && !d->corr_full)
		for (int s = 0; s < kyber_delta_nsec(p); s++)
			if (d->corr[s] == NULL && d->corr_on[s] && kyber_delta_sec_mappable(p, s))
				return true;
	return false;
}

/*
 * A map no change needs yet costs what it holds and the time to read it, which a query that never meets such a change spends for nothing. Measured at 1,000 to 100,000 rows for each kind (a group's, a window partition's, a sublink table's), that is about 0.5 µs and 85 bytes a row, from 0.4 to 3 times the run it follows, whatever the planner estimates for its statement. So one is made where it holds no more rows than kyber.delta_members, where the worker's memory stays under half its limit with it, and where reading it costs no more than 5 ms or the run it follows, whichever is more: a query that does meet such a change saves a run.
 */
#define EAGER_ROW_US 0.5
#define EAGER_ROW_BYTES 96
#define EAGER_FLOOR_US 5000.0

/* Whether a map no change needs yet is cheap enough to make now, after a run that cost `run_us` of the worker's time. */
static bool
eager_cheap(PlannedStmt *map, double run_us)
{
	double		rows = map->planTree->plan_rows;

	if (rows > kyber_delta_members)
		return false;
	if (budget_limit() > 0 && budget_used() + rows * EAGER_ROW_BYTES > budget_limit() / 2)
		return false;
	return rows * EAGER_ROW_US <= Max(EAGER_FLOOR_US, run_us);
}

/* A query's members are not its result's snapshot's: they go, and the statement that makes them follows this batch's run, where a change has needed them. So do its maps, with `corr`. */
static void
members_due(LiveQuery *q, bool members, bool corr)
{
	DeltaQuery *d = q->delta;

	if (members)
	{
		kyber_members_free(d->members);
		d->members = NULL;
	}
	if (corr)
		for (int s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		{
			kyber_members_free(d->corr[s]);
			d->corr[s] = NULL;
		}
	d->seed_due = (d->members == NULL && d->want_members && !d->members_full && kyber_delta_members > 0 && q->kept != NULL && kyber_delta_remembers(q->kept->delta)) || corr_wanted(q) || eager_due(q);
	d->seed_snapshot = snapshot_number;
}

/*
 * A run registered at `snap`: whether its query's members are that snapshot's too. They are where they followed every commit the run shows: no commit reached the query without a change held for it since they were made (lost), the changes the run answers for are all ones the snapshot shows, and the snapshot shows no commit decoding had not reached (batch_caught), since one it shows that comes later is dropped as answered. Else they are made again, by a statement that costs what the run did.
 */
static void
members_follow(LiveQuery *q, Snapshot snap)
{
	DeltaQuery *d = q->delta;
	bool		keep = d->members != NULL && !d->lost && snap != NULL && snap == batch_caught && q->kept != NULL && q->kept->delta == d->members_plan && kyber_delta_gen(q->kept->delta) == d->members_gen;
	ListCell   *lc;

	foreach(lc, d->answered)
	{
		KyberChange *c = lfirst(lc);

		if (keep && XidInMVCCSnapshot(c->xid, snap))
			keep = false;
		else if (keep && !kyber_members_change(d->members_plan, d->members, c))
		{
			keep = false;
			d->members_full = true;
		}
		kyber_change_release(c);
	}
	list_free(d->answered);
	d->answered = NIL;
	/* A sublink table's maps, the same way, by that table's changes, each while the run registered its table. */
	{
		bool		any = false;
		bool		keep_corr;
		int			s;

		for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
			any |= d->corr[s] != NULL;
		keep_corr = any && !d->lost && snap != NULL && snap == batch_caught && q->kept != NULL && q->kept->delta == d->corr_plan && kyber_delta_gen(q->kept->delta) == d->corr_gen;
		for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
		{
			if (d->corr[s] != NULL && !d->corr_on[s])
				keep_corr = false;
			foreach(lc, d->corr_answered[s])
			{
				KyberChange *c = lfirst(lc);

				if (keep_corr && XidInMVCCSnapshot(c->xid, snap))
					keep_corr = false;
				else if (keep_corr && d->corr[s] != NULL && !kyber_corr_change(d->corr_plan, s, d->corr[s], c))
				{
					keep_corr = false;
					d->corr_full = true;
				}
				kyber_change_release(c);
			}
			list_free(d->corr_answered[s]);
			d->corr_answered[s] = NIL;
		}
		members_due(q, !keep, !keep_corr);
	}
}

/* Registers what a run found about the path: a query on it from here on takes changes. */
static void
delta_register(LiveQuery *q, LiveResult *result, Snapshot snap)
{
	bool		on = result->keys != NULL;
	bool		sec_on[KYBER_DELTA_MAX_SEC] = {false};

	if (on && !using_core_ring)
	{
		const AttrNumber *keyatts;
		const Oid  *keytypes;
		const Oid  *driving;
		int			nkeys = kyber_delta_key(q->kept->delta, &keyatts, &keytypes);
		int			ndriving = kyber_delta_driving(q->kept->delta, &driving);
		int			nsec = kyber_delta_nsec(q->kept->delta);
		int			s;

		/* A group's key is not a row's: the read set keeps its rows' keys as its run wrote them. */
		on = kyber_decoder_delta(dctx, q->id, driving, ndriving, kyber_delta_grouped(q->kept->delta) ? -1 : nkeys, keyatts, keytypes);
		if (on)
		{
			for (s = 0; s < nsec; s++)
			{
				const AttrNumber *satts;
				const Oid  *stypes;
				const Oid  *srels;
				int			snkeys = kyber_delta_sec_key(q->kept->delta, s, &satts, &stypes);
				int			nsrels = kyber_delta_sec_rels(q->kept->delta, s, &srels);

				sec_on[s] = kyber_decoder_delta_sec(dctx, q->id, s, srels, nsrels, snkeys, satts, stypes);
			}
		}
	}
	if (!on)
	{
		result->keys = NULL;
		delta_leave(q);
		return;
	}
	if (q->delta == NULL)
	{
		q->delta = MemoryContextAllocZero(delta_cxt, sizeof(DeltaQuery));
		q->delta->query = q;
		dlist_init(&q->delta->ring_keys);
		dlist_init(&q->delta->ring_rels);
		on_path++;
	}
	/* The aggregates kept for its groups were moved to some batch's snapshot, and the result is this run's now. */
#ifdef KYBER_PROBATION
	if (!q->delta->keep_groups)
#endif
	{
		/* Unless a turn moved them to this very snapshot and left its rows to this run, the merge having failed: they are this run's then, as a probation's are. */
		if (q->delta->moved_at != 0 && q->delta->moved_at == snapshot_number && snap != NULL && snap == batch_caught && !q->delta->lost)
			kyber_groups_commit(q->delta->groups);
		else
			kyber_groups_reset(q->delta->groups);
		q->delta->whole_due = false;
	}
	q->delta->moved_at = 0;
	memcpy(q->delta->corr_on, sec_on, sizeof(sec_on));
	/* Its members are this run's snapshot's where they followed every commit it shows, and are made again before the batch ends (run_batch) where not. */
	members_follow(q, snap);
	q->delta->lost = false;
	/* What this run's registration reported (report_recent): commits it does not show, decoded before its read set was there, so the worker holds no change of them and only a run answers them. on_hit says so of a query on the path, and a query's first run registers before it has a place here: left unsaid, its next turn applied a later commit's change alone and named these as applied with it. */
	if (q->txids != NIL)
		q->delta->rerun = q->delta->lost = true;
	q->delta->nothers = 0;
	q->delta->extended = 0;
	delta_add_other(q->delta, result->others);
	q->delta->drop_gen = 0;
}


static RunTurn
take_turn(LiveQuery *q)
{
	RunTurn		turn;

	q->last_batch = batch_number;
	if (q->delta)
	{
		List	   *answered = NIL;
		List	   *corr_answered[KYBER_DELTA_MAX_SEC] = {NIL};
		int			s;

		/* A run that never registered left the changes it was to answer: its members did not follow them. */
		if (q->delta->answered != NIL)
			q->delta->lost = true;
		for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
			if (q->delta->corr_answered[s] != NIL)
				q->delta->lost = true;
		/* The changes this run answers for are what its members follow, if it registers where they can (delta_register). */
		if (q->delta->members != NULL && !q->delta->lost)
		{
			answered = q->delta->changes;
			q->delta->changes = NIL;
		}
		for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
			if (q->delta->corr[s] != NULL && !q->delta->lost)
			{
				corr_answered[s] = q->delta->sec_changes[s];
				q->delta->sec_changes[s] = NIL;
			}
		delta_forget(q);
		q->delta->answered = answered;
		for (s = 0; s < KYBER_DELTA_MAX_SEC; s++)
			q->delta->corr_answered[s] = corr_answered[s];
		q->delta->check = false;
		q->delta->check_from = 0;
		q->delta->rerun = false;
		q->delta->outcome = NULL;
		q->delta->weighed = false;
	}
	clear_dirty(q);
	q->held = false;
	turn.pending = q->pending;
	q->pending = InvalidXLogRecPtr;
	turn.txids = q->txids;
	q->txids = NIL;
	turn.dirty_since = q->dirty_since;
	q->owes_sweep = false;
	return turn;
}

static bool
query_shows(void *arg, TransactionId xid)
{
	return snapshot_shows((LiveQuery *) arg, xid);
}

/*
 * What a query's run ended in, in a batch's transaction that reads as `snap`: on a failure its subscribers get the reason; else what it read is registered, and each of its subscriptions gets the whole result if it has none yet, else the edits, or only the commits it saw when nothing changed. `elapsed_us` is what the run itself took, `charged_us` that less the time the machine kept the worker from the CPU (undelayed_us), and `cpu_us` the CPU it used.
 */
static void
finish_run(LiveQuery *q, RunTurn turn, LiveResult *result, ErrorData *error, StringInfo readset, TimestampTz run_started, double elapsed_us, double charged_us, double cpu_us, Snapshot snap, bool *wrote)
{
	StringInfoData whole;
	StringInfoData edits;
	bool		columns;
	bool		changed = false;
	MemoryContext old;
	List	   *txids = turn.txids;
	List	   *shown = NIL;
	ListCell   *mc;
	SharedBody	one_whole;
	SharedBody	one_edit;
	bool		grew;
	bool		take_cost;
	double		own_started = worker_cpu_us();
	bool		was_on = q->delta != NULL;
	int			had = -1;		/* the rows it held, when the run answered commits with the same columns */
	int			gone = 0;		/* of them, those whose content the run no longer returns */

	/*
	 * It met a lock (a migration waits for one, and the table's queries queue behind it). That is no failure, and no rerun: the query stays dirty, with its commits, and its subscribers see nothing until it runs. Its turn let go of the changes it held for the path, which this run was to answer, and those commits may have reached what no probe applies (a table it reads beside its driving table): a run is still what they need, though a change to its driving table comes first.
	 */
	if (result == NULL && met_lock_timeout(error, run_started))
	{
		q->txids = txids;
		q->pending = turn.pending;
		if (q->delta)
			q->delta->rerun = true;
		mark_dirty(q);
		q->dirty_since = turn.dirty_since;
		defer_rerun(q, Min(LOCK_RETRY_MS << Min(q->lock_waits, 10), LOCK_RETRY_MAX_MS));
		q->lock_waits++;
		q->lock_deferred = true;
		lock_wary_until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), LOCK_WARY_MS);
		return;
	}
	/* A run in parallel took its workers' time as well as the worker's. */
	charge_rerun(q, elapsed_us / 1000.0 * (1 + (result ? result->workers : 0)), charged_us / 1000.0 * (1 + (result ? result->workers : 0)));
	q->lock_waits = 0;
	q->drops = 0;
	reruns++;
	if (result != NULL && result->workers > 0)
		parallel_runs++;
	if (result == NULL && error && is_recovery_conflict(error))
	{
		/* The server took back what the run read: nothing is wrong with the query, and it runs again, as a run, for the commits it was to answer. */
		leave_if_slot_wanted();
		conflicts++;
		q->pending = turn.pending;
		q->txids = txids;
		if (q->delta)
			q->delta->rerun = true;
		mark_dirty(q);
		q->dirty_since = turn.dirty_since;
		return;
	}
	if (result != NULL && result->bytes >= kyber_delivery_limit())
	{
		error = palloc0(sizeof(ErrorData));
		error->sqlerrcode = ERRCODE_PROGRAM_LIMIT_EXCEEDED;
		error->message = psprintf("the live query's result has %zu bytes of rows, more than kyber's shared memory has room for (kyber.delivery_memory is %d MB)", result->bytes, kyber_delivery_memory);
		result = NULL;
	}
	if (result == NULL)
	{
		/* The run was read-only: a write it tried is the query's, refused as the observer refuses one. */
		if (error && error->sqlerrcode == ERRCODE_READ_ONLY_SQL_TRANSACTION)
			fail_query(q, psprintf("A live query cannot write: %s", error->message ? error->message : "it tried to"), error->sqlerrcode);
		else
			fail_query(q, error && error->message ? error->message : "the query failed", error ? error->sqlerrcode : ERRCODE_INTERNAL_ERROR);
		*wrote = true;
		list_free(txids);
		return;
	}
	/* The snapshot it ran in, then what it read: commits that snapshot does not show reach it. */
	q->xmin = full_xid(snap->xmin);
	q->xmax = full_xid(snap->xmax);
	old = MemoryContextSwitchTo(q->cxt);
	if (q->xip)
		pfree(q->xip);
	/* A standby's snapshot keeps every xid in progress among its subtransactions'. */
	q->nxip = snap->takenDuringRecovery ? snap->subxcnt : snap->xcnt;
	q->xip = palloc(sizeof(TransactionId) * Max(q->nxip, 1));
	if (q->nxip > 0)		/* a snapshot with none has no array to copy from */
		memcpy(q->xip, snap->takenDuringRecovery ? snap->subxip : snap->xip, sizeof(TransactionId) * q->nxip);
	MemoryContextSwitchTo(old);
	/*
	 * The commits it names are the ones this run shows; one it does not show yet is reported
	 * again by kyber_decoder_set, and named by the run that shows it. Its snapshot usually shows
	 * every one, and then the list it was given is the list it names.
	 */
	foreach(mc, txids)
		if (!snapshot_shows(q, (TransactionId) lfirst_int(mc)))
			break;
	if (mc != NULL)
	{
		foreach(mc, txids)
		{
			TransactionId tx = (TransactionId) lfirst_int(mc);

			if (snapshot_shows(q, tx))
				shown = xids_append(shown, tx);
			else if (using_core_ring && !q->dead)
				on_hit(q->id, tx, !XLogRecPtrIsInvalid(turn.pending) ? turn.pending : decoded_lsn(), false);
		}
		list_free(txids);
		txids = shown;
	}
	if (!using_core_ring && dctx != NULL)
		kyber_decoder_set(dctx, q->id, readset->data, readset->len);
#if HAVE_KYBER_CORE
	if (using_core_ring && !q->dead)
	{
		if (q->nxip > 0 || q->watch_after_xid > q->xmax)
		{
			bool		need_rerun = false;
			uint64		after = q->watch_after_xid;
			SettleHit	hit = {q, !XLogRecPtrIsInvalid(turn.pending) ? turn.pending : (XLogRecPtr) 1, false};
			XLogRecPtr	recheck_lsn = hit.lsn;
			bool		need_settle = kyber_settle_unshown(q->xip, q->nxip, q->xmax, after, q->ring_complete_xid, settle_hit, &hit, &need_rerun);

			if (need_rerun)
			{
				if (XLogRecPtrIsInvalid(q->pending) || recheck_lsn < q->pending)
					q->pending = recheck_lsn;
				mark_dirty(q);
			}
			if (need_settle || hit.owed)
				add_settle(q, after);
			else
				clear_settle(q);
		}
		else
		{
			clear_settle(q);
		}
	}
#endif
	note_coarse(q, result->coarse);
	if (using_core_ring)
	{
		MemoryContext was = MemoryContextSwitchTo(q->cxt);

		list_free(q->depends);
		q->depends = list_copy(result->depends);
		q->depends_complete = result->depends_complete;
		q->depends_held = result->depends_held;
		q->calls_bodies = result->calls_bodies;
		MemoryContextSwitchTo(was);
	}

	/*
	 * Its read set is counted now, its hashes before they are kept: a query that grew past the budget is the one told, the others untouched, and what it held goes with it. One whose result and read set did not grow runs on, even if the setting was lowered under it. The seeds it holds are left out, since it lets them go if it must (below).
	 */
	budget_charge(q);
	grew = budget_grew(q, result->nrows, readset->len);
	if (grew && budget_limit() > 0)
	{
		Size		hashes = sizeof(RowHash) * result->nrows;
		Size		had = q->result ? sizeof(RowHash) * q->result->nrows : 0;
		Size		seeds = q->result && q->result->seed_cxt ? MemoryContextMemAllocated(q->result->seed_cxt, true) : 0;

		if (budget_used() - seeds + (hashes > had ? hashes - had : 0) > budget_limit())
		{
			if (wait_for_successor(q, &turn, txids))
			{
				list_free(txids);
				return;
			}
			fail_query(q, psprintf("the live query would take kyber's worker past kyber.max_worker_memory (%zu kB, %zu kB in use): raise the setting, close other live queries, or read fewer rows", budget_limit() / 1024, budget_used() / 1024), ERRCODE_CONFIGURATION_LIMIT_EXCEEDED);
			*wrote = true;
			list_free(txids);
			return;
		}
	}
	delta_register(q, result, snap);
	/* A run that planned costs more than the next will, which errs toward probing; a probe that planned is not taken at all (probe_prepare), since its error would send the statement to runs. What a run costs is all it costs, its read set, diff and delivery with its execution, as a probe's is its merge and edits with its probes: taken once it is delivered. */
	take_cost = q->delta && (!result->cold || q->delta->run_cost == 0);

	columns = q->result == NULL || !same_columns(q->result, result);
	/* The diff and the order a multiset keeps read the last state's rows by place. */
	kept_in_order(q->result);
	/* A multiset's run takes the order of the state before it. */
	if (!columns && q->kept && q->kept->delta && kyber_delta_nsort(q->kept->delta) == 0)
		keep_order(q->result, result, kyber_delta_nsec(q->kept->delta));
	initStringInfo(&whole);
	initStringInfo(&edits);
	if (!columns)
	{
		StringInfoData list;

		initStringInfo(&list);
		gone = edits_json(&list, q->result, result);
		if (txids != NIL)
			had = q->result->nrows;
		changed = strcmp(list.data, "[]") != 0;
		appendStringInfo(&edits, "{\"edits\":%s,", list.data);
		txids_json(&edits, txids);
	}
	/*
	 * Kept before anything goes out, now that the edits are made from the last: one on the delta path keeps its seeds even when nothing changed, and one that left it lets them go. The seeds, a key and sort values a row, are counted as they are kept. They serve only the path, which a run answers without, so a query they take past the budget lets them go and leaves the path, holding its hashes alone, which the budget has room for: it runs from then on, as a query off the path does.
	 */
#if HAVE_KYBER_CORE
	/*
	 * On the commit ring the path also takes an entry in the ring's index of keys for each row (ring_delta_reindex),
	 * several times what its seeds take: where the budget has no room for them they are not made, and the query leaves
	 * the path as it does when its seeds pass the budget (below).
	 */
	if (using_core_ring && grew && result->keys && q->delta != NULL && budget_limit() > 0 &&
		budget_used() - Min(ring_key_bytes(q), budget_used()) + (Size) result->nrows * RING_KEY_BYTES > budget_limit())
	{
		result->keys = NULL;
		q->seeds_over = true;
		delta_leave(q);
		budget_charge(q);
	}
#endif
	if (columns || changed || result->keys || (q->result && q->result->seed_cxt))
	{
		keep_result(q, result);
		budget_charge(q);
		/* The rows read past the window are the first a query past the budget lets go of: they only spare it runs, and its runs read no further than the window from then on. */
		if (q->result->reserve_cxt != NULL && budget_limit() > 0 && budget_used() > budget_limit())
		{
			drop_reserve(q->result);
			q->reserve_over = true;
			budget_charge(q);
		}
		if (grew && result->keys && budget_limit() > 0 && budget_used() > budget_limit())
		{
			drop_seeds(q->result, true);
			result->keys = NULL;
			q->seeds_over = true;
			delta_leave(q);
			budget_charge(q);
		}
	}
	/* The commits decoded while a helper ran it, whose rows were kept for this. Before anything goes out, as report_recent's are. */
	if (!using_core_ring && dctx != NULL)
		kyber_decoder_replay(dctx, q->id, query_shows, q);
	one_whole = (SharedBody) NO_SHARED_BODY;
	one_edit = (SharedBody) NO_SHARED_BODY;
	foreach(mc, q->members)
	{
		Sub		   *s = lfirst(mc);
		KyberQueued queued = KYBER_QUEUED;
		Size		len = 0;

		if (columns || s->fresh)
		{
			if (whole.len == 0)
				result_json(&whole, result, txids);
			len = whole.len;
			queued = deliver(s, whole.data, result, s->fresh, &one_whole);
			if (queued == KYBER_QUEUED)
			{
				s->fresh = false;
				note_commits(s, txids);
			}
			else if (queued == KYBER_NO_ROOM)
				q->need = whole.len;
			*wrote = true;
		}
		/* Unchanged, it names the commits it saw all the same, so that a client waiting on one knows. */
		else if (changed || txids != NIL)
		{
			len = edits.len;
			queued = deliver(s, edits.data, result, false, &one_edit);
			if (queued == KYBER_QUEUED)
				note_commits(s, txids);
			*wrote = true;
		}
		if (queued == KYBER_TOO_BIG)
			refuse_too_big(s, len);
	}
	release_body(&one_whole);
	release_body(&one_edit);
	list_free(txids);
	if (take_cost && q->delta)
	{
		q->delta->run_cost = cpu_us + (worker_cpu_us() - own_started);
#ifdef KYBER_FAULTS
		{
			static int	measured = 0;

			if (kyber_run_cost_faults > 0 && ++measured == kyber_run_cost_faults)
				q->delta->run_cost += 1000000.0;
		}
#endif
		q->delta->run_cold = result->cold;
		if (q->delta->run_least <= 0 || q->delta->run_cost < q->delta->run_least)
		{
			q->delta->run_least = q->delta->run_cost;
			q->delta->run_least_cold = result->cold;
		}
	}
	/* What the commits it answered did to the rows it held: a statement whose commits keep changing whole results rests off the path, and comes back once they do not. */
	if (had >= 0 && q->kept && q->kept->resting)
		weigh_rest(q, had, gone);
	else if (had >= 0 && was_on && q->delta)
		weigh_whole_turn(q, had, gone);
	warn_if_slow(q, elapsed_us / 1000.0);
	/* A first result that found no room: the query waits, and when there is room runs again. */
	if (has_fresh(q))
	{
		q->held = true;
		mark_dirty(q);
	}
	else
		q->need = 0;
}

/* The wait for a helper to take a snapshot up took the latch, which a commit may have set. */
static bool handed_latch = false;
static bool handed = false;

#if PG_VERSION_NUM >= 160000
/* How many batches in a row on a standby an expensive run waited for one whose snapshot it can be handed over at. */
#define HANDOVER_WAITS 4
static int	handover_waits = 0;
#endif
static bool check_turn(LiveQuery *q);
static bool run_moves(LiveQuery *q);
static bool offload(LiveQuery *q, Snapshot snap);
static void forget_kept_plans(bool targeted);

/* Runs one query on its own, in its turn. `snap` is the batch's, which a standby's run replaces. Its result, in `run`, is NULL for a run that failed. */
static void note_slow_statement(LiveQuery *q);

static LiveResult *
run_alone(LiveQuery *q, MemoryContext run, Snapshot *snap, bool *wrote)
{
	StringInfoData readset;
	ErrorData  *error = NULL;
	LiveResult *result;
	RunTurn		turn = take_turn(q);
	TimestampTz run_started;
	instr_time	run_time;
	instr_time	run_ended;
	double		cpu_started = worker_cpu_us();
	double		delay_started;

	initStringInfo(&readset);
	run_started = GetCurrentTimestamp();
	SetCurrentStatementStartTimestamp();
	pgstat_report_activity(STATE_RUNNING, q->query);
	delay_started = run_delay_us();
	INSTR_TIME_SET_CURRENT(run_time);
	run_cap_ms = run_moves(q) ? kyber_rerun_helper_ms : 0;
	result = run_one(q, run, &readset, &error);
	*snap = batch_snapshot;
	if (result == NULL && run_was_cut(error))
	{
		/* Its turn goes back to it, and the run to a helper, which starts it over. */
		run_cap_ms = 0;
		q->txids = turn.txids;
		q->pending = turn.pending;
		if (q->delta)
			q->delta->rerun = q->delta->lost = true;
		mark_dirty(q);
		q->dirty_since = turn.dirty_since;
		q->last_ms = kyber_rerun_helper_ms;
		note_slow_statement(q);
		if (offload(q, *snap))
		{
			handed |= q->job > 0;
			return NULL;
		}
		turn = take_turn(q);
		error = NULL;
		resetStringInfo(&readset);
		INSTR_TIME_SET_CURRENT(run_time);
		result = run_one(q, run, &readset, &error);
		*snap = batch_snapshot;
	}
	run_cap_ms = 0;
#ifdef KYBER_FAULTS
	/* A machine short of cores, as a test makes one: the worker stops, and the time counts as run delay. */
	if (kyber_preempt_pause > 0)
	{
		instr_time	paused;
		instr_time	resumed;

		INSTR_TIME_SET_CURRENT(paused);
		fault_pause(kyber_preempt_pause, "kyber.preempt_pause");
		INSTR_TIME_SET_CURRENT(resumed);
		INSTR_TIME_SUBTRACT(resumed, paused);
		preempt_paused_us += INSTR_TIME_GET_MICROSEC(resumed);
	}
#endif
	INSTR_TIME_SET_CURRENT(run_ended);
	INSTR_TIME_SUBTRACT(run_ended, run_time);
	if (result != NULL)
		parallel_us += INSTR_TIME_GET_MICROSEC(run_ended) * result->workers;
	finish_run(q, turn, result, error, &readset, run_started, INSTR_TIME_GET_MICROSEC(run_ended), undelayed_us(INSTR_TIME_GET_MICROSEC(run_ended), delay_started), worker_cpu_us() - cpu_started, *snap, wrote);
	return result;
}

/* ---------------------------------------------------------------------------------------------
 * Expensive runs, in processes of their own
 */

/* How many statements a helper is remembered to have run. */
#define HELPER_RECALLS 16

/* A run handed to a helper: the query, the snapshot it runs at, and the invalidations counted as it was handed over. */
typedef struct HelperJob
{
	int64		query;			/* 0 for none */
	SnapshotData snap;
	uint64		seen;
	uint64		keep_from;		/* the commits decoded since are kept with their rows until it is done (kyber_decoder_keep) */
	BackgroundWorkerHandle *handle;
	bool		taken;			/* the helper has taken up the snapshot */
	bool		check;			/* a check: the query goes on taking changes while it runs */
	uint64		recent[HELPER_RECALLS];	/* the last statements the helper ran, whose plans it keeps (statement_hash): a run of one goes to it first */
	int			nrecent;
} HelperJob;

static HelperJob jobs[KYBER_HELPERS_MAX];
static int	jobs_out = 0;
static int	checks_out = 0;		/* those of them that are checks */
/* KyberDb's of the same names */
static uint64 helper_runs = 0;
static uint64 helper_drops = 0;
static uint64 helper_checks = 0;
static bool helper_awaited = false;	/* a run or a check waits for a helper to be free */

/* How long the worker runs a query itself after a helper ended before it was done with it. */
#define RUNS_HERE_MS 60000
/* How many results of a helper's in a row may go unused before the worker makes the query's next run itself. */
#define HELPER_DROPS 2
/* How long the worker waits for a helper to take up the snapshot it handed over, which is its transaction's: a helper too late for it says so. */
#define HANDOVER_MS 100

typedef struct HelperRequest
{
	int64		query;
	PGPROC	   *source;			/* whose transaction holds the snapshot's xmin until the helper's does */
	uint64		row_key[2];
	uint64		caches;			/* how often the worker has emptied its caches: a helper that has not since does too, its functions' own plans with them */
	TimestampTz lock_wary_until;
	Oid			role;
	int			max_rows;
	int			max_bytes;
	int			rerun_timeout;
	int			rerun_share;
	int			nparams;
	int			nsettings;
	bool		wide;
	bool		seeds;			/* its rows are to be seeded for the delta path */
	bool		check;			/* a check: its result is held against the rows the worker held as it asked, and only whether they agree comes back */
	bool		bag;			/* those rows are a multiset */
	int			nrows;			/* how many, and their prints (rows_print, columns_print) */
	RowHash		rows;
	uint64		columns;
	int			edge_wait;
	int			edge_ties;
	int			short_by;		/* how far past a full window it reads; 0 for not at all */
	int			snap_len;
	int			len;			/* what follows: the snapshot, the key, the statement, the parameters, the settings */
} HelperRequest;

typedef struct HelperReply
{
	bool		ok;
	bool		met_lock;
	bool		conflict;		/* a standby's replay took back what it read, or its transaction began again: there is no result at the snapshot it was handed */
	int			sqlerrcode;
	int			ncols;
	int			nrows;
	uint64		xor;
	uint64		first;
	uint64		last;
	Size		bytes;
	bool		cold;
	bool		wide;
	bool		has_coarse;
	bool		depends_complete;
	bool		depends_held;
	bool		calls_bodies;
	bool		same;			/* a check's answer */
	bool		seeded;			/* its rows' seeds follow, for a classification of this print */
	uint64		print;
	uint32		marks;
	int			nsort;
	int			nsec;
	int			ahead;			/* the rows read past the window, whose keys and sort values follow the rows' */
	RowHash		others;
	int			driving_scans;
	int			edge_wait;
	int			edge_ties;
	int			workers;
	int			ndepends;
	int			nwatches;
	int			readset_len;
	double		elapsed_us;
	double		charged_us;
	double		cpu_us;
	Size		len;
} HelperReply;

static void
put_text(StringInfo s, const char *v)
{
	int32		len = v ? (int32) strlen(v) : -1;

	appendBinaryStringInfo(s, (char *) &len, sizeof(len));
	if (v)
		appendBinaryStringInfo(s, v, len + 1);
}

static char *
get_text(char **p)
{
	int32		len;
	char	   *v = NULL;

	memcpy(&len, *p, sizeof(len));
	*p += sizeof(len);
	if (len >= 0)
	{
		v = *p;
		*p += len + 1;
	}
	return v;
}

static int
helpers_allowed(void)
{
	return Min(kyber_rerun_helpers, KYBER_HELPERS_MAX);
}

/* Whether decoding has caught up with the batch's snapshot, which a run handed over is to read at. */
static bool
handover_ready(void)
{
#if PG_VERSION_NUM >= 160000
	if (in_recovery)
		return caught_up_snapshot == snapshot_number;
#endif
	return batch_caught_up;
}

/* Whether a run of q can be a helper's: at a snapshot decoding has caught up with, and not one whose maps are to be made beside it, at its snapshot (members_due). */
static bool
run_moves(LiveQuery *q)
{
	DeltaQuery *d = q->delta;

	if (helpers_allowed() == 0 || using_core_ring || !handover_ready() || q->job != 0 || check_turn(q))
		return false;
	if (q->drops >= HELPER_DROPS || (q->runs_here != 0 && GetCurrentTimestamp() < q->runs_here))
		return false;
	return d == NULL || (d->members == NULL && !d->want_members && !corr_held(d) && !d->want_corr);
}

/* The statements whose runs were cut for a helper, by a hash of what shares a kept plan: a query on one that has not run yet, and has no kept plan to say what a run takes, goes straight to a helper. */
#define SLOW_STATEMENTS 1024
static HTAB *slow_statements = NULL;

static void
note_slow_statement(LiveQuery *q)
{
	uint64		hash = statement_hash(q);

	if (slow_statements != NULL && hash_get_num_entries(slow_statements) >= SLOW_STATEMENTS)
	{
		hash_destroy(slow_statements);
		slow_statements = NULL;
	}
	if (slow_statements == NULL)
	{
		HASHCTL		ctl;

		ctl.keysize = sizeof(uint64);
		ctl.entrysize = sizeof(uint64);
		ctl.hcxt = worker_cxt;
		slow_statements = hash_create("kyber slow statements", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	}
	(void) hash_search(slow_statements, &hash, HASH_ENTER, NULL);
}

static bool
slow_statement(LiveQuery *q)
{
	uint64		hash;

	if (slow_statements == NULL)
		return false;
	hash = statement_hash(q);
	return hash_search(slow_statements, &hash, HASH_FIND, NULL) != NULL;
}

/* Whether a query's turn goes to a helper: a run, and an expensive one, by its last or its statement's. */
static bool
offload_takes(LiveQuery *q)
{
	double		ms;

	if (!run_moves(q) || delta_usable(q))
		return false;
	if (q->last_ms == 0 && q->kept == NULL)
		adopt_kept(q);
	ms = q->last_ms > 0 ? q->last_ms : q->kept ? q->kept->run_ms : 0;
	if (ms == 0 && slow_statement(q))
		return true;
	return ms >= kyber_rerun_helper_ms;
}

static bool
launch_helper(int i)
{
	KyberHelper *h = &my_db->helpers[i];
	BackgroundWorker w;
	int			slot = my_db - shared->dbs;

	memset(&w, 0, sizeof(w));
	snprintf(w.bgw_name, BGW_MAXLEN, "kyber helper for database %u", MyDatabaseId);
	snprintf(w.bgw_type, BGW_MAXLEN, "kyber helper");
	w.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION;
#ifdef BGWORKER_INTERRUPTIBLE
	/* As its worker: a command that needs the database to itself ends it, even at work, since the worker can make its run. */
	w.bgw_flags |= BGWORKER_INTERRUPTIBLE;
#endif
	w.bgw_start_time = BgWorkerStart_ConsistentState;
	w.bgw_restart_time = BGW_NEVER_RESTART;
	snprintf(w.bgw_library_name, BGW_MAXLEN, "kyber");
	snprintf(w.bgw_function_name, BGW_MAXLEN, "kyber_helper_main");
	w.bgw_main_arg = ObjectIdGetDatum(MyDatabaseId);
	w.bgw_notify_pid = MyProcPid;
	memcpy(w.bgw_extra, &slot, sizeof(int));
	memcpy(w.bgw_extra + sizeof(int), &i, sizeof(int));
	/* What the last worker of this database asked of one that ended with it. */
	if (DsaPointerIsValid(h->request))
		kyber_delivery_free_fixed(h->request);
	h->request = InvalidDsaPointer;
	jobs[i].nrecent = 0;
	pg_atomic_write_u32(&h->state, HELPER_STARTING);
	{
		MemoryContext old = MemoryContextSwitchTo(worker_cxt);
		bool		ok = RegisterDynamicBackgroundWorker(&w, &jobs[i].handle);

		MemoryContextSwitchTo(old);
		if (!ok)
			pg_atomic_write_u32(&h->state, HELPER_NONE);
		return ok;
	}
}

/* murmurhash64, which Postgres has from 17. */
static inline uint64
mix64(uint64 h)
{
	h ^= h >> 33;
	h *= UINT64CONST(0xff51afd7ed558ccd);
	h ^= h >> 33;
	h *= UINT64CONST(0xc4ceb9fe1a85ec53);
	h ^= h >> 33;
	return h;
}

/* One print of the rows of a result, the same for two results only where they are the same: in order, or for a statement with no ORDER BY as multisets. */
static RowHash
rows_print(bool bag, int n, const RowHash *rows)
{
	RowHash		print = {0, 0};
	int			i;

	for (i = 0; i < n; i++)
	{
		if (!bag)
		{
			print.a = hash_combine64(print.a, mix64(print.b ^ rows[i].a));
			print.b = hash_combine64(print.b, rows[i].b);
		}
		else
		{
			print.a += rows[i].a;
			print.b += mix64(rows[i].a ^ rows[i].b);
		}
	}
	return print;
}

static uint64
columns_print(int n, char **names, const Oid *types)
{
	uint64		print = n;
	int			i;

	for (i = 0; i < n; i++)
		print = hash_combine64(hash_combine64(print, types[i]), hash_bytes_extended((unsigned char *) names[i], strlen(names[i]), 0));
	return print;
}

static bool
helper_recalls(const HelperJob *j, uint64 statement)
{
	int			i;

	for (i = 0; i < Min(j->nrecent, HELPER_RECALLS); i++)
		if (j->recent[i] == statement)
			return true;
	return false;
}

/* A helper with nothing to do, one that has run the query's statement before another, or -1: then `coming` says whether one is busy or starting, which the query can wait for. */
static int
helper_idle(LiveQuery *q, bool *coming)
{
	int			allowed = helpers_allowed();
	uint64		statement = statement_hash(q);
	int			none = -1;
	int			idle = -1;
	int			i;

	*coming = false;
	for (i = 0; i < allowed; i++)
	{
		uint32		state = pg_atomic_read_u32(&my_db->helpers[i].state);

		if (state == HELPER_IDLE)
		{
			if (helper_recalls(&jobs[i], statement))
				return i;
			idle = idle < 0 ? i : idle;
		}
		else if (state == HELPER_NONE && jobs[i].query == 0)
			none = none < 0 ? i : none;
		else
			*coming = true;
	}
	if (idle >= 0)
		return idle;
	if (none >= 0 && launch_helper(none))
		*coming = true;
	return -1;
}

/* Hands helper `at` a run of a query, or a check of it. */
static bool
hand_over(int at, LiveQuery *q, Snapshot snap, bool check)
{
	StringInfoData body;
	HelperRequest req;
	dsa_pointer p;
	char	   *to;
	Size		snap_len;
	HelperJob  *j;
	KyberHelper *h;
	int			i;

	j = &jobs[at];
	h = &my_db->helpers[at];
	snap_len = EstimateSnapshotSpace(snap);
	initStringInfo(&body);
	enlargeStringInfo(&body, snap_len);
	SerializeSnapshot(snap, body.data);
	body.len = snap_len;
	{
		int32		len = q->keylen;

		appendBinaryStringInfo(&body, (char *) &len, sizeof(len));
		appendBinaryStringInfo(&body, q->key, len);
	}
	put_text(&body, q->query);
	for (i = 0; i < q->nparams; i++)
		put_text(&body, q->params[i]);
	for (i = 0; i < q->nsettings; i++)
		put_text(&body, q->settings[i]);
	memset(&req, 0, sizeof(req));
	req.query = q->id;
	req.source = MyProc;
	memcpy(req.row_key, row_key, sizeof(row_key));
	req.caches = caches_emptied;
	req.lock_wary_until = lock_wary_until;
	req.role = q->role;
	req.max_rows = q->max_rows;
	req.max_bytes = q->max_bytes;
	req.rerun_timeout = q->rerun_timeout;
	req.rerun_share = q->rerun_share;
	req.nparams = q->nparams;
	req.nsettings = q->nsettings;
	req.wide = q->wide;
	req.seeds = !check && kyber_delta_path && !off_the_path(q) && !q->seeds_over && !(q->kept && q->kept->resting);
	if (check)
	{
		KeptResult *held = q->result;
		RowHash    *rows = held->hashes;

		if (held->index != NULL)
		{
			DeltaRows	v = rows_of(held);

			rows = palloc(sizeof(RowHash) * Max(held->nrows, 1));
			kyber_delta_keyed_in_order(&v, rows);
		}
		req.check = true;
		req.bag = held->keys != NULL && held->bag;
		req.nrows = held->nrows;
		req.rows = rows_print(req.bag, held->nrows, rows);
		req.columns = columns_print(held->ncols, held->colnames, held->coltypes);
		if (rows != held->hashes)
			pfree(rows);
	}
	req.edge_wait = q->edge_wait;
	req.edge_ties = q->edge_ties;
	req.short_by = q->reserve_over ? 0 : q->short_by;
	req.snap_len = snap_len;
	req.len = body.len;
	p = kyber_delivery_allocate_fixed(sizeof(req) + body.len);
	if (!DsaPointerIsValid(p))
		return false;
	to = kyber_delivery_address(p);
	memcpy(to, &req, sizeof(req));
	memcpy(to + sizeof(req), body.data, body.len);
	pfree(body.data);
	h->request = p;
	h->reply = DSM_HANDLE_INVALID;
	{
		uint32		idle = HELPER_IDLE;

		if (!pg_atomic_compare_exchange_u32(&h->state, &idle, HELPER_ASKED))
		{
			kyber_delivery_free_fixed(p);
			return false;
		}
	}
	SetLatch(h->latch);
	j->query = q->id;
	if (!helper_recalls(j, statement_hash(q)))
		j->recent[j->nrecent++ % HELPER_RECALLS] = statement_hash(q);
	j->seen = invalidations;
	j->keep_from = check ? PG_UINT64_MAX : kyber_decoder_keep(dctx);
	j->taken = false;
	j->check = check;
	{
		MemoryContext old = MemoryContextSwitchTo(worker_cxt);

		memcpy(&j->snap, snap, sizeof(SnapshotData));
		j->snap.xip = palloc(sizeof(TransactionId) * Max(snap->xcnt, 1));
		if (snap->xcnt > 0)
			memcpy(j->snap.xip, snap->xip, sizeof(TransactionId) * snap->xcnt);
		j->snap.subxip = palloc(sizeof(TransactionId) * Max(snap->subxcnt, 1));
		if (snap->subxcnt > 0)
			memcpy(j->snap.subxip, snap->subxip, sizeof(TransactionId) * snap->subxcnt);
		MemoryContextSwitchTo(old);
	}
	jobs_out++;
	return true;
}

/* Hands a query's run to a helper, or has it wait for one. False when none can be had: the worker runs it. */
static bool
offload(LiveQuery *q, Snapshot snap)
{
	bool		coming;
	int			at = helper_idle(q, &coming);

	if (at < 0)
	{
		if (coming)
			q->job = -1;
		helper_awaited |= coming;
		return coming;
	}
	if (!hand_over(at, q, snap, false))
		return false;
	q->job = at + 1;
	q->job_swept = false;
	/* What reaches it from here is the run's to answer, or is matched against what it read once it is done. */
	if (q->delta)
	{
		delta_forget(q);
		q->delta->rerun = q->delta->lost = true;
		q->delta->outcome = NULL;
	}
	return true;
}

/*
 * Hands an expensive check to a helper, in its query's turn for it: the query takes changes as ever while it runs, since what is checked is the state held now, by its print. Half the helpers at most check at a time, so that runs, which clients wait for, find one. False when none can be had, or where the worker is to say itself.
 */
static bool
offload_check(LiveQuery *q, Snapshot snap)
{
	DeltaQuery *d = q->delta;
	bool		coming;
	int			at;

	if (helpers_allowed() == 0 || using_core_ring || !handover_ready() || d->check_here || d->check_job != 0 || q->result == NULL || q->last_ms < kyber_rerun_helper_ms)
		return false;
	coming = checks_out >= (helpers_allowed() + 1) / 2;
	at = coming ? -1 : helper_idle(q, &coming);
	if (at >= 0)
	{
		if (!hand_over(at, q, snap, true))
			return false;
		d->check_job = at + 1;
		checks_out++;
	}
	else if (!coming)
		return false;
	d->check = false;
	d->check_from = 0;
	d->scrub_turn = false;
	d->scrub_had_check = false;
	if (at < 0)
	{
		check_owe(d, d->check_since);
		d->check_waits = true;
		helper_awaited = true;
	}
	return true;
}

static LiveResult *read_reply(HelperReply *r, char *p, DeltaPlan *plan, StringInfo readset, ErrorData **error);

/* What a helper's check says: the same, or the worker checks again itself, whole, against the state held then, which tells a commit the state had not taken from a wrong state (delta_check_judge). */
static void
offload_judge(LiveQuery *q, HelperJob *j, HelperReply *r, char *p)
{
	DeltaQuery *d = q->delta;
	List	   *depends = NIL;
	ErrorData  *error;
	StringInfoData readset;
	LiveResult *result = NULL;

	if (r != NULL)
	{
		initStringInfo(&readset);
		result = read_reply(r, p, NULL, &readset, &error);
		AcceptInvalidationMessages();
		if (result != NULL)
		{
			depends = result->depends;
			helper_checks++;
		}
	}
	if (result == NULL || !r->same || run_invalidated(j->seen, depends, r->depends_complete))
	{
		d->check_here = true;
		d->check = true;
		d->check_since = 0;
		mark_dirty(q);
		if (XLogRecPtrIsInvalid(q->pending))
			q->pending = decoded_lsn();
		return;
	}
	delta_checks++;
	d->checked = GetCurrentTimestamp();
	d->check_retries = 0;
	d->scrub_found = false;
	if (d->in_rounds)
	{
		dlist_delete(&d->rounds_node);
		dlist_push_tail(&scrub_rounds, &d->rounds_node);
	}
}

/* Waits for the helpers handed a run in this batch to take up its snapshot, which this transaction holds until then. */
static void
offload_handed(void)
{
	int			i;

	for (i = 0; i < KYBER_HELPERS_MAX; i++)
	{
		HelperJob  *j = &jobs[i];
		int			spins = 0;
		TimestampTz since = 0;

		if (j->query == 0 || j->taken)
			continue;
		while (pg_atomic_read_u32(&my_db->helpers[i].state) == HELPER_ASKED)
		{
			if (spins++ < 2000)
			{
				SPIN_DELAY();
				continue;
			}
			if (since == 0)
				since = GetCurrentTimestamp();
			else if (TimestampDifferenceExceeds(since, GetCurrentTimestamp(), HANDOVER_MS))
				break;
			(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 1, PG_WAIT_EXTENSION);
			ResetLatch(MyLatch);
			handed_latch = true;
			/* A standby's conflict waits for the batch's end, which takes it (batch_end). */
			if (!in_recovery)
				CHECK_FOR_INTERRUPTS();
		}
		j->taken = true;
	}
}

/* The query goes, or leaves the delta path, while a helper checks it. */
static void
offload_check_cancel(LiveQuery *q)
{
	int			at = q->delta->check_job;

	if (at > 0)
	{
		pid_t		pid = my_db->helpers[at - 1].pid;

		if (pid != 0 && pg_atomic_read_u32(&my_db->helpers[at - 1].state) == HELPER_RUNNING)
			kill(pid, SIGINT);
	}
	q->delta->check_job = 0;
}

/* The query goes while a helper runs it: the run is stopped, and its reply is let go (offload_collect). */
static void
offload_cancel(LiveQuery *q)
{
	if (q->job > 0)
	{
		pid_t		pid = my_db->helpers[q->job - 1].pid;

		if (pid != 0 && pg_atomic_read_u32(&my_db->helpers[q->job - 1].state) == HELPER_RUNNING)
			kill(pid, SIGINT);
	}
	q->job = 0;
}

/* What a helper's reply says of a run, its rows read where they are. */
static LiveResult *
read_reply(HelperReply *r, char *p, DeltaPlan *plan, StringInfo readset, ErrorData **error)
{
	LiveResult *l;
	int			i;

	for (i = 0; i < r->nwatches; i++)
	{
		uint64		key;
		bool		found;

		memcpy(&key, p, sizeof(key));
		p += sizeof(key);
		(void) hash_search(catalog_watches, &key, HASH_ENTER, &found);
	}
	if (!r->ok)
	{
		*error = palloc0(sizeof(ErrorData));
		(*error)->sqlerrcode = r->sqlerrcode;
		(*error)->message = get_text(&p);
		return NULL;
	}
	l = palloc0(sizeof(LiveResult));
	l->ncols = r->ncols;
	l->nrows = r->nrows;
	l->xor = r->xor;
	l->first = r->first;
	l->last = r->last;
	l->bytes = r->bytes;
	l->cold = r->cold;
	l->workers = r->workers;
	l->depends_complete = r->depends_complete;
	l->depends_held = r->depends_held;
	l->calls_bodies = r->calls_bodies;
	/* Chunks of their own, which keep_order puts in another order where they are. */
	l->hashes = palloc(sizeof(RowHash) * Max(r->nrows, 1));
	memcpy(l->hashes, p, sizeof(RowHash) * r->nrows);
	p += sizeof(RowHash) * r->nrows;
	l->digests = palloc(sizeof(uint64) * Max(r->nrows, 1));
	memcpy(l->digests, p, sizeof(uint64) * r->nrows);
	p += sizeof(uint64) * r->nrows;
	l->coltypes = palloc(sizeof(Oid) * Max(r->ncols, 1));
	memcpy(l->coltypes, p, sizeof(Oid) * r->ncols);
	p += sizeof(Oid) * r->ncols;
	for (i = 0; i < r->ndepends; i++)
	{
		Oid			rel;

		memcpy(&rel, p, sizeof(Oid));
		p += sizeof(Oid);
		l->depends = lappend_oid(l->depends, rel);
	}
	appendBinaryStringInfo(readset, p, r->readset_len);
	p += r->readset_len;
	l->colnames = palloc(sizeof(char *) * Max(r->ncols, 1));
	for (i = 0; i < r->ncols; i++)
		l->colnames[i] = get_text(&p);
	l->coarse = r->has_coarse ? get_text(&p) : NULL;
	l->rows = palloc(sizeof(char *) * Max(r->nrows, 1));
	for (i = 0; i < r->nrows; i++)
		l->rows[i] = get_text(&p);
	l->others = r->others;
	l->driving_scans = r->driving_scans;
	if (r->seeded && plan != NULL && kyber_delta_fingerprint(plan) == r->print && kyber_delta_nsort(plan) == r->nsort && kyber_delta_nsec(plan) == r->nsec)
	{
		int			c;

		kyber_delta_add_marks(plan, r->marks);
		l->ahead = r->ahead;
		l->keys = palloc(sizeof(char *) * Max(r->nrows + r->ahead, 1));
		l->sort = palloc(sizeof(Datum) * ((r->nrows + r->ahead) * r->nsort + 1));
		l->sortnull = palloc(sizeof(bool) * ((r->nrows + r->ahead) * r->nsort + 1));
		if (r->nsec > 0)
			l->sec_keys = palloc(sizeof(char *) * (r->nrows * r->nsec + 1));
		for (i = 0; i < r->nrows + r->ahead; i++)
		{
			l->keys[i] = get_text(&p);
			for (c = 0; c < r->nsort; c++)
			{
				int			at = i * r->nsort + c;
				int32		len;
				int16		typlen;
				bool		byval;

				kyber_delta_sort_layout(plan, c, &typlen, &byval);
				memcpy(&len, p, sizeof(len));
				p += sizeof(len);
				l->sortnull[at] = len < 0;
				l->sort[at] = (Datum) 0;
				if (len < 0)
					continue;
				if (byval)
					memcpy(&l->sort[at], p, sizeof(Datum));
				else
				{
					char	   *v = palloc(len);

					memcpy(v, p, len);
					l->sort[at] = PointerGetDatum(v);
				}
				p += len;
			}
			for (c = 0; c < r->nsec && i < r->nrows; c++)
				l->sec_keys[i * r->nsec + c] = get_text(&p);
		}
		if (kyber_delta_probeable(plan))
			l->delta_gen = kyber_delta_gen(plan);
		else
			l->keys = NULL;
	}
	return l;
}

/* Whether the worker holds a classification of the query's kept plan as it is now, or knows that it has none. */
static bool
classified_here(LiveQuery *q)
{
	KeptPlan   *k = q->kept;

	if (k == NULL || k->plan == NULL)
		return false;
	return k->delta != NULL ? kyber_delta_current(k->delta, k->plan) : refusal_holds(k, k->plan);
}

/* Parses, plans and classifies a query as its run would have (run_attempt), with no run: a helper's was the run. An error leaves the query without a plan here, and its rows without seeds. */
static void
plan_here(LiveQuery *q, MemoryContext batch)
{
	MemoryContext old = CurrentMemoryContext;
	ResourceOwner owner = CurrentResourceOwner;
	bool		was_read_only = XactReadOnly;
	int			level = 0;

	XactReadOnly = true;
	/* As run_attempt: a standby has no subtransaction to take it. */
	if (in_recovery)
		level = NewGUCNestLevel();
	else
	{
		BeginInternalSubTransaction(NULL);
		MemoryContextSwitchTo(old);
	}
	PG_TRY();
	{
		Oid			save_user;
		int			save_sec;
		KeptPlan   *k;
		uint64		seen;

		enter_role(q, &save_user, &save_sec);
		apply_settings(q);
		arm_rerun_limits(q);
		AcceptInvalidationMessages();
		seen = invalidations;
		if (q->kept == NULL)
			adopt_kept(q);
		if (q->kept == NULL)
		{
			VarParams	vp = {NULL, 0};
			SPIPrepareOptions opts;
			SPIPlanPtr	plan;

			memset(&opts, 0, sizeof(opts));
			opts.parserSetup = varparams_setup;
			opts.parserSetupArg = &vp;
			opts.parseMode = RAW_PARSE_DEFAULT;
			vp.types = MemoryContextAllocZero(batch, sizeof(Oid));
			plan = SPI_prepare_extended(q->query, &opts);
			if (plan == NULL || vp.n != q->nparams)
				elog(ERROR, "kyber: could not prepare the query: %s", SPI_result_code_string(SPI_result));
			refuse_but_one_select(plan);
			keep_types(q, vp.n, vp.types, plan);
			keep_relations(q->kept, plan);
			q->kept->verified = invalidations;
			q->kept->plan_mode = plan_cache_mode;
			note_calls(q->kept, plan);
			SPI_freeplan(plan);
		}
		k = q->kept;
		if (!kept_verified(k))
			verify_kept_types(q, batch, seen);
		prepare_kept_plan(q);
		if (kyber_delta_path && !off_the_path(q) && !k->resting)
		{
			CachedPlan *c = SPI_plan_get_cached_plan(k->plan);

			if ((k->delta == NULL || !kyber_delta_tie(k->delta, k->plan)) && !refusal_holds(k, k->plan))
			{
				DeltaPlan  *fresh = classify_plan(k->plan, worker_cxt);

				if (fresh == NULL)
					note_refused(k, k->plan, seen);
				if (fresh && k->delta && kyber_delta_same(k->delta, fresh))
					kyber_delta_succeed(fresh, k->delta);
				else if (k->delta)
					delta_revalidations++;
				if (k->delta)
					free_delta_plan(k->delta);
				k->delta = fresh;
				if (fresh)
				{
					count_delta_plan(fresh);
					k->refused = 0;
				}
			}
			if (c != NULL)
				ReleaseCachedPlan(c, CurrentResourceOwner);
		}
		disarm_rerun_limits();
		leave_role();
		SetUserIdAndSecContext(save_user, save_sec);
		if (in_recovery)
			AtEOXact_GUC(false, level);
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(old);
		reset_session_state(q);
	}
	PG_CATCH();
	{
		hold_cancel();
		MemoryContextSwitchTo(old);
		FlushErrorState();
		disarm_rerun_limits();
		leave_role();
		if (in_recovery)
		{
			AbortCurrentTransaction();
			batch_begin(batch);
		}
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(old);
		reset_session_state(q);
	}
	PG_END_TRY();
	XactReadOnly = was_read_only;
}

/* Takes in what the helpers have done: each result is registered and delivered as its query's turn. */
static bool
offload_collect(void)
{
	MemoryContext outer = CurrentMemoryContext;
	MemoryContext batch = NULL;
	bool		wrote = false;
	bool		any = false;
	bool		freed = false;
	int			i;

	for (i = 0; i < KYBER_HELPERS_MAX; i++)
	{
		HelperJob  *j = &jobs[i];
		KyberHelper *h = &my_db->helpers[i];
		uint32		state = pg_atomic_read_u32(&h->state);
		pid_t		pid;

		if (state == HELPER_STARTING && j->handle != NULL && GetBackgroundWorkerPid(j->handle, &pid) == BGWH_STOPPED)
		{
			pg_atomic_write_u32(&h->state, HELPER_NONE);
			state = HELPER_NONE;
		}
		if (j->handle != NULL && state != HELPER_STARTING)
		{
			/* It came up, or never will: whoever waits asks again. */
			pfree(j->handle);
			j->handle = NULL;
			freed = true;
		}
		if (j->query != 0 && (state == HELPER_DONE || state == HELPER_NONE))
			any = true;
	}
	/* One no job of this worker's holds, a helper of the last worker's that has ended among them, is free for whoever waits; with none allowed any more, the worker runs what waited. */
	if (helper_awaited)
	{
		freed |= helpers_allowed() == 0;
		for (i = 0; i < helpers_allowed() && !freed; i++)
			if (jobs[i].query == 0)
			{
				uint32		state = pg_atomic_read_u32(&my_db->helpers[i].state);

				freed = state == HELPER_IDLE || state == HELPER_NONE;
			}
	}
	if (any)
	{
		MemoryContext run;

		batch = AllocSetContextCreate(worker_cxt, "kyber batch", ALLOCSET_DEFAULT_SIZES);
		batch_begin(batch);
		batch_number++;
		run = AllocSetContextCreate(batch, "kyber run", ALLOCSET_DEFAULT_SIZES);
		full_channel = 0;
		owe_room(batch);
		for (i = 0; i < KYBER_HELPERS_MAX; i++)
		{
			HelperJob  *j = &jobs[i];
			KyberHelper *h = &my_db->helpers[i];
			uint32		state = pg_atomic_read_u32(&h->state);
			LiveQuery  *q;
			dsm_segment *seg;
			char	   *p;

			if (j->query == 0 || (state != HELPER_DONE && state != HELPER_NONE))
				continue;
			pg_read_barrier();
			q = get_query(j->query);
			MemoryContextReset(run);
			MemoryContextSwitchTo(run);
			/* A helper that ended, or found no memory for its reply, has none. */
			seg = state == HELPER_DONE && h->reply != DSM_HANDLE_INVALID ? dsm_attach(h->reply) : NULL;
			p = seg != NULL ? dsm_segment_address(seg) : NULL;
			/* On a standby an error ends the batch's transaction, and begins another. */
			if (seg != NULL)
				dsm_pin_mapping(seg);
			/* The run ended its process (rerun_overran): the next refuses it, as a worker does the query that ended the last. */
			if (state == HELPER_NONE && h->overran != 0)
			{
				refused_key = h->overran;
				h->overran = 0;
			}
			if (j->check)
			{
				if (q != NULL && !q->dead && q->delta != NULL && q->delta->check_job == i + 1)
				{
					HelperReply r;

					q->delta->check_job = 0;
					if (p != NULL)
						memcpy(&r, p, sizeof(r));
					offload_judge(q, j, p ? &r : NULL, p ? p + MAXALIGN(sizeof(r)) : NULL);
				}
				checks_out--;
				q = NULL;
			}
			if (q != NULL)
				q->job = 0;
			if (q != NULL && p == NULL)
				q->runs_here = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), RUNS_HERE_MS);
			else if (q != NULL && !q->dead)
			{
				HelperReply r;
				StringInfoData readset;
				ErrorData  *error = NULL;
				LiveResult *result;

				memcpy(&r, p, sizeof(r));
				if (r.conflict)
				{
					/* Nothing is wrong with the query: still dirty, it is handed over again. */
					conflicts++;
					helper_drops++;
					q->drops++;
					q->job_swept = false;
					goto collected;
				}
				initStringInfo(&readset);
				/* The plan and its classification are this process's own: the first run of a statement makes them here, with no run. */
				if (r.ok && (q->kept == NULL || q->kept->plan == NULL || !kept_verified(q->kept) || ((r.seeded || (q->kept->delta == NULL && kyber_delta_path && !off_the_path(q) && !q->seeds_over && !q->kept->resting)) && !classified_here(q))))
					plan_here(q, run);
				result = read_reply(&r, p + MAXALIGN(sizeof(r)), q->kept ? q->kept->delta : NULL, &readset, &error);
				q->edge_wait = r.edge_wait;
				q->edge_ties = r.edge_ties;
				AcceptInvalidationMessages();
				/* What it read may have moved under it, which only a run made after that tells. Tables altered more often than it takes to run would have every result of a helper's go unused: the worker's own run, whose locks hold the next change back until it is registered, ends that. */
				if (result != NULL && run_invalidated(j->seen, result->depends, result->depends_complete))
				{
					helper_drops++;
					q->drops++;
				}
				/* The room its first result had as it was handed over may be another's since: it waits for its turn at it, and runs again. One no room would hold is refused below. */
				else if (result != NULL && has_fresh(q) && result->bytes < kyber_delivery_limit() && (q->need = result->bytes, !can_run(q)))
				{
					q->held = true;
					helper_drops++;
				}
				else if (q->recheck && !recheck_subscribers(q))
				{
					q->recheck = false;
					q->dead = true;
					wrote = true;
				}
				else
				{
					RunTurn		turn;

					q->recheck = false;
					q->wide = r.wide;
					turn = take_turn(q);
					helper_met_lock = r.met_lock;
					finish_run(q, turn, result, error, &readset, GetCurrentTimestamp() - (TimestampTz) r.elapsed_us, r.elapsed_us, r.charged_us, r.cpu_us, &j->snap, &wrote);
					helper_met_lock = false;
					helper_runs++;
					if (r.ok && r.elapsed_us < kyber_rerun_helper_ms * 1000.0 && slow_statements != NULL)
					{
						uint64		hash = statement_hash(q);

						(void) hash_search(slow_statements, &hash, HASH_REMOVE, NULL);
					}
					/* The maps a run's query may hold are made at its snapshot, which has gone: a change that needs one has its next run made here. */
					if (q->delta && q->delta->seed_due)
					{
						q->delta->seed_due = false;
						q->delta->eager_plan = q->kept->delta;
						q->delta->eager_gen = kyber_delta_gen(q->kept->delta);
					}
					if (q->job_swept && !q->dead)
						mark_dirty(q);
				}
				q->job_swept = false;
			}
	collected:
			if (DsaPointerIsValid(h->request))
				kyber_delivery_free_fixed(h->request);
			if (seg != NULL)
				dsm_detach(seg);
			h->request = InvalidDsaPointer;
			pfree(j->snap.xip);
			pfree(j->snap.subxip);
			j->query = 0;
			jobs_out--;
			freed = true;
			{
				uint64		from = PG_UINT64_MAX;
				int			o;

				for (o = 0; o < KYBER_HELPERS_MAX; o++)
					if (jobs[o].query != 0)
						from = Min(from, jobs[o].keep_from);
				kyber_decoder_let_go(dctx, from, from == PG_UINT64_MAX);
			}
			if (state == HELPER_DONE)
			{
				uint32		done = HELPER_DONE;

				/* It lets go of its reply. */
				if (pg_atomic_compare_exchange_u32(&h->state, &done, HELPER_IDLE) && h->latch != NULL)
					SetLatch(h->latch);
			}
			if (q != NULL && q->dead)
				drop_query(q);
		}
		room_owed = NIL;
		wake_clients();
		batch_end(batch);
		pgstat_report_activity(STATE_IDLE, NULL);
		MemoryContextSwitchTo(outer);
		MemoryContextDelete(batch);
		if (wrote)
			wake_clients();
	}
	if (freed)
	{
		dlist_iter	iter;

		helper_awaited = false;
		dlist_foreach(iter, &dirty_queue)
		{
			LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);

			if (q->job < 0)
				q->job = 0;
		}
		dlist_foreach(iter, &owed_checks)
			dlist_container(DeltaQuery, owed_node, iter.cur)->check_waits = false;
	}
	return any || freed;
}

static void
helper_exit(int code, Datum arg)
{
	KyberHelper *h = (KyberHelper *) DatumGetPointer(arg);
	Latch	   *boss = my_db->latch;

	h->pid = 0;
	h->overran = overran_key;
	if (overran_key != 0)
		ereport(LOG,
				(errmsg("kyber's helper ended because a live query took no notice of kyber.rerun_timeout or took a replication slot"),
				 errdetail("The query's live queries end, and one that asks again is refused.")));
	pg_write_barrier();
	pg_atomic_write_u32(&h->state, HELPER_NONE);
	if (boss)
		SetLatch(boss);
}

/* The segment a helper's last reply is in, until the worker has read it. */
static dsm_segment *reply_seg = NULL;

static void
reply_let_go(void)
{
	if (reply_seg != NULL)
		dsm_detach(reply_seg);
	reply_seg = NULL;
}

/* A reply goes in a segment of its own: a result may be larger than what the delivery area has free, whose room is its clients'. With no shared memory to be had for it, there is no reply, and the worker makes the run itself. */
static void
reply_send(KyberHelper *h, HelperReply *r, const char *body, int len)
{
	MemoryContext old = CurrentMemoryContext;

	h->reply = DSM_HANDLE_INVALID;
	PG_TRY();
	{
		char	   *to;

		reply_seg = dsm_create(MAXALIGN(sizeof(HelperReply)) + len, DSM_CREATE_NULL_IF_MAXSEGMENTS);
		if (reply_seg != NULL)
		{
			dsm_pin_mapping(reply_seg);
			to = dsm_segment_address(reply_seg);
			memcpy(to, r, sizeof(HelperReply));
			if (len > 0)
				memcpy(to + MAXALIGN(sizeof(HelperReply)), body, len);
			h->reply = dsm_segment_handle(reply_seg);
		}
	}
	PG_CATCH();
	{
		MemoryContextSwitchTo(old);
		EmitErrorReport();
		FlushErrorState();
	}
	PG_END_TRY();
}

/* The worker reads the reply as its next turn. */
static void
helper_reply(KyberHelper *h, HelperReply *r, const char *body, int len)
{
	Latch	   *boss;

	reply_send(h, r, body, len);
	pg_write_barrier();
	pg_atomic_write_u32(&h->state, HELPER_DONE);
	boss = my_db->latch;
	if (boss)
		SetLatch(boss);
}

/* One run, as the worker's own (run_alone): the same statement, role, settings and limits, at the worker's snapshot, in a transaction that rolls nothing it wrote forward, since it is read-only. */
static void
helper_run(KyberHelper *h)
{
	MemoryContext cxt = AllocSetContextCreate(worker_cxt, "kyber batch", ALLOCSET_DEFAULT_SIZES);
	MemoryContext old = MemoryContextSwitchTo(cxt);
	HelperRequest req;
	char	   *from = kyber_delivery_address(h->request);
	char	   *body;
	char	   *p;
	LiveQuery  *q = palloc0(sizeof(LiveQuery));
	Snapshot	snap;
	StringInfoData readset;
	StringInfoData out;
	StringInfoData rows;
	ErrorData  *error = NULL;
	LiveResult *result;
	HelperReply r;
	TimestampTz started;
	instr_time	run_time;
	instr_time	run_ended;
	double		cpu_started;
	double		delay_started;
	HASH_SEQ_STATUS seq;
	uint64	   *w;
	int			i;
	Latch	   *boss = my_db->latch;
	static uint64 caches_seen = 0;
	uint64		began;
	volatile bool taken = false;

	memset(&r, 0, sizeof(r));
	memcpy(&req, from, sizeof(req));
	body = palloc(req.len);
	memcpy(body, from + sizeof(req), req.len);
	p = body + req.snap_len;
	row_key[0] = req.row_key[0];
	row_key[1] = req.row_key[1];
	lock_wary_until = req.lock_wary_until;

	/* A change to the catalogs since the last run here: every plan is made anew, as the worker's are, those PL/pgSQL keeps for a function's expressions among them. */
	AcceptInvalidationMessages();
	messages_seen = SharedInvalidMessageCounter;
	if (SharedInvalidMessageCounter != settings_counter)
	{
		settings_counter = SharedInvalidMessageCounter;
		if (read_role_settings())
			catalog_changed = true;
	}
	if (catalog_changed || roles_changed || nfunction_changes > 0 || languages_changed || req.caches != caches_seen)
	{
		if (catalog_changed || roles_changed || nfunction_changes > 0 || languages_changed)
			forget_kept_plans(false);
		empty_caches();
		caches_seen = req.caches;
		catalog_changed = roles_changed = languages_changed = false;
		nfunction_changes = 0;
	}
	MemoryContextSwitchTo(cxt);

	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	MemoryContextSwitchTo(cxt);
	PG_TRY();
	{
		snap = RestoreSnapshot(body);
		RestoreTransactionSnapshot(snap, req.source);
		taken = true;
	}
	PG_CATCH();
	{
		/* The worker's transaction ended first (HANDOVER_MS), and rows the snapshot shows may be gone. */
		MemoryContextSwitchTo(cxt);
		FlushErrorState();
		AbortCurrentTransaction();
	}
	PG_END_TRY();
	if (!taken)
	{
		r.conflict = true;
		helper_reply(h, &r, NULL, 0);
		MemoryContextSwitchTo(old);
		MemoryContextDelete(cxt);
		return;
	}
	SPI_connect();
	batch_snapshot = GetTransactionSnapshot();
	PushActiveSnapshot(batch_snapshot);
	/* The worker's transaction may end: this one holds the snapshot's xmin now. */
	pg_memory_barrier();
	pg_atomic_write_u32(&h->state, HELPER_RUNNING);
	if (boss)
		SetLatch(boss);
	MemoryContextSwitchTo(cxt);

	q->id = req.query;
	q->cxt = cxt;
	q->role = req.role;
	{
		int32		len;

		memcpy(&len, p, sizeof(len));
		p += sizeof(len);
		q->key = p;
		q->keylen = len;
		p += len;
	}
	q->query = get_text(&p);
	q->nparams = req.nparams;
	q->params = palloc(sizeof(char *) * Max(req.nparams, 1));
	for (i = 0; i < req.nparams; i++)
		q->params[i] = get_text(&p);
	q->nsettings = req.nsettings;
	q->settings = palloc(sizeof(char *) * Max(req.nsettings, 1));
	for (i = 0; i < req.nsettings; i++)
		q->settings[i] = get_text(&p);
	q->max_rows = req.max_rows;
	q->max_bytes = req.max_bytes;
	q->rerun_timeout = req.rerun_timeout;
	q->rerun_share = req.rerun_share;
	q->wide = req.wide;
	q->seeds_over = !req.seeds;
	q->edge_wait = req.edge_wait;
	q->edge_ties = req.edge_ties;
	q->short_by = req.short_by;
	in_delta_check = req.check;

	initStringInfo(&readset);
	started = GetCurrentTimestamp();
	cpu_started = worker_cpu_us();
	delay_started = run_delay_us();
	pgstat_report_activity(STATE_RUNNING, q->query);
	INSTR_TIME_SET_CURRENT(run_time);
	began = snapshot_number;
	result = run_one(q, cxt, &readset, &error);
	in_delta_check = false;
	INSTR_TIME_SET_CURRENT(run_ended);
	INSTR_TIME_SUBTRACT(run_ended, run_time);
	MemoryContextSwitchTo(cxt);
	/* On a standby an error ends the transaction, and the next has a snapshot of its own (batch_begin): a result at it is not the one asked for. */
	r.conflict = result == NULL ? error != NULL && is_recovery_conflict(error) : snapshot_number != began;
	if (r.conflict)
		result = NULL;
	if (req.check && result != NULL)
	{
		RowHash		print = rows_print(req.bag, result->nrows, result->hashes);

		r.same = result->nrows == req.nrows && memcmp(&print, &req.rows, sizeof(print)) == 0 && columns_print(result->ncols, result->colnames, result->coltypes) == req.columns;
		result->nrows = result->ncols = 0;
		result->coarse = NULL;
		result->keys = NULL;
		resetStringInfo(&readset);
	}
	/* The plan stays, for the statement's next run here. */
	if (q->kept && q->kept->refs > 1)
		q->kept->refs--;

	r.elapsed_us = INSTR_TIME_GET_MICROSEC(run_ended);
	r.charged_us = undelayed_us(r.elapsed_us, delay_started);
	r.wide = q->wide;
	initStringInfo(&out);
	/* What every run here has watched, for the worker to: a function compiled here names what its body holds once alone. */
	hash_seq_init(&seq, catalog_watches);
	while ((w = hash_seq_search(&seq)) != NULL)
	{
		appendBinaryStringInfo(&out, (char *) w, sizeof(uint64));
		r.nwatches++;
	}
	initStringInfo(&rows);
	if (result == NULL)
	{
		r.sqlerrcode = error ? error->sqlerrcode : ERRCODE_INTERNAL_ERROR;
		r.met_lock = met_lock_timeout(error, started);
		put_text(&out, error && error->message ? error->message : "the query failed");
	}
	else
	{
		ListCell   *lc;

		r.ok = true;
		r.ncols = result->ncols;
		r.nrows = result->nrows;
		r.xor = result->xor;
		r.first = result->first;
		r.last = result->last;
		r.bytes = result->bytes;
		r.cold = result->cold;
		r.workers = result->workers;
		r.depends_complete = result->depends_complete;
		r.depends_held = result->depends_held;
		r.calls_bodies = result->calls_bodies;
		r.ndepends = list_length(result->depends);
		r.readset_len = readset.len;
		r.has_coarse = result->coarse != NULL;
		appendBinaryStringInfo(&out, (char *) result->hashes, sizeof(RowHash) * result->nrows);
		appendBinaryStringInfo(&out, (char *) result->digests, sizeof(uint64) * result->nrows);
		appendBinaryStringInfo(&out, (char *) result->coltypes, sizeof(Oid) * result->ncols);
		foreach(lc, result->depends)
			appendBinaryStringInfo(&out, (char *) &lfirst_oid(lc), sizeof(Oid));
		appendBinaryStringInfo(&out, readset.data, readset.len);
		for (i = 0; i < result->ncols; i++)
			put_text(&out, result->colnames[i]);
		if (result->coarse)
			put_text(&out, result->coarse);
		for (i = 0; i < result->nrows; i++)
			put_text(&out, result->rows[i]);
		r.others = result->others;
		r.driving_scans = result->driving_scans;
		if (result->keys != NULL && q->kept != NULL && q->kept->delta != NULL)
		{
			DeltaPlan  *d = q->kept->delta;
			int			c;

			r.seeded = true;
			r.print = kyber_delta_fingerprint(d);
			r.marks = kyber_delta_marks(d);
			r.nsort = kyber_delta_nsort(d);
			r.nsec = kyber_delta_nsec(d);
			r.ahead = result->ahead;
			for (i = 0; i < result->nrows + result->ahead; i++)
			{
				put_text(&out, result->keys[i]);
				for (c = 0; c < r.nsort; c++)
				{
					int			at = i * r.nsort + c;
					int32		len = -1;
					int16		typlen;
					bool		byval;

					kyber_delta_sort_layout(d, c, &typlen, &byval);
					if (!result->sortnull[at])
						len = byval ? (int32) sizeof(Datum) : (int32) datumGetSize(result->sort[at], byval, typlen);
					appendBinaryStringInfo(&out, (char *) &len, sizeof(len));
					if (len >= 0)
						appendBinaryStringInfo(&out, byval ? (char *) &result->sort[at] : (char *) DatumGetPointer(result->sort[at]), len);
				}
				for (c = 0; c < r.nsec && i < result->nrows; c++)
					put_text(&out, result->sec_keys ? result->sec_keys[i * r.nsec + c] : NULL);
			}
		}
	}
	r.edge_wait = q->edge_wait;
	r.edge_ties = q->edge_ties;
	r.cpu_us = worker_cpu_us() - cpu_started;
	r.len = out.len;
	batch_end(cxt);
	helper_reply(h, &r, out.data, out.len);
	pgstat_report_activity(STATE_IDLE, NULL);
	pgstat_report_stat(false);
	MemoryContextSwitchTo(old);
	MemoryContextDelete(cxt);
}

#ifdef KYBER_PROBATION
/* The most of a value a probation failure writes to the log, and the most keys it names. */
#define PROBATION_TEXT 200
#define PROBATION_KEYS 16

/* The top-level elements of a row's JSON array, as rows_receive writes it: where each starts and how long it is, up to `max` of them. */
static int
row_elements(const char *row, int *start, int *len, int max)
{
	const char *p;
	const char *begin;
	int			n = 0;
	int			depth = 0;
	bool		quoted = false;

	if (row == NULL || row[0] != '[')
		return 0;
	begin = row + 1;
	for (p = row + 1; *p; p++)
	{
		if (quoted)
		{
			if (*p == '\\' && p[1])
				p++;
			else if (*p == '"')
				quoted = false;
			continue;
		}
		if (*p == '"')
			quoted = true;
		else if (*p == '[' || *p == '{')
			depth++;
		else if ((*p == ']' || *p == '}') && depth > 0)
			depth--;
		else if (*p == ',' || *p == ']')
		{
			if (n < max)
			{
				start[n] = begin - row;
				len[n] = p - begin;
			}
			n++;
			begin = p + 1;
			if (*p == ']')
				break;
		}
	}
	return Min(n, max);
}

/* A value cut to what a log line holds. */
static char *
cut_text(const char *text, int len)
{
	return len > PROBATION_TEXT ? psprintf("%.*s...", PROBATION_TEXT, text) : pnstrdup(text, len);
}

/* One key a probation failure names at DEBUG1: its value and, where both rows' text is at hand, the columns that differ. */
static void
probation_key(LiveResult *run, char kind, uint64 hash, const char *key, const char *merged, const char *ran)
{
	StringInfoData s;

	initStringInfo(&s);
	appendStringInfo(&s, "kyber: probation, key %08x (%s): ", (uint32) (hash >> 32), key ? key : "?");
	if (kind == '-')
		appendStringInfo(&s, "only in what the delta path built%s%s", merged ? ", " : "", merged ? cut_text(merged, strlen(merged)) : "");
	else if (kind == '+')
		appendStringInfo(&s, "only in the run, %s", ran ? cut_text(ran, strlen(ran)) : "?");
	else if (merged == NULL)
		appendStringInfoString(&s, "differs from the row the delta path held from before, whose text is not kept");
	else
	{
		int			ms[64], ml[64], rs[64], rl[64];
		int			mn = row_elements(merged, ms, ml, lengthof(ms));
		int			rn = row_elements(ran, rs, rl, lengthof(rs));
		int			c;
		bool		any = false;

		appendStringInfoString(&s, "differs in");
		for (c = 0; c < Min(mn, rn) && c < run->ncols; c++)
			if (ml[c] != rl[c] || memcmp(merged + ms[c], ran + rs[c], ml[c]) != 0)
			{
				appendStringInfo(&s, "%s %s, built %s, run %s", any ? ";" : "", run->colnames[c], cut_text(merged + ms[c], ml[c]), cut_text(ran + rs[c], rl[c]));
				any = true;
			}
		if (!any)
			appendStringInfo(&s, " no column; built %s, run %s", cut_text(merged, strlen(merged)), ran ? cut_text(ran, strlen(ran)) : "?");
	}
	elog(DEBUG1, "%s", s.data);
	pfree(s.data);
}

/*
 * What a probation failure says of itself. At WARNING it gives nothing of the rows, since a key's value is a subscriber's data and logs travel: how many rows each side holds, the keys only one of them has and the keys whose rows differ, each by a short hash, and the batch's snapshot. At DEBUG1, each such key's value and the columns that differ, where the delta path's text of the row is at hand.
 */
static char *
probation_report(LiveResult *run, int nrows, const KyberRowHash *keyed, const uint64 *hashes, const uint64 *mkeys, char **mtext, char **mrow, Snapshot snap)
{
	StringInfoData s;
	StringInfoData named;
	bool	   *matched = palloc0(sizeof(bool) * Max(nrows, 1));
	int			only_built = 0;
	int			only_run = 0;
	int			differ = 0;
	int			listed = 0;
	int			i;
	int			j;

	initStringInfo(&named);
	if (run != NULL && run->keys != NULL)
	{
		/* What the path built, chained by its keys' hashes in order, so that each of the run's rows finds the first of its key not matched yet without reading every row. */
		int			size = 16;
		int		   *head;
		int		   *next = palloc(sizeof(int) * Max(nrows, 1));

		while (size < nrows)
			size <<= 1;
		head = palloc(sizeof(int) * size);
		memset(head, -1, sizeof(int) * size);
		for (j = nrows - 1; j >= 0; j--)
		{
			next[j] = head[mkeys[j] & (size - 1)];
			head[mkeys[j] & (size - 1)] = j;
		}
		for (i = 0; i < run->nrows; i++)
		{
			uint64		h = hash_bytes_extended((const unsigned char *) run->keys[i], strlen(run->keys[i]), 0);

			for (j = head[h & (size - 1)]; j >= 0; j = next[j])
				if (!matched[j] && mkeys[j] == h && (mtext == NULL || mtext[j] == NULL || strcmp(mtext[j], run->keys[i]) == 0))
					break;
			if (j < 0)
				j = nrows;
			if (j == nrows)
				only_run++;
			else
			{
				matched[j] = true;
				if (memcmp(&keyed[j], &run->hashes[i], sizeof(KyberRowHash)) == 0 && (run->digests == NULL || hashes[j] == run->digests[i]))
					continue;
				differ++;
			}
			if (listed++ < PROBATION_KEYS)
			{
				appendStringInfo(&named, "%s%c%08x", listed > 1 ? " " : "", j == nrows ? '+' : '~', (uint32) (h >> 32));
				if (mtext != NULL)
					probation_key(run, j == nrows ? '+' : '~', h, run->keys[i], j == nrows ? NULL : mrow[j], run->rows[i]);
			}
		}
		pfree(head);
		pfree(next);
		for (j = 0; j < nrows; j++)
			if (!matched[j])
			{
				only_built++;
				if (listed++ < PROBATION_KEYS)
				{
					appendStringInfo(&named, "%s-%08x", listed > 1 ? " " : "", (uint32) (mkeys[j] >> 32));
					if (mtext != NULL)
						probation_key(run, '-', mkeys[j], mtext[j], mrow[j], NULL);
				}
			}
	}
	initStringInfo(&s);
	appendStringInfo(&s, "The delta path built %d rows and the run returned %d", nrows, run ? run->nrows : 0);
	if (run == NULL || run->keys == NULL)
		appendStringInfoString(&s, ", the run's without keys to hold them against");
	else if (only_built + only_run + differ == 0)
		appendStringInfoString(&s, ", the same rows in another order");
	else
		appendStringInfo(&s, ": %d keys only in what it built, %d only in the run, %d whose rows differ (%s%s)", only_built, only_run, differ, named.data, listed > PROBATION_KEYS ? " ..." : "");
	appendStringInfo(&s, ". The batch's snapshot: xmin %u, xmax %u, %u in progress.", snap->xmin, snap->xmax, snap->xcnt);
	pfree(named.data);
	pfree(matched);
	return s.data;
}

/*
 * A classification's first changes (kyber.delta_probation) are worked out and run both, in one batch's snapshot: the run's result is the one delivered, and what the probes built is held against it, row by row by its hashes. A difference keeps the statement on runs while the server is up (put_off_path), with a warning, so a classification wrong for it, or a bug of the path's, reaches no client. A run that failed, waited, or ran under another plan than the probes is no evidence either way.
 */
static void
probation_turn(LiveQuery *q, MemoryContext run, Snapshot *snap, bool *wrote)
{
	DeltaOutcome *o = q->delta->outcome;
	bool		family = o->family;
	KeptPlan   *k = q->kept;
	uint64		probed_at = snapshot_number;
	DeltaPlan  *p = k->delta;
	DeltaRows	held = rows_of(q->result);
	int			nrows = o->merge.nrows;
	KyberRowHash *keyed = palloc(sizeof(KyberRowHash) * Max(nrows, 1));
	uint64	   *hashes = palloc(sizeof(uint64) * Max(nrows, 1));
	int		   *from = palloc(sizeof(int) * Max(nrows, 1));
	uint64	   *mkeys = palloc(sizeof(uint64) * Max(nrows, 1));
	char	  **mtext = NULL;
	char	  **mrow = NULL;
	uint64		kept = kept_results;
	uint64		seen = o->seen;
	LiveResult *volatile result;
	Snapshot	before;
	char	   *report;
	StringInfoData text;
	bool		same;
	int			j;

	kyber_delta_merged(&o->merge, &held, keyed, hashes, from);
	/* Each row's key by its hash, for a failure to name; at DEBUG1 its value too, and the text of a row a probe added. The rows held go once the run is kept. */
	if (message_level_is_interesting(DEBUG1))
	{
		mtext = palloc0(sizeof(char *) * Max(nrows, 1));
		mrow = palloc0(sizeof(char *) * Max(nrows, 1));
	}
	initStringInfo(&text);
	for (j = 0; j < nrows; j++)
	{
		const char *key = NULL;

		if (from[j] < 0)
			key = o->merge.add[-1 - from[j]].key;
		else if (held.keys)
		{
			resetStringInfo(&text);
			kyber_delta_key_text(held.keys, from[j], &text);
			key = text.data;
		}
		mkeys[j] = key ? hash_bytes_extended((const unsigned char *) key, strlen(key), 0) : 0;
		if (mtext != NULL)
		{
			mtext[j] = key ? pstrdup(key) : NULL;
			mrow[j] = from[j] < 0 && o->merge.add[-1 - from[j]].row ? pstrdup(o->merge.add[-1 - from[j]].row) : NULL;
		}
	}
	pfree(text.data);
	/* The run reads at the snapshot the outcome was worked out at: where the two agree, the aggregates kept for its groups are that snapshot's, and the next change moves them on. */
	q->delta->keep_groups = true;
	before = *snap;
	probation_run = true;
	PG_TRY();
	{
		result = run_alone(q, run, snap, wrote);
	}
	PG_FINALLY();
	{
		probation_run = false;
	}
	PG_END_TRY();
	if (q->delta != NULL)
		q->delta->keep_groups = false;
	if (probed_at != snapshot_number)
	{
		/* a fresh retry after an error saw another snapshot: the states moved for the outcome are no run's */
		if (q->delta != NULL)
			kyber_groups_reset(q->delta->groups);
		return;
	}
	if (q->dead || kept_results == kept || (result != NULL ? run_invalidated(seen, result->depends, result->depends_complete) : invalidations != seen) || k->delta != p || q->result == NULL)
	{
		if (q->delta != NULL)
			kyber_groups_reset(q->delta->groups);
		return;
	}
	same = q->result->nrows == nrows && same_rows(kyber_delta_nsort(p) == 0, nrows, q->result->hashes, keyed, q->result->digests, hashes);
	if (q->delta != NULL)
	{
		if (same && *snap == before)
			kyber_groups_commit(q->delta->groups);
		else
			kyber_groups_reset(q->delta->groups);
	}
	if (same)
	{
		probation_passes++;
		kyber_delta_passed(p);
		if (family)
			kyber_delta_family_passed(p);
		return;
	}
	probation_failures++;
	/* Before the warning: what names the keys at DEBUG1 is a report of its own. */
	report = probation_report(result, nrows, keyed, hashes, mkeys, mtext, mrow, *snap);
	ereport(WARNING,
			(errmsg("kyber: what the delta path built for a live query on probation is not what a run of it returns; the statement stays on runs while the server is up"),
			 errdetail("Statement: %s\n%s", q->query, report),
			 errhint("A bug in kyber's delta path, or a change no commit reports; the run's result was delivered, and kyber.delta_path = off avoids the path altogether.")));
	put_off_path(q, "probation");
	statement_leaves_path(q);
}

#endif

/*
 * A result built wrong says what it says of the statement, not of one kept plan: every other role, set of settings and of parameter types holds a kept plan of its own, classified alike. Each leaves the path at once, with every query on it, and those queries run now, since what they hold may have been built by the same rules; the one that failed has just run.
 */
static void
statement_leaves_path(LiveQuery *failed)
{
	HASH_SEQ_STATUS seq;
	QueryEntry *e;

	hash_seq_init(&seq, queries);
	while ((e = hash_seq_search(&seq)) != NULL)
	{
		LiveQuery  *m = e->query;

		if (m->kept == NULL || m->dead || strcmp(m->query, failed->query) != 0)
			continue;
		if (m->kept->delta)
		{
			free_delta_plan(m->kept->delta);
			m->kept->delta = NULL;
		}
		if (m->delta == NULL)
			continue;
		delta_leave(m);
		if (m != failed)
		{
			mark_dirty(m);
			if (XLogRecPtrIsInvalid(m->pending))
				m->pending = decoded_lsn();
		}
	}
}

/*
 * Marks every node of a plan as having to run again, whatever it holds (a sort's rows, a hash table, a memoized scan), under a parameter number no plan uses: a parameter of the statement is no executor parameter, so the executor would not know these depend on it, and a scan that did not run would record nothing for this query.
 *
 * An InitPlan's value is to be worked out again too, as ExecReScanSetParamPlan marks it: the executor refuses that for an InitPlan with no parameter of its own, so it is done here, its plan rewound now and its value marked as stale for the node that reads it. The plan's classification keeps out a WITH query's plan, which is run by its scans rather than by its value.
 */
static bool
force_rescan(PlanState *ps, void *context)
{
	List	   *initplans;
	ListCell   *lc;

	if (ps == NULL)
		return false;
	ps->chgParam = bms_add_member(ps->chgParam, *(int *) context);
	initplans = ps->initPlan;
	foreach(lc, initplans)
	{
		SubPlanState *sstate = lfirst(lc);
		ListCell   *pc;

		(void) force_rescan(sstate->planstate, context);
		ExecReScan(sstate->planstate);
		foreach(pc, sstate->subplan->setParam)
		{
			int			paramid = lfirst_int(pc);

			ps->state->es_param_exec_vals[paramid].execPlan = sstate;
			ps->chgParam = bms_add_member(ps->chgParam, paramid);
		}
	}
	/* The rest of the plan: its InitPlans are done, and marking one again would make the executor refuse it. */
	ps->initPlan = NIL;
	(void) planstate_tree_walker(ps, force_rescan, context);
	ps->initPlan = initplans;
	return false;
}

/*
 * Whether reading a parameter of this type runs nothing but the type's input function: a domain's check can call anything, and a composite's or range's fields can be of a domain.
 */
static bool
parameter_runs_no_check(Oid type)
{
	char		typtype;

	if (type < FirstNormalObjectId)
		return true;
	typtype = get_typtype(type);
	if (typtype == TYPTYPE_ENUM)
		return true;
	if (typtype != TYPTYPE_BASE)
		return false;
	return !OidIsValid(get_element_type(type)) || parameter_runs_no_check(get_element_type(type));
}

/* Whether the plan cache gives its generic plan to every run now, as choose_custom_plan says under this plan_cache_mode, whatever the values. */
static bool
generic_plan_chosen(CachedPlanSource *ps, int mode)
{
	if (mode == PLAN_CACHE_MODE_FORCE_CUSTOM_PLAN)
		return false;
	if (ps->num_params == 0 || mode == PLAN_CACHE_MODE_FORCE_GENERIC_PLAN)
		return true;
	return ps->num_custom_plans >= 5 && ps->generic_cost >= 0 && ps->generic_cost < ps->total_custom_cost / ps->num_custom_plans;
}

/* One query of a family, and what its turn gave. */
typedef struct FamilyMember
{
	LiveQuery  *q;
	LiveResult *result;
	StringInfoData readset;
	double		elapsed_us;
	double		cpu_us;
} FamilyMember;

/* What a family's run left to do about the query it stopped at, if any. */
typedef enum FamilyEnd
{
	FAMILY_RAN,					/* every query it was given ran, or a cap stopped it between two */
	FAMILY_CANNOT,				/* none ran: its plan needs a run per query */
	FAMILY_FAILED,				/* the query after those that ran failed: alone, it says why */
	FAMILY_ENDED,				/* the query after those that ran was canceled, or met a lock, in its own time: `error` is what it ended in */
} FamilyEnd;

/*
 * Reruns the queries of one kept plan on one executor state in one subtransaction: the executor starts once, then each query in turn sets its parameters and its placeholder settings, every node is told to run again, and its rows and what it read are its own. Each query runs exactly its statement on the plan the plan cache would give it, so its order, its LIMIT and its limits on rows, bytes and time are its own, and no statement is rewritten. A family saves starting an executor, a subtransaction, a capture and a lookup of the plan per query; each query still reads its own rows.
 *
 * An error ends the run: the queries that finished keep their results, which are in `results`, and the one it stopped at (*end) has its own timeout's or lock's end, or runs alone, so that a failure is that query's, and says why.
 */
static int
run_family(FamilyMember *members, int n, MemoryContext results, instr_time batch_started, FamilyEnd *end, ErrorData **error, TimestampTz *stopped_started)
{
	LiveQuery  *first = members[0].q;
	KeptPlan   *k = first->kept;
	MemoryContext old = CurrentMemoryContext;
	ResourceOwner owner = CurrentResourceOwner;
	MemoryContext cxt = AllocSetContextCreate(old, "kyber family", ALLOCSET_DEFAULT_SIZES);
	bool		was_read_only = XactReadOnly;
	volatile int done = 0;
	int			level = in_recovery ? NewGUCNestLevel() : 0;

	*end = FAMILY_RAN;
	XactReadOnly = true;
	if (!in_recovery)
		BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(cxt);
	PG_TRY();
	{
		Oid			save_user;
		int			save_sec;
		int			i;
		uint64		seen;
		CachedPlanSource *ps;
		CachedPlan *cplan;
		PlannedStmt *stmt;
		bool		can_share;
		bool		verified;
		RowsDest	dest;
		instr_time	family_started;

		enter_role(first, &save_user, &save_sec);
		apply_settings(first);
		arm_rerun_limits(first);
		*stopped_started = rerun_started;
		if (using_core_ring)
			kyber_capture_begin_core();
		else
			kyber_capture_begin();
		/* As a run alone says it (run_one): a family runs only on a plan verified since the last invalidation that could change it (kept_verified), so this is of its last fresh parse. */
		if (k->folds)
			kyber_capture_note_bodies();
		AcceptInvalidationMessages();
		seen = invalidations;
		verified = kept_verified(k);
		ps = linitial(SPI_plan_get_plan_sources(k->plan));
		/* It plans inside the limits, if the plan cache finds it stale. */
		cplan = verified && generic_plan_chosen(ps, plan_cache_mode) ? SPI_plan_get_cached_plan(k->plan) : NULL;
		stmt = cplan && list_length(cplan->stmt_list) == 1 ? linitial_node(PlannedStmt, cplan->stmt_list) : NULL;
		can_share = stmt != NULL && kyber_plan_shares_a_run(stmt);
		for (i = 0; i < first->nptypes && can_share; i++)
			can_share = parameter_runs_no_check(first->ptypes[i]);
		if (!can_share)
		{
			if (verified)
				k->runs_alone = seen;
			*end = FAMILY_CANNOT;
		}
		else
		{
			ParamListInfo params = makeParamList(Max(first->nptypes, 1));
			FmgrInfo   *in = palloc(sizeof(FmgrInfo) * Max(first->nptypes, 1));
			Oid		   *ioparams = palloc(sizeof(Oid) * Max(first->nptypes, 1));
			int		   *identity = palloc(sizeof(int) * Max(first->nsettings, 1));
			int			nidentity = 0;
			QueryDesc  *qd;
			int			no_param = list_length(stmt->paramExecTypes);
			Size		bytes = 0;

			params->numParams = first->nptypes;
			for (i = 0; i < first->nptypes; i++)
			{
				Oid			input;

				getTypeInputInfo(first->ptypes[i], &input, &ioparams[i]);
				fmgr_info(input, &in[i]);
				params->params[i].ptype = first->ptypes[i];
				params->params[i].pflags = PARAM_FLAG_CONST;
				params->params[i].isnull = first->params[i] == NULL;
				params->params[i].value = first->params[i] ? InputFunctionCall(&in[i], first->params[i], ioparams[i], -1) : (Datum) 0;
			}
			if (k->any_identity)
				for (i = 0; i + 1 < first->nsettings; i += 2)
					if (first->settings[i] && first->settings[i + 1] && (GetConfigOptionFlags(first->settings[i], true) & GUC_CUSTOM_PLACEHOLDER))
						identity[nidentity++] = i;
			memset(&dest, 0, sizeof(dest));
			dest.pub.receiveSlot = rows_receive;
			dest.pub.rStartup = rows_startup;
			dest.pub.rShutdown = rows_shutdown;
			dest.pub.rDestroy = rows_noop;
			dest.pub.mydest = DestTuplestore;
			dest.keep = results;
			dest.row = row_cxt;
			dest.plan = k->plan;
			dest.kept = k;
			dest.seen = seen;
			dest.want_seed = kyber_delta_path && !k->resting && (k->delta == NULL || kyber_delta_extra_ncols(k->delta) == 0);
			dest.candidate = k->delta;
			qd = CreateQueryDesc(stmt, ps->query_string, GetActiveSnapshot(), InvalidSnapshot, &dest.pub, params, NULL, 0);
			ExecutorStart(qd, EXEC_FLAG_REWIND);
			INSTR_TIME_SET_CURRENT(family_started);
			for (i = 0; i < n; i++)
			{
				LiveQuery  *q = members[i].q;
				instr_time	member_started;
				instr_time	member_ended;
				double		member_cpu = worker_cpu_us();
				int			j;

				if (i > 0)
				{
					instr_time	now;
					instr_time	since;

					/* The caps hold inside a family too: the rest stay dirty. */
					INSTR_TIME_SET_CURRENT(now);
					since = now;
					INSTR_TIME_SUBTRACT(since, batch_started);
					if (INSTR_TIME_GET_MILLISEC(since) >= KYBER_BATCH_MAX_MS)
						break;
					since = now;
					INSTR_TIME_SUBTRACT(since, family_started);
					if (INSTR_TIME_GET_MILLISEC(since) >= KYBER_FAMILY_MAX_MS || bytes >= KYBER_FAMILY_MAX_BYTES)
						break;
					for (j = 0; j < nidentity; j++)
						(void) set_config_option(q->settings[identity[j]], q->settings[identity[j] + 1], PGC_USERSET, PGC_S_SESSION, GUC_ACTION_LOCAL, true, ERROR, false);
					arm_rerun_limits(q);
#ifdef KYBER_FAULTS
					if (in_recovery && i == 1 && kyber_standby_pause > 0)
						DirectFunctionCall1(pg_sleep, Float8GetDatum(kyber_standby_pause / 1000.0));
#endif
					*stopped_started = rerun_started;
					for (j = 0; j < q->nptypes; j++)
					{
						params->params[j].isnull = q->params[j] == NULL;
						params->params[j].value = q->params[j] ? InputFunctionCall(&in[j], q->params[j], ioparams[j], -1) : (Datum) 0;
					}
					kyber_capture_next_run();
					MemoryContextSwitchTo(qd->estate->es_query_cxt);
					(void) force_rescan(qd->planstate, &no_param);
					MemoryContextSwitchTo(cxt);
					ExecutorRewind(qd);
				}
				INSTR_TIME_SET_CURRENT(member_started);
				dest.max_bytes = (Size) q->max_bytes;
#if HAVE_KYBER_CORE
				if (using_core_ring && !in_delta_check)
					KyberWatchBeginRecord((uint64) q->id, MyDatabaseId);
#endif
				/* One row past the limit is enough to know it was passed. */
				ExecutorRun(qd, ForwardScanDirection, q->max_rows > 0 ? (uint64) q->max_rows + 1 : 0
#if PG_VERSION_NUM < 180000
							,false
#endif
					);
#if HAVE_KYBER_CORE
				if (using_core_ring && !in_delta_check)
					ring_keep_watches(q, dest.seed, i > 0);
#endif
				MemoryContextSwitchTo(cxt);
				check_rerun_limit();
				/* These have their own reason when the query runs alone. */
				dest.result->depends = kyber_capture_depends(results, &dest.result->depends_complete);
				kyber_capture_depends_shape(&dest.result->depends_held, &dest.result->calls_bodies);
				if (run_invalidated(seen, dest.result->depends, dest.result->depends_complete))
					elog(ERROR, "kyber: an invalidation arrived during a family's run");
				if ((q->max_rows > 0 && dest.result->nrows > q->max_rows) || dest.over)
					elog(ERROR, "kyber: a family's query passed its limit");
				if (kyber_capture_refused())
					elog(ERROR, "kyber: a family's query was refused");
#if HAVE_KYBER_CORE
				if (using_core_ring && !in_delta_check)
					ring_capture_filters(q);
#endif
				{
					MemoryContext here = MemoryContextSwitchTo(results);

					initStringInfo(&members[i].readset);
#if HAVE_KYBER_CORE
					dest.result->coarse = kyber_capture_coarse(results, using_core_ring ? q->hybrid_filter : NULL);
#else
					dest.result->coarse = kyber_capture_coarse(results, NULL);
#endif
					dest.result->bytes = dest.bytes;
					MemoryContextSwitchTo(here);
				}
				if (i == 0)
					kyber_capture_watches(add_catalog_watch);
				note_probe_run(dest.result, dest.seed);
				kyber_capture_end(&members[i].readset);
				/* The query's turn is done, and its time: nothing after this is its to answer for. */
				disarm_rerun_limits();
				delta_after_run(q, k->plan, dest.result, seen, dest.seed);
				bytes += dest.bytes;
				members[i].result = dest.result;
				INSTR_TIME_SET_CURRENT(member_ended);
				INSTR_TIME_SUBTRACT(member_ended, member_started);
				members[i].elapsed_us = INSTR_TIME_GET_MICROSEC(member_ended);
				members[i].cpu_us = worker_cpu_us() - member_cpu;
				done = i + 1;
			}
			ExecutorFinish(qd);
			ExecutorEnd(qd);
			FreeQueryDesc(qd);
			if (dest.classified)
				kyber_delta_free(dest.seed);
		}
		disarm_rerun_limits();
		if (cplan)
			ReleaseCachedPlan(cplan, CurrentResourceOwner);
		kyber_capture_reset();
		leave_role();
		SetUserIdAndSecContext(save_user, save_sec);
		if (in_recovery)
			AtEOXact_GUC(false, level);
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(old);
		reset_session_state(first);
	}
	PG_CATCH();
	{
		ErrorData  *e;

#if HAVE_KYBER_CORE
		if (using_core_ring)
			KyberWatchAbortRecord();
#endif
		hold_cancel();
		MemoryContextSwitchTo(old);
		e = CopyErrorData();
		FlushErrorState();
		describe_cancel(e);
		disarm_rerun_limits();
		kyber_capture_reset();
		leave_role();
		if (in_recovery)
		{
			/* No member may be finished against the replacement snapshot. */
			AbortCurrentTransaction();
			leave_if_slot_wanted();
			if (is_recovery_conflict(e))
				conflicts++;
			done = 0;
			batch_begin(old);
		}
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(old);
		reset_session_state(first);
		if (!in_recovery && (e->sqlerrcode == ERRCODE_QUERY_CANCELED || e->sqlerrcode == ERRCODE_LOCK_NOT_AVAILABLE))
		{
			*end = FAMILY_ENDED;
			*error = e;
		}
		else
			*end = FAMILY_FAILED;
	}
	PG_END_TRY();
	XactReadOnly = was_read_only;
	MemoryContextSwitchTo(old);
	return done;
}


/*
 * Reads the WAL up to `upto`, past which this batch's snapshot shows nothing, or where it is flushed to if that is sooner, so that every commit the snapshot shows has reached the queries it reached. On a primary that is where the WAL's inserts stood just after the snapshot (batch_begin): a commit's record is written before it becomes visible. On a standby it is where replay stood (standby_caught_up). Not past it: a commit decoded past the snapshot reached its queries before their runs, which did not show it, and each run's registration reported it again, so each query held those commits as well as the next pass's, and a worker that fell behind its commits fell further. False when it cannot: a catalog change is on its way through decoding, when decoding and running must not share caches, and this batch's queries run. Anything decoding took in here that moves the catalog does the same for what follows.
 */
static bool
probe_catch_up(bool *advanced, XLogRecPtr upto)
{
#ifdef KYBER_FAULTS
	/* A commit a test makes now is one the batch's snapshot does not show, and the catch-up below reads. The activity counts the stops. */
	if (!in_recovery && kyber_catch_up_pause > 0)
	{
		static int	pauses = 0;
		char		activity[64];

		snprintf(activity, sizeof(activity), "kyber.catch_up_pause %d", ++pauses);
		pgstat_report_activity(STATE_RUNNING, activity);
		DirectFunctionCall1(pg_sleep, Float8GetDatum(kyber_catch_up_pause / 1000.0));
	}
#endif
#if HAVE_KYBER_CORE
	if (using_core_ring)
	{
		uint64		before = ring_cursor;
		int			spins = 0;

		if (catalog_pending())
			return false;
		/* Every commit the batch's snapshot shows marked its slot before it could show it (KyberRingInflightXid); wait briefly for the frames of those still on their way. Commits it does not show are no probe's. */
		while (KyberRingInflightXid(batch_snapshot, MyDatabaseId) != 0 && spins < 500)
		{
			CHECK_FOR_INTERRUPTS();
			pg_usleep(100);
			spins++;
		}
		if (KyberRingInflightXid(batch_snapshot, MyDatabaseId) != 0)
			return false;
		decode_available();
		*advanced = ring_cursor != before;
		if (catalog_pending())
			return false;
		return true;
	}
#endif
	{
		XLogRecPtr	before = dctx->reader->EndRecPtr;
		XLogRecPtr	end;

		if (catalog_moved || before < catalog_moved_at)
			return false;
		end = flush_ptr();
		if (!XLogRecPtrIsInvalid(upto))
			end = Min(end, upto);
		decode_to(end);
		*advanced = dctx->reader->EndRecPtr != before;
		if (catalog_moved)
		{
			emptying_caches = true;
			InvalidateSystemCaches();
			emptying_caches = false;
			return false;
		}
		return true;
	}
}

#if PG_VERSION_NUM >= 160000
/* How long, in ms, a standby's turn waits outside its transaction for replay to finish the record its snapshot may show, and how many snapshots it takes before its queries run. */
#define REPLAY_WAIT_MS 2
#define STANDBY_TRIES 4

/* Whether replay finishes every record up to `end` within `ms`, waiting on the condition variable it wakes logical decoding with after each. */
static bool
replay_reaches(XLogRecPtr end, int ms)
{
	TimestampTz until;

	if (GetXLogReplayRecPtr(NULL) >= end)
		return true;
	until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), ms);
	ConditionVariablePrepareToSleep(&WalSndCtl->wal_replay_cv);
	while (GetXLogReplayRecPtr(NULL) < end)
	{
		long		left = TimestampDifferenceMilliseconds(GetCurrentTimestamp(), until);

		if (left <= 0 || ConditionVariableTimedSleep(&WalSndCtl->wal_replay_cv, left, PG_WAIT_EXTENSION))
			break;
	}
	ConditionVariableCancelSleep();
	return GetXLogReplayRecPtr(NULL) >= end;
}

/*
 * On a standby, whether every commit the batch's snapshot shows has reached its queries. Replay makes a commit visible while it applies the commit's record, and says the record is done only after (ApplyWalRecord), and decoding reads only what it says is done (flush_ptr). So the end of the record replay began last, read after the snapshot (batch_begin), bounds what the snapshot can show, and decoding must reach it, and need go no further.
 *
 * Decoding never runs inside the batch's transaction there. It hands each commit over in a subtransaction of the transaction it is in (ReorderBufferProcessTXN), and Postgres ends a process that a recovery conflict finds in a subtransaction: Postgres 16 as the conflict's signal arrives, which no holdoff defers, and later versions as they process it. Holding interrupts across the decoding would defer the conflict, and a shutdown, for as long as a large transaction takes to decode, where the reorder buffer otherwise takes them after each change. So the transaction ends, and outside it, holding no snapshot, so that replay waits on nothing of the worker's, it waits a little for replay to finish that record, decodes, and takes another snapshot. A snapshot decoding has not reached after STANDBY_TRIES of them sends the query to a run. Caught up once, a snapshot stays so: what replay applies later, it does not show.
 */
static bool
standby_caught_up(MemoryContext batch, Snapshot *snap)
{
	bool		advanced = false;
	int			tries = 0;

	if (caught_up_snapshot == snapshot_number)
		return true;
	if (dctx->reader->EndRecPtr < batch_replay_end)
		replay_waits++;
	while (dctx->reader->EndRecPtr < batch_replay_end)
	{
		if (!RecoveryInProgress())
			return false;
		if (++tries > STANDBY_TRIES)
		{
			replay_misses++;
			return false;
		}
		batch_end(batch);
		(void) replay_reaches(batch_replay_end, REPLAY_WAIT_MS);
#ifdef KYBER_FAULTS
		kyber_catching_up = true;
#endif
		decode_available();
#ifdef KYBER_FAULTS
		kyber_catching_up = false;
#endif
		batch_begin(batch);
		*snap = batch_snapshot;
	}
	/* Decodes nothing more here, past where the loop left it; refuses while a catalog change is on its way through decoding. */
	if (!RecoveryInProgress() || !probe_catch_up(&advanced, batch_replay_end) || dctx->reader->EndRecPtr < batch_replay_end)
		return false;
	caught_up_snapshot = snapshot_number;
	/* A run registered at it may keep its query's members (members_follow), as on a primary. */
	batch_caught = *snap;
	return true;
}
#endif

/* Lightweight DestReceiver for secondary join probes: collects driving PK keys returned for a changed joined row. */
typedef struct SecKeyDest
{
	DestReceiver pub;
	DeltaPlan  *plan;
	MemoryContext cxt;
	KyberProbed *keys;
	int			nkeys;
	int			cap;
	bool		overflow;
	int			max_keys;		/* the most it takes (delta_cap) */
	KyberKeySet seen;			/* the keys it holds */
	int			ndrv_keys;
	FmgrInfo	send[INDEX_MAX_KEYS];
	int16		typlen[INDEX_MAX_KEYS];
	bool		typbyval[INDEX_MAX_KEYS];
	/* For the join rows a turn's changed rows are in (kyber_image_stmt): each row is also kept for its group's states, as many times over as its last column says */
	KyberMaintEval *kept;
} SecKeyDest;

static void
seckey_startup(DestReceiver *self, int operation, TupleDesc desc)
{
}

static void
seckey_noop(DestReceiver *self)
{
}

static bool
seckey_receive(TupleTableSlot *slot, DestReceiver *self)
{
	SecKeyDest *d = (SecKeyDest *) self;
	MemoryContext old = MemoryContextSwitchTo(d->cxt);
	StringInfoData kbuf;
	Datum		vals[INDEX_MAX_KEYS];
	int			i;

	slot_getallattrs(slot);
	initStringInfo(&kbuf);
	for (i = 0; i < d->ndrv_keys; i++)
	{
		bool		isnull;
		Datum		v = slot_getattr(slot, i + 1, &isnull);
		bytea	   *b;
		size_t		len;
		char	   *hex;

		if (isnull)
		{
			pfree(kbuf.data);
			MemoryContextSwitchTo(old);
			d->overflow = true;
			return false;
		}
		vals[i] = d->typbyval[i] ? v : datumCopy(d->typlen[i] == -1 ? PointerGetDatum(PG_DETOAST_DATUM_PACKED(v)) : v, false, d->typlen[i]);
		b = SendFunctionCall(&d->send[i], vals[i]);
		len = VARSIZE(b) - VARHDRSZ;
		hex = palloc(len * 2 + 1);
		hex[hex_encode(VARDATA(b), len, hex)] = '\0';
		kyber_append_key_part(&kbuf, hex);
		pfree(hex);
		pfree(b);
	}
	if (d->kept != NULL)
	{
		bool		isnull;
		int64		net = DatumGetInt64(slot_getattr(slot, slot->tts_tupleDescriptor->natts, &isnull));

		if (!isnull && net != 0)
			kyber_maintain_delta_row(d->kept, kbuf.data, slot, d->ndrv_keys, net);
	}
	if (kyber_keyset_has(&d->seen, kbuf.data))
	{
		pfree(kbuf.data);
		MemoryContextSwitchTo(old);
		return true;
	}
	if (d->nkeys >= d->max_keys)
	{
		pfree(kbuf.data);
		MemoryContextSwitchTo(old);
		d->overflow = true;
		return false;
	}
	if (d->nkeys >= d->cap)
	{
		d->cap = Max(d->cap * 2, 16);
		d->keys = repalloc(d->keys, sizeof(KyberProbed) * d->cap);
	}
	memset(&d->keys[d->nkeys], 0, sizeof(KyberProbed));
	/* At its own size: a StringInfo's buffer starts at a kilobyte, kept a key each until the probe ends. */
	d->keys[d->nkeys].key = pnstrdup(kbuf.data, kbuf.len);
	pfree(kbuf.data);
	(void) kyber_keyset_add(&d->seen, d->keys[d->nkeys].key);
	for (i = 0; i < d->ndrv_keys; i++)
		d->keys[d->nkeys].values[i] = vals[i];
	d->nkeys++;
	MemoryContextSwitchTo(old);
	return true;
}

/* Adds a driving key (from a held row whose secondary key matched) to a SecKeyDest list, deduplicated. */
static bool
seckey_add_held(SecKeyDest *d, const char *hex_key)
{
	Datum		vals[INDEX_MAX_KEYS];
	MemoryContext old;
	int			i;

	if (kyber_keyset_has(&d->seen, hex_key))
		return true;
	if (d->nkeys >= d->max_keys)
	{
		d->overflow = true;
		return false;
	}
	if (!kyber_delta_decode_key(d->plan, hex_key, vals))
	{
		d->overflow = true;
		return false;
	}
	if (d->nkeys >= d->cap)
	{
		d->cap = Max(d->cap * 2, 16);
		d->keys = repalloc(d->keys, sizeof(KyberProbed) * d->cap);
	}
	memset(&d->keys[d->nkeys], 0, sizeof(KyberProbed));
	d->keys[d->nkeys].key = MemoryContextStrdup(d->cxt, hex_key);
	old = MemoryContextSwitchTo(d->cxt);
	(void) kyber_keyset_add(&d->seen, d->keys[d->nkeys].key);
	MemoryContextSwitchTo(old);
	for (i = 0; i < d->ndrv_keys; i++)
		d->keys[d->nkeys].values[i] = vals[i];
	d->nkeys++;
	return true;
}

/*
 * Works out the next state of the queries of one kept plan this batch can apply changes to, by running the statement itself: its plan with one more restriction, a changed row's key, each key's run on one executor in one subtransaction, as their role and with their settings, as a family runs (run_family). Every row a new state gains came from that executor. The kept plan is revalidated first, by the plan cache, which takes its locks: a classification its analysis no longer bears out sends every query to a run, which classifies it again. Each query's rows are merged right after its probes, so that one query's failure leaves those before it their outcomes.
 *
 * `q` is the query whose turn it is, which goes first. On an error the query it was on runs, whose run says what is wrong, and the others not yet worked out wait for their own turns; q's turn calls this again while it is among them. A plan several queries cannot share, by a function of the database's own or a domain's check, works out q alone, as a run alone is (run_one): its subtransaction rolled back, or on a standby its settings' nest level, and the session's state reset before the next query's turn.
 */
/* A query a batch's probes worked out, for what its keys cost. */
typedef struct ProbeTurn
{
	LiveQuery  *q;
	int			nkeys;
	int			nchanges;		/* the changes its keys came from */
	int			nfolds;			/* the groups it read again; below zero for a plan that keeps none */
	double		move_us;		/* what moving its other groups' states took, and making their rows */
	double		fold_us;		/* what reading those groups again took */
	double		whole_us;		/* what reading every group at once took, in a turn that did; zero in any other */
	double		cpu_us;
	double		elapsed_us;
} ProbeTurn;

/* Set where a probe gives way to an invalidation, so that the runs it sends its queries to are counted as what an invalidation cost. */
static bool probe_met_invalidation = false;

/* The receiver of a fold's rows: each row of a group, into the aggregates kept for it (maintain.c). */
typedef struct FoldDest
{
	DestReceiver pub;
	KyberMaintEval *ev;
} FoldDest;

/* The fewest keys a probe sends to one executor as an array, rather than one at a time. */
#define PROBE_BATCH_MIN 4

/*
 * What a statement run under a capture of its own read (`others`, the capture's text of it), to be added to the query's read set once its turn's changes are worked out: a later change to any of it must reach the query, as a change to what its last run read does. Only what the read set does not hold already is added, and counted. False where the read set has no room for it, and a run makes it again.
 *
 * `whole` is for groups kept over joins, whose every table's change is a move: with no room left for the rows read, the tables read go in whole, a line each, after which nothing read of them is new. Every change to them then reaches the query, and one that is in no join row costs it a turn that finds none, where a run would cost it one for every commit that brings more rows than the read set has room for.
 */
static bool
note_read(LiveQuery *m, StringInfo others, List **whole, RowHash **pending, int *npending, int *pending_bytes, List **extend, List **extend_len)
{
	RowHash		h;
	StringInfoData set;
	int			j;

	if (others->len == 0)
		return true;
	h = kyber_row_hash(others->data, others->len);
	h.a ^= m->delta->drop_gen * UINT64CONST(0x9e3779b97f4a7c15);
	for (j = 0; j < m->delta->nothers; j++)
		if (m->delta->others[j].a == h.a && m->delta->others[j].b == h.b)
			return true;
	for (j = 0; j < *npending; j++)
		if ((*pending)[j].a == h.a && (*pending)[j].b == h.b)
			return true;
	initStringInfo(&set);
	kyber_capture_snapshot(&set);
	appendBinaryStringInfo(&set, others->data, others->len);
	if (kyber_decoder_novel(dctx, m->id, &set) > 0)
	{
		if (!extend_room(m->delta, *pending_bytes, set.len))
		{
			List	   *read = whole ? kyber_capture_relids(NULL, 0) : NIL;
			bool		any = false;
			ListCell   *lc;

			if (read == NIL)
			{
				pfree(set.data);
				return false;
			}
			/* Each table once a turn: the read set holds none of this until the turn's changes are worked out. */
			resetStringInfo(&set);
			kyber_capture_snapshot(&set);
			foreach(lc, read)
				if (!list_member_oid(*whole, lfirst_oid(lc)))
				{
					appendStringInfo(&set, "R %u C\n", lfirst_oid(lc));
					*whole = lappend_oid(*whole, lfirst_oid(lc));
					any = true;
				}
			list_free(read);
			if (!any || kyber_decoder_novel(dctx, m->id, &set) <= 0)
			{
				pfree(set.data);
				return true;
			}
		}
		*pending_bytes += set.len;
		*extend = lappend(*extend, set.data);
		*extend_len = lappend_int(*extend_len, set.len);
	}
	else
		pfree(set.data);
	*pending = *pending ? repalloc(*pending, sizeof(RowHash) * (*npending + 1)) : palloc(sizeof(RowHash));
	(*pending)[(*npending)++] = h;
	return true;
}

/* The scans a capture has counted of the driving tables, then of each joined table's, in that order. */
static void
probe_scans(DeltaPlan *plan, const Oid *driving, int ndriving, int *scans)
{
	int			s;

	scans[0] = kyber_capture_scans(driving, ndriving);
	for (s = 0; s < kyber_delta_nsec(plan); s++)
	{
		const Oid  *srels;
		int			nsrels = kyber_delta_sec_rels(plan, s, &srels);

		scans[s + 1] = kyber_capture_scans(srels, nsrels);
	}
}

/* The keys' values as one array of their type, in the current memory. */
static Datum
probe_key_array(KyberProbed *keys, int nkeys, Oid type)
{
	Datum	   *values = palloc(sizeof(Datum) * nkeys);
	int16		typlen;
	bool		typbyval;
	char		typalign;
	int			i;

	get_typlenbyvalalign(type, &typlen, &typbyval, &typalign);
	for (i = 0; i < nkeys; i++)
		values[i] = keys[i].values[0];
	return PointerGetDatum(construct_array(values, nkeys, type, typlen, typbyval, typalign));
}

static int
probed_cmp(const void *a, const void *b, void *arg)
{
	KyberProbed *keys = arg;

	return strcmp(keys[*(const int *) a].key, keys[*(const int *) b].key);
}

/*
 * A batch's rows, each under the key whose bytes its own key has, in the order they came: false when one has none of them, which only an index whose collation calls other bytes equal returns, and a run says what is so.
 */
static bool
group_probed(KyberProbed *keys, int nkeys, LiveResult *r, int nsort, int nsec)
{
	int		   *order = palloc(sizeof(int) * nkeys);
	int		   *of = palloc(sizeof(int) * Max(r->nrows, 1));
	int		   *fill = palloc0(sizeof(int) * nkeys);
	int			i,
				k;

	for (k = 0; k < nkeys; k++)
	{
		order[k] = k;
		keys[k].nrows = 0;
	}
	qsort_arg(order, nkeys, sizeof(int), probed_cmp, keys);
	for (i = 0; i < r->nrows; i++)
	{
		int			lo = 0,
					hi = nkeys;

		if (r->keys == NULL || r->keys[i] == NULL)
			return false;
		while (lo < hi)
		{
			int			mid = (lo + hi) / 2;
			int			cmp = strcmp(r->keys[i], keys[order[mid]].key);

			if (cmp == 0)
			{
				lo = mid;
				break;
			}
			if (cmp < 0)
				hi = mid;
			else
				lo = mid + 1;
		}
		if (lo >= nkeys || strcmp(r->keys[i], keys[order[lo]].key) != 0)
			return false;
		of[i] = order[lo];
		keys[of[i]].nrows++;
	}
	for (k = 0; k < nkeys; k++)
	{
		int			n = Max(keys[k].nrows, 1);

		keys[k].rows = palloc(sizeof(char *) * n);
		keys[k].keyed = palloc(sizeof(RowHash) * n);
		keys[k].hashes = r->digests ? palloc(sizeof(uint64) * n) : NULL;
		keys[k].keys = palloc(sizeof(char *) * n);
		keys[k].sort = palloc(sizeof(Datum) * (n * nsort + 1));
		keys[k].sortnull = palloc(sizeof(bool) * (n * nsort + 1));
		keys[k].sec_keys = r->sec_keys && nsec > 0 ? palloc(sizeof(char *) * n * nsec) : NULL;
	}
	for (i = 0; i < r->nrows; i++)
	{
		KyberProbed *pk = &keys[of[i]];
		int			at = fill[of[i]]++;

		pk->rows[at] = r->rows[i];
		pk->keyed[at] = r->hashes[i];
		if (pk->hashes)
			pk->hashes[at] = r->digests[i];
		pk->keys[at] = r->keys[i];
		if (nsort > 0)
		{
			memcpy(&pk->sort[at * nsort], &r->sort[i * nsort], sizeof(Datum) * nsort);
			memcpy(&pk->sortnull[at * nsort], &r->sortnull[i * nsort], sizeof(bool) * nsort);
		}
		if (pk->sec_keys)
			memcpy(&pk->sec_keys[at * nsec], &r->sec_keys[i * nsec], sizeof(char *) * nsec);
	}
	return true;
}

static bool
fold_receive(TupleTableSlot *slot, DestReceiver *self)
{
	kyber_maintain_fold_row(((FoldDest *) self)->ev, slot);
	return true;
}

static void
fold_startup(DestReceiver *self, int operation, TupleDesc desc)
{
}

static void
fold_noop(DestReceiver *self)
{
}

/* The receiver of every group's rows (kyber_maintain_whole_stmt). */
typedef struct WholeDest
{
	DestReceiver pub;
	KyberWholeFold *fold;
	bool		ok;
} WholeDest;

static bool
whole_receive(TupleTableSlot *slot, DestReceiver *self)
{
	WholeDest  *d = (WholeDest *) self;

	d->ok = kyber_whole_fold_row(d->fold, slot);
	return d->ok;
}

/* The receiver of the rows that say which group each row is in (kyber_members_stmt). */
typedef struct SeedDest
{
	DestReceiver pub;
	DeltaPlan  *plan;
	int			sec_idx;		/* -1 for the members, else the sublink table whose map it fills */
	KyberMembers *members;
	bool		ok;
} SeedDest;

static bool
seed_receive(TupleTableSlot *slot, DestReceiver *self)
{
	SeedDest   *d = (SeedDest *) self;

	d->ok = d->sec_idx < 0 ? kyber_members_seed_row(d->plan, d->members, slot) : kyber_corr_seed_row(d->plan, d->sec_idx, d->members, slot);
	return d->ok;
}

/*
 * Family probes. Queries of one kept plan differ only in their parameters, and a commit that reaches many of them names the same keys for each: a row entering every one of a thousand range queries is one change, probed a thousand times, by one executor rescanned for each with that query's parameters. A family probe answers them in one pass instead (kyber_family_probe_stmt): the probe over one row of parameters for each query, each row it returns tagged with its query. Queries whose changes the batch's snapshot shows alike, the same changes, are probed together, where there are FAMILY_PROBE_MIN of them or more and nothing sets them apart but their parameters: no setting of their own (a placeholder an identity reads), no table but the driving one, no group's states kept. What each gets is what its own probe returns, and goes through its own merge. A family probe is a statement of its own, so its first outcomes (kyber.delta_probation) are run and held against what it worked out, as a new classification's are, the run's result delivered; a run that checks an outcome on both probations counts for both, so a statement that meets many queries from its first commit is on probation once. Then the check period and the scrub check them, as any outcome of the path.
 */
#define FAMILY_PROBE_MIN 4
#define FAMILY_PROBE_GROUPS 8	/* sets of changes looked for in one batch's queries; the rest are probed alone */
#define FAMILY_PROBE_MAX_ROWS 65536	/* a pass that returns more is left, and its queries probed alone */
#define FAMILY_PROBE_ALONE (-1)	/* no family probe answered it: it is probed alone */
#define FAMILY_PROBE_RUNS (-2)	/* what the family probe found sends it to its run */

typedef struct FamilyAnswer
{
	int			nprobed;		/* its keys, or FAMILY_PROBE_ALONE or FAMILY_PROBE_RUNS */
	KyberProbed *keys;			/* each with the rows the family probe returned for it under that key */
	double		cpu_us;			/* its share of what the pass and its parting took */
} FamilyAnswer;

static uint64 family_probes = 0;
static uint64 family_probe_queries = 0; /* the turns that took a family probe's rows */

/*
 * Whether a probe's plan reads no stored relation but the driving table's own (its partitions, the table under a view), each once: a view's and a partitioned table's own entries hold nothing. A capture of such a probe records only what an uncaptured probe counts, the executors a function starts, so a family probe needs none. Nor does it read anything beside its driving tables for a later change there to reach its queries by (kyber_capture_others, ring_delta_note_captured): what it reads, the rows under its keys, its merge holds as a lone probe's does, and a function's executor sends its queries to runs.
 */
static bool
reads_only_driving(PlannedStmt *stmt, const Oid *driving, int ndriving)
{
	bool	   *seen = palloc0(sizeof(bool) * Max(ndriving, 1));
	ListCell   *lc;

	foreach(lc, stmt->rtable)
	{
		RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);
		int			i;

		if (rte->rtekind != RTE_RELATION || rte->relkind == RELKIND_VIEW || rte->relkind == RELKIND_PARTITIONED_TABLE)
			continue;
		for (i = 0; i < ndriving && driving[i] != rte->relid; i++)
			;
		if (i == ndriving || seen[i])
			return false;
		seen[i] = true;
	}
	return true;
}

/*
 * Probes the members a family probe can answer, before they take their turns (probe_prepare): each answered member's keys and the rows its probe would return under each, in `answers`, by its place in `members`; FAMILY_PROBE_ALONE for one to probe alone. `working` is set to the first of the family being probed, which an error the pass meets is charged to; the pass's own errors set *running, so that the caller takes its statement off family probes. Under a capture (`capture`, of a plan that reads only the driving table: reads_only_driving), the pass is left out of what it records, which is each member's own probes', and counts the executors a function starts as an uncaptured probe does.
 */
static void
probe_family(KeptPlan *k, LiveQuery *q, List *members, Snapshot snap, RowsDest *dest, DeltaEval *ev, FmgrInfo *in, Oid *ioparams,
			 PlannedStmt *stmt, List **rels, bool capture, FamilyAnswer *answers, volatile int *working, volatile bool *running)
{
	typedef struct FamilyGroup
	{
		List	   *visible;
		int		   *at;			/* its members' places in `members` */
		int			n;
	} FamilyGroup;
	FamilyGroup groups[FAMILY_PROBE_GROUPS];
	int			ngroups = 0;
	int			nmembers = list_length(members);
	int			nparams = q->nptypes;
	const AttrNumber *keyatts;
	const Oid  *keytypes;
	int			nkeys = kyber_delta_key(k->delta, &keyatts, &keytypes);
	int			nsort = kyber_delta_nsort(k->delta);
	ListCell   *lc;
	int			g,
				i,
				j;

	for (i = 0; i < nmembers; i++)
		answers[i].nprobed = FAMILY_PROBE_ALONE;
	/* Its members by the changes the snapshot shows them, which name the same keys where they are the same changes. */
	foreach(lc, members)
	{
		LiveQuery  *m = lfirst(lc);
		List	   *visible = NIL;
		ListCell   *cc;

		/* A map of its own, a group's members, can make its keys apart from another's (a sublink's rows are a secondary table's, which no family has). */
		if (!delta_usable(m) || m->delta->changes == NIL || m->delta->members != NULL)
			continue;
		foreach(cc, m->delta->changes)
			if (!XidInMVCCSnapshot(((KyberChange *) lfirst(cc))->xid, snap))
				visible = lappend(visible, lfirst(cc));
		if (visible == NIL)
			continue;
		for (g = 0; g < ngroups; g++)
		{
			ListCell   *a,
					   *b;
			bool		same = list_length(groups[g].visible) == list_length(visible);

			forboth(a, groups[g].visible, b, visible)
			{
				if (!same)
					break;
				same = lfirst(a) == lfirst(b);
			}
			if (same)
				break;
		}
		if (g == ngroups)
		{
			if (ngroups == FAMILY_PROBE_GROUPS)
				continue;
			groups[g].visible = visible;
			groups[g].at = palloc(sizeof(int) * nmembers);
			groups[g].n = 0;
			ngroups++;
		}
		else
			list_free(visible);
		groups[g].at[groups[g].n++] = foreach_current_index(lc);
	}
	for (g = 0; g < ngroups; g++)
	{
		FamilyGroup *fg = &groups[g];
		KyberProbed *keys = NULL;
		int			nprobed;
		bool		batch;
		PlannedStmt *fstmt;
		ParamListInfo fparams;
		FamilyDest	fd;
		QueryDesc  *fqd;
		LiveResult *r;
		bool		over;
		int			held;
		double		cpu_before;
		int		   *start;
		int		   *order;
		bool		was_capturing = false;
		int			saved_starts = 0;
		int			starts;
		char	  **rows;
		KyberRowHash *keyed;
		uint64	   *hashes;
		char	  **rkeys;
		Datum	   *sort;
		bool	   *sortnull;

		if (fg->n < FAMILY_PROBE_MIN)
			continue;
		/* On a standby the run that checks a probe must read its snapshot, which only the turn's own query's run does (probe_prepare): while on probation, a pass answers q alone, the rest probed alone as they would be without families. */
#ifdef KYBER_PROBATION
		if (in_recovery && kyber_delta_family_on_probation(k->delta) > 0 && fg->at[0] != 0)
			continue;
#endif
		cpu_before = worker_cpu_us();
		kyber_delta_eval_members(ev, NULL);
		kyber_delta_eval_corr(ev, NULL);
		nprobed = kyber_probe_keys(ev, fg->visible, &keys);
		if (nprobed <= 0)
			continue;
		batch = nprobed > 1;
		/* From its statement's making to its limits' check, an error is the family probe's own. */
		*running = true;
		fstmt = kyber_family_probe_stmt(k->delta, k->plan, nparams, q->ptypes, batch);
		if (fstmt == NULL)
		{
			*running = false;
			if (!kyber_delta_family_usable(k->delta))
				return;
			continue;
		}
		/* Each parameter as one array, a member's value at its place: of its type, or of its text where its type has no array type (an array's), which the probe reads back by the type's input function (kyber_family_probe_stmt). */
		fparams = makeParamList(nparams + nkeys);
		fparams->numParams = nparams + nkeys;
		for (j = 0; j < nparams; j++)
		{
			Datum	   *values = palloc(sizeof(Datum) * fg->n);
			bool	   *nulls = palloc(sizeof(bool) * fg->n);
			int			dims[1] = {fg->n};
			int			lbs[1] = {1};
			Oid			atype = get_array_type(q->ptypes[j]);
			Oid			etype = OidIsValid(atype) ? q->ptypes[j] : TEXTOID;
			int16		typlen;
			bool		typbyval;
			char		typalign;

			for (i = 0; i < fg->n; i++)
			{
				LiveQuery  *m = list_nth(members, fg->at[i]);

				nulls[i] = m->params[j] == NULL;
				if (nulls[i])
					values[i] = (Datum) 0;
				else if (OidIsValid(atype))
					values[i] = InputFunctionCall(&in[j], m->params[j], ioparams[j], -1);
				else
					values[i] = CStringGetTextDatum(m->params[j]);
			}
			get_typlenbyvalalign(etype, &typlen, &typbyval, &typalign);
			fparams->params[j].ptype = OidIsValid(atype) ? atype : TEXTARRAYOID;
			fparams->params[j].pflags = PARAM_FLAG_CONST;
			fparams->params[j].isnull = false;
			fparams->params[j].value = PointerGetDatum(construct_md_array(values, nulls, 1, dims, lbs, etype, typlen, typbyval, typalign));
		}
		if (batch)
		{
			fparams->params[nparams].ptype = kyber_delta_batch_type(k->delta);
			fparams->params[nparams].pflags = PARAM_FLAG_CONST;
			fparams->params[nparams].isnull = false;
			fparams->params[nparams].value = probe_key_array(keys, nprobed, keytypes[0]);
		}
		else
			for (j = 0; j < nkeys; j++)
			{
				fparams->params[nparams + j].ptype = keytypes[j];
				fparams->params[nparams + j].pflags = PARAM_FLAG_CONST;
				fparams->params[nparams + j].isnull = false;
				fparams->params[nparams + j].value = keys[0].values[j];
			}
		memset(&fd, 0, sizeof(fd));
		fd.pub.receiveSlot = family_receive;
		fd.pub.rStartup = family_startup;
		fd.pub.rShutdown = family_shutdown;
		fd.pub.rDestroy = rows_noop;
		fd.pub.mydest = DestTuplestore;
		fd.rows = dest;
		fd.nmembers = fg->n;
		dest->max_bytes = KYBER_FAMILY_MAX_BYTES;
		dest->over = false;
		*working = fg->at[0];
		if (capture)
			was_capturing = kyber_capture_pause(&saved_starts);
		held = kyber_capture_hold_starts();
		fqd = CreateQueryDesc(fstmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &fd.pub, fparams, NULL, 0);
		ExecutorStart(fqd, 0);
		kyber_capture_release_starts(held);
		ExecutorRun(fqd, ForwardScanDirection, FAMILY_PROBE_MAX_ROWS + 1
#if PG_VERSION_NUM < 180000
					,false
#endif
			);
		over = fqd->estate->es_processed > FAMILY_PROBE_MAX_ROWS;
		ExecutorFinish(fqd);
		ExecutorEnd(fqd);
		FreeQueryDesc(fqd);
#ifdef KYBER_FAULTS
		fault_pause(kyber_family_pause, "kyber.family_pause");
#endif
		family_probes++;
		check_rerun_limit();
		*running = false;
		starts = kyber_capture_starts();
		if (capture)
			kyber_capture_resume(was_capturing, saved_starts);
		if (probe_invalidated(batch_invalidations, stmt, q->ptypes, q->nptypes, starts > 0, rels))
		{
			probe_met_invalidation = true;
			elog(ERROR, "kyber: an invalidation that reaches the probe arrived during it");
		}
		/* An executor a function started, reading what no plan names: the statement's probes capture from now on, and these queries run, as a probe's query does (probe_prepare). */
		if (starts > 0)
		{
			kyber_delta_must_capture(k->delta);
			for (i = 0; i < fg->n; i++)
				answers[fg->at[i]].nprobed = FAMILY_PROBE_RUNS;
			return;
		}
		r = dest->result;
		if (fd.stray)
			kyber_delta_family_unusable(k->delta);
		/* Past what one pass may hold, or a row a probe cannot key: each probes alone, where a run says what is so. */
		if (over || dest->over || fd.stray || r->seed_failed)
			continue;

		/* Its rows by member, in the order they came, then each member's under its keys. */
		start = palloc0(sizeof(int) * (fg->n + 1));
		order = palloc(sizeof(int) * Max(r->nrows, 1));
		for (i = 0; i < r->nrows; i++)
			start[fd.ords[i] + 1]++;
		for (i = 0; i < fg->n; i++)
			start[i + 1] += start[i];
		{
			int		   *fill = palloc(sizeof(int) * fg->n);

			memcpy(fill, start, sizeof(int) * fg->n);
			for (i = 0; i < r->nrows; i++)
				order[fill[fd.ords[i]]++] = i;
		}
		rows = palloc(sizeof(char *) * Max(r->nrows, 1));
		keyed = palloc(sizeof(KyberRowHash) * Max(r->nrows, 1));
		hashes = palloc(sizeof(uint64) * Max(r->nrows, 1));
		rkeys = palloc(sizeof(char *) * Max(r->nrows, 1));
		sort = palloc(sizeof(Datum) * (Max(r->nrows, 1) * nsort + 1));
		sortnull = palloc(sizeof(bool) * (Max(r->nrows, 1) * nsort + 1));
		for (i = 0; i < r->nrows; i++)
		{
			int			from = order[i];

			rows[i] = r->rows[from];
			keyed[i] = r->hashes[from];
			hashes[i] = r->digests[from];
			rkeys[i] = r->keys[from];
			if (nsort > 0)
			{
				memcpy(&sort[i * nsort], &r->sort[from * nsort], sizeof(Datum) * nsort);
				memcpy(&sortnull[i * nsort], &r->sortnull[from * nsort], sizeof(bool) * nsort);
			}
		}
		for (i = 0; i < fg->n; i++)
		{
			LiveQuery  *m = list_nth(members, fg->at[i]);
			KyberProbed *mk = palloc(sizeof(KyberProbed) * nprobed);
			int			from = start[i];
			int			n = start[i + 1] - from;
			Size		bytes = 0;

			memcpy(mk, keys, sizeof(KyberProbed) * nprobed);
			for (j = 0; j < n && m->max_bytes > 0; j++)
				bytes += strlen(rows[from + j]);
			/* Past its own limit on bytes, as its probe would have stopped: it runs. */
			if (m->max_bytes > 0 && bytes > (Size) m->max_bytes)
			{
				answers[fg->at[i]].nprobed = FAMILY_PROBE_RUNS;
				continue;
			}
			if (!batch)
			{
				mk[0].nrows = n;
				mk[0].rows = &rows[from];
				mk[0].keyed = &keyed[from];
				mk[0].hashes = &hashes[from];
				mk[0].keys = &rkeys[from];
				mk[0].sort = &sort[from * nsort];
				mk[0].sortnull = &sortnull[from * nsort];
				mk[0].sec_keys = NULL;
			}
			else
			{
				LiveResult	part;

				memset(&part, 0, sizeof(part));
				part.nrows = n;
				part.rows = &rows[from];
				part.hashes = &keyed[from];
				part.digests = &hashes[from];
				part.keys = &rkeys[from];
				part.sort = &sort[from * nsort];
				part.sortnull = &sortnull[from * nsort];
				if (!group_probed(mk, nprobed, &part, nsort, 0))
					continue;
			}
			answers[fg->at[i]].nprobed = nprobed;
			answers[fg->at[i]].keys = mk;
		}
		{
			double		share = (worker_cpu_us() - cpu_before) / fg->n;

			for (i = 0; i < fg->n; i++)
				answers[fg->at[i]].cpu_us = share;
		}
#ifdef KYBER_PROBATION
		if (in_recovery && kyber_delta_family_on_probation(k->delta) > 0)
			for (i = 1; i < fg->n; i++)
				if (answers[fg->at[i]].nprobed >= 0)
					answers[fg->at[i]].nprobed = FAMILY_PROBE_ALONE;
#endif
	}
}

static bool
probe_prepare(KeptPlan *k, LiveQuery *q, Snapshot snap, MemoryContext batch, bool seed)
{
	MemoryContext old = CurrentMemoryContext;
	ResourceOwner owner = CurrentResourceOwner;
	List	   *members;
	bool		was_read_only = XactReadOnly;
	int			level = in_recovery ? NewGUCNestLevel() : 0;
	volatile int working = 0;
	volatile int consumed = 0;
	volatile bool whole = true;
	volatile bool family_running = false;	/* a family probe's executor runs (probe_family) */
	KyberMembers *volatile seeding = NULL;	/* a map being filled, for the catch to free */
	LiveQuery  *volatile registering = NULL;	/* the query whose reads are joining its read set */
	bool		put_off = false;
	MemoryContext cxt = AllocSetContextCreate(batch, "kyber probes", ALLOCSET_DEFAULT_SIZES);

	probe_met_invalidation = false;
	MemoryContextSwitchTo(batch);
	/* A seeding is q's alone, and leaves the batch's turns as they are. */
	if (seed)
		members = list_make1(q);
#ifdef KYBER_PROBATION
	/* On a standby a query on probation is probed alone: the run that checks its probes must read their snapshot, and a standby keeps one only for the turn that took it (run_batch). */
	else if (in_recovery && kyber_delta_on_probation(k->delta) > 0)
	{
		members = list_make1(q);
		k->delta_batch = list_delete_ptr(k->delta_batch, q);
	}
#endif
	else
	{
		members = lcons(q, list_delete_ptr(list_copy(k->delta_batch), q));
		list_free(k->delta_batch);
		k->delta_batch = NIL;
	}
	MemoryContextSwitchTo(old);
	XactReadOnly = true;
	if (!in_recovery)
		BeginInternalSubTransaction(NULL);
	MemoryContextSwitchTo(cxt);
	PG_TRY();
	{
		Oid			save_user;
		int			save_sec;
		int			i;
		uint64		seen;
		CachedPlan *cplan;
		PlannedStmt *stmt;
		bool		can_share;
		bool		alone;
		bool		capture;
		RowsDest	dest;
		ListCell   *lc;
		ParamListInfo params;
		FmgrInfo   *in;
		Oid		   *ioparams;
		int		   *identity;
		int			nidentity = 0;
		QueryDesc  *qd;
		DeltaEval  *ev;
		int			no_param;
		bool		ran = false;
		bool		qran = false;
		Oid			batch_type = kyber_delta_batch_type(k->delta);
		PlannedStmt *bstmt = NULL;
		QueryDesc  *bqd = NULL;
		int			bno_param = 0;
		bool		bran = false;
		int			qscans[KYBER_DELTA_MAX_SEC + 1] = {0};
		int			bscans[KYBER_DELTA_MAX_SEC + 1] = {0};
		bool		batch_run;
		const AttrNumber *keyatts;
		const Oid  *keytypes;
		int			nkeys;
		Oid			relid = kyber_delta_relid(k->delta);
		const Oid  *driving;
		int			ndriving = kyber_delta_driving(k->delta, &driving);
		StringInfoData others;
		List	   *rels = NIL;
		ProbeTurn  *turns = palloc0(sizeof(ProbeTurn) * list_length(members));
		int			nturns = 0;
		KyberMaintEval *kept = NULL;
		bool		joins = false;	/* its groups are kept over its joins: they are moved by join rows, and read under a capture */
		PlannedStmt *input = NULL;
		TupleDesc	probed_desc = NULL;
		FoldDest	fold;
		instr_time	probes_started;
		instr_time	prepare_started;
		double		members_elapsed = 0;
		double		batch_cpu = worker_cpu_us();
		double		members_cpu = 0;
		double		turn_ended = 0;
		bool		one_member = list_length(members) == 1;
		FamilyAnswer *answers = NULL;	/* what family probes found, by place in members; NULL for none */
		int			nfamily = 0;	/* turns a family probe answered, which the cap on probes does not count */
		uint64		offs = one_offs;
		double		delay_started;

		INSTR_TIME_SET_CURRENT(prepare_started);
		delay_started = run_delay_us();
		enter_role(q, &save_user, &save_sec);
		apply_settings(q);
		/* What a capture sets is what every plan of a run is made under, this one's and the generic plan's among them. */
		kyber_capture_begin();
#ifdef KYBER_FAULTS
		/* The activity counts the stops. */
		if (kyber_probe_pause > 0)
		{
			static int	pauses = 0;
			char		activity[64];
			TimestampTz until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), kyber_probe_pause);
			long		left;

			snprintf(activity, sizeof(activity), "kyber.probe_pause %d", ++pauses);
			pgstat_report_activity(STATE_RUNNING, activity);
			pgstat_report_wait_start(WAIT_EVENT_PG_SLEEP);
			/* For its whole time, as fault_pause's: pg_usleep returns early at any signal, the timer of a wait a commit ended among them (wait_latch). */
			while (!ProcDiePending && (left = TimestampDifferenceMilliseconds(GetCurrentTimestamp(), until)) > 0)
				pg_usleep(left * 1000L);
			pgstat_report_wait_end();
		}
		/* A query this probe was to work out left the path earlier in the batch, as a run that keeps no seed leaves it, and the probe gives way. */
		if (probe_faults_left > 0 && list_length(members) > 1)
		{
			probe_faults_left--;
			delta_leave(llast(members));
			elog(ERROR, "kyber: a planted fault: a query of this probe left the path");
		}
#endif
		/* Armed after a test's pause, which is no time the probe spent. */
		arm_probe_limits(q);
		AcceptInvalidationMessages();
		if (!kept_verified(k))
			verify_kept_types(q, cxt, invalidations);
		prepare_kept_plan(q);
		/* The plan cache revalidates the plan, inside the limits, and takes its locks. */
		cplan = SPI_plan_get_cached_plan(k->plan);
		AcceptInvalidationMessages();
		seen = invalidations;
		if (cplan == NULL || !kyber_delta_tie(k->delta, k->plan))
		{
			probe_met_invalidation = true;
			elog(ERROR, "kyber: the statement's classification is not current");
		}
		stmt = kyber_probe_stmt(k->delta, k->plan, q->nptypes);
		foreach(lc, stmt->rtable)
		{
			RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

			if ((rte->rtekind == RTE_RELATION || (rte->rtekind == RTE_SUBQUERY && OidIsValid(rte->relid))) && rte->rellockmode != NoLock)
				LockRelationOid(rte->relid, rte->rellockmode);
		}
#ifdef KYBER_FAULTS
		if (in_recovery && kyber_standby_pause > 0)
			DirectFunctionCall1(pg_sleep, Float8GetDatum(kyber_standby_pause / 1000.0));
#endif
		/* Its locks held, before it reads: whatever reaches it since the batch's snapshot, a TRUNCATE's or a rewrite's among them, sends it to a run. That covers the types verified and the plan revalidated since, which only such a message can make stale. */
		if (probe_invalidated(batch_invalidations, stmt, q->ptypes, q->nptypes, false, &rels))
		{
			probe_met_invalidation = true;
			elog(ERROR, "kyber: a relation the probe reads, or the catalog, changed since the batch's snapshot, perhaps by a TRUNCATE it does not show");
		}
		can_share = kyber_plan_shares_a_run(stmt);
		for (i = 0; i < q->nptypes && can_share; i++)
			can_share = parameter_runs_no_check(q->ptypes[i]);
		/* A plan that calls a function of the database's own, or a domain's check, a parameter's among them, serves q's keys alone, in this subtransaction of q's (on a standby, at this nest level of q's): the others probe in their own turns. */
		alone = !can_share && kyber_plan_probes_alone(stmt);
		if (!can_share && !alone)
		{
			kyber_delta_unprobeable(k->delta);
			elog(ERROR, "kyber: this probe's plan needs an executor per key");
		}
		whole = false;
		/*
		 * A plan of the driving table alone reads nothing else through its own nodes, and a capture of it would record only what the merge reads from its rows: it goes uncaptured, which costs a probe less. A function can still read a table through an executor of its own (a PL/pgSQL function's query, or table_to_xml of a regclass column, over SPI), which no plan names: every executor started under an uncaptured probe is counted, and one sends its query to a run and the statement's probes to capturing.
		 */
		/* On the ring, what a probe reads beside its driving tables reaches its query by its WatchLocks (ring_probe_watches), as a capture extends a read set on logical decoding. */
		capture = kyber_delta_captures(k->delta) || kyber_delta_nsec(k->delta) > 0 || !(list_length(stmt->relationOids) == 1 && linitial_oid(stmt->relationOids) == relid);
		if (!capture)
			kyber_capture_reset();
		nkeys = kyber_delta_key(k->delta, &keyatts, &keytypes);
		params = makeParamList(q->nptypes + nkeys);
		in = palloc(sizeof(FmgrInfo) * Max(q->nptypes, 1));
		ioparams = palloc(sizeof(Oid) * Max(q->nptypes, 1));
		identity = palloc(sizeof(int) * Max(q->nsettings, 1));
		params->numParams = q->nptypes + nkeys;
		for (i = 0; i < q->nptypes; i++)
		{
			Oid			input;

			getTypeInputInfo(q->ptypes[i], &input, &ioparams[i]);
			fmgr_info(input, &in[i]);
			params->params[i].ptype = q->ptypes[i];
			params->params[i].pflags = PARAM_FLAG_CONST;
			params->params[i].isnull = q->params[i] == NULL;
			params->params[i].value = q->params[i] ? InputFunctionCall(&in[i], q->params[i], ioparams[i], -1) : (Datum) 0;
		}
		for (i = 0; i < nkeys; i++)
		{
			params->params[q->nptypes + i].ptype = keytypes[i];
			params->params[q->nptypes + i].pflags = PARAM_FLAG_CONST;
			params->params[q->nptypes + i].isnull = false;
			params->params[q->nptypes + i].value = (Datum) 0;
		}
		if (k->any_identity)
			for (i = 0; i + 1 < q->nsettings; i += 2)
				if (q->settings[i] && q->settings[i + 1] && (GetConfigOptionFlags(q->settings[i], true) & GUC_CUSTOM_PLACEHOLDER))
					identity[nidentity++] = i;
		memset(&dest, 0, sizeof(dest));
		dest.pub.receiveSlot = rows_receive;
		dest.pub.rStartup = rows_startup;
		dest.pub.rShutdown = rows_shutdown;
		dest.pub.rDestroy = rows_noop;
		dest.pub.mydest = DestTuplestore;
		dest.keep = cxt;
		dest.row = row_cxt;
		dest.seed = k->delta;
		dest.has_visible_ncols = true;
		dest.visible_ncols = kyber_delta_visible_ncols(k->delta);
		dest.nsec = kyber_delta_nsec(k->delta);
		dest.plan = k->plan;
#ifdef KYBER_FAULTS
		dest.fault = true;
#endif
		ev = kyber_delta_eval_begin(k->delta, q->nptypes, q->ptypes);
		/*
		 * An aggregate statement whose groups' aggregates are kept: a key's row comes from them, and the probe's executor stays unrun (maintain.c). Its expressions read nothing but the row, so nothing of it is a capture's. Over joins they are kept under a capture all the same: what moves and makes them are statements of their own, each run under a capture of its own, whose reads join the read set (note_read). On the commit ring nothing a probe reads is registered that way, and such a statement's groups are probed.
		 */
		joins = capture && !using_core_ring && kyber_delta_keeps_joins(k->delta);
		if ((!capture || joins) && kyber_delta_maintain(k->delta) != NULL)
		{
			input = kyber_maintain_stmt(k->delta, k->plan, q->nptypes, 0);
			probed_desc = ExecCleanTypeFromTL(stmt->planTree->targetlist);
			kept = kyber_maintain_begin(kyber_delta_maintain(k->delta), k->delta, kyber_delta_desc(k->delta), probed_desc, params);
			memset(&fold, 0, sizeof(fold));
			fold.pub.receiveSlot = fold_receive;
			fold.pub.rStartup = fold_startup;
			fold.pub.rShutdown = fold_noop;
			fold.pub.rDestroy = fold_noop;
			fold.pub.mydest = DestTuplestore;
			fold.ev = kept;
		}
		qd = CreateQueryDesc(stmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &dest.pub, params, NULL, 0);
		ExecutorStart(qd, EXEC_FLAG_REWIND);
		/* What each executor's own plan scans of a table, which a capture counts across both, and so each's runs count without the other's. */
		if (capture)
			probe_scans(k->delta, driving, ndriving, qscans);
		/* An executor a function starts reads what no plan names: counted under every probe. */
		kyber_capture_count_starts(true);
		no_param = list_length(stmt->paramExecTypes);
		initStringInfo(&others);
		/* The queries a family probe answers, in one pass for each set of changes: what sets them apart is only their parameters. */
		if (!seed && can_share && (!capture || (!kyber_delta_captures(k->delta) && reads_only_driving(stmt, driving, ndriving))) && kept == NULL &&
			nidentity == 0 && q->nptypes > 0 && !kyber_delta_grouped(k->delta) && kyber_delta_nsec(k->delta) == 0 && kyber_delta_family_usable(k->delta) &&
			list_length(members) >= FAMILY_PROBE_MIN)
		{
			answers = palloc(sizeof(FamilyAnswer) * list_length(members));
			probe_family(k, q, members, snap, &dest, ev, in, ioparams, stmt, &rels, capture, answers, &working, &family_running);
		}
		/* The cap on the probes' time (KYBER_FAMILY_MAX_MS) is on those made turn by turn: what the family probe took is spent whatever the turns do. */
		INSTR_TIME_SET_CURRENT(probes_started);
		/*
		 * The probes: as many as what follows them can deliver before the batch's caps, the rest for their own turns. What each turn cost is read off the worker's CPU clock, whose reading is a system call: a turn's end is the next one's start, and a batch of one turn reads only the batch's.
		 */
		foreach(lc, members)
		{
			LiveQuery  *m = lfirst(lc);
			List	   *visible = NIL;
			List	   *sec_visible[KYBER_DELTA_MAX_SEC] = {NIL};
			bool		any_sec_visible = false;
			int			nsec = kyber_delta_nsec(k->delta);
			ListCell   *cc;
			KyberProbed *keys = NULL;
			int			nprobed;
			KyberProbed *own_keys = NULL;	/* the turn's own keys, then the reserve's rows probed after them; NULL before that pass */
			int			nown = 0;
			DeltaFill	fill = {NULL, 0, 0};
			bool		reserve_turn;
			bool		answered = true;
			uint64		folds_before = folds;
			instr_time	moving;
			instr_time	folding;
			double		whole_us = 0;
			List	   *extend = NIL;
			List	   *extend_len = NIL;
			List	   *read_whole = NIL;	/* the tables this turn's reads put in the read set whole (note_read) */
			RowHash    *pending_others = NULL;
			int			npending = 0;
			int			pending_bytes = 0;
			int			at = foreach_current_index(lc);
			bool		fam = answers != NULL && answers[at].nprobed != FAMILY_PROBE_ALONE;
			bool		joined = false;	/* this turn's changes are in its groups' join rows (kyber_maintain_delta_row): the groups are moved by them */
			double		member_cpu = fam || one_member ? 0 : turn_ended > 0 ? turn_ended : worker_cpu_us();
			instr_time	member_started;
#if HAVE_KYBER_CORE
			bool		recording = false;
#endif
#if RING_PROBE_WATCHES
			bool		sec_probed = false;
#endif
			int			j,
						s;

			turn_ended = 0;
			INSTR_TIME_SET_ZERO(moving);
			INSTR_TIME_SET_ZERO(folding);

			INSTR_TIME_SET_CURRENT(member_started);
			/* Not a turn at its changes: the statements that say which group each of its rows is in, and each row's values on a sublink table's equalities, at the snapshot of the run it has just had. */
			if (seed)
			{
				DeltaQuery *d = q->delta;
				int			target;
				/* Under a classification its maps were not weighed under yet, each it could hold is made now where it is cheap, needed or not. */
				bool		eager = d != NULL && (d->eager_plan != k->delta || d->eager_gen != kyber_delta_gen(k->delta));

				if (eager)
				{
					d->eager_plan = k->delta;
					d->eager_gen = kyber_delta_gen(k->delta);
					d->eager_skip = 0;
				}

				/* Maps made under another classification say nothing under this one. */
				for (target = 0; d != NULL && target < KYBER_DELTA_MAX_SEC; target++)
					if (d->corr[target] != NULL && (d->corr_plan != k->delta || d->corr_gen != kyber_delta_gen(k->delta)))
					{
						kyber_members_free(d->corr[target]);
						d->corr[target] = NULL;
					}
				for (target = -1; d != NULL && target < nsec; target++)
				{
					SeedDest	sd;
					QueryDesc  *sqd;
					PlannedStmt *mstmt;
					int			saved_starts;
					bool		was_capturing;

					bool		wanted;

					if (target < 0 ? d->members != NULL || d->members_full || !kyber_delta_remembers(k->delta) :
						d->corr[target] != NULL || d->corr_full || !d->corr_on[target] || !kyber_delta_sec_mappable(k->delta, target))
						continue;
					wanted = (target < 0 ? d->want_members : d->want_corr) && !(d->eager_skip & (1 << (target + 1)));
					if (!wanted && !eager)
						continue;
					mstmt = target < 0 ? kyber_members_stmt(k->delta, k->plan, q->nptypes) : kyber_corr_stmt(k->delta, target, k->plan, q->nptypes);
					if (!wanted && !eager_cheap(mstmt, d->run_cost))
					{
						d->eager_skip |= 1 << (target + 1);
						continue;
					}
					was_capturing = kyber_capture_pause(&saved_starts);
					memset(&sd, 0, sizeof(sd));
					sd.pub.receiveSlot = seed_receive;
					sd.pub.rStartup = fold_startup;
					sd.pub.rShutdown = fold_noop;
					sd.pub.rDestroy = fold_noop;
					sd.pub.mydest = DestTuplestore;
					sd.plan = k->delta;
					sd.sec_idx = target;
					sd.members = kyber_members_make(q->cxt);
					sd.ok = true;
					/* The statement may be cancelled or time out: the catch below frees what it had filled. */
					seeding = sd.members;
					sqd = CreateQueryDesc(mstmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &sd.pub, params, NULL, 0);
					ExecutorStart(sqd, 0);
					ExecutorRun(sqd, ForwardScanDirection, 0
#if PG_VERSION_NUM < 180000
								,false
#endif
						);
					ExecutorFinish(sqd);
					ExecutorEnd(sqd);
					FreeQueryDesc(sqd);
					seeding = NULL;
					kyber_capture_resume(was_capturing, saved_starts);
					MemoryContextSwitchTo(cxt);
					check_rerun_limit();
					if (sd.ok && !probe_invalidated(batch_invalidations, stmt, q->ptypes, q->nptypes, false, &rels))
					{
						/* A map made before a change needed it is kept as one a change needed is: made again after a run that cannot keep it. */
						if (target < 0)
						{
							d->members = sd.members;
							d->members_plan = k->delta;
							d->members_gen = kyber_delta_gen(k->delta);
							d->want_members = true;
						}
						else
						{
							d->corr[target] = sd.members;
							d->corr_plan = k->delta;
							d->corr_gen = kyber_delta_gen(k->delta);
							d->want_corr = true;
						}
						member_seeds++;
					}
					else
					{
						kyber_members_free(sd.members);
						if (!sd.ok && target < 0)
							d->members_full = true;
						else if (!sd.ok)
							d->corr_full = true;
						break;
					}
				}
				break;
			}
			if ((!fam && nturns - nfamily >= KYBER_FAMILY_MAX_QUERIES) || (alone && foreach_current_index(lc) > 0))
				break;
			/* A member the family probe answered is not put off at the cap: its turn only merges, and its own would probe it again. */
			if (nturns > 0 && !fam)
			{
				instr_time	since;

				INSTR_TIME_SET_CURRENT(since);
				INSTR_TIME_SUBTRACT(since, probes_started);
				if (INSTR_TIME_GET_MILLISEC(since) >= KYBER_FAMILY_MAX_MS)
					break;
			}
			working = foreach_current_index(lc);
			consumed = working + 1;
			rerun_query = m;
			if (!delta_usable(m))
				continue;
			foreach(cc, m->delta->changes)
				if (!XidInMVCCSnapshot(((KyberChange *) lfirst(cc))->xid, snap))
					visible = lappend(visible, lfirst(cc));
			for (s = 0; s < nsec; s++)
			{
				foreach(cc, m->delta->sec_changes[s])
					if (!XidInMVCCSnapshot(((KyberChange *) lfirst(cc))->xid, snap))
					{
						sec_visible[s] = lappend(sec_visible[s], lfirst(cc));
						any_sec_visible = true;
					}
			}
			if (visible == NIL && !any_sec_visible)
				continue;
			/* What its family's probe found sends it to its run. */
			if (fam && answers[at].nprobed == FAMILY_PROBE_RUNS)
			{
				m->delta->rerun = true;
				continue;
			}
			/* Its rows by key and by place, which what follows finds the rows a change names through. */
			kept_index(m);
			/* A member a family probe answered has its rows: its merge runs under the limits the pass ran under. */
			if (m != q && !fam)
			{
				arm_probe_limits(m);
				for (j = 0; j < nidentity; j++)
					(void) set_config_option(m->settings[identity[j]], m->settings[identity[j] + 1], PGC_USERSET, PGC_S_SESSION, GUC_ACTION_LOCAL, true, ERROR, false);
				for (j = 0; j < m->nptypes; j++)
				{
					params->params[j].isnull = m->params[j] == NULL;
					params->params[j].value = m->params[j] ? InputFunctionCall(&in[j], m->params[j], ioparams[j], -1) : (Datum) 0;
				}
			}
			/* Its own limit, and only its own probes past it: a member before it that went past sent only itself to its run. */
			dest.max_bytes = (Size) m->max_bytes;
			dest.over = false;
			kyber_delta_eval_members(ev, m->delta->members);
			kyber_delta_eval_corr(ev, m->delta->corr);
			if (fam)
			{
				nprobed = answers[at].nprobed;
				keys = answers[at].keys;
				probes += nprobed;
			}
			else
				nprobed = visible != NIL ? kyber_probe_keys(ev, visible, &keys) : 0;
			if (nprobed < 0)
				answered = false;
			/* An old row whose group nothing said: its members would have, and its run is followed by their making. */
			if (kyber_delta_eval_missed(ev))
			{
				m->delta->want_members = true;
				m->delta->eager_skip &= ~1;
			}
			/*
			 * Groups kept over joins, and a turn that changed one table of them alone, each change saying its row whole: the groups are moved by the join rows each changed row was in and is in, which the statement says with that table the distinct rows the changes take away and add (kyber_image_stmt), run once for them all. Every other table is as it was before the turn, so those join rows are the whole of what changed. Anything less (two tables changed, an old row the log does not hold, more join rows than the turn may take) leaves the turn to what follows: the groups the changes reach are named and read again.
			 */
			if (joins)
				kyber_maintain_delta_reset(kept);
			if (joins && answered)
			{
				List	   *changed = visible;
				int			which = -1;
				int			tables = visible != NIL ? 1 : 0;
				KyberProbed *sets = NULL;
				int			nsets = -1;

				for (s = 0; s < nsec; s++)
					if (sec_visible[s] != NIL)
					{
						tables++;
						which = s;
						changed = sec_visible[s];
					}
				if (tables == 1)
					nsets = kyber_image_sets(ev, which, changed, &sets);
				if (nsets >= 0)
				{
					SecKeyDest	jdest;
					PlannedStmt *istmt = kyber_image_stmt(k->delta, which, k->plan, q->nptypes);
					const Oid  *itypes;
					const Oid  *iarrays;
					int			inparams = kyber_image_params(k->delta, which, &itypes, &iarrays);
					ParamListInfo iparams = makeParamList(q->nptypes + inparams + 1);
					QueryDesc  *iqd;
					instr_time	rows_started;
					instr_time	rows_ended;
					Datum	   *column = palloc(sizeof(Datum) * Max(nsets, 1));
					bool	   *absent = palloc(sizeof(bool) * Max(nsets, 1));
					int			nrows = 0;
					int			lower = 1;
					bool		ok = true;
					int			kidx;

					INSTR_TIME_SET_CURRENT(rows_started);
					memset(&jdest, 0, sizeof(jdest));
					jdest.pub.receiveSlot = seckey_receive;
					jdest.pub.rStartup = seckey_startup;
					jdest.pub.rShutdown = seckey_noop;
					jdest.pub.rDestroy = seckey_noop;
					jdest.pub.mydest = DestTuplestore;
					jdest.plan = k->delta;
					jdest.cxt = cxt;
					jdest.cap = Max(Max(nprobed, 0) * 2, 16);
					jdest.keys = palloc0(sizeof(KyberProbed) * jdest.cap);
					jdest.max_keys = delta_cap(m);
					jdest.kept = kept;
					kyber_keyset_init(&jdest.seen);
					if (nprobed > 0)
					{
						memcpy(jdest.keys, keys, sizeof(KyberProbed) * nprobed);
						jdest.nkeys = nprobed;
						for (i = 0; i < nprobed; i++)
							(void) kyber_keyset_add(&jdest.seen, jdest.keys[i].key);
					}
					jdest.ndrv_keys = nkeys;
					for (kidx = 0; kidx < nkeys; kidx++)
					{
						Oid			fn;
						bool		varlena;

						getTypeBinaryOutputInfo(keytypes[kidx], &fn, &varlena);
						fmgr_info_cxt(fn, &jdest.send[kidx], cxt);
						get_typlenbyval(keytypes[kidx], &jdest.typlen[kidx], &jdest.typbyval[kidx]);
					}
					/* The rows, a column an array, and how many times each counts. A row a change leaves as it found it, in every column the statement reads, is in the join rows it was in, and is left out. */
					iparams->numParams = q->nptypes + inparams + 1;
					for (j = 0; j < q->nptypes; j++)
						iparams->params[j] = params->params[j];
					for (j = 0; j <= inparams; j++)
					{
						Oid			type = j < inparams ? itypes[j] : INT8OID;
						int16		typlen;
						bool		typbyval;
						char		typalign;

						nrows = 0;
						for (i = 0; i < nsets; i++)
						{
							if (sets[i].net == 0)
								continue;
							column[nrows] = j < inparams ? sets[i].values[j] : Int64GetDatum((int64) sets[i].net);
							absent[nrows] = j < inparams && ((sets[i].nulls >> j) & 1);
							nrows++;
						}
						get_typlenbyvalalign(type, &typlen, &typbyval, &typalign);
						iparams->params[q->nptypes + j].ptype = j < inparams ? iarrays[j] : INT8ARRAYOID;
						iparams->params[q->nptypes + j].pflags = PARAM_FLAG_CONST;
						iparams->params[q->nptypes + j].isnull = false;
						iparams->params[q->nptypes + j].value = PointerGetDatum(construct_md_array(column, absent, 1, &nrows, &lower, type, typlen, typbyval, typalign));
					}
					if (nrows > 0)
					{
						kyber_capture_push();
						iqd = CreateQueryDesc(istmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &jdest.pub, iparams, NULL, 0);
						ExecutorStart(iqd, 0);
						ExecutorRun(iqd, ForwardScanDirection, (uint64) jdest.max_keys + 1
#if PG_VERSION_NUM < 180000
									,false
#endif
							);
						MemoryContextSwitchTo(cxt);
						/* More join rows than the turn may take, or a group it cannot name. */
						if (jdest.overflow || iqd->estate->es_processed > (uint64) jdest.max_keys)
							ok = false;
						ExecutorFinish(iqd);
						ExecutorEnd(iqd);
						FreeQueryDesc(iqd);
						MemoryContextSwitchTo(cxt);
						check_rerun_limit();
						if (probe_invalidated(batch_invalidations, stmt, q->ptypes, q->nptypes, kyber_capture_starts() > 1, &rels))
						{
							kyber_capture_pop();
							probe_met_invalidation = true;
							elog(ERROR, "kyber: an invalidation that reaches the probe arrived during it");
						}
						if (kyber_capture_refused())
						{
							kyber_capture_pop();
							elog(ERROR, "kyber: a probe was refused");
						}
						/* An executor a function started read what no capture names. */
						if (kyber_capture_starts() > 1)
							ok = false;
						resetStringInfo(&others);
						kyber_capture_others(&others, NULL, 0);
						if (ok && !note_read(m, &others, &read_whole, &pending_others, &npending, &pending_bytes, &extend, &extend_len))
							ok = false;
						kyber_capture_pop();
					}
					INSTR_TIME_SET_CURRENT(rows_ended);
					if (ok)
					{
						joined = true;
						keys = jdest.keys;
						nprobed = jdest.nkeys;
						INSTR_TIME_ACCUM_DIFF(moving, rows_ended, rows_started);
					}
					else
						kyber_maintain_delta_reset(kept);
				}
			}
#if RING_PROBE_WATCHES
			/* On the ring, what its probes read takes WatchLocks, installed beside its run's once its turn is answered (ring_probe_watches). */
			recording = using_core_ring && capture && !fam && answered;
			if (recording)
				KyberWatchBeginRecord((uint64) m->id, MyDatabaseId);
#endif
			/* Expand any secondary (joined) table changes into affected driving keys (held matches + secondary probe). */
			if (answered && any_sec_visible && !joined)
			{
				SecKeyDest	sdest;
				int			moved_secs = 0;
				int			kidx;

				memset(&sdest, 0, sizeof(sdest));
				sdest.pub.receiveSlot = seckey_receive;
				sdest.pub.rStartup = seckey_startup;
				sdest.pub.rShutdown = seckey_noop;
				sdest.pub.rDestroy = seckey_noop;
				sdest.pub.mydest = DestTuplestore;
				sdest.plan = k->delta;
				sdest.cxt = cxt;
				sdest.cap = Max(nprobed * 2, 16);
				sdest.keys = palloc0(sizeof(KyberProbed) * sdest.cap);
				sdest.max_keys = delta_cap(m);
				kyber_keyset_init(&sdest.seen);
				if (nprobed > 0)
				{
					memcpy(sdest.keys, keys, sizeof(KyberProbed) * nprobed);
					sdest.nkeys = nprobed;
					for (i = 0; i < nprobed; i++)
						(void) kyber_keyset_add(&sdest.seen, sdest.keys[i].key);
				}
				sdest.ndrv_keys = nkeys;
				for (kidx = 0; kidx < nkeys; kidx++)
				{
					Oid			fn;
					bool		varlena;

					getTypeBinaryOutputInfo(keytypes[kidx], &fn, &varlena);
					fmgr_info_cxt(fn, &sdest.send[kidx], cxt);
					get_typlenbyval(keytypes[kidx], &sdest.typlen[kidx], &sdest.typbyval[kidx]);
				}
				for (s = 0; s < nsec && answered; s++)
				{
					KyberProbed *skeys = NULL;
					int			nskeys;
					PlannedStmt *sstmt;
					ParamListInfo sparams;
					const Oid  *stypes;
					int			snkeys;
					QueryDesc  *sqd;
					int			sno_param;
					bool		sran = false;
					int			r;

					if (sec_visible[s] == NIL)
						continue;
					nskeys = kyber_sec_probe_keys(ev, s, sec_visible[s], &skeys);
					if (nskeys < 0)
					{
						/* An old row of a sublink's table whose values nothing said: a map would have, and its run is followed by its making. */
						if (kyber_delta_eval_corr_missed(ev))
						{
							m->delta->want_corr = true;
							m->delta->eager_skip &= 1;
						}
						answered = false;
						break;
					}
					/*
					 * A join row two joined tables' changes both took a row out of is found through neither: each is tried against the other table as it is now, where the other's row is gone or changed too. A cascade's deletions are such a turn, and it is a run's.
					 */
					if (kyber_delta_eval_image_moved(ev) && ++moved_secs > 1)
					{
						answered = false;
						break;
					}
					/* A UNION ALL arm's key is the driving key: the probe for it reads every arm. */
					if (kyber_delta_sec_arm(k->delta, s))
					{
						for (i = 0; i < nskeys && !sdest.overflow; i++)
							(void) seckey_add_held(&sdest, skeys[i].key);
						if (sdest.overflow)
							answered = false;
						continue;
					}
					/* 1. Held rows whose secondary key matched any changed key (covers DELETE / unmatched UPDATE / LEFT JOIN NULLing). */
					if (m->result->sec_keys != NULL && nskeys > 0)
					{
						DeltaRows	held = rows_of(m->result);
						StringInfoData text;

						/* Each changed key finds its rows through the index's chain of that secondary's keys. */
						initStringInfo(&text);
						for (i = 0; i < nskeys && !sdest.overflow; i++)
						{
							int		   *slots;
							int			n = kyber_delta_sec_held(&held, s, skeys[i].key, &slots);

							for (r = 0; r < n && !sdest.overflow; r++)
							{
								resetStringInfo(&text);
								kyber_delta_key_text(held.keys, slots[r], &text);
								(void) seckey_add_held(&sdest, text.data);
							}
							pfree(slots);
						}
						pfree(text.data);
					}
					if (sdest.overflow)
					{
						answered = false;
						break;
					}
					/* 2. Secondary probe: find any driving rows that NOW join each changed secondary key. */
					sstmt = kyber_sec_probe_stmt(k->delta, s, k->plan, q->nptypes);
					if (!kyber_plan_shares_a_run(sstmt))
					{
						kyber_delta_sec_unprobeable(k->delta, s);
						answered = false;
						break;
					}
					snkeys = kyber_delta_sec_params(k->delta, s, &stypes);
					sparams = makeParamList(q->nptypes + snkeys);
					sparams->numParams = q->nptypes + snkeys;
					for (j = 0; j < q->nptypes; j++)
						sparams->params[j] = params->params[j];
					for (j = 0; j < snkeys; j++)
					{
						sparams->params[q->nptypes + j].ptype = stypes[j];
						sparams->params[q->nptypes + j].pflags = PARAM_FLAG_CONST;
						sparams->params[q->nptypes + j].isnull = false;
						sparams->params[q->nptypes + j].value = (Datum) 0;
					}
					{
						int			saved_starts = 0;
						bool		was_cap = false;

						/*
						 * On logical decoding (Gear 1), capture the secondary probe's full read set
						 * (including the driving table's new index ranges and keys) in an isolated
						 * capture frame so kyber_decoder_extend registers every driving row and range
						 * a secondary write brings into the result.
						 */
						if (!using_core_ring)
							kyber_capture_push();
						else
							was_cap = kyber_capture_pause(&saved_starts);

						sqd = CreateQueryDesc(sstmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &sdest.pub, sparams, NULL, 0);
						ExecutorStart(sqd, EXEC_FLAG_REWIND);
#if RING_PROBE_WATCHES
						sec_probed = true;
						if (recording)
							(void) probe_lock_rowless(sqd->planstate, NULL);
#endif
#ifdef KYBER_FAULTS
						/* With the nested frame pushed, or on the commit ring the primary probe's capture paused. */
						if (sec_probe_faults_left > 0)
						{
							sec_probe_faults_left--;
							elog(ERROR, "kyber: a planted fault inside a secondary probe");
						}
#endif
						if (probe_invalidated(batch_invalidations, sstmt, q->ptypes, q->nptypes, kyber_capture_starts() > 1, &rels))
						{
							ExecutorFinish(sqd);
							ExecutorEnd(sqd);
							FreeQueryDesc(sqd);
							if (!using_core_ring)
								kyber_capture_pop();
							else
								kyber_capture_resume(was_cap, saved_starts);
							probe_met_invalidation = true;
							elog(ERROR, "kyber: an invalidation that reaches the secondary probe arrived during it");
						}
						sno_param = list_length(sstmt->paramExecTypes);
						for (i = 0; i < nskeys && !sdest.overflow; i++)
						{
							for (j = 0; j < snkeys; j++)
							{
								sparams->params[q->nptypes + j].value = skeys[i].values[j];
								sparams->params[q->nptypes + j].isnull = (skeys[i].nulls >> j) & 1;
							}
							if (sran)
							{
								if (!using_core_ring)
									kyber_capture_next_run();
								MemoryContextSwitchTo(sqd->estate->es_query_cxt);
								(void) force_rescan(sqd->planstate, &sno_param);
								MemoryContextSwitchTo(cxt);
								ExecutorRewind(sqd);
							}
							sran = true;
							ExecutorRun(sqd, ForwardScanDirection, (uint64) sdest.max_keys + 1
#if PG_VERSION_NUM < 180000
										,false
#endif
								);
							MemoryContextSwitchTo(cxt);
							if (sqd->estate->es_processed > (uint64) sdest.max_keys)
								sdest.overflow = true;
							check_rerun_limit();
							if (probe_invalidated(batch_invalidations, sstmt, q->ptypes, q->nptypes, kyber_capture_starts() > 1, &rels))
							{
								ExecutorFinish(sqd);
								ExecutorEnd(sqd);
								FreeQueryDesc(sqd);
								if (!using_core_ring)
									kyber_capture_pop();
								else
									kyber_capture_resume(was_cap, saved_starts);
								probe_met_invalidation = true;
								elog(ERROR, "kyber: an invalidation that reaches the secondary probe arrived during it");
							}
							if (!using_core_ring && !sdest.overflow)
							{
								if (kyber_capture_refused())
								{
									ExecutorFinish(sqd);
									ExecutorEnd(sqd);
									FreeQueryDesc(sqd);
									kyber_capture_pop();
									elog(ERROR, "kyber: a secondary probe was refused");
								}
								resetStringInfo(&others);
								kyber_capture_others(&others, NULL, 0);
								if (others.len > 0)
								{
									RowHash		h = kyber_row_hash(others.data, others.len);
									bool		seen_h = false;

									h.a ^= m->delta->drop_gen * UINT64CONST(0x9e3779b97f4a7c15);
									for (j = 0; j < m->delta->nothers && !seen_h; j++)
										if (m->delta->others[j].a == h.a && m->delta->others[j].b == h.b)
											seen_h = true;
									for (j = 0; j < npending && !seen_h; j++)
										if (pending_others[j].a == h.a && pending_others[j].b == h.b)
											seen_h = true;
									if (!seen_h)
									{
										StringInfoData set;
										bool		novel;

										initStringInfo(&set);
										kyber_capture_snapshot(&set);
										appendBinaryStringInfo(&set, others.data, others.len);
										/* Only what the read set does not hold already is added to it, and counted. */
										novel = kyber_decoder_novel(dctx, m->id, &set) > 0;
										if (novel && !extend_room(m->delta, pending_bytes, set.len))
										{
											sdest.overflow = true;
											break;
										}
										pending_others = pending_others ? repalloc(pending_others, sizeof(RowHash) * (npending + 1)) : palloc(sizeof(RowHash));
										pending_others[npending++] = h;
										if (novel)
										{
											pending_bytes += set.len;
											extend = lappend(extend, set.data);
											extend_len = lappend_int(extend_len, set.len);
										}
										else
											pfree(set.data);
									}
								}
							}
						}
#if HAVE_KYBER_CORE
						/*
						 * On the ring a secondary probe captures nothing: it may have read any of the statement's other tables, which its WatchLocks cover (ring_probe_watches) or, where it takes none, a mark of each (ring_delta_note_secondaries), and a function's own executor may have read what nothing names, which a run answers.
						 */
						if (using_core_ring && !sdest.overflow && (kyber_capture_starts() > 1 || kyber_delta_captures(k->delta) || (!recording && !ring_delta_note_secondaries(m, k->delta))))
							sdest.overflow = true;
#endif
						ExecutorFinish(sqd);
						ExecutorEnd(sqd);
						FreeQueryDesc(sqd);
						if (!using_core_ring)
							kyber_capture_pop();
						else
							kyber_capture_resume(was_cap, saved_starts);
					}
					if (sdest.overflow)
						answered = false;
				}
				if (answered)
				{
					keys = sdest.keys;
					nprobed = sdest.nkeys;
				}
			}
			/* Whether this turn keeps the query's groups: the breaker weighs moves only for one whose turns do (a plan whose probes are captured probes each key). */
			m->delta->keeps = kept != NULL;
			if (kept == NULL)
				m->delta->whole_due = false;
			if (kept != NULL && nprobed > 0)
			{
				if (m->delta->groups == NULL)
					m->delta->groups = kyber_groups_make(m->cxt);
				/* States are held for the groups changes reached, which a LIMIT or a HAVING can leave far more of than the result has rows: past the limit they all go, and are made again as changes reach their groups. */
				else if (kyber_groups_count(m->delta->groups) > DELTA_MAX_GROUPS || kyber_groups_bytes(m->delta->groups) > DELTA_MAX_GROUP_BYTES)
					kyber_groups_reset(m->delta->groups);
				/* What an earlier turn did to them and no outcome took is not known to be so. */
				kyber_groups_attempt(kyber_delta_maintain(k->delta), m->delta->groups);
			}
			/*
			 * A whole fold (the breaker's, where it weighs moves): every group's states made at once from every row the statement's WHERE passes, at this snapshot, in place of a read of each group the changes named. The states are then the snapshot's, which shows these changes: nothing is left to move, and each named group's row is read off its states. One that meets more groups than may be held, or a key it cannot make, leaves none held and the turn to a run, and is not tried again.
			 */
			if (kept != NULL && nprobed > 0 && answered && m->delta->whole_due)
			{
				KyberWholeFold *every;
				WholeDest	wd;
				QueryDesc  *fqd;
				int			saved_starts = 0;
				bool		was_capturing = false;
				bool		room = true;
				instr_time	whole_started;
				instr_time	whole_ended;

				/* Over joins it reads every table, under a capture of its own: what it reads joins the read set, where the last run's does not hold it already. */
				if (joins)
					kyber_capture_push();
				else
					was_capturing = kyber_capture_pause(&saved_starts);

				m->delta->whole_due = false;
				/* What the fold remembers of each group it has met is the turn's. */
				MemoryContextSwitchTo(cxt);
				INSTR_TIME_SET_CURRENT(whole_started);
				every = kyber_whole_fold_begin(k->delta, kept, m->delta->groups, DELTA_MAX_GROUPS, DELTA_MAX_GROUP_BYTES);
				memset(&wd, 0, sizeof(wd));
				wd.pub.receiveSlot = whole_receive;
				wd.pub.rStartup = fold_startup;
				wd.pub.rShutdown = fold_noop;
				wd.pub.rDestroy = fold_noop;
				wd.pub.mydest = DestTuplestore;
				wd.fold = every;
				wd.ok = true;
				fqd = CreateQueryDesc(kyber_maintain_whole_stmt(k->delta, k->plan, q->nptypes), q->query, GetActiveSnapshot(), InvalidSnapshot, &wd.pub, params, NULL, 0);
				ExecutorStart(fqd, 0);
				ExecutorRun(fqd, ForwardScanDirection, 0
#if PG_VERSION_NUM < 180000
							,false
#endif
					);
				ExecutorFinish(fqd);
				ExecutorEnd(fqd);
				FreeQueryDesc(fqd);
				MemoryContextSwitchTo(cxt);
				if (joins)
				{
					if (kyber_capture_refused())
					{
						kyber_capture_pop();
						elog(ERROR, "kyber: a probe was refused");
					}
					/* An executor a function started read what no capture names, and a read set with no room for this is made again by a run: either way the states are not kept, and a later turn may try again. */
					room = kyber_capture_starts() <= 1;
					resetStringInfo(&others);
					kyber_capture_others(&others, NULL, 0);
					room = room && note_read(m, &others, &read_whole, &pending_others, &npending, &pending_bytes, &extend, &extend_len);
					kyber_capture_pop();
				}
				else
					kyber_capture_resume(was_capturing, saved_starts);
				check_rerun_limit();
				if (!room)
				{
					(void) kyber_whole_fold_end(every);
					kyber_groups_reset(m->delta->groups);
					answered = false;
				}
				else if (wd.ok && kyber_whole_fold_end(every))
				{
					INSTR_TIME_SET_CURRENT(whole_ended);
					INSTR_TIME_SUBTRACT(whole_ended, whole_started);
					whole_us = Max(INSTR_TIME_GET_MICROSEC(whole_ended), 1);
					whole_folds++;
				}
				else
				{
					kyber_groups_reset(m->delta->groups);
					m->delta->whole_over = true;
					answered = false;
				}
			}
			/* A turn that can keep a reserve or take rows from it: the driving table's changes alone, under a key of one column, on logical decoding, as many as a reserve is weighed against. */
			reserve_turn = answered && m->result->reserve != NULL && !using_core_ring && dctx != NULL && !fam && !capture && kept == NULL &&
				!joined && !any_sec_visible && nkeys == 1 && nprobed > 0 && nprobed <= KYBER_RESERVE_MAX_KEYS;
probe_reserve:
			/* Many keys of one column go to one executor as an array, and each row it returns goes under its own key (group_probed). A group is probed or folded apart. */
			batch_run = !fam && OidIsValid(batch_type) && !kyber_delta_grouped(k->delta) && nprobed >= PROBE_BATCH_MIN;
			if (batch_run && bqd == NULL)
			{
				int			held_starts = kyber_capture_hold_starts();
				int			before[KYBER_DELTA_MAX_SEC + 1];

				bstmt = kyber_probe_batch_stmt(k->delta, k->plan, q->nptypes);
				bno_param = list_length(bstmt->paramExecTypes);
				bqd = CreateQueryDesc(bstmt, q->query, GetActiveSnapshot(), InvalidSnapshot, &dest.pub, params, NULL, 0);
				if (capture)
					probe_scans(k->delta, driving, ndriving, before);
				ExecutorStart(bqd, EXEC_FLAG_REWIND);
				kyber_capture_release_starts(held_starts);
				if (capture)
				{
					probe_scans(k->delta, driving, ndriving, bscans);
					for (j = 0; j <= kyber_delta_nsec(k->delta); j++)
						bscans[j] -= before[j];
				}
			}
#if HAVE_KYBER_CORE
			/* On the ring, the driving rows a probe reads under a key are on no WatchLock: the key stays in the ring's index until the next run (ring_delta_note_key). */
			if (using_core_ring)
			{
				ring_delta_ensure();
				for (i = 0; i < nprobed && answered; i++)
					for (j = 0; j < ndriving && answered; j++)
						answered = ring_delta_note_key(m, driving[j], hash_bytes_extended((const unsigned char *) keys[i].key, strlen(keys[i].key), 0));
			}
#endif
			for (i = 0; !fam && i < (batch_run ? 1 : nprobed) && answered; i++)
			{
				/* A group whose key is NULL in a column: GROUP BY's group of that column's NULLs, which no equality finds. So is a keyless table's row with no value in one. */
				uint32		nulls = kyber_delta_grouped(k->delta) || kyber_delta_keyless(k->delta) ? kyber_key_nulls(keys[i].key) : 0;

				if (batch_run)
				{
					params->params[m->nptypes].ptype = batch_type;
					params->params[m->nptypes].value = probe_key_array(keys, nprobed, keytypes[0]);
					params->params[m->nptypes].isnull = false;
				}
				else
				{
					/* The first key column's slot, which a batch before gave the array's type; a statement of one group has none. */
					if (nkeys > 0)
						params->params[m->nptypes].ptype = keytypes[0];
					for (j = 0; j < nkeys; j++)
					{
						params->params[m->nptypes + j].value = keys[i].values[j];
						params->params[m->nptypes + j].isnull = (nulls & ((uint32) 1 << j)) != 0;
					}
				}
				/* The probe's plan finds a key by equality: only kept states, and the fold that makes them, read such a group apart. */
				if (nulls != 0 && kept == NULL)
				{
					answered = false;
					break;
				}
				if (kept != NULL)
				{
					TupleTableSlot *row;
					instr_time	move_started;
					bool		moved;
					/* A group that is read because its states are not held, where they would be had every group been read at once: what that read costs counts toward a whole fold (the breaker). */
					bool		cold = whole_us == 0 && kyber_groups_reads(m->delta->groups, keys[i].key);

					/* A group's move, or its fold, is timed apart from the turn it is in: one change's turn is nearly all what a turn costs, and says little of what the thousandth change of a commit adds, or its hundredth group. */
					INSTR_TIME_SET_CURRENT(move_started);
					/* The group's aggregates moved by the changes, or made again from its rows where they are not held or a change could not move them. After a whole fold they are the snapshot's already, and a group it did not meet has no row. */
					if (joins)
						moved = whole_us > 0 || (joined && kyber_maintain_apply_join(kept, m->delta->groups, keys[i].key));
					else
						moved = whole_us > 0 || kyber_maintain_apply(kept, m->delta->groups, keys[i].key, visible, kyber_delta_change_keys(ev, visible));
					if (moved)
						maintained += whole_us > 0 ? 0 : 1;
					else if (joins)
					{
						/* The group's join rows, read under a capture of their own: what the joins read for them joins the read set, as what a probe of the group would have read does. */
						QueryDesc  *fqd;
						bool		room;

						kyber_maintain_fold_begin(kept, m->delta->groups, keys[i].key);
						kyber_capture_push();
						fqd = CreateQueryDesc(nulls != 0 ? kyber_maintain_stmt(k->delta, k->plan, q->nptypes, nulls) : input, q->query, GetActiveSnapshot(), InvalidSnapshot, &fold.pub, params, NULL, 0);
						ExecutorStart(fqd, 0);
						ExecutorRun(fqd, ForwardScanDirection, 0
#if PG_VERSION_NUM < 180000
									,false
#endif
							);
						ExecutorFinish(fqd);
						ExecutorEnd(fqd);
						FreeQueryDesc(fqd);
						MemoryContextSwitchTo(cxt);
						if (kyber_capture_refused())
						{
							kyber_capture_pop();
							elog(ERROR, "kyber: a probe was refused");
						}
						/* An executor a function started read what no capture names: a run answers. */
						room = kyber_capture_starts() <= 1;
						resetStringInfo(&others);
						kyber_capture_others(&others, NULL, 0);
						room = room && note_read(m, &others, &read_whole, &pending_others, &npending, &pending_bytes, &extend, &extend_len);
						kyber_capture_pop();
						folds++;
						if (!room)
						{
							answered = false;
							break;
						}
					}
					else
					{
						QueryDesc  *fqd;
						int			saved_starts;
						bool		was_capturing = kyber_capture_pause(&saved_starts);

						kyber_maintain_fold_begin(kept, m->delta->groups, keys[i].key);
						fqd = CreateQueryDesc(nulls != 0 ? kyber_maintain_stmt(k->delta, k->plan, q->nptypes, nulls) : input, q->query, GetActiveSnapshot(), InvalidSnapshot, &fold.pub, params, NULL, 0);
						ExecutorStart(fqd, 0);
						ExecutorRun(fqd, ForwardScanDirection, 0
#if PG_VERSION_NUM < 180000
									,false
#endif
							);
						ExecutorFinish(fqd);
						ExecutorEnd(fqd);
						FreeQueryDesc(fqd);
						kyber_capture_resume(was_capturing, saved_starts);
						MemoryContextSwitchTo(cxt);
						folds++;
					}
					row = whole_us > 0 && !kyber_groups_has(m->delta->groups, keys[i].key) ? NULL : kyber_maintain_row(kept, m->delta->groups, keys[i].key, keys[i].values);
					dest.pub.rStartup(&dest.pub, CMD_SELECT, probed_desc);
					if (row != NULL)
						(void) dest.pub.receiveSlot(row, &dest.pub);
					dest.pub.rShutdown(&dest.pub);
					MemoryContextSwitchTo(cxt);
					{
						instr_time	move_ended;

						INSTR_TIME_SET_CURRENT(move_ended);
						if (moved)
							INSTR_TIME_ACCUM_DIFF(moving, move_ended, move_started);
						else
							INSTR_TIME_ACCUM_DIFF(folding, move_ended, move_started);
						if (!moved && cold)
						{
							INSTR_TIME_SUBTRACT(move_ended, move_started);
							m->delta->forgone += INSTR_TIME_GET_MICROSEC(move_ended);
						}
					}
					/* Folds that have taken more than a run would, twice over, with keys still to go: what one costs is known from here, and the turn is a run's. */
					if (!moved && i + 1 < nprobed && m->delta->run_cost > 0 && INSTR_TIME_GET_MICROSEC(folding) > FOLD_GIVE_UP_RUNS * m->delta->run_cost)
					{
						double		each = INSTR_TIME_GET_MICROSEC(folding) / (double) (folds - folds_before);

						m->delta->change_cost = m->delta->change_cost > 0 && each > m->delta->change_cost && m->delta->cost_probes >= 3 ? 0.9 * m->delta->change_cost + 0.1 * each : each;
						m->delta->cost_probes += (int) (folds - folds_before);
						answered = false;
						break;
					}
				}
				else
				{
					QueryDesc  *rq = batch_run ? bqd : qd;
					bool	   *rq_ran = batch_run ? &bran : &qran;

					if (ran && capture)
						kyber_capture_next_run();
					if (*rq_ran)
					{
						MemoryContextSwitchTo(rq->estate->es_query_cxt);
						(void) force_rescan(rq->planstate, batch_run ? &bno_param : &no_param);
						MemoryContextSwitchTo(cxt);
						ExecutorRewind(rq);
					}
					ran = true;
					*rq_ran = true;
					ExecutorRun(rq, ForwardScanDirection, m->max_rows > 0 ? (uint64) m->max_rows + 1 : 0
#if PG_VERSION_NUM < 180000
								,false
#endif
						);
					MemoryContextSwitchTo(cxt);
					probes++;
				}
				check_rerun_limit();
				if (probe_invalidated(batch_invalidations, stmt, q->ptypes, q->nptypes, kyber_capture_starts() > 0, &rels))
				{
					probe_met_invalidation = true;
					elog(ERROR, "kyber: an invalidation that reaches the probe arrived during it");
				}
				if (capture && kyber_capture_refused())
					elog(ERROR, "kyber: a probe was refused");
				if (!capture && kyber_capture_starts() > 0)
				{
					kyber_delta_must_capture(k->delta);
					answered = false;
					break;
				}
				/* Past a limit, a key a probe cannot make, or the driving table read twice: a run says what is so. */
				if (dest.over || dest.result->seed_failed || (capture && kyber_capture_scans(driving, ndriving) - (batch_run ? qscans : bscans)[0] > 1))
				{
					answered = false;
					break;
				}
				if (capture && nsec > 0)
				{
					int			sc;

					for (sc = 0; sc < nsec; sc++)
					{
						const Oid  *srels;
						int			nsrels = kyber_delta_sec_rels(k->delta, sc, &srels);

						if (kyber_capture_scans(srels, nsrels) - (batch_run ? qscans : bscans)[sc + 1] > 1)
							kyber_delta_sec_unprobeable(k->delta, sc);
					}
				}
				if (batch_run)
				{
					if (!group_probed(keys, nprobed, dest.result, kyber_delta_nsort(k->delta), kyber_delta_nsec(k->delta)))
					{
						answered = false;
						break;
					}
				}
				else
				{
					keys[i].nrows = dest.result->nrows;
					keys[i].rows = dest.result->rows;
					keys[i].keyed = dest.result->hashes;
					keys[i].hashes = dest.result->digests;
					keys[i].keys = dest.result->keys;
					keys[i].sort = dest.result->sort;
					keys[i].sortnull = dest.result->sortnull;
					keys[i].sec_keys = dest.result->sec_keys;
				}
#if HAVE_KYBER_CORE
				/* On the ring, what it read beside the driving table reaches this query by its WatchLocks (ring_probe_watches), or where it takes none, by ring_delta_note_probed until its next run. */
				if (capture && using_core_ring && !recording && !ring_delta_note_captured(m, driving, ndriving))
				{
					answered = false;
					break;
				}
#endif
				/* What it read beside the driving table: a later change there must reach this query, as it does what its last run read. */
				if (capture && !using_core_ring)
				{
					resetStringInfo(&others);
					kyber_capture_others(&others, driving, ndriving);
					if (others.len > 0)
					{
						RowHash		h = kyber_row_hash(others.data, others.len);
						bool		seen_h = false;

						for (j = 0; j < m->delta->nothers && !seen_h; j++)
							if (m->delta->others[j].a == h.a && m->delta->others[j].b == h.b)
								seen_h = true;
						for (j = 0; j < npending && !seen_h; j++)
							if (pending_others[j].a == h.a && pending_others[j].b == h.b)
								seen_h = true;
						if (!seen_h)
						{
							StringInfoData set;
							bool		novel;

							initStringInfo(&set);
							kyber_capture_snapshot(&set);
							appendBinaryStringInfo(&set, others.data, others.len);
							/* Only what the read set does not hold already is added to it, and counted: a group's probe reads its joined tables' rows by key, which the run that read them all holds. */
							novel = kyber_decoder_novel(dctx, m->id, &set) > 0;
							/* A read set that would grow past its room is made again by a run. */
							if (novel && !extend_room(m->delta, pending_bytes, set.len))
							{
								answered = false;
								break;
							}
							pending_others = pending_others ? repalloc(pending_others, sizeof(RowHash) * (npending + 1)) : palloc(sizeof(RowHash));
							pending_others[npending++] = h;
							if (novel)
							{
								pending_bytes += set.len;
								extend = lappend(extend, set.data);
								extend_len = lappend_int(extend_len, set.len);
							}
							else
								pfree(set.data);
						}
					}
				}
			}
			/*
			 * A full window the turn leaves short takes the rows just past it from the reserve its last run read past it (DeltaSpare), where the turn leaves them the rows just past it (kyber_delta_reserve_left): each probed again under its key, as the turn's own keys were, on the same executors at the same snapshot, so that the window takes the row Postgres returns for it now. A turn that probes nothing of a row it cannot account for keeps what is left of the reserve; any other lets it go (delta_finish). A row taken must be one whose later change reaches the query by its key (kyber_decoder_watches_key): it left the range the run read through its key alone.
			 */
			if (own_keys != NULL)
			{
				keys = own_keys;
				nprobed = nown + fill.nprobed;
			}
			else if (answered && reserve_turn && m->result->nreserve > 0)
			{
				DeltaRows	held = rows_of(m->result);
				int			vacant;

				fill.spare = m->result->reserve;
				fill.usable = kyber_delta_reserve_left(ev, &held, nprobed, keys, m->result->reserve, m->result->nreserve, &vacant);
				if (vacant > 0 && vacant <= fill.usable)
				{
					for (i = 0; i < vacant; i++)
						if (fill.spare[i].sortnull[1] || !kyber_decoder_watches_key(dctx, m->id, relid, fill.spare[i].key))
							break;
					if (i == vacant)
					{
						own_keys = palloc0(sizeof(KyberProbed) * (nprobed + vacant));
						memcpy(own_keys, keys, sizeof(KyberProbed) * nprobed);
						nown = nprobed;
						fill.nprobed = vacant;
						keys = own_keys + nown;
						nprobed = vacant;
						/* The key's value is its sort value: the key is the last sort column (kyber_delta_reserve_stmt). */
						for (i = 0; i < vacant; i++)
						{
							keys[i].key = fill.spare[i].key;
							keys[i].values[0] = fill.spare[i].sort[1];
						}
						goto probe_reserve;
					}
				}
			}
#if RING_PROBE_WATCHES
			if (recording && !answered)
				KyberWatchAbortRecord();
			else if (recording && !ring_probe_watches(m, driving, ndriving, sec_probed ? k->delta : NULL))
				answered = false;
#endif
			if (!answered)
			{
				disarm_rerun_limits();
				m->delta->rerun = true;
				continue;
			}
			/* Its rows put together with what it holds, still as its role and under its limits, the comparators being the statement's; held as an outcome until its turn writes it, so that a later query's failure leaves it be. */
			{
				DeltaOutcome *o;
				DeltaRows	held = rows_of(m->result);
				ListCell   *ec;
				bool		merged;

				MemoryContextSwitchTo(batch);
				o = palloc0(sizeof(DeltaOutcome));
				o->seen = seen;
				o->snapshot_number = snapshot_number;
				o->family = fam;
				initStringInfo(&o->edits);
				o->reserve_gen = m->result->reserve_gen;
				merged = kyber_probe_merge(ev, m->nparams, m->params, nprobed - fill.nprobed, keys, &held, fill.spare != NULL ? &fill : NULL, &o->merge, &o->edits, &o->touched) &&
					(m->max_rows <= 0 || o->merge.nrows <= m->max_rows) &&
					(m->max_bytes <= 0 || m->result->bytes + o->edits.len <= (Size) m->max_bytes) &&
					m->result->bytes + o->edits.len < kyber_delivery_limit();
				/* A full window the turn left short: its runs read past it from now on. */
				if (o->merge.short_by > m->short_by)
					m->short_by = o->merge.short_by;
				MemoryContextSwitchTo(cxt);
				if (!fam)
					disarm_rerun_limits();
				/* Registered once the changes are worked out: a commit it reports sends the query to a run, which lets go of them. And before the outcome is the query's: an error here leaves what it read watched in part, and the commits its snapshot does not show unasked, so the query runs. */
				if (!using_core_ring && dctx != NULL)
				{
					registering = m;
					forboth(cc, extend, ec, extend_len)
						kyber_decoder_extend(dctx, m->id, lfirst(cc), lfirst_int(ec));
					registering = NULL;
					for (j = 0; j < npending; j++)
						delta_add_other(m->delta, pending_others[j]);
					m->delta->extended += pending_bytes;
				}
				if (merged)
					m->delta->outcome = o;
				else
				{
					m->delta->rerun = true;
					/* The states were moved to this snapshot all the same: a run that reads at it leaves them standing (delta_register). */
					if (kept != NULL)
						m->delta->moved_at = snapshot_number;
				}
			}
			turns[nturns].q = m;
			turns[nturns].nkeys = nprobed;
			turns[nturns].nchanges = list_length(visible);
			/* Groups kept over joins are moved by a joined table's changes too. */
			for (s = 0; joins && s < nsec; s++)
				turns[nturns].nchanges += list_length(sec_visible[s]);
			turns[nturns].nfolds = kept != NULL ? (int) (folds - folds_before) : -1;
			turns[nturns].move_us = INSTR_TIME_GET_MICROSEC(moving);
			turns[nturns].fold_us = INSTR_TIME_GET_MICROSEC(folding);
			turns[nturns].whole_us = whole_us;
			{
				instr_time	member_ended;

				INSTR_TIME_SET_CURRENT(member_ended);
				INSTR_TIME_SUBTRACT(member_ended, member_started);
				turns[nturns].elapsed_us = INSTR_TIME_GET_MICROSEC(member_ended);
				/* A family's member: its share of the pass, and its merge by the clock, which costs no system call. */
				if (fam)
				{
					turns[nturns].cpu_us = answers[at].cpu_us + turns[nturns].elapsed_us;
					nfamily++;
					family_probe_queries++;
				}
				else if (!one_member)
				{
					turn_ended = worker_cpu_us();
					turns[nturns].cpu_us = turn_ended - member_cpu;
				}
				members_cpu += turns[nturns].cpu_us;
				members_elapsed += turns[nturns].elapsed_us;
				/* Its own time at once, so that a later member's error leaves it charged for what it took; the share of what the batch shared is added once every member is done. */
				if (m->delta->outcome)
					m->delta->outcome->elapsed_ms = turns[nturns].elapsed_us / 1000.0;
			}
			nturns++;
		}
		kyber_capture_count_starts(false);
		if (kept != NULL)
			kyber_maintain_end(kept);
		ExecutorFinish(qd);
		ExecutorEnd(qd);
		FreeQueryDesc(qd);
		if (bqd)
		{
			ExecutorFinish(bqd);
			ExecutorEnd(bqd);
			FreeQueryDesc(bqd);
		}
		kyber_delta_eval_end(ev);
		ReleaseCachedPlan(cplan, CurrentResourceOwner);
		/* What each query's turn took, with its share of what the batch's probes shared: a probe is held to kyber.rerun_max_share as a run is, when its outcome is written (delta_finish). */
		if (nturns > 0)
		{
			instr_time	prepare_ended;
			double		shared;
			double		pass_us;
			double		delayed = 0;

			INSTR_TIME_SET_CURRENT(prepare_ended);
			INSTR_TIME_SUBTRACT(prepare_ended, prepare_started);
			pass_us = INSTR_TIME_GET_MICROSEC(prepare_ended);
			shared = Max(pass_us - members_elapsed, 0) / nturns;
			/* The time the machine kept the worker from the CPU, each turn's part of it by what it took. */
			if (delay_started >= 0)
				delayed = Max(run_delay_us() - delay_started, 0);
			for (i = 0; i < nturns; i++)
			{
				DeltaOutcome *turn_out = turns[i].q->delta->outcome;

				if (turn_out == NULL)
					continue;
				turn_out->elapsed_ms += shared / 1000.0;
				if (pass_us > 0)
					turn_out->delayed_ms = Min(delayed * turn_out->elapsed_ms / pass_us, turn_out->elapsed_ms);
			}
		}
		/* What a key cost: its own probes and merge, and its share of what the batch's probes share, as a family's runs are counted (run_batch). It falls at once and rises slowly: a process descheduled mid-probe says nothing of the probe. */
		if (nturns > 0 && one_offs == offs)
		{
			double		shared = Max(worker_cpu_us() - batch_cpu - members_cpu, 0) / nturns;

			for (i = 0; i < nturns; i++)
			{
				DeltaQuery *d = turns[i].q->delta;
				double		each;

				/* A whole fold says what one costs, and nothing of a move or of one group's read. */
				if (turns[i].whole_us > 0)
				{
					d->whole_cost = d->whole_cost > 0 && turns[i].whole_us > d->whole_cost ? 0.9 * d->whole_cost + 0.1 * turns[i].whole_us : turns[i].whole_us;
					continue;
				}
				/* A turn that only moved kept states says what a move costs, by the time its moves took, and nothing of what reading a group does. */
				if (turns[i].nfolds == 0 && turns[i].nchanges > 0)
				{
					/* By a turn of many changes: one change's turn is nearly all what a turn costs, and says little of what the thousandth change of a commit adds. */
					if (turns[i].nchanges >= MOVE_COST_CHANGES)
					{
						each = Max(turns[i].move_us, 1) / turns[i].nchanges;
						d->move_cost = d->move_cost > 0 && each > d->move_cost ? 0.9 * d->move_cost + 0.1 * each : each;
					}
					continue;
				}
				/* One that read groups again says what a read of one costs, by the time those took; a plan that keeps none, what its keys' probes and its turn did. */
				each = turns[i].nfolds > 0 ? Max(turns[i].fold_us, 1) / turns[i].nfolds : (turns[i].cpu_us + shared) / Max(turns[i].nkeys, 1);
				d->change_cost = d->change_cost > 0 && each > d->change_cost ? 0.9 * d->change_cost + 0.1 * each : each;
				d->cost_probes++;
			}
		}
		disarm_rerun_limits();
		kyber_capture_reset();
		leave_role();
		SetUserIdAndSecContext(save_user, save_sec);
		if (in_recovery)
			AtEOXact_GUC(false, level);
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		MemoryContextSwitchTo(batch);
		if (!seed && consumed < list_length(members))
			k->delta_batch = list_copy_tail(members, consumed);
		MemoryContextSwitchTo(old);
		reset_session_state(q);
	}
	PG_CATCH();
	{
		LiveQuery  *failed = list_nth(members, working);
		ListCell   *lc;
		ErrorData  *e;
		bool		blocked;

		hold_cancel();
		kyber_capture_count_starts(false);
#if RING_PROBE_WATCHES
		/* A turn the error cut short took WatchLocks for no outcome: its query runs. */
		KyberWatchAbortRecord();
#endif
		MemoryContextSwitchTo(batch);
		/* A seeding the error cut short: what it had filled goes. A cancel or a lock's timeout passes; a statement that fails three times is not asked again. */
		if (seeding != NULL)
		{
			kyber_members_free(seeding);
			seeding = NULL;
			if (q->delta != NULL && ++q->delta->seed_failures >= 3)
				q->delta->members_full = true;
		}
		e = CopyErrorData();
		blocked = met_lock_timeout(e, rerun_started);
		if (!blocked)
			elog(DEBUG1, "kyber: a probe gave way to a run: %s", e->message);
		/* Past its bound on the commit ring: the query's changes run until its runs grow past it (probe_cap_ms). */
		if (rerun_capped && e->sqlerrcode == ERRCODE_QUERY_CANCELED && rerun_deadline != 0 && GetCurrentTimestamp() >= rerun_deadline && failed->delta != NULL)
			failed->delta->probe_overran_ms = rerun_limit_ms;
		/* A family probe's own error, not a lock's or an invalidation's: its statement's queries are probed one at a time from now on, each with its own error. */
		if (family_running && !blocked && !probe_met_invalidation && !(in_recovery && is_recovery_conflict(e)) && k->delta != NULL)
			kyber_delta_family_unusable(k->delta);
		FlushErrorState();
		disarm_rerun_limits();
		kyber_capture_reset();
		leave_role();
		/* A standby's probes have no subtransaction (a recovery conflict that met one would end the worker): the batch's transaction goes, and the batch goes on in another, whose snapshot no outcome worked out here is applied on (run_batch). */
		if (in_recovery)
		{
			AbortCurrentTransaction();
			leave_if_slot_wanted();
			if (is_recovery_conflict(e))
				conflicts++;
			batch_begin(batch);
		}
		else
		{
			RollbackAndReleaseCurrentSubTransaction();
			CurrentResourceOwner = owner;
		}
		/* The rollback leaves the transaction's memory current: what is kept for the batch is the batch's. */
		MemoryContextSwitchTo(batch);
		reset_session_state(q);
		/*
		 * It met a lock, a migration's that waits for its own: no failure, and no run, as for a run that meets one (finish_run). The queries not worked out keep their changes, the one whose turn this is waits, and each other looks first in its turn. Else a plan that cannot be probed sends every query to its run, or the one it was on runs, and the rest not worked out wait for their turns.
		 */
		if (blocked)
			lock_wary_until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), LOCK_WARY_MS);
		/* One whose reads are watched in part runs whatever the error was, a lock's timeout too: the next probe would take what was added for watched, and add no more than the rest. */
		if (registering != NULL)
			registering->delta->rerun = true;
		/* A seeding that failed leaves q with no members, and nothing else changed. */
		foreach(lc, seed ? NIL : members)
		{
			LiveQuery  *m = lfirst(lc);

			/* A query can have left the path since the batch began, as a run of it that kept no seed leaves it: a run is its turn already. */
			if (m->delta == NULL || m->delta->outcome != NULL || m->delta->rerun)
				continue;
			if (blocked && m == q)
			{
				defer_rerun(q, Min(LOCK_RETRY_MS << Min(q->lock_waits, 10), LOCK_RETRY_MAX_MS));
				q->lock_waits++;
				put_off = true;
			}
			else if (!blocked && (whole || m == failed))
			{
				m->delta->rerun = true;
				if (probe_met_invalidation)
					delta_revalidations++;
			}
			else
				k->delta_batch = lappend(k->delta_batch, m);
		}
		MemoryContextSwitchTo(old);
	}
	PG_END_TRY();
	XactReadOnly = was_read_only;
	MemoryContextSwitchTo(old);
	return !put_off;
}

/*
 * Whether a dirty query can take its turn as one of a family's in this pass: its time has come, a commit of its is visible, a client has room for what it would send, and nothing but a run of its plan is owed. A query on the delta path that is not sent to a run applies changes in its own turn, unless its plan rests (weigh_whole_turn); one that ended a worker, whose role changed, or that has run past the time that marks it expensive, runs alone.
 */
static bool
family_ready(LiveQuery *m, KeptPlan *k, Snapshot snap)
{
	if (m->kept != k || m->dead || m->last_batch == batch_number || !m->dirty)
		return false;
	if (m->recheck || m->last_ms <= 0 || m->last_ms >= EXPENSIVE_RERUN_MS)
		return false;
	if (m->delta != NULL && !m->delta->rerun && !k->resting)
		return false;
	if (refused_key != 0 && key_hash(m->key, m->keylen) == refused_key)
		return false;
	if (m->txids != NIL && !shows_any(snap, m->txids) && !has_fresh(m))
		return false;
	return can_run(m);
}

/* Whether a dirty query's turn is a check and nothing else: no change of its to apply, no commit to show, no subscription waiting for a first result. */
static bool
check_turn(LiveQuery *q)
{
	return q->delta && !q->job && q->delta->check && !q->delta->rerun && q->delta->changes == NIL && q->txids == NIL && !has_fresh(q);
}

/* The checks to run with `q`'s as a family, q first, as family_of makes runs': every query of its kept plan whose turn is a check in this batch. */
static int
check_family_of(LiveQuery *q, FamilyMember *members, int room, TimestampTz now)
{
	KeptPlan   *k = q->kept;
	ListCell   *lc;
	int			n = 0;

	room = Min(room, KYBER_FAMILY_MAX_QUERIES);
	/* An expensive check runs alone, where it can give way to a commit (delta_check). */
	if (room < 2 || k == NULL || k->plan == NULL || k->family_batch != batch_number || list_length(k->family) < 2 || now < lock_wary_until || q->last_ms >= EXPENSIVE_RERUN_MS ||
		k->runs_alone == invalidations || !kept_verified(k) || !generic_plan_chosen(linitial(SPI_plan_get_plan_sources(k->plan)), k->plan_mode))
		return 0;
	memset(&members[n], 0, sizeof(FamilyMember));
	members[n++].q = q;
	foreach(lc, k->family)
	{
		LiveQuery  *m = lfirst(lc);

		if (n == room)
			break;
		if (m != q && m->kept == k && !m->dead && m->dirty && m->last_batch != batch_number && !m->recheck && m->last_ms > 0 && m->last_ms < EXPENSIVE_RERUN_MS && check_turn(m))
		{
			memset(&members[n], 0, sizeof(FamilyMember));
			members[n++].q = m;
		}
	}
	return n;
}

/*
 * The queries to run with `q` as a family, q first; fewer than two when it runs alone. While a rerun has lately met a lock, each looks for itself before it waits.
 */
static int
family_of(LiveQuery *q, FamilyMember *members, int room, Snapshot snap, TimestampTz now)
{
	KeptPlan   *k = q->kept;
	ListCell   *lc;
	int			n = 0;

	room = Min(room, KYBER_FAMILY_MAX_QUERIES);
	if (room < 2 || k == NULL || k->plan == NULL || k->family_batch != batch_number || list_length(k->family) < 2 || now < lock_wary_until ||
		(k->delta != NULL && kyber_delta_extra_ncols(k->delta) > 0) ||
		k->runs_alone == invalidations || !kept_verified(k) || !generic_plan_chosen(linitial(SPI_plan_get_plan_sources(k->plan)), k->plan_mode) || !family_ready(q, k, snap))
		return 0;
	memset(&members[n], 0, sizeof(FamilyMember));
	members[n++].q = q;
	foreach(lc, k->family)
	{
		LiveQuery  *m = lfirst(lc);

		if (n == room)
			break;
		if (m != q && family_ready(m, k, snap))
		{
			memset(&members[n], 0, sizeof(FamilyMember));
			members[n++].q = m;
		}
	}
	return n;
}

/*
 * Reruns the dirty queries, oldest first and up to the cap, in one REPEATABLE READ transaction,
 * registers what each read, and queues for each of its subscriptions: the whole result to one that
 * has none yet, else the edits, or only the commits it saw when nothing changed. A query on the delta
 * path applies its changes instead, where it can, and queries on one kept plan run together, as a family, when the first of them comes up. The transaction writes nothing: what it queues is
 * readable together at the end of the snapshot, and a batch that fails ends the worker, whose clients are told by the epoch.
 */
static bool
run_batch(void)
{
	List	   *dirty = NIL;
	List	   *waited = NIL;
	List	   *unknown = NIL;
	List	   *expensive = NIL;
	List	   *checks = NIL;
	static bool expensive_led = false;
	bool		ran_cheap = false;
	bool		others_wait = false;
	ListCell   *lc;
	dlist_iter	iter;
	MemoryContext batch;
	MemoryContext outer = CurrentMemoryContext;
	MemoryContext run;
	Snapshot	snap;
	bool		wrote = false;
	bool		ran = false;
	int			runs = 0;
	instr_time	started;
	TimestampTz now = GetCurrentTimestamp();
	FamilyMember *members;
	bool		will_probe = false;
	bool		closing = false;
	bool		stopped = false;
	int			runs_before;

	/* Whether a dirty query waits for the worker: one whose time has come, or a check that may not give way. While none does, a cheap query put off by its share runs at once (share_waived). One held for a client's room waits for the client. */
	dlist_foreach(iter, &dirty_queue)
	{
		LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);

		if (q->dead || q->held)
			continue;
		if (check_turn(q) ? !check_can_yield(q) : query_due(q) <= now)
		{
			others_wait = true;
			break;
		}
	}
	/* The queries dirty now: one a run below makes dirty again waits for the next pass, and one put off waits for its time. */
	next_due = 0;
	dlist_foreach(iter, &dirty_queue)
	{
		LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);

		if (q->dead)
			continue;
		if (!others_wait && !check_turn(q))
			(void) share_waived(q, now);
		/* A check is held to the scrub's share or to its period, not to kyber.rerun_max_share: it is not the query's turn, and a probe's charge would otherwise part the checks of one plan that came due together. */
		if (!check_turn(q) && rerun_deferred(q, now))
		{
			warn_if_delayed(q, now);
			continue;
		}
		/* A check that may still give way comes after every turn that delivers: it gives way to a commit decoding has not reached, not to one this batch is to apply. A batch that has ended passes it by, joining only the queries that keep a commit's results together (joins_turn), so a check never stands between them. */
		if (check_turn(q) && check_can_yield(q))
		{
			checks = lappend(checks, q);
			continue;
		}
		if (q->last_ms >= EXPENSIVE_RERUN_MS)
			expensive = lappend(expensive, q);
		else if (q->last_ms == 0 && TimestampDifferenceExceeds(q->dirty_since, now, KYBER_BATCH_MAX_MS))
			waited = lappend(waited, q);
		else if (q->last_ms == 0)
			unknown = lappend(unknown, q);
		else
			dirty = lappend(dirty, q);
	}
	waited = list_concat(waited, dirty);
	list_free(dirty);
	dirty = list_concat(waited, unknown);
	list_free(unknown);

	/*
	 * The cheap queries first, then those that have not run yet, of no known cost, then the expensive: so a cheap query waits for at most the rerun running when its commit came, however many others are dirty. A batch ends before a query of no known cost once a cheap one has run, and while commits go on a cheap one is dirty in every batch, so one that has waited a batch's time (a new subscription's first run) leads, which it does once. Each batch ends after an expensive one (the 50 ms), and cheap queries alone could fill every batch, so every other batch the oldest expensive query leads, once it has waited.
	 */
	if (expensive != NIL)
	{
		LiveQuery  *oldest = linitial(expensive);

		if (!expensive_led && TimestampDifferenceExceeds(oldest->not_before, now, EXPENSIVE_WAIT_MS))
		{
			dirty = lcons(oldest, dirty);
			expensive = list_delete_first(expensive);
		}
		dirty = list_concat(dirty, expensive);
		list_free(expensive);
	}
	dirty = list_concat(dirty, checks);
	list_free(checks);
	if (dirty == NIL)
		return false;

	batch = AllocSetContextCreate(worker_cxt, "kyber batch", ALLOCSET_DEFAULT_SIZES);
	batch_begin(batch);
	snap = batch_snapshot;
	full_channel = 0;
	full_owner = InvalidOid;
	owe_room(batch);
	batch_number++;
	foreach(lc, dirty)
		((LiveQuery *) lfirst(lc))->listed = batch_number;
	/* What each run makes goes when the next begins: a batch holds one result at a time, not all it made. */
	run = AllocSetContextCreate(batch, "kyber run", ALLOCSET_DEFAULT_SIZES);
	members = MemoryContextAlloc(batch, sizeof(FamilyMember) * KYBER_FAMILY_MAX_QUERIES);
	{
		MemoryContext old = MemoryContextSwitchTo(batch);
		int			n = 0;

		foreach(lc, dirty)
		{
			LiveQuery  *q = lfirst(lc);

			if (n++ >= KYBER_BATCH_MAX_QUERIES)
				break;
			q->weighed = batch_number;
			if (q->kept)
			{
				if (q->kept->family_batch != batch_number)
				{
					q->kept->family_batch = batch_number;
					q->kept->family = NIL;
				}
				q->kept->family = lappend(q->kept->family, q);
			}
			if (q->delta == NULL || q->delta->rerun || !delta_has_changes(q->delta) || q->kept == NULL || q->kept->delta == NULL || q->kept->resting)
				continue;
			/* The run the rest rule asked for, on the path as the breaker's are. */
			if (q->delta->measure)
			{
				q->delta->measure = false;
				q->delta->rerun = true;
				if (q->delta->members != NULL || corr_held(q->delta))
					will_probe = true;
				continue;
			}
			/*
			 * The breaker: a run costs the same however many commits it answers for, and each key a probe runs for costs its own. Where these keys would cost more than the last run did, it runs: a statement whose run is cheaper than one probe stays on runs, a window whose probe returns more rows than it shows among them. Every sixteenth such turn probes all the same, so that what a probe costs is measured again. It weighs a probe only once three have been measured: a statement's first probes pay for caches warming that its later ones do not, and one of them alone would send a statement whose probes cost what its runs do to runs.
			 */
			/*
			 * Groups kept over joins, in a turn that is not weighed as moves (below): what reads of groups not held have cost its turns (probe_prepare), once that is a whole fold's cost, make the next turn one. After it every group that has a row is held, and a change that says its row whole is a move.
			 */
			if (kyber_delta_keeps_joins(q->kept->delta) && q->delta->keeps && !q->delta->whole_over && !q->delta->whole_due && q->delta->run_cost > 0 &&
				kyber_delta_grouped_keys(q->kept->delta) > 0 &&
				q->delta->forgone >= (q->delta->whole_cost > 0 ? q->delta->whole_cost : WHOLE_FOLD_RUNS * q->delta->run_cost))
			{
				q->delta->whole_due = true;
				q->delta->forgone = 0;
			}
			if (moves_weighed(q))
			{
				/*
				 * A plan that keeps its groups' states, and changes that each say their rows whole: a group whose states are held is moved by its changes alone, for what a move costs, and only a group that is not held is read again. So a commit of thousands of rows is weighed by its moves and by the groups it would read, not by its keys at a probe's price. Until three reads of a group have been measured they are weighed as nothing: the turn reads them, which measures them, and gives up for a run once they have taken FOLD_GIVE_UP_RUNS runs' time, which a table with no index on the grouping columns makes them.
				 *
				 * Where reading those groups apart would cost more than a run, it runs, and a run leaves no state: the next such commit meets the same groups unheld, and runs again. What each of those runs cost over the moves it stood in for is counted, and so is what each read of a group not held cost a turn that read it (probe_prepare). Once that is what one read of every group at once costs (a whole fold: the rows a run reads, each handed to its group's states), the turn is that read instead, after which every group that has a row is held and such commits are moves. A commit that comes once pays for a run or its reads; commits that keep coming pay for one whole fold, at most twice what the best choice would have cost them.
				 */
				DeltaQuery *d = q->delta;
				double		moves;
				double		cost;
				const AttrNumber *group_atts;
				const Oid  *group_types;
				int			changed = -1;
				int			nchanges = list_length(d->changes);
				int			s;

				/* Over joins the changes may be a joined table's: a move is then one read of the join rows its row is in. */
				for (s = 0; s < kyber_delta_nsec(q->kept->delta); s++)
					if (d->sec_changes[s] != NIL)
					{
						changed = s;
						nchanges += list_length(d->sec_changes[s]);
					}
				moves = nchanges * (d->move_cost > 0 ? d->move_cost : MOVE_COST_GUESS);
				cost = moves;
				if (!d->whole_due && cost <= d->run_cost)
				{
					/* Which groups a joined table's rows are in only the turn finds: where not every group is held, each row is weighed as one group to read. */
					int			unheld = changed < 0 ? kyber_delta_count_keys_unheld(q->kept->delta, d->changes, d->groups) :
						kyber_groups_whole_held(d->groups) ? 0 : kyber_delta_sec_count_keys(q->kept->delta, changed, d->sec_changes[changed], false);

					if (unheld < 0)
					{
						d->rerun = true;
						continue;
					}
					if (d->change_cost > 0 && d->cost_probes >= 3)
						cost += unheld * d->change_cost;
					if (unheld > 0 && !d->whole_over && kyber_delta_key(q->kept->delta, &group_atts, &group_types) > 0)
					{
						if (cost > d->run_cost && !d->weighed)
							d->forgone += d->run_cost - moves;
						if (d->forgone >= (d->whole_cost > 0 ? d->whole_cost : WHOLE_FOLD_RUNS * d->run_cost))
							d->whole_due = true;
					}
				}
				if (d->whole_due)
				{
					d->forgone = 0;
					cost = 0;
				}
				if (cost > d->run_cost && (d->weighed ? d->cost_runs : ++d->cost_runs) % 16 != 0)
				{
					d->rerun = true;
					delta_breaks++;
					if (d->members != NULL)
						will_probe = true;
					continue;
				}
				if (cost <= d->run_cost)
					d->cost_runs = 0;
				d->weighed = true;
			}
			else if (q->delta->change_cost > 0 && q->delta->run_cost > 0 && q->delta->cost_probes >= 3)
			{
				int			nkeys = 0;
				bool		any_sec = false;
				ListCell   *cc;
				int			s;

				/* Counting the keys makes each, as a probe does: where the most these changes can name, an old row's and a new row's each, cost no more than the last run, there is no need. A change to a joined table can name any number of keys, so it is always counted. */
				foreach(cc, q->delta->changes)
				{
					KyberChange *c = lfirst(cc);

					nkeys += (c->oldt != NULL) + (c->newt != NULL);
				}
				for (s = 0; s < kyber_delta_nsec(q->kept->delta); s++)
					any_sec |= q->delta->sec_changes[s] != NIL;
				if (any_sec || nkeys * q->delta->change_cost > q->delta->run_cost)
				{
					nkeys = q->delta->changes != NIL ? kyber_delta_count_keys(q->kept->delta, q->delta->changes) : 0;
					for (s = 0; nkeys >= 0 && s < kyber_delta_nsec(q->kept->delta); s++)
						if (q->delta->sec_changes[s] != NIL)
						{
							int			sn = kyber_delta_sec_count_keys(q->kept->delta, s, q->delta->sec_changes[s], q->delta->corr[s] != NULL);

							/* A sublink table's old row no map says yet: one will, after the run this sends it to. */
							if (sn < 0 && q->delta->corr[s] == NULL && q->delta->corr_on[s])
							{
								q->delta->want_corr = true;
								q->delta->eager_skip &= 1;
							}

							nkeys = sn < 0 ? -1 : nkeys + sn;
						}
				}

				if (nkeys < 0)
				{
					q->delta->rerun = true;
					continue;
				}
				/* A turn counts once, however many batches it waits through: one whose commit is not visible yet, or that a cap leaves for the next, is weighed again, and counted again it would move the sixteenth turn on. */
				if (!q->delta->whole_due && nkeys * q->delta->change_cost > q->delta->run_cost && (q->delta->weighed ? q->delta->cost_runs : ++q->delta->cost_runs) % 16 != 0)
				{
					q->delta->rerun = true;
					delta_breaks++;
					/* Its members and maps can outlast the run where decoding has passed every commit the run shows, as for a probe. */
					if (q->delta->members != NULL || corr_held(q->delta))
						will_probe = true;
					continue;
				}
				if (nkeys * q->delta->change_cost <= q->delta->run_cost)
					q->delta->cost_runs = 0;
				q->delta->weighed = true;
			}
			q->kept->delta_batch = lappend(q->kept->delta_batch, q);
			will_probe = true;
		}
		MemoryContextSwitchTo(old);
	}
	/*
	 * A probe shows what the snapshot shows: every commit it shows must have reached its queries, or a state would hold half of one. So must a run, to name every commit it shows, and for its results to reach a client with the other queries that commit reached (joins_turn). On the commit ring the wait is for the frames of commits the snapshot shows that are still on their way, which their slots name (KyberRingInflightXid), and is brief.
	 */
	batch_caught_up = false;
	if (!in_recovery)
	{
		bool		advanced = false;

		batch_caught_up = probe_catch_up(&advanced, batch_insert_end);
		/*
		 * A catalog change on its way through decoding: decoding cannot catch up with this snapshot until the batch has ended, and its runs would show commits it had not decoded without naming them. The batch waits for the next pass, which decodes first; for CATCH_UP_PASSES at most, since a change in every pass would hold every batch back, and then such a commit is named in a delivery of its own (name_late).
		 */
		if (!batch_caught_up && !using_core_ring && catch_up_waits < CATCH_UP_PASSES)
		{
			catch_up_waits++;
			foreach(lc, dirty)
			{
				LiveQuery  *q = lfirst(lc);

				if (q->delta)
					q->delta->outcome = NULL;
				if (q->kept)
				{
					q->kept->delta_batch = NIL;
					q->kept->family = NIL;
				}
			}
			batch_end(batch);
			pgstat_report_activity(STATE_IDLE, NULL);
			MemoryContextSwitchTo(outer);
			MemoryContextDelete(batch);
			room_owed = NIL;
			list_free(dirty);
			return true;
		}
		catch_up_waits = 0;
		if (!batch_caught_up && will_probe)
			foreach(lc, dirty)
			{
				DeltaQuery *d = ((LiveQuery *) lfirst(lc))->delta;

				if (d == NULL)
					continue;
				/* A catalog change on its way through decoding costs each query it sends to a run what an invalidation costs. */
				if (!d->rerun && delta_has_changes(d))
					delta_revalidations++;
				d->rerun = d->lost = true;
			}
		else if (batch_caught_up)
			batch_caught = snap;
		if (advanced)
			ran = true;
	}
#if PG_VERSION_NUM >= 160000
	/* So must a standby's run, which takes another snapshot for it (standby_caught_up), and one that still cannot catch up runs all the same and leaves them to name_late. A probe catches up in its own turn. */
	else if (in_recovery && !will_probe && standby_caught_up(batch, &snap))
		batch_caught = snap;
#endif
	/* What that decoded reached queries the list does not hold. The snapshot shows it, so they run in this batch where its caps allow it. */
	if (!in_recovery)
		dlist_foreach(iter, &dirty_queue)
		{
			LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);

			if (q->dead || q->listed == batch_number || (!check_turn(q) && rerun_deferred(q, now)))
				continue;
			q->listed = batch_number;
			/* Too late for this batch's families: it may join the closing stretch all the same (joins_turn). */
			q->weighed = batch_number;
			dirty = lappend(dirty, q);
		}
	if (!in_recovery)
		hold_back(dirty, snap, now);

	/*
	 * The batch's time starts with its runs: the time it is held to is how long a result waits for the others', and
	 * none is made yet. Counted from before the catch-up, a worker whose decoding fell behind its commits spent the
	 * batch catching up and then ran one query in it, so every other waited with its commits piling up, which made
	 * the next catch-up longer still.
	 */
	INSTR_TIME_SET_CURRENT(started);
again:
	runs_before = runs;
	foreach(lc, dirty)
	{
		LiveQuery	   *q = lfirst(lc);
		int			n;

		/* It ran in its family's turn. */
		if (q->last_batch == batch_number || q->dead)
			continue;
		/* Held back with a query put off (hold_back), or waiting for its throttle's tick. */
		if (query_due(q) > now && !check_turn(q))
			continue;
		if (closing && !joins_turn(q, snap, now))
			continue;
		/*
		 * A commit is decoded once its record is flushed, which can be before it is visible (while
		 * a synchronous standby has not answered): a run now could not show it. The query waits,
		 * still dirty, until a commit it waits for is visible, whose callback wakes this worker, or
		 * without the preload its next look; unless a subscription that has no result yet needs its
		 * first.
		 */
		if (q->txids != NIL && !shows_any(snap, q->txids) && !has_fresh(q))
			continue;
		if (!can_run(q))
		{
			/* It waits for a client to read, without holding back how far others see the worker got. */
			if (has_fresh(q))
				q->held = true;
			else
				clear_dirty(q);
			continue;
		}
		/* A worker that is to end (wait_for_successor) leaves the rest to its successor. */
		if (recycle_now)
		{
			stopped = true;
			break;
		}
#if PG_VERSION_NUM >= 160000
		/* A standby's snapshot shows what replay applied, decoded or not, and a run handed over reads at one decoding has reached. Taking another leaves what the batch's probes worked out to runs, so it waits for a batch with none, a few times. */
		if (in_recovery && !handover_ready() && helpers_allowed() > 0 && (check_turn(q) || !delta_usable(q)) && Max(q->last_ms, q->kept ? q->kept->run_ms : 0) >= kyber_rerun_helper_ms)
		{
			if (will_probe && ++handover_waits <= HANDOVER_WAITS)
				continue;
			handover_waits = 0;
			(void) standby_caught_up(batch, &snap);
		}
#endif
		/* An expensive run goes to a helper, and its query's turn comes when that is done: no other query waits for it. */
		if (q->job == 0 && offload_takes(q))
		{
			bool		ok;

			if (q->recheck)
			{
				q->recheck = false;
				if (!recheck_subscribers(q))
				{
					wrote = true;
					q->dead = true;
					ran = true;
					continue;
				}
			}
			ok = offload(q, snap);
			if (ok)
			{
				handed |= q->job > 0;
				ran |= q->job > 0;
				continue;
			}
		}
		if (!closing)
		{
			/*
			 * The cap, an expensive query, or one of no known cost after cheap ones: the rest wait for the next batch, in their places at the front of the queue, and the results before them reach their clients at this commit, not after it. So does any query once the batch has taken its time.
			 */
			bool		ends = runs >= KYBER_BATCH_MAX_QUERIES ||
				(runs > 0 && (q->last_ms >= EXPENSIVE_RERUN_MS || (q->last_ms == 0 && ran_cheap)));

#ifdef KYBER_FAULTS
			ends = ends || (kyber_batch_faults > 0 && runs >= kyber_batch_faults);
#endif

			if (!ends && runs > 0)
			{
				instr_time	elapsed;

				INSTR_TIME_SET_CURRENT(elapsed);
				INSTR_TIME_SUBTRACT(elapsed, started);
				ends = INSTR_TIME_GET_MILLISEC(elapsed) >= KYBER_BATCH_MAX_MS;
			}
			if (ends && in_recovery)
			{
				stopped = true;
				break;
			}
			/* On a primary the batch goes on for the cheap queries that keep a commit's results on each client together, within its time: no query's result waits longer for the others'. */
			closing = ends;
			if (closing && !joins_turn(q, snap, now))
				continue;
		}
		if (closing)
		{
			instr_time	elapsed;

			INSTR_TIME_SET_CURRENT(elapsed);
			INSTR_TIME_SUBTRACT(elapsed, started);
			if (INSTR_TIME_GET_MILLISEC(elapsed) >= KYBER_BATCH_MAX_MS)
			{
				stopped = true;
				break;
			}
		}
		ran_cheap = q->last_ms != 0;
		/*
		 * On a standby only the end of a transaction undoes what a run left that the transaction scopes: a cursor a function opened, an advisory lock it took (a run's settings are undone at a nest level of its own). So a turn goes on while every plan run in it shares a run (kyber_plan_shares_a_run), as a family's members do, and the next query after one that does not takes a transaction of its own. The outcomes a probe group worked out stay on the snapshot they were worked out on.
		 */
		if (runs > 0 && in_recovery && kyber_turn_tainted && !(delta_usable(q) && q->delta->outcome &&
															   q->delta->outcome->snapshot_number == snapshot_number))
		{
			batch_end(batch);
			if (wrote)
				wake_clients();
			batch_begin(batch);
			snap = batch_snapshot;
		}
		/* While a rerun has lately met a lock: a query whose tables have one queued waits, without running. */
		if (now < lock_wary_until && rerun_blocked(q))
		{
			defer_rerun(q, LOCK_RETRY_MS);
			q->lock_deferred = true;
			continue;
		}
		/* Count the turn only when a query takes it: a catalog change can make every other batch wait for decoding, always the expensive one's. */
		if (runs == 0)
			expensive_led = q->last_ms >= EXPENSIVE_RERUN_MS;
		runs++;
		ran = true;
		MemoryContextReset(run);
		MemoryContextSwitchTo(run);
		budget_walk_if_due();
		/* A role changed: a subscriber that may no longer have the query hears so before any other body, a delta's or a run's. */
		if (q->recheck)
		{
			q->recheck = false;
			if (!recheck_subscribers(q))
			{
				wrote = true;
				q->dead = true;
				continue;
			}
		}
		/* An outcome is applied on the snapshot it was worked out on. On a standby an error, or a run between, takes another (batch_begin), and what the outcome took in cannot be worked out again: the query runs. */
		if (q->delta != NULL && q->delta->outcome != NULL && q->delta->outcome->snapshot_number != snapshot_number)
		{
			q->delta->outcome = NULL;
			q->delta->rerun = true;
		}
		if (delta_usable(q))
		{
			bool		probed = true;

			/* Each call works out q, sends it to its run, finds no change of its visible, or puts it off behind a lock; one that stopped at another's error leaves q to try again. */
			while (probed && q->delta->outcome == NULL && delta_usable(q) && list_member_ptr(q->kept->delta_batch, q))
			{
#if PG_VERSION_NUM >= 160000
				/* A standby's snapshot shows what replay applied, decoded or not; after an error the next probe has another. */
				if (in_recovery && !standby_caught_up(batch, &snap))
				{
					q->delta->rerun = true;
					break;
				}
#endif
				probed = probe_prepare(q->kept, q, snap, batch, false);
				snap = batch_snapshot;
			}
			if (!probed)
				continue;
			if (q->delta->outcome != NULL && q->delta->outcome->snapshot_number != snapshot_number)
			{
				q->delta->outcome = NULL;
				q->delta->rerun = true;
			}
#ifdef KYBER_PROBATION
			if (q->delta->outcome != NULL && delta_usable(q) &&
				(kyber_delta_on_probation(q->kept->delta) > 0 || (q->delta->outcome->family && kyber_delta_family_on_probation(q->kept->delta) > 0)))
			{
				probation_turn(q, run, &snap, &wrote);
				continue;
			}
#endif
			if (q->delta->outcome != NULL && delta_usable(q))
			{
				MemoryContext old = MemoryContextSwitchTo(batch);
				ListCell   *mc;

				delta_finish(q, snap);
				MemoryContextSwitchTo(old);
				wrote = true;
				/* A query its seeds took past the budget left the path in delta_finish. */
				if (!q->dead && q->delta && q->delta->check && !q->dirty)
					check_after_change(q);
				snap = batch_snapshot;
				/*
				 * On a standby the next turn that runs takes a snapshot of its own, so the outcomes q's probes worked out for the other queries of its plan are applied now, on theirs, each as that query's turn.
				 */
				foreach(mc, in_recovery ? dirty : NIL)
				{
					LiveQuery  *m = lfirst(mc);

					if (m == q || m->dead || m->kept != q->kept || m->last_batch == batch_number || m->recheck || !can_run(m) ||
						m->delta == NULL || m->delta->outcome == NULL || m->delta->outcome->snapshot_number != snapshot_number || !delta_usable(m))
						continue;
					m->last_batch = batch_number;
					runs++;
					MemoryContextReset(run);
					old = MemoryContextSwitchTo(batch);
					delta_finish(m, snap);
					MemoryContextSwitchTo(old);
					if (!m->dead && m->delta && m->delta->check && !m->dirty)
						check_after_change(m);
					snap = batch_snapshot;
				}
				continue;
			}
		}
		/* A check's turn with no change to apply first: the result held is all that was ever decoded. The checks of the queries of its plan due in this batch run with it, as a family, where they can. */
		if (check_turn(q) && offload_check(q, snap))
		{
			clear_dirty(q);
			q->pending = InvalidXLogRecPtr;
			handed |= q->delta->check_job > 0;
			continue;
		}
		if (check_turn(q))
		{
			int			done = 0;

			/* What the batch delivered goes out first: a check sends nothing, and its clients need not wait for it. */
			wake_clients();
			n = check_family_of(q, members, KYBER_BATCH_MAX_QUERIES - runs + 1, now);
			if (n >= 2)
			{
				FamilyEnd	end;
				ErrorData  *error = NULL;
				TimestampTz stopped_started = 0;
				uint64		before;
				int			i;

				AcceptInvalidationMessages();
				before = invalidations;
#ifdef KYBER_FAULTS
				fault_pause(kyber_check_pause, "kyber.check_pause");
#endif
				/* Checks, as delta_check's: what reaches each query stays what its last run recorded. */
				in_delta_check = true;
				done = run_family(members, n, run, started, &end, &error, &stopped_started);
				in_delta_check = false;
				snap = batch_snapshot;
				for (i = 0; i < done; i++)
				{
					LiveQuery  *m = members[i].q;

					m->last_batch = batch_number;
					clear_dirty(m);
					m->pending = InvalidXLogRecPtr;
					delta_check_judge(m, members[i].result, m->delta->check_from != 0 ? m->delta->check_from : before);
				}
				if (done > 0)
				{
					families++;
					family_queries += done;
					runs += done - 1;
				}
				/* One that met its limit, or failed, is checked again alone in its turn; those after it stay dirty, in their places. */
			}
			if (done == 0)
			{
				clear_dirty(q);
				q->pending = InvalidXLogRecPtr;
				delta_check(q, run);
				snap = batch_snapshot;
			}
			continue;
		}
		n = family_of(q, members, KYBER_BATCH_MAX_QUERIES - runs + 1, snap, now);
		if (n >= 2)
		{
			FamilyEnd	end;
			ErrorData  *error = NULL;
			TimestampTz stopped_started = 0;
			int			done;
			int			i;

			double		family_cpu = worker_cpu_us();
			double		delay_started = run_delay_us();
			double		delayed = 0;
			double		members_elapsed = 0;
			uint64		offs = one_offs;

			SetCurrentStatementStartTimestamp();
			pgstat_report_activity(STATE_RUNNING, q->query);
			run_cap_ms = kyber_rerun_helper_ms;
			for (i = 0; i < n && run_cap_ms > 0; i++)
				if (!run_moves(members[i].q))
					run_cap_ms = 0;
			done = run_family(members, n, run, started, &end, &error, &stopped_started);
			snap = batch_snapshot;
			/* The time the machine kept the worker from the CPU, each run's part of it by what it took. */
			if (delay_started >= 0)
				delayed = Max(run_delay_us() - delay_started, 0);
			for (i = 0; i < done; i++)
				members_elapsed += members[i].elapsed_us;
			/* Each run's cost takes its share of what the family's runs share, as a probe's does. */
			if (done > 0)
			{
				double		shared = worker_cpu_us() - family_cpu;

				for (i = 0; i < done; i++)
					shared -= members[i].cpu_us;
				for (i = 0; i < done; i++)
				{
					members[i].cpu_us += Max(shared, 0) / done;
					if (members[i].result)
						members[i].result->cold = one_offs != offs;
				}
			}
			for (i = 0; i < done; i++)
			{
				LiveQuery  *m = members[i].q;
				double		part = members_elapsed > 0 ? delayed * members[i].elapsed_us / members_elapsed : 0;

				finish_run(m, take_turn(m), members[i].result, NULL, &members[i].readset, 0, members[i].elapsed_us, Max(members[i].elapsed_us - part, 0), members[i].cpu_us, snap, &wrote);
			}
			if (done > 0)
			{
				families++;
				family_queries += done;
				runs += done - 1;
			}
			if (done < n && end == FAMILY_ENDED && run_was_cut(error))
			{
				/* Still dirty: a helper takes it in its turn. */
				members[done].q->last_ms = kyber_rerun_helper_ms;
				ran = true;
			}
			else if (done < n && end == FAMILY_ENDED)
			{
				LiveQuery  *m = members[done].q;

				finish_run(m, take_turn(m), NULL, error, NULL, stopped_started, (double) (GetCurrentTimestamp() - stopped_started), (double) (GetCurrentTimestamp() - stopped_started), 0, snap, &wrote);
				runs++;
			}
			else if (done < n && end == FAMILY_FAILED && members[done].q != q)
			{
				MemoryContextReset(run);
				MemoryContextSwitchTo(run);
				run_alone(members[done].q, run, &snap, &wrote);
				runs++;
			}
			run_cap_ms = 0;
			/* A family that stopped short: those after it stay dirty, in their places, each coming up in its turn. */
			if (q->last_batch == batch_number)
				continue;
			MemoryContextReset(run);
			MemoryContextSwitchTo(run);
		}
		run_alone(q, run, &snap, &wrote);
	}
	/* A query that joined can reach a client another left behind earlier in the list: once more, until a pass runs none. */
	if (closing && !stopped && runs > runs_before)
		goto again;
	/* What the runs delivered goes out before the maps that follow them are made, which take their own time. */
	wake_clients();
	if (handed)
		offload_handed();
	handed = false;
	/*
	 * The queries whose runs in this batch are to be followed by the making of their members: at the batch's snapshot still, which is their runs'. One the run left owing another run is seeded after that one. On a standby a batch can have taken another snapshot since a run (run_batch's turns), and then that run's query is seeded after a later one; so can a turn a run left something in that only a rollback undoes.
	 */
	foreach(lc, dirty)
	{
		LiveQuery  *q = lfirst(lc);

		if (q->dead || q->delta == NULL || !q->delta->seed_due)
			continue;
		q->delta->seed_due = false;
		if (in_recovery && (q->delta->seed_snapshot != snapshot_number || kyber_turn_tainted))
			continue;
		if (!q->delta->rerun && q->kept != NULL && q->kept->delta != NULL && q->result != NULL && q->result->keys != NULL && (kyber_delta_remembers(q->kept->delta) || corr_wanted(q) || eager_due(q)))
			(void) probe_prepare(q->kept, q, snap, batch, true);
	}
	/* Whatever the caps left is computed again in a later batch: this batch's memory goes. */
	foreach(lc, dirty)
	{
		LiveQuery  *q = lfirst(lc);

		if (q->delta)
			q->delta->outcome = NULL;
		if (q->kept)
		{
			q->kept->delta_batch = NIL;
			q->kept->family = NIL;
		}
	}
	batch_end(batch);
	pgstat_report_activity(STATE_IDLE, NULL);
	MemoryContextSwitchTo(outer);
	MemoryContextDelete(batch);
	room_owed = NIL;
	/* A warning alone also closes a publication. */
	wake_clients();

	/* The ones that failed are gone, with their subscriptions; only a run in this batch fails one. */
	foreach(lc, dirty)
		if (((LiveQuery *) lfirst(lc))->dead)
			drop_query(lfirst(lc));
	list_free(dirty);
	budget_walk_if_due();
	return ran;
}

/* Whether this database's owner changed since the worker last looked. */
static bool
read_database_owner(void)
{
	Oid			owner = database_owner;
	HeapTuple	tup;
	bool		closed = false;

	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	tup = SearchSysCache1(DATABASEOID, ObjectIdGetDatum(MyDatabaseId));
	if (HeapTupleIsValid(tup))
	{
		owner = ((Form_pg_database) GETSTRUCT(tup))->datdba;
		closed = !((Form_pg_database) GETSTRUCT(tup))->datallowconn;
		ReleaseSysCache(tup);
	}
	CommitTransactionCommand();
	/*
	 * Without the preload no hook sees DROP DATABASE, which refuses a database whose worker holds its slot,
	 * even WITH (FORCE). ALTER DATABASE … ALLOW_CONNECTIONS false is how to say it first: the worker
	 * ends, and no client can start another.
	 */
	if (closed && !kyber_preloaded)
	{
		ereport(LOG, (errmsg("kyber's worker ends: its database no longer allows connections")));
		proc_exit(0);
	}
	if (owner == database_owner)
		return false;
	database_owner = owner;
	return true;
}

static Progress visible_commits;

/*
 * The commits a proof names: those decoded whose transactions have finished. A snapshot shows a
 * rolled-back transaction as finished too, so a proof starts from decoded commits instead. On a
 * primary a commit is decoded once its record is flushed, before it leaves the proc array (for as
 * long as a synchronous standby takes to answer), and it sends its catalog messages after that; its
 * lock on its own xid goes only once both are done, COMMIT PREPARED's too
 * (FinishPreparedTransaction). So the worker takes that lock for a moment without waiting, as a
 * session lock, since it is between transactions: a commit whose lock it cannot have is still
 * finishing, and waits for a later pass. On a standby the worker reads only replayed records, whose
 * commits are visible and whose messages are sent. The caller takes in the catalog's messages after
 * this, before any proof names these commits.
 */
static void
collect_progress(void)
{
	KyberPending *pending;
	int			kept = 0;
	int			i;

	if (!dctx)
		return;
	pending = kyber_decoder_pending(dctx);
	for (i = 0; i < pending->n; i++)
	{
		uint64		x = pending->xids[i];

		if (!in_recovery)
		{
			LOCKTAG		tag;

			SET_LOCKTAG_TRANSACTION(tag, (TransactionId) x);
#ifdef KYBER_FAULTS
			/* The planted bug: a commit counts before it has left the proc array and sent its messages. */
			if (kyber_progress_faults != 1)
#endif
			{
				/* A full lock table answers not available, as a commit still finishing does, rather than raising and ending the worker. */
#if PG_VERSION_NUM >= 180000
				LockAcquireResult got = LockAcquireExtended(&tag, ShareLock, true, true, false, NULL, false);
#else
				LockAcquireResult got = LockAcquireExtended(&tag, ShareLock, true, true, false, NULL);
#endif

				if (got == LOCKACQUIRE_NOT_AVAIL)
				{
					/* Still finishing: it waits for a later pass, in its place. */
					pending->xids[kept++] = x;
					continue;
				}
				LockRelease(&tag, ShareLock, true);
			}
		}
		prove_commit(x);
	}
	pending->n = kept;
}

/* A commit finished, for the next proof to name. */
static void
prove_commit(uint64 x)
{
	if (x > visible_commits.newest)
	{
		uint64		d = x - visible_commits.newest;

		visible_commits.mask = d >= KYBER_PROOF_BITS ? 0 : visible_commits.mask << d;
		visible_commits.newest = x;
	}
	if (visible_commits.newest - x < KYBER_PROOF_BITS)
		visible_commits.mask |= UINT64CONST(1) << (visible_commits.newest - x);
}

#if HAVE_KYBER_CORE
/* Whether the next proof names this commit already. */
static bool
commit_proven(uint64 x)
{
	return x <= visible_commits.newest && visible_commits.newest - x < KYBER_PROOF_BITS &&
		(visible_commits.mask >> (visible_commits.newest - x)) & 1;
}
#endif

/* Whether a message on functions since the last sweep was for this function. */
static bool
function_changed(Oid fn)
{
	int			i;

	for (i = 0; i < nfunction_changes; i++)
		if (GetSysCacheHashValue1(function_changes[i].cacheid, ObjectIdGetDatum(fn)) == function_changes[i].hash)
			return true;
	return false;
}

/*
 * Which kept plans the messages on functions since the last sweep reach, each marked `reached`: one
 * whose statement's calls are not known, one that calls a function a message was for, and one that
 * calls a function of the same name as one a message was for, which a fresh parse may choose
 * instead (a new overload, or one renamed or moved into place). A language's message reaches only
 * those not known, since every function a known one calls is Postgres's own, in C. A message for
 * kyber.subscribe can take a subscriber's right to its live queries away: returns false, and the
 * sweep is every query's. A hash names a function that is gone, or another by chance: a plan that
 * called it is reached, and one that did not costs a rerun at most.
 */
static bool
functions_reach(void)
{
	List	   *named = NIL;
	bool		every = false;
	HASH_SEQ_STATUS seq;
	PlanBucket *b;

	SetCurrentStatementStartTimestamp();
	StartTransactionCommand();
	{
		Oid			subscribe = subscribe_function();

		every = OidIsValid(subscribe) && function_changed(subscribe);
	}
	if (!every && nfunction_changes > 0)
	{
		Relation	rel = table_open(ProcedureRelationId, AccessShareLock);
		SysScanDesc scan = systable_beginscan(rel, InvalidOid, false, NULL, 0, NULL);
		HeapTuple	tup;
		List	   *names = NIL;
		ListCell   *lc;

		while (HeapTupleIsValid(tup = systable_getnext(scan)))
		{
			Form_pg_proc p = (Form_pg_proc) GETSTRUCT(tup);

			if (function_changed(p->oid))
				names = lappend(names, pstrdup(NameStr(p->proname)));
		}
		systable_endscan(scan);
		table_close(rel, AccessShareLock);
		foreach(lc, names)
		{
			CatCList   *list = SearchSysCacheList1(PROCNAMEARGSNSP, CStringGetDatum((char *) lfirst(lc)));
			int			j;

			for (j = 0; j < list->n_members; j++)
				named = lappend_oid(named, ((Form_pg_proc) GETSTRUCT(&list->members[j]->tuple))->oid);
			ReleaseSysCacheList(list);
		}
	}
	if (!every)
	{
		hash_seq_init(&seq, kept_plans);
		while ((b = hash_seq_search(&seq)) != NULL)
		{
			ListCell   *lc;

			foreach(lc, b->plans)
			{
				KeptPlan   *k = lfirst(lc);
				int			i;

				k->reached = !k->calls_known;
				for (i = 0; !k->reached && i < k->ncalls; i++)
					k->reached = function_changed(k->calls[i]) || list_member_oid(named, k->calls[i]);
			}
		}
	}
	CommitTransactionCommand();
	return !every;
}

/*
 * Takes in the messages other sessions sent; a change no relation's invalidation speaks for makes
 * every query run again, behind those waiting already, but for a function's, which makes those it
 * reaches run again (functions_reach). It looks after the WAL is decoded, so that a
 * client waiting for a position past a commit it has seen waits for these runs too (`pending`).
 *
 * The plan cache knows only the functions a plan names, and none of what a plan folded away (an
 * immutable function's value) or of what a parse chose (a cast): the kept plans go, so that each
 * result is the one a fresh parse gives.
 */
/*
 * The ring's frames of DDL since the last pass reach their queries, as decoding reaches them at each commit
 * (decoder.c's kyber_commit): a relation a frame's relcache messages named reaches the queries whose last run depended
 * on it or its storage, a type there before changed reaches every query, and a table's row type the queries whose runs
 * called a function with a body of its own. A query whose relations a run could not all say is reached by any of
 * these. The messages came before their frames, and this pass has taken them in.
 */
static void
ring_ddl_reach(void)
{
	HASH_SEQ_STATUS seq;
	QueryEntry *qe;

	ring_ddl = false;
	if (ring_inval_all || ring_ninval > 0 || ring_types_all || ring_types_bodies)
	{
		StartTransactionCommand();
		hash_seq_init(&seq, queries);
		while ((qe = hash_seq_search(&seq)) != NULL)
		{
			LiveQuery  *q = qe->query;
			bool		reached = ring_inval_all || ring_types_all || !q->depends_held ||
				(ring_types_bodies && q->calls_bodies);

			if (q->dead)
				continue;
			if (!reached && ring_ninval > 0)
			{
				List	   *rels = with_storage(list_copy(q->depends));

				for (int i = 0; i < ring_ninval && !reached; i++)
					reached = list_member_oid(rels, ring_inval_rels[i]);
				list_free(rels);
			}
			if (reached)
				on_hit(q->id, ring_ddl_xid, ring_ddl_lsn, false);
		}
		CommitTransactionCommand();
	}
	ring_ninval = 0;
	ring_inval_all = false;
	ring_types_all = false;
	ring_types_bodies = false;
}

static void
forget_kept_plans(bool targeted)
{
	HASH_SEQ_STATUS seq;
	PlanBucket *b;

	hash_seq_init(&seq, kept_plans);
	while ((b = hash_seq_search(&seq)) != NULL)
	{
		ListCell   *lc;

		foreach(lc, b->plans)
		{
			KeptPlan   *k = lfirst(lc);

			if (targeted && !k->reached)
				continue;
			if (k->calls)
				pfree(k->calls);
			k->calls = NULL;
			k->ncalls = 0;
			k->calls_known = false;
			if (k->plan)
				free_kept_plan(k->plan);
			k->plan = NULL;
			if (k->wide)
				free_kept_plan(k->wide);
			k->wide = NULL;
			k->verified = 0;
			/* A classification is of the plan it was made from: the next run classifies the next plan. */
			if (k->delta)
				free_delta_plan(k->delta);
			k->delta = NULL;
			k->refused = 0;
		}
	}
}

static void
sweep_catalog_changes(XLogRecPtr decoded)
{
	HASH_SEQ_STATUS seq;
	QueryEntry *qe;
	bool		targeted;

	collect_progress();
	/* Read before the queue, so that whoever asked by now has sent all it saw committed. */
	SpinLockAcquire(&shared->mutex);
	sync_read = my_db->sync_asked;
	SpinLockRelease(&shared->mutex);
	AcceptInvalidationMessages();
	messages_seen = SharedInvalidMessageCounter;
	/*
	 * ALTER ROLE … SET and ALTER DATABASE … SET send only a snapshot's invalidation, which calls no callback, so any message makes the worker read the catalog again, and only a difference sweeps. A backend sends its messages after its commit is visible, so this read shows what a client that saw the commit is waiting for.
	 */
	if (SharedInvalidMessageCounter != settings_counter)
	{
		settings_counter = SharedInvalidMessageCounter;
		if (read_role_settings())
		{
			catalog_changed = true;
			count_invalidation(NAMES_ANYTHING);
		}
	}
	if (database_changed)
	{
		database_changed = false;
		if (read_database_owner())
			roles_changed = true;
	}
	if (ring_ddl)
		ring_ddl_reach();
	if (!catalog_changed && !roles_changed && nfunction_changes == 0 && !languages_changed)
		return;
	/* Messages on functions alone reach the kept plans whose statements can call what changed. */
	targeted = !catalog_changed && !roles_changed && functions_reach();
	nfunction_changes = 0;
	languages_changed = false;
	forget_kept_plans(targeted);
	hash_seq_init(&seq, queries);
	while ((qe = hash_seq_search(&seq)) != NULL)
	{
		LiveQuery  *q = qe->query;

		if (q->dead || (targeted && q->kept != NULL && !q->kept->reached))
			continue;
		if (dctx != NULL)
		kyber_decoder_forget_text(dctx, q->id);
		/* A role's memberships, or a grant on kyber.subscribe (a function's, so a catalog change): either can take a subscriber's right away. */
		q->recheck = true;
		q->job_swept = q->job != 0;
		/* A change a run alone can answer, and the changes held for it are a run's to answer too: dirty already, a query can hold some. */
		if (q->delta)
		{
#if HAVE_KYBER_CORE
			ring_delta_unindex(q);
#endif
			delta_forget(q);
			q->delta->rerun = q->delta->lost = true;
		}
		/* As a commit that reached it would (on_hit): a query held for a new subscription's room owes its others this run. */
		q->held = false;
		if (XLogRecPtrIsInvalid(q->pending))
			q->pending = decoded;
		mark_dirty(q);
	}
	catalog_changed = roles_changed = false;
	/* A newer sweep takes the waiting one's place, but never the one being waited on: a client waits for two at most. */
	if (!sweep_waited.active)
		sweep_waited = (Sweep) {true, sync_read, dirty_queued};
	else
		sweep_next = (Sweep) {true, sync_read, dirty_queued};
}

/*
 * Whether a query on the dirty queue holds nobody's position back. One held for a new subscription's
 * room is passed over when no client is owed anything by its next run: it has no commit pending, or
 * only subscriptions with no result yet, whose first is whole and made when it runs. One that has
 * both a client it has served and a commit pending runs whatever the new one's room (can_run), and
 * until it has, the worker has not got past that commit. Without the last condition, a client that
 * does not read would hold back every other client's sync() on the database.
 */
static bool
owes_no_one(LiveQuery *q)
{
	ListCell   *lc;

	/* A check changes nothing a client holds; one that finds a difference repairs by a run, which owes as any run does. */
	if (check_turn(q))
		return true;
	if (!q->held)
		return false;
	if (XLogRecPtrIsInvalid(q->pending))
		return true;
	foreach(lc, q->members)
		if (!((Sub *) lfirst(lc))->fresh)
			return false;
	return true;
}


/* A sweep was answered without a query it reached that was put off: the position published is to come down to it. */
static bool owing_sweep = false;

static int
compare_sub_floor(const void *a, const void *b)
{
	int64		x = ((const SubFloor *) a)->sub;
	int64		y = ((const SubFloor *) b)->sub;

	return x < y ? -1 : x > y;
}

/* How far a dirty query has gotten: to its earliest commit not shown, or nowhere while it owes a sweep. */
static XLogRecPtr
query_upto(LiveQuery *q)
{
	if (q->owes_sweep || XLogRecPtrIsInvalid(q->pending))
		return InvalidXLogRecPtr;
	return q->pending - 1;
}

/*
 * How many clients that asked for a position the worker has answered: it took in the queue after they
 * asked, and every query a sweep put on the queue by then has run. The queue is first in, first out.
 */
static uint64
sync_answered(void)
{
	uint64		answered = sync_done;
	TimestampTz put_off_after = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), PUT_OFF_MS);

	while (sweep_waited.active)
	{
		dlist_iter	iter;
		bool		waiting = false;

		dlist_foreach(iter, &dirty_queue)
		{
			LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);

			if (q->queued > sweep_waited.queued)
				break;
			if (owes_no_one(q))
				continue;
			/* Put off, it holds back only its own subscriptions, which wait for it as for a commit it has not shown (query_upto). */
			if (query_due(q) > put_off_after)
			{
				q->owes_sweep = true;
				owing_sweep = true;
				continue;
			}
			waiting = true;
			break;
		}
		if (waiting)
			return answered;
		answered = Max(answered, sweep_waited.asked);
		sweep_waited = sweep_next;
		sweep_next.active = false;
	}
	return Max(answered, sync_read);
}

/* What the floors published last were made of, exactly: each query put off, where it had gotten, and its subscriptions. */
static StringInfo floors_made_of = NULL;

/*
 * How far this worker has gotten: every commit up to `decoded` was decoded, and every query it
 * reached ran again and wrote its results, but for the queries still waiting on one. Clients
 * waiting in kyber.next for a position wake when it passes theirs.
 */
static void
publish_progress(XLogRecPtr decoded)
{
	XLogRecPtr	processed = decoded;
	XLogRecPtr	processed_free = decoded;
	dlist_iter	iter;
	bool		advanced = false;
	bool		wanted;
	uint64		answered = sync_done = sync_answered();
	bool		clean = !sweep_waited.active;
	TimestampTz put_off_after = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), PUT_OFF_MS);
	List	   *put_off = NIL;
	StringInfoData made_of;
	ListCell   *lc;

	delta_settle_suspects(decoded);
	if (floors_made_of == NULL)
	{
		MemoryContext old = MemoryContextSwitchTo(worker_cxt);

		floors_made_of = makeStringInfo();
		MemoryContextSwitchTo(old);
	}
	initStringInfo(&made_of);
	dlist_foreach(iter, &dirty_queue)
	{
		LiveQuery  *q = dlist_container(LiveQuery, dirty_node, iter.cur);
		XLogRecPtr	upto;

		if (owes_no_one(q))
			continue;
		/*
		 * A query dirty with no commit pending has a subscription that has no result yet: until it
		 * runs, the worker has gotten no further for anyone.
		 */
		upto = query_upto(q);
		processed = Min(processed, upto);
		/* Put off for a while, by its share, a lock or its throttle: it holds back its own channels, not every channel's. */
		if (query_due(q) > put_off_after)
		{
			int			nmembers = list_length(q->members);

			put_off = lappend(put_off, q);
			appendBinaryStringInfo(&made_of, (char *) &q->id, sizeof(int64));
			appendBinaryStringInfo(&made_of, (char *) &upto, sizeof(XLogRecPtr));
			appendBinaryStringInfo(&made_of, (char *) &nmembers, sizeof(int));
			foreach(lc, q->members)
				appendBinaryStringInfo(&made_of, (char *) &((Sub *) lfirst(lc))->id, sizeof(int64));
		}
		else
		{
			clean = false;
			processed_free = Min(processed_free, upto);
		}
	}
	/*
	 * Another set of queries put off, or another place for one: the next generation of floors, which no client goes by until it is whole, along with where every other query has gotten.
	 */
	if (made_of.len != floors_made_of->len || memcmp(made_of.data, floors_made_of->data, made_of.len) != 0)
	{
		uint64		gen = pg_atomic_fetch_add_u64(&shared->next_id, 1);
		int			n = 0;
		SubFloor   *floors = NULL;
		bool		all;

		foreach(lc, put_off)
			n += list_length(((LiveQuery *) lfirst(lc))->members);
		/* Kept for the server's life, from the first time this database's worker puts a query off. */
		if (n > 0 && !DsaPointerIsValid(my_db->sub_floors))
			my_db->sub_floors = kyber_delivery_allocate_fixed(sizeof(SubFloor) * MAX_SUB_FLOORS);
		all = n <= MAX_SUB_FLOORS && (n == 0 || DsaPointerIsValid(my_db->sub_floors));
		SpinLockAcquire(&shared->mutex);
		my_db->floors_writing = true;
		SpinLockRelease(&shared->mutex);
		/* No client reads what follows as a generation until the flag is seen, and it is seen first. */
		pg_memory_barrier();
		if (all && n > 0)
			floors = kyber_delivery_address(my_db->sub_floors);
		n = 0;
		foreach(lc, put_off)
		{
			LiveQuery  *q = lfirst(lc);
			XLogRecPtr	upto = query_upto(q);
			ListCell   *mc;

			foreach(mc, q->members)
			{
				Sub		   *s = lfirst(mc);

				kyber_channel_set_floor(s->channel, s->owner, gen, upto);
				if (floors)
					floors[n++] = (SubFloor) {s->id, s->channel, s->owner, upto};
			}
		}
		if (floors)
			qsort(floors, n, sizeof(SubFloor), compare_sub_floor);
		pg_memory_barrier();
		SpinLockAcquire(&shared->mutex);
		my_db->processed_free = processed_free;
		my_db->nsub_floors = floors ? n : 0;
		my_db->sub_floors_all = all;
		my_db->floors_gen = gen;
		my_db->floors_writing = false;
		SpinLockRelease(&shared->mutex);
		resetStringInfo(floors_made_of);
		appendBinaryStringInfo(floors_made_of, made_of.data, made_of.len);
		advanced = true;
	}
	list_free(put_off);
	pfree(made_of.data);
	SpinLockAcquire(&shared->mutex);
	/* A sweep answered without a query it reached: until that query runs, the database's own position does not pass it. */
	if (owing_sweep && processed < my_db->processed)
		my_db->processed = processed;
	owing_sweep = false;
	if (processed > my_db->processed)
	{
		my_db->processed = processed;
		advanced = true;
	}
	if (processed_free > my_db->processed_free)
	{
		my_db->processed_free = processed_free;
		advanced = true;
	}
	wanted = my_db->sync_wanted != InvalidXLogRecPtr;
#ifdef KYBER_FAULTS
	/* The planted bug: a proof while queries still owe a result. */
	if (kyber_progress_faults == 2)
		clean = true;
#endif
	/* Only the put-off subscriptions may still owe a result. Reissue the proof when one catches up. */
	if (clean && my_db->sub_floors_all &&
		(my_db->progress.serial == 0 || visible_commits.newest != my_db->progress.newest || visible_commits.mask != my_db->progress.mask ||
		 my_db->progress.floors != my_db->floors_gen))
	{
		visible_commits.serial++;
		visible_commits.floors = my_db->floors_gen;
		my_db->progress = visible_commits;
		advanced = wanted = true;
	}
	if (advanced && my_db->processed >= my_db->sync_wanted)
		my_db->sync_wanted = InvalidXLogRecPtr;
	if (answered > my_db->sync_done)
	{
		my_db->sync_done = answered;
		advanced = wanted = true;
	}
	my_db->nqueries = (int32) hash_get_num_entries(queries);
	my_db->nsubs = (int32) hash_get_num_entries(subs);
	my_db->reruns = reruns;
	my_db->parallel_runs = parallel_runs;
	my_db->helper_runs = helper_runs;
	my_db->helper_drops = helper_drops;
	my_db->helper_checks = helper_checks;
	my_db->conflicts = conflicts;
	my_db->replay_waits = replay_waits;
	my_db->replay_misses = replay_misses;
	my_db->checks = dctx ? kyber_decoder_checks(dctx) : 0;
	my_db->ncoarse = ncoarse;
	my_db->memory = budget_used();
	my_db->max_memory = budget_limit();
	my_db->decoding = decoding;
	my_db->families = families;
	my_db->family_queries = family_queries;
	my_db->family_probes = family_probes;
	my_db->family_probe_queries = family_probe_queries;
	my_db->nplans = nkept;
	my_db->deltas = deltas;
	my_db->probes = probes;
	my_db->maintained = maintained;
	my_db->folds = folds;
	my_db->member_seeds = member_seeds;
	my_db->whole_folds = whole_folds;
	my_db->probe_ms = probe_ms;
	my_db->probe_wait_ms = probe_wait_ms;
	my_db->run_ms = run_ms;
	my_db->run_wait_ms = run_wait_ms;
	my_db->ndelta = on_path;
	my_db->delta_breaks = delta_breaks;
	my_db->delta_rests = delta_rests;
	my_db->delta_rest_holds = delta_rest_holds;
	my_db->delta_returns = delta_returns;
	my_db->delta_checks = delta_checks;
	my_db->delta_mismatches = delta_mismatches;
	my_db->delta_revalidations = delta_revalidations;
	my_db->classifications = classifications;
	my_db->probation_passes = probation_passes;
	my_db->scrubs = scrubs;
	my_db->batches = batch_number;
	my_db->turns = turn_number;
	my_db->pass_gap_ms = gap_in_force();
	my_db->gap_waits = gap_waits;
	my_db->probation_failures = probation_failures;
	SpinLockRelease(&shared->mutex);
	if (advanced && wanted)
		ConditionVariableBroadcast(&my_db->cv);
}

/* Whether this worker said it is running: from then on a launch flag in shared memory is another's. */
static bool announced = false;

/* What the kept plans and their classifications hold: memory of the live queries', though the budget counts it with the rest. */
static Size
kept_bytes(void)
{
	HASH_SEQ_STATUS seq;
	PlanBucket *b;
	Size		bytes = 0;

	hash_seq_init(&seq, kept_plans);
	while ((b = hash_seq_search(&seq)) != NULL)
	{
		ListCell   *lc;

		foreach(lc, b->plans)
		{
			KeptPlan   *k = lfirst(lc);

			if (k->plan)
				bytes += plan_bytes(k->plan);
			if (k->delta)
				bytes += kyber_delta_bytes(k->delta);
		}
	}
	return bytes;
}

/*
 * What the worker holds that is neither its own (its queries, their read sets and indexes, decoding) nor its queries' kept plans and changes: Postgres's caches. *plans says what the plans hold.
 */
static Size
outside_bytes(Size *plans)
{
	Size		all = MemoryContextMemAllocated(TopMemoryContext, true);
	Size		mine = MemoryContextMemAllocated(worker_cxt, true) + kyber_change_bytes();

	*plans = kept_bytes();
	mine += *plans;
	return all > mine ? all - mine : 0;
}

/* outside_bytes() once the worker first ran a batch. */
static Size outside_base = 0;

/*
 * Whether what fills the budget is Postgres's caches, for a run it refuses: recycle_if_due's test, more than half of it outside the live queries and grown by a quarter of it since the first batch, with no recycle in RECYCLE_EVERY_MS. Its look between batches can come too late for the run: the budget fills within a batch, and after a look that found it not due, the next is a second later.
 */
static bool
caches_fill_budget(void)
{
	Size		limit = budget_limit();
	Size		plans = 0;
	Size		outside;
	TimestampTz last;

	if (limit == 0 || outside_base == 0)
		return false;
	SpinLockAcquire(&shared->mutex);
	last = my_db->recycled_at;
	SpinLockRelease(&shared->mutex);
	if (last != 0 && !TimestampDifferenceExceeds(last, GetCurrentTimestamp(), RECYCLE_EVERY_MS))
		return false;
	outside = outside_bytes(&plans);
	return outside > limit / 2 && outside >= outside_base + limit / 4;
}

/* With no budget, what Postgres's caches may grow by before the worker ends; and where malloc's memory outside any context is read, past what it may be. */
#define RECYCLE_NO_LIMIT ((Size) 1024 * 1024 * 1024)
#define RECYCLE_ANON_FLOOR ((Size) 256 * 1024 * 1024)

/* Linux says what anonymous memory a process has resident. A sanitizer's shadow memory and quarantine are anonymous too, and would read as lost. */
#ifdef __linux__
#define KYBER_READS_ANON
#endif
#ifdef __SANITIZE_ADDRESS__
#undef KYBER_READS_ANON
#endif
#ifdef __has_feature
#if __has_feature(address_sanitizer)
#undef KYBER_READS_ANON
#endif
#endif

#ifdef KYBER_READS_ANON
#ifdef __GLIBC__
#include <malloc.h>
#endif

/* The anonymous memory this process has resident; 0 where the kernel does not say. */
static Size
anonymous_bytes(void)
{
	FILE	   *f = AllocateFile("/proc/self/status", "r");
	char		line[128];
	unsigned long kb = 0;

	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL)
		if (sscanf(line, "RssAnon: %lu", &kb) == 1)
			break;
	FreeFile(f);
	return (Size) kb * 1024;
}
#endif

/*
 * Postgres keeps some of what a rerun makes for the life of the process, whatever the live query: every time zone a subscriber's TimeZone names, every custom setting's name, every compiled function that is dropped, every anonymous row type. The budget counts it, as it must, and nothing gives it back, so a worker past its budget by what no live query holds would refuse every new one until it restarted, and nothing restarts it while it has subscriptions. So it ends, as a pooler retires an old connection, between batches and once its clients have read what it queued: the budget full, more than half of it held outside the live queries and grown by a quarter of it since the worker first ran them, so that what a successor would hold again (catalog caches for the tables they read) is not taken for it; with no budget, grown by a gigabyte; or, on Linux, malloc's memory outside every context past the larger of the budget and 256 MB, which no walk of the contexts sees. At most once in RECYCLE_EVERY_MS for the database. Its clients see the new epoch and subscribe again, as after any restart, each result delivered whole.
 */
static void
recycle_if_due(void)
{
#ifdef KYBER_READS_ANON
	static TimestampTz checked = 0;
#endif
	static TimestampTz refused = 0;
	Size		limit = budget_limit();
	Size		plans = 0;
	Size		outside = 0;
	Size		unaccounted = 0;
	TimestampTz now = GetCurrentTimestamp();
	TimestampTz last;
	TimestampTz until;
	bool		asked = recycle_now;

	recycle_now = false;
	/* What a worker holds outside its queries once it has run some, which a successor would hold too: catalog caches for the tables they read. */
	if (outside_base == 0 && batch_number > 0)
		outside_base = Max(outside_bytes(&plans), 1);
	/* A worker that has run nothing holds nothing a successor would not. */
	if (outside_base == 0)
		return;
	SpinLockAcquire(&shared->mutex);
	last = my_db->recycled_at;
	SpinLockRelease(&shared->mutex);
	if (last != 0 && !TimestampDifferenceExceeds(last, now, RECYCLE_EVERY_MS))
		return;
	/* Postgres's caches: past half a full budget and a quarter of it grown, or with no budget, a gigabyte grown. */
	/* As soon as the budget is full, before the requests it would refuse; once it was found not to be due, a look a second. A run refused for it has left its query to the successor (wait_for_successor), and the worker ends. */
	if (asked || ((limit > 0 ? budget_used() >= limit : rest >= RECYCLE_NO_LIMIT) && TimestampDifferenceExceeds(refused, now, 1000)))
	{
		budget_walk();
		outside = outside_bytes(&plans);
		if (!asked && (limit > 0 ? (budget_used() < limit || outside <= limit / 2 || outside < outside_base + limit / 4) : outside < outside_base + RECYCLE_NO_LIMIT))
		{
			outside = 0;
			refused = now;
		}
	}
#ifdef KYBER_READS_ANON
	/* Memory that no context holds, which no walk sees: malloc's, past every context and the larger of the budget and 256 MB, once malloc has given back what it can. Read once a second. */
	if (outside == 0 && TimestampDifferenceExceeds(checked, now, 1000))
	{
		Size		contexts = budget_used() + decoding;
		Size		line = limit > 0 ? Max(limit, RECYCLE_ANON_FLOOR) : RECYCLE_NO_LIMIT;
		Size		anon;

		checked = now;
#ifdef KYBER_FAULTS
		/* A leak outside every context, for the test that this line is crossed. */
		if (kyber_memory_faults > 0)
		{
			Size		bytes = (Size) kyber_memory_faults * 1024 * 1024;
			char	   *lost = malloc(bytes);

			if (lost != NULL)
				memset(lost, 1, bytes);
		}
#endif
		anon = anonymous_bytes();
		if (anon > contexts + line)
		{
#ifdef __GLIBC__
			malloc_trim(0);
			anon = anonymous_bytes();
#endif
			if (anon > contexts + line)
				unaccounted = anon - contexts;
		}
	}
#endif
	if (outside == 0 && unaccounted == 0)
		return;
	if (outside > 0)
		ereport(WARNING,
				(errmsg("kyber's worker ends to give back memory Postgres keeps for a process's life: %zu kB of the %zu kB kyber.max_worker_memory allows is held outside its live queries, which hold %zu kB", outside / 1024, limit / 1024, (held + plans) / 1024),
				 errdetail("Time zones, custom settings' names and compiled functions a rerun used are kept for good. Its clients subscribe again, each result delivered whole; another worker ends this way no sooner than %d minutes from now.", RECYCLE_EVERY_MS / 60000)));
	else
		ereport(WARNING,
				(errmsg("kyber's worker ends: it holds %zu kB outside any memory context, past the %zu kB its contexts hold", unaccounted / 1024, (budget_used() + decoding) / 1024),
				 errdetail("Its clients subscribe again, each result delivered whole; another worker ends this way no sooner than %d minutes from now. Its memory contexts follow in this log.", RECYCLE_EVERY_MS / 60000)));
	SpinLockAcquire(&shared->mutex);
	my_db->recycles++;
	my_db->recycled_at = now;
	SpinLockRelease(&shared->mutex);
	if (unaccounted > 0)
#if PG_VERSION_NUM >= 170000
		MemoryContextStatsDetail(TopMemoryContext, 100, 100, false);
#else
		MemoryContextStatsDetail(TopMemoryContext, 100, false);
#endif
	/* What is queued goes with the worker: its clients have a few seconds to read it first. */
	wake_clients();
	until = TimestampTzPlusMilliseconds(now, RECYCLE_DRAIN_MS);
	while (kyber_channels_bytes(MyDatabaseId) > 0 && GetCurrentTimestamp() < until)
	{
		(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 20, PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);
		CHECK_FOR_INTERRUPTS();
		QueryCancelPending = false;
	}
	proc_exit(0);
}

/*
 * Drops the worker's slot, before anyone can start the next worker, who would find its name taken;
 * Postgres's own cleanup runs after this. A temporary slot's removal only warns if it fails, so nothing
 * here keeps the rest from running, as an error would this far into a process's exit.
 *
 * Then it leaves the database's entry to the next worker: only what is still this one's is cleared.
 */
static void
worker_exit(int code, Datum arg)
{
	KyberDb    *db = (KyberDb *) DatumGetPointer(arg);
	dsa_pointer requests = InvalidDsaPointer;
	bool		mine = false;

	/*
	 * A SIGTERM that ends the worker while it makes its slot finds it waiting on a transaction's lock outside any transaction of its own, where nothing else takes it out of that lock's queue: its PGPROC would stay there for the lock's next holder to wake, and a build with assertions stops the server for it. Inside a transaction, ShutdownPostgres has done this already.
	 */
	LockErrorCleanup();
	LockReleaseAll(DEFAULT_LOCKMETHOD, true);
	/* An error may have left this process holding a lock that the rest of this takes. */
	LWLockReleaseAll();
	if (MyReplicationSlot != NULL)
		ReplicationSlotRelease();
#if HAVE_KYBER_CORE
	if (using_core_ring)
	{
		KyberWatchClearDatabase(MyDatabaseId);
		KyberRingSetEnabled(MyDatabaseId, false);
	}
#endif
#if PG_VERSION_NUM >= 170000
	ReplicationSlotCleanup(false);
#else
	ReplicationSlotCleanup();
#endif
	/* A body's text it was in the midst of queuing, which nothing else knows of. */
	kyber_texts_let_go_all();
	if (db->owner == MyProcPid)
	{
		int			i;

		for (i = 0; i < KYBER_HELPERS_MAX; i++)
			if (db->helpers[i].pid != 0)
				kill(db->helpers[i].pid, SIGTERM);
	}
	/* What it queued goes while its pid still says it is running: a client could otherwise start the next worker first, whose first results this would wipe. */
	SpinLockAcquire(&shared->mutex);
	mine = db->pid == MyProcPid;
	SpinLockRelease(&shared->mutex);
	if (mine)
		kyber_channels_reset(MyDatabaseId);
	SpinLockAcquire(&shared->mutex);
	if (mine)
	{
		db->pid = 0;
		requests = db->requests;
		db->requests = InvalidDsaPointer;
		db->memory = 0;
		db->decoding = 0;
		db->nqueries = 0;
		db->nsubs = 0;
		db->nplans = 0;
		db->ndelta = 0;
		db->ncoarse = 0;
	}
	if (db->latch == MyLatch)
		db->latch = NULL;
	/* A worker that leaves because another has the slot touches nothing of it; the one that had it gives it up. */
	if (db->owner == MyProcPid)
	{
		db->owner = 0;
		if (!announced)
			db->starting = false;
	}
	/* One that never had the slot gives up its own launch's mark: its launcher may have given up on it, and launched the next. */
	else if (!announced && db->owner == 0 && db->launched == my_launch)
		db->starting = false;
	/* A worker that never ran a query (its connection refused, or no slot) leaves the last one's mark for the next. */
	if (dctx != NULL || using_core_ring)
		db->overran = overran_key;
	SpinLockRelease(&shared->mutex);
#ifdef KYBER_FAULTS
	if (mine && kyber_exit_delay > 0)
		pg_usleep(kyber_exit_delay * 1000L);
#endif
	/* Nothing queued outlives the worker, whose clients subscribe again; a worker that gave its slot up has nothing left. */
	if (mine)
	{
		ListCell   *lc;

		free_requests(db, requests);
		foreach(lc, held_requests)
			free_request(db, lfirst(lc));
	}
	if (overran_key != 0 && my_helper == NULL)
		ereport(LOG,
				(errmsg("kyber's worker ended because a live query took no notice of kyber.rerun_timeout or took its replication slot"),
				 errdetail("Its next worker refuses that query.")));
	ConditionVariableBroadcast(&db->cv);
}

/*
 * Stops a database's worker for a statement that needs it gone, and keeps another from starting until
 * the statement ends: DROP DATABASE refuses a database with an active logical slot, even WITH (FORCE),
 * and counts the worker among the sessions in it. What the worker leaves is inactive, which DROP
 * DATABASE removes with the database. NULL when there was nothing to do.
 */
static KyberDb *
close_worker(const char *name, bool idle_only)
{
	Oid			dboid = get_database_oid(name, true);
	TimestampTz now = GetCurrentTimestamp();
	KyberDb    *db = NULL;
	int			i;
	int			waited = 0;

	if (!OidIsValid(dboid))
		return NULL;
#if PG_VERSION_NUM >= 160000
	if (!object_ownercheck(DatabaseRelationId, dboid, GetUserId()))
		return NULL;
#else
	if (!pg_database_ownercheck(dboid, GetUserId()))
		return NULL;
#endif
	SpinLockAcquire(&shared->mutex);
	for (i = 0; i < kyber_max_databases && db == NULL; i++)
		if (shared->dbs[i].dboid == dboid)
			db = &shared->dbs[i];
	for (i = 0; i < kyber_max_databases && db == NULL; i++)
		if (shared->dbs[i].pid == 0 && !shared->dbs[i].starting && shared->dbs[i].owner == 0 && shared->dbs[i].closing_until <= now)
			db = claim_slot(&shared->dbs[i], dboid);
	if (db != NULL && idle_only && db->nsubs > 0)
		db = NULL;
	if (db != NULL)
		db->closing_until = TimestampTzPlusMilliseconds(now, CLOSE_MARK_MS);
	SpinLockRelease(&shared->mutex);
	if (db == NULL)
		return NULL;
	while (waited < CLOSE_WAIT_MS)
	{
		pid_t		pid;
		bool		starting;

		SpinLockAcquire(&shared->mutex);
		pid = db->pid != 0 ? db->pid : db->owner;
		starting = db->starting;
		SpinLockRelease(&shared->mutex);
		if (pid == 0 && !starting)
			break;
		if (pid != 0)
			kill(pid, SIGTERM);
		(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 10, PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);
		waited += 10;
		CHECK_FOR_INTERRUPTS();
	}
	return db;
}

static void
kyber_process_utility(PlannedStmt *pstmt, const char *queryString, bool readOnlyTree, ProcessUtilityContext context, ParamListInfo params, QueryEnvironment *queryEnv, DestReceiver *dest, QueryCompletion *qc)
{
	Node	   *stmt = pstmt->utilityStmt;
	KyberDb    *closing = NULL;

	if (shared != NULL && context == PROCESS_UTILITY_TOPLEVEL && !IsInTransactionBlock(true))
	{
		if (IsA(stmt, DropdbStmt))
			closing = close_worker(((DropdbStmt *) stmt)->dbname, false);
		else if (IsA(stmt, CreatedbStmt))
		{
			ListCell   *lc;

			/* Its source may have no other session: only a worker with no subscriptions is in the way alone. */
			foreach(lc, ((CreatedbStmt *) stmt)->options)
			{
				DefElem    *option = lfirst(lc);

				/* TEMPLATE = DEFAULT has no argument: it means template1, as with no option. */
				if (strcmp(option->defname, "template") == 0 && option->arg != NULL)
					closing = close_worker(defGetString(option), true);
			}
		}
	}
	PG_TRY();
	{
		if (prev_process_utility)
			prev_process_utility(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
		else
			standard_ProcessUtility(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
	}
	PG_FINALLY();
	{
		if (closing != NULL)
		{
			SpinLockAcquire(&shared->mutex);
			closing->closing_until = 0;
			SpinLockRelease(&shared->mutex);
		}
	}
	PG_END_TRY();
}

/*
 * The server's own settings, as this process had them before its login added the bootstrap role's and the database's from pg_db_role_setting. The worker's session holds only these: a run takes the catalog's for its own role (apply_settings), and no subscriber's result may follow the role the worker logged in as, or a database's setting since reset.
 */
typedef struct ServerSetting
{
	char	   *name;
	char	   *value;
	GucSource	source;
} ServerSetting;

static ServerSetting *server_settings = NULL;
static int	nserver_settings = 0;

static struct config_generic **
every_setting(int *n)
{
#if PG_VERSION_NUM >= 160000
	return get_guc_variables(n);
#else
	*n = GetNumConfigOptions();
	return get_guc_variables();
#endif
}

static void
remember_server_settings(void)
{
	MemoryContext old = MemoryContextSwitchTo(TopMemoryContext);
	struct config_generic **vars = every_setting(&nserver_settings);
	int			i;

	server_settings = palloc(sizeof(ServerSetting) * Max(nserver_settings, 1));
	for (i = 0; i < nserver_settings; i++)
	{
		const char *value = GetConfigOption(vars[i]->name, false, false);

		server_settings[i].name = pstrdup(vars[i]->name);
		/* A string setting with no value yet, before Postgres 16. */
		server_settings[i].value = pstrdup(value ? value : "");
		server_settings[i].source = vars[i]->source;
	}
	MemoryContextSwitchTo(old);
}

/*
 * Takes the login's settings back. A setting's source is what lets a reload reach it, and a login's outranks the file's, so the source goes back too: set_config_option has no way to lower one. PGC_S_DEFAULT stands as PGC_S_DYNAMIC_DEFAULT, since a source of PGC_S_DEFAULT also means not being on a list of Postgres's own. A placeholder stays, empty, as one does in a session after a local value: nothing removes one.
 */
static void
forget_login_settings(void)
{
	MemoryContext old = MemoryContextSwitchTo(TopMemoryContext);
	int			n;
	struct config_generic **vars = every_setting(&n);
	int			i;

	for (i = 0; i < n; i++)
	{
		struct config_generic *var = vars[i];
		const char *value = "";
		GucSource	source = PGC_S_DYNAMIC_DEFAULT;
		int			j;

		if (var->source != PGC_S_GLOBAL && var->source != PGC_S_DATABASE && var->source != PGC_S_USER && var->source != PGC_S_DATABASE_USER)
			continue;
		/* Kyber's own limit this worker, and a database's are how it is given them; so with what its decoding reads, which no run does. */
		if (strcmp(var->name, "session_authorization") == 0 || pg_strncasecmp(var->name, "kyber.", 6) == 0 ||
			strcmp(var->name, "logical_decoding_work_mem") == 0 || strcmp(var->name, "debug_logical_replication_streaming") == 0)
			continue;
		for (j = 0; j < nserver_settings; j++)
			if (strcmp(server_settings[j].name, var->name) == 0)
			{
				value = server_settings[j].value;
				if (server_settings[j].source != PGC_S_DEFAULT)
					source = server_settings[j].source;
				break;
			}
		var->source = source;
		var->reset_source = source;
		(void) set_config_option(var->name, value, PGC_SUSET, source, GUC_ACTION_SET, true, WARNING, false);
	}
	for (i = 0; i < nserver_settings; i++)
	{
		pfree(server_settings[i].name);
		pfree(server_settings[i].value);
	}
	pfree(server_settings);
	server_settings = NULL;
	MemoryContextSwitchTo(old);
}

PGDLLEXPORT void kyber_helper_main(Datum arg);

/* How long a helper with nothing to run stays, and how long one lives at most, or with more memory than this: what Postgres keeps for a process's life, and the plans it keeps for the statements it ran, go with it. */
#define HELPER_IDLE_MS 60000
#define HELPER_LIFE_MS (60 * 60 * 1000)
#define HELPER_KEEPS ((Size) 64 * 1024 * 1024)

/*
 * A helper: a session made as the worker's is, with no slot, no channel and no query of its own.
 */
void
kyber_helper_main(Datum arg)
{
	Oid			dboid = DatumGetObjectId(arg);
	HASHCTL		ctl;
	int			slot;
	int			at;
	pid_t		boss;
	TimestampTz idle_since;
	TimestampTz born = GetCurrentTimestamp();

	pqsignal(SIGTERM, die);
	pqsignal(SIGINT, StatementCancelHandler);
	pqsignal(SIGHUP, SignalHandlerForConfigReload);
	BackgroundWorkerUnblockSignals();
	memcpy(&slot, MyBgworkerEntry->bgw_extra, sizeof(int));
	memcpy(&at, MyBgworkerEntry->bgw_extra + sizeof(int), sizeof(int));
	require_shared();
	my_db = &shared->dbs[slot];
	my_helper = &my_db->helpers[at];
	boss = my_db->owner;
	if (my_db->dboid != dboid || boss == 0)
		proc_exit(0);
	my_helper->overran = 0;
	my_helper->leave = false;
	my_helper->pid = MyProcPid;
	my_helper->latch = MyLatch;
	in_recovery = RecoveryInProgress();
	before_shmem_exit(helper_exit, PointerGetDatum(my_helper));
	remember_server_settings();
	BackgroundWorkerInitializeConnectionByOid(dboid, InvalidOid, 0);
	before_shmem_exit(note_session_ended, (Datum) 0);
	forget_login_settings();
	RegisterTimeout(USER_TIMEOUT, rerun_overran);
	SetConfigOption("exit_on_error", "off", PGC_SUSET, PGC_S_OVERRIDE);
#if PG_VERSION_NUM >= 170000
	SetConfigOption("transaction_timeout", "0", PGC_SUSET, PGC_S_OVERRIDE);
#endif
	install_rerun_hooks();
	prev_executor_run = ExecutorRun_hook;
	ExecutorRun_hook = nesting_executor_run;
	prev_executor_finish = ExecutorFinish_hook;
	ExecutorFinish_hook = nesting_executor_finish;
	SetConfigOption("default_transaction_isolation", "repeatable read", PGC_USERSET, PGC_S_SESSION);
	SetConfigOption("application_name", "kyber helper", PGC_USERSET, PGC_S_SESSION);
	session_lock_timeout = LockTimeout;
	SetConfigOption("client_encoding", GetDatabaseEncodingName(), PGC_USERSET, PGC_S_SESSION);
	worker_cxt = AllocSetContextCreate(TopMemoryContext, "kyber worker", ALLOCSET_DEFAULT_SIZES);
	row_cxt = AllocSetContextCreate(worker_cxt, "kyber row", ALLOCSET_DEFAULT_SIZES);
	delta_cxt = AllocSetContextCreate(worker_cxt, "kyber delta queries", ALLOCSET_DEFAULT_SIZES);
	ctl.hcxt = worker_cxt;
	ctl.keysize = sizeof(uint64);
	ctl.entrysize = sizeof(StatementEntry);
	statements = hash_create("kyber worker statements", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.entrysize = sizeof(PlanBucket);
	kept_plans = hash_create("kyber worker kept plans", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	kept_statements = hash_create("kyber worker kept statements", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.entrysize = sizeof(uint64);
	catalog_watches = hash_create("kyber worker catalog watches", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	count_invalidations();
	settings_counter = SharedInvalidMessageCounter;
	(void) read_role_settings();
	kyber_delivery_attach();
	hold_cancel();
	idle_since = GetCurrentTimestamp();
	pg_atomic_write_u32(&my_helper->state, HELPER_IDLE);
	if (my_db->latch)
		SetLatch(my_db->latch);
	for (;;)
	{
		CHECK_FOR_INTERRUPTS();
		QueryCancelPending = false;
		if (ConfigReloadPending)
		{
			ConfigReloadPending = false;
			ProcessConfigFile(PGC_SIGHUP);
			session_lock_timeout = LockTimeout;
			catalog_changed = true;
		}
		if (my_db->owner != boss)
			proc_exit(0);
		if (reply_seg != NULL && pg_atomic_read_u32(&my_helper->state) != HELPER_DONE)
			reply_let_go();
		if (pg_atomic_read_u32(&my_helper->state) == HELPER_ASKED)
		{
			pg_read_barrier();
			helper_run(my_helper);
			idle_since = GetCurrentTimestamp();
			if (MemoryContextMemAllocated(TopMemoryContext, true) > HELPER_KEEPS || TimestampDifferenceExceeds(born, idle_since, HELPER_LIFE_MS))
				my_helper->leave = true;
			continue;
		}
		if (my_helper->leave || TimestampDifferenceExceeds(idle_since, GetCurrentTimestamp(), HELPER_IDLE_MS))
		{
			uint32		idle = HELPER_IDLE;

			if (pg_atomic_compare_exchange_u32(&my_helper->state, &idle, HELPER_NONE))
				proc_exit(0);
		}
		(void) WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 1000, PG_WAIT_EXTENSION);
		ResetLatch(MyLatch);
	}
}

PGDLLEXPORT void kyber_worker_main(Datum arg);

void
kyber_worker_main(Datum arg)
{
	Oid			dboid = DatumGetObjectId(arg);
	HASHCTL		ctl;
	TimestampTz last_expire = 0;
	TimestampTz idle_since = 0;
	long		retry_ms = 1;
	long		finishing_ms = 1;

	pqsignal(SIGTERM, die);
	pqsignal(SIGHUP, SignalHandlerForConfigReload);
	BackgroundWorkerUnblockSignals();
	memcpy(&my_launch, MyBgworkerEntry->bgw_extra, sizeof(my_launch));
#ifdef KYBER_FAULTS
	/* A second first, so that a test can end the session that launched it meanwhile. */
	if (kyber_start_faults != 0 && (Oid) kyber_start_faults == dboid)
	{
		pg_usleep(1000000L);
		elog(ERROR, "kyber: kyber.start_faults ends this worker before it reaches shared memory");
	}
#endif
	/* A worker that ends here, its build's memory not the sessions' (KYBER_SHARED_VERSION), cannot give up `starting`: the backend that launched it does (await_worker). */
	require_shared();
	my_db = find_db(dboid, NULL, NULL);
	if (my_db == NULL)
		elog(ERROR, "kyber: no slot for this database's worker");
	/* Before the connection, which can refuse this worker (a database that takes none): the slot must not stay marked as starting, or no worker starts for it again. */
	before_shmem_exit(worker_exit, PointerGetDatum(my_db));
	remember_server_settings();
	BackgroundWorkerInitializeConnectionByOid(dboid, InvalidOid, 0);
	/*
	 * One worker to a database, claimed once connected, as a process that holds locks can leave (releasing locks asserts a backend id), and before anything of the database's in kyber's shared memory is touched. A client cancelled while it waits for the worker it launched to start (a statement timeout, or on a standby a recovery conflict) stops that worker and lets the next client launch another, and the first can come up before the stop reaches it. Two would share the request queue, and clients would hold the second's epoch while the first took their requests: when either ended, those subscriptions were gone with no epoch change to say so. So the second leaves at once.
	 */
	{
		pid_t		other;

		SpinLockAcquire(&shared->mutex);
		other = my_db->dboid != dboid ? -1 : my_db->owner != 0 && my_db->owner != MyProcPid ? my_db->owner : 0;
		if (other == 0)
			my_db->owner = MyProcPid;
		SpinLockRelease(&shared->mutex);
		if (other != 0)
		{
			if (other > 0)
				ereport(LOG, (errmsg("kyber's worker for this database is already running (PID %d): this one ends", (int) other)));
			else
				ereport(LOG, (errmsg("kyber's worker slot for this database was given to another while this worker started: this one ends")));
			proc_exit(0);
		}
	}
	before_shmem_exit(note_session_ended, (Datum) 0);
	forget_login_settings();
	RegisterTimeout(USER_TIMEOUT, rerun_overran);
	check_look_timeout = RegisterTimeout(USER_TIMEOUT, check_look);
	due_timeout = RegisterTimeout(USER_TIMEOUT, due_wake);
	/* From the file or ALTER DATABASE too: a rerun's error is its query's, and a batch is no client's transaction. */
	SetConfigOption("exit_on_error", "off", PGC_SUSET, PGC_S_OVERRIDE);
#if PG_VERSION_NUM >= 170000
	SetConfigOption("transaction_timeout", "0", PGC_SUSET, PGC_S_OVERRIDE);
#endif
	read_auto_limit();
	install_rerun_hooks();
	/* The cost rule is the worker's: only it tells a function's plans from its own. */
	prev_executor_run = ExecutorRun_hook;
	ExecutorRun_hook = nesting_executor_run;
	prev_executor_finish = ExecutorFinish_hook;
	ExecutorFinish_hook = nesting_executor_finish;
	SpinLockAcquire(&shared->mutex);
	refused_key = my_db->overran;
	SpinLockRelease(&shared->mutex);

	SetConfigOption("default_transaction_isolation", "repeatable read", PGC_USERSET, PGC_S_SESSION);
	SetConfigOption("application_name", "kyber worker", PGC_USERSET, PGC_S_SESSION);
	session_lock_timeout = LockTimeout;
	/* Values travel between the observer and the plugin in the server's encoding, whatever ALTER DATABASE … SET said. */
	SetConfigOption("client_encoding", GetDatabaseEncodingName(), PGC_USERSET, PGC_S_SESSION);

	if (!pg_strong_random(row_key, sizeof(row_key)))
		elog(ERROR, "kyber: could not draw the key of the worker's row hashes");
	worker_cxt = AllocSetContextCreate(TopMemoryContext, "kyber worker", ALLOCSET_DEFAULT_SIZES);
	row_cxt = AllocSetContextCreate(worker_cxt, "kyber row", ALLOCSET_DEFAULT_SIZES);
#ifdef KYBER_FAULTS
	kyber_delta_faults_left = kyber_delta_faults;
	probe_faults_left = kyber_probe_faults;
	sec_probe_faults_left = kyber_sec_probe_faults;
#endif
	delta_cxt = AllocSetContextCreate(worker_cxt, "kyber delta queries", ALLOCSET_DEFAULT_SIZES);
	ctl.keysize = sizeof(int64);
	ctl.entrysize = sizeof(SubEntry);
	ctl.hcxt = worker_cxt;
	subs = hash_create("kyber worker subscriptions", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.entrysize = sizeof(QueryEntry);
	queries = hash_create("kyber worker queries", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.keysize = sizeof(uint64);
	ctl.entrysize = sizeof(KeyEntry);
	keys = hash_create("kyber worker query keys", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.entrysize = sizeof(StatementEntry);
	statements = hash_create("kyber worker statements", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.entrysize = sizeof(PlanBucket);
	kept_plans = hash_create("kyber worker kept plans", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	kept_statements = hash_create("kyber worker kept statements", 256, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.keysize = sizeof(uint64);
	ctl.entrysize = sizeof(uint64);
	catalog_watches = hash_create("kyber worker catalog watches", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	count_invalidations();

	in_recovery = RecoveryInProgress();
	kyber_turn_watch = in_recovery;
	if (in_recovery && !hot_standby_feedback)
		ereport(LOG,
				(errmsg("kyber's worker runs on a standby without hot_standby_feedback: vacuum on the primary can invalidate its slot"),
				 errhint("Clients subscribe again each time it does. Set hot_standby_feedback = on.")));
	(void) read_database_owner();
	settings_counter = SharedInvalidMessageCounter;
	(void) read_role_settings();
	budget_walk();

	/* A new worker knows no subscription: what a previous one left queued goes before any client can reach this one. */
	kyber_delivery_set_limit();
	kyber_channels_reset(MyDatabaseId);

	SpinLockAcquire(&shared->mutex);
	my_db->pid = MyProcPid;
	my_db->latch = MyLatch;
	my_db->starting = false;
	/*
	 * An epoch no earlier worker of this database had, across server restarts too (shared memory
	 * starts over with each): a client that saw another reads its results from the beginning.
	 */
	my_db->epoch = Max(my_db->epoch + 1, (uint64) GetCurrentTimestamp());
	announced = true;
	my_db->requests = InvalidDsaPointer;
	my_db->sweep = false;
	my_db->processed = InvalidXLogRecPtr;
	my_db->processed_free = InvalidXLogRecPtr;
	my_db->floors_gen = pg_atomic_fetch_add_u64(&shared->next_id, 1);
	my_db->floors_writing = false;
	/* No proof until the slot is made (below). */
	my_db->progress = (Progress) {0};
	/* The last worker's floors would be read under this one's generation, which they are not of: it has none until it writes its first. */
	my_db->nsub_floors = 0;
	my_db->sub_floors_all = true;
	my_db->sync_wanted = InvalidXLogRecPtr;
	my_db->slot = SLOT_NONE;
	my_db->gear = 0;
	my_db->failure[0] = '\0';
	sync_read = sync_done = my_db->sync_done = my_db->sync_asked;
	my_db->ncoarse = 0;
	my_db->ncoarse_rows = 0;
	SpinLockRelease(&shared->mutex);

	/*
	 * After it says it is running: making a slot can wait for as long as a transaction stays open, and
	 * its clients wait in kyber.next meanwhile, where they are told what for, their requests kept until
	 * it reads them. What stops it making one, it tells them too.
	 */
	PG_TRY();
	{
		start_decoding();
	}
	PG_CATCH();
	{
		MemoryContext old = MemoryContextSwitchTo(TopMemoryContext);
		ErrorData  *e = CopyErrorData();

		MemoryContextSwitchTo(old);
		/*
		 * Recovery invalidating the slot while it is made says nothing of the next one, and nor does a
		 * cancel (pg_cancel_backend, which a script ending long waits sends to a worker waiting on a
		 * transaction): this worker ends, and its clients subscribe again as for any other.
		 */
		if (!is_recovery_conflict(e) && e->sqlerrcode != ERRCODE_QUERY_CANCELED)
		{
			SpinLockAcquire(&shared->mutex);
			strlcpy(my_db->failure, e->message ? e->message : "the slot could not be made", sizeof(my_db->failure));
			SpinLockRelease(&shared->mutex);
		}
		PG_RE_THROW();
	}
	PG_END_TRY();
	/*
	 * From here a cancel may only end a rerun. While the slot is made one must get through: recovery that must invalidate that slot signals its holder and waits, while making the slot waits for WAL that recovery has stopped replaying. It ends the worker, and its clients subscribe again.
	 */
	hold_cancel();
	/*
	 * A proof of no commit, there before any result is sealed: a result's wake comes before the pass's proof, and the
	 * first reply a client reads tells it that this worker sends proofs, which it waits for before it nudges. Not while
	 * the slot is made: a listener it woke then would hear of the wait before the worker had begun it, with no blockers.
	 */
	visible_commits = (Progress) {0};
	visible_commits.serial = 1;
	SpinLockAcquire(&shared->mutex);
	visible_commits.floors = my_db->floors_gen;
	my_db->progress = visible_commits;
	SpinLockRelease(&shared->mutex);
	ConditionVariableBroadcast(&my_db->cv);

	for (;;)
	{
		bool		requests;
		bool		busy;
		bool		sweep;
		XLogRecPtr	before = decoded_lsn();
		XLogRecPtr	decoded;
		TimestampTz pass_started = GetCurrentTimestamp();

		CHECK_FOR_INTERRUPTS();
		/* A cancel with no rerun running does nothing. */
		QueryCancelPending = false;
		if (ConfigReloadPending)
		{
			ConfigReloadPending = false;
			ProcessConfigFile(PGC_SIGHUP);
			kyber_delivery_set_limit();
			read_auto_limit();
			session_lock_timeout = LockTimeout;
#ifdef KYBER_FAULTS
			kyber_delta_faults_left = kyber_delta_faults;
			probe_faults_left = kyber_probe_faults;
			sec_probe_faults_left = kyber_sec_probe_faults;
#endif
			/* A reload can change a setting a result reads (search_path, a default the subscriber did not set): every query runs again, as after a catalog change. A setting the parser folds is in the delta path's classification too, so it is made again. */
			catalog_changed = true;
			count_invalidation(NAMES_ANYTHING);
		}
		/* Turned off, it ends; its clients learn of it by the epoch, and from kyber.subscribe's refusal when they subscribe again. */
		if (!kyber_worker_enabled)
		{
			ereport(LOG, (errmsg("kyber's worker ends: kyber.worker is off")));
			proc_exit(0);
		}
		leave_if_slot_wanted();
		/* A promotion is a restart: a worker made for what the server is now takes over, and clients subscribe again. */
		if (in_recovery && !RecoveryInProgress())
		{
			ereport(LOG, (errmsg("kyber's worker ends: this server was promoted; clients subscribe again")));
			proc_exit(0);
		}
		delta_checks_due();
		/* Before decoding reads where the WAL ends: a commit counted after this may not be decoded, and a check gives way to it. */
		commits_before_decoding = pg_atomic_read_u64(&my_db->commits);
		pg_memory_barrier();
		decode_available();
		leave_if_slot_wanted();
		decoded = decoded_lsn();
		busy = decoded != before;
		/* Between batches, before it reads requests it would have to refuse. */
		recycle_if_due();
		requests = read_requests();
		sweep_catalog_changes(decoded);
		{
			double		before_cpu = scrubbing ? worker_cpu_us() : 0;
			bool		was_scrubbing = scrubbing;

			if (jobs_out > 0 || helper_awaited || kyber_rerun_helpers > 0)
				busy = offload_collect() || busy;
			busy = run_batch() || requests || busy;
			busy = busy || handed_latch;
			handed_latch = false;
			if (was_scrubbing)
			{
				scrub_tokens_us -= worker_cpu_us() - before_cpu;
				scrubbing = false;
			}
		}
		name_late();
		/* Nothing came, and the time is free: the checks owed first, then the scrub's. Any owed long enough runs now regardless (check_wait_ms). */
		if (owed_checks_take(!busy))
			busy = true;
		else if (!busy && scrub_due())
			busy = true;
		SpinLockAcquire(&shared->mutex);
		sweep = my_db->sweep;
		my_db->sweep = false;
		SpinLockRelease(&shared->mutex);
		if (sweep || TimestampDifferenceExceeds(last_expire, pass_started, 1000))
		{
			expire_channels();
			budget_walk();
			last_expire = GetCurrentTimestamp();
		}
		publish_progress(decoded);
		report_coarse();
		pgstat_report_stat(false);

		/*
		 * With no subscription for a while, the worker ends and drops its slot (worker_exit): a
		 * database with no live queries runs no process, holds no WAL and writes no more of it. A
		 * client still waiting sees the epoch change and subscribes again, which starts another.
		 */
		if (hash_get_num_entries(subs) > 0 || requests)
			idle_since = 0;
		else if (idle_since == 0)
			idle_since = GetCurrentTimestamp();
		else if (TimestampDifferenceExceeds(idle_since, GetCurrentTimestamp(), kyber_preloaded ? IDLE_EXIT_MS : IDLE_EXIT_NO_PRELOAD_MS))
		{
			bool		quiet;

			/* No client can be queued to again: a worker that follows this one queues from here. */
			kyber_channels_reset(MyDatabaseId);
			SpinLockAcquire(&shared->mutex);
			quiet = !DsaPointerIsValid(my_db->requests);
			SpinLockRelease(&shared->mutex);
			if (quiet)
				proc_exit(0);
		}
		/*
		 * A pass that did something looks again at once: commits arrived while it ran. A backend
		 * that commits wakes the worker by its latch, and the pass flushes an asynchronous commit
		 * that wrote no table with a loss window (flush_unbounded_commits). On a standby no backend
		 * commits, and a commit to a table with a loss window is not in what the worker may read when
		 * its backend wakes it: there the WAL's reaching where it may be read wakes the worker, by the
		 * condition variable it wakes a logical walsender with (from Postgres 16; before that, the
		 * timer), and by the flusher's wake after it flushes for a loss window (tick.c). Without the
		 * preload no backend wakes it, so that condition variable is the whole of it, which a flush
		 * broadcasts only with max_wal_senders above 0: otherwise, and before 16, it looks every
		 * POLL_WAIT_MS.
		 */
		if (busy)
		{
			retry_ms = 1;
			pass_gap(pass_started);
			continue;
		}
#if HAVE_KYBER_CORE
		if (using_core_ring)
		{
			long		wait = IDLE_WAIT_MS;

			if (next_due != 0)
				wait = Min(wait, Max((next_due - GetCurrentTimestamp() + 999) / 1000, 1));
			/* A frame waits for its commit's flush, which may be the WAL writer's, and which wakes nothing here. */
			if (ring_held > 0)
				wait = Min(wait, POLL_WAIT_MS);
			/* A commit with no frame wakes the worker a moment before its slot is clear, as decoding's does before its lock is free (collect_progress). */
			if (unframed_waiting)
			{
				wait = Min(wait, finishing_ms);
				finishing_ms = Min(finishing_ms * 2, 64);
			}
			else
				finishing_ms = 1;
			ConditionVariablePrepareToSleep(KyberRingCV());
			if (KyberRingWritePos() > ring_cursor || (ring_held > 0 && ring_held_lsn <= GetFlushRecPtr(NULL)))
			{
				ConditionVariableCancelSleep();
				continue;
			}
			wait_latch(wait, next_due);
			ResetLatch(MyLatch);
			ConditionVariableCancelSleep();
			continue;
		}
#endif
#if PG_VERSION_NUM >= 160000
		ConditionVariablePrepareToSleep(&WalSndCtl->wal_replay_cv);
		if (flush_ptr() > dctx->reader->EndRecPtr)
		{
			ConditionVariableCancelSleep();
			continue;
		}
#endif
		{
			long		wait = IDLE_WAIT_MS;

#if PG_VERSION_NUM >= 160000
			if (!kyber_preloaded && !in_recovery && max_wal_senders == 0)
				wait = POLL_WAIT_MS;
#else
			if (!kyber_preloaded)
				wait = POLL_WAIT_MS;
#endif
			/* A query put off runs when its time comes, though no commit wakes the worker. */
			if (next_due != 0)
				wait = Min(wait, Max((next_due - GetCurrentTimestamp() + 999) / 1000, 1));
			/*
			 * A flush comes before its commit is visible, and no commit callback says when it is: a
			 * query still dirty looks again soon, for as long as a synchronous standby does not answer.
			 */
			if (!kyber_preloaded && !in_recovery && !dlist_is_empty(&dirty_queue))
			{
				wait = Min(wait, retry_ms);
				retry_ms = Min(retry_ms * 2, 64);
			}
			/*
			 * A commit decoded before its backend let go of its lock counts in a proof once it has (collect_progress), and
			 * nothing wakes the worker for that: the commit's wake comes before the release. It looks again soon, for as
			 * long as a synchronous standby holds the lock.
			 */
			if (dctx && kyber_decoder_pending(dctx)->n > 0)
			{
				wait = Min(wait, finishing_ms);
				finishing_ms = Min(finishing_ms * 2, 64);
			}
			else
				finishing_ms = 1;
			wait_latch(wait, next_due);
		}
		ResetLatch(MyLatch);
#if PG_VERSION_NUM >= 160000
		ConditionVariableCancelSleep();
#endif
	}
}
