/*
 * kyber: live queries inside Postgres.
 *
 * The observer (observer.c) records what a live query read as it runs: for each table, the index
 * ranges its scans covered and the keys of the rows they returned, or the whole table where a scan
 * covered no range. The output plugin (decoder.c), which the worker (worker.c) runs in its own
 * process, matches every committed change against those read sets, and reports which queries a
 * transaction reached. The worker reruns them.
 */
#ifndef PGKYBER_H
#define PGKYBER_H

#include "postgres.h"
#include "access/htup.h"
#include "access/tupdesc.h"
#include "access/xlogdefs.h"
#include "datatype/timestamp.h"
#include "executor/spi.h"
#include "executor/tuptable.h"
#include "lib/stringinfo.h"
#include "nodes/pg_list.h"
#include "storage/condition_variable.h"
#include "utils/dsa.h"
#include "utils/resowner.h"
#include "utils/tuplestore.h"
#if PG_VERSION_NUM >= 160000
#include "varatt.h"
#endif

/* The longest row key a read set holds whole, its columns' binary forms in hex: a longer one it holds as a digest (packed.h). */
#define KYBER_KEY_SIZE 320

/*
 * The read set text, one line per record. Values are length-prefixed, so any bytes may follow.
 *
 *   A                                every table
 *   S <xmin> <xmax> <xip>,…          the snapshot the query ran in
 *   D <relid>                        a relation the plans depended on: DDL on it reaches the query
 *   R <relid> C                      a table, every change to it
 *   R <relid> F                      a table, by range; its old rows are whole (REPLICA IDENTITY FULL)
 *   R <relid> K <att>:<type>[,…]     a table, by range and by the keys of the rows read, these columns
 *   G                                a range of the last table: the terms that follow, all true
 *   T <att> <coltype> <fn> <coll> <type> <k> <len>\n<value>\n
 *                                    a term: fn(column att, value) is true, where the column is of
 *                                    type coltype; k is v (a value of type), a (an array of type,
 *                                    any element), n (IS NULL) or m (IS NOT NULL); the value is the
 *                                    type's binary form in hex
 *   I <len>\n<key>\n                 the key of a row the scans returned: each column's binary form
 *                                    in hex, as kyber_append_key_part writes it
 */

/* kyber.c */
extern int kyber_max_result_rows;
extern int kyber_max_result_bytes;
extern int kyber_max_worker_memory;
extern int kyber_max_databases;
extern bool kyber_worker_enabled;
extern int kyber_rerun_timeout;
extern int kyber_rerun_lock_timeout;
extern int kyber_rerun_max_share;
extern int kyber_rerun_helpers;
extern int kyber_rerun_helper_ms;
extern int kyber_rerun_warn_after;
extern int kyber_rerun_delay_warn_after;
extern bool kyber_delta_path;
extern int kyber_delta_check_seconds;
extern int kyber_delta_probation;
/*
 * Probation, a test's oracle: a classification's first kyber.delta_probation changes probed and run both, at one snapshot, the run's result delivered and the two held against each other. Compiled into a build for tests (-DKYBER_FAULTS) and one with assertions, as the crash hunt's is. A release build has none: the setting is accepted there and does nothing, and kyber.server()'s probation_passes and probation_failures stay 0, until 0.2.0 removes them.
 */
#if defined(KYBER_FAULTS) || defined(USE_ASSERT_CHECKING)
#define KYBER_PROBATION
#endif
/* kyber.delta_aggregates: whether an aggregate statement takes the delta path, by its groups' probes or by states kept for them. */
#define KYBER_AGGREGATES_OFF 0
#define KYBER_AGGREGATES_PROBE 1
#define KYBER_AGGREGATES_MAINTAIN 2
extern int	kyber_delta_aggregates;
extern int kyber_delta_scrub_share;
extern int kyber_pass_gap_ms;
extern char *kyber_core_mode;
extern char *kyber_subscribe_after;
extern bool kyber_qual_capture;
extern bool kyber_deliver_together;
extern int	kyber_throttle;
/* The longest kyber.throttle: a subscription held this long holds its clients' sync() this long too. */
#define KYBER_THROTTLE_MAX_MS 60000
extern bool kyber_core_hooks_available(void);
#ifdef KYBER_FAULTS
/* A build for tests only (-DKYBER_FAULTS): how many values the delta path builds wrong, from kyber.delta_faults. */
extern int kyber_delta_faults;
extern int kyber_delta_faults_left;
extern int kyber_exit_delay;
/* The database whose workers end as they start, before they reach kyber's shared memory, from kyber.start_faults. */
extern int kyber_start_faults;
/* Which part of a proof of progress the worker leaves out, from kyber.progress_faults. */
extern int kyber_progress_faults;
/* A build for tests only: each run's WatchLocks on the commit ring are taken as finding no room, from kyber.watch_faults. */
extern bool kyber_watch_faults;
/* After how many runs a batch ends, as at its cap, from kyber.batch_faults. */
extern int kyber_batch_faults;
/* How many MB the worker loses outside any memory context each second, from kyber.memory_faults, so that a test sees it notice. */
extern int kyber_memory_faults;
/* How long the worker waits after a batch's snapshot before its probes look at the catalog, from kyber.probe_pause, so that a test can commit in between. */
extern int kyber_probe_pause;
/* How long standby probes and families stop with their locks taken, from kyber.standby_pause, so that a test can make replay conflict with them. */
extern int kyber_standby_pause;
/* Whether every run alone that may plan in parallel does, from kyber.parallel_always. */
extern bool kyber_parallel_always;
/* How long, on a standby, the worker stops before each batch transaction's snapshot and at the first change of each transaction it decodes to catch up with a probe's snapshot, from kyber.decode_pause, so that a test can have a commit replayed before the snapshot and decoded after it, and stand for a long decoding. */
extern int kyber_decode_pause;
/* How long a primary's worker stops before each batch transaction's snapshot, from kyber.snapshot_pause, so that a test can commit after decoding and before the snapshot. */
extern int kyber_snapshot_pause;
/* How long a primary's worker stops after a batch's snapshot and before it catches up with it, from kyber.catch_up_pause, so that a test can commit something the snapshot does not show and the batch reads. */
extern int kyber_catch_up_pause;
/* Whether a standby's worker decodes to catch up with a probe's snapshot, for kyber.decode_pause. */
extern bool kyber_catching_up;
/* How many probes of two or more queries find one of them off the path and give way, from kyber.probe_faults. */
extern int kyber_probe_faults;
/* How many secondary probes raise an error while the nested capture frame is pushed (on the commit ring, the primary probe's capture paused), from kyber.sec_probe_faults. */
extern int kyber_sec_probe_faults;
/* Whether an addition to a read set fails at each of its allocating calls in turn, and with which error, from kyber.extend_faults. */
extern int kyber_extend_faults;
/* How long a check waits before its run, from kyber.check_pause, so that a test can commit in between. */
extern int kyber_check_pause;
/* How long a family probe's pass waits once it has read its rows, from kyber.family_pause, so that a test sees a pass as long as a slow server's. */
extern int kyber_family_pause;
/* How long the worker stops at the end of each run alone, counted as time the machine kept it from the CPU, from kyber.preempt_pause, so that a test sees what the share charges such a run. */
extern int kyber_preempt_pause;
/* How long a statement rests off the delta path before it is weighed again, from kyber.rest_ms, so that a test sees a rest end by its age. */
extern int kyber_rest_ms;
/* Which measured run on the delta path costs a second more, from kyber.run_cost_faults, so that a test sees one slow measure. */
extern int kyber_run_cost_faults;
#endif

/* observer.c */
extern void kyber_observer_init(void);
extern void kyber_capture_begin(void);
extern void kyber_capture_widen(int workers);
extern bool kyber_capture_wide_lost(void);
extern int	kyber_capture_wide_workers(void);
extern bool kyber_capture_reads_whole(void);
extern void kyber_capture_begin_core(void);
extern void kyber_capture_end(StringInfo readset);
struct PlannedStmt;
extern const char *kyber_plan_refused_call(struct PlannedStmt *stmt, bool *emits_message, char **unobserved);
extern bool kyber_value_reads_clock(Oid type, const char *value);
extern bool kyber_value_names_clock(const char *value);
extern char *kyber_clock_literal(Query *parse, const char *source);
extern char *kyber_sql_body_clock_literal(const char *source);
extern void kyber_capture_snapshot(StringInfo readset);
extern void kyber_capture_others(StringInfo readset, const Oid *driving, int ndriving);
extern List *kyber_capture_relids(const Oid *except, int nexcept);
extern int kyber_capture_scans(const Oid *relids, int nrelids);
extern void kyber_capture_count_starts(bool on);
extern int	kyber_capture_hold_starts(void);
extern void kyber_capture_release_starts(int held);
extern int kyber_capture_starts(void);
extern bool kyber_capture_pause(int *saved_starts);
extern void kyber_capture_resume(bool prev, int saved_starts);
extern void kyber_capture_push(void);
extern void kyber_capture_pop(void);
extern List *kyber_capture_depends(MemoryContext cxt, bool *complete);
extern void kyber_capture_depends_shape(bool *held, bool *bodies);
extern void kyber_capture_reset(void);
extern void kyber_capture_next_run(void);
extern void kyber_capture_note_bodies(void);
extern bool kyber_capture_refused(void);
extern char *kyber_capture_refusal(void);
struct PlannedStmt;
extern bool kyber_plan_shares_a_run(struct PlannedStmt *stmt);
/* On a standby's worker: whether an executor started in the turn's transaction ran a plan that does not share a run, so that the next query takes a transaction of its own. */
extern bool kyber_turn_watch;
extern bool kyber_turn_tainted;
extern bool kyber_plan_probes_alone(struct PlannedStmt *stmt);
extern List *kyber_plan_type_relations(struct PlannedStmt *stmt, const Oid *ptypes, int nptypes);
extern List *kyber_query_type_relations(List *queries, const Oid *ptypes, int nptypes, bool *over);
extern List *kyber_query_calls(List *queries, bool *open);
extern void kyber_capture_watches(void (*add) (int cacheid, uint32 hash));
struct KyberHybridFilter;
extern char *kyber_capture_coarse(MemoryContext cxt, const struct KyberHybridFilter *filters);
extern int	kyber_capture_whole_rels(bool rescanned, Oid **relids);
extern bool kyber_capture_whole(Oid relid);

/* Hybrid qpqual + SSI WatchLock filter for Gear 2 Commit Ring tuples (zero catalog reads during ring decode) */
typedef struct KyberQualTerm
{
	AttrNumber	att;
	Oid			coltype;
	Oid			opfn;
	Oid			coll;
	char		kind;			/* 'v' (opfn(col, val)), 'n' (IS NULL), 'm' (IS NOT NULL) */
	bool		indexed;		/* of a btree index scan's condition: a row failing it, the scan never read */
	bool		array;			/* an array's: weighed only on a row's array stored uncompressed (filter_matches) */
	bool		val_byval;
	int16		val_len;
	Datum		val;
	FmgrInfo	flinfo;
	/* An equality whose operator a hash function speaks for, with no collation to look up: the column's, and the value's hash under it. */
	Oid			hashcol;
	Oid			hashval;
	bool		hashed;
	uint32		valhash;
	FmgrInfo	hashinfo;
} KyberQualTerm;

/* What one scan of a run's plans reads of its table (kyber_capture_hybrid_filter): a run's are linked by `next`. */
typedef struct KyberHybridFilter
{
	Oid			relid;
	uint32		relnumber;
	TupleDesc	tupdesc;
	int			nterms;
	KyberQualTerm *terms;
	bool		empty_always;
	struct KyberHybridFilter *next;
	/* The worker's: the run locked the table whole; every change to the table reaches the filter until the next run (ring_filter_mark); and the query is listed for that. */
	bool		whole;
	bool		watched;
	bool		listed;
	uint64		cand_frame;		/* the frame its candidates are for (ring_filter_candidates) */
	const void *cands;
} KyberHybridFilter;

extern KyberHybridFilter *kyber_capture_hybrid_filter(MemoryContext cxt);
extern bool kyber_hybrid_filter_matches_tuple(const KyberHybridFilter *f, HeapTuple tuple);
extern bool kyber_hybrid_filter_index_matches(const KyberHybridFilter *f, HeapTuple tuple);

/* decoder.c, for the worker */
struct LogicalDecodingContext;
extern void kyber_decoder_set(struct LogicalDecodingContext *ctx, int64 id, const char *readset, Size size);
extern uint64 kyber_decoder_keep(struct LogicalDecodingContext *ctx);
extern void kyber_decoder_let_go(struct LogicalDecodingContext *ctx, uint64 upto, bool stop);
extern void kyber_decoder_replay(struct LogicalDecodingContext *ctx, int64 id, bool (*shows) (void *arg, TransactionId xid), void *arg);
extern void kyber_decoder_drop(struct LogicalDecodingContext *ctx, int64 id);
extern uint64 kyber_decoder_checks(struct LogicalDecodingContext *ctx);
extern uint64 kyber_decoder_commits(struct LogicalDecodingContext *ctx);
/* A proof names commits by full xid, bit i for newest - i. */
#define KYBER_PROOF_BITS 64
/* Decoded commits not yet in a proof, at most this many: past it the oldest is left out, and its waiter asks the server. */
#define KYBER_PROOF_PENDING 1024
typedef struct KyberPending
{
	int			n;
	uint64		xids[KYBER_PROOF_PENDING];
} KyberPending;
extern KyberPending *kyber_decoder_pending(struct LogicalDecodingContext *ctx);
extern Size kyber_decoder_key_bytes(struct LogicalDecodingContext *ctx);
extern Size kyber_decoder_bytes(struct LogicalDecodingContext *ctx, int64 id);
extern bool kyber_decoder_delta(struct LogicalDecodingContext *ctx, int64 id, const Oid *relids, int nrelids, int nkeys, const AttrNumber *keyatts, const Oid *keytypes);
extern bool kyber_decoder_delta_sec(struct LogicalDecodingContext *ctx, int64 id, int sec_idx, const Oid *relids, int nrelids, int nkeys, const AttrNumber *keyatts, const Oid *keytypes);
extern void kyber_decoder_extend(struct LogicalDecodingContext *ctx, int64 id, const char *readset, Size size);
extern int kyber_decoder_novel(struct LogicalDecodingContext *ctx, int64 id, StringInfo readset);
extern bool kyber_decoder_drop_key(struct LogicalDecodingContext *ctx, int64 id, const char *key);
extern bool kyber_decoder_watches_key(struct LogicalDecodingContext *ctx, int64 id, Oid relid, const char *key);
extern void kyber_decoder_forget_text(struct LogicalDecodingContext *ctx, int64 id);
extern void kyber_decoder_settle(struct LogicalDecodingContext *ctx, TransactionId xmin, XLogRecPtr lsn);
extern bool kyber_term_fault(int code);
extern void kyber_empty_caches_in_replay(void);
extern void kyber_invalidations_seen(void);
extern void kyber_types_changed(TransactionId xid);

/*
 * A catalog row a frame of the commit ring carries (decoder.c, kyber_ring_changes_only_storage): a version of a row its
 * transaction wrote, in the order it wrote them, an insert's new version, an update's old and then its new, a
 * deletion's old. A catalog the frame names with no row has `row.t_data` NULL.
 */
typedef struct KyberCatalogRow
{
	Oid			catalog;
	bool		made;			/* the version an insert made */
	HeapTupleData row;
} KyberCatalogRow;

#define KYBER_NO_TYPE_CHANGE 0
#define KYBER_ROW_TYPE_CHANGE 1
#define KYBER_TYPE_CHANGE 2
extern bool kyber_ring_changes_only_storage(const KyberCatalogRow *rows, int n);
extern int	kyber_ring_changes_a_type(const KyberCatalogRow *rows, int n);

/* worker.c */
extern void kyber_worker_init(void);
extern void kyber_worker_wake(Oid dboid, bool sweep);
extern void kyber_worker_wake_all(void);
extern XLogRecPtr kyber_insert_end(void);
extern void kyber_refuse_in_worker(void);
extern bool kyber_is_worker(void);
extern bool kyber_worker_running(void);
extern bool kyber_worker_reads_ring(void);
extern bool kyber_flushes_async_commits(void);

/* tick.c: loss windows, and the flusher that keeps them */
extern void kyber_tick_init(void);
extern void kyber_tick_json(StringInfo s);
extern bool kyber_write_as_owner(const char *table, const char *sql, int nargs, Oid *types, Datum *values);
extern int64 kyber_table_coalesced(Oid relid);
extern void kyber_tick_wait_for_flush(void);
extern bool kyber_tick_windowed(void);
extern bool kyber_any_coalesced(void);

/* sweep.c: expiry by time, the launcher and each database's sweeper */
extern void kyber_sweep_init(void);
extern void kyber_sweep_json(StringInfo s);
extern void kyber_want_sweeper(Oid dboid);
extern bool kyber_error_passes(ErrorData *e);

/* coalesce.c: a coalesced table's writes, held and written once per window by its database's sweeper */
extern bool kyber_in_sweeper;
extern void kyber_coalesce_init(void);
extern void kyber_coalesce_json(StringInfo s);
extern bool kyber_coalesce_ticker(Oid dboid, bool on);
extern TimestampTz kyber_coalesce_due(void);
extern bool kyber_coalesce_waiting(void);
extern bool kyber_coalesce_apply(bool all);
extern bool kyber_coalesce_recycle(void);
extern void kyber_coalesce_discard(Oid dboid);

/*
 * track.c: tracked unlogged tables. A transaction that wrote one logs this message at its
 * pre-commit, transactional, so that decoding replays it at the commit; decoder.c reads it.
 *
 *   KyberTrackMessage, then ntables KyberTrackTable, then KYBER_TRACK_MAC bytes
 *
 * The last bytes are the start of an HMAC-SHA256 of the rest, under the server's key (track.c,
 * kyber_track_signed): any role may log a message under the prefix, and one without the MAC says
 * nothing.
 *
 * With KYBER_TRACK_QUEUED, the rows wait in shared memory under the xid (kyber_track_take): records
 * of KYBER_TRACK_HEADER bytes, each MAXALIGNed, a row's followed by its old and its new tuple's
 * data (each MAXALIGNed, a length of 0 for none), a shape's by the type of each column of the table
 * as its rows after it were copied (InvalidOid for a dropped one). A row names its shape by the
 * shape record's offset.
 */
#define KYBER_TRACK_PREFIX "kyber.track"
#define KYBER_TRACK_VERSION 1
#define KYBER_TRACK_QUEUED 1		/* the message's: its rows wait in shared memory */
#define KYBER_TRACK_TRUNCATED 1		/* a table's: it was truncated */
#define KYBER_TRACK_WHOLE 2			/* a table's: its rows were not kept, so it reaches every query on it */
#define KYBER_TRACK_MAC 16

typedef struct KyberTrackMessage
{
	uint32		version;
	uint32		flags;
	TransactionId xid;
	uint32		ntables;
} KyberTrackMessage;

typedef struct KyberTrackTable
{
	Oid			relid;
	uint32		flags;
} KyberTrackTable;

typedef struct KyberTrackRecord
{
	uint32		len;			/* the whole record's */
	uint8		kind;
	Oid			relid;
	uint32		shape;			/* a row's: its shape record's offset; a shape's: how many columns */
	uint32		oldlen;
	uint32		newlen;
} KyberTrackRecord;

#define KYBER_TRACK_HEADER MAXALIGN(sizeof(KyberTrackRecord))
#define KYBER_TRACK_SHAPE 1
#define KYBER_TRACK_INSERT 2
#define KYBER_TRACK_UPDATE 3
#define KYBER_TRACK_DELETE 4

struct RelationData;
extern void kyber_track_init(void);
extern void kyber_track_json(StringInfo s);
extern bool kyber_track_captures(struct RelationData *rel);
extern char *kyber_track_take(TransactionId xid, Size *bytes);

/* What kyber_track_signed found of a message under the prefix. */
typedef enum KyberTrackSigned
{
	KYBER_TRACK_FORGED,			/* not logged by a session holding the key */
	KYBER_TRACK_SIGNED,
	KYBER_TRACK_UNCHECKED,		/* the key could not be read or the MAC made: its tables reach every query on them */
} KyberTrackSigned;
extern KyberTrackSigned kyber_track_signed(const char *message, Size size);
extern void kyber_track_sweep(XLogRecPtr below);
extern void kyber_track_discard(Oid dboid);

/*
 * A live query's run in an ordinary session, kyber.watch_exec's for kyber-proxy, held to the rules the worker holds its own runs to: read-only, in a subtransaction rolled back after it so that nothing it did stays on the session for the next subscriber's run there, as its role, and refused what the worker's hooks refuse a run. Begin and end are paired, end on the error path too.
 */
typedef struct KyberSessionRun
{
	bool		was_read_only;
	ResourceOwner owner;
	MemoryContext cxt;
	Oid			save_user;
	int			save_sec;
} KyberSessionRun;

extern void kyber_session_run_begin(KyberSessionRun *run, Oid role);
extern void kyber_session_run_end(KyberSessionRun *run);

/*
 * Settings a subscriber's array does not change in worker or watch_exec:
 * kyber.* are server limits, role/session_authorization are governed by as_role,
 * client_encoding changes text/binary forms across sessions, and transaction_timeout /
 * exit_on_error terminate the shared backend process.
 */
static inline bool
kyber_setting_skipped(const char *name)
{
	return pg_strncasecmp(name, "kyber.", 6) == 0 ||
		pg_strcasecmp(name, "role") == 0 ||
		pg_strcasecmp(name, "session_authorization") == 0 ||
		pg_strcasecmp(name, "client_encoding") == 0 ||
		pg_strcasecmp(name, "transaction_timeout") == 0 ||
		pg_strcasecmp(name, "exit_on_error") == 0;
}

/*
 * After a run on the commit ring, once its watch locks are in place: the transactions its snapshot did not show (xip, and those from xmax up to `after`, the next full xid once the locks were) may have written before the locks were, so their commits would reach no lock. Each that has committed since goes to `committed`. Returns whether one is still in progress, whose commit must reach the query as a settle frame: KyberRingNoteSettleXid has been told of `after` before anything was looked at. Past 1024 started meanwhile, *rerun says to run again rather than look at each. xmax and after are full xids.
 */
extern bool kyber_settle_unshown(const TransactionId *xip, int nxip, uint64 xmax, uint64 after, uint64 complete_from, void (*committed) (TransactionId xid, void *arg), void *arg, bool *rerun);

/* A 32-bit xid as a full one, by the full xid near it. */
static inline uint64
kyber_full_xid_near(TransactionId xid, uint64 near)
{
	return near + (int64) (int32) (xid - (TransactionId) near);
}

/* delivery.c: each client's channel and what waits there, in shared memory */

/* How long a channel's lease lasts with no progress from its client (kyber_channel_touch). Past it the channel is lost: the worker drops its subscriptions (expire_channels), and its place in the table is the next channel's to take (take_slot). */
#define KYBER_LEASE_SECONDS 60

typedef struct KyberChannel KyberChannel;
typedef enum KyberRoom
{
	KYBER_ROOM,
	KYBER_ROOM_NONE,
	KYBER_ROOM_GONE
} KyberRoom;
typedef enum KyberQueued
{
	KYBER_QUEUED,
	KYBER_NO_ROOM,
	KYBER_GONE,
	KYBER_TOO_BIG
} KyberQueued;
extern int kyber_delivery_memory;
extern Size kyber_delivery_shmem_size(void);
extern void kyber_delivery_shmem_init(void);
extern void kyber_delivery_bind(void *memory, bool init);
extern void kyber_delivery_attach(void);
extern void kyber_delivery_set_limit(void);
extern Size kyber_delivery_limit(void);
extern Size kyber_request_limit(void);
extern Size kyber_request_database_limit(void);
extern dsa_pointer kyber_request_allocate(Size size);
extern void kyber_request_free(dsa_pointer p, Size size);
extern void *kyber_delivery_address(dsa_pointer p);
extern dsa_pointer kyber_delivery_allocate_fixed(Size size);
extern void kyber_delivery_free_fixed(dsa_pointer p);
extern dsa_pointer kyber_area_allocate(dsa_area *a, Size size, const char *what);
extern void kyber_delivery_stats(uint64 *bytes, uint64 *request_bytes, uint64 *evictions);
extern KyberChannel *kyber_channel_touch(int64 channel, int64 after, Oid owner, bool reading, bool *tell, uint64 *lease);
extern uint64 kyber_channel_told(int64 channel, Oid owner);
extern ConditionVariable *kyber_channel_cv(KyberChannel *c);
extern void kyber_channel_nudge(KyberChannel *c);
extern uint64 kyber_channel_nudges(KyberChannel *c);
extern bool kyber_channel_crowded(KyberChannel *c);
extern int kyber_channel_read(KyberChannel *c, int64 channel, Oid owner, int64 after, int limit, Tuplestorestate *store, TupleDesc desc, int64 *last, bool *more);
extern uint64 kyber_channel_lease(int64 channel, Oid owner);
extern bool kyber_channel_holds(int64 channel, Oid owner, uint64 lease, Size need);
extern KyberRoom kyber_channel_room(int64 channel, Oid owner, uint64 lease, Size need, Size reserve);
extern KyberQueued kyber_channel_queue(int64 channel, Oid owner, uint64 lease, int64 seq, int64 sub, const char *text, Size len, bool first, dsa_pointer *shared_text);
extern void kyber_text_release(dsa_pointer p, Size len);
extern void kyber_text_let_go(dsa_pointer p, Size len);
extern void kyber_texts_let_go_all(void);
extern bool kyber_channels_wake(void);
extern void kyber_channel_set_floor(int64 channel, Oid owner, uint64 gen, XLogRecPtr floor);
extern bool kyber_channel_floor(KyberChannel *c, uint64 gen, XLogRecPtr *floor);
extern int kyber_channels_max(void);
extern int kyber_channels_expire(TimestampTz cutoff, uint64 *leases);
extern void kyber_channels_reset(Oid dboid);
extern Size kyber_channels_bytes(Oid dboid);

/* delta.c: a change the worker applies to a result instead of running the query again. */

/* A committed change, shared by every query it reached until each has applied it. */
typedef struct KyberChange
{
	int			refs;
	TransactionId xid;
	XLogRecPtr	lsn;			/* the end of its commit record */
	bool		insert;
	HeapTuple	newt;			/* whole but for unchanged TOASTed values, which stay pointers; NULL for a deletion */
	HeapTuple	oldt;			/* the replica identity of the row it replaced; NULL when that is the new row's */
	bool		whole_old;		/* oldt is the row whole, by REPLICA IDENTITY FULL or a tracked table's trigger */
	Size		size;
} KyberChange;

/* What a run's diff knows a row by: a keyed hash of its JSON text (worker.c). */
typedef struct KyberRowHash
{
	uint64		a;
	uint64		b;
} KyberRowHash;

extern KyberRowHash kyber_row_hash(const char *text, size_t len);

/* Maximum number of secondary (joined) tables whose changes are probed instead of rerunning whole. */
#define KYBER_DELTA_MAX_SEC 4

/*
 * The rows of a result, with what a change needs to place itself among them; never their text, which the clients hold. Each row is in a slot of the arrays below. While `index` is NULL, slot i is the result's row i and there are nrows slots; once a change is merged (kyber_delta_index), a row keeps its slot while it is held, a slot let go has a NULL key until a row takes it, and the index says each slot's place (delta.c). kyber_delta_flatten puts them back in order.
 */
typedef struct DeltaKeys DeltaKeys;

typedef struct DeltaRows
{
	int			nrows;
	int			nslots;			/* slots in use, rows and slots let go */
	KyberRowHash *keyed;		/* each row's keyed hash */
	uint64	   *hashes;			/* each row's FNV-1a, which the digest is made of */
	DeltaKeys  *keys;			/* each row's replica identity key, packed where it can be (delta.c) */
	Datum	   *sort;			/* each row's sort columns' values */
	bool	   *sortnull;
	char	  **sec_keys;		/* when nsec > 0: [slot * nsec + j], NULL if unmatched LEFT JOIN */
	struct DeltaIndex *index;
	uint64		xor;
	uint64		first;
	uint64		last;
} DeltaRows;

typedef struct DeltaPlan DeltaPlan;
typedef struct DeltaEval DeltaEval;

/* What FNV-1a 64 starts from, and one value of a row added to its JSON text and its hash (worker.c). */
#define KYBER_ROW_HASH_START UINT64CONST(0xcbf29ce484222325)
extern uint64 kyber_row_append(StringInfo s, uint64 hash, const char *value, bool first);
extern bool kyber_delta_note(int64 id, KyberChange *change, TupleDesc desc);
extern bool kyber_delta_note_sec(int64 id, int sec_idx, KyberChange *change, TupleDesc desc);

extern KyberChange *kyber_change_make(TupleDesc desc, HeapTuple newt, HeapTuple oldt, bool insert, bool whole_old, TransactionId xid, XLogRecPtr lsn);
extern void kyber_change_release(KyberChange *change);
extern Size kyber_change_bytes(void);
extern DeltaPlan *kyber_delta_classify(SPIPlanPtr plan, MemoryContext parent);
extern bool kyber_delta_current(DeltaPlan *plan, SPIPlanPtr spi);
extern void kyber_delta_untie(DeltaPlan *plan);
extern bool kyber_delta_tie(DeltaPlan *plan, SPIPlanPtr spi);
extern void kyber_delta_unprobeable(DeltaPlan *plan);
extern bool kyber_delta_probeable(DeltaPlan *plan);
extern bool kyber_delta_same(DeltaPlan *a, DeltaPlan *b);
extern uint64 kyber_delta_fingerprint(DeltaPlan *p);
extern uint32 kyber_delta_marks(DeltaPlan *p);
extern void kyber_delta_add_marks(DeltaPlan *p, uint32 marks);
extern void kyber_delta_sort_layout(DeltaPlan *p, int k, int16 *len, bool *byval);
extern void kyber_delta_succeed(DeltaPlan *fresh, DeltaPlan *old);
extern void kyber_delta_take_marks(DeltaPlan *to, DeltaPlan *from);
extern void kyber_delta_free(DeltaPlan *plan);
extern Oid kyber_delta_relid(DeltaPlan *plan);
extern int kyber_delta_driving(DeltaPlan *plan, const Oid **relids);
extern TupleDesc kyber_delta_desc(DeltaPlan *plan);
extern bool kyber_delta_desc_ok(DeltaPlan *plan, TupleDesc desc);
extern int kyber_delta_visible_ncols(DeltaPlan *plan);
extern int kyber_delta_extra_ncols(DeltaPlan *plan);
extern struct PlannedStmt *kyber_delta_seed_stmt(DeltaPlan *plan, SPIPlanPtr spi);
extern struct PlannedStmt *kyber_delta_reserve_stmt(DeltaPlan *plan, struct PlannedStmt *stmt, int max_rows, int short_by, int *window, int *ahead);
extern int kyber_delta_nsec(DeltaPlan *plan);
extern Oid kyber_delta_sec_relid(DeltaPlan *plan, int sec_idx);
extern int kyber_delta_sec_rels(DeltaPlan *plan, int sec_idx, const Oid **relids);
extern int kyber_delta_sec_key(DeltaPlan *plan, int sec_idx, const AttrNumber **atts, const Oid **types);
extern bool kyber_delta_sec_sublink(DeltaPlan *plan, int sec_idx);
extern bool kyber_delta_sec_arm(DeltaPlan *plan, int sec_idx);
extern int kyber_delta_sec_params(DeltaPlan *plan, int sec_idx, const Oid **types);
extern TupleDesc kyber_delta_sec_desc(DeltaPlan *plan, int sec_idx);
extern bool kyber_delta_sec_desc_ok(DeltaPlan *plan, int sec_idx, TupleDesc desc);
extern struct PlannedStmt *kyber_sec_probe_stmt(DeltaPlan *plan, int sec_idx, SPIPlanPtr spi, int nparams);
extern void kyber_delta_sec_unprobeable(DeltaPlan *plan, int sec_idx);
extern bool kyber_delta_sec_probeable(DeltaPlan *plan, int sec_idx);
extern bool kyber_delta_tuple_key(DeltaPlan *plan, int sec_idx, HeapTuple tuple, StringInfo key);
extern bool kyber_delta_has_limit(DeltaPlan *plan);
extern bool kyber_delta_edge_unknown(DeltaPlan *plan);
extern int64 kyber_delta_limit_const(DeltaPlan *plan);
extern struct PlannedStmt *kyber_delta_edge_stmt(DeltaPlan *plan, SPIPlanPtr spi, bool kept, bool *safe);
struct TupleTableSlot;
extern bool kyber_delta_edge_tied(DeltaPlan *plan, struct TupleTableSlot *slot, const Datum *sort, const bool *sortnull);
extern bool kyber_delta_grouped(DeltaPlan *plan);
extern bool kyber_delta_keyless(DeltaPlan *plan);
extern bool kyber_delta_old_keyed(DeltaPlan *plan);
extern bool kyber_equal_is_identical(Oid type, Oid collation);
extern bool kyber_expr_equal_is_identical(Node *expr);

/*
 * Whether a column holds no NULL: it is declared NOT NULL, and by a constraint every row was held to. From Postgres 18 one added NOT VALID sets attnotnull over rows nobody checked,
 * so anything that is right only where a column has no NULL asks this and never attnotnull itself.
 */
static inline bool
kyber_att_never_null(TupleDesc desc, int i)
{
#if PG_VERSION_NUM >= 180000
	return TupleDescCompactAttr(desc, i)->attnullability == ATTNULLABLE_VALID;
#else
	return TupleDescAttr(desc, i)->attnotnull;
#endif
}

/* Which group each of a change's rows is of, for a statement whose key is its group (delta.c, kyber_delta_change_keys). */
#define KYBER_OLD_NONE 'n'		/* no old row in the statement's rows: an insert, or a row the members do not hold */
#define KYBER_OLD_KEY 'k'		/* its key is known, its values are not */
#define KYBER_OLD_WHOLE 'w'		/* the change holds it whole */
#define KYBER_OLD_UNKNOWN 'u'	/* nothing says which group it was in */
typedef struct KyberChangeKeys
{
	int			n;
	char	   *old;			/* one of the above for each change */
	char	  **oldkey;			/* NULL but for KEY and WHOLE */
	char	  **newkey;			/* NULL for a change with no new row, or one whose key cannot be made */
} KyberChangeKeys;
typedef struct KyberMembers KyberMembers;
extern int	kyber_delta_members;
extern const KyberChangeKeys *kyber_delta_change_keys(DeltaEval *ev, List *changes);
extern void kyber_delta_eval_members(DeltaEval *ev, KyberMembers *members);
extern bool kyber_delta_eval_missed(DeltaEval *ev);
extern bool kyber_delta_remembers(DeltaPlan *plan);
extern struct PlannedStmt *kyber_members_stmt(DeltaPlan *plan, SPIPlanPtr spi, int nparams);
struct TupleTableSlot;
extern bool kyber_members_seed_row(DeltaPlan *plan, KyberMembers *members, struct TupleTableSlot *slot);
extern bool kyber_members_change(DeltaPlan *plan, KyberMembers *members, KyberChange *change);
extern void kyber_delta_eval_corr(DeltaEval *ev, KyberMembers **corr);
extern bool kyber_delta_eval_corr_missed(DeltaEval *ev);
extern bool kyber_delta_eval_image_moved(DeltaEval *ev);
extern bool kyber_delta_sec_mappable(DeltaPlan *plan, int sec_idx);
extern struct PlannedStmt *kyber_corr_stmt(DeltaPlan *plan, int sec_idx, SPIPlanPtr spi, int nparams);
extern bool kyber_corr_seed_row(DeltaPlan *plan, int sec_idx, KyberMembers *map, struct TupleTableSlot *slot);
extern bool kyber_corr_change(DeltaPlan *plan, int sec_idx, KyberMembers *map, KyberChange *change);
extern KyberMembers *kyber_members_make(MemoryContext parent);
extern void kyber_members_free(KyberMembers *members);
extern long kyber_members_count(KyberMembers *members);
extern void kyber_members_take(KyberMembers *members, const char *row);
extern bool kyber_members_put(KyberMembers *members, const char *row, const char *group);
extern const char *kyber_members_group(KyberMembers *members, const char *row);

/* Aggregates kept for a statement's groups (maintain.c). */
typedef struct KyberMaintain KyberMaintain;
typedef struct KyberMaintEval KyberMaintEval;
typedef struct KyberGroups KyberGroups;
struct Query;
struct TupleTableSlot;
struct ParamListInfoData;
extern KyberMaintain *kyber_maintain_analyze(struct Query *query, int rtindex, int nkeys, const AttrNumber *keyatts, List *extra_targets, TupleDesc desc);
extern List *kyber_maintain_input(KyberMaintain *m, TupleDesc desc);
extern KyberMaintain *kyber_delta_maintain(DeltaPlan *plan);
extern struct PlannedStmt *kyber_maintain_stmt(DeltaPlan *plan, SPIPlanPtr spi, int nparams, uint32 nulls);
extern struct PlannedStmt *kyber_maintain_whole_stmt(DeltaPlan *plan, SPIPlanPtr spi, int nparams);
typedef struct KyberWholeFold KyberWholeFold;
extern KyberWholeFold *kyber_whole_fold_begin(DeltaPlan *plan, KyberMaintEval *ev, KyberGroups *groups, long max_groups, Size max_bytes);
extern bool kyber_whole_fold_row(KyberWholeFold *fold, struct TupleTableSlot *slot);
extern bool kyber_whole_fold_end(KyberWholeFold *fold);
extern uint32 kyber_key_nulls(const char *key);
extern bool kyber_agg_order_free(Oid fnoid, List *args, bool distinct);
extern KyberGroups *kyber_groups_make(MemoryContext parent);
extern void kyber_groups_free(KyberGroups *groups);
extern void kyber_groups_reset(KyberGroups *groups);
extern void kyber_groups_whole(KyberGroups *groups);
extern Size kyber_groups_bytes(KyberGroups *groups);
extern long kyber_groups_count(KyberGroups *groups);
extern bool kyber_groups_has(KyberGroups *groups, const char *key);
extern bool kyber_groups_reads(KyberGroups *groups, const char *key);
extern bool kyber_groups_whole_held(KyberGroups *groups);
extern void kyber_groups_attempt(KyberMaintain *m, KyberGroups *groups);
extern void kyber_groups_commit(KyberGroups *groups);
extern KyberMaintEval *kyber_maintain_begin(KyberMaintain *m, DeltaPlan *plan, TupleDesc desc, TupleDesc result, struct ParamListInfoData *params);
extern void kyber_maintain_end(KyberMaintEval *ev);
extern bool kyber_maintain_apply(KyberMaintEval *ev, KyberGroups *groups, const char *key, List *changes, const KyberChangeKeys *keys);
/* A statement that joins (maintain.c): its groups are moved by the join rows a turn's changes add and take away */
extern bool kyber_maintain_joins(KyberMaintain *m);
extern void kyber_maintain_delta_reset(KyberMaintEval *ev);
extern void kyber_maintain_delta_row(KyberMaintEval *ev, const char *key, struct TupleTableSlot *slot, int skip, int64 net);
extern bool kyber_maintain_apply_join(KyberMaintEval *ev, KyberGroups *groups, const char *key);
extern void kyber_maintain_fold_begin(KyberMaintEval *ev, KyberGroups *groups, const char *key);
extern void kyber_maintain_fold_row(KyberMaintEval *ev, struct TupleTableSlot *slot);
extern void *kyber_maintain_whole_group(KyberMaintEval *ev, KyberGroups *groups, const char *key);
extern void kyber_maintain_whole_row(KyberMaintEval *ev, KyberGroups *groups, void *group, struct TupleTableSlot *slot);
extern struct TupleTableSlot *kyber_maintain_row(KyberMaintEval *ev, KyberGroups *groups, const char *key, Datum *values);
extern bool kyber_delta_is_toast(DeltaPlan *plan, Oid relid);
extern bool kyber_delta_decode_key(DeltaPlan *plan, const char *key, Datum *values_out);
extern uint64 kyber_delta_gen(DeltaPlan *plan);
extern int kyber_delta_key(DeltaPlan *plan, const AttrNumber **atts, const Oid **types);
extern bool kyber_delta_seed_row(DeltaPlan *plan, TupleTableSlot *slot, char **key, Datum *sort, bool *sortnull, char **sec_keys);
extern bool kyber_delta_rows_ordered(DeltaPlan *plan, int nrows, Datum *sort, bool *sortnull);
extern int kyber_delta_nsort(DeltaPlan *plan);
extern int kyber_delta_count_keys(DeltaPlan *plan, List *changes);
extern int kyber_delta_count_keys_unheld(DeltaPlan *plan, List *changes, KyberGroups *groups);
extern int kyber_delta_sec_count_keys(DeltaPlan *plan, int sec_idx, List *changes, bool mapped);
extern Size kyber_delta_bytes(DeltaPlan *plan);
extern void kyber_delta_copy_seed(DeltaPlan *p, int nrows, char **keys, Datum *sort, bool *sortnull, char **sec_keys, DeltaKeys **keys_out, Datum **sort_out, bool **sortnull_out, char ***sec_keys_out);
extern bool kyber_delta_key_held(const DeltaKeys *keys, int slot);
extern void kyber_delta_key_text(const DeltaKeys *keys, int slot, StringInfo out);
extern uint64 kyber_delta_key_ring_hash(const DeltaKeys *keys, int slot, StringInfo buf);
extern void kyber_delta_match_keys(const DeltaKeys *keys, int nb, int *took, char **after, int na, bool *placed);
extern DeltaEval *kyber_delta_eval_begin(DeltaPlan *plan, int nptypes, Oid *ptypes);
extern void kyber_delta_eval_end(DeltaEval *ev);

/* A key a commit named, and the rows the statement's own plan returned for it at the batch's snapshot. */
typedef struct KyberProbed
{
	char	   *key;
	Datum		values[INDEX_MAX_KEYS];
	uint32		nulls;			/* which of a joined table's values (kyber_sec_probe_keys) are null, a bit each */
	int			net;			/* of a joined table's row whole (kyber_image_sets): how many more of the turn's changes have it as their new row than as their old one */
	int			nrows;
	char	  **rows;
	KyberRowHash *keyed;
	uint64	   *hashes;
	char	  **keys;
	Datum	   *sort;
	bool	   *sortnull;
	char	  **sec_keys;
} KyberProbed;

extern struct PlannedStmt *kyber_probe_stmt(DeltaPlan *plan, SPIPlanPtr spi, int nparams);
/* A set of keys' texts, by their pointers, for telling a key seen before among many. */
typedef struct KyberKeySet
{
	int			size;
	int			n;
	const char **slots;
} KyberKeySet;
extern void kyber_keyset_init(KyberKeySet *s);
extern bool kyber_keyset_add(KyberKeySet *s, const char *key);
extern bool kyber_keyset_has(const KyberKeySet *s, const char *key);
extern struct PlannedStmt *kyber_probe_batch_stmt(DeltaPlan *plan, SPIPlanPtr spi, int nparams);
extern struct PlannedStmt *kyber_family_probe_stmt(DeltaPlan *plan, SPIPlanPtr spi, int nparams, const Oid *ptypes, bool batch);
extern Oid	kyber_delta_batch_type(DeltaPlan *plan);
extern int kyber_probe_keys(DeltaEval *ev, List *changes, KyberProbed **out);
extern int kyber_sec_probe_keys(DeltaEval *ev, int sec_idx, List *changes, KyberProbed **out);
/* The join rows a change to one table of a kept statement that joins adds and takes away (delta.c): `table` is a joined table's place, or -1 for the driving table */
extern int kyber_image_sets(DeltaEval *ev, int table, List *changes, KyberProbed **out);
extern int	kyber_image_params(DeltaPlan *plan, int table, const Oid **types, const Oid **arrays);
extern struct PlannedStmt *kyber_image_stmt(DeltaPlan *plan, int table, SPIPlanPtr spi, int nparams);
extern bool kyber_delta_keeps_joins(DeltaPlan *plan);
extern int	kyber_delta_grouped_keys(DeltaPlan *plan);
extern bool kyber_image_whole(DeltaPlan *plan, int table, List *changes);
/* A row a merge adds: where it goes in the result as merged, and what it is, in the probe's memory. */
typedef struct DeltaAdd
{
	int			at;
	KyberRowHash keyed;
	uint64		hash;
	char	   *key;
	char	   *row;			/* its JSON text, for the edit */
	Datum	   *sort;
	bool	   *sortnull;
	char	  **sec_keys;
} DeltaAdd;

/*
 * A row a run read past its window (kyber_delta_reserve_stmt): its key and its two sort values, the score and the key's own, and nothing else of it. A window a change leaves short takes the rows just past it from these, each read again under its key at the change's snapshot (kyber_probe_merge).
 */
typedef struct DeltaSpare
{
	char	   *key;
	Datum		sort[2];
	bool		sortnull[2];
} DeltaSpare;

/* The most keys a turn may probe and still keep or use a reserve: each is weighed against the reserve's rows. */
#define KYBER_RESERVE_MAX_KEYS 128

extern int kyber_delta_reserve_left(DeltaEval *ev, const DeltaRows *held, int nkeys, const KyberProbed *keys, const DeltaSpare *reserve, int nreserve, int *vacant);

/* A turn's part of the reserve, for kyber_probe_merge: the rows still just past the window, the first `nprobed` of them probed again under their keys after the turn's own. */
typedef struct DeltaFill
{
	const DeltaSpare *spare;
	int			usable;			/* how many of the reserve's first rows the turn leaves just past the window (kyber_delta_reserve_left) */
	int			nprobed;
} DeltaFill;

/* What a probe's rows do to the result held, worked out without touching it: the rows held that go, by their places ascending and their slots, and the rows that come, by where they go. */
typedef struct DeltaMerge
{
	int			nremove;
	int		   *remove;
	int		   *remove_slot;
	int			nadd;
	DeltaAdd   *add;
	int			nrows;
	uint64		xor;
	uint64		first;
	uint64		last;
	int			short_by;		/* how many rows a full window was left short of, which only a run or the reserve fills; 0 for none */
	int			promoted;		/* of those, how many came from the reserve, its first */
	int			reserve_left;	/* how many of the reserve's rows after those are still just past the window */
} DeltaMerge;

extern bool kyber_probe_merge(DeltaEval *ev, int nparams, char **params, int nkeys, KyberProbed *keys, const DeltaRows *held, const DeltaFill *fill, DeltaMerge *out, StringInfo edits, List **touched);
extern void kyber_delta_apply(DeltaPlan *plan, const DeltaMerge *merge, DeltaRows *rows, int *capacity);
#ifdef KYBER_PROBATION
extern void kyber_delta_merged(const DeltaMerge *merge, const DeltaRows *rows, KyberRowHash *keyed, uint64 *hashes, int *from);
#endif
extern void kyber_delta_index(DeltaPlan *plan, DeltaRows *rows, MemoryContext cxt, int capacity);
extern void kyber_delta_flatten(DeltaRows *rows, int capacity);
extern void kyber_delta_keyed_in_order(const DeltaRows *rows, KyberRowHash *out);
extern bool kyber_delta_holds(const DeltaRows *rows, const char *key);
extern int kyber_delta_sec_held(const DeltaRows *rows, int sec_idx, const char *key, int **slots);
#ifdef KYBER_PROBATION
extern int kyber_delta_on_probation(DeltaPlan *plan);
extern void kyber_delta_passed(DeltaPlan *plan);
extern void kyber_delta_reprobe(DeltaPlan *plan);
extern int	kyber_delta_family_on_probation(DeltaPlan *plan);
extern void kyber_delta_family_passed(DeltaPlan *plan);
#endif
extern bool kyber_delta_family_usable(DeltaPlan *plan);
extern void kyber_delta_family_unusable(DeltaPlan *plan);
extern void kyber_delta_must_capture(DeltaPlan *plan);
extern bool kyber_delta_captures(DeltaPlan *plan);

/* a row key, one length-prefixed column at a time, each its binary form in hex (observer.c) */
extern void kyber_append_key_part(StringInfo key, const char *hex);
/* Numbers as text, as appendStringInfo's %lld, %llu, %X and %016llx write them, with no format to parse: the worker writes them for every key, commit and edit. */
extern void kyber_append_int(StringInfo s, int64 value);
extern void kyber_append_uint(StringInfo s, uint64 value);
extern void kyber_append_hex(StringInfo s, uint32 value);
extern void kyber_append_hex16(StringInfo s, uint64 value);

#endif
