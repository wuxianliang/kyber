/*
 * The output plugin: every committed change, matched against the read sets the worker registered
 * (kyber_decoder_set), in the worker's own process, between the records it decodes. What leaves, to
 * the worker's writer, is one line per committed transaction that reached at least one query:
 *
 *   H <xid> <end of commit lsn> <sub>,<sub>,…
 *
 * A sub followed by `d` is a query on the worker's delta path (delta.c), every change of this
 * transaction that reached it already in its hands, so that it need not run again.
 *
 * A transaction is replayed at its commit, so it is matched against every read set registered before
 * its commit is decoded. A commit can be decoded before a read set is registered and still not be
 * visible to the snapshot the query ran in (its backend leaves the proc array after its commit
 * record), so the plugin keeps the tables each recent commit wrote: a read set carries its snapshot,
 * and every recent commit that snapshot does not show and that wrote a table the query depends on is
 * reported for it at once.
 *
 * A transaction past logical_decoding_work_mem is streamed instead: its changes are matched as it
 * writes, what they reached is kept by subtransaction, and only its commit reports it, so that
 * decoding it does not hold up the commits behind it. A subtransaction's abort forgets what it
 * reached, and the top-level abort everything. A read set registered while it is open missed the
 * changes streamed before, so it counts as reached at the commit where the transaction wrote a
 * table it depends on and its snapshot does not show the transaction.
 *
 * A change reaches a subscription when the table is watched whole; or when its new row, or its old
 * row where the table logs whole old rows, satisfies every term of one of the table's ranges; or
 * when the key of the row it updated or deleted is one the scans returned. DDL on a relation a
 * query depends on (a partition attached, a column retyped, a view replaced) reaches it through
 * the relation's cache invalidation, among the messages the DDL's transaction logged.
 *
 * Nothing registered can make the plugin fail, which would end the stream for every subscription:
 * a malformed read set watches everything, a value of a type the column no longer has is a match,
 * and so is a term whose value no longer reads as its type or whose function raises (in_some_range).
 *
 * What a new slot's snapshot builder misses, the plugin makes up for (kyber_decoder_settle). The builder reads no catalog change while it is in BUILDING_SNAPSHOT, so a catalog commit then is in no historic snapshot it builds in FULL_SNAPSHOT, and it keeps handing out the last one it built until the next catalog commit it decodes, long past the consistent point. Under such a snapshot a table has no column added then, and a file rewritten then belongs to no table: a change to it is an error, but a DELETE with no replica identity, having no tuple, is dropped without a word. So every replay starts with its snapshot's xmin at or past the oldest transaction running once the slot was made: everything older has ended, and is read from the commit log. A snapshot given to a transaction before the consistent point cannot be so mended, since one queued later in its changes takes its place: such a transaction reaches every query, and the caches it filled are emptied.
 */
#include "postgres.h"

#include <signal.h>

#include "access/detoast.h"
#include "access/heapam.h"
#include "access/htup_details.h"
#include "access/table.h"
#include "access/transam.h"
#include "catalog/pg_attribute.h"
#include "catalog/pg_class.h"
#include "catalog/pg_collation.h"
#include "catalog/pg_constraint.h"
#include "catalog/pg_depend.h"
#include "catalog/pg_description.h"
#include "catalog/pg_index.h"
#include "catalog/pg_language.h"
#include "catalog/pg_proc.h"
#include "catalog/pg_shdepend.h"
#include "catalog/pg_statistic.h"
#include "catalog/pg_statistic_ext.h"
#include "catalog/pg_statistic_ext_data.h"
#include "catalog/pg_type.h"
#include "common/hashfn.h"
#include "fmgr.h"
#include "lib/ilist.h"
#include "miscadmin.h"
#include "pgstat.h"
#include "parser/parse_coerce.h"
#include "port/pg_bitutils.h"
#include "port/pg_bswap.h"
#include "replication/logical.h"
#include "replication/output_plugin.h"
#include "replication/reorderbuffer.h"
#include "storage/bufmgr.h"
#include "storage/latch.h"
#include "utils/array.h"
#include "utils/builtins.h"
#include "utils/datum.h"
#include "utils/fmgroids.h"
#include "utils/hsearch.h"
#include "utils/inval.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#if PG_VERSION_NUM >= 160000
#include "utils/relfilenumbermap.h"
#else
#include "utils/relfilenodemap.h"
#endif
#include "utils/snapmgr.h"
#include "utils/syscache.h"
#include "utils/timeout.h"
#include "utils/typcache.h"
#include "utils/wait_event.h"

#include "kyber.h"

#if PG_VERSION_NUM >= 170000
#define CHANGE_NEW(c) ((c)->data.tp.newtuple)
#define CHANGE_OLD(c) ((c)->data.tp.oldtuple)
#else
#define CHANGE_NEW(c) ((c)->data.tp.newtuple ? &(c)->data.tp.newtuple->tuple : NULL)
#define CHANGE_OLD(c) ((c)->data.tp.oldtuple ? &(c)->data.tp.oldtuple->tuple : NULL)
#endif

#ifdef KYBER_FAULTS
/*
 * A build for tests only: with kyber.extend_faults set, the first extension of a read set fails at its first allocating call, the next at its second, and so on, until one has gone through: what an error partway leaves, at every step it can come at. Every allocating call below this is one, so that a new one is tested too. At 1 the error is memory's, at 2 a lock's timeout, which the worker takes for no failure of the query's.
 */
static bool extending = false;
static int	extend_calls = 0;		/* allocating calls this extension has made */
static int	extend_fails_at = 1;	/* which of them fails; 0 once an extension has gone through */

static void
may_fail(void)
{
	if (!extending || ++extend_calls != extend_fails_at)
		return;
	extending = false;
	extend_fails_at++;
	/* After the wait by which the worker knows such a timeout for its own (met_lock_timeout). */
	if (kyber_extend_faults == 2)
		pg_usleep((kyber_rerun_lock_timeout + 2) * 1000L);
	ereport(ERROR, (errcode(kyber_extend_faults == 2 ? ERRCODE_LOCK_NOT_AVAILABLE : ERRCODE_OUT_OF_MEMORY), errmsg("kyber: a planted fault at allocating call %d of a read set's extension", extend_calls)));
}

#define palloc(size) (may_fail(), palloc(size))
#define palloc0(size) (may_fail(), palloc0(size))
#define pnstrdup(in, len) (may_fail(), pnstrdup(in, len))
#define repalloc(p, size) (may_fail(), repalloc(p, size))
#define repalloc_huge(p, size) (may_fail(), repalloc_huge(p, size))
#define MemoryContextAlloc(cxt, size) (may_fail(), MemoryContextAlloc(cxt, size))
#define MemoryContextAllocZero(cxt, size) (may_fail(), MemoryContextAllocZero(cxt, size))
#define MemoryContextAllocHuge(cxt, size) (may_fail(), MemoryContextAllocHuge(cxt, size))
#define MemoryContextAllocExtended(cxt, size, flags) (may_fail(), MemoryContextAllocExtended(cxt, size, flags))
#define lappend(list, datum) (may_fail(), lappend(list, datum))
#define lappend_oid(list, datum) (may_fail(), lappend_oid(list, datum))
#define hash_search(table, key, action, found) ((action) == HASH_ENTER ? may_fail() : (void) 0, hash_search(table, key, action, found))
#endif

#include "keys.h"

/* Recent commits kept, and the tables kept for each before it counts as writing every table. */
#define RECENT 16384
#define RECENT_RELS 6

typedef struct DTerm
{
	AttrNumber	att;
	Oid			coltype;
	Oid			fn;
	Oid			coll;
	Oid			type;
	char		kind;
	char	   *hex;
	bool		ready;
	bool		unusable;		/* a type the plugin cannot read, or a term that raised: it is a match */
	bool		costly;			/* it was stopped for the time it took (TERM_MS): a match the plugin presumes, as one past TERM_WORK is */
	Size		bytes;			/* its value's length, as the read set gave it */
	bool		plain;			/* its function is leakproof: one of Postgres's own comparisons, which takes time with its values' length and no more */
	FmgrInfo	finfo;
	Datum		value;
	int			nelems;
	Datum	   *elems;
	bool	   *elemnulls;
} DTerm;

typedef struct DRange
{
	int			nterms;
	DTerm	   *terms;
} DRange;

typedef struct DRel
{
	Oid			relid;
	bool		coarse;
	char		mode;
	int			nkeyatts;
	AttrNumber	keyatts[INDEX_MAX_KEYS];
	Oid			keytypes[INDEX_MAX_KEYS];
	Oid			keysend[INDEX_MAX_KEYS];
	bool		keysend_ready;
	List	   *ranges;
	/*
	 * The keys of the rows its scans returned, packed, sorted, each once (keys.h). `keyed` is false
	 * where the table is not watched by key.
	 */
	bool		keyed;
	KeySet		keys;
	int			nlearned;		/* those of them it learned from changes since it was parsed (learn_key) */
	int			nstale;			/* digests of long keys whose rows left the result, which it keeps (kyber_decoder_drop_key) */
	List	   *pending;		/* the keys while the read set is parsed, in the parse's own memory */
	struct Watcher *watcher;	/* its entry in the index by relation */
	bool		driving;		/* on the delta path, its query's driving table, or one of its partitions: its changes are handed over */
	int			sec_idx;		/* -1, or secondary joined table index (0..KYBER_DELTA_MAX_SEC-1) probed on change */
} DRel;

typedef struct DSub
{
	int64		id;
	MemoryContext cxt;
	bool		all;
	List	   *rels;			/* DRel: the tables it read */
	List	   *depends;		/* Oid: every relation its plans depended on */
	uint64		hit_xid;		/* the transaction it was last reached by, in 64 bits: it can stay the last for longer than 32 can compare */
	uint64		noted_stamp;	/* last change stamp handed over to the delta worker, to avoid duplicate KyberChange notes across multiple DRels */
	bool		grouped;		/* on the delta path by group: its result's keys are not its rows' */
	bool		delta;			/* on the worker's delta path: every change that reaches it is handed over */
	bool		hit_delta;		/* the worker holds every change of hit_xid that reached it */
	struct Watcher *watchers;	/* its entries in the index by relation, by their own links, so that adding one allocates nothing */
	bool		indexed_all;	/* in the list of read sets that watch everything */
	bool		calls_bodies;	/* its run called a function whose body no plan shows: a table's shape changing reaches it (changes_a_type) */
	bool		indexed_bodies;	/* in the list of those */
	bool		has_text;		/* text says what it was parsed from, and nothing has changed it since */
	KyberRowHash text;			/* its read set past the snapshot, keyed as a result's rows are */
	dlist_node	all_node;
	dlist_node	bodies_node;
} DSub;

typedef struct SubEntry
{
	int64		id;
	DSub	   *sub;
} SubEntry;

/*
 * The index by relation. Each read set has an entry per relation it read (a Watcher) on that
 * relation's list, which DDL and TRUNCATE reach whole. For the changes, a read set keyed by row
 * whose ranges all have usable equalities or bounds is indexed by those equalities or intervals,
 * and by each row key its scans returned (the relation's Dictionary, dictionary.h, which holds each
 * key once with the read sets that hold it). A change then checks the read sets in its values'
 * buckets, the intervals that hold its values, and its key's read sets, and those on the relation's
 * scan list (every other read set), rather than every read set on the relation. Each candidate is
 * still checked whole, so a hash that collides costs a check, never a miss; and leaving an equality
 * out of the hash only makes a bucket larger, so a range can be indexed on any of its equalities.
 */

/* The most equalities of a range the index by value hashes together. */
#define MAX_GROUP_ATTS 8

/* The columns the index by value has entries for, of the types its read sets compared them as. */
typedef struct ValueGroup
{
	dlist_node	node;			/* in its relation's list */
	int			natts;
	AttrNumber	atts[MAX_GROUP_ATTS];	/* in order */
	Oid			coltypes[MAX_GROUP_ATTS];
	uint32		signature;		/* of the columns and types, in the bucket's key */
	int			refs;
} ValueGroup;

typedef struct ValueKey
{
	Oid			relid;
	uint32		signature;
	uint64		hash;
} ValueKey;

typedef struct Bucket
{
	ValueKey	key;
	dlist_head	entries;
} Bucket;

typedef struct Watcher
{
	dlist_node	node;			/* in its relation's list */
	dlist_node	scan_node;		/* on its relation's scan list, when not indexed */
	bool		scanned;
	bool		indexed;
	bool		full;			/* indexed by its ranges alone, as a read set by whole rows ('F'): a change's old row is looked up too */
	bool		counted;		/* in its relation's nfull or nkeyed */
	uint64		checked;		/* the change it was last checked against */
	struct ByRel *br;
	uint32		widx;			/* its number in its relation's index by key, or 0 */
	DSub	   *sub;
	DRel	   *rel;			/* NULL for a relation the sub only depends on */
	struct Span *spans;
	struct Watcher *next;		/* its read set's next */
	struct Entry *entries;		/* its entries in the index by value */
} Watcher;

typedef struct Entry
{
	dlist_node	node;			/* in its bucket */
	Watcher    *w;
	Bucket	   *bucket;
	ValueGroup *group;			/* the columns it was hashed on, which counts it; NULL until it does */
	struct Entry *next;			/* its watcher's next */
} Entry;

typedef struct ByRel
{
	Oid			relid;
	dlist_head	watchers;		/* every read set on it */
	dlist_head	scan;			/* read sets each change is checked against one by one */
	int			nindexed;		/* read sets in the indexes instead */
	int			nfull;			/* of those, read sets by whole rows, which key nothing */
	List	   *spans;			/* SpanGroup */
	dlist_head	groups;			/* ValueGroup */
	struct Dictionary *dict;
	int			nkeyed;			/* indexed read sets, which all key their rows on: */
	int			nkeyatts;
	AttrNumber	keyatts[INDEX_MAX_KEYS];
	Oid			keytypes[INDEX_MAX_KEYS];
	Oid			keysend[INDEX_MAX_KEYS];
	bool		keysend_ready;
} ByRel;


/*
 * A committed transaction, and the tables it wrote (nrels -1: more than RECENT_RELS). `newest` is
 * the newest xid of every commit recorded up to this one, so that a scan back from the newest commit
 * stops where every older one precedes a snapshot's xmax, and the newest of the commits the ring
 * has let go of is the `newest` of the last it let go of. Both are in 64
 * bits: a database no commit writes keeps its last commits here for longer than 32 can compare.
 */
typedef struct Recent
{
	uint64		xid;
	uint64		newest;
	XLogRecPtr	lsn;
	int			nrels;
	uint16		chain;			/* the commit before it in its bucket of recent_heads, as its slot + 1; 0 ends the bucket */
	uint64		kept;			/* the number of the commit kept with its rows (KeptCommit), 0 for none: a read set registered late is matched against those rather than its tables */
	Oid			rels[RECENT_RELS];
} Recent;

/*
 * The commits decoded while a helper runs a query, with their rows: its read set is registered once it is done, and
 * they are matched against it then, as they would have been had it been there (kyber_decoder_replay).
 */
#define KEEP_MAX_BYTES (16 * 1024 * 1024)

typedef struct KeptChange
{
	Oid			relid;
	TupleDesc	desc;			/* counted */
	bool		identity_full;
	KyberChange *change;
} KeptChange;

typedef struct KeptCommit
{
	dlist_node	node;
	uint64		seq;
	uint64		full;
	TransactionId xid;
	XLogRecPtr	lsn;
	int			n;
	int			room;
	KeptChange *changes;
} KeptCommit;

/* A slot + 1 of the ring fits recent_heads and `chain`, and a bucket is the low bits of a hash. */
StaticAssertDecl(RECENT < PG_UINT16_MAX && (RECENT & (RECENT - 1)) == 0, "RECENT is a power of two that fits a uint16");

/*
 * What a streamed transaction's changes reached so far, one list for the top-level transaction and
 * each subtransaction with a hit, so that an abort forgets its own. Ids, not read sets: a read set
 * is replaced at every rerun, and dropped with its subscription, while the transaction stays open.
 */
typedef struct OpenHits
{
	TransactionId xid;			/* hash key: the subtransaction, or the top-level transaction */
	struct OpenTxn *txn;
	dlist_node	node;			/* in its transaction's list */
	int			n;
	int			sorted;			/* the first `sorted` are sorted, each once */
	int			cap;
	int64	   *ids;
} OpenHits;

/* What a transaction's catalog rows change of the types that were there before it (changes_a_type), the greater taking in the lesser. */
typedef enum TypeChange
{
	NO_TYPE_CHANGE,
	ROW_TYPE_CHANGE,			/* a table's row type: it reaches the queries whose runs called a function with a body of its own */
	TYPE_CHANGE					/* any other type: it reaches every query */
} TypeChange;

/* How many types, and how many relations, a streamed transaction is remembered to have made itself (OpenTxn.made_types). Past it, one it made and then changes counts as one that was there before, which costs a rerun. */
#define MADE_TYPES 256

/* A streamed transaction not yet committed or aborted, and the tables its streamed changes wrote. */
typedef struct OpenTxn
{
	TransactionId xid;			/* hash key: the top-level transaction */
	dlist_head	hits;			/* OpenHits */
	int			nrels;
	Oid			rels[RECENT_RELS];
	uint32		invalidations_read;	/* how many of its logged messages a block has read */
	XLogRecPtr	rows_read;		/* where in the WAL the last catalog row a block has read was written */
	bool		unsettled;		/* it had its snapshot before the slot's consistent point */
	TypeChange	types_changed;	/* the most a block of it changed of a type (changes_a_type) */
	int			nmade_types;	/* the types it made itself, as its blocks found them: a later block's catalog shows them */
	Oid			made_types[MADE_TYPES];
	int			nmade_rels;		/* and the relations, a composite type's among them */
	Oid			made_rels[MADE_TYPES];
} OpenTxn;

typedef struct State
{
	MemoryContext cxt;			/* the registry */
	MemoryContext change_cxt;	/* reset for every change */
	MemoryContext txn_cxt;		/* reset for every transaction */
	HTAB	   *subs;
	HTAB	   *byrel;			/* the index by relation: each read set's entries, kept as it is registered and dropped */
	HTAB	   *by_value;		/* Bucket by ValueKey */
	Size		key_bytes;		/* the indexes by key (dictionary.h), counted as they change: no query's own */
	MemoryContext parse_cxt;	/* a read set's keys while it is parsed, reset after */
	PackedKey	change_key;		/* the change's row key (ChangeView.key_done), packed */
	PackedKey	learned_key;	/* a new row's key, for the delta path */
	uint64		stamp;			/* counts the changes, so a read set is checked once per change */
	uint64		checks;			/* the read sets changes were checked against one by one */
	uint64		commits;		/* the transactions with changes decoded */
	KyberPending pending;		/* decoded commits the worker has not yet seen finish (collect_progress) */
	ReorderBufferTXN *txn;		/* the transaction being replayed */
	StringInfo	new_key;		/* a change's new row's key, for a read set on the delta path */
	dlist_head	all;			/* read sets that watch everything */
	dlist_head	bodies;			/* read sets whose runs called a function with a body of its own (DSub.calls_bodies) */
	TransactionId xid;
	uint64		full;			/* the same in 64 bits, which hit_xid compares */
	List	   *hits;			/* the subscriptions the current transaction reached */
	StringInfo	key;
	/* the transaction being replayed: the tables it wrote */
	int			nrels;
	Oid			rels[RECENT_RELS];
	/* recent commits, a ring */
	Recent	   *recent;
	int			recent_next;
	int			recent_count;
	/* commits kept with their rows, oldest first, while a helper runs (kyber_decoder_keep) */
	bool		keeping;
	dlist_head	kept;			/* KeptCommit */
	uint64		kept_seq;		/* the last one's number */
	Size		kept_bytes;
	KeptCommit *keep;			/* the transaction being replayed, while every change of it is a row kept; NULL once one is not */
	uint16	   *recent_heads;	/* the ring's commits by a hash of their xids, RECENT buckets each of the newest one's slot + 1 (0: none), the rest chained through `chain` */
	/* the newest xid, in 64 bits, and the end of the last, of the commits the ring has let go of to make room; 0 while it has let go of none */
	uint64		dropped_newest;
	XLogRecPtr	dropped_lsn;
	/* streamed transactions still open; between stream_start and stream_stop, `streaming` and its entry */
	HTAB	   *open;			/* OpenTxn by xid */
	HTAB	   *open_hits;		/* OpenHits by xid */
	bool		streaming;
	OpenTxn    *stream_txn;
	OpenHits   *stream_hits;	/* the list of st->xid, once it has one */
	/* see kyber_decoder_settle */
	TransactionId settled_xmin;
	XLogRecPtr	settled_lsn;
	bool		unsettled;		/* the transaction being replayed had its snapshot before settled_lsn */
	TypeChange	types_changed;	/* what the transaction being replayed, or this block of it, changed of a type (changes_a_type) */
} State;


/*
 * A value's binary form, as its type's send function writes it, for the types whose equal values
 * have equal binary forms and whose form no setting changes; 0 for any other type.
 */
static int
binary_form(Oid type, Datum d, unsigned char *out)
{
	switch (type)
	{
		case BOOLOID:
			out[0] = DatumGetBool(d) ? 1 : 0;
			return 1;
		case INT2OID:
			{
				uint16		v = pg_hton16((uint16) DatumGetInt16(d));

				memcpy(out, &v, 2);
				return 2;
			}
		case INT4OID:
		case DATEOID:
			{
				uint32		v = pg_hton32((uint32) DatumGetInt32(d));

				memcpy(out, &v, 4);
				return 4;
			}
		case OIDOID:
			{
				uint32		v = pg_hton32((uint32) DatumGetObjectId(d));

				memcpy(out, &v, 4);
				return 4;
			}
		case INT8OID:
		case TIMESTAMPOID:
		case TIMESTAMPTZOID:
			{
				uint64		v = pg_hton64((uint64) DatumGetInt64(d));

				memcpy(out, &v, 8);
				return 8;
			}
		case UUIDOID:
			memcpy(out, DatumGetPointer(d), 16);
			return 16;
	}
	return 0;
}

/* The equality function of each type above, the one an index scan's key on `col = value` calls. */
static Oid
equality_fn(Oid type)
{
	switch (type)
	{
		case BOOLOID:
			return F_BOOLEQ;
		case INT2OID:
			return F_INT2EQ;
		case INT4OID:
			return F_INT4EQ;
		case INT8OID:
			return F_INT8EQ;
		case OIDOID:
			return F_OIDEQ;
		case DATEOID:
			return F_DATE_EQ;
		case TIMESTAMPOID:
			return F_TIMESTAMP_EQ;
		case TIMESTAMPTZOID:
			return F_TIMESTAMPTZ_EQ;
		case UUIDOID:
			return F_UUID_EQ;
	}
	return InvalidOid;
}

/* The size of a type's binary form above, or 0. */
static int
binary_size(Oid type)
{
	switch (type)
	{
		case BOOLOID:
			return 1;
		case INT2OID:
			return 2;
		case INT4OID:
		case DATEOID:
		case OIDOID:
			return 4;
		case INT8OID:
		case TIMESTAMPOID:
		case TIMESTAMPTZOID:
			return 8;
		case UUIDOID:
			return 16;
	}
	return 0;
}

/*
 * Whether equality on a column is equality of its bytes, so that a value equal to the term's has the
 * term's hash. It must never say so of a value equal with other bytes: that would be a missed change.
 * The fixed-size types above are. `text` and `varchar` are under a deterministic collation, whose
 * equality compares bytes, and whose values are in the server's encoding;
 * a nondeterministic one makes 'a' equal 'A'. `bytea` is. Not `bpchar`, which ignores
 * trailing spaces, `numeric` (1.0 = 1.00), `interval`, floats, `citext`, a domain or any other type,
 * which stay on the scan list and are compared by their own operators.
 */
static bool
bytes_decide(DTerm *t)
{
	switch (t->coltype)
	{
		case TEXTOID:
		case VARCHAROID:
			{
				HeapTuple	tp;
				bool		deterministic;

				if (t->type != TEXTOID || t->fn != F_TEXTEQ)
					return false;
				tp = SearchSysCache1(COLLOID, ObjectIdGetDatum(t->coll));
				if (!HeapTupleIsValid(tp))
					return false;
				deterministic = ((Form_pg_collation) GETSTRUCT(tp))->collisdeterministic;
				ReleaseSysCache(tp);
				return deterministic;
			}
		case BYTEAOID:
			return t->type == BYTEAOID && t->fn == F_BYTEAEQ;
	}
	return t->type == t->coltype && binary_size(t->coltype) > 0 && t->fn == equality_fn(t->coltype);
}

/* A term the index by value can take: `column = value`, with its value's hash. */
static bool
index_term(DSub *sub, DTerm *t, uint64 *hash)
{
	size_t		hexlen = strlen(t->hex);
	int			size = binary_size(t->coltype);
	char	   *bytes;
	Size		len;

	if (t->kind != 'v' || !bytes_decide(t))
		return false;
	if (size > 0 && hexlen != (size_t) size * 2)
		return false;
	bytes = palloc(hexlen / 2 + 1);
	len = hex_decode(t->hex, hexlen, bytes);
	*hash = hash_bytes_extended((const unsigned char *) bytes, len, 0);
	pfree(bytes);
	return true;
}

#include "stabbing.h"
#include "dictionary.h"

/* What a dictionary holds is counted as it changes: it can pass the budget within one batch, before the worker's next walk. Its context has children only where a compaction failed, so this takes constant time. */
static void
charge_keys(State *st, Dictionary *d)
{
	Size		now = MemoryContextMemAllocated(d->cxt, true);

	st->key_bytes = st->key_bytes - d->bytes + now;
	d->bytes = now;
}

/*
 * A one-column key as an end point of a span over its column: the key's bytes are its column's send
 * form, as a span's bounds are. False for a key of more columns, or of the wrong length for its type.
 */
static bool
key_point(const PackedKey *k, Oid type, unsigned char *buf, EndPoint *p)
{
	int			len;

	if (k->nparts != 1 || k->len < 1)
		return false;
	len = k->bytes[0];
	if (1 + len != k->len || (binary_size(type) && len != binary_size(type)))
		return false;
	memcpy(buf, k->bytes + 1, len);
	bias_sign(type, buf);
	p->bytes = buf;
	p->len = len;
	p->side = 0;
	return true;
}

/*
 * A key one of the read set's own spans over its key column holds. A change that names it, its old
 * row's key among them, is looked up in those spans (stab_key), so the index by key need not hold it
 * for this read set: a cursor's page holds every key it read this way.
 */
static bool
key_covered(Watcher *w, const PackedKey *k)
{
	DRel	   *rel = w->rel;
	unsigned char buf[PACKED_MAX];
	EndPoint	p;
	Span	   *s;

	if (rel->nkeyatts != 1 || !key_point(k, rel->keytypes[0], buf, &p))
		return false;
	for (s = w->spans; s; s = s->next)
		if (s->att == rel->keyatts[0] && s->type == rel->keytypes[0] &&
			end_cmp(s->lo, p) <= 0 && end_cmp(p, s->hi) <= 0)
			return true;
	return false;
}

/* A read set indexed by key: a number on its relation, and each of its keys its spans do not hold in the relation's dictionary. */
static void
index_keys(State *st, Watcher *w)
{
	ByRel	   *br = w->br;
	KeySet	   *ks = &w->rel->keys;
	PackedKey	k;
	uint32		i;

	if (br->dict == NULL)
	{
		MemoryContext cxt = AllocSetContextCreate(st->cxt, "kyber row keys", ALLOCSET_SMALL_SIZES);

		br->dict = MemoryContextAllocZero(cxt, sizeof(Dictionary));
		br->dict->cxt = cxt;
	}
	w->widx = dict_add_watcher(br->dict, w);
	for (i = 0; i < ks->n; i++)
	{
		keyset_get(ks, i, &k);
		if (!key_covered(w, &k))
			dict_post(br->dict, w->widx, &k);
	}
	charge_keys(st, br->dict);
}

/* After a read set lets go of keys: the dictionary smaller, once it is mostly room. */
static void
settle_dictionary(State *st, ByRel *br)
{
	Dictionary *d = br->dict;

	if (d->nwatchers == 0)
	{
		st->key_bytes -= d->bytes;
		MemoryContextDelete(d->cxt);
		br->dict = NULL;
		return;
	}
	if (dict_sparse(d))
	{
		Size		had = d->bytes;

		br->dict = d = dict_compact(d);
		st->key_bytes -= had;
	}
	charge_keys(st, d);
}

/* A read set's keys out of its relation's dictionary, and its number with them. */
static void
unindex_keys(State *st, Watcher *w)
{
	Dictionary *d;
	KeySet	   *ks;
	PackedKey	k;
	uint32		i;

	/* A watcher with no number was never posted, and may have no relation yet. */
	if (w->widx == 0 || (d = w->br->dict) == NULL)
		return;
	ks = &w->rel->keys;
	for (i = 0; i < ks->n; i++)
	{
		keyset_get(ks, i, &k);
		dict_unpost(d, w->widx, &k);
	}
	dict_remove_watcher(d, w->widx);
	w->widx = 0;
	settle_dictionary(st, w->br);
}

static ByRel *
byrel_for(State *st, Oid relid)
{
	bool		found;
	ByRel	   *br = hash_search(st->byrel, &relid, HASH_ENTER, &found);

	if (!found)
	{
		dlist_init(&br->watchers);
		dlist_init(&br->scan);
		br->nindexed = 0;
		br->nfull = 0;
		dlist_init(&br->groups);
		br->dict = NULL;
		br->spans = NIL;
		br->nkeyed = 0;
		br->nkeyatts = 0;
		br->keysend_ready = false;
	}
	return br;
}

/* Nothing that can fail comes between an entry's place in a list others walk and its place in its watcher's, by which unindex_sub finds it: an error there would leave the index holding memory its read set's end frees. */
static Entry *
add_entry(State *st, Watcher *w, const ValueKey *key)
{
	bool		found;
	Entry	   *e = MemoryContextAllocZero(w->sub->cxt, sizeof(Entry));
	Bucket	   *b = hash_search(st->by_value, key, HASH_ENTER, &found);

	if (!found)
		dlist_init(&b->entries);
	e->w = w;
	e->bucket = b;
	e->next = w->entries;
	w->entries = e;
	dlist_push_tail(&b->entries, &e->node);
	return e;
}

static bool
same_key_columns(ByRel *br, DRel *rel)
{
	return br->nkeyatts == rel->nkeyatts &&
		memcmp(br->keyatts, rel->keyatts, sizeof(AttrNumber) * rel->nkeyatts) == 0 &&
		memcmp(br->keytypes, rel->keytypes, sizeof(Oid) * rel->nkeyatts) == 0;
}

/*
 * Puts a read set in the indexes, when every one of its ranges can be; false when not. One keyed by
 * row ('K') is found by a change's new row and its key; one by whole rows ('F'), by its new row and
 * its old one, which is whole.
 */
static bool
index_watcher(State *st, ByRel *br, Watcher *w)
{
	DRel	   *rel = w->rel;
	int			nranges = list_length(rel->ranges);
	bool		full = rel->mode == 'F';
	ValueGroup *chosen;
	Span	  **spans;
	uint64	   *hashes;
	ListCell   *lc;
	int			i = 0;

	if (rel->coarse || !(full || (rel->mode == 'K' && rel->keyed)))
		return false;
	if (!full && br->nkeyed > 0 && !same_key_columns(br, rel))
		return false;
	spans = palloc0(sizeof(Span *) * Max(nranges, 1));
	chosen = palloc0(sizeof(ValueGroup) * Max(nranges, 1));
	hashes = palloc0(sizeof(uint64) * Max(nranges, 1));
	foreach(lc, rel->ranges)
	{
		DRange	   *range = lfirst(lc);
		ValueGroup *g = &chosen[i];
		uint64		values[MAX_GROUP_ATTS];
		int			j;

		for (j = 0; j < range->nterms && g->natts < MAX_GROUP_ATTS; j++)
		{
			DTerm	   *t = &range->terms[j];
			uint64		hash;
			int			at = g->natts;
			int			k;
			bool		seen = false;

			for (k = 0; k < g->natts; k++)
				seen = seen || g->atts[k] == t->att;
			if (seen || !index_term(w->sub, t, &hash))
				continue;
			/* In column order, as a change hashes them. */
			while (at > 0 && g->atts[at - 1] > t->att)
			{
				g->atts[at] = g->atts[at - 1];
				g->coltypes[at] = g->coltypes[at - 1];
				values[at] = values[at - 1];
				at--;
			}
			g->atts[at] = t->att;
			g->coltypes[at] = t->coltype;
			values[at] = hash;
			g->natts++;
		}
		if (g->natts == 0)
		{
			spans[i] = choose_span(range, w);
			if (spans[i])
			{
				i++;
				continue;
			}
			pfree(spans);
			pfree(chosen);
			pfree(hashes);
			return false;
		}
		g->signature = hash_bytes((const unsigned char *) g->atts, sizeof(AttrNumber) * g->natts) ^ hash_bytes((const unsigned char *) g->coltypes, sizeof(Oid) * g->natts);
		for (j = 0; j < g->natts; j++)
			hashes[i] = hash_combine64(hashes[i], values[j]);
		i++;
	}
	if (full)
	{
		br->nfull++;
		w->full = true;
	}
	else if (br->nkeyed++ == 0)
	{
		br->nkeyatts = rel->nkeyatts;
		memcpy(br->keyatts, rel->keyatts, sizeof(AttrNumber) * rel->nkeyatts);
		memcpy(br->keytypes, rel->keytypes, sizeof(Oid) * rel->nkeyatts);
		br->keysend_ready = false;
	}
	w->counted = true;
	for (i = 0; i < nranges; i++)
	{
		ValueKey	vk;
		ValueGroup *g = NULL;
		Entry	   *entry;
		dlist_iter	iter;

		if (spans[i])
		{
			link_span(st, w, spans[i]);
			continue;
		}
		memset(&vk, 0, sizeof(vk));
		vk.relid = br->relid;
		vk.signature = chosen[i].signature;
		vk.hash = hashes[i];
		entry = add_entry(st, w, &vk);
		dlist_foreach(iter, &br->groups)
		{
			ValueGroup *c = dlist_container(ValueGroup, node, iter.cur);

			if (c->natts == chosen[i].natts &&
				memcmp(c->atts, chosen[i].atts, sizeof(AttrNumber) * c->natts) == 0 &&
				memcmp(c->coltypes, chosen[i].coltypes, sizeof(Oid) * c->natts) == 0)
				g = c;
		}
		if (g == NULL)
		{
			g = MemoryContextAlloc(st->cxt, sizeof(ValueGroup));
			*g = chosen[i];
			g->refs = 0;
			dlist_push_tail(&br->groups, &g->node);
		}
		entry->group = g;
		g->refs++;
	}
	if (!full)
		index_keys(st, w);
	pfree(spans);
	pfree(chosen);
	pfree(hashes);
	return true;
}

static void
add_watcher(State *st, DSub *sub, Oid relid, DRel *rel)
{
	Watcher    *w = MemoryContextAllocZero(sub->cxt, sizeof(Watcher));
	ByRel	   *br = byrel_for(st, relid);

	w->sub = sub;
	w->rel = rel;
	w->br = br;
	w->next = sub->watchers;
	sub->watchers = w;
	dlist_push_tail(&br->watchers, &w->node);
	if (rel == NULL)
		return;
	rel->watcher = w;
	if (index_watcher(st, br, w))
	{
		w->indexed = true;
		br->nindexed++;
	}
	else
	{
		dlist_push_tail(&br->scan, &w->scan_node);
		w->scanned = true;
	}
}

/* Puts a read set in the index by relation: a registration costs its own entries, not the others'. */
static void
index_sub(State *st, DSub *sub)
{
	ListCell   *lc;

	if (sub->all)
	{
		dlist_push_tail(&st->all, &sub->all_node);
		sub->indexed_all = true;
	}
	if (sub->calls_bodies)
	{
		dlist_push_tail(&st->bodies, &sub->bodies_node);
		sub->indexed_bodies = true;
	}
	foreach(lc, sub->rels)
		add_watcher(st, sub, ((DRel *) lfirst(lc))->relid, lfirst(lc));
	foreach(lc, sub->depends)
		add_watcher(st, sub, lfirst_oid(lc), NULL);
}

static void
unindex_sub(State *st, DSub *sub)
{
	Watcher    *w;

	if (sub->indexed_all)
		dlist_delete(&sub->all_node);
	sub->indexed_all = false;
	if (sub->indexed_bodies)
		dlist_delete(&sub->bodies_node);
	sub->indexed_bodies = false;
	for (w = sub->watchers; w; w = w->next)
	{
		Entry	   *e;

		dlist_delete(&w->node);
		if (w->scanned)
			dlist_delete(&w->scan_node);
		if (w->indexed)
			w->br->nindexed--;
		/* Whatever index_watcher counted and linked, even where it did not finish. */
		if (w->counted)
		{
			if (w->full)
				w->br->nfull--;
			else
				w->br->nkeyed--;
		}
		unlink_spans(st, w);
		/* Whatever index_keys posted, even where it did not finish. */
		unindex_keys(st, w);
		for (e = w->entries; e; e = e->next)
		{
			Bucket	   *b = e->bucket;
			ValueGroup *g = e->group;

			dlist_delete(&e->node);
			if (dlist_is_empty(&b->entries))
				hash_search(st->by_value, &b->key, HASH_REMOVE, NULL);
			if (g && --g->refs == 0)
			{
				dlist_delete(&g->node);
				pfree(g);
			}
		}
		/* The last read set on a relation takes its entry along: the relation may be gone for good. */
		if (dlist_is_empty(&w->br->watchers))
			hash_search(st->byrel, &w->br->relid, HASH_REMOVE, NULL);
	}
	sub->watchers = NULL;
}

#ifdef KYBER_FAULTS
static bool
spans_hold(Branch *b, DSub *sub)
{
	return b != NULL && ((b->top != NULL && b->top->watcher->sub == sub) || spans_hold(b->child[0], sub) || spans_hold(b->child[1], sub));
}

/* With kyber.extend_faults set, a read set about to be freed is in no index, whatever step of an extension of it failed: freed memory left there is often still readable, and a test would see nothing. */
static void
check_unindexed(State *st, DSub *sub)
{
	HASH_SEQ_STATUS seq;
	ByRel	   *br;
	Bucket	   *b;
	dlist_iter	iter;
	ListCell   *lc;
	uint32		i;
	int			left = 0;
	int			refs = 0;

	hash_seq_init(&seq, st->byrel);
	while ((br = hash_seq_search(&seq)) != NULL)
	{
		dlist_foreach(iter, &br->watchers)
			left += dlist_container(Watcher, node, iter.cur)->sub == sub;
		dlist_foreach(iter, &br->scan)
			left += dlist_container(Watcher, scan_node, iter.cur)->sub == sub;
		dlist_foreach(iter, &br->groups)
			refs += dlist_container(ValueGroup, node, iter.cur)->refs;
		foreach(lc, br->spans)
			left += spans_hold(((SpanGroup *) lfirst(lc))->root, sub);
		for (i = 1; br->dict != NULL && i < br->dict->wroom; i++)
			left += !IS_FREE_LINK(br->dict->watchers[i]) && br->dict->watchers[i]->sub == sub;
	}
	hash_seq_init(&seq, st->by_value);
	while ((b = hash_seq_search(&seq)) != NULL)
		dlist_foreach(iter, &b->entries)
		{
			left += dlist_container(Entry, node, iter.cur)->w->sub == sub;
			refs--;
		}
	if (left != 0 || refs != 0)
		elog(ERROR, "kyber: the indexes hold a dropped read set in %d places, and count %d entries more than they have", left, refs);
}
#endif

static void
drop_sub(State *st, int64 id)
{
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);

	if (e == NULL)
		return;
	unindex_sub(st, e->sub);
#ifdef KYBER_FAULTS
	if (kyber_extend_faults > 0)
		check_unindexed(st, e->sub);
#endif
	MemoryContextDelete(e->sub->cxt);
	hash_search(st->subs, &id, HASH_REMOVE, NULL);
}

/* Reads `<len>\n<bytes>\n` after a tag's fields; NULL when the text ends first. */
static char *
read_value(const char **p, const char *end, size_t len)
{
	char	   *out;

	if (len > (size_t) (end - *p))
		return NULL;
	out = palloc(len + 1);
	memcpy(out, *p, len);
	out[len] = '\0';
	*p += len;
	if (*p < end && **p == '\n')
		(*p)++;
	return out;
}

/* The next line, cut to fit: only the lines that cannot be longer are read this way. */
static const char *
next_line(const char **p, const char *end, char *buf, size_t size)
{
	const char *nl = memchr(*p, '\n', end - *p);
	size_t		n;

	if (nl == NULL)
		nl = end;
	n = Min((size_t) (nl - *p), size - 1);
	memcpy(buf, *p, n);
	buf[n] = '\0';
	*p = nl < end ? nl + 1 : end;
	return buf;
}

static bool
is_hex(const char *s)
{
	size_t		n = strlen(s);

	if (n % 2)
		return false;
	for (; *s; s++)
		if (!isxdigit((unsigned char) *s))
			return false;
	return true;
}

/* The snapshot a read set was captured in. */
typedef struct Snap
{
	bool		present;
	TransactionId xmin;
	TransactionId xmax;
	List	   *xip;
} Snap;

/* TransactionIdPrecedes, inline for the normal xids a scan of recent commits compares by the thousand. */
static inline bool
xid_precedes(TransactionId a, TransactionId b)
{
	if (!TransactionIdIsNormal(a) || !TransactionIdIsNormal(b))
		return TransactionIdPrecedes(a, b);
	return (int32) (a - b) < 0;
}

/* An xid within 2^31 of the next one, in 64 bits. */
static uint64
full_xid(TransactionId xid)
{
	FullTransactionId next = ReadNextFullTransactionId();

	return U64FromFullTransactionId(next) + (int64) (int32) (xid - XidFromFullTransactionId(next));
}

/* The transaction being decoded. */
static inline void
set_xid(State *st, TransactionId xid)
{
	if (xid != st->xid || st->full == 0)
	{
		st->xid = xid;
		st->full = full_xid(xid);
	}
}

static bool
snap_shows(Snap *s, TransactionId xid)
{
	ListCell   *lc;

	if (xid_precedes(xid, s->xmin))
		return true;
	if (!xid_precedes(xid, s->xmax))
		return false;
	foreach(lc, s->xip)
		if ((TransactionId) lfirst_oid(lc) == xid)
			return false;
	return true;
}

static void
flush_terms(DRange *range, List **terms)
{
	ListCell   *lc;
	int			i = 0;

	if (range == NULL || *terms == NIL)
		return;
	range->nterms = list_length(*terms);
	range->terms = palloc(sizeof(DTerm) * range->nterms);
	foreach(lc, *terms)
		range->terms[i++] = *(DTerm *) lfirst(lc);
	*terms = NIL;
}

/* Each table's keys, as read, into its KeySet in the subscription's memory. What they were read into is the caller's to reset. */
static void
sort_keys(DSub *sub, MemoryContext keys_cxt)
{
	ListCell   *lc;

	foreach(lc, sub->rels)
	{
		DRel	   *rel = lfirst(lc);
		ListCell   *kc;
		unsigned char **keys;
		int			n = 0;
		MemoryContext old;

		if (rel->pending == NIL)
			continue;
		old = MemoryContextSwitchTo(keys_cxt);
		keys = palloc(sizeof(unsigned char *) * list_length(rel->pending));
		foreach(kc, rel->pending)
			keys[n++] = lfirst(kc);
		MemoryContextSwitchTo(old);
		rel->pending = NIL;
		keyset_build(&rel->keys, keys, n, sub->cxt);
	}
}

/* A read set's snapshot, its first line, `S <xmin> <xmax> <xip>,…`, of any length, since it lists every transaction in progress; *p ends past it. False for a malformed one. */
static bool
read_snapshot(const char **p, const char *end, Snap *snap)
{
	const char *nl;
	char	   *line;
	char	   *s;
	unsigned int xmin,
				xmax;
	int			off = 0;

	if (*p >= end || **p != 'S')
		return true;
	nl = memchr(*p, '\n', end - *p);
	if (nl == NULL)
		nl = end;
	line = pnstrdup(*p, nl - *p);
	*p = nl < end ? nl + 1 : end;
	if (sscanf(line, "S %u %u%n", &xmin, &xmax, &off) < 2)
	{
		pfree(line);
		return false;
	}
	snap->present = true;
	snap->xmin = xmin;
	snap->xmax = xmax;
	for (s = line + off; *s;)
	{
		while (*s == ' ' || *s == ',')
			s++;
		if (!*s)
			break;
		snap->xip = lappend_oid(snap->xip, (Oid) strtoul(s, &s, 10));
	}
	pfree(line);
	return true;
}

/*
 * A read set, as observer.c writes it, into a subscription's own memory. A malformed one is not
 * an error: the caller watches every table instead, and says why.
 */
static const char *
parse_readset(DSub *sub, const char *p, const char *end, MemoryContext keys_cxt)
{
	DRel	   *rel = NULL;
	DRange	   *range = NULL;
	List	   *terms = NIL;
	char		line[1024];

	while (p < end)
	{
		next_line(&p, end, line, sizeof(line));
		if (line[0] == '\0')
			continue;
		if (line[0] != 'T')
			flush_terms(range, &terms);
		switch (line[0])
		{
			case 'A':
				sub->all = true;
				break;
			case 'F':
				sub->calls_bodies = true;
				break;
			case 'D':
				{
					unsigned int relid;

					if (sscanf(line, "D %u", &relid) < 1)
						return "a malformed dependency";
					sub->depends = lappend_oid(sub->depends, relid);
					break;
				}
			case 'R':
				{
					unsigned int relid;
					char		mode;
					int			off = 0;

					if (sscanf(line, "R %u %c%n", &relid, &mode, &off) < 2)
						return "a malformed table line";
					rel = palloc0(sizeof(DRel));
					rel->relid = relid;
					rel->sec_idx = -1;
					rel->coarse = mode == 'C';
					rel->mode = mode;
					if (mode == 'K')
					{
						char	   *s = line + off;

						while (*s == ' ')
							s++;
						while (*s && rel->nkeyatts < INDEX_MAX_KEYS)
						{
							rel->keyatts[rel->nkeyatts] = (AttrNumber) strtol(s, &s, 10);
							if (*s != ':')
								return "a malformed key column";
							rel->keytypes[rel->nkeyatts++] = (Oid) strtoul(s + 1, &s, 10);
							if (*s == ',')
								s++;
						}
						rel->keyed = true;
					}
					sub->rels = lappend(sub->rels, rel);
					range = NULL;
					break;
				}
			case 'G':
				if (rel == NULL)
					return "a range before its table";
				range = palloc0(sizeof(DRange));
				rel->ranges = lappend(rel->ranges, range);
				break;
			case 'T':
				{
					DTerm	   *t = palloc0(sizeof(DTerm));
					int			att;
					unsigned int coltype,
								fn,
								coll,
								type;
					size_t		len;

					if (range == NULL || sscanf(line, "T %d %u %u %u %u %c %zu", &att, &coltype, &fn, &coll, &type, &t->kind, &len) < 7)
						return "a malformed term";
					t->att = att;
					t->coltype = coltype;
					t->fn = fn;
					t->coll = coll;
					t->type = type;
					t->hex = read_value(&p, end, len);
					if (t->hex == NULL)
						return "a term's value runs past the end";
					if (t->kind != 'v' && t->kind != 'a' && t->kind != 'n' && t->kind != 'm')
						return "a term's kind is unknown";
					if ((t->kind == 'v' || t->kind == 'a') && !is_hex(t->hex))
						return "a term's value is not hex";
					terms = lappend(terms, t);
					break;
				}
			case 'I':
				{
					size_t		len;
					char	   *key;
					PackedKey	k;
					MemoryContext old;

					if (rel == NULL || sscanf(line, "I %zu", &len) < 1)
						return "a malformed key";
					/* The key's text and the list are the parse's; only the KeySet is the subscription's. */
					old = MemoryContextSwitchTo(keys_cxt);
					key = read_value(&p, end, len);
					if (key != NULL && rel->keyed && pack_key(key, len, &k))
						rel->pending = lappend(rel->pending, packed_copy(&k));
					else if (key != NULL)
						rel->coarse = true;
					MemoryContextSwitchTo(old);
					if (key == NULL)
						return "a key runs past the end";
					break;
				}
			default:
				return "an unknown line";
		}
	}
	flush_terms(range, &terms);
	sort_keys(sub, keys_cxt);
	return NULL;
}

/*
 * parse_readset, with the keys read into the parse's own memory, which is let go of after: a
 * malformed read set leaves no key behind. A parse an error stopped, which a probe catches, left its
 * lists in that memory, so they are cleared before as well as after.
 */
static const char *
parse_into(State *st, DSub *sub, const char *p, const char *end)
{
	const char *bad;
	ListCell   *lc;

	foreach(lc, sub->rels)
		((DRel *) lfirst(lc))->pending = NIL;
	MemoryContextReset(st->parse_cxt);
	bad = parse_readset(sub, p, end, st->parse_cxt);
	foreach(lc, sub->rels)
		((DRel *) lfirst(lc))->pending = NIL;
	MemoryContextReset(st->parse_cxt);
	return bad;
}

/* A transaction's list of what the subtransaction `xid` reached, made if `txn` is given. */
static OpenHits *
open_hits_for(State *st, TransactionId xid, OpenTxn *txn)
{
	bool		found;
	OpenHits   *h = hash_search(st->open_hits, &xid, txn ? HASH_ENTER : HASH_FIND, &found);

	if (txn && !found)
	{
		h->txn = txn;
		h->n = h->sorted = 0;
		h->cap = 16;
		h->ids = MemoryContextAlloc(st->cxt, sizeof(int64) * h->cap);
		dlist_push_tail(&txn->hits, &h->node);
	}
	return h;
}

static void
open_hits_add(State *st, OpenHits *h, int64 id)
{
	if (h->n == h->cap)
	{
		h->cap *= 2;
		h->ids = repalloc(h->ids, sizeof(int64) * h->cap);
	}
	h->ids[h->n++] = id;
}

/* A transaction reached a read set; `delta` when the worker has all it needs to apply the change. */
static void
hit_as(State *st, DSub *sub, bool delta)
{
	if (sub->hit_xid == st->full)
	{
		if (!delta)
			sub->hit_delta = false;
		return;
	}
	sub->hit_xid = st->full;
	sub->hit_delta = delta;
	if (st->streaming)
	{
		if (st->stream_hits == NULL || st->stream_hits->xid != st->xid)
			st->stream_hits = open_hits_for(st, st->xid, st->stream_txn);
		open_hits_add(st, st->stream_hits, sub->id);
		return;
	}
	{
		MemoryContext old = MemoryContextSwitchTo(st->txn_cxt);

		st->hits = lappend(st->hits, sub);
		MemoryContextSwitchTo(old);
	}
}

static void
hit(State *st, DSub *sub)
{
	hit_as(st, sub, false);
}

static bool
depends_on(DSub *sub, Oid relid)
{
	ListCell   *lc;

	if (sub->all)
		return true;
	foreach(lc, sub->rels)
		if (((DRel *) lfirst(lc))->relid == relid)
			return true;
	return list_member_oid(sub->depends, relid);
}

static void
report_hit(LogicalDecodingContext *ctx, DSub *sub, TransactionId xid, XLogRecPtr lsn)
{
	OutputPluginPrepareWrite(ctx, true);
	appendStringInfo(ctx->out, "H %u %X/%X " INT64_FORMAT, xid, LSN_FORMAT_ARGS(lsn), sub->id);
	OutputPluginWrite(ctx, true);
}

/* Which bucket of recent_heads a commit's xid falls in: the low 32 bits are enough to spread them. */
static inline int
recent_bucket(uint64 xid)
{
	return murmurhash32((uint32) xid) & (RECENT - 1);
}

/* The slot of the recent ring that holds a commit, by its xid in 64 bits, or -1 when the ring does not hold it. */
static int
recent_slot(State *st, uint64 xid)
{
	int			v;

	for (v = st->recent_heads[recent_bucket(xid)]; v != 0; v = st->recent[v - 1].chain)
		if (st->recent[v - 1].xid == xid)
			return v - 1;
	return -1;
}

/* Whether a recent commit wrote a relation the read set depends on. */
static bool
recent_reaches(DSub *sub, Recent *r)
{
	bool		reaches = r->nrels < 0;
	int			j;

	for (j = 0; j < r->nrels && !reaches; j++)
		reaches = depends_on(sub, r->rels[j]);
	return reaches;
}

/*
 * Reports, for a read set just registered, every recent commit its snapshot does not show that
 * wrote a relation it depends on: one line per commit, as a hit of that commit.
 *
 * The ring is in commit order, which is not the order commits become visible in: a commit's record is written before it leaves the list of transactions in progress, and a commit held back there (by a synchronous standby, or for the moment between the two) can follow commits that come after it in the WAL. One a snapshot does not show is either in its list in progress or at or past its xmax, which is past every transaction that had ended when it was taken. So the scan goes newest first as far as the first commit whose `newest` precedes the xmax: it and every commit before it precede the xmax, so those the snapshot does not show are in its list in progress, and are found from the other end, each xid of that list looked up in the ring by its xid. Under a long transaction, whose xid keeps the snapshot's xmin far back, this reads the commits since about the snapshot rather than the whole ring.
 *
 * The ring keeps the last RECENT commits that wrote anything. A commit decoded before them that the snapshot does not show (one a synchronous standby holds back while that many others commit without waiting for it; a query it reached already counts on this too, since its rerun leaves a commit it does not show to be reported again here) is in the snapshot's list of transactions in progress and has committed by the commit log, or, where the scan went back through the whole ring, may be past its xmax: each such one the ring no longer holds reaches the read set, whatever it wrote, which costs a rerun once it shows, and one past the xmax, which the ring cannot name, is reported as the newest it let go of. Its commit ended before the last commit the ring let go of, so reporting it there lowers how far the worker says it got below every position a client that saw it could hold.
 */
static void
report_recent(LogicalDecodingContext *ctx, State *st, DSub *sub, Snap *snap, bool replays)
{
	/* With `replays`, the commits kept with their rows are left to kyber_decoder_replay, which the caller calls next. */
	uint64		kept_from = replays && !dlist_is_empty(&st->kept) ? dlist_head_element(KeptCommit, node, &st->kept)->seq : 0;
	uint64		xmin = full_xid(snap->xmin);
	uint64		xmax = full_xid(snap->xmax);
	int			scanned;
	ListCell   *lc;

	for (scanned = 0; scanned < st->recent_count; scanned++)
	{
		Recent	   *r = &st->recent[(st->recent_next - 1 - scanned + RECENT) % RECENT];

		if (r->newest < xmax)
			break;
		if (kept_from != 0 && r->kept >= kept_from)
			continue;
		/* Older than the xmin in 64 bits, where 32 could not tell after a long quiet, it is shown. */
		if (r->xid >= xmin && !snap_shows(snap, (TransactionId) r->xid) && recent_reaches(sub, r))
			report_hit(ctx, sub, (TransactionId) r->xid, r->lsn);
	}
	foreach(lc, snap->xip)
	{
		TransactionId xid = (TransactionId) lfirst_oid(lc);
		uint64		full = full_xid(xid);
		int			slot = recent_slot(st, full);

		if (slot >= 0 && kept_from != 0 && st->recent[slot].kept >= kept_from)
			continue;
		if (slot >= 0)
		{
			/* One the scan above did not reach: as old as where it stopped, or older. */
			if ((st->recent_next - 1 - slot + RECENT) % RECENT >= scanned && recent_reaches(sub, &st->recent[slot]))
				report_hit(ctx, sub, xid, st->recent[slot].lsn);
			continue;
		}
		if (st->dropped_newest != 0 && full <= st->dropped_newest && TransactionIdDidCommit(xid))
			report_hit(ctx, sub, xid, st->dropped_lsn);
	}
	if (scanned == st->recent_count && st->dropped_newest >= xmax)
		report_hit(ctx, sub, (TransactionId) st->dropped_newest, st->dropped_lsn);
}

/*
 * A read set just registered, against the streamed transactions still open: the changes streamed
 * before it were matched without it, so where the transaction wrote a table it depends on, and its
 * snapshot does not show the transaction, it counts as reached at the commit. Changes not streamed
 * yet are matched against it as they come. Provisional read sets carry no snapshot, and show nothing.
 */
static void
report_open(State *st, DSub *sub, Snap *snap)
{
	HASH_SEQ_STATUS seq;
	OpenTxn    *t;

	if (hash_get_num_entries(st->open) == 0)
		return;
	hash_seq_init(&seq, st->open);
	while ((t = hash_seq_search(&seq)) != NULL)
	{
		bool		reaches = t->nrels < 0;
		int			j;

		if (snap->present && snap_shows(snap, t->xid))
			continue;
		for (j = 0; j < t->nrels && !reaches; j++)
			reaches = depends_on(sub, t->rels[j]);
		if (reaches)
			open_hits_add(st, open_hits_for(st, t->xid, t), sub->id);
	}
}

/* Whether values of a type can be read back from their binary form. */
static bool
has_receive(Oid type)
{
	HeapTuple	tp;
	bool		ok;

	if (!OidIsValid(type))
		return false;
	tp = SearchSysCache1(TYPEOID, ObjectIdGetDatum(type));
	if (!HeapTupleIsValid(tp))
		return false;
	ok = ((Form_pg_type) GETSTRUCT(tp))->typtype != TYPTYPE_PSEUDO && OidIsValid(((Form_pg_type) GETSTRUCT(tp))->typreceive);
	ReleaseSysCache(tp);
	return ok;
}

/*
 * Registers a read set, between the records the worker decodes. Hits it reports (recent commits its
 * snapshot does not show) go through the context's writer.
 */
void
kyber_decoder_set(LogicalDecodingContext *ctx, int64 id, const char *readset, Size size)
{
	State	   *st = ctx->output_plugin_private;
	const char *p = readset;
	const char *end = readset + size;
	Snap		snap = {0};
	bool		good = read_snapshot(&p, end, &snap);
	KyberRowHash text = kyber_row_hash(p, end - p);
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	DSub	   *sub;
	bool		accept = ctx->accept_writes;

	/*
	 * Most reruns read what the last one read: dropping, parsing and indexing the same read set again would change nothing, and only what its snapshot does not show is new. Which is the rest of this function, as for any read set. The text is known by the keyed hash a result's rows are known by, so that no row's author can make two read sets look alike, and a query holds 16 bytes for it rather than its read set twice.
	 */
	if (e != NULL && good && e->sub->has_text && memcmp(&e->sub->text, &text, sizeof(text)) == 0)
	{
		sub = e->sub;
		sub->hit_xid = 0;
		sub->delta = false;
	}
	else
	{
		MemoryContext cxt = AllocSetContextCreate(st->cxt, "kyber subscription", ALLOCSET_SMALL_SIZES);
		MemoryContext old = MemoryContextSwitchTo(cxt);

		sub = palloc0(sizeof(DSub));
		drop_sub(st, id);
		sub->id = id;
		sub->cxt = cxt;
		sub->hit_xid = 0;
		if (!good || parse_into(st, sub, p, end))
			sub->all = true;
		else
		{
			sub->has_text = true;
			sub->text = text;
		}
		MemoryContextSwitchTo(old);
		e = hash_search(st->subs, &id, HASH_ENTER, NULL);
		e->sub = sub;
		index_sub(st, sub);
	}
	if (snap.present)
	{
		ctx->accept_writes = true;
		report_recent(ctx, st, sub, &snap, true);
		ctx->accept_writes = accept;
	}
	report_open(st, sub, &snap);
	list_free(snap.xip);
}

/*
 * What a keyed probe read beside its driving table, added to a read set: a row's new join partner, or the policy's scan of a row no run reached. A commit its snapshot does not show is reported at once, as for any read set.
 */
void
kyber_decoder_extend(LogicalDecodingContext *ctx, int64 id, const char *readset, Size size)
{
	State	   *st = ctx->output_plugin_private;
	const char *p = readset;
	const char *end = readset + size;
	Snap		snap = {0};
	bool		good;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	DSub	   *sub;
	bool		accept = ctx->accept_writes;
	int			had;
	int			i = 0;
	ListCell   *lc;
	MemoryContext old;

	if (e == NULL)
		return;
	sub = e->sub;
	had = list_length(sub->rels);
#ifdef KYBER_FAULTS
	extending = kyber_extend_faults > 0;
	extend_calls = 0;
#endif
	good = read_snapshot(&p, end, &snap);
	/*
	 * Every change reaches it until what it adds is watched: an error partway, which the probe catches
	 * and carries on from, leaves a relation it read with no watcher, or one half in the indexes. The
	 * query goes to a run then, which registers its read set anew: it is no longer what its text says.
	 */
	if (!sub->indexed_all)
	{
		dlist_push_tail(&st->all, &sub->all_node);
		sub->indexed_all = true;
	}
	sub->has_text = false;
	old = MemoryContextSwitchTo(sub->cxt);
	if (!good || parse_into(st, sub, p, end))
		sub->all = true;
	MemoryContextSwitchTo(old);
	if (sub->calls_bodies && !sub->indexed_bodies)
	{
		dlist_push_tail(&st->bodies, &sub->bodies_node);
		sub->indexed_bodies = true;
	}
	foreach(lc, sub->rels)
		if (i++ >= had)
		{
			DRel	   *nrel = lfirst(lc);

			/* Inherit driving or secondary-table classification from an earlier DRel of the same relation on this sub. */
			if (sub->delta && !nrel->driving && nrel->sec_idx < 0)
			{
				ListCell   *ec;
				int			ei = 0;

				foreach(ec, sub->rels)
				{
					DRel	   *erel = lfirst(ec);

					if (ei++ >= had)
						break;
					if (erel->relid == nrel->relid && (erel->driving || erel->sec_idx >= 0))
					{
						if (nrel->mode != 'K' || erel->mode != 'K' ||
							(nrel->nkeyatts == erel->nkeyatts &&
							 memcmp(nrel->keyatts, erel->keyatts, sizeof(AttrNumber) * nrel->nkeyatts) == 0 &&
							 memcmp(nrel->keytypes, erel->keytypes, sizeof(Oid) * nrel->nkeyatts) == 0))
						{
							nrel->driving = erel->driving;
							nrel->sec_idx = erel->sec_idx;
						}
						break;
					}
				}
			}
			add_watcher(st, sub, nrel->relid, nrel);
		}
	if (!sub->all)
	{
		dlist_delete(&sub->all_node);
		sub->indexed_all = false;
	}
	if (snap.present)
	{
		ctx->accept_writes = true;
		report_recent(ctx, st, sub, &snap, false);
		ctx->accept_writes = accept;
	}
	report_open(st, sub, &snap);
	list_free(snap.xip);
#ifdef KYBER_FAULTS
	if (extending)
		extend_fails_at = 0;
	extending = false;
#endif
}

uint64
kyber_decoder_checks(LogicalDecodingContext *ctx)
{
	return ((State *) ctx->output_plugin_private)->checks;
}

/* How many transactions with changes it has decoded, streamed ones aside: what the pass gap measures the rate of commits by. */
uint64
kyber_decoder_commits(LogicalDecodingContext *ctx)
{
	return ((State *) ctx->output_plugin_private)->commits;
}

KyberPending *
kyber_decoder_pending(LogicalDecodingContext *ctx)
{
	return &((State *) ctx->output_plugin_private)->pending;
}

Size
kyber_decoder_key_bytes(LogicalDecodingContext *ctx)
{
	return ((State *) ctx->output_plugin_private)->key_bytes;
}

/* What a read set holds, for the worker's budget; the indexes' buckets it shares are counted with the rest. */
Size
kyber_decoder_bytes(LogicalDecodingContext *ctx, int64 id)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);

	return e ? MemoryContextMemAllocated(e->sub->cxt, true) : 0;
}

void
kyber_decoder_drop(LogicalDecodingContext *ctx, int64 id)
{
	State	   *st = ctx->output_plugin_private;

	drop_sub(st, id);
}

/*
 * Puts a read set just registered on the delta path, when it is what the plan said: the driving table among what it read, and its row keys made of the same columns in the same order as the plan's, so that a key one makes is a key the other holds. From here on every change to that table that reaches it goes to kyber_delta_note; a change to anything else it read runs it.
 */
bool
kyber_decoder_delta(LogicalDecodingContext *ctx, int64 id, const Oid *relids, int nrelids, int nkeys, const AttrNumber *keyatts, const Oid *keytypes)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	ListCell   *lc;
	int			found = 0;
	int			i;

	if (e == NULL || e->sub->all)
		return false;
	foreach(lc, e->sub->rels)
	{
		((DRel *) lfirst(lc))->driving = false;
		((DRel *) lfirst(lc))->sec_idx = -1;
	}
	foreach(lc, e->sub->rels)
	{
		DRel	   *rel = lfirst(lc);
		ListCell   *oc;

		for (i = 0; i < nrelids && relids[i] != rel->relid; i++)
			;
		if (i == nrelids)
			continue;
		/* A table read twice is not a driving table: a run's capture refuses it before this. */
		foreach(oc, e->sub->rels)
			if (lfirst(oc) != rel && ((DRel *) lfirst(oc))->driving && ((DRel *) lfirst(oc))->relid == rel->relid)
				found = -1;
		/* Each partition's key is the classification's: the same columns, by the same numbers. */
		if (nkeys >= 0 && rel->mode == 'K' &&
			(rel->nkeyatts != nkeys || memcmp(rel->keyatts, keyatts, sizeof(AttrNumber) * nkeys) != 0 || memcmp(rel->keytypes, keytypes, sizeof(Oid) * nkeys) != 0))
			found = -1;
		if (found < 0)
			break;
		rel->driving = true;
		found++;
	}
	if (found <= 0)
		foreach(lc, e->sub->rels)
			((DRel *) lfirst(lc))->driving = false;
	e->sub->delta = found > 0;
	e->sub->grouped = found > 0 && nkeys < 0;
	return e->sub->delta;
}

/*
 * What a probe's read set says that its query's does not already: `readset` cut down to that, under its snapshot, and how many bytes of it are left past the snapshot. A group's probe reads its joined tables' rows by their indexes, a key for each row, where the run that read every row of those tables holds each key already: a table whose every change reaches the read set (coarse, or one that logs old rows whole under a range with no term) is left out whole, a keyed table under a range with no term keeps no range, every new row being in that one, and no key the read set holds is said again. A text this cannot read is left as it is, for the parse to refuse.
 */
int
kyber_decoder_novel(LogicalDecodingContext *ctx, int64 id, StringInfo readset)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	const char *p = readset->data;
	const char *end = readset->data + readset->len;
	Snap		snap = {0};
	StringInfoData out;
	MemoryContext old;
	char		line[1024];
	const char *head = NULL;	/* the table's own line, written before the first thing kept under it */
	int			headlen = 0;
	bool		whole = false;	/* the read set takes every change to this table */
	bool		open = false;	/* and every new row of it */
	bool		range = false;	/* the range being read is kept */
	List	   *holders = NIL;	/* the read set's entries for this table that hold keys of its shape */
	int			body;
	bool		bad = false;

	if (e == NULL || e->sub->all || !read_snapshot(&p, end, &snap))
		return readset->len;
	list_free(snap.xip);
	body = (int) (p - readset->data);
	initStringInfo(&out);
	appendBinaryStringInfo(&out, readset->data, body);
	MemoryContextReset(st->parse_cxt);
	old = MemoryContextSwitchTo(st->parse_cxt);
	while (p < end && !bad)
	{
		const char *start = p;
		bool		keep = true;

		next_line(&p, end, line, sizeof(line));
		if (line[0] == '\0')
			continue;
		switch (line[0])
		{
			case 'R':
				{
					unsigned int relid;
					char		mode;
					int			off = 0;
					int			nkeyatts = 0;
					AttrNumber	keyatts[INDEX_MAX_KEYS];
					Oid			keytypes[INDEX_MAX_KEYS];
					ListCell   *lc;

					if (sscanf(line, "R %u %c%n", &relid, &mode, &off) < 2)
					{
						bad = true;
						break;
					}
					if (mode == 'K')
					{
						char	   *s = line + off;

						while (*s == ' ')
							s++;
						while (*s && nkeyatts < INDEX_MAX_KEYS && !bad)
						{
							keyatts[nkeyatts] = (AttrNumber) strtol(s, &s, 10);
							if (*s != ':')
								bad = true;
							else
								keytypes[nkeyatts++] = (Oid) strtoul(s + 1, &s, 10);
							if (*s == ',')
								s++;
						}
					}
					whole = open = range = false;
					holders = NIL;
					foreach(lc, e->sub->rels)
					{
						DRel	   *held = lfirst(lc);
						bool		all = false;
						ListCell   *rc;

						if (held->relid != relid)
							continue;
						foreach(rc, held->ranges)
							all |= ((DRange *) lfirst(rc))->nterms == 0;
						whole |= held->coarse || (all && held->mode == 'F');
						open |= all && held->mode == 'K' && mode == 'K';
						if (held->mode == 'K' && mode == 'K' && held->keyed && !held->coarse && held->nkeyatts == nkeyatts &&
							memcmp(held->keyatts, keyatts, sizeof(AttrNumber) * nkeyatts) == 0 && memcmp(held->keytypes, keytypes, sizeof(Oid) * nkeyatts) == 0)
							holders = lappend(holders, held);
					}
					head = start;
					headlen = (int) (p - start);
					/* A table read whole says so in its own line, with nothing under it. */
					keep = mode == 'C' && !whole;
					if (keep)
						head = NULL;
					break;
				}
			case 'G':
				range = !whole && !open;
				keep = range;
				break;
			case 'T':
				{
					int			att;
					unsigned int coltype,
								fn,
								coll,
								type;
					char		kind;
					size_t		len;

					if (sscanf(line, "T %d %u %u %u %u %c %zu", &att, &coltype, &fn, &coll, &type, &kind, &len) < 7 || read_value(&p, end, len) == NULL)
						bad = true;
					keep = range;
					break;
				}
			case 'I':
				{
					size_t		len;
					char	   *key;
					PackedKey	k;
					ListCell   *lc;

					if (sscanf(line, "I %zu", &len) < 1 || (key = read_value(&p, end, len)) == NULL)
					{
						bad = true;
						break;
					}
					keep = !whole;
					if (keep && pack_key(key, len, &k))
						foreach(lc, holders)
							if (keyset_has(&((DRel *) lfirst(lc))->keys, &k))
								keep = false;
					break;
				}
			default:
				break;
		}
		if (bad || !keep)
			continue;
		if (head != NULL && line[0] != 'R')
		{
			appendBinaryStringInfo(&out, head, headlen);
			head = NULL;
		}
		appendBinaryStringInfo(&out, start, (int) (p - start));
	}
	MemoryContextSwitchTo(old);
	MemoryContextReset(st->parse_cxt);
	if (bad)
	{
		pfree(out.data);
		return readset->len;
	}
	body = out.len - body;
	resetStringInfo(readset);
	appendBinaryStringInfo(readset, out.data, out.len);
	pfree(out.data);
	return body;
}

/* Marks a secondary joined table's relations on a delta-path read set so its changes are probed too. */
bool
kyber_decoder_delta_sec(LogicalDecodingContext *ctx, int64 id, int sec_idx, const Oid *relids, int nrelids, int nkeys, const AttrNumber *keyatts, const Oid *keytypes)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	ListCell   *lc;
	int			found = 0;
	int			i;

	if (e == NULL || e->sub->all || !e->sub->delta || sec_idx < 0 || sec_idx >= KYBER_DELTA_MAX_SEC)
		return false;
	foreach(lc, e->sub->rels)
	{
		DRel	   *rel = lfirst(lc);

		for (i = 0; i < nrelids && relids[i] != rel->relid; i++)
			;
		if (i == nrelids)
			continue;
		if (rel->driving || rel->sec_idx >= 0)
		{
			found = -1;
			break;
		}
		if (rel->mode == 'K' &&
			(rel->nkeyatts != nkeys || memcmp(rel->keyatts, keyatts, sizeof(AttrNumber) * nkeys) != 0 || memcmp(rel->keytypes, keytypes, sizeof(Oid) * nkeys) != 0))
		{
			found = -1;
			break;
		}
		rel->sec_idx = sec_idx;
		found++;
	}
	if (found <= 0)
		foreach(lc, e->sub->rels)
		{
			DRel	   *rel = lfirst(lc);

			if (rel->sec_idx == sec_idx)
				rel->sec_idx = -1;
		}
	return found > 0;
}

/* A key a query on the delta path no longer holds a row of: a later change to it reaches it no more. */
/* A catalog change: the next run's read set is registered whatever it says, its terms' functions read anew. */
void
kyber_decoder_forget_text(LogicalDecodingContext *ctx, int64 id)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);

	if (e)
		e->sub->has_text = false;
}

/*
 * Whether a later change to the driving row under this key reaches a query on the delta path whatever it does to the row: its table's every change does (coarse), its old rows are matched whole ('F'), or the key is among those its scans returned or it learned ('K'). A range reaches a row that comes into it, and only the key a row that leaves it, so a row a window takes from the reserve must be one of these: a key the read set let go since its run (kyber_decoder_drop_key) is not.
 */
bool
kyber_decoder_watches_key(LogicalDecodingContext *ctx, int64 id, Oid relid, const char *key)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	ListCell   *lc;
	PackedKey	k;

	if (e == NULL || !e->sub->delta || strlen(key) >= KYBER_KEY_SIZE || !pack_key(key, strlen(key), &k))
		return false;
	foreach(lc, e->sub->rels)
	{
		DRel	   *rel = lfirst(lc);

		if (rel->driving && rel->relid == relid &&
			(rel->coarse || rel->mode == 'F' ||
			 (rel->mode == 'K' && rel->keyed && keyset_has(&rel->keys, &k))))
			return true;
	}
	return false;
}

bool
kyber_decoder_drop_key(LogicalDecodingContext *ctx, int64 id, const char *key)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	ListCell   *lc;
	bool		dropped = false;
	PackedKey	k;
	char		digest[KEY_DIGEST_LEN + 1];
	size_t		len;

	if (e == NULL || !e->sub->delta)
		return false;
	/* What it holds is no longer what its text says: the next run's read set is registered whatever it says. */
	e->sub->has_text = false;
	/*
	 * A key too long to hold whole is held as its digest, which another key the result still holds may
	 * share: it stays, so that a change to that key still reaches the query, and is counted (learn_key).
	 */
	len = strlen(key);
	if (len >= KYBER_KEY_SIZE)
	{
		key_digest(key, len, digest);
		if (!pack_key(digest, KEY_DIGEST_LEN, &k))
			return false;
		foreach(lc, e->sub->rels)
		{
			DRel	   *rel = lfirst(lc);

			if (rel->driving && !rel->coarse && rel->keyed && keyset_has(&rel->keys, &k))
				rel->nstale++;
		}
		return false;
	}
	/* A key no read set can hold is in none. */
	if (!pack_key(key, len, &k))
		return false;
	/* Drop from every driving DRel (the initial one and any extended by secondary probes). */
	foreach(lc, e->sub->rels)
	{
		DRel	   *rel = lfirst(lc);
		Watcher    *w = rel->watcher;

		if (!rel->driving || rel->coarse || !rel->keyed || !keyset_has(&rel->keys, &k))
			continue;
		/* The index first: a key the dictionary still routes after an error is one the read set still holds. */
		if (w != NULL && w->widx != 0 && w->br->dict != NULL)
		{
			dict_unpost(w->br->dict, w->widx, &k);
			settle_dictionary(st, w->br);
		}
		keyset_remove(&rel->keys, &k, e->sub->cxt);
		dropped = true;
	}
	return dropped;
}

/*
 * Whether reading a value of this type runs nothing but C its type's creator had to be a superuser to
 * write. A domain's check can call any function, which here would run as this process's role: a
 * superuser's, in the worker. A domain at the top is read as its base type; one inside an array, a
 * range or a composite cannot be stepped around.
 */
static bool
receives_without_code(Oid type, int depth)
{
	char		kind;
	Oid			inner;

	if (depth > 8)
		return false;
	check_stack_depth();
	kind = get_typtype(type);
	if (kind == TYPTYPE_DOMAIN || kind == TYPTYPE_PSEUDO)
		return false;
	if (kind == TYPTYPE_COMPOSITE)
	{
		TupleDesc	desc = lookup_rowtype_tupdesc(type, -1);
		bool		ok = true;
		int			i;

		for (i = 0; i < desc->natts && ok; i++)
			if (!TupleDescAttr(desc, i)->attisdropped)
				ok = receives_without_code(TupleDescAttr(desc, i)->atttypid, depth + 1);
		ReleaseTupleDesc(desc);
		return ok;
	}
	if (kind == TYPTYPE_MULTIRANGE)
		return receives_without_code(get_multirange_range(type), depth + 1);
	if (kind == TYPTYPE_RANGE)
		return receives_without_code(get_range_subtype(type), depth + 1);
	inner = get_element_type(type);
	return OidIsValid(inner) ? receives_without_code(inner, depth + 1) : true;
}

/*
 * Whether a term's function can be called on the column and the value. A read set names its function
 * by number, and a wrong one would read the column's value as something else, or do anything: so it
 * must take the two types and return a boolean, and be written in C, by a superuser. The worker's
 * own capture names only those, and the subscriber's run had the right to call it; this holds a
 * read set to that whatever wrote it. And it must be immutable. It is called here in the worker's
 * session, under the server's settings and not the query's, and a stable function may read one: a
 * timestamptz compared with a date or a timestamp reads TimeZone, so under the query's time zone
 * the scan took a row this session's comparison leaves out. Nor may it run as another role or under
 * settings of its own, which an error would leave in force until the replayed transaction ends. A
 * function that is not all of that is no loss: the term then counts as a match.
 */
static bool
callable_term(DTerm *t, Oid value_type)
{
	HeapTuple	tp = SearchSysCache1(PROCOID, ObjectIdGetDatum(t->fn));
	bool		ok;

	if (!HeapTupleIsValid(tp))
		return false;
	{
		Form_pg_proc p = (Form_pg_proc) GETSTRUCT(tp);

		ok = p->prorettype == BOOLOID && p->pronargs == 2 && !p->proretset && p->prokind == PROKIND_FUNCTION &&
			(p->prolang == INTERNALlanguageId || p->prolang == ClanguageId) &&
			p->provolatile == PROVOLATILE_IMMUTABLE && !p->prosecdef &&
			heap_attisnull(tp, Anum_pg_proc_proconfig, NULL) &&
			OidIsValid(value_type) &&
			IsBinaryCoercible(t->coltype, p->proargtypes.values[0]) &&
			IsBinaryCoercible(value_type, p->proargtypes.values[1]);
		t->plain = p->proleakproof;
	}
	ReleaseSysCache(tp);
	return ok;
}

/*
 * A term's value, read at first use, inside a replayed transaction, where the catalog can be read. It is ready only at the end: a catalog read fails if a streamed transaction has rolled back, and Postgres takes that failure for the rollback and goes on, so the next change comes back here.
 */
static void
prepare_term(DTerm *t, MemoryContext cxt)
{
	MemoryContext old = MemoryContextSwitchTo(cxt);
	Oid			recv,
				ioparam,
				type;
	StringInfoData buf;
	size_t		len = strlen(t->hex) / 2;

	if (t->kind == 'n' || t->kind == 'm')
	{
		t->ready = true;
		MemoryContextSwitchTo(old);
		return;
	}
	type = has_receive(t->type) ? getBaseType(t->type) : InvalidOid;
	if (!OidIsValid(type) || !receives_without_code(type, 0) ||
		!callable_term(t, t->kind == 'a' ? get_element_type(type) : type))
	{
		t->unusable = true;
		t->ready = true;
		MemoryContextSwitchTo(old);
		return;
	}
	fmgr_info_cxt(t->fn, &t->finfo, cxt);
	getTypeBinaryInputInfo(type, &recv, &ioparam);
	t->bytes = len;
	initStringInfo(&buf);
	enlargeStringInfo(&buf, len + 1);
	buf.len = hex_decode(t->hex, len * 2, buf.data);
	buf.data[buf.len] = '\0';
	t->value = OidReceiveFunctionCall(recv, &buf, ioparam, -1);
	if (t->kind == 'a')
	{
		Oid			elem = get_element_type(type);
		int16		elen;
		bool		byval;
		char		align;

		get_typlenbyvalalign(elem, &elen, &byval, &align);
		deconstruct_array(DatumGetArrayTypeP(t->value), elem, elen, byval, align, &t->elems, &t->elemnulls, &t->nelems);
	}
	t->ready = true;
	MemoryContextSwitchTo(old);
}

/*
 * The most a term's function is given to work on: its value's bytes times the row's. Past it the
 * function is not called and the term counts as a match. The plugin calls it for every change, with
 * cancels held off and under no timeout, and a function may take time with the product of what it is
 * given: one jsonb array of 40,000 numbers held against another kept the worker in one call for 10
 * seconds, and every live query of the database with it, and jsonb's containment takes no cancel. At
 * this limit, two arrays of 1,000 numbers, that call takes about 6 ms. The change goes to a run
 * (term_presumed), which makes the comparison for the rows its index finds.
 */
#define TERM_WORK (UINT64CONST(16) * 1024 * 1024)

/* What a row's value holds, uncompressed. */
static Size
value_bytes(Datum v, Form_pg_attribute att)
{
	if (att->attlen == -1)
		return toast_raw_datum_size(v);
	if (att->attlen == -2)
		return strlen(DatumGetCString(v)) + 1;
	return att->attlen;
}

/*
 * The longest one row's terms may take for one read set, in milliseconds, when a function among them
 * is no plain comparison. TERM_WORK does not bound every function: a jsonpath of ten `.**` steps asks
 * a row of 100 nested arrays, 201 bytes, for about 10^13 items, where an index on the column looks the
 * row up by a value it does not hold and no run meets it. Past this the call is cancelled where its
 * function checks for interrupts, as a jsonpath's does, and the term counts as a match (in_some_range).
 * A function that never checks is held by TERM_WORK alone.
 */
#define TERM_MS 100

/*
 * Set where a row counts as a match because the plugin would not ask its term, for the term's size (TERM_WORK) or its time (TERM_MS). Such a change goes to a run and never to the delta path (check), whose probe would ask the executor about that very row by its key, and so call the same function on it under no index's protection: the nested row that took the plugin 100 ms took a probe the whole of kyber.rerun_timeout. A run asks the statement's own plan, whose index gives the function only the rows it finds.
 */
static bool term_presumed = false;

static TimeoutId term_timeout = MAX_TIMEOUTS;	/* registered at its first use */
static bool term_armed = false;
static volatile sig_atomic_t term_overran = false;

static void
term_overrun(void)
{
	term_overran = true;
	InterruptPending = true;
	QueryCancelPending = true;
	SetLatch(MyLatch);
}

/*
 * Starts the limit, for the rest of this read set's terms on this row. The worker holds cancels off
 * while it decodes and drops what arrives meanwhile (hold_cancel in worker.c), so one that was
 * waiting is dropped here, and cancels are let through until in_some_range holds them off again.
 */
static void
term_arm(void)
{
	if (term_timeout == MAX_TIMEOUTS)
		term_timeout = RegisterTimeout(USER_TIMEOUT, term_overrun);
	term_overran = false;
	if (QueryCancelHoldoffCount > 0)
	{
		QueryCancelPending = false;
		QueryCancelHoldoffCount = 0;
	}
	enable_timeout_after(term_timeout, TERM_MS);
	term_armed = true;
}

/* Stops the limit's timer, and says whether it had gone off. A cancel it sent that no call took is taken back. */
static bool
term_stop(void)
{
	bool		overran;

	disable_timeout(term_timeout, false);
	term_armed = false;
	overran = term_overran;
	term_overran = false;
	if (overran)
		QueryCancelPending = false;
	return overran;
}

static bool
term_true(DTerm *t, Datum *values, bool *nulls, TupleDesc desc, MemoryContext cxt)
{
	Datum		v;
	Form_pg_attribute att;

	if (t->att < 1 || t->att > desc->natts)
		return true;
	att = TupleDescAttr(desc, t->att - 1);
	/* The column's type changed since the capture: its values cannot be compared, so it matches. */
	if (att->attisdropped || att->atttypid != t->coltype)
		return true;
	if (t->kind == 'n')
		return nulls[t->att - 1];
	if (t->kind == 'm')
		return !nulls[t->att - 1];
	if (nulls[t->att - 1])
		return false;
	v = values[t->att - 1];
	/* An unchanged TOASTed value is not in the change: it could be anything. */
	if (att->attlen == -1 && VARATT_IS_EXTERNAL_ONDISK(DatumGetPointer(v)))
		return true;
	if (!t->ready)
		prepare_term(t, cxt);
	if (t->unusable)
	{
		if (t->costly)
			term_presumed = true;
		return true;
	}
	if ((uint64) t->bytes * value_bytes(v, att) > TERM_WORK)
	{
		term_presumed = true;
		return true;
	}
	if (!t->plain && !term_armed)
		term_arm();
	if (t->kind == 'a')
	{
		int			i;

		for (i = 0; i < t->nelems; i++)
			if (!t->elemnulls[i] && DatumGetBool(FunctionCall2Coll(&t->finfo, t->coll, v, t->elems[i])))
				return true;
		return false;
	}
	return DatumGetBool(FunctionCall2Coll(&t->finfo, t->coll, v, t->value));
}

/*
 * Whether an error raised under a term is the term's own: its value no longer reads as its type, or its function refuses what it is given. The rest are passed on. A rolled-back streamed transaction's failed catalog read is how the reorder buffer learns of the rollback. A cancel or a shutdown is for the worker. And a server out of memory or disk, or with a damaged page, is no term's doing, and its failed read may hold a buffer's lock or its I/O, which only the transaction's end gives back.
 */
bool
kyber_term_fault(int code)
{
	switch (ERRCODE_TO_CATEGORY(code))
	{
		case ERRCODE_TRANSACTION_ROLLBACK:
		case ERRCODE_OPERATOR_INTERVENTION:
		case ERRCODE_INSUFFICIENT_RESOURCES:
		case ERRCODE_SYSTEM_ERROR:
			return false;
	}
	return code != ERRCODE_DATA_CORRUPTED && code != ERRCODE_INDEX_CORRUPTED;
}

/*
 * Whether the row satisfies every term of one of the relation's ranges.
 *
 * A term can raise. Its value is read by its type's receive function, as the type is now: a composite given a column since the capture no longer reads (`wrong number of columns`), nor does an enum's label renamed since. And its function is called on a row no scan gave it: a LIKE whose pattern ends in an escape raises only once it is given a row, and a trigram index that finds no candidate never gives it one, so the run that wrote the term did not fail. Raised out of the plugin, either ends the worker, and with it every live query of the database; and the worker that takes its place decodes the same change. So the error stops here, and the term counts as a match from then on, as one the plugin cannot read does: the query is rerun, and the run says what the scan would.
 *
 * Catching an error with no subtransaction to roll back leaves behind whatever the failed call held. What that can be is narrow: the function is in C, immutable, and runs as the worker under no settings of its own (callable_term), so it holds no more than a catalog read's pins and locks, which the replayed transaction gives back when it ends, as it always does, by aborting. An error zeroes both holdoff counts on its way out; the worker holds cancels off while it decodes, so they are put back.
 *
 * A term can also take too long (TERM_MS). The limit's cancel is raised where the function checks for interrupts, which is a place it may be left from, and it stops here as the term's own error does: the term counts as a match from then on.
 */
static bool
in_some_range(DRel *rel, Datum *values, bool *nulls, TupleDesc desc, MemoryContext cxt)
{
	MemoryContext old = CurrentMemoryContext;
	uint32		interrupts = InterruptHoldoffCount;
	uint32		cancels = QueryCancelHoldoffCount;
	DTerm	   *volatile at = NULL;
	volatile bool found = false;

	PG_TRY();
	{
		ListCell   *lc;

		foreach(lc, rel->ranges)
		{
			DRange	   *range = lfirst(lc);
			int			i;
			bool		all = true;

			for (i = 0; i < range->nterms && all; i++)
			{
				at = &range->terms[i];
				all = term_true(at, values, nulls, desc, cxt);
			}
			if (all)
			{
				found = true;
				break;
			}
		}
	}
	PG_CATCH();
	{
		int			code = geterrcode();
		bool		armed = term_armed;
		bool		overran = armed && term_stop();
		/* A cancel taken while the limit let cancels through: the limit's own, or one the worker would have dropped had it held them off. */
		bool		cancelled = armed && code == ERRCODE_QUERY_CANCELED && (overran || cancels > 0);

		MemoryContextSwitchTo(old);
		if (at == NULL || !(cancelled || kyber_term_fault(code)))
			PG_RE_THROW();
		FlushErrorState();
		InterruptHoldoffCount = interrupts;
		QueryCancelHoldoffCount = cancels;
		/* A cancel from elsewhere says nothing of the term: this row alone counts as a match. */
		if (!cancelled || overran)
		{
			at->unusable = true;
			at->ready = true;
		}
		if (overran)
		{
			at->costly = true;
			term_presumed = true;
		}
		found = true;
	}
	PG_END_TRY();
	if (term_armed)
	{
		(void) term_stop();
		if (cancels > 0)
			QueryCancelPending = false;
		QueryCancelHoldoffCount = cancels;
	}
	return found;
}

/*
 * What one change says, worked out once for every read set it is checked against: its rows,
 * deformed when first needed, and its row key for one set of key columns, with the key's hash.
 */
typedef struct ChangeView
{
	Relation	relation;
	TupleDesc	desc;
	HeapTuple	newt;
	HeapTuple	oldt;
	bool		insert;
	Datum	   *newv;
	bool	   *newn;
	Datum	   *oldv;
	bool	   *oldn;
	/* the key in st->key, for these columns and types; or `unusable`: it cannot be compared */
	bool		key_done;
	int			nkeyatts;
	AttrNumber	keyatts[INDEX_MAX_KEYS];
	Oid			keytypes[INDEX_MAX_KEYS];
	bool		unusable;
	KyberChange *change;		/* what the worker's delta path holds of it, made once */
	bool		whole_old;		/* its old row is whole whatever the table's replica identity: a tracked table's (track.c) */
	bool		identity_full;	/* the table's replica identity is FULL */
} ChangeView;

/* A row of the change, deformed once. */
static void
view_row(ChangeView *v, bool old, Datum **values, bool **nulls)
{
	Datum	  **vp = old ? &v->oldv : &v->newv;
	bool	  **np = old ? &v->oldn : &v->newn;

	if (*vp == NULL)
	{
		*vp = palloc(sizeof(Datum) * v->desc->natts);
		*np = palloc(sizeof(bool) * v->desc->natts);
		heap_deform_tuple(old ? v->oldt : v->newt, v->desc, *vp, *np);
	}
	*values = *vp;
	*nulls = *np;
}

/* The change's row key on these columns, as keyed read sets keep them, into `out`, its digest where it is long (key_fit): false when it cannot be compared. */
static bool
compute_key(State *st, ChangeView *v, StringInfo out, bool new_row, int n, const AttrNumber *atts, const Oid *types, Oid *send, bool *send_ready)
{
	TupleDesc	desc = v->desc;
	Datum	   *values;
	bool	   *nulls;
	int			i;

	for (i = 0; i < n; i++)
	{
		Form_pg_attribute a;

		if (atts[i] < 1 || atts[i] > desc->natts)
			return false;
		a = TupleDescAttr(desc, atts[i] - 1);
		/* A key column whose type changed: the keys cannot be compared, so it matches. */
		if (a->attisdropped || a->atttypid != types[i])
			return false;
	}
	if (!*send_ready)
	{
		for (i = 0; i < n; i++)
		{
			bool		varlena;

			if (!has_receive(types[i]))
				return false;
			getTypeBinaryOutputInfo(types[i], &send[i], &varlena);
		}
		*send_ready = true;
	}
	view_row(v, !new_row && v->oldt != NULL, &values, &nulls);
	resetStringInfo(out);
	for (i = 0; i < n; i++)
	{
		AttrNumber	att = atts[i];
		Datum		d;
		bytea	   *b;
		char	   *hex;
		size_t		len;

		if (nulls[att - 1])
			return false;
		d = values[att - 1];
		if (TupleDescAttr(desc, att - 1)->attlen == -1 && VARATT_IS_EXTERNAL_ONDISK(DatumGetPointer(d)))
			return false;
		b = OidSendFunctionCall(send[i], d);
		len = VARSIZE(b) - VARHDRSZ;
		hex = palloc(len * 2 + 1);
		hex[hex_encode(VARDATA(b), len, hex)] = '\0';
		kyber_append_key_part(out, hex);
	}
	key_fit(out);
	return true;
}

/* The change's row key on these columns, made once per change, in st->key and packed in st->change_key: false when it cannot be compared. */
static bool
view_key(State *st, ChangeView *v, int n, const AttrNumber *atts, const Oid *types, Oid *send, bool *send_ready)
{
	if (!v->key_done || v->nkeyatts != n ||
		memcmp(v->keyatts, atts, sizeof(AttrNumber) * n) != 0 ||
		memcmp(v->keytypes, types, sizeof(Oid) * n) != 0)
	{
		v->key_done = true;
		v->nkeyatts = n;
		memcpy(v->keyatts, atts, sizeof(AttrNumber) * n);
		memcpy(v->keytypes, types, sizeof(Oid) * n);
		v->unusable = !compute_key(st, v, st->key, false, n, atts, types, send, send_ready) ||
			!pack_key(st->key->data, st->key->len, &st->change_key);
	}
	return !v->unusable;
}

/* Whether the change's row key is one a keyed read set's scans returned. */
static bool
key_known(State *st, ChangeView *v, DRel *rel)
{
	if (!view_key(st, v, rel->nkeyatts, rel->keyatts, rel->keytypes, rel->keysend, &rel->keysend_ready))
		return true;
	return keyset_has(&rel->keys, &st->change_key);
}

static bool
reaches(State *st, DRel *rel, ChangeView *v)
{
	Datum	   *values;
	bool	   *nulls;
	MemoryContext cxt = GetMemoryChunkContext(rel);

	if (rel->coarse)
		return true;
	if (v->newt == NULL && v->oldt == NULL)
		return true;
	if (v->newt)
	{
		view_row(v, false, &values, &nulls);
		if (in_some_range(rel, values, nulls, v->desc, cxt))
			return true;
	}
	if (v->oldt && rel->mode == 'F')
	{
		view_row(v, true, &values, &nulls);
		if (in_some_range(rel, values, nulls, v->desc, cxt))
			return true;
	}
	if (rel->mode == 'K' && key_known(st, v, rel))
		return true;
	/* Old rows that were whole when captured are keys-only since: nothing says where the row was. */
	if (rel->mode == 'F' && !v->whole_old && !v->identity_full && !v->insert)
		return true;
	return false;
}

/* The transaction being replayed wrote this relation. */
static void
note_written(State *st, Oid relid)
{
	int			i;

	if (st->nrels < 0)
		return;
	for (i = 0; i < st->nrels; i++)
		if (st->rels[i] == relid)
			return;
	if (st->nrels == RECENT_RELS)
		st->nrels = -1;
	else
		st->rels[st->nrels++] = relid;
}

/* Every query, for a transaction whose changes the plugin cannot have been shown truly. */
static void
reach_everything(State *st)
{
	HASH_SEQ_STATUS seq;
	SubEntry   *e;

	st->nrels = -1;
	hash_seq_init(&seq, st->subs);
	while ((e = hash_seq_search(&seq)) != NULL)
		hit(st, e->sub);
}

/*
 * The queries whose runs called a function with a body of its own, for a transaction that changed a table's row type: the body can hold the type in a variable, where no plan shows it and no read set names the table. Whoever registers next hears of it too, as of a transaction that wrote every table.
 */
static void
reach_bodies(State *st)
{
	dlist_iter	iter;

	st->nrels = -1;
	dlist_foreach(iter, &st->bodies)
		hit(st, dlist_container(DSub, bodies_node, iter.cur));
	/* One that watches everything is malformed, or past a limit: what its run called is not known. */
	dlist_foreach(iter, &st->all)
		hit(st, dlist_container(DSub, all_node, iter.cur));
}

static int
compare_oids(const void *a, const void *b)
{
	Oid			x = *(const Oid *) a;
	Oid			y = *(const Oid *) b;

	return x < y ? -1 : x > y;
}

/* The TOAST tables of the catalogs ANALYZE writes, whose OIDs are fixed and have no name in the headers. */
#define PG_STATISTIC_TOAST 2840
#define PG_STATISTIC_EXT_DATA_TOAST 3430

/*
 * Whether every catalog row this transaction wrote is a statistics row, or it wrote none. ANALYZE's transaction is one: pg_statistic, and relpages and reltuples written in place into pg_class, which logs no version of the row but logs the relation's message all the same, for decoding's caches. No result reads a statistic, since a live query is refused the catalogs and the functions that would show one: it changes what a plan costs, and a run's read set speaks for that run whichever plan ran. All DDL writes some other catalog's row, and logs that row's command ids here, under the top-level transaction whichever subtransaction wrote it.
 */
/* The catalog a row this transaction wrote is in, by the file the row's command ids were logged for; invalid when no catalog has that file now. */
static Oid
written_catalog(ReorderBufferChange *change)
{
#if PG_VERSION_NUM >= 160000
	return RelidByRelfilenumber(change->data.tuplecid.locator.spcOid, change->data.tuplecid.locator.relNumber);
#else
	return RelidByRelfilenode(change->data.tuplecid.node.spcNode, change->data.tuplecid.node.relNode);
#endif
}

static bool
wrote_only_statistics(ReorderBufferTXN *txn)
{
	dlist_iter	iter;

	dlist_foreach(iter, &txn->tuplecids)
	{
		Oid			relid = written_catalog(dlist_container(ReorderBufferChange, node, iter.cur));

		if (relid != StatisticRelationId && relid != StatisticExtDataRelationId && relid != PG_STATISTIC_TOAST && relid != PG_STATISTIC_EXT_DATA_TOAST)
			return false;
	}
	return true;
}

/* Whether two versions of a catalog's row agree on every column but those in `skip`. */
static bool
same_row_but(Relation catalog, HeapTuple a, HeapTuple b, const AttrNumber *skip, int nskip)
{
	TupleDesc	desc = RelationGetDescr(catalog);
	AttrNumber	att;

	for (att = 1; att <= desc->natts; att++)
	{
		Form_pg_attribute fa = TupleDescAttr(desc, att - 1);
		bool		null_a;
		bool		null_b;
		Datum		da;
		Datum		db;
		int			k;

		for (k = 0; k < nskip && skip[k] != att; k++)
			;
		if (k < nskip || fa->attisdropped)
			continue;
		da = heap_getattr(a, att, desc, &null_a);
		db = heap_getattr(b, att, desc, &null_b);
		/* A value moved out of line compares as different, which costs a rerun and hides nothing. */
		if (null_a != null_b || (!null_a && !datumIsEqual(da, db, fa->attbyval, fa->attlen)))
			return false;
	}
	return true;
}

static bool written_row(Relation catalog, BlockNumber blocks, ReorderBufferChange *change, HeapTuple row, Buffer *buf);

/* A table's user_catalog_table option as its options spell it, or NULL for none: decoding reads such a table's rows as it reads a catalog's. */
static char *
user_catalog_option(Relation catalog, HeapTuple row)
{
	bool		isnull;
	Datum		options = heap_getattr(row, Anum_pg_class_reloptions, RelationGetDescr(catalog), &isnull);
	Datum	   *elems;
	bool	   *nulls;
	int			n;
	int			i;
	char	   *found = NULL;

	if (isnull)
		return NULL;
	/* Out of line: a frame's row is read after its commit, when its TOAST may be gone (kyber_ring_changes_only_storage). An option no one can read compares as different. */
	if (VARATT_IS_EXTERNAL(DatumGetPointer(options)))
		return pstrdup("?");
	deconstruct_array(DatumGetArrayTypeP(options), TEXTOID, -1, false, TYPALIGN_INT, &elems, &nulls, &n);
	for (i = 0; i < n && found == NULL; i++)
		if (!nulls[i])
		{
			char	   *option = TextDatumGetCString(elems[i]);

			if (strncmp(option, "user_catalog_table=", strlen("user_catalog_table=")) == 0)
				found = option;
			else
				pfree(option);
		}
	pfree(elems);
	pfree(nulls);
	return found;
}

/* Whether two versions of a relation's row have the same user_catalog_table option. */
static bool
same_user_catalog(Relation catalog, HeapTuple a, HeapTuple b)
{
	char	   *x = user_catalog_option(catalog, a);
	char	   *y = user_catalog_option(catalog, b);
	bool		same = (x == NULL) == (y == NULL) && (x == NULL || (strcmp(x, y) == 0 && strcmp(x, "?") != 0));

	if (x)
		pfree(x);
	if (y)
		pfree(y);
	return same;
}

/* A relation's or an index's catalog row this transaction wrote: the first version of it read, and how many versions it logged. */
typedef struct WrittenRow
{
	Oid			oid;
	HeapTuple	first;
	int			n;
} WrittenRow;

static WrittenRow *
written_version(List **rows, Oid oid, HeapTuple row)
{
	WrittenRow *w;
	ListCell   *lc;

	foreach(lc, *rows)
	{
		w = lfirst(lc);
		if (w->oid == oid)
		{
			w->n++;
			return w;
		}
	}
	w = palloc(sizeof(WrittenRow));
	w->oid = oid;
	w->first = heap_copytuple(row);
	w->n = 1;
	*rows = lappend(*rows, w);
	return w;
}

static bool
written_index(List *indexes, Oid oid)
{
	ListCell   *lc;

	foreach(lc, indexes)
		if (((WrittenRow *) lfirst(lc))->oid == oid)
			return true;
	return false;
}

/*
 * Whether this transaction's catalog rows change only how tables are stored and planned, which no
 * query's result shows: a table's, a materialized view's or an index's storage parameters (ALTER
 * TABLE … SET (fillfactor = 90)), the planner's counts, an index made, dropped or made valid that is
 * not unique, the statistics and comments on any of them, and what depends on what. Such a commit
 * reaches no query through a relation's invalidation: each plan is made again where the plan cache
 * finds it stale, at its next run or probe. A unique index is more than storage: the replica
 * identity, and the delta path's proofs that an order is total or a window's peers are told apart
 * (delta.c, driving_unchanged), stand on one, so a commit that touches one reaches the table's
 * queries as before. So does a view's option, which says whose rights it reads with, and a table's
 * user_catalog_table, which says how decoding reads its rows. Every version
 * of a changed row is read where the transaction wrote it (written_row), and versions of one row must
 * agree but in those columns. A row of any other catalog, a row no place holds, or a relation's row or
 * columns written alone (a relation made or dropped) that are not an index's this transaction made
 * or dropped says a result may have changed, and the transaction reaches the queries as before. One
 * pass over the transaction answers for every relation it invalidated.
 */
static const AttrNumber class_storage[] = {
	Anum_pg_class_relpages, Anum_pg_class_reltuples, Anum_pg_class_relallvisible,
#if PG_VERSION_NUM >= 180000
	Anum_pg_class_relallfrozen,
#endif
	Anum_pg_class_relhasindex, Anum_pg_class_relfrozenxid, Anum_pg_class_relminmxid, Anum_pg_class_reloptions,
};
static const AttrNumber index_state[] = {
	Anum_pg_index_indisvalid, Anum_pg_index_indisready, Anum_pg_index_indislive, Anum_pg_index_indcheckxmin, Anum_pg_index_indisclustered,
};

/* The catalogs whose rows say nothing a result shows: what depends on what, comments, statistics. */
static bool
says_nothing(Oid catalog)
{
	return catalog == DependRelationId || catalog == SharedDependRelationId || catalog == DescriptionRelationId ||
		catalog == StatisticRelationId || catalog == StatisticExtRelationId || catalog == StatisticExtDataRelationId ||
		catalog == PG_STATISTIC_TOAST || catalog == PG_STATISTIC_EXT_DATA_TOAST;
}

static bool
changes_only_storage(ReorderBufferTXN *txn)
{
	static const Oid ids[3] = {RelationRelationId, AttributeRelationId, IndexRelationId};
	Relation	catalogs[3] = {NULL, NULL, NULL};
	BlockNumber blocks[3];
	List	   *classes = NIL;
	List	   *indexes = NIL;
	List	   *attributes = NIL;	/* the relations whose columns it wrote */
	bool		storage = true;
	dlist_iter	iter;
	ListCell   *lc;
	int			i;

	dlist_foreach(iter, &txn->tuplecids)
	{
		ReorderBufferChange *change = dlist_container(ReorderBufferChange, node, iter.cur);
		Oid			catalog = written_catalog(change);
		HeapTupleData row;
		Buffer		buf;

		if (says_nothing(catalog))
			continue;
		for (i = 0; i < lengthof(ids) && ids[i] != catalog; i++)
			;
		if (i == lengthof(ids))
		{
			storage = false;
			break;
		}
		if (catalogs[i] == NULL)
		{
			catalogs[i] = table_open(catalog, AccessShareLock);
			blocks[i] = RelationGetNumberOfBlocks(catalogs[i]);
		}
		if (!written_row(catalogs[i], blocks[i], change, &row, &buf))
		{
			storage = false;
			break;
		}
		if (catalog == RelationRelationId)
		{
			Form_pg_class c = (Form_pg_class) GETSTRUCT(&row);
			WrittenRow *w = written_version(&classes, c->oid, &row);

			if (c->relkind != RELKIND_RELATION && c->relkind != RELKIND_PARTITIONED_TABLE && c->relkind != RELKIND_MATVIEW &&
				c->relkind != RELKIND_TOASTVALUE && c->relkind != RELKIND_INDEX && c->relkind != RELKIND_PARTITIONED_INDEX)
				storage = false;
			else if (w->n > 1 && (!same_row_but(catalogs[i], w->first, &row, class_storage, lengthof(class_storage)) || !same_user_catalog(catalogs[i], w->first, &row)))
				storage = false;
		}
		else if (catalog == AttributeRelationId)
			attributes = list_append_unique_oid(attributes, ((Form_pg_attribute) GETSTRUCT(&row))->attrelid);
		else
		{
			Form_pg_index ix = (Form_pg_index) GETSTRUCT(&row);

			if (ix->indisunique || ix->indisprimary || ix->indisreplident)
				storage = false;
			else
			{
				WrittenRow *w = written_version(&indexes, ix->indexrelid, &row);

				if (w->n > 1 && !same_row_but(catalogs[i], w->first, &row, index_state, lengthof(index_state)))
					storage = false;
			}
		}
		ReleaseBuffer(buf);
		if (!storage)
			break;
	}
	foreach(lc, classes)
		if (((WrittenRow *) lfirst(lc))->n == 1 && !written_index(indexes, ((WrittenRow *) lfirst(lc))->oid))
			storage = false;
	foreach(lc, attributes)
		if (!written_index(indexes, lfirst_oid(lc)))
			storage = false;
	for (i = 0; i < lengthof(ids); i++)
		if (catalogs[i] != NULL)
			table_close(catalogs[i], AccessShareLock);
	foreach(lc, classes)
		heap_freetuple(((WrittenRow *) lfirst(lc))->first);
	foreach(lc, indexes)
		heap_freetuple(((WrittenRow *) lfirst(lc))->first);
	list_free_deep(classes);
	list_free_deep(indexes);
	list_free(attributes);
	return storage;
}

/*
 * A catalog row this transaction wrote, read where it is, whichever version of the catalog a snapshot would show: the row it made, or the row it changed or deleted. False when the place holds no row any more, which only a row a rolled-back subtransaction made can come to: the slot keeps every row a snapshot of this replay could show, and each row the transaction's commit made, changed or deleted is one of them. A place such a row left can hold another transaction's row by now, which is then read for it.
 */
static bool
written_row(Relation catalog, BlockNumber blocks, ReorderBufferChange *change, HeapTuple row, Buffer *buf)
{
	/* A vacuum can have cut the file short of a page that held only such rows, and reading past its end is an error, which here would end the stream. */
	if (ItemPointerGetBlockNumber(&change->data.tuplecid.tid) >= blocks)
		return false;
	row->t_self = change->data.tuplecid.tid;
#if PG_VERSION_NUM >= 150000
	return heap_fetch(catalog, SnapshotAny, row, buf, false);
#else
	return heap_fetch(catalog, SnapshotAny, row, buf);
#endif
}

/*
 * What the catalog rows this transaction wrote after `after` in the WAL change of what a value of a type holds, what the type checks or what it is called, for a type that was there before the transaction: an attribute of a composite type added, dropped, retyped or renamed; a domain's constraint, default or nullability; any such type renamed, moved to another schema or dropped. A query whose values hold the type hears of it by its read set. A function's body can hold it too, in a variable or an expression of its own, where no plan shows it, so such a transaction reaches every query (reach_everything).
 *
 * The rows say so themselves: each is read where the transaction wrote it, so a type made and dropped in one transaction is seen as what it was, and no hash stands for one. "There before" is asked of the catalog as the caller's snapshot shows it, which is from before the rows. The transaction's first snapshot shows nothing of its own. The one a block of a stream starts with shows what the transaction's earlier commands made, so each block notes in `open` the types and relations it found missing, which the transaction went on to make, and a later block passes over them. A type the transaction made itself is in nobody's result yet.
 *
 * A table's row type is a lesser change (ROW_TYPE_CHANGE): a table's DDL reaches the queries that depend on the table, and a function in SQL shows the type to its plans, so only a body no plan shows can hold it unseen, and the transaction reaches the queries whose runs called such a function (reach_bodies). It is a column's row written, or the row type's own, for a table, a view or a foreign table that was there before and is no session's temporary one; the table's own row alone (an index made, a TRUNCATE, a storage parameter) changes no row type. Nor is an array type among them, which Postgres makes, renames and drops with its element type. A row in a catalog whose file no catalog has now (pg_type itself rewritten since) counts as a type's, and so does another transaction's row read for one a rolled-back subtransaction made: either costs a rerun, and neither hides a change.
 */
static bool
made_before(const Oid *made, int n, Oid oid)
{
	int			i;

	for (i = 0; i < n; i++)
		if (made[i] == oid)
			return true;
	return false;
}

static void
note_made(Oid *made, int *n, Oid oid)
{
	if (*n < MADE_TYPES && !made_before(made, *n, oid))
		made[(*n)++] = oid;
}

static TypeChange
changes_a_type(ReorderBufferTXN *txn, XLogRecPtr after, OpenTxn *open)
{
	Relation	catalogs[4] = {NULL, NULL, NULL, NULL};
	BlockNumber blocks[4];		/* each one's length, which cannot shrink while it is open */
	static const Oid ids[4] = {TypeRelationId, AttributeRelationId, RelationRelationId, ConstraintRelationId};
	dlist_iter	iter;
	TypeChange	changed = NO_TYPE_CHANGE;
	int			i;

	dlist_foreach(iter, &txn->tuplecids)
	{
		ReorderBufferChange *change = dlist_container(ReorderBufferChange, node, iter.cur);
		Oid			relid;
		HeapTupleData row;
		Buffer		buf;
		Oid			type = InvalidOid;	/* a type whose own row was written, or that a constraint is on */
		Oid			rel = InvalidOid;	/* a relation whose row, or whose attribute's, was written */
		bool		composite = true;	/* whether that relation's row says it is a composite type's */
		bool		shape = true;	/* whether the row is of the relation's row type: an attribute's, or the type's own */

		/* By its place in the WAL, not its place in the list: a subtransaction's rollback takes its rows out of the list. */
		if (change->lsn <= after)
			continue;
		relid = written_catalog(change);
		if (!OidIsValid(relid))
		{
			changed = TYPE_CHANGE;
			break;
		}
		for (i = 0; i < lengthof(ids) && ids[i] != relid; i++)
			;
		if (i == lengthof(ids))
			continue;
		if (catalogs[i] == NULL)
		{
			catalogs[i] = table_open(relid, AccessShareLock);
			blocks[i] = RelationGetNumberOfBlocks(catalogs[i]);
		}
		if (!written_row(catalogs[i], blocks[i], change, &row, &buf))
			continue;
		if (relid == TypeRelationId)
		{
			Form_pg_type t = (Form_pg_type) GETSTRUCT(&row);

			/* An array type goes as its element type does, and is known by its own row: its element's may be one this transaction is still making, which a lookup here has already found missing. */
			if (t->typtype == TYPTYPE_COMPOSITE)
				rel = t->typrelid;
			else if (!IsTrueArrayType(t))
				type = t->oid;
		}
		else if (relid == AttributeRelationId)
			rel = ((Form_pg_attribute) GETSTRUCT(&row))->attrelid;
		else if (relid == RelationRelationId)
		{
			rel = ((Form_pg_class) GETSTRUCT(&row))->oid;
			composite = ((Form_pg_class) GETSTRUCT(&row))->relkind == RELKIND_COMPOSITE_TYPE;
			shape = false;
		}
		else
			type = ((Form_pg_constraint) GETSTRUCT(&row))->contypid;
		ReleaseBuffer(buf);
		/* A relation there before: one this transaction made has no kind when its first row is read. A composite type's is a type's change, and a table's row type the lesser one. */
		if (OidIsValid(rel))
		{
			HeapTuple	tp = SearchSysCache1(RELOID, ObjectIdGetDatum(rel));
			char		kind = '\0';
			char		persistence = '\0';

			if (HeapTupleIsValid(tp))
			{
				kind = ((Form_pg_class) GETSTRUCT(tp))->relkind;
				persistence = ((Form_pg_class) GETSTRUCT(tp))->relpersistence;
				ReleaseSysCache(tp);
			}
			if (kind == '\0')
			{
				if (open != NULL)
					note_made(open->made_rels, &open->nmade_rels, rel);
			}
			else if (open != NULL && made_before(open->made_rels, open->nmade_rels, rel))
				;
			else if (kind == RELKIND_COMPOSITE_TYPE)
			{
				if (composite)
					changed = TYPE_CHANGE;
			}
			else if (shape && changed == NO_TYPE_CHANGE &&
					 (kind == RELKIND_RELATION || kind == RELKIND_PARTITIONED_TABLE || kind == RELKIND_VIEW || kind == RELKIND_MATVIEW || kind == RELKIND_FOREIGN_TABLE) &&
					 persistence != RELPERSISTENCE_TEMP)
				changed = ROW_TYPE_CHANGE;
		}
		/* Any other type there before. */
		if (OidIsValid(type))
		{
			if (!SearchSysCacheExists1(TYPEOID, ObjectIdGetDatum(type)))
			{
				if (open != NULL)
					note_made(open->made_types, &open->nmade_types, type);
			}
			else if (!(open != NULL && made_before(open->made_types, open->nmade_types, type)))
				changed = TYPE_CHANGE;
		}
		if (changed == TYPE_CHANGE)
			break;
	}
	for (i = 0; i < lengthof(catalogs); i++)
		if (catalogs[i] != NULL)
			table_close(catalogs[i], AccessShareLock);
	return changed;
}

/*
 * changes_only_storage and changes_a_type of a frame of the commit ring, which carries the catalog rows its transaction
 * wrote, each version whole, where decoding reads them by the command ids the WAL logged. The frame is read after its
 * commit is visible, so "there before" is asked of the frame itself: a relation or a type the transaction made is one
 * the frame holds the insert of the pg_class or pg_type row of, and the kind of one there before is in the first version
 * of its row the frame holds, or the catalog now when the frame holds none, since no DDL changes a relation's kind. One
 * gone from both, which a later transaction dropped, counts as a type's change: a rerun, which hides nothing. A catalog
 * the frame names with no row is another catalog's row to changes_only_storage, and one of these four to changes_a_type,
 * a type's change: it was too large for the frame, which then says so too.
 */
bool
kyber_ring_changes_only_storage(const KyberCatalogRow *rows, int n)
{
	static const Oid ids[3] = {RelationRelationId, AttributeRelationId, IndexRelationId};
	Relation	catalogs[3] = {NULL, NULL, NULL};
	List	   *classes = NIL;
	List	   *indexes = NIL;
	List	   *attributes = NIL;
	bool		storage = true;
	ListCell   *lc;
	int			i;
	int			r;

	for (r = 0; r < n && storage; r++)
	{
		Oid			catalog = rows[r].catalog;
		HeapTuple	row = (HeapTuple) &rows[r].row;

		if (says_nothing(catalog))
			continue;
		for (i = 0; i < lengthof(ids) && ids[i] != catalog; i++)
			;
		if (i == lengthof(ids) || row->t_data == NULL)
		{
			storage = false;
			break;
		}
		if (catalogs[i] == NULL)
			catalogs[i] = table_open(catalog, AccessShareLock);
		if (catalog == RelationRelationId)
		{
			Form_pg_class c = (Form_pg_class) GETSTRUCT(row);
			WrittenRow *w = written_version(&classes, c->oid, row);

			if (c->relkind != RELKIND_RELATION && c->relkind != RELKIND_PARTITIONED_TABLE && c->relkind != RELKIND_MATVIEW &&
				c->relkind != RELKIND_TOASTVALUE && c->relkind != RELKIND_INDEX && c->relkind != RELKIND_PARTITIONED_INDEX)
				storage = false;
			else if (w->n > 1 && (!same_row_but(catalogs[i], w->first, row, class_storage, lengthof(class_storage)) || !same_user_catalog(catalogs[i], w->first, row)))
				storage = false;
		}
		else if (catalog == AttributeRelationId)
			attributes = list_append_unique_oid(attributes, ((Form_pg_attribute) GETSTRUCT(row))->attrelid);
		else
		{
			Form_pg_index ix = (Form_pg_index) GETSTRUCT(row);

			if (ix->indisunique || ix->indisprimary || ix->indisreplident)
				storage = false;
			else
			{
				WrittenRow *w = written_version(&indexes, ix->indexrelid, row);

				if (w->n > 1 && !same_row_but(catalogs[i], w->first, row, index_state, lengthof(index_state)))
					storage = false;
			}
		}
	}
	foreach(lc, classes)
		if (((WrittenRow *) lfirst(lc))->n == 1 && !written_index(indexes, ((WrittenRow *) lfirst(lc))->oid))
			storage = false;
	foreach(lc, attributes)
		if (!written_index(indexes, lfirst_oid(lc)))
			storage = false;
	for (i = 0; i < lengthof(ids); i++)
		if (catalogs[i] != NULL)
			table_close(catalogs[i], AccessShareLock);
	foreach(lc, classes)
		heap_freetuple(((WrittenRow *) lfirst(lc))->first);
	foreach(lc, indexes)
		heap_freetuple(((WrittenRow *) lfirst(lc))->first);
	list_free_deep(classes);
	list_free_deep(indexes);
	list_free(attributes);
	return storage;
}

/* A relation's kind and persistence before the frame's transaction, from the first version of its row the frame holds, or the catalog now. False when neither has it. */
static bool
ring_relation_before(const KyberCatalogRow *rows, int n, Oid rel, char *kind, char *persistence)
{
	HeapTuple	tp;
	int			r;

	for (r = 0; r < n; r++)
		if (rows[r].catalog == RelationRelationId && rows[r].row.t_data != NULL &&
			((Form_pg_class) GETSTRUCT(&rows[r].row))->oid == rel)
		{
			*kind = ((Form_pg_class) GETSTRUCT(&rows[r].row))->relkind;
			*persistence = ((Form_pg_class) GETSTRUCT(&rows[r].row))->relpersistence;
			return true;
		}
	tp = SearchSysCache1(RELOID, ObjectIdGetDatum(rel));
	if (!HeapTupleIsValid(tp))
		return false;
	*kind = ((Form_pg_class) GETSTRUCT(tp))->relkind;
	*persistence = ((Form_pg_class) GETSTRUCT(tp))->relpersistence;
	ReleaseSysCache(tp);
	return true;
}

int
kyber_ring_changes_a_type(const KyberCatalogRow *rows, int n)
{
	Oid		   *made_rels = palloc(sizeof(Oid) * Max(n, 1));
	Oid		   *made_types = palloc(sizeof(Oid) * Max(n, 1));
	int			nmade_rels = 0;
	int			nmade_types = 0;
	TypeChange	changed = NO_TYPE_CHANGE;
	int			r;

	for (r = 0; r < n; r++)
		if (rows[r].made && rows[r].row.t_data != NULL)
		{
			if (rows[r].catalog == RelationRelationId)
				made_rels[nmade_rels++] = ((Form_pg_class) GETSTRUCT(&rows[r].row))->oid;
			else if (rows[r].catalog == TypeRelationId)
				made_types[nmade_types++] = ((Form_pg_type) GETSTRUCT(&rows[r].row))->oid;
		}
	for (r = 0; r < n && changed != TYPE_CHANGE; r++)
	{
		Oid			catalog = rows[r].catalog;
		HeapTuple	row = (HeapTuple) &rows[r].row;
		Oid			type = InvalidOid;
		Oid			rel = InvalidOid;
		bool		composite = true;
		bool		shape = true;

		if (catalog != TypeRelationId && catalog != AttributeRelationId && catalog != RelationRelationId && catalog != ConstraintRelationId)
			continue;
		if (row->t_data == NULL)
		{
			changed = TYPE_CHANGE;
			break;
		}
		if (catalog == TypeRelationId)
		{
			Form_pg_type t = (Form_pg_type) GETSTRUCT(row);

			if (t->typtype == TYPTYPE_COMPOSITE)
				rel = t->typrelid;
			else if (!IsTrueArrayType(t))
				type = t->oid;
		}
		else if (catalog == AttributeRelationId)
			rel = ((Form_pg_attribute) GETSTRUCT(row))->attrelid;
		else if (catalog == RelationRelationId)
		{
			rel = ((Form_pg_class) GETSTRUCT(row))->oid;
			composite = ((Form_pg_class) GETSTRUCT(row))->relkind == RELKIND_COMPOSITE_TYPE;
			shape = false;
		}
		else
			type = ((Form_pg_constraint) GETSTRUCT(row))->contypid;
		if (OidIsValid(rel) && !made_before(made_rels, nmade_rels, rel))
		{
			char		kind;
			char		persistence;

			if (!ring_relation_before(rows, n, rel, &kind, &persistence))
				changed = TYPE_CHANGE;
			else if (kind == RELKIND_COMPOSITE_TYPE)
			{
				if (composite)
					changed = TYPE_CHANGE;
			}
			else if (shape && changed == NO_TYPE_CHANGE &&
					 (kind == RELKIND_RELATION || kind == RELKIND_PARTITIONED_TABLE || kind == RELKIND_VIEW || kind == RELKIND_MATVIEW || kind == RELKIND_FOREIGN_TABLE) &&
					 persistence != RELPERSISTENCE_TEMP)
				changed = ROW_TYPE_CHANGE;
		}
		if (OidIsValid(type) && !made_before(made_types, nmade_types, type))
			changed = TYPE_CHANGE;
	}
	pfree(made_rels);
	pfree(made_types);
	return changed == TYPE_CHANGE ? KYBER_TYPE_CHANGE : changed == ROW_TYPE_CHANGE ? KYBER_ROW_TYPE_CHANGE : KYBER_NO_TYPE_CHANGE;
}

/*
 * The subscriptions that depend on a relation this transaction's DDL invalidated are reached, by the messages the transaction logged, from `from` on, all of them in its own record of them. Never by the messages this process executes: decoding runs every transaction's there, at any time, and other sessions' come in through the queue. None of those says anything of this commit.
 */
static void
reach_invalidated(State *st, ReorderBufferTXN *txn, uint32 from, bool whole)
{
	Oid		   *relids;
	int			n = 0;
	int			i;
	uint32		m;
	int			storage = -1;	/* whether it changed only how tables are stored, once a relation asks */

	if (txn->ninvalidations <= from)
		return;
	relids = palloc(sizeof(Oid) * (txn->ninvalidations - from));
	for (m = from; m < txn->ninvalidations; m++)
	{
		SharedInvalidationMessage *msg = &txn->invalidations[m];

		if (msg->id == SHAREDINVALRELCACHE_ID)
			relids[n++] = msg->rc.relId;
	}
	if (n > 1)
		qsort(relids, n, sizeof(Oid), compare_oids);
	for (i = 0; i < n; i++)
	{
		ByRel	   *br;
		dlist_iter	iter;

		if (i > 0 && relids[i] == relids[i - 1])
			continue;
		/* A message for every relation (a publication FOR ALL TABLES). */
		if (!OidIsValid(relids[i]))
		{
			reach_everything(st);
			break;
		}
		/* A whole transaction's rows are all there to read. */
		if (whole)
		{
			if (storage < 0)
				storage = changes_only_storage(txn);
			if (storage)
				continue;
		}
		/* A read set registered while this commit is not visible to its snapshot has to hear of its DDL too. */
		note_written(st, relids[i]);
		br = hash_search(st->byrel, &relids[i], HASH_FIND, NULL);
		if (br == NULL)
			continue;
		dlist_foreach(iter, &br->watchers)
			hit(st, dlist_container(Watcher, node, iter.cur)->sub);
	}
	pfree(relids);
}

static void
kyber_startup(LogicalDecodingContext *ctx, OutputPluginOptions *opt, bool is_init)
{
	State	   *st = palloc0(sizeof(State));
	HASHCTL		ctl;

	st->cxt = AllocSetContextCreate(ctx->context, "kyber registry", ALLOCSET_DEFAULT_SIZES);
	st->change_cxt = AllocSetContextCreate(ctx->context, "kyber change", ALLOCSET_DEFAULT_SIZES);
	st->txn_cxt = AllocSetContextCreate(ctx->context, "kyber transaction", ALLOCSET_SMALL_SIZES);
	st->parse_cxt = AllocSetContextCreate(ctx->context, "kyber read set keys", ALLOCSET_SMALL_SIZES);
	draw_key_seed();
	ctl.keysize = sizeof(int64);
	ctl.entrysize = sizeof(SubEntry);
	ctl.hcxt = st->cxt;
	st->subs = hash_create("kyber subscriptions", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	st->key = makeStringInfo();
	st->new_key = makeStringInfo();
	st->recent = MemoryContextAllocZero(st->cxt, sizeof(Recent) * RECENT);
	st->recent_heads = MemoryContextAllocZero(st->cxt, sizeof(uint16) * RECENT);
	ctl.keysize = sizeof(Oid);
	ctl.entrysize = sizeof(ByRel);
	ctl.hcxt = st->cxt;
	st->byrel = hash_create("kyber watchers", 64, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.keysize = sizeof(ValueKey);
	ctl.entrysize = sizeof(Bucket);
	st->by_value = hash_create("kyber index by value", 1024, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.keysize = sizeof(TransactionId);
	ctl.entrysize = sizeof(OpenTxn);
	st->open = hash_create("kyber streamed transactions", 16, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	ctl.entrysize = sizeof(OpenHits);
	st->open_hits = hash_create("kyber streamed transactions' hits", 16, &ctl, HASH_ELEM | HASH_BLOBS | HASH_CONTEXT);
	dlist_init(&st->all);
	dlist_init(&st->bodies);
	dlist_init(&st->kept);
	ctx->output_plugin_private = st;
	opt->output_type = OUTPUT_PLUGIN_TEXTUAL_OUTPUT;
	opt->receive_rewrites = false;
}

/*
 * The first thing a replay does, before it reads the catalog: see the top of this file. It returns whether the transaction has had its snapshot since before the consistent point.
 */
static bool
settle_snapshot(State *st, ReorderBufferTXN *txn)
{
	Snapshot	historic = GetCatalogSnapshot(InvalidOid);

	if (TransactionIdIsValid(st->settled_xmin) && TransactionIdPrecedes(historic->xmin, st->settled_xmin))
		historic->xmin = st->settled_xmin;
	return txn->base_snapshot_lsn < st->settled_lsn;
}

static void keep_not(State *st);

static void
kyber_begin(LogicalDecodingContext *ctx, ReorderBufferTXN *txn)
{
	State	   *st = ctx->output_plugin_private;

	MemoryContextReset(st->txn_cxt);
	st->hits = NIL;
	set_xid(st, txn->xid);
	st->txn = txn;
	st->nrels = 0;
	keep_not(st);
	if (st->keeping)
		st->keep = MemoryContextAllocZero(st->cxt, sizeof(KeptCommit));
	st->unsettled = settle_snapshot(st, txn);
	/* Asked here, where the catalog is still as it was before the transaction's own rows. One that reaches every query anyway is not asked. */
	st->types_changed = st->unsettled ? NO_TYPE_CHANGE : changes_a_type(txn, InvalidXLogRecPtr, NULL);
	/* What decoding's transaction start took in is handled: a replay of this transaction's messages may come before the next change. */
	kyber_invalidations_seen();
}

/*
 * A read set learns the key of a row a change brought into its range, in order, before any later
 * change is matched: that row's next change may take it out of the range, and only its key would
 * say so. Whether it is in the result is settled when the change is applied (kyber_decoder_drop_key).
 */
static bool
learn_key(State *st, Watcher *w, ChangeView *v)
{
	DRel	   *rel = w->rel;

	if (rel->coarse || rel->mode != 'K' || !rel->keyed || v->newt == NULL)
		return true;
	if (!compute_key(st, v, st->new_key, true, rel->nkeyatts, rel->keyatts, rel->keytypes, rel->keysend, &rel->keysend_ready) ||
		!pack_key(st->new_key->data, st->new_key->len, &st->learned_key))
		return false;
	/*
	 * A statement on the path by group holds groups, not rows, so nothing says which of these rows have left its range, and their keys stay (kyber_decoder_drop_key is for a result of rows).
	 * Once they are as many again as a run read, a run reads them anew.
	 */
	if (w->sub->grouped && rel->nlearned > (int64) rel->keys.n - rel->nlearned + 4096)
		return false;
	/* Nor what a result of rows let go but holds as digests, once they are as many again as it holds. */
	if (rel->nstale > (int64) rel->keys.n - rel->nstale + 4096)
		return false;
	if (!keyset_add(&rel->keys, &st->learned_key, w->sub->cxt))
		return true;
	rel->nlearned++;
	/* No run's read set is these keys with one of them gone, unless the row is: the next run's is parsed, whatever its text. */
	if (w->sub->grouped)
		w->sub->has_text = false;
	/* The index by key holds it too, unless a span does, which can move the dictionary's slots: a caller walking them reads them again. */
	if (w->widx != 0 && w->br->dict != NULL && !key_covered(w, &st->learned_key))
	{
		dict_post(w->br->dict, w->widx, &st->learned_key);
		charge_keys(st, w->br->dict);
	}
	return true;
}

/* A change reached a query on the delta path: true when the worker now holds it. */
static bool
hand_over(State *st, Watcher *w, ChangeView *v)
{
	if (!learn_key(st, w, v))
		return false;
	if (w->sub->noted_stamp == st->stamp)
		return true;
	if (v->change == NULL)
		v->change = kyber_change_make(v->desc, v->newt, v->oldt, v->insert, v->whole_old || v->identity_full, st->xid, st->txn->end_lsn);
	if (w->rel->driving)
	{
		if (!kyber_delta_note(w->sub->id, v->change, v->desc))
			return false;
		w->sub->noted_stamp = st->stamp;
		return true;
	}
	if (w->rel->sec_idx >= 0)
	{
		if (!kyber_delta_note_sec(w->sub->id, w->rel->sec_idx, v->change, v->desc))
			return false;
		w->sub->noted_stamp = st->stamp;
		return true;
	}
	return false;
}

/*
 * Checks a read set against the change, once per change. A transaction that reached it is reported
 * once, so the rest of its changes are not checked; but for a query on the delta path, which needs
 * every one of them until one cannot be handed over.
 */
static void
check(State *st, Watcher *w, ChangeView *v)
{
	DSub	   *sub = w->sub;

	if (w->rel == NULL || w->checked == st->stamp)
		return;
	if (sub->hit_xid == st->full && !(sub->delta && sub->hit_delta))
		return;
	w->checked = st->stamp;
	st->checks++;
	term_presumed = false;
	if (reaches(st, w->rel, v))
		hit_as(st, sub, sub->delta && !st->streaming && (w->rel->driving || w->rel->sec_idx >= 0) && !term_presumed && hand_over(st, w, v));
}

/* Checks the read sets in a bucket of an index. */
static void
check_bucket(State *st, const ValueKey *key, ChangeView *v)
{
	Bucket	   *b = hash_search(st->by_value, key, HASH_FIND, NULL);
	dlist_iter	iter;

	if (b == NULL)
		return;
	dlist_foreach(iter, &b->entries)
		check(st, dlist_container(Entry, node, iter.cur)->w, v);
}

/*
 * The hash of a new row's values on a group's columns, as index_watcher hashes a range's terms. False
 * when the index cannot place the row: a column retyped since the capture, or an unchanged TOASTed
 * value, which is not in the change and could be anything. *none when a column is NULL.
 */
static bool
group_hash(ValueGroup *g, TupleDesc desc, Datum *values, bool *nulls, uint64 *hash, bool *none)
{
	int			i;

	*hash = 0;
	for (i = 0; i < g->natts; i++)
	{
		AttrNumber	att = g->atts[i];
		Form_pg_attribute a;
		unsigned char fixed[16];
		const char *bytes = (const char *) fixed;
		Size		len;

		if (att < 1 || att > desc->natts)
			return false;
		a = TupleDescAttr(desc, att - 1);
		if (a->attisdropped || a->atttypid != g->coltypes[i])
			return false;
		if (nulls[att - 1])
		{
			*none = true;
			return true;
		}
		if (a->attlen == -1)
		{
			struct varlena *v = (struct varlena *) DatumGetPointer(values[att - 1]);

			if (VARATT_IS_EXTERNAL_ONDISK(v))
				return false;
			/* Compressed, or reassembled from TOAST by decoding: its bytes are in the change. */
			v = pg_detoast_datum_packed(v);
			bytes = VARDATA_ANY(v);
			len = VARSIZE_ANY_EXHDR(v);
		}
		else
			len = binary_form(g->coltypes[i], values[att - 1], fixed);
		*hash = hash_combine64(*hash, hash_bytes_extended((const unsigned char *) bytes, len, 0));
	}
	return true;
}

static void
stab(State *st, Branch *b, EndPoint point, ChangeView *v)
{
	if (!b || end_cmp(b->top->hi, point) < 0)
		return;
	if (end_cmp(b->top->lo, point) <= 0)
		check(st, b->top->watcher, v);
	stab(st, b->child[0], point, v);
	if (end_cmp(b->cut, point) <= 0)
		stab(st, b->child[1], point, v);
}

/* The read sets whose spans over the key column hold the change's key, its old row's: those key_covered left out of the index by key. */
static void
stab_key(State *st, ByRel *br, ChangeView *v)
{
	unsigned char buf[PACKED_MAX];
	EndPoint	p;
	ListCell   *lc;

	if (br->nkeyatts != 1 || br->spans == NIL || !key_point(&st->change_key, br->keytypes[0], buf, &p))
		return;
	foreach(lc, br->spans)
	{
		SpanGroup  *g = lfirst(lc);

		if (g->att == br->keyatts[0] && g->type == br->keytypes[0])
			stab(st, g->root, p, v);
	}
}

/* Checks the read sets the index by value holds for a change's new row, or its old one: false when a group cannot place the row. */
static bool
check_by_value(State *st, ByRel *br, ChangeView *v, bool old_row)
{
	Datum	   *values;
	bool	   *nulls;
	ListCell   *lc;
	dlist_iter	iter;

	view_row(v, old_row, &values, &nulls);
	foreach(lc, br->spans)
	{
		SpanGroup  *g = lfirst(lc);
		int			i = g->att - 1;
		Form_pg_attribute a;
		unsigned char fixed[16];
		EndPoint	point = {0};

		if (i < 0 || i >= v->desc->natts)
			return false;
		a = TupleDescAttr(v->desc, i);
		if (a->attisdropped || a->atttypid != g->type)
			return false;
		if (nulls[i])
			continue;
		if (a->attlen == -1)
		{
			struct varlena *val = (struct varlena *) DatumGetPointer(values[i]);

			if (VARATT_IS_EXTERNAL_ONDISK(val))
				return false;
			val = pg_detoast_datum_packed(val);
			point.bytes = (unsigned char *) VARDATA_ANY(val);
			point.len = VARSIZE_ANY_EXHDR(val);
		}
		else
		{
			point.len = binary_form(g->type, values[i], fixed);
			point.bytes = fixed;
			bias_sign(g->type, fixed);
		}
		stab(st, g->root, point, v);
	}
	dlist_foreach(iter, &br->groups)
	{
		ValueGroup *g = dlist_container(ValueGroup, node, iter.cur);
		ValueKey	vk;
		bool		none = false;

		memset(&vk, 0, sizeof(vk));
		vk.relid = br->relid;
		vk.signature = g->signature;
		if (!group_hash(g, v->desc, values, nulls, &vk.hash, &none))
			return false;
		/* A NULL satisfies no equality, so no range of this group holds. */
		if (!none)
			check_bucket(st, &vk, v);
	}
	return true;
}

static void
let_go_kept(State *st, KeptCommit *k)
{
	int			i;

	for (i = 0; i < k->n; i++)
	{
		TupleDesc	desc = k->changes[i].desc;

		st->kept_bytes -= k->changes[i].change->size + sizeof(KeptChange);
		kyber_change_release(k->changes[i].change);
		if (--desc->tdrefcount == 0)
			FreeTupleDesc(desc);
	}
	if (k->changes)
		pfree(k->changes);
	pfree(k);
}

/* The transaction being replayed is not one whose every change is a row kept: whoever registers late goes by the tables it wrote. */
static void
keep_not(State *st)
{
	if (st->keep != NULL)
		let_go_kept(st, st->keep);
	st->keep = NULL;
}

/* A row's change, kept with its transaction's while a helper runs: NULL where none is. */
static KyberChange *
keep_change(State *st, Relation relation, ReorderBufferChange *change)
{
	KeptCommit *k = st->keep;
	KeptChange *c;
	TupleDesc	desc = RelationGetDescr(relation);
	bool		full = relation->rd_rel->relreplident == REPLICA_IDENTITY_FULL;

	if (k == NULL || st->streaming)
		return NULL;
	if (st->kept_bytes > KEEP_MAX_BYTES)
	{
		keep_not(st);
		return NULL;
	}
	if (k->n == k->room)
	{
		k->room = Max(k->room * 2, 4);
		k->changes = k->changes ? repalloc_huge(k->changes, sizeof(KeptChange) * k->room) : MemoryContextAllocHuge(st->cxt, sizeof(KeptChange) * k->room);
	}
	c = &k->changes[k->n];
	c->relid = RelationGetRelid(relation);
	c->identity_full = full;
	c->change = kyber_change_make(desc, CHANGE_NEW(change), CHANGE_OLD(change), change->action == REORDER_BUFFER_CHANGE_INSERT, full, st->xid, st->txn->end_lsn);
	c->desc = desc;
	/* As the caches hold one: no resource owner's. */
	desc->tdrefcount++;
	k->n++;
	st->kept_bytes += c->change->size + sizeof(KeptChange);
	return c->change;
}

/* Keeps the rows of every commit decoded from here on, while `on`: the number the next one's is past. */
uint64
kyber_decoder_keep(LogicalDecodingContext *ctx)
{
	State	   *st = ctx->output_plugin_private;

	st->keeping = true;
	return st->kept_seq;
}

/* Lets go of the commits kept up to number `upto`; with `stop`, of every one, and keeps no more. */
void
kyber_decoder_let_go(LogicalDecodingContext *ctx, uint64 upto, bool stop)
{
	State	   *st = ctx->output_plugin_private;

	if (stop)
		st->keeping = false;
	while (!dlist_is_empty(&st->kept))
	{
		KeptCommit *k = dlist_head_element(KeptCommit, node, &st->kept);

		if (!stop && k->seq > upto)
			break;
		dlist_delete(&k->node);
		let_go_kept(st, k);
	}
}

/*
 * A read set registered after commits were decoded that its snapshot does not show: each change of those kept with
 * their rows is matched against it now, in order, and what reaches it goes to the worker as the commit itself would
 * have sent it.
 */
void
kyber_decoder_replay(LogicalDecodingContext *ctx, int64 id, bool (*shows) (void *arg, TransactionId xid), void *arg)
{
	State	   *st = ctx->output_plugin_private;
	SubEntry   *e = hash_search(st->subs, &id, HASH_FIND, NULL);
	TransactionId was_xid = st->xid;
	bool		accept = ctx->accept_writes;
	dlist_iter	iter;
	DSub	   *sub;

	if (e == NULL || dlist_is_empty(&st->kept))
		return;
	sub = e->sub;
	dlist_foreach(iter, &st->kept)
	{
		KeptCommit *k = dlist_container(KeptCommit, node, iter.cur);
		int			i;

		if (shows(arg, k->xid))
			continue;
		st->xid = k->xid;
		st->full = k->full;
		st->hits = NIL;
		if (sub->all && k->n > 0)
			hit(st, sub);
		for (i = 0; i < k->n; i++)
		{
			KeptChange *c = &k->changes[i];
			ChangeView	view = {0};
			MemoryContext old;
			Watcher    *w;

			view.desc = c->desc;
			view.newt = c->change->newt;
			view.oldt = c->change->oldt;
			view.insert = c->change->insert;
			view.identity_full = c->identity_full;
			view.change = c->change;
			st->stamp++;
			old = MemoryContextSwitchTo(st->change_cxt);
			for (w = sub->watchers; w; w = w->next)
				if (w->rel != NULL && w->br->relid == c->relid)
					check(st, w, &view);
			MemoryContextSwitchTo(old);
			MemoryContextReset(st->change_cxt);
		}
		if (st->hits != NIL)
		{
			ctx->accept_writes = true;
			OutputPluginPrepareWrite(ctx, true);
			appendStringInfo(ctx->out, "H %u %X/%X " INT64_FORMAT "%s", k->xid, LSN_FORMAT_ARGS(k->lsn), sub->id, sub->delta && sub->hit_delta ? "d" : "");
			OutputPluginWrite(ctx, true);
			ctx->accept_writes = accept;
			st->hits = NIL;
			MemoryContextReset(st->txn_cxt);
		}
	}
	set_xid(st, was_xid);
}

/* A change to a row, decoded or captured (kyber_message), against the read sets on its table. */
static void
match_change(State *st, Relation relation, HeapTuple newt, HeapTuple oldt, bool insert, bool whole_old, KyberChange *made)
{
	Oid			relid = RelationGetRelid(relation);
	ByRel	   *br;
	dlist_iter	iter;
	MemoryContext old;
	ChangeView	view = {0};

	dlist_foreach(iter, &st->all)
		hit(st, dlist_container(DSub, all_node, iter.cur));
	br = hash_search(st->byrel, &relid, HASH_FIND, NULL);
	if (br == NULL)
		return;
	view.relation = relation;
	view.desc = RelationGetDescr(relation);
	view.newt = newt;
	view.oldt = oldt;
	view.insert = insert;
	view.whole_old = whole_old;
	view.identity_full = relation->rd_rel->relreplident == REPLICA_IDENTITY_FULL;
	view.change = made;
	if (made)
		made->refs++;
	st->stamp++;
	old = MemoryContextSwitchTo(st->change_cxt);
	dlist_foreach(iter, &br->scan)
		check(st, dlist_container(Watcher, scan_node, iter.cur), &view);
	if (br->nindexed > 0)
	{
		/* A change the indexes cannot place is checked against every indexed read set. */
		bool		every = view.newt == NULL && view.oldt == NULL;

		if (!every && view.newt)
			every = !check_by_value(st, br, &view, false);
		/* A read set by whole rows is found by the old row as well, when the change holds it whole; otherwise nothing says where the row was. */
		if (!every && br->nfull > 0 && !view.insert)
		{
			if (view.oldt == NULL || (!view.whole_old && relation->rd_rel->relreplident != REPLICA_IDENTITY_FULL))
				every = true;
			else
				every = !check_by_value(st, br, &view, true);
		}
		if (!every && br->nkeyed > 0)
		{
			if (!view_key(st, &view, br->nkeyatts, br->keyatts, br->keytypes, br->keysend, &br->keysend_ready))
				every = true;
			else
			{
				uint32		id = dict_find(br->dict, &st->change_key);

				if (id)
					dict_check_owners(st, br->dict, id, &view);
				stab_key(st, br, &view);
			}
		}
		if (every)
			dlist_foreach(iter, &br->watchers)
			{
				Watcher    *w = dlist_container(Watcher, node, iter.cur);

				if (w->indexed)
					check(st, w, &view);
			}
#ifdef KYBER_CHECK_INDEX
		/* A build for the oracle: the indexes never leave out a read set the change reaches. A match the plugin only presumes, for a term too large to ask (term_presumed), is no miss: the index compared the bytes. */
		dlist_foreach(iter, &br->watchers)
		{
			Watcher    *w = dlist_container(Watcher, node, iter.cur);

			term_presumed = false;
			if (w->indexed && w->checked != st->stamp &&
				(w->sub->hit_xid != st->full || (w->sub->delta && w->sub->hit_delta)) &&
				reaches(st, w->rel, &view) && !term_presumed)
				elog(PANIC, "kyber: the matcher indexes left out read set " INT64_FORMAT, w->sub->id);
		}
#endif
	}
	MemoryContextSwitchTo(old);
	MemoryContextReset(st->change_cxt);
	if (view.change)
		kyber_change_release(view.change);
}

#ifdef KYBER_FAULTS
static ReorderBufferTXN *paused_txn = NULL;
#endif

static void
kyber_change(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, Relation relation, ReorderBufferChange *change)
{
	State	   *st = ctx->output_plugin_private;

#ifdef KYBER_FAULTS
	/* A test's stop, at the first change of each transaction decoded while a standby's worker catches up with a probe's snapshot: a long decoding, during which a conflict and a shutdown must reach the worker (standby_caught_up). */
	if (kyber_decode_pause > 0 && kyber_catching_up && txn != paused_txn)
	{
		TimestampTz until = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), kyber_decode_pause);

		paused_txn = txn;
		pgstat_report_activity(STATE_RUNNING, "kyber.decode_pause");
		while (GetCurrentTimestamp() < until)
		{
			pgstat_report_wait_start(PG_WAIT_EXTENSION);
			pg_usleep(10000L);
			pgstat_report_wait_end();
			CHECK_FOR_INTERRUPTS();
		}
		pgstat_report_activity(STATE_IDLE, NULL);
	}
#endif
	note_written(st, RelationGetRelid(relation));
	match_change(st, relation, CHANGE_NEW(change), CHANGE_OLD(change), change->action == REORDER_BUFFER_CHANGE_INSERT, false, keep_change(st, relation, change));
}

/* Every read set on a table, as a TRUNCATE reaches them. */
static void
reach_table(State *st, Oid relid)
{
	ByRel	   *br = hash_search(st->byrel, &relid, HASH_FIND, NULL);
	dlist_iter	iter;

	if (br == NULL)
		return;
	dlist_foreach(iter, &br->watchers)
		hit(st, dlist_container(Watcher, node, iter.cur)->sub);
}

/* A table a tracked transaction wrote, opened under the catalog as decoding has it at the transaction's commit. */
typedef struct TrackedRel
{
	Oid			relid;
	Relation	rel;			/* NULL: gone, so every query on it is reached */
	bool		reached;		/* every query on it already is */
} TrackedRel;

static TrackedRel *
tracked_rel(List **rels, Oid relid)
{
	ListCell   *lc;
	TrackedRel *t;

	foreach(lc, *rels)
		if (((TrackedRel *) lfirst(lc))->relid == relid)
			return lfirst(lc);
	t = palloc0(sizeof(TrackedRel));
	t->relid = relid;
	t->rel = RelationIdGetRelation(relid);
	*rels = lappend(*rels, t);
	return t;
}

/* Whether the shape record at `offset` is the table's, and reads as its descriptor does now: each column's type, a dropped one as InvalidOid. */
static bool
shape_reads(const char *rows, Size bytes, uint32 offset, Oid relid, TupleDesc desc)
{
	const KyberTrackRecord *shape = (const KyberTrackRecord *) (rows + offset);
	const Oid  *types = (const Oid *) (rows + offset + KYBER_TRACK_HEADER);
	int			i;

	if (offset % MAXIMUM_ALIGNOF != 0 || offset > bytes - KYBER_TRACK_HEADER || shape->len > bytes - offset ||
		shape->kind != KYBER_TRACK_SHAPE || shape->relid != relid || shape->shape != (uint32) desc->natts ||
		shape->len < KYBER_TRACK_HEADER + sizeof(Oid) * desc->natts)
		return false;
	for (i = 0; i < desc->natts; i++)
	{
		Form_pg_attribute a = TupleDescAttr(desc, i);

		if (types[i] != (a->attisdropped ? InvalidOid : a->atttypid))
			return false;
	}
	return true;
}

/* Whether a row record's lengths hold together for its kind. */
static bool
row_holds(const KyberTrackRecord *r)
{
	if (KYBER_TRACK_HEADER + MAXALIGN(r->oldlen) + MAXALIGN(r->newlen) != r->len)
		return false;
	if ((r->oldlen != 0 && r->oldlen < SizeofHeapTupleHeader) || (r->newlen != 0 && r->newlen < SizeofHeapTupleHeader))
		return false;
	switch (r->kind)
	{
		case KYBER_TRACK_INSERT:
			return r->oldlen == 0 && r->newlen != 0;
		case KYBER_TRACK_UPDATE:
			return r->oldlen != 0 && r->newlen != 0;
		case KYBER_TRACK_DELETE:
			return r->oldlen != 0 && r->newlen == 0;
		default:
			return false;
	}
}

/*
 * The rows of a tracked transaction, as track.c copied them, each matched as a decoded change is. A
 * table they cannot be read against (gone by the commit, or of another shape than the one they were
 * copied by, which a change to it in the same transaction also reaches its queries for) reaches
 * every query on it instead. Records that do not hold together reach every query on every table.
 */
static void
match_tracked_rows(State *st, const char *rows, Size bytes)
{
	List	   *rels = NIL;
	ListCell   *lc;
	Size		at = 0;
	uint32		last_shape = PG_UINT32_MAX;
	Oid			last_relid = InvalidOid;
	bool		last_reads = false;

	while (at < bytes)
	{
		const KyberTrackRecord *r = (const KyberTrackRecord *) (rows + at);
		TrackedRel *t;

		if (bytes - at < KYBER_TRACK_HEADER || r->len < KYBER_TRACK_HEADER || r->len > bytes - at || r->len != MAXALIGN(r->len))
		{
			reach_everything(st);
			break;
		}
		at += r->len;
		if (r->kind == KYBER_TRACK_SHAPE)
			continue;
		t = tracked_rel(&rels, r->relid);
		if (t->reached)
			continue;
		if (r->shape != last_shape || r->relid != last_relid)
		{
			last_shape = r->shape;
			last_relid = r->relid;
			last_reads = t->rel != NULL && shape_reads(rows, bytes, r->shape, r->relid, RelationGetDescr(t->rel));
		}
		if (!last_reads || !row_holds(r))
		{
			t->reached = true;
			reach_table(st, r->relid);
			continue;
		}
		{
			const char *data = (const char *) r + KYBER_TRACK_HEADER;
			HeapTupleData oldt;
			HeapTupleData newt;

			oldt.t_len = r->oldlen;
			ItemPointerSetInvalid(&oldt.t_self);
			oldt.t_tableOid = r->relid;
			oldt.t_data = (HeapTupleHeader) data;
			newt.t_len = r->newlen;
			ItemPointerSetInvalid(&newt.t_self);
			newt.t_tableOid = r->relid;
			newt.t_data = (HeapTupleHeader) (data + MAXALIGN(r->oldlen));
			match_change(st, t->rel, r->newlen > 0 ? &newt : NULL, r->oldlen > 0 ? &oldt : NULL, r->kind == KYBER_TRACK_INSERT, true, NULL);
		}
	}
	foreach(lc, rels)
		if (((TrackedRel *) lfirst(lc))->rel != NULL)
			RelationClose(((TrackedRel *) lfirst(lc))->rel);
	list_free_deep(rels);
}

/*
 * A transaction wrote a tracked unlogged table (track.c): the message it logged at its pre-commit
 * names the tables, and its rows wait in shared memory. A table whose rows are not there reaches
 * every query on it, as a TRUNCATE does; one whose rows were all rolled back, none.
 */
static void
kyber_message(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, XLogRecPtr lsn, bool transactional, const char *prefix, Size size, const char *message)
{
	State	   *st = ctx->output_plugin_private;
	KyberTrackMessage m;
	KyberTrackTable *tables;
	KyberTrackSigned signed_by;
	Size		listed;
	char	   *rows = NULL;
	Size		bytes = 0;
	uint32		i;
	MemoryContext old;

	if (!transactional || strcmp(prefix, KYBER_TRACK_PREFIX) != 0)
		return;
	if (!st->streaming)
		keep_not(st);
	/* Any role may log a message under the prefix: one without the key's MAC says nothing. */
	signed_by = kyber_track_signed(message, size);
	if (signed_by == KYBER_TRACK_FORGED)
		return;
	memcpy(&m, message, sizeof(m));
	listed = size - sizeof(m) - KYBER_TRACK_MAC;
	if (m.version != KYBER_TRACK_VERSION || m.ntables > listed / sizeof(KyberTrackTable) ||
		listed != (Size) m.ntables * sizeof(KyberTrackTable))
	{
		reach_everything(st);
		return;
	}
	old = MemoryContextSwitchTo(st->txn_cxt);
	tables = palloc(sizeof(KyberTrackTable) * Max(m.ntables, 1));
	memcpy(tables, message + sizeof(m), sizeof(KyberTrackTable) * m.ntables);
	/* Only a signed message of this very transaction takes rows, so that no message takes another's. */
	if ((m.flags & KYBER_TRACK_QUEUED) && signed_by == KYBER_TRACK_SIGNED && m.xid == txn->xid)
		rows = kyber_track_take(m.xid, &bytes);
	MemoryContextSwitchTo(old);
	{
		dlist_iter	iter;

		dlist_foreach(iter, &st->all)
			hit(st, dlist_container(DSub, all_node, iter.cur));
	}
	for (i = 0; i < m.ntables; i++)
	{
		note_written(st, tables[i].relid);
		/* Rows that should be there and were not taken: a worker before this one took them, decoding read this message twice, or the key to check it could not be read. */
		if ((tables[i].flags & (KYBER_TRACK_TRUNCATED | KYBER_TRACK_WHOLE)) || ((m.flags & KYBER_TRACK_QUEUED) && rows == NULL))
			reach_table(st, tables[i].relid);
	}
	if (rows != NULL)
	{
		match_tracked_rows(st, rows, bytes);
		pfree(rows);
	}
	pfree(tables);
}

static void
kyber_truncate(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, int nrelations, Relation relations[], ReorderBufferChange *change)
{
	State	   *st = ctx->output_plugin_private;
	int			i;
	dlist_iter	iter;

	if (!st->streaming)
		keep_not(st);
	dlist_foreach(iter, &st->all)
		hit(st, dlist_container(DSub, all_node, iter.cur));
	for (i = 0; i < nrelations; i++)
	{
		Oid			relid = RelationGetRelid(relations[i]);
		ByRel	   *br = hash_search(st->byrel, &relid, HASH_FIND, NULL);

		note_written(st, relid);
		if (br == NULL)
			continue;
		dlist_foreach(iter, &br->watchers)
			hit(st, dlist_container(Watcher, node, iter.cur)->sub);
	}
}

static int
compare_subs(const ListCell *a, const ListCell *b)
{
	int64		x = ((DSub *) lfirst(a))->id;
	int64		y = ((DSub *) lfirst(b))->id;

	return x < y ? -1 : x > y;
}

/* Keeps a commit, with the tables in st->rels, for a read set whose snapshot does not show it yet. */
static void
note_commit(State *st, TransactionId xid, XLogRecPtr end_lsn)
{
	Recent	   *r;
	uint64		full;

	full = full_xid(xid);
	/* Only a commit callback adds one, never a streamed block or a message. A commit left out is named by no proof. */
	if (st->pending.n == KYBER_PROOF_PENDING)
	{
		memmove(&st->pending.xids[0], &st->pending.xids[1], sizeof(uint64) * (KYBER_PROOF_PENDING - 1));
		st->pending.n--;
	}
	st->pending.xids[st->pending.n++] = full;
	if (st->nrels == 0)
	{
		keep_not(st);
		return;
	}
	r = &st->recent[st->recent_next];
	if (st->recent_count == RECENT)
	{
		/* Its `newest` covers every commit before it, so it is the newest of all the ring has let go of. */
		uint16	   *link = &st->recent_heads[recent_bucket(r->xid)];

		st->dropped_newest = r->newest;
		st->dropped_lsn = r->lsn;
		while (*link != 0 && *link != st->recent_next + 1)
			link = &st->recent[*link - 1].chain;
		if (*link != 0)
			*link = r->chain;
	}
	r->xid = full;
	r->chain = st->recent_heads[recent_bucket(full)];
	st->recent_heads[recent_bucket(full)] = st->recent_next + 1;
	r->newest = st->recent_count > 0 ? Max(full, st->recent[(st->recent_next - 1 + RECENT) % RECENT].newest) : full;
	r->lsn = end_lsn;
	r->kept = 0;
	if (st->keep != NULL)
	{
		st->keep->seq = r->kept = ++st->kept_seq;
		st->keep->full = full;
		st->keep->xid = xid;
		st->keep->lsn = end_lsn;
		dlist_push_tail(&st->kept, &st->keep->node);
		st->keep = NULL;
	}
	r->nrels = st->nrels;
	memcpy(r->rels, st->rels, sizeof(r->rels));
	st->recent_next = (st->recent_next + 1) % RECENT;
	if (st->recent_count < RECENT)
		st->recent_count++;
}

static void
kyber_commit(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, XLogRecPtr commit_lsn)
{
	State	   *st = ctx->output_plugin_private;
	ListCell   *lc;
	bool		first = true;

	/* This transaction's DDL reaches the queries that depend on it. A stream never takes this short cut: an ANALYZE is never so large. */
	if (txn->ninvalidations > 0)
		keep_not(st);
	if (txn->ninvalidations > 0 && !wrote_only_statistics(txn))
		reach_invalidated(st, txn, 0, true);
	if (st->unsettled || st->types_changed != NO_TYPE_CHANGE)
		keep_not(st);
	if (st->unsettled)
	{
		reach_everything(st);
		kyber_empty_caches_in_replay();
	}
	else if (st->types_changed != NO_TYPE_CHANGE)
	{
		if (st->types_changed == TYPE_CHANGE)
			reach_everything(st);
		else
			reach_bodies(st);
		kyber_types_changed(txn->xid);
	}
	note_commit(st, txn->xid, txn->end_lsn);
	st->commits++;
	/* Decoding replays the transaction's messages after this callback, and takes in none from the queue first. */
	if (st->hits == NIL)
	{
		kyber_invalidations_seen();
		return;
	}
	list_sort(st->hits, compare_subs);
	OutputPluginPrepareWrite(ctx, true);
	/* H <xid> <commit end, as %X/%X> <each id, d after one the delta path takes, comma-separated> */
	appendStringInfoString(ctx->out, "H ");
	kyber_append_uint(ctx->out, txn->xid);
	appendStringInfoChar(ctx->out, ' ');
	kyber_append_hex(ctx->out, (uint32) (txn->end_lsn >> 32));
	appendStringInfoChar(ctx->out, '/');
	kyber_append_hex(ctx->out, (uint32) txn->end_lsn);
	appendStringInfoChar(ctx->out, ' ');
	foreach(lc, st->hits)
	{
		DSub	   *sub = lfirst(lc);

		if (!first)
			appendStringInfoChar(ctx->out, ',');
		kyber_append_int(ctx->out, sub->id);
		if (sub->delta && sub->hit_delta)
			appendStringInfoChar(ctx->out, 'd');
		first = false;
	}
	OutputPluginWrite(ctx, true);
	st->hits = NIL;
	MemoryContextReset(st->txn_cxt);
	kyber_invalidations_seen();
}

static int
compare_ids(const void *a, const void *b)
{
	int64		x = *(const int64 *) a;
	int64		y = *(const int64 *) b;

	return x < y ? -1 : x > y;
}

/* Sorts a list, each id once: streams of several transactions interleave, and a hit repeats after each. */
static void
open_hits_compact(OpenHits *h)
{
	int			i;
	int			kept = 0;

	if (h->sorted == h->n)
		return;
	qsort(h->ids, h->n, sizeof(int64), compare_ids);
	for (i = 0; i < h->n; i++)
		if (kept == 0 || h->ids[kept - 1] != h->ids[i])
			h->ids[kept++] = h->ids[i];
	h->n = h->sorted = kept;
}

static void
open_hits_forget(State *st, OpenHits *h)
{
	TransactionId xid = h->xid;

	dlist_delete(&h->node);
	pfree(h->ids);
	hash_search(st->open_hits, &xid, HASH_REMOVE, NULL);
}

/* Forgets an open transaction and all it reached. */
static void
open_forget(State *st, OpenTxn *t)
{
	TransactionId xid = t->xid;
	dlist_mutable_iter iter;

	dlist_foreach_modify(iter, &t->hits)
		open_hits_forget(st, dlist_container(OpenHits, node, iter.cur));
	hash_search(st->open, &xid, HASH_REMOVE, NULL);
}

static void
kyber_stream_start(LogicalDecodingContext *ctx, ReorderBufferTXN *txn)
{
	State	   *st = ctx->output_plugin_private;
	bool		found;
	OpenTxn    *t = hash_search(st->open, &txn->xid, HASH_ENTER, &found);

	if (!found)
	{
		dlist_init(&t->hits);
		t->nrels = 0;
		t->invalidations_read = 0;
		t->rows_read = InvalidXLogRecPtr;
		t->unsettled = false;
		t->types_changed = NO_TYPE_CHANGE;
		t->nmade_types = t->nmade_rels = 0;
	}
	if (settle_snapshot(st, txn))
		t->unsettled = true;
	/* The catalog rows written since the last block, asked of the catalog as this block finds it: the start callback comes before the block's first change. */
	st->types_changed = t->unsettled ? NO_TYPE_CHANGE : changes_a_type(txn, t->rows_read, t);
	if (!dlist_is_empty(&txn->tuplecids))
		t->rows_read = dlist_tail_element(ReorderBufferChange, node, &txn->tuplecids)->lsn;
	if (st->types_changed > t->types_changed)
		t->types_changed = st->types_changed;
	st->streaming = true;
	st->stream_txn = t;
	st->stream_hits = NULL;
	set_xid(st, txn->xid);
	st->nrels = t->nrels;
	memcpy(st->rels, t->rels, sizeof(st->rels));
	/* As at a transaction's begin. */
	kyber_invalidations_seen();
}

static void
kyber_stream_stop(LogicalDecodingContext *ctx, ReorderBufferTXN *txn)
{
	State	   *st = ctx->output_plugin_private;
	OpenTxn    *t = st->stream_txn;
	dlist_iter	iter;

	/* DDL streamed in this block counts in the transaction; a subtransaction's rollback may leave it reaching a query it no longer changes, which costs a rerun. */
	set_xid(st, t->xid);
	st->stream_hits = NULL;
	reach_invalidated(st, txn, t->invalidations_read, false);
	t->invalidations_read = txn->ninvalidations;
	if (t->unsettled)
	{
		/* Whoever registers next hears of it too, and what is reached counts at its commit, as for any change it streamed. */
		reach_everything(st);
		kyber_empty_caches_in_replay();
	}
	else if (st->types_changed == TYPE_CHANGE)
		reach_everything(st);
	else if (st->types_changed == ROW_TYPE_CHANGE)
		reach_bodies(st);
	t->nrels = st->nrels;
	memcpy(t->rels, st->rels, sizeof(t->rels));
	dlist_foreach(iter, &t->hits)
		open_hits_compact(dlist_container(OpenHits, node, iter.cur));
	st->streaming = false;
	st->stream_txn = NULL;
	/* As at a commit: decoding replays the block's messages next. */
	kyber_invalidations_seen();
}

static void
kyber_stream_change(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, Relation relation, ReorderBufferChange *change)
{
	State	   *st = ctx->output_plugin_private;

	/* Its own subtransaction's, which an abort of that subtransaction forgets. */
	set_xid(st, change->txn->xid);
	kyber_change(ctx, txn, relation, change);
}

static void
kyber_stream_message(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, XLogRecPtr lsn, bool transactional, const char *prefix, Size size, const char *message)
{
	State	   *st = ctx->output_plugin_private;

	/* The top-level transaction's: it is logged at the pre-commit. */
	set_xid(st, txn->xid);
	kyber_message(ctx, txn, lsn, transactional, prefix, size, message);
}

static void
kyber_stream_truncate(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, int nrelations, Relation relations[], ReorderBufferChange *change)
{
	State	   *st = ctx->output_plugin_private;

	set_xid(st, change->txn->xid);
	kyber_truncate(ctx, txn, nrelations, relations, change);
}

/* A streamed transaction, or a subtransaction of one, aborted (the abort of a server that crashed included): what it reached no longer counts. */
static void
kyber_stream_abort(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, XLogRecPtr abort_lsn)
{
	State	   *st = ctx->output_plugin_private;

	if (txn->toptxn != NULL)
	{
		OpenHits   *h = open_hits_for(st, txn->xid, NULL);

		if (h != NULL)
			open_hits_forget(st, h);
	}
	else
	{
		OpenTxn    *t = hash_search(st->open, &txn->xid, HASH_FIND, NULL);

		if (t != NULL)
			open_forget(st, t);
	}
	/* As at a commit: decoding replays the transaction's messages next. */
	kyber_invalidations_seen();
}

/* A streamed transaction committed: only now does what it reached count. */
static void
kyber_stream_commit(LogicalDecodingContext *ctx, ReorderBufferTXN *txn, XLogRecPtr commit_lsn)
{
	State	   *st = ctx->output_plugin_private;
	OpenTxn    *t = hash_search(st->open, &txn->xid, HASH_FIND, NULL);
	OpenHits	all = {0};
	dlist_iter	iter;
	int			i;
	bool		first = true;

	if (t == NULL)
		return;
	st->nrels = t->nrels;
	memcpy(st->rels, t->rels, sizeof(st->rels));
	keep_not(st);
	note_commit(st, txn->xid, txn->end_lsn);
	if (t->types_changed != NO_TYPE_CHANGE)
		kyber_types_changed(txn->xid);
	dlist_foreach(iter, &t->hits)
	{
		OpenHits   *h = dlist_container(OpenHits, node, iter.cur);

		all.cap += h->n;
	}
	if (all.cap > 0)
	{
		all.ids = palloc(sizeof(int64) * all.cap);
		dlist_foreach(iter, &t->hits)
		{
			OpenHits   *h = dlist_container(OpenHits, node, iter.cur);

			memcpy(all.ids + all.n, h->ids, sizeof(int64) * h->n);
			all.n += h->n;
		}
		open_hits_compact(&all);
		for (i = 0; i < all.n; i++)
		{
			/* A subscription dropped while the transaction was open is gone. */
			if (hash_search(st->subs, &all.ids[i], HASH_FIND, NULL) == NULL)
				continue;
			if (first)
			{
				OutputPluginPrepareWrite(ctx, true);
				appendStringInfo(ctx->out, "H %u %X/%X " INT64_FORMAT, txn->xid, LSN_FORMAT_ARGS(txn->end_lsn), all.ids[i]);
			}
			else
				appendStringInfo(ctx->out, "," INT64_FORMAT, all.ids[i]);
			first = false;
		}
		if (!first)
			OutputPluginWrite(ctx, true);
		pfree(all.ids);
	}
	open_forget(st, t);
}

/*
 * From here on, a replay's catalog reads see every transaction older than `xmin` by the commit log, and a transaction with a snapshot from before `lsn` counts as one the plugin cannot read truly. The worker calls this once, with the slot just made.
 */
void
kyber_decoder_settle(LogicalDecodingContext *ctx, TransactionId xmin, XLogRecPtr lsn)
{
	State	   *st = ctx->output_plugin_private;

	st->settled_xmin = xmin;
	st->settled_lsn = lsn;
}

void		_PG_output_plugin_init(OutputPluginCallbacks *cb);

void
_PG_output_plugin_init(OutputPluginCallbacks *cb)
{
	cb->startup_cb = kyber_startup;
	cb->begin_cb = kyber_begin;
	cb->change_cb = kyber_change;
	cb->truncate_cb = kyber_truncate;
	cb->commit_cb = kyber_commit;
	/* A tracked table's rows (track.c). Without the streamed one, a stream would drop the message without a word. */
	cb->message_cb = kyber_message;
	/* Registering these is what streams a transaction past logical_decoding_work_mem, in any process that decodes. */
	cb->stream_start_cb = kyber_stream_start;
	cb->stream_stop_cb = kyber_stream_stop;
	cb->stream_abort_cb = kyber_stream_abort;
	cb->stream_commit_cb = kyber_stream_commit;
	cb->stream_change_cb = kyber_stream_change;
	cb->stream_truncate_cb = kyber_stream_truncate;
	cb->stream_message_cb = kyber_stream_message;
}
