/*
 * The delta path: a commit's changes applied to a result the worker holds, so that the query need not run whole.
 *
 * A live query is its statement's result, and running it again is always right. Where the result is, row by row, a function of the rows of one table, the driving table, a change to that table changes the result only in the rows that changed row gives. So the statement itself runs for that row alone: its rewritten query with one more condition, the row's key, planned once by Postgres and run on one executor for every key a batch's commits name (worker.c, probe_prepare). Every value in a new state is the executor's, under the query's role and settings, at the batch's snapshot; the rows no commit named are carried over from the last state; and the rows that came back take their places by the statement's own sort operators, on the sort values the executor returned. A statement is on the path (kyber_delta_classify) when
 *
 * - it is one SELECT whose driving table appears once in it, on a side of its joins that no outer join fills with nulls, and a run's capture finds that table scanned once, a function's body included; a call in its FROM of a SQL function Postgres inlines is classified as the planner plans it, the function's body a subquery in FROM (inline_calls), and a statement that is such a call alone takes its order from the body's ORDER BY (call_order);
 * - it has no window, DISTINCT, set operation but a UNION ALL of single-table arms (classify_union), WITH query, OFFSET, locking, set-returning target or volatile function, so that no row of its result depends on another row of the driving table, or on how many came before it; a statement with aggregates is on the path by its groups, each a key whose row is read from that group's rows alone (classify_group), and kept as Postgres's own transition states where it can be (maintain.c);
 * - the driving table's replica identity is a valid unique index, of built-in or enum types, whose columns are among the targets, so that the bytes of a key say which row and a result's rows say their keys;
 * - an ORDER BY it has is of target columns, and a run's rows come in an order that is total by it: no two that its sort operators cannot tell apart. One with no ORDER BY has no LIMIT, and nothing in its FROM that orders its rows (a call, or a subquery, view or WITH query with an ORDER BY): Postgres promises it no order, so its result is the multiset of its rows, a row that comes back changed takes the place of the one it replaces, and a new row goes last (bag_replace);
 * - and no unique index its WHERE pins gives it at most one row, which a run answers as cheaply, with nothing to place.
 *
 * Everything else the statement reads is in its read set, and a change there runs it; what a probe reads that its last run did not, a new row's partner in a join, joins the read set. A LIMIT on a total order is a window, and nothing beyond it is held: a row that comes back after where the last of a full window stood stays out, and a window left with fewer rows than its limit at or before that place has room only a run can fill.
 *
 * A classification is made from the kept plan's own analysis, and serves only while the plan cache holds that analysis valid: each batch revalidates the kept plan before it probes (worker.c), and plans its probe again whenever the plan cache has made a new generic plan, which it does for any change its plans depend on. A statement whose classification is not current runs, and a run classifies it again.
 */
#include "postgres.h"

#include "access/detoast.h"
#include "access/genam.h"
#include "access/htup_details.h"
#include "access/nbtree.h"
#include "access/stratnum.h"
#include "access/table.h"
#include "access/transam.h"
#include "access/xact.h"
#include "catalog/index.h"
#include "catalog/pg_aggregate.h"
#include "catalog/pg_am.h"
#include "catalog/pg_inherits.h"
#include "catalog/pg_attribute.h"
#include "catalog/pg_class.h"
#include "catalog/pg_index.h"
#include "catalog/pg_language.h"
#include "catalog/pg_opclass.h"
#include "catalog/pg_proc.h"
#include "catalog/pg_type.h"
#include "commands/defrem.h"
#include "common/hashfn.h"
#include "executor/executor.h"
#include "miscadmin.h"
#include "nodes/makefuncs.h"
#include "nodes/nodeFuncs.h"
#include "nodes/parsenodes.h"
#include "nodes/pathnodes.h"
#include "optimizer/clauses.h"
#include "optimizer/optimizer.h"
#include "parser/parse_coerce.h"
#include "parser/parse_oper.h"
#include "parser/parse_relation.h"
#include "parser/parsetree.h"
#include "rewrite/rewriteManip.h"
#include "storage/lmgr.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/datum.h"
#include "utils/fmgroids.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/plancache.h"
#include "utils/rel.h"
#include "utils/relcache.h"
#include "utils/sortsupport.h"
#include "utils/syscache.h"
#include "utils/timestamp.h"
#include "utils/typcache.h"

#include "kyber.h"
#include "held.h"
#include "packed.h"

/* Whether every update and deletion of a table logs its old row whole: its identity is FULL, and it is no partitioned table, whose partitions' identities are their own. */
static inline bool
logs_whole(Relation rel)
{
	return rel->rd_rel->relkind != RELKIND_PARTITIONED_TABLE && rel->rd_rel->relreplident == REPLICA_IDENTITY_FULL;
}

/* A joined table whose changes are also probed instead of rerunning the statement whole. */
typedef struct DeltaSecondary
{
	int			rtindex;		/* in q->rtable */
	Oid			relid;
	int			nrels;			/* relid, or each partition of a partitioned table */
	Oid		   *rels;
	Oid			keyindex;
	TupleDesc	desc;
	int			nkeys;
	AttrNumber	keyatts[INDEX_MAX_KEYS];
	int			keycols[INDEX_MAX_KEYS];	/* column index in slot (visible or extra) */
	Oid			keytypes[INDEX_MAX_KEYS];
	FmgrInfo	keysend[INDEX_MAX_KEYS];
	bool		keysend_ready;
	bool		keysend_pure;
	MemoryContext stmt_cxt;
	PlannedStmt *stmt;			/* secondary probe: sec.pk = $param -> driving PK cols */
	int			stmt_generation;
	int			stmt_params;
	/*
	 * A table a sublink reads (classify_sublinks) rather than one joined in FROM: none of its columns is a target, and its rows reach a driving row through equalities of its columns to the driving row's. A change to one of its rows reaches the driving rows whose columns equal its values, as it was and as it is, and those are probed.
	 */
	bool		sublink;
	int			ncorr;
	AttrNumber	corratts[INDEX_MAX_KEYS];	/* its column in each equality */
	Oid			corrtypes[INDEX_MAX_KEYS];
	Oid			corrops[INDEX_MAX_KEYS];	/* the equality, with the driving table's side on its left */
	Oid			corrcolls[INDEX_MAX_KEYS];
	List	   *corrdrv;		/* the driving table's side of each, a level-0 expression of its columns */
	List	   *corrinner;		/* this table's side of each, an expression of its column at corrrt */
	int			corrrt;			/* its range table index in the sublink's query */
	bool		corr_in_identity;	/* each column is the replica identity's: an update that logs no old row kept them */
	bool		corr_logged;	/* an old row holds the columns: they are the identity's, or the table logs its rows whole (logs_whole) */
	/*
	 * An equality that came from an IN's comparison where the IN sits outside a positive qual (positive_sublinks): under NOT, in a target, in an argument, where false and null tell rows apart. A null among the sublink's values makes the IN null for every driving row it finds no equal of, so a change with one runs (null_reaches_all); and a driving row whose side of the equality is null reads false while the values are empty and null once they are not, so every change probes those rows beside the equal ones (corrnulls).
	 */
	bool		null_reaches_all;
	bool		corrnulls[INDEX_MAX_KEYS];
	/*
	 * A table joined in the FROM of an aggregate statement (classify_images): a sublink's table in everything but how its rows reach the result. corratts are the columns of it the statement's joins and WHERE read, and a change reaches the groups of the join rows its row was in and is in: what the statement returns, its aggregation gone and this table one row of those values (kyber_sec_probe_stmt), as the grouping columns. A null among the values is the row's own, and is handed over as one.
	 */
	bool		image;
	/*
	 * Its row whole, for a statement whose groups' aggregates are kept over its joins (maintain.c): corratts go on past ncorr, up to nread, with the columns of it the statement reads anywhere else, in its targets and aggregates. A change that says its row's values in all of them, as it was and as it is, moves the groups by the join rows that row is in (kyber_image_sets, kyber_image_stmt). `whole` says those columns could all be listed, and `read_in_identity` that they are all the replica identity's.
	 */
	int			nread;
	bool		whole;
	bool		read_in_identity;
	Oid			readarrays[INDEX_MAX_KEYS];	/* the array type of each of those columns: a turn's rows are handed over a column an array (image_rows_rte) */
	MemoryContext dstmt_cxt;
	PlannedStmt *dstmt;			/* the join rows one row of it is in: the groups' columns, then what the aggregates take in */
	int			dstmt_generation;
	int			dstmt_params;
	/*
	 * An arm of a UNION ALL other than the first, the range table entry of its subquery (classify_union): its table's key is of the driving key's type and shows in the same hidden column, so a change to its row of key k is the driving key k, and the probe for k reads both arms.
	 */
	int			arm;
	/*
	 * An arm of a UNION other than the first (classify_union_distinct): its rows give the result's by their values in its targets, each a column of its table, corratts in the order of the driving key's columns. A change to one of its rows names the result rows it was and is by those values, the groups of a grouping by every column, and the probe for each reads every arm. ncorr, corr_in_identity, corr_logged and corrq are as a sublink's.
	 */
	bool		union_key;
	/*
	 * A sublink's or a UNION arm's table whose old rows the log need not hold (corr_in_identity false): the sublink's query, for the statement that says each of its rows' values on the equalities (kyber_corr_stmt), which a map the worker keeps is made from, and those values' binary forms.
	 */
	Query	   *corrq;
	MemoryContext corr_cxt;
	PlannedStmt *corr_stmt;
	int			corr_generation;
	int			corr_params;
	FmgrInfo	corrsend[INDEX_MAX_KEYS];
	FmgrInfo	corrrecv[INDEX_MAX_KEYS];
	Oid			corrioparam[INDEX_MAX_KEYS];
	bool		corrio_ready;
} DeltaSecondary;

/*
 * What runs and probes found of a classification, which no classification can see in the statement. Every such fact lives here and nowhere else: a classification made again that says the same takes all of it on (kyber_delta_succeed), and the marks from the classification a run made of its own (kyber_delta_take_marks), so a fact kept beside it would be lost each time the statement is classified again. A classification starts with nothing learned but its probations.
 */
typedef struct DeltaLearned
{
#ifdef KYBER_PROBATION
	int			probation;		/* how many more of its changes are run as well as worked out (kyber.delta_probation) */
	int			family_probation;	/* how many more outcomes a family probe builds are run as well, and held against what it worked out (kyber.delta_probation) */
#endif
	uint32		marks;			/* LEARNED_*: each only ever goes on */
} DeltaLearned;

/* Its probe's plan cannot serve several keys on one executor: its queries run. */
#define LEARNED_UNPROBEABLE		0x01
/* Its probes read through executors of their own, which only a capture sees. */
#define LEARNED_CAPTURE			0x02
/* Its family probe cannot be made, or failed: its queries are probed one at a time. */
#define LEARNED_FAMILY_OFF		0x04
/* Something else in the statement also scanned secondary s, a function's own query of it, which reads it under keys the path does not name (note_probe_run): a change to it runs. */
#define LEARNED_SEC_UNPROBEABLE(s)	((uint32) 0x100 << (s))
StaticAssertDecl(KYBER_DELTA_MAX_SEC <= 24, "a mark for each secondary fits in DeltaLearned.marks");

struct DeltaPlan
{
	MemoryContext cxt;
	uint64		gen;			/* tells this classification from any other */
	uint64		print;			/* what it says, as another process can compare it (kyber_delta_fingerprint); 0 until asked */
	/* What it was made from: the plan and the plan cache's analysis of it, which it serves while they last; NULL for a fresh parse's, tied to the kept plan the first time a batch finds that plan's analysis the same */
	SPIPlanPtr	plan;
	List	   *queries;		/* the plan source's query list when last found the same */
	int			generation;		/* the plan source's generation then */
	Query	   *source;		/* a copy of the rewritten query */
	Query	   *query;			/* the query classified and probed: the source with each SQL function in its FROM that Postgres inlines inlined (inline_calls) */
	int			outer;			/* the subquery/CTE RTE in FROM the driving table is in, in q's range table; 0 for none */
	int			outer_cte;		/* 1-based index into q->cteList when outer is RTE_CTE; 0 otherwise */
	int			rtindex;		/* the driving table's, in its query's range table: the subquery's/CTE's, where there is one */
	Oid			relid;
	int			ndriving;		/* the relations whose changes are its changes: the table, or each partition of a partitioned table */
	Oid		   *driving;
	Oid			keyindex;		/* its replica identity's index */
	bool		keyless;		/* a table with no such index whose every change is logged whole (REPLICA IDENTITY FULL): its key is every column, keyeq their equalities, and the rows under one key are copies of one row */
	TupleDesc	desc;			/* the table's, when classified */
	int			visible_ncols;	/* non-junk user columns returned to clients */
	int			ncols;			/* visible_ncols + list_length(extra_targets) */
	List	   *extra_targets;	/* hidden trailing Expr* (missing PK, resjunk ORDER BY, secondary PKs) */
	Oid		   *target_type;
	int16	   *target_len;
	bool	   *target_byval;
	int			nkeys;			/* the replica identity's columns: */
	AttrNumber	keyatts[INDEX_MAX_KEYS];	/* in the table, in the order of their numbers, as the observer writes keys */
	int			keycols[INDEX_MAX_KEYS];	/* in the result (visible or extra) */
	Oid			keytypes[INDEX_MAX_KEYS];
	FmgrInfo	keysend[INDEX_MAX_KEYS];	/* their send functions, once found */
	bool		keysend_ready;
	bool		keysend_pure;
	FmgrInfo	keyrecv[INDEX_MAX_KEYS];	/* their recv functions, for decoding held keys on secondary probes */
	Oid			keyioparam[INDEX_MAX_KEYS];
	bool		keyrecv_ready;
	int			nsort;
	int		   *sortcol;		/* each ORDER BY item's result column (visible or extra) */
	Oid		   *sortop;
	Oid		   *sortcoll;
	bool	   *nullsfirst;
	SortSupport order;			/* its comparators, made once, for a run's rows */
	Expr	   *limit;			/* its LIMIT, planned: a constant or one of its parameters; NULL for none */
	bool		window_total;	/* a LIMIT's window is the same rows however a run breaks its ties: its ORDER BY leaves no two rows tied (window_total) */
	/* Secondary joined tables probed on change */
	int			nsec;
	DeltaSecondary sec[KYBER_DELTA_MAX_SEC];
	/* The driving table as a joined one is (DeltaSecondary's image), for a statement whose groups are kept over its joins: its row whole, the columns the statement reads anywhere. `dimg_ok` says it could be made. */
	DeltaSecondary dimg;
	bool		dimg_ok;
	/* TOAST relation OIDs of driving/secondary tables (and partitions), ignored in Gear 2 ring delta checks. */
	int			ntoasts;
	Oid		   *toasts;
	/* The probe, once planned, in a memory of its own, and the generic plan it was planned beside */
	MemoryContext stmt_cxt;
	PlannedStmt *stmt;
	int			stmt_generation;
	int			stmt_params;
	/* The same, restricted to a set of keys by one array (kyber_probe_batch_stmt), of this type once known. */
	bool		batch_typed;
	Oid			batch_type;
	MemoryContext bstmt_cxt;
	PlannedStmt *bstmt;
	int			bstmt_generation;
	int			bstmt_params;
	/* The probe of a family (kyber_family_probe_stmt): over one row of parameters for each of its queries, by a key [0] or a set of keys by one array [1], planned as the probe is. */
	MemoryContext fstmt_cxt[2];
	PlannedStmt *fstmt[2];
	int			fstmt_generation[2];
	int			fstmt_params[2];
	/* The row just past a LIMIT's window (kyber_delta_edge_stmt), planned beside the kept plan */
	MemoryContext edge_cxt;
	PlannedStmt *edge_stmt;
	int			edge_generation;
	bool		edge_safe;		/* reading it raises nothing a run did not (edge_unsafe_walker) */
	/* Full seeding statement with extra_targets appended (only when extra_targets != NIL) */
	MemoryContext seed_cxt;
	PlannedStmt *seed_stmt;
	int			seed_generation;
	DeltaLearned learned;
	/* An aggregate statement's: its key is its GROUP BY's columns, a group's row under each, and no column for a statement that is one group */
	bool		grouped;
	bool		windowed;		/* a window statement's: grouped, its key the columns every window partitions by, each a partition's rows under it */
	Oid			keyeq[INDEX_MAX_KEYS];	/* each key column's grouping equality */
	bool		old_keyed;		/* every update and delete of the driving table logs the old row's key columns, by its replica identity */
	KyberMaintain *maintain;	/* what keeping its groups' aggregates takes (maintain.c); NULL for a statement whose groups are probed */
	/* Where the log does not say an old row's group (old_keyed is false): the replica identity's columns, by which the worker can remember which group each row is in (members); none where no identity says a row */
	int			nid;
	AttrNumber	idatts[INDEX_MAX_KEYS];
	Oid			idtypes[INDEX_MAX_KEYS];
	FmgrInfo	idsend[INDEX_MAX_KEYS];
	bool		idsend_ready;
	MemoryContext members_cxt;	/* the statement that reads every row's identity and group, planned as the probe is */
	PlannedStmt *members_stmt;
	int			members_generation;
	int			members_params;
	/* The statement a fold reads a group's rows with, planned as the probe is */
	MemoryContext input_cxt;
	PlannedStmt *input_stmt;
	int			input_generation;
	/* The same for a group whose key has NULLs, where the columns `null_mask` names are tested IS NULL: the one such statement used last. */
	MemoryContext null_cxt;
	PlannedStmt *null_stmt;
	int			null_generation;
	int			null_params;
	uint32		null_mask;
	int			input_params;
	/* And the statement a fold of every group reads: each row's input columns and then its grouping columns */
	MemoryContext whole_cxt;
	PlannedStmt *whole_stmt;
	int			whole_generation;
	int			whole_params;
};

/* A plan's probe made ready for a batch: what the merge compares by, and how a change's key is made. */
struct DeltaEval
{
	DeltaPlan  *plan;
	KyberMembers *members;		/* the query's whose turn it is: which group each row is in, where the log does not say; NULL for none held */
	bool		missed;			/* a change's old group was not known, and members would have said */
	KyberMembers **corr;		/* the query's whose turn it is, per secondary: a sublink table's rows' values on its equalities, where the log does not say an old row's; NULL for none held */
	bool		corr_missed;	/* a change's old values were not known, and a map would have said */
	bool		image_moved;	/* a change to a joined table of an aggregate statement took its row out of join rows it was in: a deletion, or an update of a column the joins and WHERE read */
	List	   *keyed;			/* the changes `keys` was made for */
	KyberChangeKeys keys;
	ExprContext *econtext;
	ExprState  *limit;
	SortSupport ssup;
	ParamListInfo params;
	FmgrInfo   *input;
	Oid		   *ioparams;
	MemoryContext param_cxt;
	StringInfo	key;
};

static uint64 next_gen = 1;

#ifdef KYBER_FAULTS
int			kyber_delta_faults_left = 0;
#endif

/* ---------------------------------------------------------------------------------------------
 * Changes
 */

static MemoryContext change_cxt = NULL;
static Size change_bytes = 0;

/*
 * A copy of a decoded tuple that outlives the replay: a value decoding reassembled from its TOAST
 * chunks is a pointer into the replay's memory, so it comes inline. An unchanged TOASTed value stays
 * a pointer, which says only that the value is not in the change.
 */
static HeapTuple
flat_copy(HeapTuple tuple, TupleDesc desc)
{
	Datum	   *values;
	bool	   *nulls;
	List	   *flattened = NIL;
	HeapTuple	out;
	int			i;

	if (!HeapTupleHasExternal(tuple))
		return heap_copytuple(tuple);
	values = palloc(sizeof(Datum) * desc->natts);
	nulls = palloc(sizeof(bool) * desc->natts);
	heap_deform_tuple(tuple, desc, values, nulls);
	for (i = 0; i < desc->natts; i++)
		if (!nulls[i] && TupleDescAttr(desc, i)->attlen == -1 && VARATT_IS_EXTERNAL_INDIRECT(DatumGetPointer(values[i])))
		{
			values[i] = PointerGetDatum(detoast_external_attr((struct varlena *) DatumGetPointer(values[i])));
			flattened = lappend(flattened, DatumGetPointer(values[i]));
		}
	out = flattened != NIL ? heap_form_tuple(desc, values, nulls) : heap_copytuple(tuple);
	/* The tuple holds its own copy of each, and the context they were made in outlives every change. */
	list_free_deep(flattened);
	pfree(values);
	pfree(nulls);
	return out;
}

KyberChange *
kyber_change_make(TupleDesc desc, HeapTuple newt, HeapTuple oldt, bool insert, bool whole_old, TransactionId xid, XLogRecPtr lsn)
{
	MemoryContext old;
	KyberChange *c;

	if (change_cxt == NULL)
		change_cxt = AllocSetContextCreate(TopMemoryContext, "kyber changes", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(change_cxt);
	c = palloc0(sizeof(KyberChange));
	c->refs = 1;
	c->xid = xid;
	c->lsn = lsn;
	c->insert = insert;
	c->whole_old = whole_old && oldt != NULL;
	c->newt = newt ? flat_copy(newt, desc) : NULL;
	c->oldt = oldt ? flat_copy(oldt, desc) : NULL;
	c->size = sizeof(KyberChange) + (c->newt ? HEAPTUPLESIZE + c->newt->t_len : 0) + (c->oldt ? HEAPTUPLESIZE + c->oldt->t_len : 0);
	change_bytes += c->size;
	MemoryContextSwitchTo(old);
	return c;
}

void
kyber_change_release(KyberChange *c)
{
	if (--c->refs > 0)
		return;
	change_bytes -= c->size;
	if (c->newt)
		heap_freetuple(c->newt);
	if (c->oldt)
		heap_freetuple(c->oldt);
	pfree(c);
}

Size
kyber_change_bytes(void)
{
	return change_bytes;
}

/* ---------------------------------------------------------------------------------------------
 * Classification
 */

/* Forward declarations for eager keysend setup in classify(). */
static void ready_keysend(DeltaPlan *p);
static bool equal_is_identical(Oid type, int32 typmod, Oid collation);
static void ready_sec_keysend(DeltaPlan *p, DeltaSecondary *sec);

/* A table whose every change reaches the decoder: a logged one, or an unlogged one with kyber.track's triggers (track.c), whose rows come whole. */
static bool
changes_decoded(Relation rel)
{
	return rel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT ||
		(rel->rd_rel->relpersistence == RELPERSISTENCE_UNLOGGED && kyber_track_captures(rel));
}

/* The index whose columns are the replica identity's: the identity index, or for FULL the primary key. */
static Oid
identity_index(Relation rel)
{
	Oid			index;

	(void) RelationGetIndexList(rel);
	index = RelationGetReplicaIndex(rel);
	if (!OidIsValid(index) && rel->rd_rel->relreplident == REPLICA_IDENTITY_FULL)
		index = rel->rd_pkindex;
	return index;
}

typedef struct CountRel
{
	Oid			relid;
	int			n;
} CountRel;

/* How many times a table appears in a query: its subqueries, sublinks and policies included. */
static bool
count_rel_walker(Node *node, void *context)
{
	CountRel   *c = context;

	if (node == NULL)
		return false;
	if (IsA(node, RangeTblEntry))
	{
		RangeTblEntry *rte = (RangeTblEntry *) node;

		if (rte->rtekind == RTE_RELATION && rte->relid == c->relid)
			c->n++;
		return false;
	}
	if (IsA(node, Query))
		return query_tree_walker((Query *) node, count_rel_walker, context, QTW_EXAMINE_RTES_BEFORE);
	return expression_tree_walker(node, count_rel_walker, context);
}

/* The tables no outer join can fill with nulls: a restriction on one's rows is a restriction on the result's. */
static void
preserved_rels(Node *node, List **out)
{
	if (node == NULL)
		return;
	if (IsA(node, FromExpr))
	{
		ListCell   *lc;

		foreach(lc, ((FromExpr *) node)->fromlist)
			preserved_rels(lfirst(lc), out);
	}
	else if (IsA(node, RangeTblRef))
		*out = lappend_int(*out, ((RangeTblRef *) node)->rtindex);
	else if (IsA(node, JoinExpr))
	{
		JoinExpr   *j = (JoinExpr *) node;

		if (j->jointype == JOIN_INNER || j->jointype == JOIN_LEFT)
			preserved_rels(j->larg, out);
		if (j->jointype == JOIN_INNER || j->jointype == JOIN_RIGHT)
			preserved_rels(j->rarg, out);
	}
}

/* What a column of a subquery in FROM is, as its target: the driving table's column it shows as it is, or 0. */
static AttrNumber
through(Query *sq, int rtindex, AttrNumber attv)
{
	TargetEntry *tle = get_tle_by_resno(sq->targetList, attv);
	Var		   *var;

	if (tle == NULL || tle->resjunk || !IsA(tle->expr, Var))
		return 0;
	var = (Var *) tle->expr;
	return var->varno == rtindex && var->varlevelsup == 0 ? var->varattno : 0;
}

/* The result column that is exactly this column of the driving table, directly or through the subquery it is in, or -1. */
static int
target_of(Query *q, int outer, Query *dq, int rtindex, AttrNumber att)
{
	ListCell   *lc;
	int			col = 0;

	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);
		Var		   *var = (Var *) tle->expr;

		if (tle->resjunk)
			continue;
		if (IsA(var, Var) && var->varlevelsup == 0 &&
			(outer == 0 ? var->varno == rtindex && var->varattno == att : var->varno == outer && var->varattno > 0 && through(dq, rtindex, var->varattno) == att))
			return col;
		col++;
	}
	return -1;
}

/* An equality a WHERE pins a column of the driving table with, to a constant or a parameter. */
typedef struct Pin
{
	AttrNumber	att;
	Oid			opno;
} Pin;

/* The equalities among these quals that pin a column of the driving table: its own Vars, or with `sq`, the columns of the subquery `varno` that show one as it is. */
static List *
pins_of(List *quals, Query *sq, int varno, int rtindex)
{
	List	   *pins = NIL;
	ListCell   *qc;

	foreach(qc, quals)
	{
		OpExpr	   *op = lfirst(qc);
		int			side;

		if (!IsA(op, OpExpr) || list_length(op->args) != 2)
			continue;
		for (side = 0; side < 2; side++)
		{
			Node	   *operand = list_nth(op->args, side);
			Node	   *other = list_nth(op->args, 1 - side);
			Var		   *var;
			AttrNumber	att = 0;

			if (operand && IsA(operand, RelabelType))
				operand = (Node *) ((RelabelType *) operand)->arg;
			if (other && IsA(other, RelabelType))
				other = (Node *) ((RelabelType *) other)->arg;
			if (operand == NULL || !IsA(operand, Var) || other == NULL || !(IsA(other, Const) || IsA(other, Param)))
				continue;
			var = (Var *) operand;
			if (var->varlevelsup != 0 || var->varattno <= 0)
				continue;
			if (sq == NULL && var->varno == rtindex)
				att = var->varattno;
			else if (sq != NULL && var->varno == varno)
				att = through(sq, rtindex, var->varattno);
			if (att > 0)
			{
				Pin		   *pin = palloc(sizeof(Pin));

				pin->att = att;
				pin->opno = op->opno;
				pins = lappend(pins, pin);
			}
		}
	}
	return pins;
}

/*
 * Whether a unique index of the driving table has every key column pinned by an equality in the WHERE to a constant or a parameter, the subquery's it is in or the statement's through it: at most one row. A run answers such a statement as cheaply as a probe, with nothing to merge, order or window; this decides only which way a query goes, never what it delivers.
 */
static bool
one_row(Query *q, int outer, Query *dq, int rtindex, Relation rel)
{
	List	   *pins = pins_of(make_ands_implicit((Expr *) dq->jointree->quals), NULL, 0, rtindex);
	List	   *indexes = RelationGetIndexList(rel);
	ListCell   *lc;
	bool		found = false;

	if (outer != 0)
		pins = list_concat(pins, pins_of(make_ands_implicit((Expr *) q->jointree->quals), dq, outer, rtindex));
	foreach(lc, indexes)
	{
		Relation	index = index_open(lfirst_oid(lc), AccessShareLock);
		Form_pg_index form = index->rd_index;
		bool		all = form->indisunique && form->indimmediate && form->indisvalid &&
			heap_attisnull(index->rd_indextuple, Anum_pg_index_indpred, NULL) &&
			heap_attisnull(index->rd_indextuple, Anum_pg_index_indexprs, NULL);
		int			k;

		for (k = 0; all && k < form->indnkeyatts; k++)
		{
			ListCell   *pc;
			bool		pinned = false;

			foreach(pc, pins)
			{
				Pin		   *pin = lfirst(pc);

				if (pin->att == form->indkey.values[k] && get_op_opfamily_strategy(pin->opno, index->rd_opfamily[k]) == BTEqualStrategyNumber)
					pinned = true;
			}
			all = pinned;
		}
		index_close(index, AccessShareLock);
		if (all)
		{
			found = true;
			break;
		}
	}
	list_free(indexes);
	return found;
}

/* Whether two tables' rows are read by the same column numbers, as the same types. */
static bool
same_shape(TupleDesc a, TupleDesc b)
{
	int			i;

	if (a->natts != b->natts)
		return false;
	for (i = 0; i < a->natts; i++)
	{
		Form_pg_attribute x = TupleDescAttr(a, i);
		Form_pg_attribute y = TupleDescAttr(b, i);

		if (x->atttypid != y->atttypid || x->atttypmod != y->atttypmod || x->attisdropped != y->attisdropped ||
			x->attcollation != y->attcollation || x->attlen != y->attlen || x->attbyval != y->attbyval || x->attalign != y->attalign)
			return false;
	}
	return true;
}

/*
 * Whether a partition's changes carry the key the classification reads: an update logs the old row's identity only when the identity's own columns change, and a delete only those, so a key column outside the identity changes with no old key to probe for, and the old row would stay. Under FULL the old row is whole; NOTHING logs none.
 */
static bool
logs_key(Relation part, int nkeys, const AttrNumber *keyatts)
{
	Oid			ri;
	Relation	index;
	bool		all = true;
	int			k;
	int			c;

	if (part->rd_rel->relreplident == REPLICA_IDENTITY_FULL)
		return true;
	if (part->rd_rel->relreplident == REPLICA_IDENTITY_NOTHING)
		return false;
	(void) RelationGetIndexList(part);
	ri = RelationGetReplicaIndex(part);
	if (!OidIsValid(ri))
		return false;
	index = index_open(ri, AccessShareLock);
	for (k = 0; all && k < nkeys; k++)
	{
		bool		found = false;

		for (c = 0; c < index->rd_index->indnkeyatts; c++)
			if (index->rd_index->indkey.values[c] == keyatts[k])
				found = true;
		all = found;
	}
	index_close(index, AccessShareLock);
	return all;
}

/*
 * The relations a driving table's changes come from: the table itself, or every partition with storage of a partitioned table, sorted, each with the table's own columns, by the same numbers, as `desc` has them. A partition of another shape, or one whose rows decoding does not see (a foreign table's), and NIL: its changes could not be read by the classification's numbers.
 */
static List *
driving_relations(Relation rel, int nkeys, const AttrNumber *keyatts, bool *keyed)
{
	List	   *all;
	List	   *out = NIL;
	ListCell   *lc;

	if (keyed != NULL)
		*keyed = nkeys == 0 || rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE || logs_key(rel, nkeys, keyatts);
	if (rel->rd_rel->relkind != RELKIND_PARTITIONED_TABLE)
		return list_make1_oid(RelationGetRelid(rel));
	all = find_all_inheritors(RelationGetRelid(rel), AccessShareLock, NULL);
	foreach(lc, all)
	{
		Oid			child = lfirst_oid(lc);
		char		kind = get_rel_relkind(child);
		Relation	part;
		bool		same;
		int			i;

		if (kind == RELKIND_PARTITIONED_TABLE)
			continue;
		if (kind != RELKIND_RELATION)
		{
			list_free(out);
			return NIL;
		}
		part = table_open(child, NoLock);
		same = changes_decoded(part) && same_shape(RelationGetDescr(part), RelationGetDescr(rel));
		/* A partition's columns are its table's by name: the same names at the same numbers, or a change's columns are not where the classification reads them. */
		for (i = 0; same && i < RelationGetDescr(rel)->natts; i++)
			same = TupleDescAttr(RelationGetDescr(rel), i)->attisdropped ||
				strcmp(NameStr(TupleDescAttr(RelationGetDescr(part), i)->attname), NameStr(TupleDescAttr(RelationGetDescr(rel), i)->attname)) == 0;
		/* A group's key need not be in a partition's replica identity: where it is not in one, no partition's changes are taken to carry it. */
		if (keyed == NULL)
			same = same && logs_key(part, nkeys, keyatts);
		else if (nkeys > 0 && same && !logs_key(part, nkeys, keyatts))
			*keyed = false;
		table_close(part, NoLock);
		if (!same)
		{
			list_free(out);
			return NIL;
		}
		out = lappend_oid(out, child);
	}
	list_free(all);
	list_sort(out, list_oid_cmp);
	return out;
}

/* Adds an expression to p->extra_targets (deduplicating equal expressions) and returns its 0-based column index in the slot. */
static int
add_extra_target(DeltaPlan *p, Expr *expr)
{
	ListCell   *lc;
	int			idx = 0;

	foreach(lc, p->extra_targets)
	{
		if (equal(lfirst(lc), expr))
			return p->visible_ncols + idx;
		idx++;
	}
	p->extra_targets = lappend(p->extra_targets, copyObject(expr));
	return p->visible_ncols + idx;
}

/* Finds the 1-based target column of subquery/CTE `dq` that directly exposes `rtindex.att`, or 0. */
static AttrNumber
subquery_col_of(Query *dq, int rtindex, AttrNumber att)
{
	ListCell   *lc;

	foreach(lc, dq->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);

		if (tle->resjunk)
			continue;
		if (through(dq, rtindex, tle->resno) == att)
			return tle->resno;
	}
	return 0;
}

/* Counts RTE_CTE references to `ctename` in `q` at any nesting depth (subqueries, other CTEs, and policies included). */
typedef struct CountCte
{
	const char *name;
	int			level;
	int			n;
} CountCte;

static bool
count_cte_walker(Node *node, void *context)
{
	CountCte   *c = context;

	if (node == NULL)
		return false;
	if (IsA(node, RangeTblEntry))
	{
		RangeTblEntry *rte = (RangeTblEntry *) node;

		if (rte->rtekind == RTE_CTE && (int) rte->ctelevelsup == c->level && rte->ctename && strcmp(rte->ctename, c->name) == 0)
			c->n++;
		return false;
	}
	if (IsA(node, Query))
	{
		c->level++;
		(void) query_tree_walker((Query *) node, count_cte_walker, context, QTW_EXAMINE_RTES_BEFORE);
		c->level--;
		return false;
	}
	return expression_tree_walker(node, count_cte_walker, context);
}

/* Whether an expression tree references top-level varno `target`. */
typedef struct VarnoCheck
{
	int			target;
	int			level;
	bool		found;
} VarnoCheck;

static bool
varno_used_walker(Node *node, void *context)
{
	VarnoCheck *vc = context;

	if (node == NULL || vc->found)
		return false;
	if (IsA(node, Var))
	{
		Var		   *v = (Var *) node;

		if ((int) v->varlevelsup == vc->level && v->varno == vc->target)
		{
			vc->found = true;
			return true;
		}
		return false;
	}
	if (IsA(node, Query))
	{
		vc->level++;
		(void) query_tree_walker((Query *) node, varno_used_walker, context, 0);
		vc->level--;
		return vc->found;
	}
	return expression_tree_walker(node, varno_used_walker, context);
}

static bool
expr_uses_varno(Node *node, int rtindex)
{
	VarnoCheck	vc = {rtindex, 0, false};

	(void) varno_used_walker(node, &vc);
	return vc.found;
}

/* Walks a join tree to find secondary joined RTEs: inner-joined (`inner_out`) and outer-nullable (`nullable_out`). */
static void
secondary_rels(Node *node, bool under_nullable, List **inner_out, List **nullable_out)
{
	if (node == NULL)
		return;
	if (IsA(node, FromExpr))
	{
		ListCell   *lc;

		foreach(lc, ((FromExpr *) node)->fromlist)
			secondary_rels(lfirst(lc), under_nullable, inner_out, nullable_out);
	}
	else if (IsA(node, RangeTblRef))
	{
		int			rt = ((RangeTblRef *) node)->rtindex;

		if (under_nullable)
			*nullable_out = lappend_int(*nullable_out, rt);
		else
			*inner_out = lappend_int(*inner_out, rt);
	}
	else if (IsA(node, JoinExpr))
	{
		JoinExpr   *j = (JoinExpr *) node;

		if (j->jointype == JOIN_INNER)
		{
			secondary_rels(j->larg, under_nullable, inner_out, nullable_out);
			secondary_rels(j->rarg, under_nullable, inner_out, nullable_out);
		}
		else if (j->jointype == JOIN_LEFT)
		{
			secondary_rels(j->larg, under_nullable, inner_out, nullable_out);
			secondary_rels(j->rarg, true, inner_out, nullable_out);
		}
		else if (j->jointype == JOIN_RIGHT)
		{
			secondary_rels(j->larg, true, inner_out, nullable_out);
			secondary_rels(j->rarg, under_nullable, inner_out, nullable_out);
		}
	}
}

/* Whether this table can drive: each result row comes from one row of it. Missing key columns are appended to p->extra_targets. */
static bool
classify_driving(DeltaPlan *p, Query *q, int outer, int outer_cte, Query *dq, int rtindex)
{
	RangeTblEntry *rte = rt_fetch(rtindex, dq->rtable);
	Relation	rel;
	Relation	index;
	Oid			identity;
	CountRel	count;
	bool		ok;
	bool		keyless;
	int			saved_extra = list_length(p->extra_targets);
	int			i;

	if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
		return false;
	count.relid = rte->relid;
	count.n = 0;
	(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
	if (count.n != 1)
		return false;
	rel = table_open(rte->relid, AccessShareLock);
	identity = identity_index(rel);
	/* A table with no key whose changes are logged whole is keyed by every column: a partitioned table's partitions each so logged (driving_relations). */
	keyless = !OidIsValid(identity) && (rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE || rel->rd_rel->relreplident == REPLICA_IDENTITY_FULL);
	/* A partitioned table's rows are its partitions', each of its shape; an inheritance child's need not be its parent's. */
	ok = changes_decoded(rel) && (OidIsValid(identity) || keyless) && !one_row(q, outer, dq, rtindex, rel) &&
		(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? rte->inh : !(rte->inh && rel->rd_rel->relhassubclass));
	/* Its key is each column it stores, in their order, by an equality under which equal values are the same bytes: two rows of the same key are copies of one row, and a probe for it returns each. */
	if (ok && keyless)
	{
		TupleDesc	desc = RelationGetDescr(rel);

		p->nkeys = 0;
		for (i = 0; ok && i < desc->natts; i++)
		{
			Form_pg_attribute a = TupleDescAttr(desc, i);
			TypeCacheEntry *tc;

			if (a->attisdropped)
				continue;
#if PG_VERSION_NUM >= 180000
			if (a->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL)
				continue;
#endif
			tc = lookup_type_cache(a->atttypid, TYPECACHE_EQ_OPR);
			ok = p->nkeys < INDEX_MAX_KEYS && OidIsValid(tc->eq_opr) && equal_is_identical(a->atttypid, a->atttypmod, a->attcollation);
			if (ok)
			{
				p->keyatts[p->nkeys] = a->attnum;
				p->keyeq[p->nkeys] = tc->eq_opr;
				p->nkeys++;
			}
		}
		ok = ok && p->nkeys > 0;
	}
	else if (ok)
	{
		index = index_open(identity, AccessShareLock);
		ok = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
		p->nkeys = ok ? index->rd_index->indnkeyatts : 0;
		/* A row's key is its columns in the order of their numbers, whatever the index's: as the observer writes the keys a read set holds, which every change is matched against. */
		for (i = 0; i < p->nkeys; i++)
		{
			AttrNumber	att = index->rd_index->indkey.values[i];
			int			at = i;

			if (att <= 0)
				ok = false;
			for (; at > 0 && p->keyatts[at - 1] > att; at--)
				p->keyatts[at] = p->keyatts[at - 1];
			p->keyatts[at] = att;
		}
		index_close(index, AccessShareLock);
	}
	/* The relations its changes come from, each of whose changes carries the key. */
	if (ok)
	{
		List	   *rels = driving_relations(rel, p->nkeys, p->keyatts, NULL);
		ListCell   *lc;

		ok = rels != NIL;
		p->ndriving = list_length(rels);
		p->driving = palloc(sizeof(Oid) * Max(p->ndriving, 1));
		foreach(lc, rels)
			p->driving[foreach_current_index(lc)] = lfirst_oid(lc);
		list_free(rels);
	}
	for (i = 0; ok && i < p->nkeys; i++)
	{
		/* Two keys of the same bytes are one row only where a value's binary form says all its equality reads: a built-in type's does, and an enum's; a database's own type need not. */
		Form_pg_attribute a = TupleDescAttr(RelationGetDescr(rel), p->keyatts[i] - 1);
		Oid			base;

		p->keytypes[i] = a->atttypid;
		base = getBaseType(p->keytypes[i]);
		if (base >= FirstNormalObjectId && !type_is_enum(base))
		{
			ok = false;
			break;
		}
		p->keycols[i] = target_of(q, outer, dq, rtindex, p->keyatts[i]);
		if (p->keycols[i] < 0)
		{
			if (outer == 0)
			{
				Var		   *v = makeVar(rtindex, p->keyatts[i], a->atttypid, a->atttypmod, a->attcollation, 0);

				p->keycols[i] = add_extra_target(p, (Expr *) v);
			}
			else
			{
				AttrNumber	sub_att = subquery_col_of(dq, rtindex, p->keyatts[i]);

				if (sub_att > 0)
				{
					Var		   *v = makeVar(outer, sub_att, a->atttypid, a->atttypmod, a->attcollation, 0);

					p->keycols[i] = add_extra_target(p, (Expr *) v);
				}
				else
					ok = false;
			}
		}
	}
	if (ok)
	{
		p->relid = rte->relid;
		p->outer = outer;
		p->outer_cte = outer_cte;
		p->rtindex = rtindex;
		p->keyindex = identity;
		p->keyless = keyless;
		p->desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
	}
	else if (list_length(p->extra_targets) > saved_extra)
		p->extra_targets = list_truncate(p->extra_targets, saved_extra);
	table_close(rel, AccessShareLock);
	return ok;
}

/* Collects enclosing outer-join rtindexes that can NULL `target_rt`, and reports whether any enclosing qual above its nulling join references `target_rt`. */
static bool
analyze_sec_join(Node *node, int target_rt, Bitmapset **nulling_out, bool *seen_null_join, bool *outer_ref_out)
{
	if (node == NULL)
		return false;
	if (IsA(node, RangeTblRef))
		return ((RangeTblRef *) node)->rtindex == target_rt;
	if (IsA(node, FromExpr))
	{
		FromExpr   *f = (FromExpr *) node;
		ListCell   *lc;
		bool		found = false;

		foreach(lc, f->fromlist)
			if (analyze_sec_join(lfirst(lc), target_rt, nulling_out, seen_null_join, outer_ref_out))
				found = true;
		if (found && *seen_null_join && f->quals != NULL && expr_uses_varno(f->quals, target_rt))
			*outer_ref_out = true;
		return found;
	}
	if (IsA(node, JoinExpr))
	{
		JoinExpr   *j = (JoinExpr *) node;
		bool		in_l = analyze_sec_join(j->larg, target_rt, nulling_out, seen_null_join, outer_ref_out);
		bool		in_r = !in_l && analyze_sec_join(j->rarg, target_rt, nulling_out, seen_null_join, outer_ref_out);

		if (!in_l && !in_r)
			return false;
		if (*seen_null_join && j->quals != NULL && expr_uses_varno(j->quals, target_rt))
			*outer_ref_out = true;
		if ((in_r && (j->jointype == JOIN_LEFT || j->jointype == JOIN_FULL)) ||
			(in_l && (j->jointype == JOIN_RIGHT || j->jointype == JOIN_FULL)))
		{
			if (nulling_out && j->rtindex > 0)
				*nulling_out = bms_add_member(*nulling_out, j->rtindex);
			*seen_null_join = true;
		}
		return true;
	}
	return false;
}

/* Classifies secondary joined tables in `q` whose changes can be probed to find affected driving keys. */
static void
classify_secondaries(DeltaPlan *p, Query *q)
{
	List	   *inner = NIL;
	List	   *nullable = NIL;
	ListCell   *lc;
	int			pass;

	if (p->outer != 0 || p->outer_cte != 0)
		return;
	secondary_rels((Node *) q->jointree, false, &inner, &nullable);
	for (pass = 0; pass < 2; pass++)
	{
		List	   *list = pass == 0 ? inner : nullable;
		bool		is_nullable = pass == 1;

		foreach(lc, list)
		{
			int			rt = lfirst_int(lc);
			RangeTblEntry *rte;
			Relation	rel;
			Relation	index;
			Oid			identity;
			CountRel	count;
			DeltaSecondary s;
			Bitmapset  *nulling = NULL;
			bool		seen_null_join = false;
			bool		outer_ref = false;
			bool		ok;
			int			saved_extra;
			int			i;

			if (rt == p->rtindex || p->nsec >= KYBER_DELTA_MAX_SEC)
				continue;
			rte = rt_fetch(rt, q->rtable);
			if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
				continue;
			(void) analyze_sec_join((Node *) q->jointree, rt, &nulling, &seen_null_join, &outer_ref);
			/* On the nullable side of a LEFT/RIGHT join, any enclosing JoinExpr->quals or WHERE referencing this table (e.g. anti-join IS NULL) can hide rows on insert. */
			if (is_nullable && outer_ref)
			{
				bms_free(nulling);
				continue;
			}
			count.relid = rte->relid;
			count.n = 0;
			(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
			if (count.n != 1)
			{
				bms_free(nulling);
				continue;
			}
			memset(&s, 0, sizeof(s));
			saved_extra = list_length(p->extra_targets);
			rel = table_open(rte->relid, AccessShareLock);
			identity = identity_index(rel);
			ok = rel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT && OidIsValid(identity) &&
				(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? rte->inh : !(rte->inh && rel->rd_rel->relhassubclass));
			if (ok)
			{
				index = index_open(identity, AccessShareLock);
				ok = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
				s.nkeys = ok ? index->rd_index->indnkeyatts : 0;
				for (i = 0; i < s.nkeys; i++)
				{
					AttrNumber	att = index->rd_index->indkey.values[i];
					int			at = i;

					if (att <= 0)
						ok = false;
					for (; at > 0 && s.keyatts[at - 1] > att; at--)
						s.keyatts[at] = s.keyatts[at - 1];
					s.keyatts[at] = att;
				}
				index_close(index, AccessShareLock);
			}
			if (ok)
			{
				List	   *rels = driving_relations(rel, s.nkeys, s.keyatts, NULL);
				ListCell   *rc;

				ok = rels != NIL;
				s.nrels = list_length(rels);
				s.rels = palloc(sizeof(Oid) * Max(s.nrels, 1));
				foreach(rc, rels)
					s.rels[foreach_current_index(rc)] = lfirst_oid(rc);
				list_free(rels);
			}
			for (i = 0; ok && i < s.nkeys; i++)
			{
				Form_pg_attribute a = TupleDescAttr(RelationGetDescr(rel), s.keyatts[i] - 1);
				Oid			base;

				s.keytypes[i] = a->atttypid;
				base = getBaseType(s.keytypes[i]);
				if (base >= FirstNormalObjectId && !type_is_enum(base))
				{
					ok = false;
					break;
				}
				s.keycols[i] = target_of(q, 0, q, rt, s.keyatts[i]);
				if (s.keycols[i] < 0)
				{
					Var		   *v = makeVar(rt, s.keyatts[i], a->atttypid, a->atttypmod, a->attcollation, 0);

#if PG_VERSION_NUM >= 160000
					v->varnullingrels = bms_copy(nulling);
#endif
					s.keycols[i] = add_extra_target(p, (Expr *) v);
				}
			}
			if (ok)
			{
				s.rtindex = rt;
				s.relid = rte->relid;
				s.keyindex = identity;
				s.desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
				p->sec[p->nsec++] = s;
			}
			else if (list_length(p->extra_targets) > saved_extra)
				p->extra_targets = list_truncate(p->extra_targets, saved_extra);
			bms_free(nulling);
			table_close(rel, AccessShareLock);
		}
	}
	list_free(inner);
	list_free(nullable);
}

/*
 * The sublinks of a statement's level that keep a row only where they are true, so that false and null keep the same rows: those its WHERE, its joins' conditions or the driving table's policies reach through AND and OR alone.
 */
static void
positive_sublinks(Node *node, List **out)
{
	ListCell   *lc;

	check_stack_depth();
	if (node == NULL)
		return;
	if (IsA(node, List))
	{
		foreach(lc, (List *) node)
			positive_sublinks(lfirst(lc), out);
	}
	else if (IsA(node, FromExpr))
	{
		positive_sublinks((Node *) ((FromExpr *) node)->fromlist, out);
		positive_sublinks(((FromExpr *) node)->quals, out);
	}
	else if (IsA(node, JoinExpr))
	{
		positive_sublinks(((JoinExpr *) node)->larg, out);
		positive_sublinks(((JoinExpr *) node)->rarg, out);
		positive_sublinks(((JoinExpr *) node)->quals, out);
	}
	else if (IsA(node, BoolExpr) && ((BoolExpr *) node)->boolop != NOT_EXPR)
		positive_sublinks((Node *) ((BoolExpr *) node)->args, out);
	else if (IsA(node, SubLink))
		*out = lappend(*out, node);
}

/* The sublinks a statement evaluates at its own level, in what `node` holds: one inside another's query is that query's. */
static bool
collect_sublinks(Node *node, void *context)
{
	List	  **out = context;

	if (node == NULL)
		return false;
	if (IsA(node, SubLink))
	{
		*out = lappend(*out, node);
		return false;
	}
	if (IsA(node, Query))
		return false;
	return expression_tree_walker(node, collect_sublinks, context);
}

/* A Var under any relabeling, or NULL. */
static Var *
plain_var(Expr *e)
{
	while (e != NULL && IsA(e, RelabelType))
		e = ((RelabelType *) e)->arg;
	return e != NULL && IsA(e, Var) ? (Var *) e : NULL;
}

/* One equality between a column of a sublink's table and one of the driving table's, the driving table's side first. */
typedef struct CorrPair
{
	Expr	   *drv;
	int			drv_level;		/* the driving table's level where the equality is written */
	Expr	   *inner;
	Oid			op;
	Oid			coll;
	AttrNumber	att;
} CorrPair;

/* Whether an equality is between a strict, mergejoinable operator's two sides as `out` puts them: a column of the driving table at drv_level and one of the sublink's table, `trt`, at its own. */
static bool
corr_sides(DeltaPlan *p, Expr *l, Expr *r, Oid opno, Oid coll, int drv_level, int trt, CorrPair *out)
{
	Var		   *lv = plain_var(l);
	Var		   *rv = plain_var(r);

	if (lv == NULL || rv == NULL || lv->varno != p->rtindex || lv->varlevelsup != drv_level || lv->varattno <= 0 ||
		rv->varno != trt || rv->varlevelsup != 0 || rv->varattno <= 0 ||
		!op_mergejoinable(opno, exprType((Node *) l)) || !op_strict(opno))
		return false;
	out->drv = l;
	out->drv_level = drv_level;
	out->inner = r;
	out->op = opno;
	out->coll = coll;
	out->att = rv->varattno;
	return true;
}

/* An equality of the sublink's WHERE, written either way round. */
static bool
corr_where(DeltaPlan *p, Node *qual, int trt, CorrPair *out)
{
	OpExpr	   *op = (OpExpr *) qual;
	Oid			commuted;

	if (!IsA(qual, OpExpr) || list_length(op->args) != 2)
		return false;
	if (corr_sides(p, linitial(op->args), lsecond(op->args), op->opno, op->inputcollid, 1, trt, out))
		return true;
	commuted = get_commutator(op->opno);
	return OidIsValid(commuted) && corr_sides(p, lsecond(op->args), linitial(op->args), commuted, op->inputcollid, 1, trt, out);
}

/* The sublink's output in place of each parameter that stands for it in its comparison. */
static Node *
sublink_output_mutator(Node *node, void *context)
{
	if (node == NULL)
		return NULL;
	if (IsA(node, Param) && ((Param *) node)->paramkind == PARAM_SUBLINK)
	{
		TargetEntry *tle = get_tle_by_resno((List *) context, ((Param *) node)->paramid);

		return tle ? (Node *) copyObject(tle->expr) : node;
	}
	return expression_tree_mutator(node, sublink_output_mutator, context);
}

/* An equality of an IN's comparison: the statement's side on the left, the sublink's output on the right. */
static bool
corr_in(DeltaPlan *p, Query *sub, Node *test, int trt, CorrPair *out)
{
	OpExpr	   *op = (OpExpr *) test;

	if (!IsA(test, OpExpr) || list_length(op->args) != 2)
		return false;
	return corr_sides(p, linitial(op->args), (Expr *) sublink_output_mutator(lsecond(op->args), sub->targetList), op->opno, op->inputcollid, 0, trt, out);
}

/* A level's driving column at level 0, or the sublink table's column a parameter. */
typedef struct CorrSwap
{
	int			varno;
	int			level;
	int			param;			/* 0 to move the Var to level 0 */
} CorrSwap;

static Node *
corr_mutator(Node *node, void *context)
{
	CorrSwap   *c = context;

	if (node == NULL)
		return NULL;
	if (IsA(node, Var) && ((Var *) node)->varno == c->varno && ((Var *) node)->varlevelsup == c->level)
	{
		Var		   *v = (Var *) node;

		if (c->param > 0)
		{
			Param	   *pm = makeNode(Param);

			pm->paramkind = PARAM_EXTERN;
			pm->paramid = c->param;
			pm->paramtype = v->vartype;
			pm->paramtypmod = v->vartypmod;
			pm->paramcollid = v->varcollid;
			pm->location = -1;
			return (Node *) pm;
		}
		v = copyObject(v);
		v->varlevelsup = 0;
		return (Node *) v;
	}
	return expression_tree_mutator(node, corr_mutator, context);
}

/*
 * The tables the statement's sublinks read, each a secondary whose changes reach driving rows through equalities rather than through a column of the result: in an EXISTS, an IN, a scalar or ARRAY sublink, or an ANY or ALL, in the WHERE, a join's condition, the targets or the driving table's policies. Such a sublink reads one table, which the statement reads nowhere else, and its WHERE (or an IN's comparison) equates a column of that table to one of the driving table's: a row of it that equals no driving row there is no row that driving row's sublink reads, a null equaling nothing. So a change to one of its rows reaches only the driving rows whose columns equal its values, as it was and as it is, and probing those keys answers it. An IN's comparison is the exception where the IN sits outside a positive qual, since there it tells false from null: there a change reaches the driving rows whose side is null too (corrnulls). A value of the row as it was is in the change only where it is a replica identity column or the identity is FULL; otherwise an update or a deletion runs (sublink_keys_for).
 */
static void
classify_sublinks(DeltaPlan *p, Query *q)
{
	List	   *links = NIL;
	List	   *positive = NIL;
	ListCell   *lc;

	if (p->outer != 0 || p->outer_cte != 0 || !q->hasSubLinks || q->hasAggs || q->groupClause != NIL || q->groupingSets != NIL || q->hasDistinctOn)
		return;
	positive_sublinks((Node *) q->jointree, &positive);
	positive_sublinks((Node *) rt_fetch(p->rtindex, q->rtable)->securityQuals, &positive);
	(void) collect_sublinks((Node *) q->jointree, &links);
	(void) collect_sublinks((Node *) q->targetList, &links);
	(void) collect_sublinks((Node *) rt_fetch(p->rtindex, q->rtable)->securityQuals, &links);
	foreach(lc, links)
	{
		SubLink    *sl = lfirst_node(SubLink, lc);
		Query	   *sub = (Query *) sl->subselect;
		CorrPair	pairs[INDEX_MAX_KEYS];
		bool		in_nulls[INDEX_MAX_KEYS];
		int			npairs = 0;
		bool		tells_null = false;
		RangeTblEntry *rte;
		CountRel	count;
		DeltaSecondary s;
		Relation	rel;
		Oid			identity;
		bool		ok;
		ListCell   *qc;
		int			trt;
		int			i,
					j;

		if (p->nsec >= KYBER_DELTA_MAX_SEC)
			break;
		if (sl->subLinkType != EXISTS_SUBLINK && sl->subLinkType != ANY_SUBLINK && sl->subLinkType != ALL_SUBLINK &&
			sl->subLinkType != EXPR_SUBLINK && sl->subLinkType != ARRAY_SUBLINK)
			continue;
		if (!IsA(sub, Query) || sub->commandType != CMD_SELECT || sub->hasSubLinks || sub->cteList != NIL || sub->setOperations != NULL || sub->rowMarks != NIL ||
			sub->jointree == NULL || list_length(sub->jointree->fromlist) != 1 || !IsA(linitial(sub->jointree->fromlist), RangeTblRef))
			continue;
		trt = linitial_node(RangeTblRef, sub->jointree->fromlist)->rtindex;
		rte = rt_fetch(trt, sub->rtable);
		if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
			continue;
		count.relid = rte->relid;
		count.n = 0;
		(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
		if (count.n != 1)
			continue;
		foreach(qc, make_ands_implicit((Expr *) sub->jointree->quals))
			if (npairs < INDEX_MAX_KEYS && corr_where(p, lfirst(qc), trt, &pairs[npairs]))
				in_nulls[npairs++] = false;
		/*
		 * An IN's comparison is an equality too. In a positive qual it keeps a row only where it is true; anywhere else a null among the sublink's values makes it null for every row the IN finds no equal of, and a driving row whose side is null reads false while the values are empty and null once they are not.
		 */
		if (sl->subLinkType == ANY_SUBLINK && sl->testexpr != NULL)
		{
			List	   *tests = IsA(sl->testexpr, BoolExpr) && ((BoolExpr *) sl->testexpr)->boolop == AND_EXPR ? ((BoolExpr *) sl->testexpr)->args : list_make1(sl->testexpr);

			foreach(qc, tests)
				if (npairs < INDEX_MAX_KEYS && corr_in(p, sub, lfirst(qc), trt, &pairs[npairs]))
				{
					in_nulls[npairs++] = !list_member_ptr(positive, sl);
					tells_null |= !list_member_ptr(positive, sl);
				}
		}
		if (npairs == 0)
			continue;
		memset(&s, 0, sizeof(s));
		rel = table_open(rte->relid, AccessShareLock);
		identity = identity_index(rel);
		ok = rel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT && OidIsValid(identity) &&
			(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? rte->inh : !rel->rd_rel->relhassubclass);
		if (ok)
		{
			Relation	index = index_open(identity, AccessShareLock);

			ok = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
			s.nkeys = ok ? index->rd_index->indnkeyatts : 0;
			for (i = 0; i < s.nkeys; i++)
			{
				AttrNumber	att = index->rd_index->indkey.values[i];
				int			at = i;

				if (att <= 0)
					ok = false;
				for (; at > 0 && s.keyatts[at - 1] > att; at--)
					s.keyatts[at] = s.keyatts[at - 1];
				s.keyatts[at] = att;
			}
			index_close(index, AccessShareLock);
		}
		if (ok)
		{
			List	   *rels = driving_relations(rel, s.nkeys, s.keyatts, NULL);
			ListCell   *rc;

			ok = rels != NIL;
			s.nrels = list_length(rels);
			s.rels = palloc(sizeof(Oid) * Max(s.nrels, 1));
			foreach(rc, rels)
				s.rels[foreach_current_index(rc)] = lfirst_oid(rc);
			list_free(rels);
		}
		for (i = 0; ok && i < s.nkeys; i++)
		{
			Oid			base;

			s.keytypes[i] = TupleDescAttr(RelationGetDescr(rel), s.keyatts[i] - 1)->atttypid;
			base = getBaseType(s.keytypes[i]);
			if (base >= FirstNormalObjectId && !type_is_enum(base))
				ok = false;
			s.keycols[i] = -1;
		}
		if (ok)
		{
			s.sublink = true;
			s.relid = rte->relid;
			s.keyindex = identity;
			s.desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
			s.corrrt = trt;
			s.ncorr = npairs;
			s.null_reaches_all = tells_null;
			s.corr_in_identity = true;
			for (i = 0; i < npairs; i++)
			{
				CorrSwap	up = {p->rtindex, pairs[i].drv_level, 0};
				bool		in_identity = false;

				s.corratts[i] = pairs[i].att;
				s.corrtypes[i] = exprType((Node *) plain_var(pairs[i].inner));
				s.corrops[i] = pairs[i].op;
				s.corrcolls[i] = pairs[i].coll;
				s.corrnulls[i] = in_nulls[i];
				s.corrdrv = lappend(s.corrdrv, corr_mutator((Node *) pairs[i].drv, &up));
				s.corrinner = lappend(s.corrinner, copyObject(pairs[i].inner));
				for (j = 0; j < s.nkeys; j++)
					in_identity |= s.keyatts[j] == s.corratts[i];
				s.corr_in_identity &= in_identity;
			}
			s.corr_logged = s.corr_in_identity || logs_whole(rel);
			if (!s.corr_in_identity)
				s.corrq = copyObject(sub);
			p->sec[p->nsec++] = s;
		}
		table_close(rel, AccessShareLock);
	}
	list_free(links);
	list_free(positive);
}

/* A query that reads one table of a statement's FROM alone, as the statement reads it: its entry, with the policies and the permission it is read under, the table's range table index 1. Its targets are the caller's to give. */
static Query *
table_alone(Query *q, int rt)
{
	RangeTblEntry *rte = rt_fetch(rt, q->rtable);
	Query	   *alone = makeNode(Query);
	RangeTblEntry *own = copyObject(rte);
	RangeTblRef *rtr = makeNode(RangeTblRef);

	ChangeVarNodes((Node *) own->securityQuals, rt, 1, 0);
#if PG_VERSION_NUM >= 160000
	if (own->perminfoindex != 0)
	{
		alone->rteperminfos = list_make1(copyObject(getRTEPermissionInfo(q->rteperminfos, rte)));
		own->perminfoindex = 1;
	}
#endif
	rtr->rtindex = 1;
	alone->commandType = CMD_SELECT;
	alone->querySource = q->querySource;
	alone->canSetTag = true;
	alone->rtable = list_make1(own);
	alone->jointree = makeFromExpr(list_make1(rtr), NULL);
	alone->hasSubLinks = own->securityQuals != NIL && q->hasSubLinks;
	alone->hasRowSecurity = q->hasRowSecurity;
	return alone;
}

/* The columns of one table that a statement reads outside its targets: in its joins, its WHERE, and whatever else is in its FROM, at any depth. */
typedef struct ReadCols
{
	Query	   *q;
	int			target;
	int			level;
	Bitmapset  *atts;
	bool		whole;			/* a reference that is not one of its columns: the row whole, a system column, or a join's row */
} ReadCols;

static bool
read_cols_walker(Node *node, void *context)
{
	ReadCols   *rc = context;

	if (node == NULL)
		return false;
	if (IsA(node, Var))
	{
		Var		   *v = (Var *) node;

		if ((int) v->varlevelsup != rc->level || v->varno <= 0 || v->varno > list_length(rc->q->rtable))
			return false;
		if (v->varno == rc->target)
		{
			if (v->varattno <= 0)
				rc->whole = true;
			else
				rc->atts = bms_add_member(rc->atts, v->varattno);
		}
		else if (rt_fetch(v->varno, rc->q->rtable)->rtekind == RTE_JOIN)
		{
			/* A join's column is its tables' underneath, at the statement's own level. */
			RangeTblEntry *j = rt_fetch(v->varno, rc->q->rtable);

			if (v->varattno <= 0 || v->varattno > list_length(j->joinaliasvars))
				rc->whole = true;
			else
			{
				int			level = rc->level;

				rc->level = 0;
				(void) read_cols_walker(list_nth(j->joinaliasvars, v->varattno - 1), rc);
				rc->level = level;
			}
		}
		return false;
	}
	if (IsA(node, Query))
	{
		rc->level++;
		(void) query_tree_walker((Query *) node, read_cols_walker, context, 0);
		rc->level--;
		return false;
	}
	return expression_tree_walker(node, read_cols_walker, context);
}

/*
 * The tables joined in an aggregate statement's FROM, beside the one its groups are of: each a secondary whose changes reach groups rather than rows. A group's row is made of every join row of the group, and a join row is one row of each table, so a change to a joined table's row reaches the groups of the join rows that row was in and is in. Which those are is the statement's own to say, with that table one row: the changed row's values in the columns the joins and WHERE read, which is all of the row they see (kyber_sec_probe_stmt). The row as it was is in the log where those columns are the replica identity's or the identity is FULL, and else the worker's map of the table says it, as for a sublink's table. A table read twice, one that is not a plain table of the statement's own FROM, one on the nullable side of an outer join that something above the join reads (an anti-join's IS NULL shows a row for the very change that takes its join row away), and one whose row the statement reads whole stay a run's.
 */
static void
classify_images(DeltaPlan *p, Query *q)
{
	List	   *inner = NIL;
	List	   *nullable = NIL;
	ListCell   *lc;
	int			pass;

	/* A statement of one group has no group for a joined table's row to name: its joined tables are followed only for its kept states, which are kept only where every table is followed. */
	if (!p->grouped || p->windowed || (p->nkeys == 0 && !kyber_maintain_joins(p->maintain)) || p->outer != 0 || p->outer_cte != 0 || q->setOperations != NULL)
	{
		if (kyber_maintain_joins(p->maintain))
			p->maintain = NULL;
		return;
	}
	secondary_rels((Node *) q->jointree, false, &inner, &nullable);
	for (pass = 0; pass < 2; pass++)
	{
		foreach(lc, pass == 0 ? inner : nullable)
		{
			int			rt = lfirst_int(lc);
			RangeTblEntry *rte = rt_fetch(rt, q->rtable);
			ReadCols	rc = {q, rt, 0, NULL, false};
			Bitmapset  *nulling = NULL;
			bool		seen_null_join = false;
			bool		outer_ref = false;
			CountRel	count;
			DeltaSecondary s;
			Relation	rel;
			Oid			identity;
			ListCell   *rtc;
			bool		ok;
			int			att;
			int			i,
						j;

			if (rt == p->rtindex || p->nsec >= KYBER_DELTA_MAX_SEC)
				continue;
			if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
				continue;
			(void) analyze_sec_join((Node *) q->jointree, rt, &nulling, &seen_null_join, &outer_ref);
			bms_free(nulling);
			if (pass == 1 && outer_ref)
				continue;
			count.relid = rte->relid;
			count.n = 0;
			(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
			if (count.n != 1)
				continue;
			(void) read_cols_walker((Node *) q->jointree, &rc);
			foreach(rtc, q->rtable)
			{
				RangeTblEntry *other = lfirst_node(RangeTblEntry, rtc);

				if (foreach_current_index(rtc) + 1 == rt || other->rtekind == RTE_JOIN || other->rtekind == RTE_RELATION)
					continue;
#if PG_VERSION_NUM >= 180000
				if (other->rtekind == RTE_GROUP)
					continue;
#endif
				(void) range_table_entry_walker(other, read_cols_walker, &rc, 0);
			}
			if (rc.whole || bms_is_empty(rc.atts) || bms_num_members(rc.atts) > INDEX_MAX_KEYS)
			{
				bms_free(rc.atts);
				continue;
			}
			memset(&s, 0, sizeof(s));
			rel = table_open(rte->relid, AccessShareLock);
			identity = identity_index(rel);
			ok = rel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT && OidIsValid(identity) &&
				(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? rte->inh : !rel->rd_rel->relhassubclass);
			if (ok)
			{
				Relation	index = index_open(identity, AccessShareLock);

				ok = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
				s.nkeys = ok ? index->rd_index->indnkeyatts : 0;
				for (i = 0; i < s.nkeys; i++)
				{
					AttrNumber	katt = index->rd_index->indkey.values[i];
					int			at = i;

					if (katt <= 0)
						ok = false;
					for (; at > 0 && s.keyatts[at - 1] > katt; at--)
						s.keyatts[at] = s.keyatts[at - 1];
					s.keyatts[at] = katt;
				}
				index_close(index, AccessShareLock);
			}
			if (ok)
			{
				List	   *rels = driving_relations(rel, s.nkeys, s.keyatts, NULL);
				ListCell   *rlc;

				ok = rels != NIL;
				s.nrels = list_length(rels);
				s.rels = palloc(sizeof(Oid) * Max(s.nrels, 1));
				foreach(rlc, rels)
					s.rels[foreach_current_index(rlc)] = lfirst_oid(rlc);
				list_free(rels);
			}
			for (i = 0; ok && i < s.nkeys; i++)
			{
				Oid			base;

				s.keytypes[i] = TupleDescAttr(RelationGetDescr(rel), s.keyatts[i] - 1)->atttypid;
				base = getBaseType(s.keytypes[i]);
				if (base >= FirstNormalObjectId && !type_is_enum(base))
					ok = false;
				s.keycols[i] = -1;
			}
			/* Each column the statement reads is one a change's row holds, of a type whose values a map can hold and hand back: Postgres's own, or an enum. */
			s.corr_in_identity = true;
			att = -1;
			while (ok && (att = bms_next_member(rc.atts, att)) >= 0)
			{
				Form_pg_attribute a = att <= RelationGetDescr(rel)->natts ? TupleDescAttr(RelationGetDescr(rel), att - 1) : NULL;
				bool		in_identity = false;
				Oid			base;

				if (a == NULL || a->attisdropped)
				{
					ok = false;
					break;
				}
#if PG_VERSION_NUM >= 180000
				if (a->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL)
				{
					ok = false;
					break;
				}
#endif
				base = getBaseType(a->atttypid);
				if (base >= FirstNormalObjectId && !type_is_enum(base))
				{
					ok = false;
					break;
				}
				s.corratts[s.ncorr] = att;
				s.corrtypes[s.ncorr] = a->atttypid;
				s.ncorr++;
				for (j = 0; j < s.nkeys; j++)
					in_identity |= s.keyatts[j] == att;
				s.corr_in_identity &= in_identity;
			}
			/* And the columns it reads anywhere else, its targets' and its aggregates': with those a change says its row whole. */
			s.nread = s.ncorr;
			if (ok)
			{
				ReadCols	all = {q, rt, 0, NULL, false};

				(void) query_tree_walker(q, read_cols_walker, &all, QTW_IGNORE_JOINALIASES);
				s.whole = !all.whole && bms_num_members(bms_union(all.atts, rc.atts)) <= INDEX_MAX_KEYS;
				s.read_in_identity = s.corr_in_identity;
				att = -1;
				while (s.whole && (att = bms_next_member(all.atts, att)) >= 0)
				{
					Form_pg_attribute a = att <= RelationGetDescr(rel)->natts ? TupleDescAttr(RelationGetDescr(rel), att - 1) : NULL;
					bool		in_identity = false;

					if (bms_is_member(att, rc.atts))
						continue;
					if (a == NULL || a->attisdropped)
						s.whole = false;
#if PG_VERSION_NUM >= 180000
					else if (a->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL)
						s.whole = false;
#endif
					else
					{
						s.corratts[s.nread] = att;
						s.corrtypes[s.nread] = a->atttypid;
						s.nread++;
						for (j = 0; j < s.nkeys; j++)
							in_identity |= s.keyatts[j] == att;
						s.read_in_identity &= in_identity;
					}
				}
				for (j = 0; s.whole && j < s.nread; j++)
				{
					s.readarrays[j] = get_array_type(s.corrtypes[j]);
					s.whole = OidIsValid(s.readarrays[j]);
				}
				if (!s.whole)
					s.nread = s.ncorr;
				bms_free(all.atts);
			}
			if (ok)
			{
				s.sublink = true;
				s.image = true;
				s.rtindex = rt;
				s.relid = rte->relid;
				s.keyindex = identity;
				s.desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
				s.corr_logged = s.corr_in_identity || logs_whole(rel);
				/* The statement its map is made from (kyber_corr_stmt) reads this table alone, as the statement reads it. A table that logs every old row whole has no use for one (logs_whole). */
				if (!s.corr_logged)
				{
					s.corrq = table_alone(q, rt);
					s.corrrt = 1;
				}
				p->sec[p->nsec++] = s;
			}
			table_close(rel, AccessShareLock);
			bms_free(rc.atts);
		}
	}
	list_free(inner);
	list_free(nullable);
	/*
	 * Groups kept over the joins (maintain.c) are moved by the join rows a change adds and takes away, so every table of the join is followed, or none of it is kept: a table left to runs would leave states no run made. The driving table's own changes go the same way, its row whole in the columns the statement reads.
	 */
	if (kyber_maintain_joins(p->maintain))
	{
		ReadCols	all = {q, p->rtindex, 0, NULL, false};
		int			tables = 0;
		int			att;
		int			i;

		foreach(lc, q->rtable)
			if (lfirst_node(RangeTblEntry, lc)->rtekind == RTE_RELATION)
				tables++;
		if (p->nsec != tables - 1)
		{
			p->maintain = NULL;
			/* One group, and no states to move: as where none of its joined tables is followed. */
			if (p->nkeys == 0)
				p->nsec = 0;
			return;
		}
		(void) query_tree_walker(q, read_cols_walker, &all, QTW_IGNORE_JOINALIASES);
		for (i = 0; i < p->nkeys; i++)
			all.atts = bms_add_member(all.atts, p->keyatts[i]);
		memset(&p->dimg, 0, sizeof(p->dimg));
		p->dimg_ok = !all.whole && bms_num_members(all.atts) <= INDEX_MAX_KEYS;
		att = -1;
		while (p->dimg_ok && (att = bms_next_member(all.atts, att)) >= 0)
		{
			Form_pg_attribute a = att <= p->desc->natts ? TupleDescAttr(p->desc, att - 1) : NULL;

			if (a == NULL || a->attisdropped)
				p->dimg_ok = false;
#if PG_VERSION_NUM >= 180000
			else if (a->attgenerated == ATTRIBUTE_GENERATED_VIRTUAL)
				p->dimg_ok = false;
#endif
			else
			{
				p->dimg.corratts[p->dimg.ncorr] = att;
				p->dimg.corrtypes[p->dimg.ncorr] = a->atttypid;
				p->dimg.ncorr++;
			}
		}
		for (i = 0; p->dimg_ok && i < p->dimg.ncorr; i++)
		{
			p->dimg.readarrays[i] = get_array_type(p->dimg.corrtypes[i]);
			p->dimg_ok = OidIsValid(p->dimg.readarrays[i]);
		}
		p->dimg.nread = p->dimg.ncorr;
		p->dimg.whole = p->dimg_ok;
		p->dimg.sublink = true;
		p->dimg.image = true;
		p->dimg.rtindex = p->rtindex;
		p->dimg.relid = p->relid;
		p->dimg.desc = p->desc;
		bms_free(all.atts);
	}
}

/* The arms of a UNION or a UNION ALL, left to right: the range table entries of the subqueries its set operations combine. False where one of them is another set operation, or where UNION and UNION ALL are mixed; `all` says which it is, -1 until one is met. */
static bool
union_arms(Node *node, List **arms, int *all)
{
	SetOperationStmt *set;

	if (IsA(node, RangeTblRef))
	{
		*arms = lappend_int(*arms, ((RangeTblRef *) node)->rtindex);
		return true;
	}
	set = castNode(SetOperationStmt, node);
	if (set->op != SETOP_UNION || (*all >= 0 && *all != (int) set->all))
		return false;
	*all = set->all;
	return union_arms(set->larg, arms, all) && union_arms(set->rarg, arms, all);
}

/* A statement that is a UNION or a UNION ALL and nothing else at its own level, each arm a subquery: what classify_union reads. */
static bool
union_shape(Query *q)
{
	List	   *arms = NIL;
	int			all = -1;
	bool		ok = q->cteList == NIL && union_arms(q->setOperations, &arms, &all) && list_length(arms) <= KYBER_DELTA_MAX_SEC + 1;

	list_free(arms);
	return ok;
}

/* Each set operation of a UNION ALL returns one column more, of this type: the arms' hidden key. */
static void
union_add_column(Node *node, Oid type, Oid coll)
{
	SetOperationStmt *set;

	if (!IsA(node, SetOperationStmt))
		return;
	set = (SetOperationStmt *) node;
	set->colTypes = lappend_oid(set->colTypes, type);
	set->colTypmods = lappend_int(set->colTypmods, -1);
	set->colCollations = lappend_oid(set->colCollations, coll);
	union_add_column(set->larg, type, coll);
	union_add_column(set->rarg, type, coll);
}

/* An aggregate statement: its rows are its groups', each a function of the driving table's rows of that group. So is DISTINCT ON's, whose groups are its ON columns' and each group's row the first by the statement's order. */
static bool
grouped_shape(Query *q)
{
	return q->hasAggs || q->groupClause != NIL || q->havingQual != NULL || q->hasDistinctOn;
}

/*
 * The statement's shape allows a probe: nothing makes one row of its result depend on a row of its driving table under another key. A row's key is its own, or for an aggregate statement its group's: a group's row is read from that group's rows alone, so GROUP BY, aggregates and HAVING stand where the key is the grouping columns (classify_group). So do window functions where the key is the columns every window partitions by (classify_window): a window's frame never leaves its partition. A subquery/CTE in FROM is held to the same with no aggregate, no LIMIT and no need of an ORDER BY, and with windows only where they are what classifies the statement (window_sub_shape); the statement needs one only for a LIMIT, which without one keeps the rows the plan finds first.
 */
static bool
shape_allows(Query *q, bool sub, bool windows)
{
	bool		grouped = grouped_shape(q);
	bool		windowed = q->hasWindowFuncs || q->windowClause != NIL;

	if (q->commandType != CMD_SELECT || q->hasTargetSRFs || q->hasRecursive || q->hasModifyingCTE || q->hasForUpdate ||
		(sub && q->cteList != NIL) || q->groupingSets != NIL ||
		(q->distinctClause != NIL && !q->hasDistinctOn) || (q->setOperations != NULL && (sub || !union_shape(q))) || q->rowMarks != NIL ||
		q->limitOffset != NULL || q->limitOption == LIMIT_OPTION_WITH_TIES || q->jointree == NULL || (q->limitCount != NULL && (sub || q->sortClause == NIL)))
		return false;
	if (windowed && (!windows || grouped))
		return false;
	/* DISTINCT ON over groups of its own, or under a LIMIT that counts the rows it keeps, is a run's. */
	if (q->hasDistinctOn && (q->hasAggs || q->groupClause != NIL || q->havingQual != NULL || q->limitCount != NULL))
		return false;
	if (grouped && (sub || kyber_delta_aggregates == KYBER_AGGREGATES_OFF || q->cteList != NIL))
		return false;
	/* A volatile function can answer for how many rows came before, or for a call before. */
	return !contain_volatile_functions((Node *) q);
}

static bool
probe_shape(Query *q, bool sub)
{
	return shape_allows(q, sub, !sub);
}

/* A subquery or CTE in FROM whose windows the statement is classified by. */
static bool
window_sub_shape(Query *q)
{
	return q->hasWindowFuncs && shape_allows(q, true, true);
}

/* The column of a table a grouping expression is, where it is one: from Postgres 18 the statement names its grouping expressions through a range table entry of their own. */
static Var *
group_var(Query *q, Node *expr)
{
	Var		   *var;

	if (expr == NULL || !IsA(expr, Var))
		return NULL;
	var = (Var *) expr;
	if (var->varlevelsup != 0 || var->varno <= 0 || var->varno > list_length(q->rtable))
		return NULL;
#if PG_VERSION_NUM >= 180000
	{
		RangeTblEntry *g = rt_fetch(var->varno, q->rtable);

		if (g->rtekind == RTE_GROUP)
		{
			Node	   *e = var->varattno > 0 && var->varattno <= list_length(g->groupexprs) ? list_nth(g->groupexprs, var->varattno - 1) : NULL;

			if (e == NULL || !IsA(e, Var) || ((Var *) e)->varlevelsup != 0)
				return NULL;
			var = (Var *) e;
		}
	}
#endif
	return var;
}

/*
 * Whether two values of this type that its equality calls equal are the same bytes, so that a key's bytes say which group: what a B-tree may deduplicate by (its operator class's equalimage function). numeric is not, where 1.0 equals 1.00; nor a float, for its zeros, or text under a collation that is not deterministic.
 */
static bool
equal_is_identical(Oid type, int32 typmod, Oid collation)
{
	Oid			base = getBaseTypeAndTypmod(type, &typmod);
	Oid			opclass;
	Oid			intype;
	Oid			proc;

	/* Every value of a numeric with a declared scale has that scale: 2 and 2.00 are both 2.00 there, and equal values are the same bytes. */
	if (base == NUMERICOID)
		return typmod >= (int32) VARHDRSZ;
	/*
	 * Postgres's word is taken for the types listed here alone. It has been wrong: a character value with no declared length keeps its own trailing spaces, and 'a' equals 'a  ' (it took that claim
	 * back in its October 2026 minors), and an oidvector's equality does not look at its lower bound, which its output carries (a claim it kept). A type not listed runs.
	 */
	switch (base)
	{
		case BOOLOID:
		case INT2OID:
		case INT4OID:
		case INT8OID:
		case OIDOID:
		case CHAROID:
		case NAMEOID:
		case TEXTOID:
		case VARCHAROID:
		case BYTEAOID:
		case UUIDOID:
		case DATEOID:
		case TIMEOID:
		case TIMESTAMPOID:
		case TIMESTAMPTZOID:
		case BITOID:
		case VARBITOID:
		case MACADDROID:
		case MACADDR8OID:
		case PG_LSNOID:
		case MONEYOID:
			break;
		default:
			if (!type_is_enum(base))
				return false;
	}
	/* An expression whose collations conflict has none, and its equality cannot be asked. */
	if (type_is_collatable(base) && !OidIsValid(collation))
		return false;
	opclass = GetDefaultOpClass(base, BTREE_AM_OID);
	if (!OidIsValid(opclass))
		return false;
	intype = get_opclass_input_type(opclass);
	proc = get_opfamily_proc(get_opclass_family(opclass), intype, intype, BTEQUALIMAGE_PROC);
	return OidIsValid(proc) && DatumGetBool(OidFunctionCall1Coll(proc, collation, ObjectIdGetDatum(intype)));
}

bool
kyber_equal_is_identical(Oid type, Oid collation)
{
	return equal_is_identical(type, -1, collation);
}

/* The same of an expression's values, which may all be of a declared scale where its type alone does not say so. */
bool
kyber_expr_equal_is_identical(Node *expr)
{
	return equal_is_identical(exprType(expr), exprTypmod(expr), exprCollation(expr));
}

/*
 * Whether an aggregate's value is the same whatever order its rows reach it in: the aggregate by its function, its arguments as an Aggref's target entries or a window function's expressions, and whether it reads them DISTINCT. A group's row read for that group alone need not meet its rows in the order the statement run whole does (an index instead of the heap, one process instead of several), and a result that follows the order is the aggregate's kind of tie, which goes to a run: a sum of floats rounds in the order it adds, and string_agg and array_agg are that order. Postgres says which of its own do not follow it: one with an inverse transition function, which it could not take a row back out of otherwise, and a min or max over a type whose equal values are the same bytes. DISTINCT sorts what the aggregate reads, which settles the order where equal values are the same bytes.
 */
bool
kyber_agg_order_free(Oid fnoid, List *args, bool distinct)
{
	HeapTuple	tup;
	Form_pg_aggregate af;
	bool		free;
	ListCell   *lc;

	if (fnoid >= FirstNormalObjectId)
		return false;
	tup = SearchSysCache1(AGGFNOID, ObjectIdGetDatum(fnoid));
	if (!HeapTupleIsValid(tup))
		return false;
	af = (Form_pg_aggregate) GETSTRUCT(tup);
	free = af->aggkind == AGGKIND_NORMAL && OidIsValid(af->aggminvtransfn);
	/*
	 * DISTINCT hands the aggregate one of each set of equal values, whichever its sort met first: 1.0 or 1.00, for a sum. Only a count never looks at the one it was handed. An extremum is one of
	 * its equal inputs in the same way.
	 */
	if (af->aggkind == AGGKIND_NORMAL && (distinct ? af->aggtransfn != F_INT8INC_ANY : !free && OidIsValid(af->aggsortop)))
	{
		free = args != NIL;
		foreach(lc, args)
		{
			Node	   *arg = lfirst(lc);

			if (IsA(arg, TargetEntry))
				arg = (Node *) ((TargetEntry *) arg)->expr;
			if (!kyber_expr_equal_is_identical(arg))
				free = false;
		}
	}
	ReleaseSysCache(tup);
	return free;
}

/*
 * Whether an ordering (the ORDER BY inside an aggregate, or DISTINCT ON's columns and the statement's ORDER BY) puts every two rows the statement feeds it in one order, so that they are read in the same sequence however they were found: the statement
 * reads one table and nothing else, and the plain columns among the ordering's expressions hold a unique index of that table, whole, immediate, and of columns that are never NULL and whose
 * equal values are the same bytes, each sorted by its type's own operator. Two rows that tie on such columns are one row. A column counts only where its NOT NULL was validated (two NULLs
 * tie, and a unique index holds any number of them), and where the sort is the type's default: an operator of another class may call two different values equal. What this reads of the
 * catalog is read again each time the plan cache analyzes the statement anew (driving_unchanged), as when the index is dropped or the column made nullable.
 */
static bool
order_total(Query *q, List *clauses, List *tlist)
{
	int			rtindex = 0;
	RangeTblEntry *rte = NULL;
	Relation	rel;
	Bitmapset  *cols = NULL;
	List	   *indexes;
	ListCell   *lc;
	bool		total = false;
	int			i = 0;

	foreach(lc, q->rtable)
	{
		RangeTblEntry *r = lfirst_node(RangeTblEntry, lc);

		i++;
#if PG_VERSION_NUM >= 180000
		if (r->rtekind == RTE_GROUP)
			continue;
#endif
		if (r->rtekind != RTE_RELATION || rtindex != 0 || (r->relkind != RELKIND_RELATION && r->relkind != RELKIND_PARTITIONED_TABLE))
			return false;
		rtindex = i;
		rte = r;
	}
	if (rte == NULL)
		return false;
	rel = table_open(rte->relid, AccessShareLock);
	foreach(lc, clauses)
	{
		SortGroupClause *sgc = lfirst_node(SortGroupClause, lc);
		Node	   *expr = get_sortgroupclause_expr(sgc, tlist);
		Var		   *var = expr != NULL && IsA(expr, Var) ? (Var *) expr : NULL;
		Form_pg_attribute a;
		TypeCacheEntry *type;

		if (var == NULL || var->varno != rtindex || var->varlevelsup != 0 || var->varattno <= 0 || var->varattno > RelationGetDescr(rel)->natts)
			continue;
		a = TupleDescAttr(RelationGetDescr(rel), var->varattno - 1);
		type = lookup_type_cache(a->atttypid, TYPECACHE_LT_OPR | TYPECACHE_GT_OPR);
		if (!a->attisdropped && kyber_att_never_null(RelationGetDescr(rel), var->varattno - 1) && (sgc->sortop == type->lt_opr || sgc->sortop == type->gt_opr) &&
			equal_is_identical(a->atttypid, a->atttypmod, a->attcollation))
			cols = bms_add_member(cols, var->varattno);
	}
	indexes = cols != NULL ? RelationGetIndexList(rel) : NIL;
	foreach(lc, indexes)
	{
		Relation	index = index_open(lfirst_oid(lc), AccessShareLock);
		Form_pg_index x = index->rd_index;
		bool		held = x->indisunique && x->indisvalid && x->indimmediate && x->indnkeyatts > 0 &&
			heap_attisnull(index->rd_indextuple, Anum_pg_index_indpred, NULL) && heap_attisnull(index->rd_indextuple, Anum_pg_index_indexprs, NULL);

		for (i = 0; held && i < x->indnkeyatts; i++)
			held = x->indkey.values[i] > 0 && bms_is_member(x->indkey.values[i], cols);
		index_close(index, AccessShareLock);
		if (held)
		{
			total = true;
			break;
		}
	}
	list_free(indexes);
	bms_free(cols);
	table_close(rel, AccessShareLock);
	return total;
}

static bool
aggs_order_free_walker(Node *node, void *context)
{
	if (node == NULL)
		return false;
	if (IsA(node, Aggref))
	{
		Aggref	   *ref = (Aggref *) node;

		if (ref->agglevelsup != 0 || ref->aggdirectargs != NIL)
			return true;
		/* An aggregate that follows its rows' order is no tie where its own ORDER BY leaves none: string_agg, array_agg and json_agg ordered by a key, and a float's sum the same. */
		if (!kyber_agg_order_free(ref->aggfnoid, ref->args, ref->aggdistinct != NIL) &&
			!(ref->aggorder != NIL && ref->aggdistinct == NIL && ref->aggkind == AGGKIND_NORMAL && ref->aggfnoid < FirstNormalObjectId && order_total((Query *) context, ref->aggorder, ref->args)))
			return true;
	}
	return expression_tree_walker(node, aggs_order_free_walker, context);
}

static bool
aggs_order_free(Query *q)
{
	return !aggs_order_free_walker((Node *) q->targetList, q) && !aggs_order_free_walker(q->havingQual, q);
}

/*
 * What a grouped statement's place on the path rests on that the catalog can take away: each aggregate's order, and for DISTINCT ON that its own order leaves no two rows of a group tied,
 * its ON columns and ORDER BY together holding a unique index (order_total). Which of two tied rows is a group's first is the scan's to say, and a probe's scan is not a run's.
 */
static bool
group_order_proved(Query *q)
{
	List	   *clauses;
	bool		total;

	if (!aggs_order_free(q))
		return false;
	if (!q->hasDistinctOn)
		return true;
	clauses = list_concat_copy(q->distinctClause, q->sortClause);
	total = order_total(q, clauses, q->targetList);
	list_free(clauses);
	return total;
}

/*
 * Whether a LIMIT's window is the same rows however a run breaks ties among the rows its ORDER BY
 * cannot tell apart, since it leaves none: a statement of one row (an aggregate with no GROUP BY), a
 * grouped one whose ORDER BY holds every grouping column with its own equality, for no two groups are
 * equal there, or one that reads one table whose ORDER BY holds a unique index of it (order_total).
 * Elsewhere a run's last row can tie with one it left out, and which of them a run shows is the run's
 * to say (kyber_delta_edge_stmt).
 */
static bool
window_total(Query *q)
{
	ListCell   *lc;

	if (q->setOperations != NULL || q->hasWindowFuncs || q->distinctClause != NIL || q->groupingSets != NIL)
		return false;
	if (q->hasAggs && q->groupClause == NIL)
		return true;
	if (q->groupClause == NIL)
		return order_total(q, q->sortClause, q->targetList);
	foreach(lc, q->groupClause)
	{
		SortGroupClause *g = lfirst_node(SortGroupClause, lc);
		ListCell   *sc;
		bool		sorted = false;

		foreach(sc, q->sortClause)
		{
			SortGroupClause *o = lfirst_node(SortGroupClause, sc);

			if (o->tleSortGroupRef == g->tleSortGroupRef && o->eqop == g->eqop)
				sorted = true;
		}
		if (!sorted)
			return false;
	}
	return true;
}

/*
 * An aggregate statement's driving table and key: the table every grouping column is a column of, read once, and those columns, in the order of their numbers. A group's row comes from the statement restricted to that group, as a row's does from the statement restricted to that row, and a change names the group its old row was in and the one its new row is in. The old row's is known where the replica identity logs those columns (old_keyed), or the change carries the row whole; a change that says neither is a run's (probe_keys_for).
 */
static bool
classify_group(DeltaPlan *p, Query *q, int rtindex)
{
	RangeTblEntry *rte = rt_fetch(rtindex, q->rtable);
	Relation	rel;
	CountRel	count;
	List	   *rels;
	ListCell   *lc;
	Expr	   *shown[INDEX_MAX_KEYS];
	bool		ok = true;
	int			saved_extra = list_length(p->extra_targets);
	int			i;

	if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
		return false;
	count.relid = rte->relid;
	count.n = 0;
	(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
	if (count.n != 1 || !group_order_proved(q))
		return false;
	p->nkeys = 0;
	foreach(lc, q->hasDistinctOn ? q->distinctClause : q->groupClause)
	{
		SortGroupClause *sgc = lfirst_node(SortGroupClause, lc);
		TargetEntry *tle = get_sortgroupclause_tle(sgc, q->targetList);
		Var		   *var = group_var(q, (Node *) tle->expr);
		int			at;

		if (var == NULL || var->varno != rtindex || var->varattno <= 0 || !OidIsValid(sgc->eqop))
			return false;
		for (at = 0; at < p->nkeys && p->keyatts[at] != var->varattno; at++)
			;
		if (at < p->nkeys)
			continue;
		if (p->nkeys == INDEX_MAX_KEYS)
			return false;
		for (at = p->nkeys; at > 0 && p->keyatts[at - 1] > var->varattno; at--)
		{
			p->keyatts[at] = p->keyatts[at - 1];
			p->keyeq[at] = p->keyeq[at - 1];
			shown[at] = shown[at - 1];
		}
		p->keyatts[at] = var->varattno;
		p->keyeq[at] = sgc->eqop;
		shown[at] = tle->expr;
		p->nkeys++;
	}
	rel = table_open(rte->relid, AccessShareLock);
	ok = changes_decoded(rel) && (rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? rte->inh : !(rte->inh && rel->rd_rel->relhassubclass));
	if (ok)
	{
		rels = driving_relations(rel, p->nkeys, p->keyatts, &p->old_keyed);
		ok = rels != NIL;
		p->ndriving = list_length(rels);
		p->driving = palloc(sizeof(Oid) * Max(p->ndriving, 1));
		foreach(lc, rels)
			p->driving[foreach_current_index(lc)] = lfirst_oid(lc);
		list_free(rels);
	}
	for (i = 0; ok && i < p->nkeys; i++)
	{
		Form_pg_attribute a = TupleDescAttr(RelationGetDescr(rel), p->keyatts[i] - 1);
		ListCell   *tc;
		int			col = 0;

		p->keytypes[i] = a->atttypid;
		if (!equal_is_identical(a->atttypid, a->atttypmod, a->attcollation))
		{
			ok = false;
			break;
		}
		p->keycols[i] = -1;
		foreach(tc, q->targetList)
		{
			TargetEntry *tle = lfirst_node(TargetEntry, tc);
			Var		   *var;

			if (tle->resjunk)
				continue;
			var = group_var(q, (Node *) tle->expr);
			if (var != NULL && var->varno == rtindex && var->varattno == p->keyatts[i])
			{
				p->keycols[i] = col;
				break;
			}
			col++;
		}
		if (p->keycols[i] < 0)
			p->keycols[i] = add_extra_target(p, shown[i]);
	}
	if (ok)
	{
		p->grouped = true;
		p->relid = rte->relid;
		p->outer = 0;
		p->outer_cte = 0;
		p->rtindex = rtindex;
		p->keyindex = InvalidOid;
		p->desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
		/* DISTINCT ON's row is one of its group's rows, which no state says: its group is read again. */
		p->maintain = q->hasDistinctOn ? NULL : kyber_maintain_analyze(q, rtindex, p->nkeys, p->keyatts, p->extra_targets, p->desc);
		/* An update or delete that does not say its old row's group still says which row: the worker can remember each row's group by its identity. */
		if (!p->old_keyed && p->nkeys > 0 && OidIsValid(identity_index(rel)) && rel->rd_rel->relreplident != REPLICA_IDENTITY_NOTHING)
		{
			Relation	index = index_open(identity_index(rel), AccessShareLock);
			bool		known = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
			int			n = known ? index->rd_index->indnkeyatts : 0;

			for (i = 0; known && i < n; i++)
			{
				AttrNumber	att = index->rd_index->indkey.values[i];
				int			at = i;
				Oid			base;

				if (att <= 0)
				{
					known = false;
					break;
				}
				for (; at > 0 && p->idatts[at - 1] > att; at--)
					p->idatts[at] = p->idatts[at - 1];
				p->idatts[at] = att;
				base = getBaseType(TupleDescAttr(RelationGetDescr(rel), att - 1)->atttypid);
				if (base >= FirstNormalObjectId && !type_is_enum(base))
					known = false;
			}
			index_close(index, AccessShareLock);
			if (known)
			{
				List	   *logged = driving_relations(rel, n, p->idatts, NULL);

				known = logged != NIL;
				list_free(logged);
			}
			p->nid = known ? n : 0;
			for (i = 0; i < p->nid; i++)
				p->idtypes[i] = TupleDescAttr(RelationGetDescr(rel), p->idatts[i] - 1)->atttypid;
		}
		/* One group's probe is the statement, and a run does as well: such a statement is on the path for its states alone. */
		if (p->nkeys == 0 && p->maintain == NULL)
			ok = false;
	}
	if (!ok && list_length(p->extra_targets) > saved_extra)
		p->extra_targets = list_truncate(p->extra_targets, saved_extra);
	table_close(rel, AccessShareLock);
	return ok;
}

/*
 * Whether something in this query's FROM puts its rows in an order: a call, whose rows come as the function returns them, or a subquery, view or WITH query with an ORDER BY. Postgres keeps such an order through a scan of it, and a statement with no ORDER BY of its own shows it, so a result that read it is not a multiset to its reader.
 */
static bool
ordered_from(Query *q)
{
	ListCell   *lc;

	foreach(lc, q->cteList)
	{
		CommonTableExpr *cte = lfirst_node(CommonTableExpr, lc);

		if (IsA(cte->ctequery, Query) && (((Query *) cte->ctequery)->sortClause != NIL || ordered_from((Query *) cte->ctequery)))
			return true;
	}
	foreach(lc, q->rtable)
	{
		RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

		if (rte->rtekind == RTE_FUNCTION || rte->rtekind == RTE_TABLEFUNC)
			return true;
		if (rte->rtekind == RTE_SUBQUERY && rte->subquery != NULL && (rte->subquery->sortClause != NIL || ordered_from(rte->subquery)))
			return true;
	}
	return false;
}

/* Every window function a query's targets compute: its sublinks' are their own queries'. */
static bool
window_funcs_walker(Node *node, void *context)
{
	List	  **out = context;

	if (node == NULL || IsA(node, Query))
		return false;
	if (IsA(node, WindowFunc))
		*out = lappend(*out, node);
	return expression_tree_walker(node, window_funcs_walker, context);
}

/*
 * Whether a window function's value is the same whatever order the rows its window's ORDER BY cannot tell apart, its peers, reach it in: a partition read for its key alone can meet them in another order than a run does. rank, dense_rank, percent_rank and cume_dist count peers whole. An aggregate's frame takes peers whole under RANGE and GROUPS, and under ROWS only as the whole partition; then its value is its rows', where the aggregate's is the same in any order.
 */
static bool
window_peer_free(WindowFunc *wf, WindowClause *wc)
{
	if (!wf->winagg)
		return wf->winfnoid == F_RANK_ || wf->winfnoid == F_DENSE_RANK_ || wf->winfnoid == F_PERCENT_RANK_ || wf->winfnoid == F_CUME_DIST_;
	if ((wc->frameOptions & FRAMEOPTION_ROWS) &&
		!((wc->frameOptions & FRAMEOPTION_START_UNBOUNDED_PRECEDING) && (wc->frameOptions & FRAMEOPTION_END_UNBOUNDED_FOLLOWING)))
		return false;
	return kyber_agg_order_free(wf->winfnoid, wf->args, false);
}

/*
 * Whether a window has no peers: the driving table is the only table its rows come from, and its PARTITION BY and ORDER BY name every column of a unique index of that table, by that index's equality, none of which holds a null. Then each function meets its partition's rows in one order, the run's and the probe's alike.
 */
static bool
window_unique(Query *dq, int rtindex, Relation rel, WindowClause *wc)
{
	List	   *clauses = list_concat_copy(wc->partitionClause, wc->orderClause);
	List	   *indexes;
	ListCell   *lc;
	bool		found = false;

	if (list_length(dq->jointree->fromlist) != 1 || !IsA(linitial(dq->jointree->fromlist), RangeTblRef) ||
		linitial_node(RangeTblRef, dq->jointree->fromlist)->rtindex != rtindex)
		return false;
	indexes = RelationGetIndexList(rel);
	foreach(lc, indexes)
	{
		Relation	index = index_open(lfirst_oid(lc), AccessShareLock);
		Form_pg_index form = index->rd_index;
		bool		all = form->indisunique && form->indisvalid &&
			heap_attisnull(index->rd_indextuple, Anum_pg_index_indpred, NULL) &&
			heap_attisnull(index->rd_indextuple, Anum_pg_index_indexprs, NULL);
		int			k;

		for (k = 0; all && k < form->indnkeyatts; k++)
		{
			AttrNumber	att = form->indkey.values[k];
			ListCell   *cc;
			bool		named = false;

			all = att > 0 && kyber_att_never_null(RelationGetDescr(rel), att - 1);
			foreach(cc, clauses)
			{
				SortGroupClause *sgc = lfirst_node(SortGroupClause, cc);
				TargetEntry *tle = get_sortgroupclause_tle(sgc, dq->targetList);
				Var		   *var = (Var *) tle->expr;

				if (IsA(var, Var) && var->varlevelsup == 0 && var->varno == rtindex && var->varattno == att && OidIsValid(sgc->eqop) &&
					get_op_opfamily_strategy(sgc->eqop, index->rd_opfamily[k]) == BTEqualStrategyNumber &&
					var->varcollid == index->rd_indcollation[k])
					named = true;
			}
			all = all && named;
		}
		index_close(index, AccessShareLock);
		if (all)
		{
			found = true;
			break;
		}
	}
	list_free(indexes);
	list_free(clauses);
	return found;
}

/* Whether every window function of the query is one whose value does not follow the order of its window's peers, or is over a window that has none. */
static bool
windows_peer_safe(Query *dq, int rtindex, Relation rel)
{
	List	   *funcs = NIL;
	ListCell   *lc;
	ListCell   *fc;
	bool		ok = true;

	(void) window_funcs_walker((Node *) dq->targetList, &funcs);
	foreach(lc, dq->windowClause)
	{
		WindowClause *wc = lfirst_node(WindowClause, lc);
		bool		peer_free = true;

		foreach(fc, funcs)
		{
			WindowFunc *wf = lfirst(fc);

			if (wf->winref == wc->winref && !window_peer_free(wf, wc))
				peer_free = false;
		}
		if (!peer_free && !window_unique(dq, rtindex, rel, wc))
		{
			ok = false;
			break;
		}
	}
	list_free(funcs);
	return ok;
}

/* Whether a query in FROM names nothing of the statement around it, a CTE of its or a column: then it plans alone. */
static bool
names_outside_walker(Node *node, void *context)
{
	int		   *level = context;

	if (node == NULL)
		return false;
	if (IsA(node, RangeTblEntry))
		return ((RangeTblEntry *) node)->rtekind == RTE_CTE && (int) ((RangeTblEntry *) node)->ctelevelsup > *level;
	if (IsA(node, Var))
		return (int) ((Var *) node)->varlevelsup > *level;
	if (IsA(node, Aggref))
		return (int) ((Aggref *) node)->agglevelsup > *level;
	if (IsA(node, PlaceHolderVar))
		return (int) ((PlaceHolderVar *) node)->phlevelsup > *level;
	if (IsA(node, Query))
	{
		bool		found;

		(*level)++;
		found = query_tree_walker((Query *) node, names_outside_walker, context, QTW_EXAMINE_RTES_BEFORE);
		(*level)--;
		return found;
	}
	return expression_tree_walker(node, names_outside_walker, context);
}

/*
 * A window statement's driving table and key: the table every window's rows come from, read once, and the columns of it every window the statement computes partitions by, in the order of their numbers. No frame leaves its partition, so a partition's rows come from the statement restricted to its key, as a group's row does from the statement restricted to its group, and the probe's rows replace every row held under the key. A change names the partition its old row was in and the one its new row is in, the old row's known as a group's is (classify_group). `dq` is the query the windows are in: the statement, or the subquery or CTE in FROM at `outer` whose window an outer WHERE limits (`where rn <= 3`). Each function's value must not follow the order of its window's peers, which a probe can meet in another order than a run, unless the window has none (window_unique).
 */
static bool
classify_window(DeltaPlan *p, Query *q, int outer, int outer_cte, Query *dq, int rtindex)
{
	RangeTblEntry *rte = rt_fetch(rtindex, dq->rtable);
	Relation	rel;
	CountRel	count;
	List	   *funcs = NIL;
	List	   *used = NIL;
	List	   *rels;
	ListCell   *lc;
	ListCell   *fc;
	bool		ok;
	int			saved_extra = list_length(p->extra_targets);
	int			i;

	if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
		return false;
	count.relid = rte->relid;
	count.n = 0;
	(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
	if (count.n != 1)
		return false;
	(void) window_funcs_walker((Node *) dq->targetList, &funcs);
	/* The windows its functions are computed over: a named one no function uses computes nothing. */
	foreach(lc, dq->windowClause)
	{
		WindowClause *wc = lfirst_node(WindowClause, lc);

		foreach(fc, funcs)
			if (((WindowFunc *) lfirst(fc))->winref == wc->winref)
			{
				used = lappend(used, wc);
				break;
			}
	}
	if (used == NIL)
		return false;
	/* The key: each column of the driving table the first window partitions by, as it is, that every other window partitions by too, by the same equality. */
	p->nkeys = 0;
	foreach(lc, ((WindowClause *) linitial(used))->partitionClause)
	{
		SortGroupClause *sgc = lfirst_node(SortGroupClause, lc);
		Var		   *var = (Var *) get_sortgroupclause_tle(sgc, dq->targetList)->expr;
		ListCell   *wc;
		bool		everywhere = true;
		int			at;

		if (!IsA(var, Var) || var->varlevelsup != 0 || var->varno != rtindex || var->varattno <= 0 || !OidIsValid(sgc->eqop))
			continue;
		for_each_from(wc, used, 1)
		{
			ListCell   *pc;
			bool		found = false;

			foreach(pc, lfirst_node(WindowClause, wc)->partitionClause)
			{
				SortGroupClause *other = lfirst_node(SortGroupClause, pc);
				Var		   *ov = (Var *) get_sortgroupclause_tle(other, dq->targetList)->expr;

				if (IsA(ov, Var) && ov->varlevelsup == 0 && ov->varno == rtindex && ov->varattno == var->varattno && other->eqop == sgc->eqop)
					found = true;
			}
			everywhere = everywhere && found;
		}
		for (at = 0; at < p->nkeys && p->keyatts[at] != var->varattno; at++)
			;
		if (!everywhere || at < p->nkeys)
			continue;
		if (p->nkeys == INDEX_MAX_KEYS)
			return false;
		for (at = p->nkeys; at > 0 && p->keyatts[at - 1] > var->varattno; at--)
		{
			p->keyatts[at] = p->keyatts[at - 1];
			p->keyeq[at] = p->keyeq[at - 1];
		}
		p->keyatts[at] = var->varattno;
		p->keyeq[at] = sgc->eqop;
		p->nkeys++;
	}
	if (p->nkeys == 0)
		return false;
	rel = table_open(rte->relid, AccessShareLock);
	ok = changes_decoded(rel) && !one_row(q, outer, dq, rtindex, rel) &&
		(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? rte->inh : !(rte->inh && rel->rd_rel->relhassubclass));
	/* No function follows the order of its window's peers, or its window has none: checked again whenever the table is (driving_unchanged), since the index that tells peers apart can go while the query stays as it was. */
	ok = ok && windows_peer_safe(dq, rtindex, rel);
	if (ok)
	{
		rels = driving_relations(rel, p->nkeys, p->keyatts, &p->old_keyed);
		ok = rels != NIL;
		p->ndriving = list_length(rels);
		p->driving = palloc(sizeof(Oid) * Max(p->ndriving, 1));
		foreach(lc, rels)
			p->driving[foreach_current_index(lc)] = lfirst_oid(lc);
		list_free(rels);
	}
	for (i = 0; ok && i < p->nkeys; i++)
	{
		Form_pg_attribute a = TupleDescAttr(RelationGetDescr(rel), p->keyatts[i] - 1);

		p->keytypes[i] = a->atttypid;
		/* By the column, typmod and all: a numeric of a declared scale holds each value in one form. */
		if (!kyber_expr_equal_is_identical((Node *) makeVar(rtindex, p->keyatts[i], a->atttypid, a->atttypmod, a->attcollation, 0)))
		{
			ok = false;
			break;
		}
		p->keycols[i] = target_of(q, outer, dq, rtindex, p->keyatts[i]);
		if (p->keycols[i] < 0)
		{
			AttrNumber	sub_att = outer == 0 ? p->keyatts[i] : subquery_col_of(dq, rtindex, p->keyatts[i]);

			if (sub_att > 0)
				p->keycols[i] = add_extra_target(p, (Expr *) makeVar(outer == 0 ? rtindex : outer, sub_att, a->atttypid, a->atttypmod, a->attcollation, 0));
			else
				ok = false;
		}
	}
	if (ok)
	{
		int			level = 0;

		p->grouped = true;
		p->windowed = true;
		p->relid = rte->relid;
		p->outer = outer;
		p->outer_cte = outer_cte;
		p->rtindex = rtindex;
		p->keyindex = InvalidOid;
		p->desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
		p->maintain = NULL;
		/* As for a group's (classify_group): the worker can remember each row's partition by its identity, from a statement of the query the windows are in, which must plan alone. */
		if (!p->old_keyed && OidIsValid(identity_index(rel)) && rel->rd_rel->relreplident != REPLICA_IDENTITY_NOTHING &&
			(outer == 0 || !query_tree_walker(dq, names_outside_walker, &level, QTW_EXAMINE_RTES_BEFORE)))
		{
			Relation	index = index_open(identity_index(rel), AccessShareLock);
			bool		known = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
			int			n = known ? index->rd_index->indnkeyatts : 0;

			for (i = 0; known && i < n; i++)
			{
				AttrNumber	att = index->rd_index->indkey.values[i];
				int			at = i;
				Oid			base;

				if (att <= 0)
				{
					known = false;
					break;
				}
				for (; at > 0 && p->idatts[at - 1] > att; at--)
					p->idatts[at] = p->idatts[at - 1];
				p->idatts[at] = att;
				base = getBaseType(TupleDescAttr(RelationGetDescr(rel), att - 1)->atttypid);
				if (base >= FirstNormalObjectId && !type_is_enum(base))
					known = false;
			}
			index_close(index, AccessShareLock);
			if (known)
			{
				List	   *logged = driving_relations(rel, n, p->idatts, NULL);

				known = logged != NIL;
				list_free(logged);
			}
			p->nid = known ? n : 0;
			for (i = 0; i < p->nid; i++)
				p->idtypes[i] = TupleDescAttr(RelationGetDescr(rel), p->idatts[i] - 1)->atttypid;
		}
	}
	if (!ok && list_length(p->extra_targets) > saved_extra)
		p->extra_targets = list_truncate(p->extra_targets, saved_extra);
	table_close(rel, AccessShareLock);
	list_free(funcs);
	list_free(used);
	return ok;
}

/*
 * A UNION is the set of its arms' rows: a grouping of the UNION ALL by every column, a row of it there while any arm has one. So the first arm's table drives a grouping by its targets, each a column of it (classify_group, on a copy of the arm whose GROUP BY is the UNION's own), and each other arm's table is a secondary (DeltaSecondary.union_key) whose targets are columns of it in the same places, of the same types. A change to any arm's row names the rows the result had and has by its values there, as it was and as it is, whichever arm's WHERE it passes: a probe for one that no arm returns takes it away. A probe for a row restricts every arm to those values, by the equalities the UNION compares them with, so it returns that row once if any arm has it. A row with a NULL runs, as a grouping's group of NULLs does where no state is kept. The values an old row had come from the log where they are its identity's or the identity is FULL, and else from a map of the table the worker keeps, as a sublink's.
 */
static bool
classify_union_distinct(DeltaPlan *p, Query *q, List *arms)
{
	SetOperationStmt *top = castNode(SetOperationStmt, q->setOperations);
	int			ncols = list_length(top->colTypes);
	AttrNumber	atts[KYBER_DELTA_MAX_SEC + 1][INDEX_MAX_KEYS];
	Query	   *first;
	ListCell   *lc;
	int			saved_extra = list_length(p->extra_targets);
	int			i;

	if (kyber_delta_aggregates == KYBER_AGGREGATES_OFF || ncols == 0 || ncols > INDEX_MAX_KEYS || ncols != p->visible_ncols || list_length(top->groupClauses) != ncols)
		return false;
	foreach(lc, arms)
	{
		RangeTblEntry *rte = rt_fetch(lfirst_int(lc), q->rtable);
		Query	   *sub = rte->subquery;
		RangeTblRef *ref;
		RangeTblEntry *trte;
		CountRel	count;
		ListCell   *tc;
		int			arm = foreach_current_index(lc);

		if (rte->rtekind != RTE_SUBQUERY || sub == NULL || !probe_shape(sub, true) || sub->sortClause != NIL || grouped_shape(sub) || sub->hasWindowFuncs ||
			list_length(sub->targetList) != ncols || list_length(sub->jointree->fromlist) != 1 || !IsA(linitial(sub->jointree->fromlist), RangeTblRef))
			return false;
		ref = linitial_node(RangeTblRef, sub->jointree->fromlist);
		trte = rt_fetch(ref->rtindex, sub->rtable);
		if (trte->rtekind != RTE_RELATION || (trte->relkind != RELKIND_RELATION && trte->relkind != RELKIND_PARTITIONED_TABLE) || trte->tablesample != NULL)
			return false;
		/* Its table once in the statement: no other arm's, and nothing else reads it. */
		count.relid = trte->relid;
		count.n = 0;
		(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
		if (count.n != 1)
			return false;
		/* Each target a column of its table as it is, of the UNION's type and collation, compared by an equality that tells apart only what differs in bytes, and no column twice. */
		foreach(tc, sub->targetList)
		{
			TargetEntry *tle = lfirst_node(TargetEntry, tc);
			Var		   *var = (Var *) tle->expr;
			int			col = foreach_current_index(tc);
			int			j;

			if (tle->resjunk || !IsA(var, Var) || var->varno != ref->rtindex || var->varlevelsup != 0 || var->varattno <= 0 ||
				var->vartype != list_nth_oid(top->colTypes, col) || var->varcollid != list_nth_oid(top->colCollations, col) ||
				!OidIsValid(lfirst_node(SortGroupClause, list_nth_cell(top->groupClauses, col))->eqop) ||
				!equal_is_identical(var->vartype, var->vartypmod, var->varcollid))
				return false;
			for (j = 0; j < col; j++)
				if (atts[arm][j] == var->varattno)
					return false;
			atts[arm][col] = var->varattno;
		}
	}
	/* The first arm grouped by every column, as the UNION compares them. */
	first = copyObject(rt_fetch(linitial_int(arms), q->rtable)->subquery);
	first->groupClause = NIL;
	foreach(lc, first->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);
		SortGroupClause *sgc = copyObject(list_nth_node(SortGroupClause, top->groupClauses, foreach_current_index(lc)));

		tle->ressortgroupref = foreach_current_index(lc) + 1;
		sgc->tleSortGroupRef = tle->ressortgroupref;
		first->groupClause = lappend(first->groupClause, sgc);
	}
	if (!classify_group(p, first, linitial_node(RangeTblRef, first->jointree->fromlist)->rtindex) || p->nkeys != ncols || list_length(p->extra_targets) != saved_extra)
		return false;
	p->outer = linitial_int(arms);
	/* A row of the result is there while any arm has it, which no state of the first arm's says: each is read again. */
	p->maintain = NULL;
	for_each_from(lc, arms, 1)
	{
		Query	   *sub = rt_fetch(lfirst_int(lc), q->rtable)->subquery;
		RangeTblRef *ref = linitial_node(RangeTblRef, sub->jointree->fromlist);
		RangeTblEntry *trte = rt_fetch(ref->rtindex, sub->rtable);
		DeltaSecondary *sec = &p->sec[p->nsec];
		int			arm = foreach_current_index(lc);
		Relation	rel;
		bool		ok;

		memset(sec, 0, sizeof(DeltaSecondary));
		rel = table_open(trte->relid, AccessShareLock);
		sec->keyindex = identity_index(rel);
		ok = rel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT && OidIsValid(sec->keyindex) &&
			(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? trte->inh : !(trte->inh && rel->rd_rel->relhassubclass));
		if (ok)
		{
			Relation	index = index_open(sec->keyindex, AccessShareLock);

			ok = index->rd_index->indisvalid && index->rd_index->indnkeyatts <= INDEX_MAX_KEYS;
			sec->nkeys = ok ? index->rd_index->indnkeyatts : 0;
			for (i = 0; ok && i < sec->nkeys; i++)
			{
				sec->keyatts[i] = index->rd_index->indkey.values[i];
				ok = sec->keyatts[i] > 0;
				if (ok)
					sec->keytypes[i] = TupleDescAttr(RelationGetDescr(rel), sec->keyatts[i] - 1)->atttypid;
			}
			index_close(index, AccessShareLock);
		}
		if (ok)
		{
			List	   *rels = driving_relations(rel, sec->nkeys, sec->keyatts, NULL);
			ListCell   *rc;

			ok = rels != NIL;
			sec->nrels = list_length(rels);
			sec->rels = palloc(sizeof(Oid) * Max(sec->nrels, 1));
			foreach(rc, rels)
				sec->rels[foreach_current_index(rc)] = lfirst_oid(rc);
			list_free(rels);
		}
		if (ok)
		{
			sec->union_key = true;
			sec->arm = lfirst_int(lc);
			sec->rtindex = ref->rtindex;
			sec->relid = trte->relid;
			sec->desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
			sec->ncorr = p->nkeys;
			sec->corr_in_identity = true;
			for (i = 0; i < p->nkeys; i++)
			{
				bool		in_identity = false;
				int			j;

				sec->corratts[i] = atts[arm][p->keycols[i]];
				sec->corrtypes[i] = p->keytypes[i];
				sec->corrcolls[i] = list_nth_oid(top->colCollations, p->keycols[i]);
				for (j = 0; j < sec->nkeys; j++)
					in_identity |= sec->keyatts[j] == sec->corratts[i];
				sec->corr_in_identity &= in_identity;
			}
			sec->corr_logged = sec->corr_in_identity || logs_whole(rel);
			sec->corrrt = ref->rtindex;
			if (!sec->corr_in_identity)
				sec->corrq = copyObject(sub);
			p->nsec++;
		}
		table_close(rel, AccessShareLock);
		if (!ok)
			return false;
	}
	return true;
}

/*
 * A UNION ALL is a multiset of its arms' rows, each arm's row by row a function of one table's. So each arm is a subquery of one table, keyed by its replica identity of one column, every arm's of one type, and each shows that key in one more column, hidden: the driving key. The first arm's table drives; each other arm's is a secondary (DeltaSecondary.arm) whose change of key k is the driving key k. A probe for k restricts every arm to its key k, so it returns every row the result holds under k, from whichever arm, and they replace those held. The columns are added to the classification's own copy of the query, which seeds and probes are planned from; a run is the statement's own plan.
 */
static bool
classify_union(DeltaPlan *p, Query *q)
{
	List	   *arms = NIL;
	ListCell   *lc;
	Oid			type = InvalidOid;
	Oid			coll = InvalidOid;
	AttrNumber	col = p->visible_ncols + 1;
	Query	   *sub;
	RangeTblRef *ref;
	bool		ok = true;
	int			all = -1;

	if (!union_arms(q->setOperations, &arms, &all) || list_length(arms) > KYBER_DELTA_MAX_SEC + 1)
		return false;
	if (!all)
	{
		ok = classify_union_distinct(p, q, arms);
		list_free(arms);
		return ok;
	}
	foreach(lc, arms)
	{
		RangeTblEntry *rte = rt_fetch(lfirst_int(lc), q->rtable);
		RangeTblEntry *trte;
		Relation	rel;
		Oid			identity;
		AttrNumber	att = 0;
		Form_pg_attribute a;

		sub = rte->subquery;
		if (rte->rtekind != RTE_SUBQUERY || sub == NULL || !probe_shape(sub, true) || sub->sortClause != NIL || grouped_shape(sub) || sub->hasWindowFuncs ||
			list_length(sub->targetList) != col - 1 || list_length(sub->jointree->fromlist) != 1 || !IsA(linitial(sub->jointree->fromlist), RangeTblRef))
			return false;
		ref = linitial_node(RangeTblRef, sub->jointree->fromlist);
		trte = rt_fetch(ref->rtindex, sub->rtable);
		if (trte->rtekind != RTE_RELATION)
			return false;
		rel = table_open(trte->relid, AccessShareLock);
		identity = identity_index(rel);
		if (OidIsValid(identity))
		{
			Relation	index = index_open(identity, AccessShareLock);

			if (index->rd_index->indnkeyatts == 1)
				att = index->rd_index->indkey.values[0];
			index_close(index, AccessShareLock);
		}
		if (att > 0)
		{
			a = TupleDescAttr(RelationGetDescr(rel), att - 1);
			if (foreach_current_index(lc) == 0)
			{
				type = a->atttypid;
				coll = a->attcollation;
			}
			ok = a->atttypid == type && a->attcollation == coll;
			if (ok)
			{
				sub->targetList = lappend(sub->targetList, makeTargetEntry((Expr *) makeVar(ref->rtindex, att, a->atttypid, a->atttypmod, a->attcollation, 0), col, pstrdup("kyber_key"), false));
				rte->eref->colnames = lappend(rte->eref->colnames, makeString(pstrdup("kyber_key")));
			}
		}
		else
			ok = false;
		table_close(rel, AccessShareLock);
		if (!ok)
			return false;
	}
	/* The first arm's table drives, its key the hidden column whether or not the arm shows it too, since another arm's column there need not be its key. */
	sub = rt_fetch(linitial_int(arms), q->rtable)->subquery;
	ref = linitial_node(RangeTblRef, sub->jointree->fromlist);
	if (!classify_driving(p, q, linitial_int(arms), 0, sub, ref->rtindex) || p->keyless || p->nkeys != 1 || p->keytypes[0] != type)
		return false;
	p->extra_targets = NIL;
	p->keycols[0] = add_extra_target(p, (Expr *) makeVar(linitial_int(arms), col, type, -1, coll, 0));
	for_each_from(lc, arms, 1)
	{
		RangeTblEntry *trte;
		DeltaSecondary *s = &p->sec[p->nsec];
		Relation	rel;
		CountRel	count;

		sub = rt_fetch(lfirst_int(lc), q->rtable)->subquery;
		ref = linitial_node(RangeTblRef, sub->jointree->fromlist);
		trte = rt_fetch(ref->rtindex, sub->rtable);
		if ((trte->relkind != RELKIND_RELATION && trte->relkind != RELKIND_PARTITIONED_TABLE) || trte->tablesample != NULL)
			return false;
		/* Its table once in the statement, so no other arm's, nor the driving table, and nothing else reads it. */
		count.relid = trte->relid;
		count.n = 0;
		(void) query_tree_walker(q, count_rel_walker, &count, QTW_EXAMINE_RTES_BEFORE);
		if (count.n != 1)
			return false;
		memset(s, 0, sizeof(DeltaSecondary));
		rel = table_open(trte->relid, AccessShareLock);
		s->keyindex = identity_index(rel);
		ok = rel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT && OidIsValid(s->keyindex) &&
			(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE ? trte->inh : !(trte->inh && rel->rd_rel->relhassubclass));
		if (ok)
		{
			Relation	index = index_open(s->keyindex, AccessShareLock);

			ok = index->rd_index->indisvalid;
			s->keyatts[0] = index->rd_index->indkey.values[0];
			index_close(index, AccessShareLock);
		}
		if (ok)
		{
			List	   *rels = driving_relations(rel, 1, s->keyatts, NULL);
			ListCell   *rc;

			ok = rels != NIL;
			s->nrels = list_length(rels);
			s->rels = palloc(sizeof(Oid) * Max(s->nrels, 1));
			foreach(rc, rels)
				s->rels[foreach_current_index(rc)] = lfirst_oid(rc);
			list_free(rels);
		}
		if (ok)
		{
			s->nkeys = 1;
			s->keytypes[0] = type;
			s->keycols[0] = p->keycols[0];
			s->rtindex = ref->rtindex;
			s->arm = lfirst_int(lc);
			s->relid = trte->relid;
			s->desc = CreateTupleDescCopyConstr(RelationGetDescr(rel));
			p->nsec++;
		}
		table_close(rel, AccessShareLock);
		if (!ok)
			return false;
	}
	union_add_column(q->setOperations, type, coll);
	list_free(arms);
	return true;
}

/* A secondary's entry in a copy of the classified query: in its arm's subquery for an arm of a UNION ALL. */
static RangeTblEntry *
sec_rte(Query *q, DeltaSecondary *sec)
{
	if (sec->arm != 0)
		q = rt_fetch(sec->arm, q->rtable)->subquery;
	return rt_fetch(sec->rtindex, q->rtable);
}

static bool
classify(DeltaPlan *p, Query *q)
{
	List	   *candidates = NIL;
	ListCell   *lc;
	bool		found = false;
	int			i;

	p->visible_ncols = 0;
	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);

		if (!tle->resjunk)
			p->visible_ncols++;
		else if (tle->ressortgroupref == 0)
			return false;		/* Unexpected non-sort resjunk column */
	}
	p->nsort = list_length(q->sortClause);
	if (p->nsort == 0 && ordered_from(q))
		return false;
	p->sortcol = palloc(sizeof(int) * p->nsort);
	p->sortop = palloc(sizeof(Oid) * p->nsort);
	p->sortcoll = palloc(sizeof(Oid) * p->nsort);
	p->nullsfirst = palloc(sizeof(bool) * p->nsort);
	i = 0;
	foreach(lc, q->sortClause)
	{
		SortGroupClause *sc = lfirst_node(SortGroupClause, lc);
		TargetEntry *tle = get_sortgroupclause_tle(sc, q->targetList);
		ListCell   *tc;
		int			col = 0;

		if (tle->resjunk)
		{
			Oid			t = exprType((Node *) tle->expr);

			if (!OidIsValid(t) || t == UNKNOWNOID)
				return false;
			col = add_extra_target(p, tle->expr);
		}
		else
		{
			foreach(tc, q->targetList)
			{
				if (lfirst(tc) == tle)
					break;
				if (!lfirst_node(TargetEntry, tc)->resjunk)
					col++;
			}
		}
		p->sortcol[i] = col;
		p->sortop[i] = sc->sortop;
		p->sortcoll[i] = exprCollation((Node *) tle->expr);
		p->nullsfirst[i] = sc->nulls_first;
		i++;
	}
	if (q->limitCount != NULL)
	{
		p->limit = (Expr *) expression_planner((Expr *) copyObject(q->limitCount));
		if (!IsA(p->limit, Const) && !(IsA(p->limit, Param) && ((Param *) p->limit)->paramkind == PARAM_EXTERN))
			return false;
		p->window_total = window_total(q);
	}
	if (q->setOperations != NULL)
		found = classify_union(p, q);
	else
		preserved_rels((Node *) q->jointree, &candidates);
	foreach(lc, candidates)
	{
		int			rt = lfirst_int(lc);
		RangeTblEntry *rte = rt_fetch(rt, q->rtable);
		List	   *inner = NIL;
		ListCell   *ic;

		/* A window statement is driven by the table its partitions are of, read directly. */
		if (q->hasWindowFuncs)
		{
			if (rte->rtekind == RTE_RELATION && classify_window(p, q, 0, 0, q, rt))
			{
				found = true;
				break;
			}
			continue;
		}
		/* An aggregate statement is driven by the table its groups are of, read directly. */
		if (grouped_shape(q))
		{
			if (rte->rtekind == RTE_RELATION && classify_group(p, q, rt))
			{
				found = true;
				break;
			}
			continue;
		}
		if (rte->rtekind == RTE_RELATION && classify_driving(p, q, 0, 0, q, rt))
		{
			found = true;
			break;
		}
		/* A view, or a subquery in FROM, whose rows are row by row a function of one table's: the table drives through it. So it does through one whose rows are partition by partition a function of its rows (classify_window). */
		if (rte->rtekind == RTE_SUBQUERY && !rte->lateral && (probe_shape(rte->subquery, true) || window_sub_shape(rte->subquery)))
		{
			bool		windows = rte->subquery->hasWindowFuncs;

			preserved_rels((Node *) rte->subquery->jointree, &inner);
			foreach(ic, inner)
				if (rt_fetch(lfirst_int(ic), rte->subquery->rtable)->rtekind == RTE_RELATION &&
					(windows ? classify_window(p, q, rt, 0, rte->subquery, lfirst_int(ic)) : classify_driving(p, q, rt, 0, rte->subquery, lfirst_int(ic))))
				{
					found = true;
					break;
				}
			list_free(inner);
			if (found)
				break;
		}
		/* A simple non-recursive CTE referenced once in FROM: the table drives through it. */
		if (rte->rtekind == RTE_CTE && rte->ctelevelsup == 0 && rte->ctename != NULL)
		{
			ListCell   *cc;
			int			cte_idx = 0;

			foreach(cc, q->cteList)
			{
				CommonTableExpr *cte = lfirst_node(CommonTableExpr, cc);

				cte_idx++;
				if (strcmp(cte->ctename, rte->ctename) == 0 && cte->ctematerialized != CTEMaterializeAlways && IsA(cte->ctequery, Query))
				{
					Query	   *cq = (Query *) cte->ctequery;
					CountCte	refs = {cte->ctename, 0, 0};

					(void) query_tree_walker(q, count_cte_walker, &refs, QTW_EXAMINE_RTES_BEFORE);
					if (refs.n == 1 && (probe_shape(cq, true) || window_sub_shape(cq)))
					{
						preserved_rels((Node *) cq->jointree, &inner);
						foreach(ic, inner)
							if (rt_fetch(lfirst_int(ic), cq->rtable)->rtekind == RTE_RELATION &&
								(cq->hasWindowFuncs ? classify_window(p, q, rt, cte_idx, cq, lfirst_int(ic)) : classify_driving(p, q, rt, cte_idx, cq, lfirst_int(ic))))
							{
								found = true;
								break;
							}
						list_free(inner);
					}
					break;
				}
			}
			if (found)
				break;
		}
	}
	list_free(candidates);
	if (!found)
		return false;

	/* Classify secondary joined tables for non-driving join probes, then the tables its sublinks read. A group's row can change with any row a joined table's change reaches: the groups such a change reaches are the statement's to say (classify_images). */
	if (!p->grouped && q->setOperations == NULL)
	{
		classify_secondaries(p, q);
		classify_sublinks(p, q);
	}
	else
		classify_images(p, q);
	/* Collect TOAST relation OIDs of driving & secondary tables so Gear 2 ring delta skips TOAST chunks (the main table tuple is in the same frame). */
	{
		List	   *tlist = NIL;
		int			s;

		for (i = 0; i < p->ndriving; i++)
		{
			Relation	r = try_table_open(p->driving[i], AccessShareLock);

			if (r != NULL)
			{
				if (OidIsValid(r->rd_rel->reltoastrelid))
					tlist = list_append_unique_oid(tlist, r->rd_rel->reltoastrelid);
				table_close(r, AccessShareLock);
			}
		}
		for (s = 0; s < p->nsec; s++)
			for (i = 0; i < p->sec[s].nrels; i++)
			{
				Relation	r = try_table_open(p->sec[s].rels[i], AccessShareLock);

				if (r != NULL)
				{
					if (OidIsValid(r->rd_rel->reltoastrelid))
						tlist = list_append_unique_oid(tlist, r->rd_rel->reltoastrelid);
					table_close(r, AccessShareLock);
				}
			}
		p->ntoasts = list_length(tlist);
		if (p->ntoasts > 0)
		{
			ListCell   *tc;

			p->toasts = palloc(sizeof(Oid) * p->ntoasts);
			foreach(tc, tlist)
				p->toasts[foreach_current_index(tc)] = lfirst_oid(tc);
		}
		list_free(tlist);
	}

	/* Eagerly resolve key binary send functions inside the transaction so Gear 2 ring filtering never touches syscache outside a transaction. */
	ready_keysend(p);
	for (i = 0; i < p->nsec; i++)
		ready_sec_keysend(p, &p->sec[i]);

	/* Fill target metadata for both visible and extra trailing columns. */
	p->ncols = p->visible_ncols + list_length(p->extra_targets);
	p->target_type = palloc(sizeof(Oid) * Max(p->ncols, 1));
	p->target_len = palloc(sizeof(int16) * Max(p->ncols, 1));
	p->target_byval = palloc(sizeof(bool) * Max(p->ncols, 1));
	i = 0;
	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);

		if (tle->resjunk)
			continue;
		p->target_type[i] = exprType((Node *) tle->expr);
		get_typlenbyval(p->target_type[i], &p->target_len[i], &p->target_byval[i]);
		i++;
	}
	foreach(lc, p->extra_targets)
	{
		p->target_type[i] = exprType((Node *) lfirst(lc));
		get_typlenbyval(p->target_type[i], &p->target_len[i], &p->target_byval[i]);
		i++;
	}
	return true;
}

/* The driving table's entry in a copy of the classified query, and the query it is in. */
static RangeTblEntry *
driving_rte(DeltaPlan *p, Query *q, Query **in)
{
	if (p->outer_cte > 0)
		q = (Query *) list_nth_node(CommonTableExpr, q->cteList, p->outer_cte - 1)->ctequery;
	else if (p->outer != 0)
		q = rt_fetch(p->outer, q->rtable)->subquery;
	if (in)
		*in = q;
	return rt_fetch(p->rtindex, q->rtable);
}

/*
 * A statement that is one inlined call and nothing more (`select * from f(1)`, as a function server sends one) takes its order from the body's ORDER BY: Postgres pulls up no subquery that sorts (is_simple_subquery), and plans the statement as a scan of the sorted body, whose order a projection of its columns keeps. Each sort column must be one the statement shows as it is, a column of the call of the body's type and collation, for a run's rows to say where a row goes; anything else in the statement (a qual, a join, a LIMIT of its own) leaves it with no order, and on runs. Runs check the state built this way as they check every other.
 */
static void
call_order(Query *q)
{
	RangeTblRef *rtr;
	RangeTblEntry *rte;
	ListCell   *lc;
	ListCell   *sc;
	ListCell   *tc;
	List	   *shown = NIL;
	List	   *sort = NIL;
	Index		ref = 0;

	if (q->commandType != CMD_SELECT || q->sortClause != NIL || q->limitCount != NULL || q->limitOffset != NULL || q->hasAggs || q->hasWindowFuncs || q->hasTargetSRFs ||
		q->groupClause != NIL || q->groupingSets != NIL || q->havingQual != NULL || q->distinctClause != NIL || q->setOperations != NULL || q->cteList != NIL ||
		q->jointree == NULL || q->jointree->quals != NULL || list_length(q->jointree->fromlist) != 1 || !IsA(linitial(q->jointree->fromlist), RangeTblRef))
		return;
	rtr = linitial_node(RangeTblRef, q->jointree->fromlist);
	rte = rt_fetch(rtr->rtindex, q->rtable);
	if (rte->rtekind != RTE_SUBQUERY || rte->lateral || rte->subquery->sortClause == NIL || rte->subquery->limitCount != NULL || rte->subquery->limitOffset != NULL)
		return;
	foreach(lc, rte->subquery->sortClause)
	{
		TargetEntry *inner = get_sortgroupclause_tle(lfirst_node(SortGroupClause, lc), rte->subquery->targetList);
		TargetEntry *outer = NULL;

		if (inner->resjunk)
			return;
		foreach(tc, q->targetList)
		{
			TargetEntry *tle = lfirst_node(TargetEntry, tc);
			Var		   *var = (Var *) tle->expr;

			/* The call's column has the type and collation the function declares, which a RETURNS TABLE column's text does not carry over from the body's. */
			if (!tle->resjunk && IsA(var, Var) && var->varno == rtr->rtindex && var->varattno == inner->resno && var->varlevelsup == 0 &&
				var->vartype == exprType((Node *) inner->expr) && var->varcollid == exprCollation((Node *) inner->expr))
			{
				outer = tle;
				break;
			}
		}
		if (outer == NULL)
			return;
		shown = lappend(shown, outer);
	}
	foreach(lc, q->targetList)
		ref = Max(ref, lfirst_node(TargetEntry, lc)->ressortgroupref);
	forboth(sc, rte->subquery->sortClause, tc, shown)
	{
		SortGroupClause *lifted = copyObject(lfirst_node(SortGroupClause, sc));
		TargetEntry *tle = lfirst_node(TargetEntry, tc);

		if (tle->ressortgroupref == 0)
			tle->ressortgroupref = ++ref;
		lifted->tleSortGroupRef = tle->ressortgroupref;
		sort = lappend(sort, lifted);
	}
	q->sortClause = sort;
}

/*
 * Each call in this query's FROM of a SQL function that Postgres inlines, made the function's body, a subquery in FROM, as the planner makes it before it plans (preprocess_function_rtes): so the body's tables can drive, and the probe, planned from what was classified, reads what a run reads. Postgres's own inliner decides which, as the current role, whose EXECUTE it needs. A function with a support function stays a call: from Postgres 19 that function inlines it, and a planner's state this has none of is its to read. The inliner reads of the planner's state only where to note the plan's dependencies, which the plan cache's own analysis notes for the probe. Returns whether it inlined any.
 */
static bool
inline_calls(Query *q)
{
	PlannerGlobal glob;
	PlannerInfo root;
	ListCell   *lc;
	bool		any = false;

	MemSet(&glob, 0, sizeof(glob));
	NodeSetTag(&glob, T_PlannerGlobal);
	MemSet(&root, 0, sizeof(root));
	NodeSetTag(&root, T_PlannerInfo);
	root.glob = &glob;
	root.parse = q;
	root.query_level = 1;
	foreach(lc, q->rtable)
	{
		RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);
		RangeTblFunction *rtfunc;
		HeapTuple	tp;
		bool		sql;
		Query	   *body;

		if (rte->rtekind != RTE_FUNCTION || list_length(rte->functions) != 1)
			continue;
		rtfunc = linitial_node(RangeTblFunction, rte->functions);
		if (!IsA(rtfunc->funcexpr, FuncExpr))
			continue;
		tp = SearchSysCache1(PROCOID, ObjectIdGetDatum(((FuncExpr *) rtfunc->funcexpr)->funcid));
		if (!HeapTupleIsValid(tp))
			continue;
		sql = ((Form_pg_proc) GETSTRUCT(tp))->prolang == SQLlanguageId && !OidIsValid(((Form_pg_proc) GETSTRUCT(tp))->prosupport);
		ReleaseSysCache(tp);
		if (!sql)
			continue;
		/* The inliner takes a call as the planner hands it one: simplified, its named arguments in place and its defaults added (preprocess_function_rtes). */
		rte->functions = (List *) eval_const_expressions(&root, (Node *) rte->functions);
#if PG_VERSION_NUM >= 190000
		body = inline_function_in_from(&root, rte);
#else
		body = inline_set_returning_function(&root, rte);
#endif
		if (body == NULL)
			continue;
		rte->rtekind = RTE_SUBQUERY;
		rte->subquery = body;
		rte->security_barrier = false;
		rte->functions = NIL;
		rte->funcordinality = false;
		any = true;
	}
	if (any)
		call_order(q);
	return any;
}


/*
 * SELECT DISTINCT is GROUP BY every column it returns, with no aggregate: each row of its result is one group's, there while the group has a row. Written as that grouping, the statement is
 * classified, probed and kept as one (classify_group): its columns must be the driving table's own, as a grouping's are. DISTINCT ON keeps one row of each group, by an order, and is no such grouping.
 */
static bool
distinct_is_grouping(Query *q)
{
	return q->commandType == CMD_SELECT && q->distinctClause != NIL && !q->hasDistinctOn && !q->hasAggs && q->groupClause == NIL && q->groupingSets == NIL && q->havingQual == NULL &&
		!q->hasWindowFuncs && q->windowClause == NIL && !q->hasTargetSRFs && q->setOperations == NULL;
}

/*
 * Whether a subquery is one table's rows, each as some expressions of its columns, filtered by a WHERE and nothing else: what the planner would flatten into the statement that reads it.
 * One with a sublink stays as it is, and so does a view, whose entry in the range table (two of its own before Postgres 16) is what its permission is checked by.
 */
static bool
flat_subquery(Query *sq)
{
	RangeTblEntry *rte;

	if (sq == NULL || !IsA(sq, Query) || sq->commandType != CMD_SELECT || sq->hasAggs || sq->hasWindowFuncs || sq->hasTargetSRFs || sq->hasSubLinks || sq->hasDistinctOn ||
		sq->hasRecursive || sq->hasModifyingCTE || sq->hasForUpdate || sq->cteList != NIL || sq->setOperations != NULL || sq->groupClause != NIL || sq->groupingSets != NIL ||
		sq->havingQual != NULL || sq->windowClause != NIL || sq->distinctClause != NIL || sq->sortClause != NIL || sq->limitOffset != NULL || sq->limitCount != NULL ||
		sq->rowMarks != NIL || sq->jointree == NULL || list_length(sq->jointree->fromlist) != 1 || !IsA(linitial(sq->jointree->fromlist), RangeTblRef) ||
		list_length(sq->rtable) != 1 || linitial_node(RangeTblRef, sq->jointree->fromlist)->rtindex != 1)
		return false;
	rte = linitial_node(RangeTblEntry, sq->rtable);
	if (rte->rtekind != RTE_RELATION || (rte->relkind != RELKIND_RELATION && rte->relkind != RELKIND_PARTITIONED_TABLE) || rte->tablesample != NULL)
		return false;
	return !contain_volatile_functions((Node *) sq->targetList) && !contain_volatile_functions(sq->jointree->quals);
}

/*
 * A grouped statement over a plain subquery, a view or a WITH query of one table is that grouping over the table itself: `with x as (select g, v from t where v > 3) select g, count(*)
 * from x group by g` groups t's rows where v > 3. Written so, the table drives it directly, with its groups kept and its rows' groups remembered as any grouping's are. This is the
 * planner's own flattening, for the one shape that needs no placeholder: a subquery the statement's FROM lists directly, on no side of an outer join, reading one table with a WHERE. A
 * WITH query is flattened where the planner would inline it: not recursive, not MATERIALIZED, and read once. The table's entry takes the subquery's place in the range table, so every
 * other entry keeps its number, and with it come its policies and the permissions it is checked for.
 */
static void
flatten_grouped(Query *q)
{
	ListCell   *lc;

	if (q->jointree == NULL)
		return;
	foreach(lc, q->jointree->fromlist)
	{
		RangeTblRef *rtr = lfirst(lc);
		RangeTblEntry *rte;
		RangeTblEntry *table;
		CommonTableExpr *cte = NULL;
		Query	   *sq = NULL;
		Query	   *flat;
		Node	   *quals;
		int			rt;

		if (!IsA(rtr, RangeTblRef))
			continue;
		rt = rtr->rtindex;
		rte = rt_fetch(rt, q->rtable);
		if (rte->rtekind == RTE_SUBQUERY && !rte->lateral && !rte->security_barrier)
		{
#if PG_VERSION_NUM >= 160000
			/* A view's entry is what its own permission is checked by: the view stays, and its statement runs. */
			if (OidIsValid(rte->relid) || rte->perminfoindex != 0)
				continue;
#endif
			sq = rte->subquery;
		}
		else if (rte->rtekind == RTE_CTE && rte->ctelevelsup == 0 && rte->ctename != NULL)
		{
			ListCell   *cc;

			foreach(cc, q->cteList)
			{
				CommonTableExpr *c = lfirst_node(CommonTableExpr, cc);
				CountCte	refs = {c->ctename, 0, 0};

				if (strcmp(c->ctename, rte->ctename) != 0)
					continue;
				(void) query_tree_walker(q, count_cte_walker, &refs, QTW_EXAMINE_RTES_BEFORE);
				if (!c->cterecursive && c->ctematerialized != CTEMaterializeAlways && refs.n == 1 && IsA(c->ctequery, Query))
				{
					cte = c;
					sq = (Query *) c->ctequery;
				}
				break;
			}
		}
		if (!flat_subquery(sq))
			continue;
		sq = copyObject(sq);
		table = linitial_node(RangeTblEntry, sq->rtable);
		ChangeVarNodes((Node *) sq->targetList, 1, rt, 0);
		ChangeVarNodes(sq->jointree->quals, 1, rt, 0);
		ChangeVarNodes((Node *) table->securityQuals, 1, rt, 0);
		quals = sq->jointree->quals;
		/* The table's entry and its permission check come along first: the copy below shares the lists. */
#if PG_VERSION_NUM >= 160000
		if (table->perminfoindex > 0)
		{
			q->rteperminfos = lappend(q->rteperminfos, list_nth(sq->rteperminfos, table->perminfoindex - 1));
			table->perminfoindex = list_length(q->rteperminfos);
		}
#endif
		flat = (Query *) ReplaceVarsFromTargetList((Node *) q, rt, 0, rte, sq->targetList,
#if PG_VERSION_NUM >= 180000
												   0,
#endif
												   REPLACEVARS_REPORT_ERROR, 0, &q->hasSubLinks);
		*q = *flat;
		lfirst(list_nth_cell(q->rtable, rt - 1)) = table;
		q->jointree->quals = quals == NULL ? q->jointree->quals : q->jointree->quals == NULL ? quals : (Node *) make_andclause(list_make2(quals, q->jointree->quals));
		q->hasRowSecurity |= sq->hasRowSecurity;
		/* The WITH query is read by nothing now. The copy above made its node anew, so it is found by its name. */
		if (cte != NULL)
		{
			ListCell   *cc;

			foreach(cc, q->cteList)
				if (strcmp(lfirst_node(CommonTableExpr, cc)->ctename, cte->ctename) == 0)
				{
					q->cteList = foreach_delete_current(q->cteList, cc);
					break;
				}
		}
	}
}

/* The form of an analysis that is classified and probed: its calls inlined, a DISTINCT written as its grouping, and a grouping over a plain subquery as one over its table. A run is the statement as it was written. */
static void
classified_form(Query *q)
{
	(void) inline_calls(q);
	if (distinct_is_grouping(q))
	{
		q->groupClause = q->distinctClause;
		q->distinctClause = NIL;
	}
	if (grouped_shape(q))
		flatten_grouped(q);
}

/* Whether the plan cache's analysis, inlined as it would be now, is what this classification classified: a function's body can change, and with it what the statement reads, while the analysis that calls it stays as it was. */
static bool
inlined_same(DeltaPlan *p, Query *source)
{
	MemoryContext scratch;
	MemoryContext old;
	ListCell   *lc;
	bool		calls = false;
	bool		same;

	foreach(lc, source->rtable)
		if (lfirst_node(RangeTblEntry, lc)->rtekind == RTE_FUNCTION)
			calls = true;
	if (!calls)
		return true;
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber inlining", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	source = copyObject(source);
	classified_form(source);
	same = equal(source, p->query);
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return same;
}

/*
 * What a statement's plan says of the path: its classification, or NULL when it stays on reruns.
 * Called in the run's subtransaction, on the plan that is running, as the query's role.
 */
DeltaPlan *
kyber_delta_classify(SPIPlanPtr spi, MemoryContext parent)
{
	List	   *sources = SPI_plan_get_plan_sources(spi);
	CachedPlanSource *ps;
	Query	   *q;
	MemoryContext cxt,
				old;
	DeltaPlan  *p;
	bool		ok;

	if (list_length(sources) != 1)
		return NULL;
	ps = linitial(sources);
	if (list_length(ps->query_list) != 1)
		return NULL;
	q = linitial_node(Query, ps->query_list);
	/* A call alone has no ORDER BY of its own until it takes its body's (call_order). */
	if (!probe_shape(q, false) && !distinct_is_grouping(q) && !(grouped_shape(q) && q->cteList != NIL) && !(q->sortClause == NIL && q->jointree != NULL && list_length(q->jointree->fromlist) == 1 && IsA(linitial(q->jointree->fromlist), RangeTblRef) &&
									rt_fetch(linitial_node(RangeTblRef, q->jointree->fromlist)->rtindex, q->rtable)->rtekind == RTE_FUNCTION))
		return NULL;
	/* Under the context it was called in until it is whole: an error takes it along. */
	cxt = AllocSetContextCreate(CurrentMemoryContext, "kyber delta plan", ALLOCSET_SMALL_SIZES);
	old = MemoryContextSwitchTo(cxt);
	p = palloc0(sizeof(DeltaPlan));
	p->cxt = cxt;
	p->gen = next_gen++;
	p->plan = spi;
	p->queries = ps->query_list;
	p->generation = ps->generation;
	p->source = copyObject(q);
	p->query = copyObject(q);
	classified_form(p->query);
#ifdef KYBER_PROBATION
	p->learned.probation = kyber_delta_probation;
	p->learned.family_probation = kyber_delta_probation;
#endif
	ok = probe_shape(p->query, false) && classify(p, p->query);
	MemoryContextSwitchTo(old);
	if (!ok)
	{
		MemoryContextDelete(cxt);
		return NULL;
	}
	MemoryContextSetParent(cxt, parent);
	return p;
}

/*
 * Whether what a classification read of its driving table is as it was: a table's change sends the plan cache to analyze its statements again, to the same query perhaps, under another replica identity, shape or persistence.
 */
static bool
driving_unchanged(DeltaPlan *p)
{
	RangeTblEntry *rte = driving_rte(p, p->query, NULL);
	Relation	rel = try_table_open(p->relid, AccessShareLock);
	bool		same;

	if (rel == NULL)
		return false;
	same = changes_decoded(rel) &&
		(rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE || !(rte->inh && rel->rd_rel->relhassubclass)) &&
		(p->grouped || identity_index(rel) == p->keyindex) && kyber_delta_desc_ok(p, RelationGetDescr(rel)) &&
		(!p->keyless || rel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE || rel->rd_rel->relreplident == REPLICA_IDENTITY_FULL) &&
		/* An aggregate ordered by a unique index's columns, and DISTINCT ON, are on the path by that index and their NOT NULL, which may have gone since. */
		(!p->grouped || group_order_proved(p->query)) &&
		/* A window told apart by a unique index, which may have gone since. */
		(!p->window_total || window_total(p->query));
	/* A partition attached or detached since, one changed in shape, or one whose replica identity no longer carries the key. */
	if (same)
	{
		bool		keyed = p->old_keyed;
		List	   *rels = driving_relations(rel, p->nkeys, p->keyatts, p->grouped ? &keyed : NULL);
		ListCell   *lc;

		same = list_length(rels) == p->ndriving && keyed == p->old_keyed;
		foreach(lc, rels)
			if (same && p->driving[foreach_current_index(lc)] != lfirst_oid(lc))
				same = false;
		list_free(rels);
	}
	/* A window's peers told apart as they were: the unique index, its columns' NOT NULL. */
	if (same && p->windowed)
	{
		Query	   *dq;

		(void) driving_rte(p, p->query, &dq);
		same = windows_peer_safe(dq, p->rtindex, rel);
	}
	table_close(rel, AccessShareLock);
	if (same && !p->grouped && !p->keyless)
	{
		Relation	index = index_open(p->keyindex, AccessShareLock);

		same = index->rd_index->indisvalid;
		index_close(index, AccessShareLock);
	}
	/* Also verify every classified secondary table is unchanged. */
	for (int s = 0; same && s < p->nsec; s++)
	{
		DeltaSecondary *sec = &p->sec[s];
		bool		inh = sec->sublink || sec_rte(p->query, sec)->inh;
		Relation	srel = try_table_open(sec->relid, AccessShareLock);

		if (srel == NULL)
			return false;
		same = srel->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT &&
			(srel->rd_rel->relkind == RELKIND_PARTITIONED_TABLE || !(inh && srel->rd_rel->relhassubclass)) &&
			identity_index(srel) == sec->keyindex && same_shape(sec->desc, RelationGetDescr(srel)) &&
			(!(sec->sublink || sec->union_key) || sec->corr_logged == (sec->corr_in_identity || logs_whole(srel)));
		if (same)
		{
			List	   *srels = driving_relations(srel, sec->nkeys, sec->keyatts, NULL);
			ListCell   *lc;

			same = list_length(srels) == sec->nrels;
			foreach(lc, srels)
				if (same && sec->rels[foreach_current_index(lc)] != lfirst_oid(lc))
					same = false;
			list_free(srels);
		}
		table_close(srel, AccessShareLock);
		if (same)
		{
			Relation	sidx = index_open(sec->keyindex, AccessShareLock);

			same = sidx->rd_index->indisvalid;
			index_close(sidx, AccessShareLock);
		}
	}
	return same;
}

/*
 * Whether a classification still says what the plan cache holds of this plan: the same plan, valid, and its analysis the one classified. The analysis is the same while its list and the source's generation are, which moves with each plan built, every analysis anew among them; past that, it is compared whole, and so are the bodies of the functions it inlines, as the query's role. A change to such a function makes the plan cache analyze its callers again, and a change to a table only its body reads makes a new generic plan, since the planner notes both of the plan it inlines into.
 */
bool
kyber_delta_current(DeltaPlan *p, SPIPlanPtr plan)
{
	List	   *sources;
	CachedPlanSource *ps;

	if (plan == NULL || p->plan != plan)
		return false;
	sources = SPI_plan_get_plan_sources(plan);
	if (list_length(sources) != 1)
		return false;
	ps = linitial(sources);
	if (!ps->is_valid || list_length(ps->query_list) != 1)
		return false;
	if (ps->query_list == p->queries && ps->generation == p->generation)
		return true;
	if (!equal(linitial(ps->query_list), p->source) || !inlined_same(p, p->source) || !driving_unchanged(p))
		return false;
	p->queries = ps->query_list;
	p->generation = ps->generation;
	return true;
}

/* A fresh parse's classification, kept for a plan that is to be made: it serves once a batch ties it to that plan (kyber_delta_tie). */
void
kyber_delta_untie(DeltaPlan *p)
{
	p->plan = NULL;
	p->queries = NIL;
}

/* Ties a classification to the kept plan when it is a fresh parse's and the plan's analysis is the one it was made from, or says whether one already tied is current. The caller has revalidated the plan. */
bool
kyber_delta_tie(DeltaPlan *p, SPIPlanPtr plan)
{
	List	   *sources;
	CachedPlanSource *ps;

	if (p->plan != NULL)
		return kyber_delta_current(p, plan);
	if (plan == NULL)
		return false;
	sources = SPI_plan_get_plan_sources(plan);
	if (list_length(sources) != 1)
		return false;
	ps = linitial(sources);
	if (!ps->is_valid || list_length(ps->query_list) != 1 || !equal(linitial(ps->query_list), p->source) || !inlined_same(p, p->source) || !driving_unchanged(p))
		return false;
	p->plan = plan;
	p->queries = ps->query_list;
	p->generation = ps->generation;
	return true;
}

/* Its probe's plan cannot serve several keys on one executor (a partition pruned as the executor starts, a function in FROM): its queries run, until the statement is classified otherwise. */
void
kyber_delta_unprobeable(DeltaPlan *p)
{
	p->learned.marks |= LEARNED_UNPROBEABLE;
}

bool
kyber_delta_probeable(DeltaPlan *p)
{
	return (p->learned.marks & LEARNED_UNPROBEABLE) == 0;
}

/* Whether two classifications say the same, so that rows seeded under one serve under the other. */
bool
kyber_delta_same(DeltaPlan *a, DeltaPlan *b)
{
	int			s;

	if (!(a->relid == b->relid && a->keyindex == b->keyindex && a->keyless == b->keyless && a->grouped == b->grouped && a->windowed == b->windowed && a->old_keyed == b->old_keyed && (a->maintain == NULL) == (b->maintain == NULL) && a->outer == b->outer && a->outer_cte == b->outer_cte && a->rtindex == b->rtindex &&
		  a->nkeys == b->nkeys && a->ndriving == b->ndriving && a->visible_ncols == b->visible_ncols && a->ncols == b->ncols && a->nsec == b->nsec &&
		  memcmp(a->driving, b->driving, sizeof(Oid) * a->ndriving) == 0 &&
		  memcmp(a->keyatts, b->keyatts, sizeof(AttrNumber) * a->nkeys) == 0 && memcmp(a->keytypes, b->keytypes, sizeof(Oid) * a->nkeys) == 0 &&
		  equalTupleDescs(a->desc, b->desc) && equal(a->query, b->query)))
		return false;
	for (s = 0; s < a->nsec; s++)
	{
		if (a->sec[s].relid != b->sec[s].relid || a->sec[s].keyindex != b->sec[s].keyindex || a->sec[s].rtindex != b->sec[s].rtindex ||
			a->sec[s].nkeys != b->sec[s].nkeys || a->sec[s].nrels != b->sec[s].nrels ||
			memcmp(a->sec[s].rels, b->sec[s].rels, sizeof(Oid) * a->sec[s].nrels) != 0 ||
			memcmp(a->sec[s].keyatts, b->sec[s].keyatts, sizeof(AttrNumber) * a->sec[s].nkeys) != 0 ||
			!equalTupleDescs(a->sec[s].desc, b->sec[s].desc) ||
			a->sec[s].sublink != b->sec[s].sublink || a->sec[s].arm != b->sec[s].arm || a->sec[s].union_key != b->sec[s].union_key || a->sec[s].ncorr != b->sec[s].ncorr || a->sec[s].corr_logged != b->sec[s].corr_logged ||
			memcmp(a->sec[s].corratts, b->sec[s].corratts, sizeof(AttrNumber) * a->sec[s].ncorr) != 0)
			return false;
	}
	return true;
}

/* What a classification says, hashed: another process that classified the same statement from the same catalogs made the same, so that rows it seeded serve here (kyber_delta_same). */
uint64
kyber_delta_fingerprint(DeltaPlan *p)
{
	StringInfoData b;
	int			s;
	int			i;

	if (p->print != 0)
		return p->print;
	initStringInfo(&b);
	appendStringInfo(&b, "%u %u %d %d %d %d %d %d %d %d %d %d %d %d %d %d;", p->relid, p->keyindex, p->keyless, p->grouped, p->windowed, p->old_keyed, p->maintain != NULL, p->outer, p->outer_cte, p->rtindex, p->nkeys, p->ndriving, p->visible_ncols, p->ncols, p->nsort, p->nsec);
	appendBinaryStringInfo(&b, (char *) p->driving, sizeof(Oid) * p->ndriving);
	appendBinaryStringInfo(&b, (char *) p->keyatts, sizeof(AttrNumber) * p->nkeys);
	appendBinaryStringInfo(&b, (char *) p->keytypes, sizeof(Oid) * p->nkeys);
	for (i = 0; i < p->desc->natts; i++)
		appendStringInfo(&b, "%u/%d,", TupleDescAttr(p->desc, i)->atttypid, TupleDescAttr(p->desc, i)->atttypmod);
	for (s = 0; s < p->nsec; s++)
	{
		DeltaSecondary *c = &p->sec[s];

		appendStringInfo(&b, ";%u %u %d %d %d %d %d %d %d %d ", c->relid, c->keyindex, c->rtindex, c->nkeys, c->nrels, c->sublink, c->arm, c->union_key, c->ncorr, c->corr_logged);
		appendBinaryStringInfo(&b, (char *) c->rels, sizeof(Oid) * c->nrels);
		appendBinaryStringInfo(&b, (char *) c->keyatts, sizeof(AttrNumber) * c->nkeys);
		appendBinaryStringInfo(&b, (char *) c->corratts, sizeof(AttrNumber) * c->ncorr);
	}
	appendStringInfoString(&b, nodeToString(p->query));
	p->print = hash_bytes_extended((const unsigned char *) b.data, b.len, 0) | 1;
	pfree(b.data);
	return p->print;
}

uint32
kyber_delta_marks(DeltaPlan *p)
{
	return p->learned.marks;
}

void
kyber_delta_add_marks(DeltaPlan *p, uint32 marks)
{
	p->learned.marks |= marks;
}

/* How each row's sort value `k` is held. */
void
kyber_delta_sort_layout(DeltaPlan *p, int k, int16 *len, bool *byval)
{
	*len = p->target_len[p->sortcol[k]];
	*byval = p->target_byval[p->sortcol[k]];
}

/* A classification takes over another's identity: rows seeded under the old serve under the new, which says the same, and everything runs and probes found of the old holds for it (DeltaLearned). */
void
kyber_delta_succeed(DeltaPlan *fresh, DeltaPlan *old)
{
	uint32		marks = fresh->learned.marks | old->learned.marks;

	fresh->gen = old->gen;
	fresh->learned = old->learned;
	fresh->learned.marks = marks;
}

/* The marks a run left on the classification it made of its own (note_probe_run), taken on by another that says the same: its probations stay its own. */
void
kyber_delta_take_marks(DeltaPlan *to, DeltaPlan *from)
{
	/* Saying the same, they number their secondaries alike (kyber_delta_same). */
	Assert(to->nsec == from->nsec);
	to->learned.marks |= from->learned.marks;
}

#ifdef KYBER_PROBATION
/* How many more of its changes are run as well as worked out. */
int
kyber_delta_on_probation(DeltaPlan *plan)
{
	return plan->learned.probation;
}
#endif

/* Its probes start executors of their own, which only a capture accounts for: each is captured from now on. */
void
kyber_delta_must_capture(DeltaPlan *plan)
{
	plan->learned.marks |= LEARNED_CAPTURE;
}

bool
kyber_delta_captures(DeltaPlan *plan)
{
	return (plan->learned.marks & LEARNED_CAPTURE) != 0;
}

#ifdef KYBER_PROBATION
/* A change worked out as its run returned it. */
void
kyber_delta_passed(DeltaPlan *plan)
{
	if (plan->learned.probation > 0)
		plan->learned.probation--;
}

/* Its queries come back to the path after a rest: their next changes are on probation again, as a new classification's are. */
void
kyber_delta_reprobe(DeltaPlan *plan)
{
	plan->learned.probation = kyber_delta_probation;
	plan->learned.family_probation = kyber_delta_probation;
}

/* How many more of its family probes have a member run as well: a family probe is a statement of its own, held to runs as a new classification is. */
int
kyber_delta_family_on_probation(DeltaPlan *plan)
{
	return plan->learned.family_probation;
}

/* An outcome a family probe worked out, as its run returned it. */
void
kyber_delta_family_passed(DeltaPlan *plan)
{
	if (plan->learned.family_probation > 0)
		plan->learned.family_probation--;
}
#endif

/* Whether its queries may be probed as a family, by one executor pass over their parameters. */
bool
kyber_delta_family_usable(DeltaPlan *plan)
{
	return (plan->learned.marks & LEARNED_FAMILY_OFF) == 0;
}

/* A family probe failed, or could not be made: from now on its queries are probed one at a time, as they would be without families. */
void
kyber_delta_family_unusable(DeltaPlan *plan)
{
	plan->learned.marks |= LEARNED_FAMILY_OFF;
}

void
kyber_delta_free(DeltaPlan *plan)
{
	MemoryContextDelete(plan->cxt);
}

Oid
kyber_delta_relid(DeltaPlan *plan)
{
	return plan->relid;
}

/* The relations whose changes are the driving table's: it, or its partitions. */
int
kyber_delta_driving(DeltaPlan *plan, const Oid **relids)
{
	*relids = plan->driving;
	return plan->ndriving;
}

uint64
kyber_delta_gen(DeltaPlan *plan)
{
	return plan->gen;
}

/* How many columns a plan's key has: none where its statement is one group. */
int
kyber_delta_grouped_keys(DeltaPlan *plan)
{
	return plan->nkeys;
}

/* The columns of a row's key, by number, and their types. */
int
kyber_delta_key(DeltaPlan *plan, const AttrNumber **atts, const Oid **types)
{
	*atts = plan->keyatts;
	*types = plan->keytypes;
	return plan->nkeys;
}

/* Whether a decoded tuple has the shape of the table this plan was made for. */
TupleDesc
kyber_delta_desc(DeltaPlan *plan)
{
	return plan->desc;
}

bool
kyber_delta_desc_ok(DeltaPlan *plan, TupleDesc desc)
{
	return same_shape(plan->desc, desc);
}

int
kyber_delta_visible_ncols(DeltaPlan *plan)
{
	return plan->visible_ncols;
}

int
kyber_delta_extra_ncols(DeltaPlan *plan)
{
	return plan->ncols - plan->visible_ncols;
}

int
kyber_delta_nsec(DeltaPlan *plan)
{
	return plan->nsec;
}

Oid
kyber_delta_sec_relid(DeltaPlan *plan, int sec_idx)
{
	return (sec_idx >= 0 && sec_idx < plan->nsec) ? plan->sec[sec_idx].relid : InvalidOid;
}

int
kyber_delta_sec_rels(DeltaPlan *plan, int sec_idx, const Oid **relids)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	*relids = plan->sec[sec_idx].rels;
	return plan->sec[sec_idx].nrels;
}

int
kyber_delta_sec_key(DeltaPlan *plan, int sec_idx, const AttrNumber **atts, const Oid **types)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	*atts = plan->sec[sec_idx].keyatts;
	*types = plan->sec[sec_idx].keytypes;
	return plan->sec[sec_idx].nkeys;
}

bool
kyber_delta_sec_sublink(DeltaPlan *plan, int sec_idx)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	return plan->sec[sec_idx].sublink;
}

/* Whether a secondary is an arm of a UNION ALL, whose changes' keys are driving keys as they are. */
bool
kyber_delta_sec_arm(DeltaPlan *plan, int sec_idx)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	return plan->sec[sec_idx].arm != 0;
}

/* The types of the parameters kyber_sec_probe_stmt adds: a joined table's key, or the values a sublink's table brings to its equalities. */
int
kyber_delta_sec_params(DeltaPlan *plan, int sec_idx, const Oid **types)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	if (plan->sec[sec_idx].sublink)
	{
		*types = plan->sec[sec_idx].corrtypes;
		return plan->sec[sec_idx].ncorr;
	}
	*types = plan->sec[sec_idx].keytypes;
	return plan->sec[sec_idx].nkeys;
}

TupleDesc
kyber_delta_sec_desc(DeltaPlan *plan, int sec_idx)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	return plan->sec[sec_idx].desc;
}

bool
kyber_delta_sec_desc_ok(DeltaPlan *plan, int sec_idx, TupleDesc desc)
{
	if (sec_idx < 0 || sec_idx >= plan->nsec)
		return false;
	return same_shape(plan->sec[sec_idx].desc, desc);
}

void
kyber_delta_sec_unprobeable(DeltaPlan *plan, int sec_idx)
{
	Assert(sec_idx >= 0 && sec_idx < plan->nsec);
	plan->learned.marks |= LEARNED_SEC_UNPROBEABLE(sec_idx);
}

bool
kyber_delta_sec_probeable(DeltaPlan *plan, int sec_idx)
{
	if (sec_idx < 0 || sec_idx >= plan->nsec)
		return false;
	return (plan->learned.marks & LEARNED_SEC_UNPROBEABLE(sec_idx)) == 0;
}

/* ---------------------------------------------------------------------------------------------
 * The probe
 */

/* Takes the locks the planner takes every relation of a query to hold, as the plan cache does before it plans. */
static bool
lock_rels_walker(Node *node, void *context)
{
	if (node == NULL)
		return false;
	if (IsA(node, RangeTblEntry))
	{
		RangeTblEntry *rte = (RangeTblEntry *) node;

		/* A view's entry, a subquery from Postgres 16, keeps its relation to be locked by. */
		if ((rte->rtekind == RTE_RELATION || (rte->rtekind == RTE_SUBQUERY && OidIsValid(rte->relid))) && rte->rellockmode != NoLock)
			LockRelationOid(rte->relid, rte->rellockmode);
		return false;
	}
	if (IsA(node, Query))
		return query_tree_walker((Query *) node, lock_rels_walker, context, QTW_EXAMINE_RTES_BEFORE);
	return expression_tree_walker(node, lock_rels_walker, context);
}

/* Builds key equality quals for `rtindex` using `keyindex`, `desc`, `nkeys`, `keyatts`, parameterized after `nparams`. */
static Expr *
build_key_quals(Oid keyindex, TupleDesc desc, int rtindex, int nkeys, const AttrNumber *keyatts, int nparams)
{
	Relation	index = index_open(keyindex, AccessShareLock);
	List	   *quals = NIL;
	int			k;

	for (k = 0; k < nkeys; k++)
	{
		AttrNumber	att = index->rd_index->indkey.values[k];
		Oid			opctype = index->rd_opcintype[k];
		Oid			coll = index->rd_indcollation[k];
		Form_pg_attribute a = TupleDescAttr(desc, att - 1);
		Oid			op = get_opfamily_member(index->rd_opfamily[k], opctype, opctype, BTEqualStrategyNumber);
		Param	   *param = makeNode(Param);
		Expr	   *left = (Expr *) makeVar(rtindex, att, a->atttypid, a->atttypmod, a->attcollation, 0);
		Expr	   *right;
		OpExpr	   *eq;
		int			at;

		if (!OidIsValid(op))
			elog(ERROR, "kyber: no equality in the replica identity's operator family");
		for (at = 0; keyatts[at] != att; at++)
			;
		param->paramkind = PARAM_EXTERN;
		param->paramid = nparams + at + 1;
		param->paramtype = a->atttypid;
		param->paramtypmod = -1;
		param->paramcollid = a->attcollation;
		param->location = -1;
		right = (Expr *) param;
		/* A domain's or a binary-compatible type's value is the operator's input as it is. */
		if (a->atttypid != opctype && !IsPolymorphicType(opctype))
		{
			left = (Expr *) makeRelabelType(left, opctype, -1, coll, COERCE_IMPLICIT_CAST);
			right = (Expr *) makeRelabelType(right, opctype, -1, coll, COERCE_IMPLICIT_CAST);
		}
		eq = (OpExpr *) make_opclause(op, BOOLOID, false, left, right, InvalidOid, coll);
		set_opfuncid(eq);
		quals = lappend(quals, eq);
	}
	index_close(index, AccessShareLock);
	return make_ands_explicit(quals);
}

/* The key's equalities on the driving table, by its index's own operators and collations, each to a parameter after the statement's own. */
static Expr *
key_quals(DeltaPlan *p, int nparams, uint32 nulls)
{
	List	   *quals = NIL;
	int			k;

	if (!p->grouped && !p->keyless)
		return build_key_quals(p->keyindex, p->desc, p->rtindex, p->nkeys, p->keyatts, nparams);
	/* A keyless table's row: each column by its type's equality. A group's: each grouping column by the equality the statement groups it by, or IS NULL for a column the group's key has no value of (`nulls`), since GROUP BY puts its NULLs in one group. One group has no key, and its probe is the statement. */
	for (k = 0; k < p->nkeys; k++)
	{
		Form_pg_attribute a = TupleDescAttr(p->desc, p->keyatts[k] - 1);
		Param	   *param = makeNode(Param);
		Expr	   *left = (Expr *) makeVar(p->rtindex, p->keyatts[k], a->atttypid, a->atttypmod, a->attcollation, 0);
		Expr	   *right;
		OpExpr	   *eq;
		Oid			lefttype;
		Oid			righttype;

		if (nulls & ((uint32) 1 << k))
		{
			NullTest   *nt = makeNode(NullTest);

			nt->arg = left;
			nt->nulltesttype = IS_NULL;
			nt->argisrow = false;
			nt->location = -1;
			quals = lappend(quals, nt);
			continue;
		}
		param->paramkind = PARAM_EXTERN;
		param->paramid = nparams + k + 1;
		param->paramtype = a->atttypid;
		param->paramtypmod = -1;
		param->paramcollid = a->attcollation;
		param->location = -1;
		right = (Expr *) param;
		op_input_types(p->keyeq[k], &lefttype, &righttype);
		if (a->atttypid != lefttype && !IsPolymorphicType(lefttype))
		{
			left = (Expr *) makeRelabelType(left, lefttype, -1, a->attcollation, COERCE_IMPLICIT_CAST);
			right = (Expr *) makeRelabelType(right, lefttype, -1, a->attcollation, COERCE_IMPLICIT_CAST);
		}
		eq = (OpExpr *) make_opclause(p->keyeq[k], BOOLOID, false, left, right, InvalidOid, a->attcollation);
		set_opfuncid(eq);
		quals = lappend(quals, eq);
	}
	return quals == NIL ? NULL : make_ands_explicit(quals);
}

/* Whether a window of the query partitions or orders by the target of this reference. */
static bool
window_names(Query *q, Index ref)
{
	ListCell   *lc;

	foreach(lc, q->windowClause)
	{
		WindowClause *wc = lfirst_node(WindowClause, lc);

		if (get_sortgroupref_clause_noerr(ref, wc->partitionClause) != NULL || get_sortgroupref_clause_noerr(ref, wc->orderClause) != NULL)
			return true;
	}
	return false;
}

/*
 * The type of the array that holds a set of the key's values, for a key of one column the index compares as it is: InvalidOid for any other, whose keys are probed one at a time, and for a group's key, which a probe or a fold reads apart.
 */
Oid
kyber_delta_batch_type(DeltaPlan *p)
{
	Relation	index;
	Oid			opctype;
	Form_pg_attribute a;

	Oid			type = InvalidOid;

	if (p->batch_typed)
		return p->batch_type;
	if (p->nkeys == 1 && p->desc != NULL && !p->grouped && !p->keyless)
	{
		a = TupleDescAttr(p->desc, p->keyatts[0] - 1);
		index = index_open(p->keyindex, AccessShareLock);
		opctype = index->rd_opcintype[0];
		index_close(index, AccessShareLock);
		if (a->atttypid == opctype)
			type = get_array_type(a->atttypid);
		for (int s = 0; OidIsValid(type) && s < p->nsec; s++)
			if (p->sec[s].arm != 0)
			{
				index = index_open(p->sec[s].keyindex, AccessShareLock);
				if (index->rd_opcintype[0] != a->atttypid)
					type = InvalidOid;
				index_close(index, AccessShareLock);
			}
	}
	p->batch_type = type;
	p->batch_typed = true;
	return type;
}

/* The key's equality as `= ANY` of one array parameter after the statement's own, by the same operator and collation. */
/* A UNION arm restricted to the result row the driving key's parameters name: each of its columns there by the equality the UNION compares that column with, as key_quals restricts the first arm's. */
static Expr *
union_arm_quals(DeltaPlan *p, DeltaSecondary *sec, int nparams)
{
	List	   *quals = NIL;
	int			k;

	for (k = 0; k < sec->ncorr; k++)
	{
		Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[k] - 1);
		Param	   *param = makeNode(Param);
		Expr	   *left = (Expr *) makeVar(sec->rtindex, sec->corratts[k], a->atttypid, a->atttypmod, a->attcollation, 0);
		Expr	   *right;
		OpExpr	   *eq;
		Oid			lefttype;
		Oid			righttype;

		param->paramkind = PARAM_EXTERN;
		param->paramid = nparams + k + 1;
		param->paramtype = p->keytypes[k];
		param->paramtypmod = -1;
		param->paramcollid = a->attcollation;
		param->location = -1;
		right = (Expr *) param;
		op_input_types(p->keyeq[k], &lefttype, &righttype);
		if (a->atttypid != lefttype && !IsPolymorphicType(lefttype))
		{
			left = (Expr *) makeRelabelType(left, lefttype, -1, a->attcollation, COERCE_IMPLICIT_CAST);
			right = (Expr *) makeRelabelType(right, lefttype, -1, a->attcollation, COERCE_IMPLICIT_CAST);
		}
		eq = (OpExpr *) make_opclause(p->keyeq[k], BOOLOID, false, left, right, InvalidOid, a->attcollation);
		set_opfuncid(eq);
		quals = lappend(quals, eq);
	}
	return make_ands_explicit(quals);
}

static Expr *
batch_key_quals(DeltaPlan *p, Expr *quals)
{
	OpExpr	   *eq = castNode(OpExpr, quals);
	Param	   *param = lsecond_node(Param, eq->args);
	ScalarArrayOpExpr *any = makeNode(ScalarArrayOpExpr);

	param->paramtype = kyber_delta_batch_type(p);
	any->opno = eq->opno;
	any->opfuncid = eq->opfuncid;
	any->useOr = true;
	any->inputcollid = eq->inputcollid;
	any->args = eq->args;
	any->location = -1;
	return (Expr *) any;
}

/*
 * Rebuilds q->targetList as [visible_0..visible_{v-1}, extra_0..extra_{m-1}] (stripping all original resjunk TLEs so
 * seed_stmt and probe_stmt always produce identical column layouts). When preserve_sort is true (seed_stmt), transfers
 * each SortGroupClause's tleSortGroupRef onto the matching non-junk TLE so ORDER BY still resolves cleanly.
 */
static void
append_extra_targets(DeltaPlan *p, Query *q, bool preserve_sort)
{
	List	   *clean = NIL;
	List	   *junk = NIL;
	ListCell   *lc;
	AttrNumber	resno = 1;

	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);

		if (tle->resjunk)
		{
			junk = lappend(junk, tle);
			continue;
		}
		tle->resno = resno++;
		clean = lappend(clean, tle);
	}
	foreach(lc, p->extra_targets)
	{
		TargetEntry *tle = makeTargetEntry((Expr *) copyObject(lfirst(lc)), resno++, NULL, false);
		ListCell   *jc;

		/* A grouping column the statement does not show is still what its GROUP BY names: the column that shows it here takes the name. So does a column a window partitions or orders by. */
		if (p->grouped)
			foreach(jc, junk)
			{
				TargetEntry *was = lfirst_node(TargetEntry, jc);

				if (was->ressortgroupref != 0 && (get_sortgroupref_clause_noerr(was->ressortgroupref, q->groupClause) != NULL || get_sortgroupref_clause_noerr(was->ressortgroupref, q->distinctClause) != NULL || window_names(q, was->ressortgroupref)) &&
					equal(was->expr, tle->expr))
				{
					tle->ressortgroupref = was->ressortgroupref;
					junk = foreach_delete_current(junk, jc);
					break;
				}
			}
		clean = lappend(clean, tle);
	}
	/* The rest a window names stay as they were, after: what the statement returns is the columns before them. */
	foreach(lc, junk)
	{
		TargetEntry *was = lfirst_node(TargetEntry, lc);

		if (was->ressortgroupref != 0 && window_names(q, was->ressortgroupref))
		{
			was->resno = resno++;
			clean = lappend(clean, was);
		}
	}
	list_free(junk);
	q->targetList = clean;
	if (preserve_sort && q->sortClause != NIL)
	{
		int			i = 0;

		foreach(lc, q->sortClause)
		{
			SortGroupClause *sc = lfirst_node(SortGroupClause, lc);

			if (i < p->nsort && p->sortcol[i] >= p->visible_ncols)
			{
				TargetEntry *tle = list_nth_node(TargetEntry, q->targetList, p->sortcol[i]);

				if (tle->ressortgroupref == 0)
					tle->ressortgroupref = sc->tleSortGroupRef;
				else
					sc->tleSortGroupRef = tle->ressortgroupref;
			}
			i++;
		}
	}
}

/* The planner, as a probe calls it: from Postgres 19 it takes an EXPLAIN's state too, which a probe has none of. */
static PlannedStmt *
plan_probe(Query *q, const char *query_string)
{
#if PG_VERSION_NUM >= 190000
	return pg_plan_query(q, query_string, 0, NULL, NULL);
#else
	return pg_plan_query(q, query_string, 0, NULL);
#endif
}

static void strip_aggregation(Query *q, List *tl);

/*
 * Full seeding statement with hidden extra_targets appended as non-junk trailing columns, used only when the user's
 * SELECT list did not already project its PK, ORDER BY, or secondary join keys.
 */
PlannedStmt *
kyber_delta_seed_stmt(DeltaPlan *p, SPIPlanPtr plan)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	PlannedStmt *stmt;
	int			gen;

	if (p->extra_targets == NIL)
		return NULL;
	gen = ps->gplan ? ps->gplan->generation : ps->generation;
	if (p->seed_stmt && p->seed_generation == gen)
		return p->seed_stmt;
	if (p->seed_cxt)
		MemoryContextDelete(p->seed_cxt);
	p->seed_cxt = NULL;
	p->seed_stmt = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber seed plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	append_extra_targets(p, q, true);
	stmt = plan_probe(q, ps->query_string);
	p->seed_cxt = AllocSetContextCreate(p->cxt, "kyber seed", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(p->seed_cxt);
	p->seed_stmt = copyObject(stmt);
	p->seed_generation = gen;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return p->seed_stmt;
}

/*
 * A column a read past the window may return: a plain column of the table, of a type the run's receiver need not print to keep the row's key and sort values (rows_receive). Nothing of such a row is computed but what the scan hands over, and nothing of it is printed or detoasted until a probe reads it again under its key.
 */
static bool
reserve_column(Node *node)
{
	Var		   *var;

	if (!IsA(node, Var))
		return false;
	var = (Var *) node;
	if (var->varattno <= 0 || var->varlevelsup != 0)
		return false;
	switch (var->vartype)
	{
		case BOOLOID:
		case INT2OID:
		case INT4OID:
		case INT8OID:
		case TEXTOID:
		case VARCHAROID:
		case TIMESTAMPTZOID:
			return true;
		default:
			return false;
	}
}

static bool
reserve_columns(List *tlist)
{
	ListCell   *lc;

	foreach(lc, tlist)
		if (!reserve_column((Node *) lfirst_node(TargetEntry, lc)->expr))
			return false;
	return true;
}

/* Whether an ORDER BY item sorts a column by the integer comparison of its type, as the index column of `opclass` orders it. */
static bool
reserve_order(SortGroupClause *sc, Var *var, Oid opclass)
{
	RegProcedure fn = get_opcode(sc->sortop);

	if (var->vartype == INT4OID)
		return opclass == INT4_BTREE_OPS_OID && (fn == F_INT4LT || fn == F_INT4GT);
	if (var->vartype == INT8OID)
		return opclass == INT8_BTREE_OPS_OID && (fn == F_INT8LT || fn == F_INT8GT);
	return false;
}

/* A window smaller than this keeps nothing past it: a run of it costs little more than a probe. */
#define RESERVE_MIN_WINDOW 128
/* Nor one larger than this, which was not measured. */
#define RESERVE_MAX_WINDOW 100000

/*
 * The run's statement made to read past its window, or NULL: the same plan, its LIMIT `*ahead` more than the window's `*window`, the rows past the window kept only as their keys and sort values (DeltaSpare). A window a change leaves short (`short_by`, as kyber_probe_merge found it) then takes the rows just past it from these, rather than from a run.
 *
 * Only a statement whose rows past the window cost what its window's do, and raise nothing its window's did not: one table, read whole in its ORDER BY's order by a btree index of the score and the key, both integers compared by their types' own operators, that key the table's replica identity and the result's last sort column, every column a plain one of a type kept without being printed (reserve_column), and nothing else: no filter, policy, join, sublink, function, lock, OFFSET or ties. The executor reads the rows past the window as it reads the window's, through the same index, so the read set the run registers covers them: their keys are among those its scan returned, and its watermark is the last of them (observer.c). A plan that is anything else reads no further than its window.
 */
PlannedStmt *
kyber_delta_reserve_stmt(DeltaPlan *p, PlannedStmt *stmt, int max_rows, int short_by, int *window, int *ahead)
{
	Query	   *q = p->query;
	Plan	   *plan = stmt->planTree;
	Limit	   *limit;
	Plan	   *scan;
	Const	   *count;
	RangeTblEntry *rte;
	SortGroupClause *by_score;
	SortGroupClause *by_key;
	Var		   *score;
	Var		   *key;
	Oid			indexid;
	Relation	table;
	Relation	index;
	int64		n;
	int			extra;
	bool		ok;

	/* The classification: a total order of the score, then the visible key, over one table's rows. */
	if (q == NULL || short_by <= 0 || p->limit == NULL || !IsA(p->limit, Const) || !p->window_total ||
		p->nsort != 2 || p->nkeys != 1 || p->nsec != 0 || p->grouped || p->windowed || p->keyless ||
		p->maintain != NULL || p->outer != 0 || p->ndriving != 1 ||
		p->keycols[0] < 0 || p->keycols[0] >= p->visible_ncols || p->sortcol[1] != p->keycols[0] ||
		p->sortcol[0] < 0 || p->sortcol[0] >= p->ncols || p->sortcol[0] == p->keycols[0] ||
		!p->target_byval[p->sortcol[0]] || !p->target_byval[p->keycols[0]] ||
		(p->keytypes[0] != INT4OID && p->keytypes[0] != INT8OID))
		return NULL;
	/* The query: its ORDER BY, LIMIT and columns, and nothing else. */
	if (q->commandType != CMD_SELECT || q->utilityStmt != NULL || q->hasAggs || q->hasWindowFuncs ||
		q->hasTargetSRFs || q->hasSubLinks || q->hasDistinctOn || q->hasRecursive || q->hasModifyingCTE ||
		q->hasForUpdate || q->hasRowSecurity || q->cteList != NIL || q->groupClause != NIL ||
		q->groupingSets != NIL || q->havingQual != NULL || q->windowClause != NIL || q->distinctClause != NIL ||
		q->setOperations != NULL || q->rowMarks != NIL || q->limitOffset != NULL ||
		q->limitOption != LIMIT_OPTION_COUNT || list_length(q->rtable) != 1 || q->jointree == NULL ||
		q->jointree->quals != NULL || list_length(q->jointree->fromlist) != 1 ||
		!IsA(linitial(q->jointree->fromlist), RangeTblRef) || list_length(q->sortClause) != 2 ||
		!reserve_columns(q->targetList))
		return NULL;
	rte = linitial_node(RangeTblEntry, q->rtable);
	if (rte->rtekind != RTE_RELATION || rte->relid != p->relid || rte->relkind != RELKIND_RELATION ||
		rte->securityQuals != NIL || rte->tablesample != NULL)
		return NULL;
	by_score = linitial_node(SortGroupClause, q->sortClause);
	by_key = lsecond_node(SortGroupClause, q->sortClause);
	score = (Var *) get_sortgroupclause_expr(by_score, q->targetList);
	key = (Var *) get_sortgroupclause_expr(by_key, q->targetList);
	if (!IsA(score, Var) || !IsA(key, Var) || key->varattno != p->keyatts[0] || key->vartype != p->keytypes[0] ||
		score->varattno == key->varattno || by_score->sortop != p->sortop[0] || by_key->sortop != p->sortop[1])
		return NULL;
	/* The plan: a LIMIT of a constant over a scan of that index alone, every column a plain one. */
	if (stmt->commandType != CMD_SELECT || stmt->hasModifyingCTE || stmt->subplans != NIL || stmt->rowMarks != NIL ||
		!IsA(plan, Limit) || plan->qual != NIL || plan->initPlan != NIL || !reserve_columns(plan->targetlist))
		return NULL;
	limit = (Limit *) plan;
	if (limit->limitOffset != NULL || limit->limitOption != LIMIT_OPTION_COUNT || limit->limitCount == NULL ||
		!IsA(limit->limitCount, Const) || outerPlan(plan) == NULL)
		return NULL;
	count = (Const *) limit->limitCount;
	if (count->constisnull || count->consttype != INT8OID)
		return NULL;
	n = DatumGetInt64(count->constvalue);
	if (n != kyber_delta_limit_const(p) || n < RESERVE_MIN_WINDOW || n > RESERVE_MAX_WINDOW)
		return NULL;
	/* What was measured: a small window takes a few rows more, a large one more again, and most where a change left it many short. */
	extra = n < 512 ? 32 : (n >= 2048 && short_by >= 8 ? 512 : 128);
	/* Every row the executor returns counts toward the run's rows (run_attempt). */
	if (max_rows > 0 && n + extra > max_rows)
		return NULL;
	scan = outerPlan(plan);
	if (scan->qual != NIL || scan->initPlan != NIL || outerPlan(scan) != NULL || innerPlan(scan) != NULL ||
		!reserve_columns(scan->targetlist))
		return NULL;
	if (IsA(scan, IndexScan) && ((IndexScan *) scan)->indexqual == NIL && ((IndexScan *) scan)->indexorderby == NIL)
		indexid = ((IndexScan *) scan)->indexid;
	else if (IsA(scan, IndexOnlyScan) && ((IndexOnlyScan *) scan)->indexqual == NIL && ((IndexOnlyScan *) scan)->indexorderby == NIL)
		indexid = ((IndexOnlyScan *) scan)->indexid;
	else
		return NULL;
	/* The catalog: a heap table with no policies and every change logged, and a btree of the score and the key, ordered by their integer classes. The run holds the table's lock already, and its index's as its executor starts. */
	table = table_open(p->relid, AccessShareLock);
	index = index_open(indexid, AccessShareLock);
	ok = table->rd_rel->relkind == RELKIND_RELATION && !table->rd_rel->relrowsecurity &&
		table->rd_rel->relam == HEAP_TABLE_AM_OID && table->rd_rel->relpersistence == RELPERSISTENCE_PERMANENT &&
		index->rd_rel->relam == BTREE_AM_OID && index->rd_index->indrelid == p->relid &&
		index->rd_index->indnkeyatts == 2 &&
		index->rd_index->indkey.values[0] == score->varattno && index->rd_index->indkey.values[1] == key->varattno &&
		heap_attisnull(index->rd_indextuple, Anum_pg_index_indpred, NULL) &&
		heap_attisnull(index->rd_indextuple, Anum_pg_index_indexprs, NULL) &&
		reserve_order(by_score, score, get_index_column_opclass(indexid, 1)) &&
		reserve_order(by_key, key, get_index_column_opclass(indexid, 2));
	index_close(index, AccessShareLock);
	table_close(table, AccessShareLock);
	if (!ok)
		return NULL;
	/* A copy of its own: the plan cache's is shared, and the next run reads as far as its own does. */
	stmt = copyObject(stmt);
	((Const *) ((Limit *) stmt->planTree)->limitCount)->constvalue = Int64GetDatum(n + extra);
	*window = (int) n;
	*ahead = extra;
	return stmt;
}

/*
 * Whether reading past a run's window can fail where the run did not. A run that stopped at its
 * LIMIT evaluated nothing of the rows after it, and the read past evaluates the next row's filters,
 * joins and sort values, which a function that raises on its arguments' values can fail on: a
 * division by a zero no row the statement shows holds. Leakproof functions raise nothing on their
 * arguments, and count() nothing short of 2^63 rows; anything else may, a sublink, a cast through
 * text or a function scan among them.
 */
static bool
edge_unsafe_walker(Node *node, void *context)
{
	if (node == NULL)
		return false;
	switch (nodeTag(node))
	{
		case T_Var:
		case T_Const:
		case T_Param:
		case T_CaseTestExpr:
		case T_RangeTblRef:
		case T_List:
		case T_TargetEntry:
		case T_FromExpr:
		case T_JoinExpr:
		case T_RelabelType:
		case T_BoolExpr:
		case T_NullTest:
		case T_BooleanTest:
		case T_CoalesceExpr:
		case T_CaseExpr:
		case T_CaseWhen:
		case T_RowExpr:
		case T_SortGroupClause:
			break;
		case T_FuncExpr:
			if (!get_func_leakproof(((FuncExpr *) node)->funcid))
				return true;
			break;
		case T_OpExpr:
		case T_DistinctExpr:
		case T_NullIfExpr:
			set_opfuncid((OpExpr *) node);
			if (!get_func_leakproof(((OpExpr *) node)->opfuncid))
				return true;
			break;
		case T_ScalarArrayOpExpr:
			set_sa_opfuncid((ScalarArrayOpExpr *) node);
			if (!get_func_leakproof(((ScalarArrayOpExpr *) node)->opfuncid))
				return true;
			break;
		case T_Aggref:
			if (((Aggref *) node)->aggfnoid != F_COUNT_ && ((Aggref *) node)->aggfnoid != F_COUNT_ANY)
				return true;
			break;
		case T_Query:
			return query_tree_walker((Query *) node, edge_unsafe_walker, context, 0);
		default:
			return true;
	}
	return expression_tree_walker(node, edge_unsafe_walker, context);
}

/*
 * The row just past a run's window: the statement as the seed's columns, in its own order, with its
 * LIMIT as its OFFSET and LIMIT 1. A run that filled its window returned as many rows as its LIMIT,
 * so this is the row after its last; one that did not fill it finds none. Only what its order and
 * grouping use is evaluated: every other column is a NULL, so that the next row's values, which the
 * statement never shows, are not computed. A run's window is the same rows however it broke its ties
 * unless this row ties with the run's last (kyber_delta_edge_tied). Kept beside the kept plan's
 * generic plan, as the probe is; `kept` false plans it for one use, beside a fresh parse's. `*safe`
 * says whether reading it can raise nothing the run did not (edge_unsafe_walker).
 */
PlannedStmt *
kyber_delta_edge_stmt(DeltaPlan *p, SPIPlanPtr plan, bool kept, bool *safe)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	ListCell   *lc;
	PlannedStmt *stmt;
	int			gen = ps->gplan ? ps->gplan->generation : ps->generation;
	int			at = 0;

	if (kept && p->edge_stmt && p->edge_generation == gen)
	{
		*safe = p->edge_safe;
		return p->edge_stmt;
	}
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber edge plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	append_extra_targets(p, q, true);
	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);
		bool		sorted = false;
		int			c;

		for (c = 0; c < p->nsort; c++)
			sorted |= p->sortcol[c] == at;
		at++;
		if (!tle->resjunk && tle->ressortgroupref == 0 && !sorted && !expression_returns_set((Node *) tle->expr))
			tle->expr = (Expr *) makeNullConst(exprType((Node *) tle->expr), exprTypmod((Node *) tle->expr), exprCollation((Node *) tle->expr));
	}
	q->limitOffset = copyObject(p->query->limitCount);
	q->limitCount = (Node *) makeConst(INT8OID, -1, InvalidOid, sizeof(int64), Int64GetDatum(1), false, FLOAT8PASSBYVAL);
	q->limitOption = LIMIT_OPTION_COUNT;
	*safe = !edge_unsafe_walker((Node *) q, NULL);
	stmt = plan_probe(q, ps->query_string);
	if (!kept)
	{
		MemoryContextSwitchTo(old);
		stmt = copyObject(stmt);
		MemoryContextDelete(scratch);
		return stmt;
	}
	if (p->edge_cxt)
		MemoryContextDelete(p->edge_cxt);
	p->edge_cxt = AllocSetContextCreate(p->cxt, "kyber edge", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(p->edge_cxt);
	p->edge_stmt = copyObject(stmt);
	p->edge_generation = gen;
	p->edge_safe = *safe;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return p->edge_stmt;
}

static void ready_order_ssup(DeltaPlan *p);

/* Whether the row kyber_delta_edge_stmt returned ties with a run's last, whose sort values are these. */
bool
kyber_delta_edge_tied(DeltaPlan *p, TupleTableSlot *slot, const Datum *sort, const bool *sortnull)
{
	int			c;

	ready_order_ssup(p);
	for (c = 0; c < p->nsort; c++)
	{
		bool		isnull;
		Datum		d = slot_getattr(slot, p->sortcol[c] + 1, &isnull);

		if (ApplySortComparator(sort[c], sortnull[c], d, isnull, &p->order[c]) != 0)
			return false;
	}
	return true;
}

/*
 * Makes one table of a copy of the classified query a single row: its first `nvalues` columns of corratts parameters, after the statement's own, and a null in every other column, which nothing left reads, or nothing the caller keeps. The table's own policies go with it: a row they hide reaches groups it is not in, and each group's probe is the statement whole (a statement whose groups are kept over its joins has none). On the nullable side of an outer join, the rows the join fills with nulls have no row of this table in them: a strict test above the join leaves only those that do, and makes the join an inner one.
 */
static void
image_rte(Query *q, const DeltaSecondary *sec, int nparams, int nvalues)
{
	RangeTblEntry *rte = rt_fetch(sec->rtindex, q->rtable);
	Bitmapset  *nulling = NULL;
	bool		seen_null = false;
	bool		outer_ref = false;
	List	   *row = NIL;
	List	   *names = NIL;
	List	   *types = NIL;
	List	   *typmods = NIL;
	List	   *collations = NIL;
	int			live = sec->desc->natts + 1;
	int			i;

	for (i = 0; i < sec->desc->natts; i++)
	{
		Form_pg_attribute a = TupleDescAttr(sec->desc, i);
		Oid			type = a->attisdropped ? INT4OID : a->atttypid;
		int32		typmod = a->attisdropped ? -1 : a->atttypmod;
		Oid			coll = a->attisdropped ? InvalidOid : a->attcollation;
		Node	   *value = NULL;
		int			c;

		for (c = 0; c < nvalues && value == NULL; c++)
			if (sec->corratts[c] == i + 1)
			{
				Param	   *prm = makeNode(Param);

				prm->paramkind = PARAM_EXTERN;
				prm->paramid = nparams + c + 1;
				prm->paramtype = type;
				prm->paramtypmod = typmod;
				prm->paramcollid = coll;
				prm->location = -1;
				value = (Node *) prm;
			}
		if (value == NULL)
			value = (Node *) makeNullConst(type, typmod, coll);
		row = lappend(row, value);
		names = lappend(names, makeString(pstrdup(NameStr(a->attname))));
		types = lappend_oid(types, type);
		typmods = lappend_int(typmods, typmod);
		collations = lappend_oid(collations, coll);
	}
	/* And a column that is never null, which says a join row has this row in it. */
	row = lappend(row, makeBoolConst(true, false));
	names = lappend(names, makeString(pstrdup("kyber_live")));
	types = lappend_oid(types, BOOLOID);
	typmods = lappend_int(typmods, -1);
	collations = lappend_oid(collations, InvalidOid);
	rte->rtekind = RTE_VALUES;
	rte->values_lists = list_make1(row);
	rte->coltypes = types;
	rte->coltypmods = typmods;
	rte->colcollations = collations;
	rte->eref = makeAlias(rte->eref->aliasname, names);
	rte->relid = InvalidOid;
	rte->relkind = 0;
	rte->rellockmode = 0;
	rte->tablesample = NULL;
	rte->inh = false;
	rte->lateral = false;
	rte->securityQuals = NIL;
#if PG_VERSION_NUM >= 160000
	rte->perminfoindex = 0;
#else
	rte->requiredPerms = 0;
	rte->checkAsUser = InvalidOid;
	rte->selectedCols = NULL;
	rte->insertedCols = NULL;
	rte->updatedCols = NULL;
	rte->extraUpdatedCols = NULL;
#endif
	(void) analyze_sec_join((Node *) q->jointree, sec->rtindex, &nulling, &seen_null, &outer_ref);
	if (seen_null)
	{
		Var		   *v = makeVar(sec->rtindex, live, BOOLOID, -1, InvalidOid, 0);
		NullTest   *nt = makeNode(NullTest);

#if PG_VERSION_NUM >= 160000
		v->varnullingrels = bms_copy(nulling);
#endif
		nt->arg = (Expr *) v;
		nt->nulltesttype = IS_NOT_NULL;
		nt->argisrow = false;
		nt->location = -1;
		q->jointree->quals = q->jointree->quals == NULL ? (Node *) nt : (Node *) makeBoolExpr(AND_EXPR, list_make2(q->jointree->quals, nt), -1);
	}
	bms_free(nulling);
}

/*
 * Secondary join probe: restricts secondary table `sec_idx` to one key and projects ONLY the driving table's PK columns,
 * so changes to a joined table find affected driving keys without rerunning the entire statement.
 */
PlannedStmt *
kyber_sec_probe_stmt(DeltaPlan *p, int sec_idx, SPIPlanPtr plan, int nparams)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	DeltaSecondary *sec = &p->sec[sec_idx];
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	RangeTblEntry *srte;
	List	   *tl = NIL;
	PlannedStmt *stmt;
	int			k;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (sec->arm != 0)
		elog(ERROR, "kyber: an arm of a UNION ALL is probed by its key as it is");
	if (sec->stmt && sec->stmt_generation == ps->gplan->generation && sec->stmt_params == nparams)
		return sec->stmt;
	if (sec->stmt_cxt)
		MemoryContextDelete(sec->stmt_cxt);
	sec->stmt_cxt = NULL;
	sec->stmt = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber sec probe plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	if (sec->image)
	{
		/*
		 * The groups of the join rows one row of this table is in: the statement with its aggregation gone and this table a single row (image_rte), the changed row's values in the columns the joins and WHERE read. Each group once, since a row of a parent joins as many rows as it has children.
		 */
		List	   *distinct = NIL;

		image_rte(q, sec, nparams, sec->ncorr);
		for (k = 0; k < p->nkeys; k++)
		{
			Form_pg_attribute a = TupleDescAttr(p->desc, p->keyatts[k] - 1);
			TargetEntry *tle = makeTargetEntry((Expr *) makeVar(p->rtindex, p->keyatts[k], a->atttypid, a->atttypmod, a->attcollation, 0), k + 1, NULL, false);
			SortGroupClause *sgc = makeNode(SortGroupClause);

			tle->ressortgroupref = k + 1;
			sgc->tleSortGroupRef = k + 1;
			get_sort_group_operators(a->atttypid, false, true, false, &sgc->sortop, &sgc->eqop, NULL, &sgc->hashable);
			sgc->nulls_first = false;
#if PG_VERSION_NUM >= 180000
			sgc->reverse_sort = false;
#endif
			tl = lappend(tl, tle);
			distinct = lappend(distinct, sgc);
		}
		strip_aggregation(q, tl);
		q->distinctClause = distinct;
		q->hasTargetSRFs = false;
		/* A statement of one group has no column to tell its join rows apart by: one of them says the group is reached. */
		if (p->nkeys == 0)
			q->limitCount = (Node *) makeConst(INT8OID, -1, InvalidOid, sizeof(int64), Int64GetDatum(1), false, FLOAT8PASSBYVAL);
		stmt = plan_probe(q, ps->query_string);
		goto planned;
	}
	if (sec->sublink)
	{
		/* The driving rows whose columns equal the changed row's, each equality its own operator, the changed row's values parameters: all the statement's sublink could have read that row for. Where an IN tells false from null, its rows whose side is null as well. */
		List	   *quals = NIL;
		RangeTblRef *rtr = makeNode(RangeTblRef);
		ListCell   *dc,
				   *ic;

		forboth(dc, sec->corrdrv, ic, sec->corrinner)
		{
			int			i = foreach_current_index(dc);
			CorrSwap	c = {sec->corrrt, 0, nparams + i + 1};
			OpExpr	   *eq = (OpExpr *) make_opclause(sec->corrops[i], BOOLOID, false, copyObject(lfirst(dc)), (Expr *) corr_mutator(lfirst(ic), &c), InvalidOid, sec->corrcolls[i]);

			set_opfuncid(eq);
			if (sec->corrnulls[i])
			{
				NullTest   *nt = makeNode(NullTest);

				nt->arg = copyObject(lfirst(dc));
				nt->nulltesttype = IS_NULL;
				nt->argisrow = false;
				nt->location = -1;
				quals = lappend(quals, makeBoolExpr(OR_EXPR, list_make2(eq, nt), -1));
			}
			else
				quals = lappend(quals, eq);
		}
		rtr->rtindex = p->rtindex;
		q->jointree = makeFromExpr(list_make1(rtr), (Node *) make_ands_explicit(quals));
		/*
		 * Nor the driving table's policies, whose sublink this can be: a row a deleted membership takes away no longer passes them, and is a row held all the same. Only keys come of this, and each key's probe is the statement whole, its policies among it.
		 */
		rt_fetch(p->rtindex, q->rtable)->securityQuals = NIL;
		q->distinctClause = NIL;
		q->hasDistinctOn = false;
		q->hasTargetSRFs = false;
		goto targets;
	}
	srte = rt_fetch(sec->rtindex, q->rtable);
	srte->securityQuals = lcons(build_key_quals(sec->keyindex, sec->desc, sec->rtindex, sec->nkeys, sec->keyatts, nparams), srte->securityQuals);
	/*
	 * If sec sits on the nullable side of an outer join (LEFT/RIGHT), add a strict IS NOT NULL qual on its PK in
	 * q->jointree->quals so Postgres's reduce_outer_joins() converts the enclosing outer join to an inner join and
	 * returns ONLY driving rows that actually match sec.pk = $param (never scanning all driving rows).
	 */
	{
		Bitmapset  *nulling = NULL;
		bool		seen_null = false;
		bool		outer_ref = false;

		(void) analyze_sec_join((Node *) q->jointree, sec->rtindex, &nulling, &seen_null, &outer_ref);
		if (seen_null && sec->nkeys > 0)
		{
			Form_pg_attribute a = TupleDescAttr(sec->desc, sec->keyatts[0] - 1);
			Var		   *v = makeVar(sec->rtindex, sec->keyatts[0], a->atttypid, a->atttypmod, a->attcollation, 0);
			NullTest   *nt = makeNode(NullTest);

#if PG_VERSION_NUM >= 160000
			v->varnullingrels = bms_copy(nulling);
#endif
			nt->arg = (Expr *) v;
			nt->nulltesttype = IS_NOT_NULL;
			nt->argisrow = false;
			nt->location = -1;
			if (q->jointree->quals == NULL)
				q->jointree->quals = (Node *) nt;
			else
				q->jointree->quals = (Node *) makeBoolExpr(AND_EXPR, list_make2(q->jointree->quals, nt), -1);
		}
		bms_free(nulling);
	}
targets:
	q->sortClause = NIL;
	q->limitCount = NULL;
	q->limitOption = LIMIT_OPTION_COUNT;
	for (k = 0; k < p->nkeys; k++)
	{
		Form_pg_attribute a = TupleDescAttr(p->desc, p->keyatts[k] - 1);
		Var		   *v = makeVar(p->rtindex, p->keyatts[k], a->atttypid, a->atttypmod, a->attcollation, 0);

		tl = lappend(tl, makeTargetEntry((Expr *) v, k + 1, NULL, false));
	}
	q->targetList = tl;
	if (get_rel_relkind(sec->relid) == RELKIND_PARTITIONED_TABLE)
	{
		int			level = NewGUCNestLevel();

		(void) set_config_option("enable_partition_pruning", "off", PGC_USERSET, PGC_S_SESSION, GUC_ACTION_SAVE, true, 0, false);
		stmt = plan_probe(q, ps->query_string);
		AtEOXact_GUC(true, level);
	}
	else
		stmt = plan_probe(q, ps->query_string);
planned:
	sec->stmt_cxt = AllocSetContextCreate(p->cxt, "kyber sec probe", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(sec->stmt_cxt);
	sec->stmt = copyObject(stmt);
	sec->stmt_generation = ps->gplan->generation;
	sec->stmt_params = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return sec->stmt;
}

/* Whether a probe reads a partitioned table by its key: the driving table, or a UNION ALL arm's. */
static bool
probes_partitions(DeltaPlan *p)
{
	if (get_rel_relkind(p->relid) == RELKIND_PARTITIONED_TABLE)
		return true;
	for (int s = 0; s < p->nsec; s++)
		if (p->sec[s].arm != 0 && get_rel_relkind(p->sec[s].relid) == RELKIND_PARTITIONED_TABLE)
			return true;
	return false;
}

/*
 * The probe's query (probe_stmt), in the current memory context: the statement's rewritten query with the key's equalities, by parameters after its own, as the first security condition on the driving table, and on each arm's, and with no ORDER BY or LIMIT. A family's probe (family_stmt) is this query too.
 */
static Query *
probe_query(DeltaPlan *p, int nparams, bool batch)
{
	Query	   *q = copyObject(p->query);
	RangeTblEntry *rte = driving_rte(p, q, NULL);

	if (batch)
		rte->securityQuals = lcons(batch_key_quals(p, key_quals(p, nparams, 0)), rte->securityQuals);
	else if (!p->grouped || p->nkeys > 0)
		rte->securityQuals = lcons(key_quals(p, nparams, 0), rte->securityQuals);
	/* Every arm of a UNION ALL by the same parameter, each by its own index's equality; of a UNION by the same parameters, each by the equality the UNION compares that column with. */
	for (int s = 0; s < p->nsec; s++)
		if (p->sec[s].arm != 0)
		{
			DeltaSecondary *sec = &p->sec[s];
			Expr	   *quals = sec->union_key ? union_arm_quals(p, sec, nparams) : build_key_quals(sec->keyindex, sec->desc, sec->rtindex, 1, sec->keyatts, nparams);

			rte = sec_rte(q, sec);
			rte->securityQuals = lcons(batch ? batch_key_quals(p, quals) : quals, rte->securityQuals);
		}
	/* DISTINCT ON's order says which row of the group it keeps. */
	if (!q->hasDistinctOn)
		q->sortClause = NIL;
	q->limitCount = NULL;
	q->limitOption = LIMIT_OPTION_COUNT;
	append_extra_targets(p, q, false);
	return q;
}

/* A probe's query planned. Partitions pruned as the executor starts would be pruned by the first key alone: a probe of a partitioned table reads each partition's index for its key instead. So does a probe of an arm's. */
static PlannedStmt *
plan_probe_of(DeltaPlan *p, Query *q, const char *query_string)
{
	PlannedStmt *stmt;

	if (probes_partitions(p))
	{
		int			level = NewGUCNestLevel();

		(void) set_config_option("enable_partition_pruning", "off", PGC_USERSET, PGC_S_SESSION, GUC_ACTION_SAVE, true, 0, false);
		stmt = plan_probe(q, query_string);
		AtEOXact_GUC(true, level);
	}
	else
		stmt = plan_probe(q, query_string);
	return stmt;
}

/*
 * The statement restricted to one row of its driving table, by parameters after its own: its rewritten query with the key's equalities as the first security condition on the driving table, so that they are tested before any policy and are the index's to use whatever else the statement calls, and with no ORDER BY or LIMIT, which are the merge's. Planned by Postgres, and again whenever the plan cache has made a new generic plan of the statement, since whatever made it do so can make this one stale too. The caller has revalidated the plan (SPI_plan_get_cached_plan), so its generic plan is current.
 */
static PlannedStmt *
probe_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams, bool batch)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext *cxt = batch ? &p->bstmt_cxt : &p->stmt_cxt;
	PlannedStmt **kept = batch ? &p->bstmt : &p->stmt;
	int		   *generation = batch ? &p->bstmt_generation : &p->stmt_generation;
	int		   *params = batch ? &p->bstmt_params : &p->stmt_params;
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	PlannedStmt *stmt;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (*kept && *generation == ps->gplan->generation && *params == nparams)
		return *kept;
	/* A plan replaced goes whole: a classification that outlives many invalidations holds one. */
	if (*cxt)
		MemoryContextDelete(*cxt);
	*cxt = NULL;
	*kept = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber probe plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = probe_query(p, nparams, batch);
	stmt = plan_probe_of(p, q, ps->query_string);
	*cxt = AllocSetContextCreate(p->cxt, "kyber probe", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(*cxt);
	*kept = copyObject(stmt);
	*generation = ps->gplan->generation;
	*params = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return *kept;
}

PlannedStmt *
kyber_probe_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams)
{
	return probe_stmt(p, plan, nparams, false);
}

/*
 * The same statement restricted to a set of rows of its driving table, by one array of keys after its own parameters (kyber_delta_batch_type): one executor answers many keys, and the caller tells each row's key by its own columns.
 */
PlannedStmt *
kyber_probe_batch_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams)
{
	return probe_stmt(p, plan, nparams, true);
}

/* The statement's own parameters, each made a column of the family's row of them: a Var `depth` levels out, the parameters' range table entry being the first of the query that holds the probe. A parameter carried as text (`astext`) is that column read by its type's input function. */
typedef struct FamilyParams
{
	int			nparams;
	int			depth;
	const bool *astext;
} FamilyParams;

static Node *
family_params_mutator(Node *node, FamilyParams *ctx)
{
	if (node == NULL)
		return NULL;
	if (IsA(node, Param) && ((Param *) node)->paramkind == PARAM_EXTERN && ((Param *) node)->paramid <= ctx->nparams)
	{
		Param	   *param = (Param *) node;
		Var		   *v;
		CoerceViaIO *io;

		if (!ctx->astext[param->paramid - 1])
		{
			v = makeVar(1, param->paramid, param->paramtype, param->paramtypmod, param->paramcollid, ctx->depth);
			v->location = param->location;
			return (Node *) v;
		}
		v = makeVar(1, param->paramid, TEXTOID, -1, get_typcollation(TEXTOID), ctx->depth);
		io = makeNode(CoerceViaIO);
		io->arg = (Expr *) v;
		io->resulttype = param->paramtype;
		io->resultcollid = param->paramcollid;
		io->coerceformat = COERCE_IMPLICIT_CAST;
		io->location = param->location;
		return (Node *) io;
	}
	if (IsA(node, Query))
	{
		Node	   *out;

		ctx->depth++;
		out = (Node *) query_tree_mutator((Query *) node, family_params_mutator, ctx, 0);
		ctx->depth--;
		return out;
	}
	return expression_tree_mutator(node, family_params_mutator, ctx);
}

/*
 * The probe of a family: the queries of one kept plan that differ only in their parameters, probed for the same key, or set of keys, in one executor pass. It is the probe's query, as kyber_probe_stmt makes it, read LATERAL over one row of parameters for each query, `ROWS FROM (unnest($1), … unnest($n)) WITH ORDINALITY`, with each of the statement's parameters that row's column and the keys parameters after the arrays, as the probe's are: so each query's rows are what its own probe returns, and each comes with its query's place in the family, as the last column, after the probe's own. Postgres plans it once, with the parameters' row as one more relation of the join, so that a key that pins the driving table's row is read once and its row held against every query's parameters. A parameter of a type with no array type, an array's own, comes as an array of its text, each read back by the type's input function, as the parameter's own text is for a probe. NULL where it cannot be made: a statement with no parameters, whose queries differ only in settings.
 */
static PlannedStmt *
family_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams, const Oid *ptypes, bool batch)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	Query	   *top;
	RangeTblEntry *frte;
	RangeTblEntry *srte;
	RangeTblRef *ref;
	FamilyParams ctx;
	bool	   *astext;
	List	   *colnames = NIL;
	List	   *subnames = NIL;
	List	   *froms = NIL;
	ListCell   *lc;
	PlannedStmt *stmt;
	int			i;
	int			v = batch ? 1 : 0;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (p->fstmt[v] && p->fstmt_generation[v] == ps->gplan->generation && p->fstmt_params[v] == nparams)
		return p->fstmt[v];
	if (p->fstmt_cxt[v])
		MemoryContextDelete(p->fstmt_cxt[v]);
	p->fstmt_cxt[v] = NULL;
	p->fstmt[v] = NULL;
	if (nparams == 0)
		return NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber family probe plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	astext = palloc(sizeof(bool) * nparams);
	for (i = 0; i < nparams; i++)
		astext[i] = !OidIsValid(get_array_type(ptypes[i]));
	/* The probe's query, as probe_stmt makes it. */
	q = probe_query(p, nparams, batch);
	/* Each of the statement's parameters, a column of the row of them, one level out from the probe. */
	ctx.nparams = nparams;
	ctx.depth = 1;
	ctx.astext = astext;
	q = query_tree_mutator(q, family_params_mutator, &ctx, 0);

	/* ROWS FROM (unnest($1), …, unnest($n)) WITH ORDINALITY: one row for each query, its place last. */
	frte = makeNode(RangeTblEntry);
	frte->rtekind = RTE_FUNCTION;
	for (i = 0; i < nparams; i++)
	{
		RangeTblFunction *rtf = makeNode(RangeTblFunction);
		Param	   *array = makeNode(Param);
		Oid			etype = astext[i] ? TEXTOID : ptypes[i];
		Oid			atype = astext[i] ? TEXTARRAYOID : get_array_type(ptypes[i]);
		FuncExpr   *unnest;

		array->paramkind = PARAM_EXTERN;
		array->paramid = i + 1;
		array->paramtype = atype;
		array->paramtypmod = -1;
		array->paramcollid = get_typcollation(atype);
		array->location = -1;
		unnest = makeFuncExpr(F_UNNEST_ANYARRAY, etype, list_make1(array), get_typcollation(etype), get_typcollation(atype), COERCE_EXPLICIT_CALL);
		unnest->funcretset = true;
		rtf->funcexpr = (Node *) unnest;
		rtf->funccolcount = 1;
		frte->functions = lappend(frte->functions, rtf);
		colnames = lappend(colnames, makeString(psprintf("p%d", i + 1)));
	}
	colnames = lappend(colnames, makeString(pstrdup("ord")));
	frte->funcordinality = true;
	frte->eref = makeAlias("kyber_family", colnames);
	frte->inFromCl = true;

	/* The probe, LATERAL to it: its targets are the probe's, every one a column, none junk. */
	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);

		if (tle->resjunk)
		{
			MemoryContextSwitchTo(old);
			MemoryContextDelete(scratch);
			return NULL;
		}
		subnames = lappend(subnames, makeString(tle->resname ? pstrdup(tle->resname) : psprintf("c%d", tle->resno)));
	}
	srte = makeNode(RangeTblEntry);
	srte->rtekind = RTE_SUBQUERY;
	srte->subquery = q;
	srte->lateral = true;
	srte->inFromCl = true;
	srte->eref = makeAlias("kyber_probe", subnames);

	top = makeNode(Query);
	top->commandType = CMD_SELECT;
	top->querySource = QSRC_ORIGINAL;
	top->canSetTag = true;
	top->rtable = list_make2(frte, srte);
	for (i = 1; i <= 2; i++)
	{
		ref = makeNode(RangeTblRef);
		ref->rtindex = i;
		froms = lappend(froms, ref);
	}
	top->jointree = makeFromExpr(froms, NULL);
	foreach(lc, q->targetList)
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);
		Var		   *col = makeVar(2, tle->resno, exprType((Node *) tle->expr), exprTypmod((Node *) tle->expr), exprCollation((Node *) tle->expr), 0);

		top->targetList = lappend(top->targetList, makeTargetEntry((Expr *) col, tle->resno, tle->resname, false));
	}
	top->targetList = lappend(top->targetList, makeTargetEntry((Expr *) makeVar(1, nparams + 1, INT8OID, -1, InvalidOid, 0), list_length(q->targetList) + 1, pstrdup("ord"), false));

	stmt = plan_probe_of(p, top, ps->query_string);
	p->fstmt_cxt[v] = AllocSetContextCreate(p->cxt, "kyber family probe", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(p->fstmt_cxt[v]);
	p->fstmt[v] = copyObject(stmt);
	p->fstmt_generation[v] = ps->gplan->generation;
	p->fstmt_params[v] = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return p->fstmt[v];
}

/*
 * The probe of a family by one key (batch false) or by a set of keys as one array (batch true, kyber_delta_batch_type): NULL where it cannot be made, and then the statement's queries are probed one at a time.
 */
PlannedStmt *
kyber_family_probe_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams, const Oid *ptypes, bool batch)
{
	PlannedStmt *stmt;

	/* A keyless table's key can hold a NULL, which no equality finds: its probes go one at a time, and such a key runs. */
	if (!kyber_delta_family_usable(p) || p->grouped || p->keyless || p->nsec > 0 || (batch && !OidIsValid(kyber_delta_batch_type(p))))
		return NULL;
	stmt = family_stmt(p, plan, nparams, ptypes, batch);
	if (stmt == NULL)
		kyber_delta_family_unusable(p);
	return stmt;
}

/*
 * Makes a copy of the classified query the statement that returns its rows before they are grouped, each as `tl`: what its WHERE and joins pass, with nothing aggregated, ordered or limited.
 */
static void
strip_aggregation(Query *q, List *tl)
{
#if PG_VERSION_NUM >= 180000
	ListCell   *lc;
#endif

	if (tl == NIL)
		tl = list_make1(makeTargetEntry((Expr *) makeConst(INT4OID, -1, InvalidOid, sizeof(int32), Int32GetDatum(1), false, true), 1, pstrdup("one"), false));
	q->targetList = tl;
	q->hasAggs = false;
	q->groupClause = NIL;
	q->distinctClause = NIL;
	q->hasDistinctOn = false;
	q->havingQual = NULL;
	q->sortClause = NIL;
	q->limitCount = NULL;
	q->limitOption = LIMIT_OPTION_COUNT;
#if PG_VERSION_NUM >= 180000
	/* The grouping's own entry names nothing now: left in place, as a row of no columns, so that every other entry keeps its number. */
	foreach(lc, q->rtable)
	{
		RangeTblEntry *rte = lfirst_node(RangeTblEntry, lc);

		if (rte->rtekind == RTE_GROUP)
		{
			rte->rtekind = RTE_RESULT;
			rte->groupexprs = NIL;
			rte->eref = makeAlias("*RESULT*", NIL);
		}
	}
	q->hasGroupRTE = false;
#endif
}

/*
 * The statement that says which group each row is in: every row of the driving table the statement's WHERE and joins pass, as its replica identity's columns and then its grouping columns. What the worker's members are made from, right after a run (worker.c).
 */
PlannedStmt *
kyber_members_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	List	   *tl = NIL;
	PlannedStmt *stmt;
	bool		inner;
	bool		alone;
	int			i;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (p->members_stmt && p->members_generation == ps->gplan->generation && p->members_params == nparams)
		return p->members_stmt;
	if (p->members_cxt)
		MemoryContextDelete(p->members_cxt);
	p->members_cxt = NULL;
	p->members_stmt = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber members plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	/* A window statement's rows before their windows: those of the query the windows are in, which an outer WHERE on what they compute does not limit. A UNION's: its first arm's. */
	inner = p->windowed || q->setOperations != NULL;
	if (inner)
		(void) driving_rte(p, q, &q);
	/*
	 * Where a joined table's changes reach groups (classify_images), which rows of the driving table the joins pass changes with no change to that table, and no run in between: the map holds every row of the table the query's role can read, as a joined table's does (kyber_corr_stmt), so that a row it lacks was never in a group. A row it holds that the joins leave out names a group its change reads again for nothing.
	 */
	alone = !inner && p->nsec > 0 && p->sec[0].image;
	if (alone)
		q = table_alone(q, p->rtindex);
	for (i = 0; i < p->nid + p->nkeys; i++)
	{
		AttrNumber	att = i < p->nid ? p->idatts[i] : p->keyatts[i - p->nid];
		Form_pg_attribute a = TupleDescAttr(p->desc, att - 1);

		tl = lappend(tl, makeTargetEntry((Expr *) makeVar(alone ? 1 : p->rtindex, att, a->atttypid, a->atttypmod, a->attcollation, 0), i + 1, NULL, false));
	}
	if (alone)
		q->targetList = tl;
	else if (inner)
	{
		q->targetList = tl;
		q->hasWindowFuncs = false;
		q->windowClause = NIL;
		q->sortClause = NIL;
		q->limitCount = NULL;
		q->limitOption = LIMIT_OPTION_COUNT;
	}
	else
		strip_aggregation(q, tl);
	stmt = plan_probe(q, ps->query_string);
	p->members_cxt = AllocSetContextCreate(p->cxt, "kyber members", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(p->members_cxt);
	p->members_stmt = copyObject(stmt);
	p->members_generation = ps->gplan->generation;
	p->members_params = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return p->members_stmt;
}

/*
 * The statement a fold reads: the rows of one group that the statement's WHERE passes, each as the columns its aggregates read (kyber_maintain_input), restricted as the probe is and planned as it is.
 */
PlannedStmt *
kyber_maintain_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams, uint32 nulls)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext scratch;
	MemoryContext old;
	MemoryContext *held_cxt = nulls ? &p->null_cxt : &p->input_cxt;
	PlannedStmt **held = nulls ? &p->null_stmt : &p->input_stmt;
	int		   *generation = nulls ? &p->null_generation : &p->input_generation;
	int		   *params = nulls ? &p->null_params : &p->input_params;
	Query	   *q;
	RangeTblEntry *rte;
	PlannedStmt *stmt;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (*held && *generation == ps->gplan->generation && *params == nparams && (!nulls || p->null_mask == nulls))
		return *held;
	if (*held_cxt)
		MemoryContextDelete(*held_cxt);
	*held_cxt = NULL;
	*held = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber fold plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	rte = driving_rte(p, q, NULL);
	if (p->nkeys > 0)
		rte->securityQuals = lcons(key_quals(p, nparams, nulls), rte->securityQuals);
	strip_aggregation(q, kyber_maintain_input(p->maintain, p->desc));
	stmt = plan_probe(q, ps->query_string);
	*held_cxt = AllocSetContextCreate(p->cxt, "kyber fold", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(*held_cxt);
	*held = copyObject(stmt);
	*generation = ps->gplan->generation;
	*params = nparams;
	if (nulls)
		p->null_mask = nulls;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return *held;
}

/*
 * The statement a fold of every group reads: every row the statement's WHERE passes, as the columns its aggregates read (kyber_maintain_input) and then its grouping columns, planned as the probe is. One pass over the table makes every group's states, where the groups a commit named would each be read apart for more than that.
 */
PlannedStmt *
kyber_maintain_whole_stmt(DeltaPlan *p, SPIPlanPtr plan, int nparams)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	List	   *tl;
	PlannedStmt *stmt;
	int			i;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (p->whole_stmt && p->whole_generation == ps->gplan->generation && p->whole_params == nparams)
		return p->whole_stmt;
	if (p->whole_cxt)
		MemoryContextDelete(p->whole_cxt);
	p->whole_cxt = NULL;
	p->whole_stmt = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber whole fold plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	tl = kyber_maintain_input(p->maintain, p->desc);
	for (i = 0; i < p->nkeys; i++)
	{
		Form_pg_attribute a = TupleDescAttr(p->desc, p->keyatts[i] - 1);

		tl = lappend(tl, makeTargetEntry((Expr *) makeVar(p->rtindex, p->keyatts[i], a->atttypid, a->atttypmod, a->attcollation, 0), list_length(tl) + 1, NULL, false));
	}
	strip_aggregation(q, tl);
	stmt = plan_probe(q, ps->query_string);
	p->whole_cxt = AllocSetContextCreate(p->cxt, "kyber whole fold", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(p->whole_cxt);
	p->whole_stmt = copyObject(stmt);
	p->whole_generation = ps->gplan->generation;
	p->whole_params = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return p->whole_stmt;
}

/*
 * Makes one table of a copy of the classified query the rows a turn's changes take away and add: a subquery that returns, for each row, its values in the first nread columns of corratts, each column from an array parameter after the statement's own, a null in every other column, and in a column past the table's last how many times the row counts (kyber_image_sets's net), from one array more. Postgres plans the join of those rows with the other tables once, for all of them. The statement's groups are kept over inner joins of tables with no policy, so nothing here is a nulling side's or a policy's to carry.
 */
static void
image_rows_rte(Query *q, const DeltaSecondary *sec, int nparams)
{
	RangeTblEntry *rte = rt_fetch(sec->rtindex, q->rtable);
	Query	   *sub = makeNode(Query);
	List	   *names = NIL;
	int			i;

	sub->commandType = CMD_SELECT;
	sub->querySource = QSRC_ORIGINAL;
	sub->canSetTag = true;
	sub->jointree = makeFromExpr(NIL, NULL);
	sub->hasTargetSRFs = true;
	for (i = 0; i <= sec->desc->natts; i++)
	{
		bool		net = i == sec->desc->natts;
		Form_pg_attribute a = net ? NULL : TupleDescAttr(sec->desc, i);
		Oid			type = net ? INT8OID : a->attisdropped ? INT4OID : a->atttypid;
		int32		typmod = net || a->attisdropped ? -1 : a->atttypmod;
		Oid			coll = net || a->attisdropped ? InvalidOid : a->attcollation;
		const char *name = net ? "kyber_net" : NameStr(a->attname);
		Node	   *value = NULL;
		int			c;

		for (c = 0; c < (net ? 1 : sec->nread) && value == NULL; c++)
			if (net || sec->corratts[c] == i + 1)
			{
				Param	   *prm = makeNode(Param);
				FuncExpr   *rows;

				prm->paramkind = PARAM_EXTERN;
				prm->paramid = nparams + (net ? sec->nread : c) + 1;
				prm->paramtype = net ? INT8ARRAYOID : sec->readarrays[c];
				prm->paramtypmod = typmod;
				prm->paramcollid = coll;
				prm->location = -1;
				rows = makeFuncExpr(F_UNNEST_ANYARRAY, type, list_make1(prm), coll, coll, COERCE_EXPLICIT_CALL);
				rows->funcretset = true;
				value = (Node *) rows;
				/* The column's own modifier, which its values were stored under and the statement's Vars say. */
				if (typmod != -1)
					value = (Node *) makeRelabelType((Expr *) value, type, typmod, coll, COERCE_IMPLICIT_CAST);
			}
		if (value == NULL)
			value = (Node *) makeNullConst(type, typmod, coll);
		sub->targetList = lappend(sub->targetList, makeTargetEntry((Expr *) value, i + 1, pstrdup(name), false));
		names = lappend(names, makeString(pstrdup(name)));
	}
	rte->rtekind = RTE_SUBQUERY;
	rte->subquery = sub;
	rte->security_barrier = false;
	rte->eref = makeAlias(rte->eref->aliasname, names);
	rte->relid = InvalidOid;
	rte->relkind = 0;
	rte->rellockmode = 0;
	rte->tablesample = NULL;
	rte->inh = false;
	rte->lateral = false;
	rte->securityQuals = NIL;
#if PG_VERSION_NUM >= 160000
	rte->perminfoindex = 0;
#else
	rte->requiredPerms = 0;
	rte->checkAsUser = InvalidOid;
	rte->selectedCols = NULL;
	rte->insertedCols = NULL;
	rte->updatedCols = NULL;
	rte->extraUpdatedCols = NULL;
#endif
}

/* Whether the statement's groups are kept over its joins: every table of it is followed, and a change that says its row whole moves the groups by the join rows that row is in. */
bool
kyber_delta_keeps_joins(DeltaPlan *p)
{
	return p != NULL && kyber_maintain_joins(p->maintain);
}

/* The parameters kyber_image_stmt adds: a table's row whole, in the columns the statement reads. `table` is a joined table's place, or -1 for the driving table. */
int
kyber_image_params(DeltaPlan *p, int table, const Oid **types, const Oid **arrays)
{
	DeltaSecondary *sec = table < 0 ? &p->dimg : &p->sec[table];

	*types = sec->corrtypes;
	*arrays = sec->readarrays;
	return sec->nread;
}

/*
 * The join rows a table's changed rows are in, for a statement whose groups are kept over its joins: the statement with its aggregation gone and that table the turn's rows (image_rows_rte), each row's values in every column the statement reads, returning for each join row its group's columns, then what the aggregates take in (kyber_maintain_input), then how many times its changed row counts. A row as it was counts less than nothing, and its join rows are taken from their groups' states; a row as it is counts more, and its join rows are added (maintain.c, kyber_maintain_delta_row). Every other table is read as the batch's snapshot shows it, which is as it was before the turn where no other table of the statement changed in it: the worker moves groups this way only then.
 */
PlannedStmt *
kyber_image_stmt(DeltaPlan *p, int table, SPIPlanPtr plan, int nparams)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	DeltaSecondary *sec = table < 0 ? &p->dimg : &p->sec[table];
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	List	   *tl = NIL;
	ListCell   *lc;
	PlannedStmt *stmt;
	int			k;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (sec->dstmt && sec->dstmt_generation == ps->gplan->generation && sec->dstmt_params == nparams)
		return sec->dstmt;
	if (sec->dstmt_cxt)
		MemoryContextDelete(sec->dstmt_cxt);
	sec->dstmt_cxt = NULL;
	sec->dstmt = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber join rows plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(p->query);
	image_rows_rte(q, sec, nparams);
	for (k = 0; k < p->nkeys; k++)
	{
		Form_pg_attribute a = TupleDescAttr(p->desc, p->keyatts[k] - 1);

		tl = lappend(tl, makeTargetEntry((Expr *) makeVar(p->rtindex, p->keyatts[k], a->atttypid, a->atttypmod, a->attcollation, 0), k + 1, NULL, false));
	}
	foreach(lc, kyber_maintain_input(p->maintain, p->desc))
	{
		TargetEntry *tle = lfirst_node(TargetEntry, lc);

		tle->resno = list_length(tl) + 1;
		tl = lappend(tl, tle);
	}
	/* And last, how many times the join row counts: its changed row's. */
	tl = lappend(tl, makeTargetEntry((Expr *) makeVar(sec->rtindex, sec->desc->natts + 1, INT8OID, -1, InvalidOid, 0), list_length(tl) + 1, NULL, false));
	strip_aggregation(q, tl);
	q->hasTargetSRFs = false;
	stmt = plan_probe(q, ps->query_string);
	sec->dstmt_cxt = AllocSetContextCreate(p->cxt, "kyber join rows", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(sec->dstmt_cxt);
	sec->dstmt = copyObject(stmt);
	sec->dstmt_generation = ps->gplan->generation;
	sec->dstmt_params = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return sec->dstmt;
}

/* The statement's sort comparators, made once, in a transaction. */
static void
ready_order_ssup(DeltaPlan *p)
{
	MemoryContext old;
	int			i;

	if (p->order != NULL)
		return;
	old = MemoryContextSwitchTo(p->cxt);
	p->order = palloc0(sizeof(SortSupportData) * Max(p->nsort, 1));
	for (i = 0; i < p->nsort; i++)
	{
		p->order[i].ssup_cxt = p->cxt;
		p->order[i].ssup_collation = p->sortcoll[i];
		p->order[i].ssup_nulls_first = p->nullsfirst[i];
		PrepareSortSupportFromOrderingOp(p->sortop[i], &p->order[i]);
	}
	MemoryContextSwitchTo(old);
}

/* The order a run's rows came in is total by the statement's own: each sorts strictly after the one before. */
bool
kyber_delta_rows_ordered(DeltaPlan *p, int nrows, Datum *sort, bool *sortnull)
{
	int			i;

	/* A multiset has no order to tell rows apart by. */
	if (p->nsort == 0)
		return true;
	ready_order_ssup(p);
	for (i = 1; i < nrows; i++)
	{
		int			cmp = 0;
		int			c;

		for (c = 0; c < p->nsort && cmp == 0; c++)
			cmp = ApplySortComparator(sort[(i - 1) * p->nsort + c], sortnull[(i - 1) * p->nsort + c], sort[i * p->nsort + c], sortnull[i * p->nsort + c], &p->order[c]);
		if (cmp >= 0)
			return false;
	}
	return true;
}

/* ---------------------------------------------------------------------------------------------
 * Rows
 */

static inline uint64
key_hash64(const char *key)
{
	return hash_bytes_extended((const unsigned char *) key, strlen(key), 0);
}

/* An empty set of keys' texts, in the current memory. */
void
kyber_keyset_init(KyberKeySet *s)
{
	s->size = 64;
	s->n = 0;
	s->slots = palloc0(sizeof(const char *) * s->size);
}

static void
keyset_put(KyberKeySet *s, const char *key)
{
	int			i = (int) (key_hash64(key) & (uint64) (s->size - 1));

	while (s->slots[i] != NULL)
		i = (i + 1) & (s->size - 1);
	s->slots[i] = key;
}

/* Whether the set holds the key's text. */
bool
kyber_keyset_has(const KyberKeySet *s, const char *key)
{
	int			i = (int) (key_hash64(key) & (uint64) (s->size - 1));

	while (s->slots[i] != NULL)
	{
		if (strcmp(s->slots[i], key) == 0)
			return true;
		i = (i + 1) & (s->size - 1);
	}
	return false;
}

/* Whether the set held the key's text; if not, it holds it now, by the pointer given. */
bool
kyber_keyset_add(KyberKeySet *s, const char *key)
{
	int			i = (int) (key_hash64(key) & (uint64) (s->size - 1));

	while (s->slots[i] != NULL)
	{
		if (strcmp(s->slots[i], key) == 0)
			return true;
		i = (i + 1) & (s->size - 1);
	}
	if ((s->n + 1) * 2 > s->size)
	{
		const char **was = s->slots;
		int			size = s->size;
		int			j;

		s->size *= 2;
		s->slots = palloc0(sizeof(const char *) * s->size);
		for (j = 0; j < size; j++)
			if (was[j] != NULL)
				keyset_put(s, was[j]);
		pfree(was);
	}
	keyset_put(s, key);
	s->n++;
	return false;
}

/* A sort value that outlives the tuple it came from: nothing of it is left in TOAST. */
static Datum
sort_copy(DeltaPlan *p, int col, Datum value)
{
	if (p->target_byval[col])
		return value;
	if (p->target_len[col] == -1)
		value = PointerGetDatum(PG_DETOAST_DATUM_PACKED(value));
	return datumCopy(value, false, p->target_len[col]);
}

/* Built-in scalar types whose binary send function never touches catalog caches (safe outside a transaction). */
static bool
type_send_is_pure(Oid typid)
{
	switch (typid)
	{
		case BOOLOID:
		case INT2OID:
		case INT4OID:
		case INT8OID:
		case OIDOID:
		case FLOAT4OID:
		case FLOAT8OID:
		case NUMERICOID:
		case TEXTOID:
		case VARCHAROID:
		case BPCHAROID:
		case BYTEAOID:
		case UUIDOID:
		case DATEOID:
		case TIMEOID:
		case TIMETZOID:
		case TIMESTAMPOID:
		case TIMESTAMPTZOID:
		case INTERVALOID:
		case INETOID:
		case CIDROID:
		case MACADDROID:
		case MACADDR8OID:
			return true;
		default:
			return false;
	}
}

/* The key columns' send/recv functions, found once per classification. */
static void
ready_keysend(DeltaPlan *p)
{
	int			k;

	if (p->keysend_ready)
		return;
	p->keysend_pure = true;
	for (k = 0; k < p->nkeys; k++)
	{
		Oid			fn;
		bool		varlena;

		getTypeBinaryOutputInfo(p->keytypes[k], &fn, &varlena);
		fmgr_info_cxt(fn, &p->keysend[k], p->cxt);
		if (!type_send_is_pure(p->keytypes[k]))
			p->keysend_pure = false;
	}
	p->keysend_ready = true;
}

static void
ready_keyrecv(DeltaPlan *p)
{
	int			k;

	if (p->keyrecv_ready)
		return;
	for (k = 0; k < p->nkeys; k++)
	{
		Oid			fn;

		getTypeBinaryInputInfo(p->keytypes[k], &fn, &p->keyioparam[k]);
		fmgr_info_cxt(fn, &p->keyrecv[k], p->cxt);
	}
	p->keyrecv_ready = true;
}

static void
ready_sec_keysend(DeltaPlan *p, DeltaSecondary *sec)
{
	int			k;

	if (sec->keysend_ready)
		return;
	sec->keysend_pure = true;
	for (k = 0; k < sec->nkeys; k++)
	{
		Oid			fn;
		bool		varlena;

		getTypeBinaryOutputInfo(sec->keytypes[k], &fn, &varlena);
		fmgr_info_cxt(fn, &sec->keysend[k], p->cxt);
		if (!type_send_is_pure(sec->keytypes[k]))
			sec->keysend_pure = false;
	}
	sec->keysend_ready = true;
}

static void
append_key_value(StringInfo key, FmgrInfo *send, Datum value)
{
	bytea	   *b = SendFunctionCall(send, value);
	size_t		len = VARSIZE(b) - VARHDRSZ;
	char	   *hex = palloc(len * 2 + 1);

	hex[hex_encode(VARDATA(b), len, hex)] = '\0';
	kyber_append_key_part(key, hex);
	pfree(hex);
	pfree(b);
}

/* A group's key has no value in this column: GROUP BY's group of its NULLs. No value's part begins so, each beginning with its length. */
#define KEY_NULL 'n'

/* Which of a group's key columns are NULL, one bit a column in the key's order: what its fold tests IS NULL and its row shows as NULL. */
uint32
kyber_key_nulls(const char *key)
{
	const char *s = key;
	uint32		nulls = 0;
	int			k;

	for (k = 0; *s != '\0' && k < 32; k++)
	{
		char	   *colon = NULL;
		unsigned long hexlen;

		if (*s == KEY_NULL)
		{
			nulls |= (uint32) 1 << k;
			s++;
			continue;
		}
		hexlen = strtoul(s, &colon, 10);
		if (colon == NULL || *colon != ':' || strlen(colon + 1) < hexlen)
			break;
		s = colon + 1 + hexlen;
	}
	return nulls;
}

/* Decodes a hex-encoded driving key (built by append_key_value) back into Datum values in current memory. A group's NULL column decodes to no value (kyber_key_nulls says which). */
bool
kyber_delta_decode_key(DeltaPlan *p, const char *key, Datum *values_out)
{
	const char *s = key;
	int			k;

	ready_keyrecv(p);
	for (k = 0; k < p->nkeys; k++)
	{
		char	   *colon = NULL;
		unsigned long hexlen;
		uint64		binlen;
		StringInfoData buf;

		if (*s == KEY_NULL && (p->grouped || p->keyless))
		{
			values_out[k] = (Datum) 0;
			s++;
			continue;
		}
		if (*s < '0' || *s > '9')
			return false;
		hexlen = strtoul(s, &colon, 10);
		if (colon == NULL || *colon != ':' || (hexlen & 1) != 0)
			return false;
		s = colon + 1;
		if (strlen(s) < hexlen)
			return false;
		binlen = hexlen / 2;
		initStringInfo(&buf);
		enlargeStringInfo(&buf, (int) binlen + 1);
		if (binlen > 0)
			buf.len = (int) hex_decode(s, hexlen, buf.data);
		buf.data[buf.len] = '\0';
		buf.cursor = 0;
		values_out[k] = ReceiveFunctionCall(&p->keyrecv[k], &buf, p->keyioparam[k], -1);
		pfree(buf.data);
		s += hexlen;
	}
	return *s == '\0';
}

/* Computes a tuple's replica identity hex key for driving table (sec_idx < 0) or secondary table sec_idx. */
bool
kyber_delta_tuple_key(DeltaPlan *p, int sec_idx, HeapTuple tuple, StringInfo key)
{
	TupleDesc	desc;
	int			nkeys;
	const AttrNumber *keyatts;
	FmgrInfo   *keysend;
	bool		pure;
	int			k;

	if (sec_idx < 0)
	{
		if (!p->keysend_ready)
		{
			if (!IsTransactionState())
				return false;
			ready_keysend(p);
		}
		pure = p->keysend_pure;
		desc = p->desc;
		nkeys = p->nkeys;
		keyatts = p->keyatts;
		keysend = p->keysend;
	}
	else
	{
		DeltaSecondary *sec = &p->sec[sec_idx];

		if (!sec->keysend_ready)
		{
			if (!IsTransactionState())
				return false;
			ready_sec_keysend(p, sec);
		}
		pure = sec->keysend_pure;
		desc = sec->desc;
		nkeys = sec->nkeys;
		keyatts = sec->keyatts;
		keysend = sec->keysend;
	}
	if (!IsTransactionState() && !pure)
		return false;
	resetStringInfo(key);
	for (k = 0; k < nkeys; k++)
	{
		bool		isnull;
		Datum		d = heap_getattr(tuple, keyatts[k], desc, &isnull);

		/* A group's key may be NULL in a column, as no row's identity is. */
		if (isnull && sec_idx < 0 && p->grouped)
		{
			appendStringInfoChar(key, KEY_NULL);
			continue;
		}
		if (isnull || (TupleDescAttr(desc, keyatts[k] - 1)->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(d))))
			return false;
		append_key_value(key, &keysend[k], d);
	}
	return true;
}

/* An aggregate statement's classification: its key names a group, not a row. */
bool
kyber_delta_grouped(DeltaPlan *p)
{
	return p != NULL && p->grouped;
}

/* A keyless table's plan: a key may have no value in a column, as a group's may. */
bool
kyber_delta_keyless(DeltaPlan *p)
{
	return p->keyless;
}

bool
kyber_delta_old_keyed(DeltaPlan *p)
{
	return p->old_keyed;
}

/* Whether the worker can remember which group each of its rows is in: its changes do not say an old row's group, and do say which row. */
bool
kyber_delta_remembers(DeltaPlan *p)
{
	return p != NULL && p->grouped && p->nid > 0;
}

static void
ready_idsend(DeltaPlan *p)
{
	int			k;

	if (p->idsend_ready)
		return;
	for (k = 0; k < p->nid; k++)
	{
		Oid			fn;
		bool		varlena;

		getTypeBinaryOutputInfo(p->idtypes[k], &fn, &varlena);
		fmgr_info_cxt(fn, &p->idsend[k], p->cxt);
	}
	p->idsend_ready = true;
}

/* A row's replica identity as a key's text, from a change's row, whole or its identity alone: false when it cannot be made. */
static bool
row_key(DeltaPlan *p, HeapTuple tuple, StringInfo key)
{
	int			k;

	ready_idsend(p);
	resetStringInfo(key);
	for (k = 0; k < p->nid; k++)
	{
		bool		isnull;
		Datum		d = heap_getattr(tuple, p->idatts[k], p->desc, &isnull);

		if (isnull || (TupleDescAttr(p->desc, p->idatts[k] - 1)->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(d))))
			return false;
		append_key_value(key, &p->idsend[k], d);
	}
	return true;
}

/* A group a fold of every group has met, by its grouping columns' values as the rows hold them: the key's text is made once a group, not once a row. */
typedef struct WholeAt
{
	void	   *group;			/* NULL for an empty place */
	uint32		hash;
	uint32		nulls;
	Datum	   *values;
} WholeAt;

struct KyberWholeFold
{
	DeltaPlan  *p;
	KyberMaintEval *ev;
	KyberGroups *groups;
	MemoryContext cxt;
	long		max_groups;
	Size		max_bytes;
	int			nin;			/* the input columns before the grouping ones */
	bool		byval[INDEX_MAX_KEYS];
	int16		len[INDEX_MAX_KEYS];
	WholeAt    *at;
	int			size;
	int			n;
	StringInfoData key;
};

/* A fold of every group begins, in the current memory: no group is held, and none past `max_groups` or `max_bytes` will be. */
KyberWholeFold *
kyber_whole_fold_begin(DeltaPlan *p, KyberMaintEval *ev, KyberGroups *groups, long max_groups, Size max_bytes)
{
	KyberWholeFold *w = palloc0(sizeof(KyberWholeFold));
	int			k;

	ready_keysend(p);
	w->p = p;
	w->ev = ev;
	w->groups = groups;
	w->cxt = CurrentMemoryContext;
	w->max_groups = max_groups;
	w->max_bytes = max_bytes;
	w->nin = list_length(kyber_maintain_input(p->maintain, p->desc));
	for (k = 0; k < p->nkeys; k++)
		get_typlenbyval(p->keytypes[k], &w->len[k], &w->byval[k]);
	w->size = 1024;
	w->at = palloc0(sizeof(WholeAt) * w->size);
	initStringInfo(&w->key);
	kyber_groups_whole(groups);
	return w;
}

/* Whether the groups the fold made are within what may be held, now that every row is in. */
bool
kyber_whole_fold_end(KyberWholeFold *w)
{
	return kyber_groups_count(w->groups) <= w->max_groups && kyber_groups_bytes(w->groups) <= w->max_bytes;
}

/* One row of the statement that reads every group, into its group's states. False where the fold cannot go on: a key that cannot be made, two keys of one hash, or more groups than may be held. */
bool
kyber_whole_fold_row(KyberWholeFold *w, TupleTableSlot *slot)
{
	DeltaPlan  *p = w->p;
	Datum	   *values;
	bool	   *isnull;
	void	   *group = NULL;
	uint32		hash = 0;
	uint32		nulls = 0;
	int			at = 0;
	int			k;

	slot_getallattrs(slot);
	values = &slot->tts_values[w->nin];
	isnull = &slot->tts_isnull[w->nin];
	/* Values that are the same bytes send the same bytes, where the type's send reads nothing else: the group they named before is theirs. */
	if (p->keysend_pure)
	{
		for (k = 0; k < p->nkeys; k++)
		{
			if (isnull[k])
				nulls |= (uint32) 1 << k;
			hash = hash_combine(hash, isnull[k] ? 0 : datum_image_hash(values[k], w->byval[k], w->len[k]));
		}
		for (at = (int) (hash & (uint32) (w->size - 1)); w->at[at].group != NULL; at = (at + 1) & (w->size - 1))
		{
			WholeAt    *a = &w->at[at];

			if (a->hash != hash || a->nulls != nulls)
				continue;
			for (k = 0; k < p->nkeys; k++)
				if (!isnull[k] && !datum_image_eq(a->values[k], values[k], w->byval[k], w->len[k]))
					break;
			if (k == p->nkeys)
			{
				group = a->group;
				break;
			}
		}
	}
	if (group == NULL)
	{
		resetStringInfo(&w->key);
		for (k = 0; k < p->nkeys; k++)
		{
			if (isnull[k])
				appendStringInfoChar(&w->key, KEY_NULL);
			else
				append_key_value(&w->key, &p->keysend[k], values[k]);
		}
		group = kyber_maintain_whole_group(w->ev, w->groups, w->key.data);
		if (group == NULL)
			return false;
		if (p->keysend_pure)
		{
			MemoryContext old = MemoryContextSwitchTo(w->cxt);
			WholeAt    *a = &w->at[at];

			a->group = group;
			a->hash = hash;
			a->nulls = nulls;
			a->values = palloc(sizeof(Datum) * Max(p->nkeys, 1));
			for (k = 0; k < p->nkeys; k++)
				a->values[k] = isnull[k] ? (Datum) 0 : w->byval[k] || w->len[k] != -1 ? datumCopy(values[k], w->byval[k], w->len[k]) : PointerGetDatum(PG_DETOAST_DATUM_COPY(values[k]));
			/* Half full: twice the places, each group put again. */
			if (++w->n * 2 > w->size)
			{
				WholeAt    *was = w->at;
				int			i;

				w->size *= 2;
				w->at = palloc0(sizeof(WholeAt) * w->size);
				for (i = 0; i < w->size / 2; i++)
				{
					int			to;

					if (was[i].group == NULL)
						continue;
					for (to = (int) (was[i].hash & (uint32) (w->size - 1)); w->at[to].group != NULL; to = (to + 1) & (w->size - 1))
						;
					w->at[to] = was[i];
				}
				pfree(was);
			}
			MemoryContextSwitchTo(old);
		}
		/* A group in a thousand looks at what they all take. */
		if (kyber_groups_count(w->groups) % 1024 == 0 && (kyber_groups_count(w->groups) > w->max_groups || kyber_groups_bytes(w->groups) > w->max_bytes))
			return false;
	}
	kyber_maintain_whole_row(w->ev, w->groups, group, slot);
	return true;
}

/* One row of the members' statement into the members: its identity, then its group. False when either cannot be made, or they are full. */
bool
kyber_members_seed_row(DeltaPlan *p, KyberMembers *members, TupleTableSlot *slot)
{
	StringInfoData row;
	StringInfoData group;
	bool		ok = true;
	int			k;

	ready_idsend(p);
	ready_keysend(p);
	initStringInfo(&row);
	initStringInfo(&group);
	slot_getallattrs(slot);
	for (k = 0; ok && k < p->nid + p->nkeys; k++)
	{
		if (slot->tts_isnull[k] && k >= p->nid)
			appendStringInfoChar(&group, KEY_NULL);
		else if (slot->tts_isnull[k])
			ok = false;
		else
			append_key_value(k < p->nid ? &row : &group, k < p->nid ? &p->idsend[k] : &p->keysend[k - p->nid], slot->tts_values[k]);
	}
	ok = ok && kyber_members_put(members, row.data, group.data);
	pfree(row.data);
	pfree(group.data);
	return ok;
}

/* A batch's turn is this query's: its members say an old row's group where the log does not. */
void
kyber_delta_eval_members(DeltaEval *ev, KyberMembers *members)
{
	ev->members = members;
	ev->missed = false;
	ev->keyed = NIL;
}

/* And its maps of sublink tables, one a secondary, which say an old row's values where the log does not. */
void
kyber_delta_eval_corr(DeltaEval *ev, KyberMembers **corr)
{
	ev->corr = corr;
	ev->corr_missed = false;
	ev->image_moved = false;
}

bool
kyber_delta_eval_corr_missed(DeltaEval *ev)
{
	return ev->corr_missed;
}

/* Whether a change to a joined table of an aggregate statement, among those kyber_sec_probe_keys last read, took its row out of join rows it was in; asking forgets it. */
bool
kyber_delta_eval_image_moved(DeltaEval *ev)
{
	bool		moved = ev->image_moved;

	ev->image_moved = false;
	return moved;
}

bool
kyber_delta_eval_missed(DeltaEval *ev)
{
	return ev->missed;
}

/* A row's group as a batch's earlier changes left it, where one named the row: what the members will say once those are applied. */
typedef struct Moved
{
	char	   *row;
	char	   *group;			/* NULL for a row that is gone */
} Moved;

/*
 * Each change's keys, in the current memory, made once for a list of changes: the group its new row is in, and the one its old row was in. The old row's is the change's own where the log holds it (the row whole, or a replica identity that has the grouping columns); else the members say, by the row's identity, read as the changes before this one in the list leave them. KYBER_OLD_UNKNOWN is a change only a run answers.
 */
const KyberChangeKeys *
kyber_delta_change_keys(DeltaEval *ev, List *changes)
{
	DeltaPlan  *p = ev->plan;
	KyberChangeKeys *ck = &ev->keys;
	List	   *moved = NIL;
	StringInfoData row;
	ListCell   *lc;
	int			n = list_length(changes);

	if (ev->keyed == changes && changes != NIL)
		return ck;
	ev->keyed = changes;
	ck->n = n;
	ck->old = palloc0(Max(n, 1));
	ck->oldkey = palloc0(sizeof(char *) * Max(n, 1));
	ck->newkey = palloc0(sizeof(char *) * Max(n, 1));
	initStringInfo(&row);
	foreach(lc, changes)
	{
		KyberChange *c = lfirst(lc);
		int			i = foreach_current_index(lc);
		bool		by_members = false;

		if (c->newt != NULL && kyber_delta_tuple_key(p, -1, c->newt, ev->key))
			ck->newkey[i] = pstrdup(ev->key->data);
		if (c->insert)
			ck->old[i] = KYBER_OLD_NONE;
		else if (c->oldt != NULL && c->whole_old)
		{
			ck->old[i] = kyber_delta_tuple_key(p, -1, c->oldt, ev->key) ? KYBER_OLD_WHOLE : KYBER_OLD_UNKNOWN;
			if (ck->old[i] == KYBER_OLD_WHOLE)
				ck->oldkey[i] = pstrdup(ev->key->data);
		}
		else if (p->old_keyed)
		{
			/* An update that left its identity as it was logs no old row: the grouping columns are in the identity, so the new row's are the old one's. */
			HeapTuple	t = c->oldt ? c->oldt : c->newt;

			ck->old[i] = t != NULL && kyber_delta_tuple_key(p, -1, t, ev->key) ? KYBER_OLD_KEY : KYBER_OLD_UNKNOWN;
			if (ck->old[i] == KYBER_OLD_KEY)
				ck->oldkey[i] = pstrdup(ev->key->data);
		}
		else if (ev->members != NULL && p->nid > 0)
		{
			HeapTuple	t = c->oldt ? c->oldt : c->newt;
			const char *group = NULL;
			bool		found = false;
			ListCell   *mc;

			by_members = true;
			if (t == NULL || !row_key(p, t, &row))
				ck->old[i] = KYBER_OLD_UNKNOWN;
			else
			{
				foreach(mc, moved)
				{
					Moved	   *m = lfirst(mc);

					if (strcmp(m->row, row.data) == 0)
					{
						group = m->group;
						found = true;
					}
				}
				if (!found)
					group = kyber_members_group(ev->members, row.data);
				ck->old[i] = group != NULL ? KYBER_OLD_KEY : KYBER_OLD_NONE;
				if (group != NULL)
					ck->oldkey[i] = pstrdup(group);
			}
		}
		else
		{
			ck->old[i] = KYBER_OLD_UNKNOWN;
			if (p->grouped && p->nid > 0)
				ev->missed = true;
		}
		/* What this change leaves of the rows it names, for the changes after it. */
		if (by_members)
		{
			if (!c->insert && c->oldt != NULL && row_key(p, c->oldt, &row))
			{
				Moved	   *m = palloc(sizeof(Moved));

				m->row = pstrdup(row.data);
				m->group = NULL;
				moved = lappend(moved, m);
			}
			if (c->newt != NULL && row_key(p, c->newt, &row))
			{
				Moved	   *m = palloc(sizeof(Moved));

				m->row = pstrdup(row.data);
				m->group = ck->newkey[i];
				moved = lappend(moved, m);
			}
			else if (c->newt == NULL && c->oldt == NULL)
				ck->old[i] = KYBER_OLD_UNKNOWN;
		}
		else if (ev->members != NULL && p->nid > 0 && c->insert && c->newt != NULL && row_key(p, c->newt, &row))
		{
			Moved	   *m = palloc(sizeof(Moved));

			m->row = pstrdup(row.data);
			m->group = ck->newkey[i];
			moved = lappend(moved, m);
		}
	}
	pfree(row.data);
	return ck;
}

/*
 * The members after a change the result now shows: its old row out, its new row in under its group. False when the new row's identity or group cannot be made, or the members are full: they no longer say every row, and go.
 */
bool
kyber_members_change(DeltaPlan *p, KyberMembers *members, KyberChange *c)
{
	StringInfoData row;
	StringInfoData group;
	bool		ok = true;

	initStringInfo(&row);
	initStringInfo(&group);
	if (!c->insert && c->oldt != NULL)
	{
		if (row_key(p, c->oldt, &row))
			kyber_members_take(members, row.data);
		else
			ok = false;
	}
	if (ok && c->newt != NULL)
		ok = row_key(p, c->newt, &row) && kyber_delta_tuple_key(p, -1, c->newt, &group) && kyber_members_put(members, row.data, group.data);
	else if (ok && c->oldt == NULL)
		ok = false;
	pfree(row.data);
	pfree(group.data);
	return ok;
}

/* Whether a secondary is a sublink's table whose old rows' values a map can say, where the log does not: never where the log holds them for every change (corr_logged). */
bool
kyber_delta_sec_mappable(DeltaPlan *p, int sec_idx)
{
	return (p->sec[sec_idx].sublink || p->sec[sec_idx].union_key) && !p->sec[sec_idx].corr_logged && p->sec[sec_idx].corrq != NULL;
}

static void
ready_corrio(DeltaPlan *p, DeltaSecondary *sec)
{
	int			i;

	if (sec->corrio_ready)
		return;
	for (i = 0; i < sec->ncorr; i++)
	{
		Oid			type = TupleDescAttr(sec->desc, sec->corratts[i] - 1)->atttypid;
		Oid			fn;
		bool		varlena;

		getTypeBinaryOutputInfo(type, &fn, &varlena);
		fmgr_info_cxt(fn, &sec->corrsend[i], p->cxt);
		getTypeBinaryInputInfo(type, &fn, &sec->corrioparam[i]);
		fmgr_info_cxt(fn, &sec->corrrecv[i], p->cxt);
	}
	sec->corrio_ready = true;
}

/* A row's values on a sublink's equalities, as a map holds them: each one's binary form, or KEY_NULL. False for one the tuple does not hold (an unchanged TOASTed value). */
static bool
corr_value(DeltaPlan *p, DeltaSecondary *sec, HeapTuple tuple, StringInfo out)
{
	int			i;

	resetStringInfo(out);
	ready_corrio(p, sec);
	for (i = 0; i < sec->ncorr; i++)
	{
		Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[i] - 1);
		bool		isnull;
		Datum		v = heap_getattr(tuple, sec->corratts[i], sec->desc, &isnull);

		if (isnull)
			appendStringInfoChar(out, KEY_NULL);
		else if (a->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(v)))
			return false;
		else
			append_key_value(out, &sec->corrsend[i], v);
	}
	return true;
}

/* The values a map holds, read back in the current memory: each its type's, or null. */
static bool
corr_decode(DeltaPlan *p, DeltaSecondary *sec, const char *value, Datum *values, bool *nulls)
{
	const char *s = value;
	int			i;

	ready_corrio(p, sec);
	for (i = 0; i < sec->ncorr; i++)
	{
		char	   *colon = NULL;
		unsigned long hexlen;
		StringInfoData buf;

		if (*s == KEY_NULL)
		{
			values[i] = (Datum) 0;
			nulls[i] = true;
			s++;
			continue;
		}
		if (*s < '0' || *s > '9')
			return false;
		hexlen = strtoul(s, &colon, 10);
		if (colon == NULL || *colon != ':' || (hexlen & 1) != 0 || strlen(colon + 1) < hexlen)
			return false;
		s = colon + 1;
		initStringInfo(&buf);
		enlargeStringInfo(&buf, (int) (hexlen / 2) + 1);
		if (hexlen > 0)
			buf.len = (int) hex_decode(s, hexlen, buf.data);
		buf.data[buf.len] = '\0';
		buf.cursor = 0;
		values[i] = ReceiveFunctionCall(&sec->corrrecv[i], &buf, sec->corrioparam[i], -1);
		nulls[i] = false;
		pfree(buf.data);
		s += hexlen;
	}
	return *s == '\0';
}

/*
 * The statement a sublink table's map is made from: every row of the table the query's role can read, whatever the sublink's own WHERE, as its replica identity's columns and then the columns of its equalities. An update can move a row into or out of that WHERE, and the log of either says nothing of the row's values before, so the map holds them all.
 */
PlannedStmt *
kyber_corr_stmt(DeltaPlan *p, int sec_idx, SPIPlanPtr plan, int nparams)
{
	CachedPlanSource *ps = linitial(SPI_plan_get_plan_sources(plan));
	DeltaSecondary *sec = &p->sec[sec_idx];
	MemoryContext scratch;
	MemoryContext old;
	Query	   *q;
	RangeTblRef *rtr;
	List	   *tl = NIL;
	PlannedStmt *stmt;
	int			k;

	if (ps->gplan == NULL)
		elog(ERROR, "kyber: the statement has no generic plan to probe beside");
	if (sec->corr_stmt && sec->corr_generation == ps->gplan->generation && sec->corr_params == nparams)
		return sec->corr_stmt;
	if (sec->corr_cxt)
		MemoryContextDelete(sec->corr_cxt);
	sec->corr_cxt = NULL;
	sec->corr_stmt = NULL;
	(void) query_tree_walker(p->query, lock_rels_walker, NULL, QTW_EXAMINE_RTES_BEFORE);
	scratch = AllocSetContextCreate(CurrentMemoryContext, "kyber corr plan", ALLOCSET_DEFAULT_SIZES);
	old = MemoryContextSwitchTo(scratch);
	q = copyObject(sec->corrq);
	for (k = 0; k < sec->nkeys + sec->ncorr; k++)
	{
		AttrNumber	att = k < sec->nkeys ? sec->keyatts[k] : sec->corratts[k - sec->nkeys];
		Form_pg_attribute a = TupleDescAttr(sec->desc, att - 1);

		tl = lappend(tl, makeTargetEntry((Expr *) makeVar(sec->corrrt, att, a->atttypid, a->atttypmod, a->attcollation, 0), k + 1, NULL, false));
	}
	rtr = makeNode(RangeTblRef);
	rtr->rtindex = sec->corrrt;
	q->jointree = makeFromExpr(list_make1(rtr), NULL);
	strip_aggregation(q, tl);
	q->limitOffset = NULL;
	q->distinctClause = NIL;
	q->hasDistinctOn = false;
	q->windowClause = NIL;
	q->hasWindowFuncs = false;
	q->groupingSets = NIL;
	q->hasTargetSRFs = false;
	stmt = plan_probe(q, ps->query_string);
	sec->corr_cxt = AllocSetContextCreate(p->cxt, "kyber corr", ALLOCSET_SMALL_SIZES);
	MemoryContextSwitchTo(sec->corr_cxt);
	sec->corr_stmt = copyObject(stmt);
	sec->corr_generation = ps->gplan->generation;
	sec->corr_params = nparams;
	MemoryContextSwitchTo(old);
	MemoryContextDelete(scratch);
	return sec->corr_stmt;
}

/* One row of kyber_corr_stmt into a map: its identity's key, and its values. */
bool
kyber_corr_seed_row(DeltaPlan *p, int sec_idx, KyberMembers *map, TupleTableSlot *slot)
{
	DeltaSecondary *sec = &p->sec[sec_idx];
	StringInfoData row;
	StringInfoData value;
	bool		ok = true;
	int			k;

	ready_sec_keysend(p, sec);
	ready_corrio(p, sec);
	initStringInfo(&row);
	initStringInfo(&value);
	slot_getallattrs(slot);
	for (k = 0; ok && k < sec->nkeys + sec->ncorr; k++)
	{
		if (slot->tts_isnull[k] && k < sec->nkeys)
			ok = false;
		else if (slot->tts_isnull[k])
			appendStringInfoChar(&value, KEY_NULL);
		else
			append_key_value(k < sec->nkeys ? &row : &value, k < sec->nkeys ? &sec->keysend[k] : &sec->corrsend[k - sec->nkeys], slot->tts_values[k]);
	}
	ok = ok && kyber_members_put(map, row.data, value.data);
	pfree(row.data);
	pfree(value.data);
	return ok;
}

/* A change to a sublink's table, applied to its map: the old row out, the new one in. False where the change does not say which row, or the map cannot hold it. */
bool
kyber_corr_change(DeltaPlan *p, int sec_idx, KyberMembers *map, KyberChange *c)
{
	DeltaSecondary *sec = &p->sec[sec_idx];
	StringInfoData row;
	StringInfoData value;
	bool		ok = true;

	initStringInfo(&row);
	initStringInfo(&value);
	if (!c->insert && c->oldt != NULL)
	{
		if (kyber_delta_tuple_key(p, sec_idx, c->oldt, &row))
			kyber_members_take(map, row.data);
		else
			ok = false;
	}
	if (ok && c->newt != NULL)
		ok = kyber_delta_tuple_key(p, sec_idx, c->newt, &row) && corr_value(p, sec, c->newt, &value) && kyber_members_put(map, row.data, value.data);
	else if (ok && c->oldt == NULL)
		ok = false;
	pfree(row.data);
	pfree(value.data);
	return ok;
}

/* What keeping its groups' aggregates takes, or NULL. */
KyberMaintain *
kyber_delta_maintain(DeltaPlan *p)
{
	return p != NULL ? p->maintain : NULL;
}

bool
kyber_delta_has_limit(DeltaPlan *p)
{
	return p != NULL && p->limit != NULL;
}

/* Whether a run's window can tie with a row it left out, which only a read past it can say: a LIMIT whose ORDER BY can leave rows tied. LIMIT NULL is no limit. */
bool
kyber_delta_edge_unknown(DeltaPlan *p)
{
	return p != NULL && p->limit != NULL && p->nsort > 0 && !p->window_total && !(IsA(p->limit, Const) && ((Const *) p->limit)->constisnull);
}

/* A LIMIT's rows when it is a constant; -1 for a parameter's, or no limit. */
int64
kyber_delta_limit_const(DeltaPlan *p)
{
	Const	   *c;

	if (p == NULL || p->limit == NULL || !IsA(p->limit, Const))
		return -1;
	c = (Const *) p->limit;
	return c->constisnull ? -1 : DatumGetInt64(c->constvalue);
}

bool
kyber_delta_is_toast(DeltaPlan *p, Oid relid)
{
	int			i;

	if (p == NULL || !OidIsValid(relid))
		return false;
	for (i = 0; i < p->ntoasts; i++)
		if (p->toasts[i] == relid)
			return true;
	return false;
}

/*
 * What one row of a run's or a probe's result needs on the path, read from the slot the receiver was handed: its key, its sort columns, and any secondary joined table keys, in the current memory. False when a driving key cannot be made.
 */
bool
kyber_delta_seed_row(DeltaPlan *p, TupleTableSlot *slot, char **key_out, Datum *sort, bool *sortnull, char **sec_keys)
{
	StringInfoData key;
	int			k;
	int			s;

	ready_keysend(p);
	initStringInfo(&key);
	for (k = 0; k < p->nkeys; k++)
	{
		bool		isnull;
		Datum		d = slot_getattr(slot, p->keycols[k] + 1, &isnull);

		/* A keyless table's row with no value in a column is held under a key no change names: a change to such a row runs (kyber_delta_tuple_key). */
		if (isnull && (p->grouped || p->keyless))
		{
			appendStringInfoChar(&key, KEY_NULL);
			continue;
		}
		if (isnull)
		{
			pfree(key.data);
			return false;
		}
		append_key_value(&key, &p->keysend[k], d);
	}
	/* Kept for as long as the run's result, a row each: the buffer a StringInfo starts with is a kilobyte, where an integer's key takes a few bytes. */
	*key_out = pnstrdup(key.data, key.len);
	pfree(key.data);
	for (k = 0; k < p->nsort; k++)
	{
		bool		isnull;
		Datum		d = slot_getattr(slot, p->sortcol[k] + 1, &isnull);

		sortnull[k] = isnull;
		sort[k] = isnull ? (Datum) 0 : sort_copy(p, p->sortcol[k], d);
	}
	if (sec_keys != NULL && p->nsec > 0)
	{
		for (s = 0; s < p->nsec; s++)
		{
			DeltaSecondary *sec = &p->sec[s];
			StringInfoData skey;
			bool		has_null = false;

			/* A sublink's table shows no column in the result, and an arm's key is the row's own. */
			if (sec->sublink || sec->arm != 0)
			{
				sec_keys[s] = NULL;
				continue;
			}
			ready_sec_keysend(p, sec);
			initStringInfo(&skey);
			for (k = 0; k < sec->nkeys; k++)
			{
				bool		isnull;
				Datum		d = slot_getattr(slot, sec->keycols[k] + 1, &isnull);

				if (isnull)
				{
					has_null = true;
					break;
				}
				append_key_value(&skey, &sec->keysend[k], d);
			}
			if (has_null)
				sec_keys[s] = NULL;
			else
				sec_keys[s] = pnstrdup(skey.data, skey.len);
			pfree(skey.data);
		}
	}
	return true;
}

/* What a classification holds, for the worker's budget. */
Size
kyber_delta_bytes(DeltaPlan *p)
{
	return MemoryContextMemAllocated(p->cxt, true);
}

/* How many sort values each row seeds. */
int
kyber_delta_nsort(DeltaPlan *p)
{
	return p->nsort;
}

/* ---------------------------------------------------------------------------------------------
 * The rows' keys, by slot (packed.h)
 */

/*
 * The seed of the hashes that find a held row by its key, drawn once for the process, so that whoever
 * writes rows cannot choose keys that pile into one chain.
 */
static uint64 held_seed;
static bool held_seed_drawn;

static void
draw_held_seed(void)
{
	if (held_seed_drawn)
		return;
	if (!pg_strong_random(&held_seed, sizeof(held_seed)))
		held_seed = (uint64) GetCurrentTimestamp() ^ ((uint64) MyProcPid << 32);
	held_seed_drawn = true;
}

static inline uint64
held_hash(const char *key)
{
	return hash_bytes_extended((const unsigned char *) key, strlen(key), held_seed);
}

typedef enum KeysForm
{
	KEYS_UNSET,					/* no key yet: the first one sets the form */
	KEYS_FIXED,
	KEYS_POOL
} KeysForm;

/* What a pooled key's bytes are, in the byte before them. */
#define KEY_PACKED 'p'
#define KEY_TEXT 't'

/*
 * The keys of a result's rows, by slot. Where every key packs to the same parts at the same lengths,
 * as a key of fixed-size columns does, a key is its parts' bytes alone and their lengths are kept once:
 * 4 bytes for an int4 key, where its text and a pointer to it took 32. Otherwise each key is in `pool`:
 * its length in four bytes, then its kind and its packed bytes, or its text where it does not pack (a
 * group's NULL part, a text of KYBER_KEY_SIZE or more). A key let go stays in the pool until those let go are
 * half of it and it must grow.
 */
struct DeltaKeys
{
	KeysForm	form;
	int			room;			/* the slots each array has room for */
	int			width;			/* fixed: each key's bytes */
	int			nparts;			/* fixed: and their parts' lengths */
	uint8		shape[INDEX_MAX_KEYS];
	uint8	   *used;			/* a bit a slot: a row's key is in it */
	unsigned char *fixed;		/* fixed: `width` bytes a slot */
	uint32	   *at;				/* pool: each slot's key's offset */
	unsigned char *pool;
	uint32		poollen;
	uint32		poolroom;
	uint32		garbage;		/* the pool's bytes whose keys were let go */
};

#define POOL_HEADER (sizeof(uint32) + 1)

/*
 * A pool's size: `want` where it can be, and at least `need`. Its offsets are four bytes, so it holds
 * at most 4 GB, a huge allocation past 1 GB: while keys are under 64 bytes, more of them than the
 * result's row hashes, 16 bytes a row in an array of at most 1 GB, have room for.
 */
static uint32
pool_room(uint64 want, uint64 need)
{
	if (need > PG_UINT32_MAX)
		ereport(ERROR,
				(errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
				 errmsg("the keys of a live query's rows would take more than 4 GB")));
	return (uint32) Min(Max(want, need), PG_UINT32_MAX);
}

/* A key's bytes as they are hashed and compared: packed, or its text where it does not pack. */
typedef struct KeyBytes
{
	char		kind;
	int			len;
	const unsigned char *bytes;
} KeyBytes;

/* A key looked for among those held, packed once. */
typedef struct KeyProbe
{
	KeyBytes	b;
	PackedKey	k;				/* where it packs */
	unsigned char raw[PACKED_MAX];	/* and its parts' bytes, as a fixed key is kept */
	uint64		hash;
} KeyProbe;

static inline uint64
key_bytes_hash(const KeyBytes *b)
{
	return hash_bytes_extended(b->bytes, b->len, held_seed ^ (uint64) (unsigned char) b->kind);
}

static void
key_probe(const char *text, KeyProbe *p)
{
	size_t		len = strlen(text);

	if (pack_key_text(text, len, &p->k))
	{
		p->b.kind = KEY_PACKED;
		p->b.len = p->k.len;
		p->b.bytes = p->k.bytes;
		packed_raw(&p->k, p->raw);
	}
	else
	{
		p->b.kind = KEY_TEXT;
		p->b.len = (int) len;
		p->b.bytes = (const unsigned char *) text;
	}
	p->hash = key_bytes_hash(&p->b);
}

static inline bool
keys_held(const DeltaKeys *ks, int slot)
{
	return slot < ks->room && (ks->used[slot >> 3] & (1 << (slot & 7))) != 0;
}

/* A held key's bytes; `buf`, of PACKED_MAX, holds a fixed key's packed again. */
static void
keys_bytes(const DeltaKeys *ks, int slot, unsigned char *buf, KeyBytes *b)
{
	Assert(keys_held(ks, slot));
	if (ks->form == KEYS_FIXED)
	{
		const unsigned char *raw = ks->fixed + (Size) slot * ks->width;
		int			len = 0;
		int			i;

		for (i = 0; i < ks->nparts; i++)
		{
			buf[len++] = ks->shape[i];
			memcpy(buf + len, raw, ks->shape[i]);
			len += ks->shape[i];
			raw += ks->shape[i];
		}
		b->kind = KEY_PACKED;
		b->len = len;
		b->bytes = buf;
	}
	else
	{
		const unsigned char *e = ks->pool + ks->at[slot];
		uint32		n;

		memcpy(&n, e, sizeof(uint32));
		b->kind = (char) e[sizeof(uint32)];
		b->len = (int) n;
		b->bytes = e + POOL_HEADER;
	}
}

static uint64
keys_slot_hash(const DeltaKeys *ks, int slot)
{
	unsigned char buf[PACKED_MAX];
	KeyBytes	b;

	keys_bytes(ks, slot, buf, &b);
	return key_bytes_hash(&b);
}

static bool
keys_match(const DeltaKeys *ks, int slot, const KeyProbe *p)
{
	KeyBytes	b;

	if (ks->form == KEYS_FIXED)
		return p->b.kind == KEY_PACKED && p->k.nparts == ks->nparts && memcmp(p->k.shape, ks->shape, ks->nparts) == 0 &&
			memcmp(p->raw, ks->fixed + (Size) slot * ks->width, ks->width) == 0;
	keys_bytes(ks, slot, NULL, &b);
	return b.kind == p->b.kind && b.len == p->b.len && memcmp(b.bytes, p->b.bytes, b.len) == 0;
}

/* A key's text, as the observer writes it, appended to `out`. */
static void
keys_text(const DeltaKeys *ks, int slot, StringInfo out)
{
	unsigned char buf[PACKED_MAX];
	KeyBytes	b;

	keys_bytes(ks, slot, buf, &b);
	if (b.kind == KEY_PACKED)
		packed_append_text(out, b.bytes, b.len);
	else
		appendBinaryStringInfo(out, (const char *) b.bytes, b.len);
}

/* The pool again without the keys let go, with room for `need` more bytes, made before anything changes. */
static void
keys_compact(DeltaKeys *ks, uint32 need)
{
	uint32		live = ks->poollen - ks->garbage;
	uint32		room = pool_room(Max((uint64) live * 2, 64), (uint64) live + need);
	unsigned char *pool = MemoryContextAllocHuge(GetMemoryChunkContext(ks), room);
	uint32		len = 0;
	int			slot;

	for (slot = 0; slot < ks->room; slot++)
		if (keys_held(ks, slot))
		{
			uint32		n;

			memcpy(&n, ks->pool + ks->at[slot], sizeof(uint32));
			memcpy(pool + len, ks->pool + ks->at[slot], POOL_HEADER + n);
			ks->at[slot] = len;
			len += POOL_HEADER + n;
		}
	Assert(len == live);
	pfree(ks->pool);
	ks->pool = pool;
	ks->poollen = len;
	ks->poolroom = room;
	ks->garbage = 0;
}

/* A key added to the pool: its offset. */
static uint32
keys_pool_add(DeltaKeys *ks, const KeyBytes *b)
{
	uint32		need = POOL_HEADER + b->len;
	uint32		at;
	uint32		n = b->len;

	if ((uint64) ks->poollen + need > ks->poolroom)
	{
		if (ks->garbage > ks->poollen / 2)
			keys_compact(ks, need);
		if ((uint64) ks->poollen + need > ks->poolroom)
		{
			uint32		room = pool_room((uint64) ks->poolroom * 2, (uint64) ks->poollen + need);

			ks->pool = repalloc_huge(ks->pool, room);
			ks->poolroom = room;
		}
	}
	at = ks->poollen;
	memcpy(ks->pool + at, &n, sizeof(uint32));
	ks->pool[at + sizeof(uint32)] = (unsigned char) b->kind;
	memcpy(ks->pool + at + POOL_HEADER, b->bytes, b->len);
	ks->poollen += need;
	return at;
}

/* Fixed keys moved to the pool, for a key of another shape: the pool and its offsets made before anything changes. */
static void
keys_to_pool(DeltaKeys *ks)
{
	MemoryContext cxt = GetMemoryChunkContext(ks);
	uint64		each = POOL_HEADER + ks->nparts + ks->width;
	int			held = 0;
	uint32	   *at;
	unsigned char *pool;
	uint32		room;
	uint32		len = 0;
	int			slot;

	for (slot = 0; slot < ks->room; slot++)
		held += keys_held(ks, slot);
	room = pool_room(Max(each * held * 2, 64), each * held);
	at = MemoryContextAlloc(cxt, sizeof(uint32) * ks->room);
	pool = MemoryContextAllocHuge(cxt, room);
	for (slot = 0; slot < ks->room; slot++)
		if (keys_held(ks, slot))
		{
			unsigned char buf[PACKED_MAX];
			KeyBytes	b;
			uint32		n;

			keys_bytes(ks, slot, buf, &b);
			n = b.len;
			memcpy(pool + len, &n, sizeof(uint32));
			pool[len + sizeof(uint32)] = KEY_PACKED;
			memcpy(pool + len + POOL_HEADER, b.bytes, n);
			at[slot] = len;
			len += POOL_HEADER + n;
		}
	pfree(ks->fixed);
	ks->fixed = NULL;
	ks->at = at;
	ks->pool = pool;
	ks->poollen = len;
	ks->poolroom = room;
	ks->garbage = 0;
	ks->form = KEYS_POOL;
}

/* Room for `room` slots. Each array is grown before the count says so. */
static void
keys_room(DeltaKeys *ks, int room)
{
	int			had = (ks->room + 7) / 8;
	int			bytes = (room + 7) / 8;

	if (room <= ks->room)
		return;
	ks->used = repalloc(ks->used, bytes);
	memset(ks->used + had, 0, bytes - had);
	if (ks->form == KEYS_FIXED)
		ks->fixed = repalloc_huge(ks->fixed, Max((Size) room * ks->width, 1));
	else if (ks->form == KEYS_POOL)
		ks->at = repalloc(ks->at, sizeof(uint32) * room);
	ks->room = room;
}

/* A key put in a free slot; it holds the key only once everything it needs is allocated. */
static void
keys_put(DeltaKeys *ks, int slot, const char *text)
{
	MemoryContext cxt = GetMemoryChunkContext(ks);
	KeyProbe	p;

	Assert(slot < ks->room && !keys_held(ks, slot));
	key_probe(text, &p);
	if (ks->form == KEYS_UNSET)
	{
		if (p.b.kind == KEY_PACKED)
		{
			ks->fixed = MemoryContextAllocHuge(cxt, Max((Size) ks->room * p.k.rawlen, 1));
			ks->width = p.k.rawlen;
			ks->nparts = p.k.nparts;
			memcpy(ks->shape, p.k.shape, p.k.nparts);
			ks->form = KEYS_FIXED;
		}
		else
		{
			uint32	   *at = MemoryContextAlloc(cxt, sizeof(uint32) * ks->room);

			ks->pool = MemoryContextAlloc(cxt, 64);
			ks->at = at;
			ks->poolroom = 64;
			ks->form = KEYS_POOL;
		}
	}
	if (ks->form == KEYS_FIXED &&
		(p.b.kind != KEY_PACKED || p.k.nparts != ks->nparts || memcmp(p.k.shape, ks->shape, ks->nparts) != 0))
		keys_to_pool(ks);
	if (ks->form == KEYS_FIXED)
		memcpy(ks->fixed + (Size) slot * ks->width, p.raw, ks->width);
	else
		ks->at[slot] = keys_pool_add(ks, &p.b);
	ks->used[slot >> 3] |= 1 << (slot & 7);
}

static void
keys_let_go(DeltaKeys *ks, int slot)
{
	Assert(keys_held(ks, slot));
	if (ks->form == KEYS_POOL)
	{
		uint32		n;

		memcpy(&n, ks->pool + ks->at[slot], sizeof(uint32));
		ks->garbage += POOL_HEADER + n;
	}
	ks->used[slot >> 3] &= ~(1 << (slot & 7));
}

/* The keys of `n` rows from their texts, in the current memory, with room for `room` slots. */
static DeltaKeys *
keys_make(char **texts, int n, int room)
{
	DeltaKeys  *ks = palloc0(sizeof(DeltaKeys));
	int			i;

	draw_held_seed();
	ks->room = Max(room, 1);
	ks->used = palloc0((ks->room + 7) / 8);
	ks->form = KEYS_UNSET;
	for (i = 0; i < n; i++)
		keys_put(ks, i, texts[i]);
	return ks;
}

/* The keys of the slots `order` names, slot i the key of slot order[i], every array allocated before any is let go. */
static void
keys_in_order(DeltaKeys *ks, const int32 *order, int n, int room)
{
	MemoryContext cxt = GetMemoryChunkContext(ks);
	uint8	   *used;
	unsigned char *fixed = NULL;
	uint32	   *at = NULL;
	int			i;

	room = Max(room, 1);
	used = MemoryContextAllocZero(cxt, (room + 7) / 8);
	if (ks->form == KEYS_FIXED)
	{
		fixed = MemoryContextAllocHuge(cxt, Max((Size) room * ks->width, 1));
		for (i = 0; i < n; i++)
			memcpy(fixed + (Size) i * ks->width, ks->fixed + (Size) order[i] * ks->width, ks->width);
	}
	else if (ks->form == KEYS_POOL)
	{
		at = MemoryContextAlloc(cxt, sizeof(uint32) * room);
		for (i = 0; i < n; i++)
			at[i] = ks->at[order[i]];
	}
	for (i = 0; i < n; i++)
		used[i >> 3] |= 1 << (i & 7);
	pfree(ks->used);
	ks->used = used;
	if (ks->form == KEYS_FIXED)
	{
		pfree(ks->fixed);
		ks->fixed = fixed;
	}
	else if (ks->form == KEYS_POOL)
	{
		pfree(ks->at);
		ks->at = at;
	}
	ks->room = room;
}

/* Whether a row's key is in this slot. */
bool
kyber_delta_key_held(const DeltaKeys *keys, int slot)
{
	return keys_held(keys, slot);
}

/* A held row's key as its text, appended to `out`. */
void
kyber_delta_key_text(const DeltaKeys *keys, int slot, StringInfo out)
{
	keys_text(keys, slot, out);
}

/* A held row's key hashed as the core ring's index hashes its text (key_hash64), `buf` written over. */
uint64
kyber_delta_key_ring_hash(const DeltaKeys *keys, int slot, StringInfo buf)
{
	resetStringInfo(buf);
	keys_text(keys, slot, buf);
	return hash_bytes_extended((const unsigned char *) buf->data, buf->len, 0);
}

/*
 * For each row of a run not yet placed, the first row of the `nb` held in slots 0..nb-1 that took none
 * (took < 0) and holds its key: that row takes it (took[j] = i, placed[i]). The run's keys are texts.
 */
void
kyber_delta_match_keys(const DeltaKeys *keys, int nb, int *took, char **after, int na, bool *placed)
{
	int			size = 16;
	uint64		mask;
	int		   *head;
	int		   *chain = palloc(sizeof(int) * Max(nb, 1));
	int			i,
				j;

	while (size < 2 * nb)
		size <<= 1;
	mask = size - 1;
	head = palloc(sizeof(int) * size);
	memset(head, -1, sizeof(int) * size);
	for (j = nb - 1; j >= 0; j--)
		if (took[j] < 0)
		{
			uint64		h = keys_slot_hash(keys, j);

			chain[j] = head[h & mask];
			head[h & mask] = j;
		}
	for (i = 0; i < na; i++)
	{
		KeyProbe	p;

		if (placed[i] || after[i] == NULL)
			continue;
		key_probe(after[i], &p);
		for (j = head[p.hash & mask]; j >= 0; j = chain[j])
			if (took[j] < 0 && keys_match(keys, j, &p))
			{
				took[j] = i;
				placed[i] = true;
				break;
			}
	}
	pfree(head);
	pfree(chain);
}

/* A seed copied into the current memory. */
void
kyber_delta_copy_seed(DeltaPlan *p, int nrows, char **keys, Datum *sort, bool *sortnull, char **sec_keys, DeltaKeys **keys_out, Datum **sort_out, bool **sortnull_out, char ***sec_keys_out)
{
	DeltaKeys  *k = keys_make(keys, nrows, Max(nrows, 1));
	/* Room for a row even with none: the capacity the caller counts. */
	Datum	   *s = palloc(sizeof(Datum) * (Max(nrows, 1) * p->nsort + 1));
	bool	   *n = palloc(sizeof(bool) * (Max(nrows, 1) * p->nsort + 1));
	char	  **sk = p->nsec > 0 ? palloc0(sizeof(char *) * (Max(nrows, 1) * p->nsec + 1)) : NULL;
	int			i,
				c;

	for (i = 0; i < nrows; i++)
	{
		for (c = 0; c < p->nsort; c++)
		{
			int			at = i * p->nsort + c;

			n[at] = sortnull[at];
			s[at] = sortnull[at] ? (Datum) 0 : sort_copy(p, p->sortcol[c], sort[at]);
		}
		if (sk != NULL && sec_keys != NULL)
		{
			for (c = 0; c < p->nsec; c++)
			{
				int			at = i * p->nsec + c;

				sk[at] = sec_keys[at] ? pstrdup(sec_keys[at]) : NULL;
			}
		}
	}
	*keys_out = k;
	*sort_out = s;
	*sortnull_out = n;
	if (sec_keys_out)
		*sec_keys_out = sk;
}

static bool sublink_change_known(const DeltaSecondary *sec, const KyberChange *c);

/* How many keys these changes name, old and new: what probing them would take. -1 when one cannot be made, which a probe could not make either. */
static int
count_keys_for(DeltaPlan *p, int sec_idx, List *changes, bool mapped, bool unheld, KyberGroups *groups)
{
	KyberKeySet seen;
	StringInfoData key;
	ListCell   *lc;
	int			n = 0;

	kyber_keyset_init(&seen);
	initStringInfo(&key);
	foreach(lc, changes)
	{
		KyberChange *c = lfirst(lc);
		HeapTuple	tuples[2] = {c->oldt, c->newt};
		int			t;

		/* A sublink's or a UNION arm's table: a row as it was, and as it is, each a set of values at most. */
		if (sec_idx >= 0 && (p->sec[sec_idx].sublink || p->sec[sec_idx].union_key))
		{
			/* Where the log does not say the row as it was, a map may: one set of values more. */
			if (!sublink_change_known(&p->sec[sec_idx], c))
			{
				if (!mapped)
				{
					n = -1;
					break;
				}
				n += 1 + (c->newt != NULL);
				continue;
			}
			n += (c->oldt != NULL) + (c->newt != NULL);
			continue;
		}
		for (t = 0; t < 2; t++)
		{
			if (tuples[t] == NULL)
				continue;
			/* An old row that says its identity alone, of a statement whose key is its group: one more key, whichever it turns out to be. */
			if (t == 0 && sec_idx < 0 && p->grouped && !c->whole_old && !p->old_keyed)
			{
				n++;
				continue;
			}
			if (!kyber_delta_tuple_key(p, sec_idx, tuples[t], &key))
			{
				n = -1;
				break;
			}
			if (kyber_keyset_has(&seen, key.data))
				continue;
			(void) kyber_keyset_add(&seen, pstrdup(key.data));
			if (!unheld || kyber_groups_reads(groups, key.data))
				n++;
		}
		if (n < 0)
			break;
	}
	pfree(seen.slots);
	pfree(key.data);
	return n;
}

int
kyber_delta_count_keys(DeltaPlan *p, List *changes)
{
	return count_keys_for(p, -1, changes, false, false, NULL);
}

/* The groups these changes name that a fold must read: those whose states are not held, unless every group that has a row is held and such a group has none. The others are moved by the changes alone. */
int
kyber_delta_count_keys_unheld(DeltaPlan *p, List *changes, KyberGroups *groups)
{
	return count_keys_for(p, -1, changes, false, true, groups);
}

int
kyber_delta_sec_count_keys(DeltaPlan *p, int sec_idx, List *changes, bool mapped)
{
	return count_keys_for(p, sec_idx, changes, mapped, false, NULL);
}

/* ---------------------------------------------------------------------------------------------
 * The rows held, by slot (held.h)
 */

/*
 * What finds a held row in time that does not grow with the result: the result's order over the rows'
 * slots, with the slots no row is in, a chain of slots by each row's key and one by each joined table's
 * key. Built from the rows the first time a change is merged after a run, kept by every merge applied,
 * and let go when the rows are put back in order (kyber_delta_flatten).
 */
typedef struct DeltaIndex
{
	HeldOrder	order;
	HeldChain	bykey;
	int			nsort;
	int			nsec;
	HeldChain  *bysec;			/* one per joined table, nsec of them */
} DeltaIndex;

typedef struct HeldOf
{
	const DeltaRows *rows;
	int			sec;			/* -1 for the rows' own keys */
	int			nsec;
} HeldOf;

static uint64
held_slot_hash(void *arg, int32 slot)
{
	HeldOf	   *of = arg;

	return of->sec < 0 ? keys_slot_hash(of->rows->keys, slot) : held_hash(of->rows->sec_keys[slot * of->nsec + of->sec]);
}

/* Makes the rows' index, in `cxt`, with room for `capacity` slots: once a change is merged, the rows keep their slots while they are held. Published once whole, so an error, which a probe catches and carries on from, leaves the rows in order as they were. */
void
kyber_delta_index(DeltaPlan *p, DeltaRows *rows, MemoryContext cxt, int capacity)
{
	MemoryContext old;
	DeltaIndex *ix;
	int32	   *slots;
	int			i,
				s;

	if (rows->index != NULL)
		return;
	Assert(rows->nslots == rows->nrows && capacity >= rows->nrows);
	draw_held_seed();
	old = MemoryContextSwitchTo(cxt);
	ix = palloc0(sizeof(DeltaIndex));
	ix->nsort = p->nsort;
	ix->nsec = rows->sec_keys != NULL ? p->nsec : 0;
	slots = palloc(sizeof(int32) * Max(rows->nrows, 1));
	for (i = 0; i < rows->nrows; i++)
		slots[i] = i;
	held_order_build(&ix->order, cxt, slots, rows->nrows, Max(capacity, 1));
	pfree(slots);
	held_chain_init(&ix->bykey, cxt, rows->nrows, Max(capacity, 1));
	for (i = 0; i < rows->nrows; i++)
		held_chain_add(&ix->bykey, i, keys_slot_hash(rows->keys, i));
	if (ix->nsec > 0)
		ix->bysec = palloc0(sizeof(HeldChain) * ix->nsec);
	for (s = 0; s < ix->nsec; s++)
	{
		held_chain_init(&ix->bysec[s], cxt, rows->nrows, Max(capacity, 1));
		for (i = 0; i < rows->nrows; i++)
			if (rows->sec_keys[i * ix->nsec + s] != NULL)
				held_chain_add(&ix->bysec[s], i, held_hash(rows->sec_keys[i * ix->nsec + s]));
	}
	MemoryContextSwitchTo(old);
	rows->index = ix;
}

static void
held_chain_free(HeldChain *c)
{
	pfree(c->head);
	pfree(c->next);
}

static void
delta_index_free(DeltaIndex *ix)
{
	int			i;

	for (i = 0; i < ix->order.nids; i++)
		if (ix->order.block[i] != NULL)
			pfree(ix->order.block[i]);
	pfree(ix->order.block);
	pfree(ix->order.order);
	pfree(ix->order.place);
	pfree(ix->order.spare);
	pfree(ix->order.tree);
	pfree(ix->order.of);
	held_chain_free(&ix->bykey);
	for (i = 0; i < ix->nsec; i++)
		held_chain_free(&ix->bysec[i]);
	if (ix->bysec != NULL)
		pfree(ix->bysec);
	pfree(ix);
}

/* An array of `n` elements of `width`, each slot's in the order `order` names, in the memory `from` is in. */
static void *
in_order(const void *from, Size width, const int32 *order, int n, int stride, int capacity)
{
	char	   *to = MemoryContextAlloc(GetMemoryChunkContext((void *) from), width * (Max(capacity, 1) * stride + 1));
	int			i;

	for (i = 0; i < n; i++)
		memcpy(to + width * i * stride, (const char *) from + width * order[i] * stride, width * stride);
	return to;
}

/*
 * The rows put back in the result's order, slot i its row i, and their index let go: what reads them
 * by place, a run's diff and a check, reads them so. Every array is allocated before any is let go.
 */
void
kyber_delta_flatten(DeltaRows *rows, int capacity)
{
	DeltaIndex *ix = rows->index;
	int32	   *order;
	int			n = rows->nrows;
	KyberRowHash *keyed;
	uint64	   *hashes;
	Datum	   *sort = NULL;
	bool	   *sortnull = NULL;
	char	  **sec_keys = NULL;

	if (ix == NULL)
		return;
	order = palloc(sizeof(int32) * Max(n, 1));
	held_slots(&ix->order, order);
	keyed = in_order(rows->keyed, sizeof(KyberRowHash), order, n, 1, capacity);
	hashes = in_order(rows->hashes, sizeof(uint64), order, n, 1, capacity);
	sort = in_order(rows->sort, sizeof(Datum), order, n, ix->nsort, capacity);
	sortnull = in_order(rows->sortnull, sizeof(bool), order, n, ix->nsort, capacity);
	if (ix->nsec > 0)
		sec_keys = in_order(rows->sec_keys, sizeof(char *), order, n, ix->nsec, capacity);
	/* The keys' arrays are made, and the old let go, before the rest are. */
	keys_in_order(rows->keys, order, n, capacity);
	/* Nothing allocates from here. */
	pfree(rows->keyed);
	pfree(rows->hashes);
	pfree(rows->sort);
	pfree(rows->sortnull);
	rows->keyed = keyed;
	rows->hashes = hashes;
	rows->sort = sort;
	rows->sortnull = sortnull;
	if (ix->nsec > 0)
	{
		pfree(rows->sec_keys);
		rows->sec_keys = sec_keys;
	}
	rows->nslots = n;
	rows->index = NULL;
	delta_index_free(ix);
	pfree(order);
}

/* Each row's keyed hash in the result's order, into `out`, which has room for the rows. */
void
kyber_delta_keyed_in_order(const DeltaRows *rows, KyberRowHash *out)
{
	int32	   *order;
	int			i;

	if (rows->index == NULL)
	{
		memcpy(out, rows->keyed, sizeof(KyberRowHash) * rows->nrows);
		return;
	}
	order = palloc(sizeof(int32) * Max(rows->nrows, 1));
	held_slots(&rows->index->order, order);
	for (i = 0; i < rows->nrows; i++)
		out[i] = rows->keyed[order[i]];
	pfree(order);
}

/* Whether a row is held under this key. */
bool
kyber_delta_holds(const DeltaRows *rows, const char *key)
{
	const HeldChain *c = &rows->index->bykey;
	KeyProbe	p;
	int32		s;

	key_probe(key, &p);
	for (s = held_chain_first(c, p.hash); s >= 0; s = held_chain_next(c, s))
		if (keys_match(rows->keys, s, &p))
			return true;
	return false;
}

/* The slots of the rows held whose joined row of this secondary has this key, into `*slots`, in the current memory; how many. */
int
kyber_delta_sec_held(const DeltaRows *rows, int sec_idx, const char *key, int **slots)
{
	const DeltaIndex *ix = rows->index;
	const HeldChain *c = &ix->bysec[sec_idx];
	int			room = 4;
	int			n = 0;
	int32		s;

	*slots = palloc(sizeof(int) * room);
	for (s = held_chain_first(c, held_hash(key)); s >= 0; s = held_chain_next(c, s))
		if (strcmp(rows->sec_keys[s * ix->nsec + sec_idx], key) == 0)
		{
			if (n == room)
			{
				room *= 2;
				*slots = repalloc(*slots, sizeof(int) * room);
			}
			(*slots)[n++] = s;
		}
	return n;
}

#ifdef KYBER_PROBATION
/* What a merge would leave, each row's keyed and digest hash in order, without touching the rows held: what probation holds a run's result against. `from` says where each came from, a held row's slot or, below zero, -1 - an added row's, so that a difference can name its key. */
void
kyber_delta_merged(const DeltaMerge *m, const DeltaRows *held, KyberRowHash *keyed, uint64 *hashes, int *from)
{
	int32	   *order = NULL;
	int			i = 0;
	int			r = 0;
	int			a = 0;
	int			to;

	if (held->index != NULL)
	{
		order = palloc(sizeof(int32) * Max(held->nrows, 1));
		held_slots(&held->index->order, order);
	}
	for (to = 0; to < m->nrows; to++)
	{
		int			slot;

		if (a < m->nadd && m->add[a].at == to)
		{
			keyed[to] = m->add[a].keyed;
			hashes[to] = m->add[a].hash;
			from[to] = -1 - a;
			a++;
			continue;
		}
		while (r < m->nremove && m->remove[r] == i)
		{
			r++;
			i++;
		}
		Assert(i < held->nrows);
		slot = order ? order[i] : i;
		keyed[to] = held->keyed[slot];
		hashes[to] = held->hashes[slot];
		from[to] = slot;
		i++;
	}
	if (order)
		pfree(order);
}
#endif

/* A held row's values let go, its slot then free. */
static void
free_row(DeltaPlan *p, DeltaRows *w, int slot)
{
	int			stride = p->nsort;
	int			c;

	keys_let_go(w->keys, slot);
	for (c = 0; c < stride; c++)
		if (!w->sortnull[slot * stride + c] && !p->target_byval[p->sortcol[c]])
			pfree(DatumGetPointer(w->sort[slot * stride + c]));
	if (p->nsec > 0 && w->sec_keys != NULL)
		for (c = 0; c < p->nsec; c++)
			if (w->sec_keys[slot * p->nsec + c])
			{
				pfree(w->sec_keys[slot * p->nsec + c]);
				w->sec_keys[slot * p->nsec + c] = NULL;
			}
}

/*
 * A merge made so in the rows held, in the current memory, the result's own: each row that goes leaves
 * its slot, its key's chain and the result's order, and each row that comes takes a slot let go, or a
 * new one, and goes into the order at its place as merged, in order of those places. Nothing here
 * compares a value, and whatever a structure needs is allocated before it changes, so an allocation
 * that fails leaves each consistent.
 */
void
kyber_delta_apply(DeltaPlan *p, const DeltaMerge *m, DeltaRows *w, int *capacity)
{
	DeltaIndex *ix = w->index;
	int			stride = p->nsort;
	int			nsec = ix->nsec;
	HeldOf		of = {w, -1, nsec};
	int			need;
	Datum	   *sort;
	int			j,
				c;

	Assert(ix != NULL && ix->order.nrows == w->nrows);
#ifdef USE_ASSERT_CHECKING
	for (j = 0; j < m->nremove; j++)
		Assert(m->remove[j] >= 0 && m->remove[j] < w->nrows && (j == 0 || m->remove[j - 1] < m->remove[j]) && keys_held(w->keys, m->remove_slot[j]));
	for (j = 0; j < m->nadd; j++)
		Assert(m->add[j].at >= 0 && m->add[j].at < m->nrows && (j == 0 || m->add[j - 1].at < m->add[j].at));
#endif
	for (j = 0; j < m->nremove; j++)
	{
		int			s = m->remove_slot[j];

		held_remove(&ix->order, s);
		held_chain_remove(&ix->bykey, s, keys_slot_hash(w->keys, s));
		for (c = 0; c < nsec; c++)
			if (w->sec_keys[s * nsec + c])
				held_chain_remove(&ix->bysec[c], s, held_hash(w->sec_keys[s * nsec + c]));
		free_row(p, w, s);
		held_free_push(&ix->order, s);
	}
	w->nrows -= m->nremove;
	/* The rows that come take the slots let go first. */
	need = w->nslots + Max(0, m->nadd - ix->order.nfree);
	if (need > *capacity)
	{
		/* By half again, not twice: every array grows by a slot, so a result one row past its room would otherwise hold twice what it needs. */
		int			cap = Max(need, *capacity + *capacity / 2);

		w->keyed = repalloc(w->keyed, sizeof(KyberRowHash) * cap);
		w->hashes = repalloc(w->hashes, sizeof(uint64) * cap);
		keys_room(w->keys, cap);
		w->sort = repalloc(w->sort, sizeof(Datum) * (cap * stride + 1));
		w->sortnull = repalloc(w->sortnull, sizeof(bool) * (cap * stride + 1));
		if (nsec > 0)
			w->sec_keys = repalloc(w->sec_keys, sizeof(char *) * (cap * nsec + 1));
		held_order_slot_room(&ix->order, cap);
		held_chain_slot_room(&ix->bykey, cap);
		for (c = 0; c < nsec; c++)
			held_chain_slot_room(&ix->bysec[c], cap);
		*capacity = cap;
	}
	held_chain_reserve(&ix->bykey, ix->bykey.n + m->nadd, held_slot_hash, &of);
	for (c = 0; c < nsec; c++)
	{
		HeldOf		sof = {w, c, nsec};

		held_chain_reserve(&ix->bysec[c], ix->bysec[c].n + m->nadd, held_slot_hash, &sof);
	}
	sort = palloc(sizeof(Datum) * (stride + 1));
	for (j = 0; j < m->nadd; j++)
	{
		const DeltaAdd *a = &m->add[j];
		int			s = held_free_peek(&ix->order) >= 0 ? held_free_peek(&ix->order) : w->nslots;
		char	   *sec[KYBER_DELTA_MAX_SEC];

		for (c = 0; c < stride; c++)
			sort[c] = a->sortnull[c] ? (Datum) 0 : sort_copy(p, p->sortcol[c], a->sort[c]);
		for (c = 0; c < nsec; c++)
			sec[c] = (a->sec_keys && a->sec_keys[c]) ? pstrdup(a->sec_keys[c]) : NULL;
		/* Its key is the last of its values made: once it is in, the slot is taken. */
		keys_put(w->keys, s, a->key);
		w->keyed[s] = a->keyed;
		w->hashes[s] = a->hash;
		for (c = 0; c < stride; c++)
		{
			w->sortnull[s * stride + c] = a->sortnull[c];
			w->sort[s * stride + c] = sort[c];
		}
		for (c = 0; c < nsec; c++)
			w->sec_keys[s * nsec + c] = sec[c];
		if (held_free_peek(&ix->order) == s)
			held_free_pop(&ix->order);
		else
			w->nslots++;
		held_insert(&ix->order, a->at, s);
		held_chain_add(&ix->bykey, s, keys_slot_hash(w->keys, s));
		for (c = 0; c < nsec; c++)
			if (w->sec_keys[s * nsec + c])
				held_chain_add(&ix->bysec[c], s, held_hash(w->sec_keys[s * nsec + c]));
		w->nrows++;
	}
	pfree(sort);
	Assert(w->nrows == m->nrows && ix->order.nrows == w->nrows);
	w->xor = m->xor;
	w->first = m->first;
	w->last = m->last;
}

/* ---------------------------------------------------------------------------------------------
 * Applying changes
 */

DeltaEval *
kyber_delta_eval_begin(DeltaPlan *p, int nptypes, Oid *ptypes)
{
	DeltaEval  *ev = palloc0(sizeof(DeltaEval));
	int			i;

	ev->plan = p;
	ev->econtext = CreateStandaloneExprContext();
	ev->limit = p->limit ? ExecInitExpr(p->limit, NULL) : NULL;
	ev->ssup = palloc0(sizeof(SortSupportData) * p->nsort);
	for (i = 0; i < p->nsort; i++)
	{
		ev->ssup[i].ssup_cxt = CurrentMemoryContext;
		ev->ssup[i].ssup_collation = p->sortcoll[i];
		ev->ssup[i].ssup_nulls_first = p->nullsfirst[i];
		PrepareSortSupportFromOrderingOp(p->sortop[i], &ev->ssup[i]);
	}
	/* A LIMIT that is a parameter is read as the run reads it, by its type's input function. */
	if (p->limit && IsA(p->limit, Param))
	{
		ev->params = makeParamList(Max(nptypes, 1));
		ev->params->numParams = nptypes;
		ev->input = palloc0(sizeof(FmgrInfo) * Max(nptypes, 1));
		ev->ioparams = palloc0(sizeof(Oid) * Max(nptypes, 1));
		for (i = 0; i < nptypes; i++)
		{
			Oid			in;

			getTypeInputInfo(ptypes[i], &in, &ev->ioparams[i]);
			fmgr_info(in, &ev->input[i]);
			ev->params->params[i].ptype = ptypes[i];
			ev->params->params[i].pflags = PARAM_FLAG_CONST;
		}
		ev->param_cxt = AllocSetContextCreate(CurrentMemoryContext, "kyber delta params", ALLOCSET_SMALL_SIZES);
		ev->econtext->ecxt_param_list_info = ev->params;
	}
	ev->key = makeStringInfo();
	return ev;
}

void
kyber_delta_eval_end(DeltaEval *ev)
{
	FreeExprContext(ev->econtext, true);
}

static void
set_params(DeltaEval *ev, int nparams, char **params)
{
	MemoryContext old;
	int			i;

	if (ev->params == NULL)
		return;
	MemoryContextReset(ev->param_cxt);
	old = MemoryContextSwitchTo(ev->param_cxt);
	for (i = 0; i < ev->params->numParams && i < nparams; i++)
	{
		ParamExternData *prm = &ev->params->params[i];

		prm->isnull = params[i] == NULL;
		prm->value = params[i] ? InputFunctionCall(&ev->input[i], params[i], ev->ioparams[i], -1) : (Datum) 0;
	}
	MemoryContextSwitchTo(old);
}

/* This query's window: how many rows, or -1 for no limit; -2 for a LIMIT only a run can answer. */
static int64
window_size(DeltaEval *ev)
{
	bool		isnull;
	Datum		d;
	int64		k;

	if (ev->limit == NULL)
		return -1;
	ResetExprContext(ev->econtext);
	d = ExecEvalExprSwitchContext(ev->limit, ev->econtext, &isnull);
	if (isnull)
		return -1;
	k = DatumGetInt64(d);
	return k < 0 ? -2 : k;
}

/*
 * Whether a change to a sublink's table holds its row's columns as it was: a deletion's or an identity-changing update's old row does where they are the identity's or the identity is FULL, and an update that logged no old row kept its identity, so the columns where they are the identity's.
 */
static bool
sublink_change_known(const DeltaSecondary *sec, const KyberChange *c)
{
	if (c->oldt == NULL && c->newt == NULL)
		return false;
	/* The old row whole, by the identity of the relation that logged it: a partition's need not be its partitioned table's. */
	if (c->oldt != NULL)
		return sec->corr_in_identity || c->whole_old;
	return c->insert || sec->corr_in_identity;
}

/* A row an earlier change in the same list left as it says: its values on the equalities, or NULL for a row it deleted. */
typedef struct CorrMoved
{
	char	   *row;
	char	   *value;
} CorrMoved;

/*
 * The values a change to a sublink's table brings to its equalities, as the row was and as it is, each set once, in KyberProbed's values: the parameters of kyber_sec_probe_stmt. A null equals nothing, so a row with one reaches no driving row through the equalities, unless it came from an IN's comparison that tells false from null, where it reaches them all. The row as it was is in the change where the log holds its values; else the query's map of the table says them, by the row's identity, read as the changes before this one in the list leave them. -1 when only a run can say which driving rows the change reaches.
 */
static int
sublink_keys_for(DeltaEval *ev, int sec_idx, List *changes, KyberProbed **out)
{
	DeltaPlan  *p = ev->plan;
	DeltaSecondary *sec = &p->sec[sec_idx];
	KyberMembers *map = ev->corr != NULL ? ev->corr[sec_idx] : NULL;
	KyberProbed *keys = palloc0(sizeof(KyberProbed) * Max(list_length(changes) * 2, 1));
	List	   *moved = NIL;
	StringInfoData value;
	int			n = 0;
	ListCell   *lc;

	if (sec->union_key && !p->keysend_ready)
	{
		if (!IsTransactionState())
			return -1;
		ready_keysend(p);
	}
	initStringInfo(&value);
	foreach(lc, changes)
	{
		KyberChange *c = lfirst(lc);
		HeapTuple	tuples[2] = {c->oldt, c->newt};
		Datum		mapped[INDEX_MAX_KEYS];
		bool		mapped_null[INDEX_MAX_KEYS];
		bool		from_map = false;
		int			at[3];
		int			t;

		if (!sublink_change_known(sec, c))
		{
			HeapTuple	which = c->oldt != NULL ? c->oldt : c->newt;
			const char *was = NULL;
			bool		found = false;
			ListCell   *mc;

			if (map == NULL)
			{
				ev->corr_missed = true;
				return -1;
			}
			if (which == NULL || !kyber_delta_tuple_key(p, sec_idx, which, ev->key))
				return -1;
			foreach(mc, moved)
				if (strcmp(((CorrMoved *) lfirst(mc))->row, ev->key->data) == 0)
				{
					was = ((CorrMoved *) lfirst(mc))->value;
					found = true;
				}
			if (!found)
				was = kyber_members_group(map, ev->key->data);
			if (was == NULL)
			{
				ev->corr_missed = true;
				return -1;
			}
			if (!corr_decode(p, sec, was, mapped, mapped_null))
				return -1;
			from_map = true;
			tuples[0] = NULL;
		}
		/* What this change leaves the row as, for a later change in the list to read. */
		if (map != NULL)
		{
			HeapTuple	which = c->newt != NULL ? c->newt : c->oldt;
			CorrMoved  *m = palloc(sizeof(CorrMoved));

			if (which == NULL || !kyber_delta_tuple_key(p, sec_idx, which, ev->key))
				return -1;
			m->row = pstrdup(ev->key->data);
			m->value = NULL;
			if (c->newt != NULL)
			{
				if (!corr_value(p, sec, c->newt, &value))
					return -1;
				m->value = pstrdup(value.data);
			}
			moved = lappend(moved, m);
			/* An update that moved the row to another key leaves its old key with no row. */
			if (c->oldt != NULL && c->newt != NULL && kyber_delta_tuple_key(p, sec_idx, c->oldt, ev->key) && strcmp(ev->key->data, m->row) != 0)
			{
				CorrMoved  *gone = palloc(sizeof(CorrMoved));

				gone->row = pstrdup(ev->key->data);
				gone->value = NULL;
				moved = lappend(moved, gone);
			}
		}
		at[0] = at[1] = at[2] = -1;
		for (t = 0; t < 3; t++)
		{
			Datum		values[INDEX_MAX_KEYS];
			bool		reaches = true;
			uint32		nulls = 0;
			int			i,
						j;

			if (t < 2 && tuples[t] == NULL)
				continue;
			if (t == 2 && !from_map)
				continue;
			/* A UNION arm's row names the result's row its values are: the driving key, a NULL in it as a group's. */
			if (sec->union_key)
			{
				resetStringInfo(&value);
				for (i = 0; i < sec->ncorr; i++)
				{
					Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[i] - 1);
					bool		isnull;
					Datum		d = t == 2 ? mapped[i] : heap_getattr(tuples[t], sec->corratts[i], sec->desc, &isnull);

					if (t == 2)
						isnull = mapped_null[i];
					if (isnull)
					{
						appendStringInfoChar(&value, KEY_NULL);
						continue;
					}
					if (a->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(d)))
						return -1;
					append_key_value(&value, &p->keysend[i], d);
				}
				for (j = 0; j < n && strcmp(keys[j].key, value.data) != 0; j++)
					;
				if (j == n)
					keys[n++].key = pstrdup(value.data);
				continue;
			}
			for (i = 0; i < sec->ncorr && reaches; i++)
			{
				Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[i] - 1);
				bool		isnull;

				if (t == 2)
				{
					values[i] = mapped[i];
					isnull = mapped_null[i];
				}
				else
					values[i] = heap_getattr(tuples[t], sec->corratts[i], sec->desc, &isnull);
				if (isnull && sec->null_reaches_all)
					return -1;
				/* A joined table's row is handed over as it is, its nulls among it: what they reach is the statement's to say. */
				if (isnull && sec->image)
				{
					values[i] = (Datum) 0;
					nulls |= (uint32) 1 << i;
				}
				else if (isnull)
					reaches = false;
				else if (a->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(values[i])))
					return -1;
			}
			if (!reaches)
				continue;
			for (j = 0; j < n; j++)
			{
				if (keys[j].nulls != nulls)
					continue;
				for (i = 0; i < sec->ncorr; i++)
				{
					Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[i] - 1);

					if (!(nulls & ((uint32) 1 << i)) && !datumIsEqual(values[i], keys[j].values[i], a->attbyval, a->attlen))
						break;
				}
				if (i == sec->ncorr)
					break;
			}
			at[t] = j;
			if (j < n)
				continue;
			keys[n].key = pstrdup("");
			memcpy(keys[n].values, values, sizeof(Datum) * sec->ncorr);
			keys[n].nulls = nulls;
			n++;
		}
		/* A row that is gone, or whose values here are others now, was in join rows it is in no more. */
		if (sec->image && (c->newt == NULL || (at[1] >= 0 && (at[0] >= 0 ? at[0] : at[2]) >= 0 && (at[0] >= 0 ? at[0] : at[2]) != at[1])))
			ev->image_moved = true;
	}
	*out = keys;
	return n;
}

/* Whether each of these changes to a table says its row whole, by what the log holds of it (kyber_image_sets): what the breaker weighs a turn of moves by. A value left in TOAST is the turn's to find. */
bool
kyber_image_whole(DeltaPlan *p, int table, List *changes)
{
	DeltaSecondary *sec = table < 0 ? &p->dimg : &p->sec[table];
	ListCell   *lc;

	if (!sec->whole || sec->nread > INDEX_MAX_KEYS)
		return false;
	foreach(lc, changes)
	{
		KyberChange *c = lfirst(lc);

		if (c->oldt == NULL ? !(c->insert && c->newt != NULL) && !sec->read_in_identity : !(c->whole_old || sec->read_in_identity))
			return false;
	}
	return true;
}

/*
 * The rows a turn's changes to one table take away and add, each row whole in the columns the statement reads (the parameters of kyber_image_stmt), each distinct row once, in the current memory. `net` is how many more changes have it as their new row than as their old one: a row a change leaves as it found it, in every column the statement reads, nets to nothing, and is no change to the statement. -1 where a change does not say its row whole, as it was and as it is: an update or a deletion whose old row the log does not hold (unless every column read is the replica identity's), or a value left in TOAST. `table` is a joined table's place, or -1 for the driving table.
 */
int
kyber_image_sets(DeltaEval *ev, int table, List *changes, KyberProbed **out)
{
	DeltaPlan  *p = ev->plan;
	DeltaSecondary *sec = table < 0 ? &p->dimg : &p->sec[table];
	KyberProbed *sets;
	uint32	   *hashes;
	int		   *buckets;
	int			nbuckets = 16;
	int			n = 0;
	ListCell   *lc;

	if (!sec->whole || sec->nread > INDEX_MAX_KEYS)
		return -1;
	while (nbuckets < 4 * list_length(changes))
		nbuckets *= 2;
	sets = palloc0(sizeof(KyberProbed) * Max(list_length(changes) * 2, 1));
	hashes = palloc(sizeof(uint32) * Max(list_length(changes) * 2, 1));
	buckets = palloc0(sizeof(int) * nbuckets);
	foreach(lc, changes)
	{
		KyberChange *c = lfirst(lc);
		HeapTuple	tuples[2] = {c->oldt, c->newt};
		bool		old_whole = c->oldt != NULL && (c->whole_old || sec->read_in_identity);
		int			t;

		if (c->oldt == NULL && c->newt == NULL)
			return -1;
		if (c->oldt == NULL && !c->insert)
		{
			/* An update that logged no old row kept its identity: where that is every column read, the row is to the statement as it was. */
			if (sec->read_in_identity)
				continue;
			return -1;
		}
		if (c->oldt != NULL && !old_whole)
			return -1;
		for (t = 0; t < 2; t++)
		{
			Datum		values[INDEX_MAX_KEYS];
			uint32		nulls = 0;
			uint32		h = 0;
			int			slot;
			int			i;

			if (tuples[t] == NULL)
				continue;
			for (i = 0; i < sec->nread; i++)
			{
				Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[i] - 1);
				bool		isnull;

				values[i] = heap_getattr(tuples[t], sec->corratts[i], sec->desc, &isnull);
				/* A new row's value that did not change and lives in TOAST is a pointer there: the old row's, where the log holds it whole. */
				if (!isnull && a->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(values[i])) && t == 1 && c->oldt != NULL && c->whole_old)
					values[i] = heap_getattr(c->oldt, sec->corratts[i], sec->desc, &isnull);
				if (isnull)
				{
					values[i] = (Datum) 0;
					nulls |= (uint32) 1 << i;
					continue;
				}
				if (a->attlen == -1 && VARATT_IS_EXTERNAL(DatumGetPointer(values[i])))
					return -1;
				h = hash_combine(h, datum_image_hash(values[i], a->attbyval, a->attlen));
			}
			h = hash_combine(h, nulls);
			for (slot = h & (nbuckets - 1); buckets[slot] != 0; slot = (slot + 1) & (nbuckets - 1))
			{
				KyberProbed *held = &sets[buckets[slot] - 1];

				if (hashes[buckets[slot] - 1] != h || held->nulls != nulls)
					continue;
				for (i = 0; i < sec->nread; i++)
				{
					Form_pg_attribute a = TupleDescAttr(sec->desc, sec->corratts[i] - 1);

					if (!(nulls & ((uint32) 1 << i)) && !datumIsEqual(values[i], held->values[i], a->attbyval, a->attlen))
						break;
				}
				if (i == sec->nread)
					break;
			}
			if (buckets[slot] == 0)
			{
				sets[n].key = "";
				memcpy(sets[n].values, values, sizeof(Datum) * sec->nread);
				sets[n].nulls = nulls;
				hashes[n] = h;
				buckets[slot] = ++n;
			}
			sets[buckets[slot] - 1].net += t == 1 ? 1 : -1;
		}
	}
	pfree(hashes);
	pfree(buckets);
	*out = sets;
	return n;
}

/*
 * Each key the changes name, once, with its values from the change, in the current memory: the old row's key and the new row's. -1 when a change does not hold one, and only a run can say what changed.
 */
static int
probe_keys_for(DeltaEval *ev, int sec_idx, List *changes, KyberProbed **out)
{
	DeltaPlan  *p = ev->plan;
	TupleDesc	desc = sec_idx < 0 ? p->desc : p->sec[sec_idx].desc;
	int			nkeys = sec_idx < 0 ? p->nkeys : p->sec[sec_idx].nkeys;
	const AttrNumber *keyatts = sec_idx < 0 ? p->keyatts : p->sec[sec_idx].keyatts;
	KyberProbed *keys;
	KyberKeySet seen;
	int			n = 0;
	ListCell   *lc;

	if (sec_idx >= 0 && (p->sec[sec_idx].sublink || p->sec[sec_idx].union_key))
		return sublink_keys_for(ev, sec_idx, changes, out);
	keys = palloc0(sizeof(KyberProbed) * Max(list_length(changes) * 2, 1));

	/* A group's key is not the replica identity's: the old row's is the change's own only where the log holds it, and else the members', where the query holds them. */
	if (sec_idx < 0 && p->grouped)
	{
		const KyberChangeKeys *ck = kyber_delta_change_keys(ev, changes);

		foreach(lc, changes)
		{
			KyberChange *c = lfirst(lc);
			int			at = foreach_current_index(lc);
			const char *both[2];
			int			t;

			if ((c->oldt == NULL && c->newt == NULL) || ck->old[at] == KYBER_OLD_UNKNOWN || (c->newt != NULL && ck->newkey[at] == NULL))
				return -1;
			both[0] = ck->oldkey[at];
			both[1] = ck->newkey[at];
			for (t = 0; t < 2; t++)
			{
				int			i;

				if (both[t] == NULL)
					continue;
				for (i = 0; i < n; i++)
					if (strcmp(keys[i].key, both[t]) == 0)
						break;
				if (i < n)
					continue;
				keys[n].key = pstrdup(both[t]);
				if (!kyber_delta_decode_key(p, both[t], keys[n].values))
					return -1;
				n++;
			}
		}
		*out = keys;
		return n;
	}
	kyber_keyset_init(&seen);
	foreach(lc, changes)
	{
		KyberChange *c = lfirst(lc);
		HeapTuple	tuples[2];
		int			t;

		tuples[0] = c->oldt;
		tuples[1] = c->newt;
		if (c->oldt == NULL && c->newt == NULL)
			return -1;
		for (t = 0; t < 2; t++)
		{
			char	   *key;
			int			i;

			if (tuples[t] == NULL)
				continue;
			if (!kyber_delta_tuple_key(p, sec_idx, tuples[t], ev->key))
				return -1;
			key = pstrdup(ev->key->data);
			if (kyber_keyset_add(&seen, key))
			{
				pfree(key);
				continue;
			}
			keys[n].key = key;
			for (i = 0; i < nkeys; i++)
			{
				bool		isnull;

				keys[n].values[i] = heap_getattr(tuples[t], keyatts[i], desc, &isnull);
				Assert(!isnull);
			}
			n++;
		}
	}
	*out = keys;
	return n;
}

int
kyber_probe_keys(DeltaEval *ev, List *changes, KyberProbed **out)
{
	return probe_keys_for(ev, -1, changes, out);
}

int
kyber_sec_probe_keys(DeltaEval *ev, int sec_idx, List *changes, KyberProbed **out)
{
	return probe_keys_for(ev, sec_idx, changes, out);
}

/* Whether a probe before this one returned a row under this key. */
static bool
returned_earlier(KyberProbed *keys, int k, const char *key)
{
	int			j;
	int			r;

	for (j = 0; j < k; j++)
		for (r = 0; r < keys[j].nrows; r++)
			if (strcmp(keys[j].keys[r], key) == 0)
				return true;
	return false;
}

/* The slots a merge lets go: a set, and a list in the order they were let go. */
typedef struct GoneSet
{
	int			mask;			/* the table's size, less one */
	int			n;
	int32	   *table;			/* slot + 1, 0 for none */
	int32	   *list;
} GoneSet;

static void
gone_init(GoneSet *g)
{
	g->mask = 15;
	g->n = 0;
	g->table = palloc0(sizeof(int32) * 16);
	g->list = palloc(sizeof(int32) * 8);
}

static bool
gone_has(const GoneSet *g, int32 slot)
{
	uint32		i = ((uint32) slot * 2654435761U) & g->mask;

	while (g->table[i] != 0)
	{
		if (g->table[i] == slot + 1)
			return true;
		i = (i + 1) & g->mask;
	}
	return false;
}

static void
gone_add(GoneSet *g, int32 slot)
{
	uint32		i;

	if (gone_has(g, slot))
		return;
	if ((g->n + 1) * 2 > g->mask + 1)
	{
		int			size = (g->mask + 1) * 2;
		int			j;

		pfree(g->table);
		g->table = palloc0(sizeof(int32) * size);
		g->list = repalloc(g->list, sizeof(int32) * (size / 2));
		g->mask = size - 1;
		for (j = 0; j < g->n; j++)
		{
			i = ((uint32) g->list[j] * 2654435761U) & g->mask;
			while (g->table[i] != 0)
				i = (i + 1) & g->mask;
			g->table[i] = g->list[j] + 1;
		}
	}
	i = ((uint32) slot * 2654435761U) & g->mask;
	while (g->table[i] != 0)
		i = (i + 1) & g->mask;
	g->table[i] = slot + 1;
	g->list[g->n++] = slot;
}

/* Each row held under this key, set to go. */
static void
mark_key(const DeltaRows *h, const char *key, GoneSet *gone)
{
	const HeldChain *c = &h->index->bykey;
	KeyProbe	p;
	int32		s;

	key_probe(key, &p);
	for (s = held_chain_first(c, p.hash); s >= 0; s = held_chain_next(c, s))
		if (keys_match(h->keys, s, &p))
			gone_add(gone, s);
}

/* A held row by its place and its slot. */
typedef struct PlacedSlot
{
	int32		place;
	int32		slot;
} PlacedSlot;

static int
placed_cmp(const void *a, const void *b)
{
	int32		x = ((const PlacedSlot *) a)->place;
	int32		y = ((const PlacedSlot *) b)->place;

	return (x > y) - (x < y);
}

/* The rows held under a key, in the result's order: their slots into `*slots` and their places into `*places`, in the current memory; how many. */
static int
held_under(const DeltaRows *h, const char *key, int **slots, int **places)
{
	const DeltaIndex *ix = h->index;
	int			room = 4;
	int			n = 0;
	PlacedSlot *found = palloc(sizeof(PlacedSlot) * room);
	KeyProbe	p;
	int32		s;
	int			i;

	key_probe(key, &p);
	for (s = held_chain_first(&ix->bykey, p.hash); s >= 0; s = held_chain_next(&ix->bykey, s))
		if (keys_match(h->keys, s, &p))
		{
			if (n == room)
			{
				room *= 2;
				found = repalloc(found, sizeof(PlacedSlot) * room);
			}
			found[n].slot = s;
			found[n].place = held_place(&ix->order, s);
			n++;
		}
	if (n > 1)
		qsort(found, n, sizeof(PlacedSlot), placed_cmp);
	*slots = palloc(sizeof(int) * Max(n, 1));
	*places = palloc(sizeof(int) * Max(n, 1));
	for (i = 0; i < n; i++)
	{
		(*slots)[i] = found[i].slot;
		(*places)[i] = found[i].place;
	}
	pfree(found);
	return n;
}

/* A row a probe returned, against a held row's slot, by the statement's own comparators. */
typedef struct PlaceArg
{
	DeltaEval  *ev;
	const DeltaRows *h;
	Datum	   *sort;
	bool	   *sortnull;
} PlaceArg;

static int
place_cmp(void *arg, int32 slot)
{
	PlaceArg   *pa = arg;
	int			stride = pa->ev->plan->nsort;
	int			cmp = 0;
	int			s;

	for (s = 0; s < stride && cmp == 0; s++)
		cmp = ApplySortComparator(pa->sort[s], pa->sortnull[s], pa->h->sort[slot * stride + s], pa->h->sortnull[slot * stride + s], &pa->ev->ssup[s]);
	return cmp;
}

/*
 * How much of a reserve (DeltaSpare) a turn's probes leave standing: how many of its first rows are still the rows just past the window once the probes' rows are merged, and in `*vacant` how many places the window is left short, both as kyber_probe_merge places each row. The reserve's rows are the ones a run read just past the window, kept by every turn since, so the only rows that can come before one of them are those a turn names:
 *
 * - a key held in the window whose row is gone, or comes back at or before the window's last row, leaves the reserve as it was, its place a vacancy or not;
 * - a row that comes back past the window's last row, held or not, comes before every reserve row it sorts before, so the reserve stops at the first of those, and at a reserve row's own key, whatever its row became;
 * - a row that comes into the window from outside it pushes the window's last row past it, a row the reserve does not hold, and so does a key with more than one row, or a row under another key than its own: no reserve is left.
 *
 * Every row from the window's last to the last reserve row left is the read set's (kyber_delta_reserve_stmt), so a turn names any row that comes among them.
 */
int
kyber_delta_reserve_left(DeltaEval *ev, const DeltaRows *h, int nkeys, const KyberProbed *keys, const DeltaSpare *reserve, int nreserve, int *vacant)
{
	DeltaPlan  *p = ev->plan;
	int32		last;
	int			left = nreserve;
	int			k;
	int			i;

	*vacant = 0;
	if (nreserve <= 0 || h->nrows == 0 || h->index == NULL || p->nsort != 2 || nkeys > KYBER_RESERVE_MAX_KEYS)
		return 0;
	last = held_at(&h->index->order, h->nrows - 1);
	for (k = 0; k < nkeys && left > 0; k++)
	{
		const KyberProbed *pk = &keys[k];
		bool		held = kyber_delta_holds(h, pk->key);

		if (pk->nrows > 1 || (pk->nrows == 1 && strcmp(pk->keys[0], pk->key) != 0))
			return 0;
		if (pk->nrows == 1)
		{
			PlaceArg	pa = {ev, h, pk->sort, pk->sortnull};

			if (place_cmp(&pa, last) <= 0)
			{
				if (!held)
					return 0;
				continue;
			}
		}
		if (held)
			(*vacant)++;
		/* A held row that is gone comes before no reserve row. */
		if (held && pk->nrows == 0)
			continue;
		for (i = 0; i < left; i++)
		{
			int			cmp = 0;
			int			c;

			if (strcmp(reserve[i].key, pk->key) == 0)
				break;
			if (pk->nrows == 0)
				continue;
			for (c = 0; c < 2 && cmp == 0; c++)
				cmp = ApplySortComparator(pk->sort[c], pk->sortnull[c], reserve[i].sort[c], reserve[i].sortnull[c], &ev->ssup[c]);
			if (cmp <= 0)
				break;
		}
		left = i;
	}
	return left;
}

typedef struct AddOrder
{
	DeltaEval  *ev;
	bool		tie;
} AddOrder;

/* Rows that come, by the place among the rows held they go before, then by the statement's own order. */
static int
add_cmp(const void *a, const void *b, void *arg)
{
	const DeltaAdd *x = a;
	const DeltaAdd *y = b;
	AddOrder   *o = arg;
	int			cmp = 0;
	int			s;

	if (x->at != y->at)
		return x->at < y->at ? -1 : 1;
	for (s = 0; s < o->ev->plan->nsort && cmp == 0; s++)
		cmp = ApplySortComparator(x->sort[s], x->sortnull[s], y->sort[s], y->sortnull[s], &o->ev->ssup[s]);
	if (cmp == 0)
		o->tie = true;
	return cmp;
}

/* Whether two rows have the same joined rows' keys. */
static bool
same_sec(DeltaPlan *p, const DeltaRows *h, int i, const KyberProbed *pk, int r)
{
	int			s;

	if (p->nsec == 0 || h->sec_keys == NULL || pk->sec_keys == NULL)
		return true;
	for (s = 0; s < p->nsec; s++)
	{
		const char *a = h->sec_keys[i * p->nsec + s];
		const char *b = pk->sec_keys[r * p->nsec + s];

		if ((a == NULL) != (b == NULL) || (a != NULL && strcmp(a, b) != 0))
			return false;
	}
	return true;
}

/*
 * Whether a held row and a row a probe returned under its key are one: the same text and digest, the same joined rows' keys, and the same sort values under the statement's own operators, since values that print alike can sort apart (0.3 and 0.30000000000000004 at extra_float_digits 0, two overloads of one regproc name, a repeated hour under one zone abbreviation).
 */
static bool
same_row(DeltaEval *ev, const DeltaRows *h, int i, const KyberProbed *pk, int r)
{
	DeltaPlan  *p = ev->plan;
	int			stride = p->nsort;
	int			s;

	if (h->keyed[i].a != pk->keyed[r].a || h->keyed[i].b != pk->keyed[r].b || h->hashes[i] != pk->hashes[r] || !same_sec(p, h, i, pk, r))
		return false;
	for (s = 0; s < stride; s++)
		if (ApplySortComparator(pk->sort[r * stride + s], pk->sortnull[r * stride + s], h->sort[i * stride + s], h->sortnull[i * stride + s], &ev->ssup[s]) != 0)
			return false;
	return true;
}

/* A row by its hashes, for matching a probe's rows with the rows held under its key: `at` is its place in its own list. */
typedef struct RowRef
{
	uint64		a;
	uint64		b;
	uint64		h;
	int			at;
} RowRef;

static int
rowref_cmp(const void *x, const void *y)
{
	const RowRef *u = x;
	const RowRef *v = y;

	if (u->a != v->a)
		return u->a < v->a ? -1 : 1;
	if (u->b != v->b)
		return u->b < v->b ? -1 : 1;
	if (u->h != v->h)
		return u->h < v->h ? -1 : 1;
	return (u->at > v->at) - (u->at < v->at);
}

/*
 * The rows a probe returned under one key, matched as multisets with the rows held under it (`held`, their indexes in order): a returned row that is a held row stays where that row is, and writes nothing. It is set in `back`, and its held row's place in `held` set to -1. Each side is sorted by its hashes, so the matching costs a sort of each, whatever the rows a key gives.
 */
static void
keep_identical(DeltaEval *ev, const DeltaRows *h, const KyberProbed *pk, int *held, int nheld, bool *back)
{
	RowRef	   *x;
	RowRef	   *y;
	int			i = 0;
	int			j = 0;

	if (nheld == 0 || pk->nrows == 0)
		return;
	if (nheld == 1 && pk->nrows == 1)
	{
		if (same_row(ev, h, held[0], pk, 0))
		{
			back[0] = true;
			held[0] = -1;
		}
		return;
	}
	x = palloc(sizeof(RowRef) * nheld);
	y = palloc(sizeof(RowRef) * pk->nrows);
	for (i = 0; i < nheld; i++)
		x[i] = (RowRef) {h->keyed[held[i]].a, h->keyed[held[i]].b, h->hashes[held[i]], i};
	for (j = 0; j < pk->nrows; j++)
		y[j] = (RowRef) {pk->keyed[j].a, pk->keyed[j].b, pk->hashes[j], j};
	qsort(x, nheld, sizeof(RowRef), rowref_cmp);
	qsort(y, pk->nrows, sizeof(RowRef), rowref_cmp);
	i = j = 0;
	while (i < nheld && j < pk->nrows)
	{
		RowRef		u = x[i];
		RowRef		v = y[j];
		int			ie = i;
		int			je = j;
		int			ii,
					jj;

		u.at = v.at = 0;
		if (rowref_cmp(&u, &v) != 0)
		{
			if (rowref_cmp(&u, &v) < 0)
				i++;
			else
				j++;
			continue;
		}
		/* Rows of one text: those whose joined rows and sort values agree are one, as often as each side has them. */
		while (ie < nheld && x[ie].a == u.a && x[ie].b == u.b && x[ie].h == u.h)
			ie++;
		while (je < pk->nrows && y[je].a == u.a && y[je].b == u.b && y[je].h == u.h)
			je++;
		for (jj = j; jj < je; jj++)
			for (ii = i; ii < ie; ii++)
				if (held[x[ii].at] >= 0 && same_row(ev, h, held[x[ii].at], pk, y[jj].at))
				{
					back[y[jj].at] = true;
					held[x[ii].at] = -1;
					break;
				}
		i = ie;
		j = je;
	}
	pfree(x);
	pfree(y);
}

static void
fill_add(DeltaPlan *p, DeltaAdd *a, const KyberProbed *pk, int r)
{
	a->keyed = pk->keyed[r];
	a->hash = pk->hashes[r];
	a->key = pk->keys[r];
	a->row = pk->rows[r];
	a->sort = &pk->sort[r * p->nsort];
	a->sortnull = &pk->sortnull[r * p->nsort];
	a->sec_keys = (p->nsec > 0 && pk->sec_keys != NULL) ? &pk->sec_keys[r * p->nsec] : NULL;
}

/*
 * Where a probe's rows go under one key of a statement with no ORDER BY, once those that stay are known (keep_identical). Postgres promises such a statement no order, so its result is the multiset of its rows, and a place is what a row had: a row that came back otherwise takes the place of a held row of its key that did not, first one of the same joined rows, which is the row it was, then in the order both came; a held row left over goes; and a row left over goes last. A row that takes a place is set to go before the row it replaces, in `add`, and one that goes last after every row held, in `last`, as kyber_probe_merge's placing does. `held` are the rows' slots, -1 for one that stays, and `places` their places, in order.
 */
static void
bag_replace(DeltaPlan *p, const DeltaRows *h, const KyberProbed *pk, const int *held, const int *places, int nheld, const bool *back, GoneSet *gone, DeltaAdd *add, int *nadd, DeltaAdd *last, int *nlast)
{
	int		   *with = palloc(sizeof(int) * Max(pk->nrows, 1));	/* which of `held` each takes the place of */
	bool	   *taken = palloc0(sizeof(bool) * Max(nheld, 1));
	int			i,
				r;

	for (r = 0; r < pk->nrows; r++)
		with[r] = -1;
	if (p->nsec > 0)
		for (r = 0; r < pk->nrows; r++)
			for (i = 0; !back[r] && i < nheld; i++)
				if (held[i] >= 0 && !taken[i] && same_sec(p, h, held[i], pk, r))
				{
					with[r] = i;
					taken[i] = true;
					break;
				}
	i = 0;
	for (r = 0; r < pk->nrows; r++)
	{
		if (back[r] || with[r] >= 0)
			continue;
		while (i < nheld && (held[i] < 0 || taken[i]))
			i++;
		if (i < nheld)
		{
			with[r] = i;
			taken[i++] = true;
		}
	}
	for (r = 0; r < pk->nrows; r++)
	{
		DeltaAdd   *a;

		if (back[r])
			continue;
		if (with[r] >= 0)
		{
			a = &add[(*nadd)++];
			a->at = places[with[r]];
			gone_add(gone, held[with[r]]);
		}
		else
		{
			a = &last[(*nlast)++];
			a->at = h->nrows;
		}
		fill_add(p, a, pk, r);
	}
	for (i = 0; i < nheld; i++)
		if (held[i] >= 0 && !taken[i])
			gone_add(gone, held[i]);
	pfree(with);
	pfree(taken);
}

static int
add_at_cmp(const void *a, const void *b)
{
	int			x = ((const DeltaAdd *) a)->at;
	int			y = ((const DeltaAdd *) b)->at;

	return (x > y) - (x < y);
}

/*
 * What these keys' probes do to the result held, worked out without touching it, and the edits that say so, in order: every row held under a key probed for, or under the key of a row that came back, goes, and what came back goes where the statement's own comparators put it, or with no ORDER BY where bag_replace does; under each key probed for, a row that came back as it was stays where it is (keep_identical). Equal values under them mean a run alone says which comes first. Beyond a full window nothing is held but a reserve (`fill`, NULL for none): a row after where its last stood stays out, and when fewer rows than the window are left at or before that place, the rest are the reserve's first rows where the turn left them standing and probed them again, after `keys`, else only a run can find them. False when only a run can answer; nothing is then changed, and kyber_delta_apply makes the rest so when the query's turn writes it.
 */
bool
kyber_probe_merge(DeltaEval *ev, int nparams, char **params, int nkeys, KyberProbed *keys, const DeltaRows *h, const DeltaFill *fill, DeltaMerge *out, StringInfo edits, List **touched)
{
	DeltaPlan  *p = ev->plan;
	const HeldOrder *order = &h->index->order;
	int			stride = p->nsort;
	GoneSet		gone;
	PlacedSlot *went;
	DeltaAdd   *add;
	AddOrder	addorder = {ev, false};
	bool	  **back = NULL;
	int			nadd = 0;
	int			room = 0;
	int64		window;
	bool		full;
	bool		own = true;
	bool		first = true;
	int			total;
	int			ngone;
	int			i,
				k,
				r,
				g;

	Assert(h->index != NULL && order->nrows == h->nrows);
	memset(out, 0, sizeof(*out));
	set_params(ev, nparams, params);
	window = window_size(ev);
	if (window == -2)
		return false;
	full = window >= 0 && h->nrows >= window;
	gone_init(&gone);
	/* A row comes back under the bytes of its own key, which can differ from those probed for only where the index's collation calls them equal: then every row is placed anew. */
	for (k = 0; k < nkeys; k++)
		for (r = 0; r < keys[k].nrows; r++)
			if (strcmp(keys[k].keys[r], keys[k].key) != 0)
				own = false;
	for (k = 0; k < nkeys; k++)
	{
		*touched = lappend(*touched, keys[k].key);
		room += keys[k].nrows;
	}
	add = palloc(sizeof(DeltaAdd) * Max(room, 1));
	/* A multiset's place is the row's it replaces, which only a row under the key it was probed for has. */
	if (stride == 0 && !own)
		return false;
	if (own)
	{
		DeltaAdd   *last = stride == 0 ? palloc(sizeof(DeltaAdd) * Max(room, 1)) : NULL;
		int			nlast = 0;

		/* Each key finds its rows through its chain of the index, whatever the rows held. */
		back = palloc(sizeof(bool *) * Max(nkeys, 1));
		for (k = 0; k < nkeys; k++)
		{
			KyberProbed *pk = &keys[k];
			int		   *held;
			int		   *places;
			int			nheld = held_under(h, pk->key, &held, &places);

			/* The rows that came back as they were stay where they are, and no edit says so. */
			back[k] = palloc0(sizeof(bool) * Max(pk->nrows, 1));
			keep_identical(ev, h, pk, held, nheld, back[k]);
			if (stride == 0)
				bag_replace(p, h, pk, held, places, nheld, back[k], &gone, add, &nadd, last, &nlast);
			else
				for (i = 0; i < nheld; i++)
					if (held[i] >= 0)
						gone_add(&gone, held[i]);
			pfree(held);
			pfree(places);
		}
		if (stride == 0)
		{
			/* Each held row is replaced once at most, so no two rows that come take one place. */
			if (nadd > 1)
				qsort(add, nadd, sizeof(DeltaAdd), add_at_cmp);
			memcpy(&add[nadd], last, sizeof(DeltaAdd) * nlast);
			nadd += nlast;
			goto placed;
		}
	}
	else
		for (k = 0; k < nkeys; k++)
		{
			mark_key(h, keys[k].key, &gone);
			for (r = 0; r < keys[k].nrows; r++)
				if (strcmp(keys[k].keys[r], keys[k].key) != 0)
					mark_key(h, keys[k].keys[r], &gone);
		}
	for (k = 0; k < nkeys; k++)
	{
		KyberProbed *pk = &keys[k];

		if (window == 0)
			continue;
		for (r = 0; r < pk->nrows; r++)
		{
			PlaceArg	pa = {ev, h, &pk->sort[r * stride], &pk->sortnull[r * stride]};
			int32		with;
			int32		at;

			if (own && back[k][r])
				continue;
			/* The same row, come back for an earlier key: it is in once. */
			if (!own && returned_earlier(keys, k, pk->keys[r]))
				continue;
			if (full && place_cmp(&pa, held_at(order, h->nrows - 1)) > 0)
				continue;
			/* Where it goes among the rows held, which are in strictly increasing order: equal to one, it takes that row's place if the row goes, and is a tie if it stays. */
			at = held_lower(order, place_cmp, &pa, &with);
			if (with >= 0 && !gone_has(&gone, with))
				return false;
			add[nadd].at = at;
			fill_add(p, &add[nadd], pk, r);
			nadd++;
		}
	}
	/* Two rows that came back and no comparator tells apart: which comes first is the plan's. */
	if (nadd > 1)
		qsort_arg(add, nadd, sizeof(DeltaAdd), add_cmp, &addorder);
	if (addorder.tie)
		return false;
placed:
	/* The rows that go by their places, in order. */
	ngone = gone.n;
	went = palloc(sizeof(PlacedSlot) * Max(ngone, 1));
	for (g = 0; g < ngone; g++)
	{
		went[g].slot = gone.list[g];
		went[g].place = held_place(order, gone.list[g]);
	}
	if (ngone > 1)
		qsort(went, ngone, sizeof(PlacedSlot), placed_cmp);
	/* Each row that comes, at its place in the result as merged: the rows held before it that stay, and the rows that come before it. */
	g = 0;
	for (i = 0; i < nadd; i++)
	{
		while (g < ngone && went[g].place < add[i].at)
			g++;
		add[i].at = add[i].at - g + i;
	}
	total = h->nrows - ngone + nadd;
	/*
	 * A full window left short: the rows that come next are beyond what is held. They are the reserve's first rows where the turn left those just past the window (kyber_delta_reserve_left) and probed them again under their keys after its own, each as the run that read past the window found it; else only a run can find them.
	 */
	if (full && total < window)
	{
		int			need = (int) window - total;

		out->short_by = need;
		/*
		 * A run's diff moves a row whose columns all stayed as they were (edits_json), where a merge takes it out and puts it back. With the score not among the columns, a row that came back to another place can be such a row, and only a run says which edits it is.
		 */
		if (fill == NULL || stride != 2 || fill->usable < need || fill->nprobed < need ||
			(nadd > 0 && p->sortcol[0] >= p->visible_ncols))
			return false;
		add = repalloc(add, sizeof(DeltaAdd) * (nadd + need));
		for (i = 0; i < need; i++)
		{
			const KyberProbed *pk = &keys[nkeys + i];
			const DeltaSpare *spare = &fill->spare[i];
			int			c;

			if (pk->nrows != 1 || strcmp(pk->key, spare->key) != 0 || strcmp(pk->keys[0], spare->key) != 0)
				return false;
			for (c = 0; c < stride; c++)
				if (ApplySortComparator(pk->sort[c], pk->sortnull[c], spare->sort[c], spare->sortnull[c], &ev->ssup[c]) != 0)
					return false;
			fill_add(p, &add[nadd], pk, 0);
			add[nadd++].at = total++;
		}
		out->promoted = need;
	}
	/* What is left of the reserve after the rows the window took: none where rows were pushed past the window, which the reserve does not hold. */
	if (fill != NULL && full && own && total == window)
		out->reserve_left = fill->usable - out->promoted;
	/* Past the window, the last rows as merged stay out, held or come. */
	if (window >= 0 && total > window)
	{
		int			at = h->nrows - 1;
		int			f;

		went = repalloc(went, sizeof(PlacedSlot) * (ngone + (total - window)));

		for (f = total - 1; f >= window; f--)
		{
			int32		slot;

			if (nadd > 0 && add[nadd - 1].at == f)
			{
				*touched = lappend(*touched, add[nadd - 1].key);
				nadd--;
				continue;
			}
			while (gone_has(&gone, held_at(order, at)))
				at--;
			slot = held_at(order, at);
			gone_add(&gone, slot);
			went[ngone].slot = slot;
			went[ngone].place = at;
			ngone++;
			{
				StringInfoData text;

				initStringInfo(&text);
				keys_text(h->keys, slot, &text);
				*touched = lappend(*touched, text.data);
			}
		}
		total = window;
		qsort(went, ngone, sizeof(PlacedSlot), placed_cmp);
	}
	out->remove = palloc(sizeof(int) * Max(ngone, 1));
	out->remove_slot = palloc(sizeof(int) * Max(ngone, 1));
	out->xor = h->xor;
	for (g = 0; g < ngone; g++)
	{
		out->remove[g] = went[g].place;
		out->remove_slot[g] = went[g].slot;
		out->xor ^= h->hashes[went[g].slot];
	}
	out->nremove = ngone;
	out->add = add;
	out->nadd = nadd;
	out->nrows = total;
	for (i = 0; i < nadd; i++)
		out->xor ^= add[i].hash;
	/* The first and last rows as merged: one that comes there, else the first and last held rows that stay. */
	if (total == 0)
		out->first = out->last = 0;
	else
	{
		int			at;

		if (nadd > 0 && add[0].at == 0)
			out->first = add[0].hash;
		else
		{
			for (at = 0, g = 0; g < ngone && went[g].place == at; g++)
				at++;
			out->first = h->hashes[held_at(order, at)];
		}
		if (nadd > 0 && add[nadd - 1].at == total - 1)
			out->last = add[nadd - 1].hash;
		else
		{
			for (at = h->nrows - 1, g = ngone - 1; g >= 0 && went[g].place == at; g--)
				at--;
			out->last = h->hashes[held_at(order, at)];
		}
	}
	/* The edits, applied in order: the rows that go from the last, each place then still its own, and the rows that come from the first, each at its place as merged. */
	appendStringInfoChar(edits, '[');
	for (i = out->nremove - 1; i >= 0; i--)
	{
		appendStringInfoString(edits, first ? "[\"r\"," : ",[\"r\",");
		kyber_append_int(edits, out->remove[i]);
		appendStringInfoChar(edits, ']');
		first = false;
	}
	for (i = 0; i < nadd; i++)
	{
		appendStringInfoString(edits, first ? "[\"a\"," : ",[\"a\",");
		kyber_append_int(edits, add[i].at);
		appendStringInfoChar(edits, ',');
		appendStringInfoString(edits, add[i].row);
		appendStringInfoChar(edits, ']');
		first = false;
	}
	appendStringInfoChar(edits, ']');
	pfree(went);
	return true;
}
