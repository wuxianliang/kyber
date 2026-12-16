/*
 * Delivery: how results reach clients, in shared memory. Nothing here touches a table, so nothing
 * here writes WAL, leaves dead rows to vacuum, or needs a server that can write: a hot standby
 * delivers as a primary does.
 *
 * Each client's channel is a slot in a fixed table, found by its database, role and number, so a
 * role reaches only its own. A slot holds a lease (when its client last called) and a queue of
 * bodies, oldest first. The worker appends; kyber.next() copies out what follows `after` and frees
 * what the client acknowledged, at once, so memory follows what clients have not read yet.
 *
 * All of it lives in one dynamic shared memory area, the table included, made at the server's first
 * subscription. A server that preloads kyber and runs no live query reserves a few bytes at startup
 * and maps nothing, which is what lets a fleet of small instances preload it.
 *
 * Memory is bounded by kyber.delivery_memory, the most unread bodies may hold across the server. A
 * channel may hold a quarter of it. A channel past that loses its lease (evict_channel) as a silent
 * channel does: its bodies are freed, its subscriptions dropped, and its next kyber.next() says so,
 * and the client subscribes again. No other channel notices. A first result is the one body that
 * waits for room rather than evicting, since it is what a client that subscribes to a lot at once
 * receives while it is reading as fast as it can: dropping it would have it subscribe again forever.
 * A channel with nothing queued takes one body of any size that fits in the area, so a result larger
 * than a channel's budget still arrives; one larger than the area is refused with the reason.
 *
 * The server's table of channels and its bytes are shared by tenants that need not trust each other: a
 * role, in a database. There is no quota while there is room, so one tenant alone may use it all. When
 * either runs short, the tenant needing more takes from the one holding more than it would then hold
 * itself, or else from itself (choose_channel), so a noisy tenant loses its own channels, and at worst
 * another resubscribes once it holds more than its share.
 *
 * A slot's lease number changes each time its subscriptions are dropped. A subscription keeps the
 * number it joined under: under any other, it is gone, even though the client has since called
 * again or subscribed something new on the same channel.
 *
 * Locks: channels_lock guards which slot holds which channel (exclusive to change that, shared to
 * look one up), then each slot's own lock guards its lease and queue. A reader holds its slot's lock
 * shared while it copies, a bounded amount, so the worker waits on a client for no longer than that.
 * The area's memory is never allocated with a slot's lock held, since allocating may evict.
 */
#include "postgres.h"

#include "common/hashfn.h"
#include "funcapi.h"
#include "miscadmin.h"
#include "port/atomics.h"
#include "access/xlogdefs.h"
#include "storage/condition_variable.h"
#include "storage/lwlock.h"
#include "storage/shmem.h"
#include "utils/builtins.h"
#include "utils/dsa.h"
#include "utils/memutils.h"
#include "utils/timestamp.h"
#include "utils/tuplestore.h"

#include "kyber.h"

#define KYBER_MAX_CHANNELS 4096
#define CHANNEL_BUCKETS 8192

/* How long a channel holding bodies may go with its client acknowledging none before it counts as one that stopped reading (`seen` moves with each acknowledgement, and while nothing is queued). */
#define SILENT_SECONDS 5

/* The most one kyber.next() copies out beyond its first body: what the worker may wait on, and what a client holds per call. */
#define READ_BYTES (8 * 1024 * 1024)

typedef struct ChannelKey
{
	Oid			dboid;
	Oid			owner;			/* the role that called it: each role has its own */
	int64		channel;
} ChannelKey;

/* A body's text, in the area, once for every subscription it went to with the same delivery number: a whole result to many new subscribers costs one copy. */
typedef struct KyberText
{
	pg_atomic_uint32 refs;
	char		text[FLEXIBLE_ARRAY_MEMBER];
} KyberText;

#define TEXT_SIZE(len) (offsetof(KyberText, text) + (len))

/* A body waiting to be read, in the area. */
typedef struct KyberBody
{
	dsa_pointer next;
	dsa_pointer text;
	int64		seq;
	int64		sub;
	Size		len;
	bool		last;			/* closes one publication on this channel */
} KyberBody;

/* What a body counts for against its channel's budget: its text in full, shared or not, so that a stalled client's share does not depend on who else reads it. */
#define BODY_SIZE(len) (sizeof(KyberBody) + (len))

struct KyberChannel
{
	ChannelKey	key;			/* dboid is invalid on a free slot */
	int32		chain;			/* the next slot in its bucket, -1 for none */
	LWLock		lock;
	ConditionVariable cv;		/* bodies arrived, or the lease was lost */
	uint64		lease;
	bool		tell;			/* its subscriptions were dropped and its client does not know yet */
	uint64		told;			/* the lease it was last told of having lost; 0 for never */
	bool		waiting;		/* the worker holds a first result for room here: an acknowledgement wakes it */
	Size		held;			/* what the first result the worker last held for room here needs, until a first result is queued here */
	int64		published;		/* through this seq, every publication is complete */
	uint64		nudges;			/* counts the asks that its reader return, to read again as its client now wants (kyber_channel_nudge) */
	TimestampTz seen;
	dsa_pointer head;
	dsa_pointer tail;
	Size		bytes;
	uint64		floor_gen;		/* the worker's floors this one is of (kyber_channel_set_floor) */
	XLogRecPtr	floor;			/* how far its subscriptions the worker put off have gotten */
};

/* In the area. */
typedef struct ChannelTable
{
	LWLock		channels_lock;
	int32		buckets[CHANNEL_BUCKETS];	/* the first slot of each, -1 for none */
	KyberChannel channels[KYBER_MAX_CHANNELS];
} ChannelTable;

/* The one thing reserved at startup. */
typedef struct KyberDelivery
{
	LWLock		area_lock;
	int			tranche;
	bool		area_ready;
	dsa_handle	area_handle;
	dsa_pointer table;
	pg_atomic_uint64 next_lease;
	pg_atomic_uint64 bytes;		/* of the area's bodies and texts */
	pg_atomic_uint64 request_bytes; /* of requests the workers have not read yet */
	pg_atomic_uint64 evictions;
	pg_atomic_uint64 evictions_logged;	/* when a line last said so */
} KyberDelivery;

int			kyber_delivery_memory = 64;

static KyberDelivery *delivery = NULL;
static dsa_area *area = NULL;
static ChannelTable *table = NULL;

/* The channels this worker queued to since it last woke them. */
static KyberChannel *touched[KYBER_MAX_CHANNELS];
static bool queued[KYBER_MAX_CHANNELS];
static int	ntouched = 0;

Size
kyber_delivery_shmem_size(void)
{
	return MAXALIGN(sizeof(KyberDelivery));
}

/* Under AddinShmemInitLock. */
void
kyber_delivery_shmem_init(void)
{
	bool		found;
	void	   *memory;

	/* Its own statement: C leaves the order of a call's arguments open, so !found beside it could be read before ShmemInitStruct sets it. */
	memory = ShmemInitStruct("kyber delivery", sizeof(KyberDelivery), &found);
	kyber_delivery_bind(memory, !found);
}

/* The header, wherever it lives: reserved at startup, or in the segment of a server that does not preload kyber. */
void
kyber_delivery_bind(void *memory, bool init)
{
	delivery = memory;
	if (init)
	{
		memset(delivery, 0, sizeof(KyberDelivery));
#if PG_VERSION_NUM >= 190000
		delivery->tranche = LWLockNewTrancheId("kyber");
#else
		delivery->tranche = LWLockNewTrancheId();
#endif
		LWLockInitialize(&delivery->area_lock, delivery->tranche);
		pg_atomic_init_u64(&delivery->next_lease, 1);
		pg_atomic_init_u64(&delivery->bytes, 0);
		pg_atomic_init_u64(&delivery->request_bytes, 0);
		pg_atomic_init_u64(&delivery->evictions, 0);
		pg_atomic_init_u64(&delivery->evictions_logged, 0);
	}
#if PG_VERSION_NUM < 190000
	LWLockRegisterTranche(delivery->tranche, "kyber");
#endif
}

static Size
area_limit(void)
{
	return (Size) kyber_delivery_memory * 1024 * 1024;
}

static Size
channel_budget(void)
{
	return area_limit() / 4;
}

/* The table of channels, in a new area: every lock and condition variable in it works at any address. */
static void
make_area(void)
{
	int			i;

	area = dsa_create(delivery->tranche);
	dsa_pin(area);
	dsa_set_size_limit(area, area_limit() * 2);
	delivery->table = dsa_allocate_extended(area, sizeof(ChannelTable), DSA_ALLOC_ZERO);
	table = dsa_get_address(area, delivery->table);
	LWLockInitialize(&table->channels_lock, delivery->tranche);
	memset(table->buckets, -1, sizeof(table->buckets));
	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		LWLockInitialize(&table->channels[i].lock, delivery->tranche);
		ConditionVariableInit(&table->channels[i].cv);
		table->channels[i].head = InvalidDsaPointer;
		table->channels[i].tail = InvalidDsaPointer;
	}
	delivery->area_handle = dsa_get_handle(area);
	delivery->area_ready = true;
}

/* The area, made by the first process that needs it and kept for the server's life; each process maps it once. */
void
kyber_delivery_attach(void)
{
	MemoryContext old;

	if (area != NULL)
		return;
	old = MemoryContextSwitchTo(TopMemoryContext);
	LWLockAcquire(&delivery->area_lock, LW_EXCLUSIVE);
	if (delivery->area_ready)
	{
		area = dsa_attach(delivery->area_handle);
		table = dsa_get_address(area, delivery->table);
	}
	else
		make_area();
	dsa_pin_mapping(area);
	LWLockRelease(&delivery->area_lock);
	MemoryContextSwitchTo(old);
}

/* The largest result the worker tries to deliver: what the area holds, and less than one text value's limit. */
Size
kyber_delivery_limit(void)
{
	return Min(area_limit(), MaxAllocSize - 1024 * 1024);
}

void *
kyber_delivery_address(dsa_pointer p)
{
	return dsa_get_address(area, p);
}

/* kyber.delivery_memory, read again: the worker calls this after a reload. */
void
kyber_delivery_set_limit(void)
{
	kyber_delivery_attach();
	dsa_set_size_limit(area, area_limit() * 2);
}

/* One try of kyber_area_allocate's, after giving back the area's empty superblocks when `trim` says so. */
static dsa_pointer
map_piece(dsa_area *a, Size size, const char *what, bool trim)
{
	MemoryContext cxt = CurrentMemoryContext;
	uint32		interrupts = InterruptHoldoffCount;
	uint32		cancels = QueryCancelHoldoffCount;
	volatile dsa_pointer p = InvalidDsaPointer;

	PG_TRY();
	{
		if (trim)
			dsa_trim(a);
		p = dsa_allocate_extended(a, size, DSA_ALLOC_HUGE | DSA_ALLOC_NO_OOM);
	}
	PG_CATCH();
	{
		ErrorData  *e;

		MemoryContextSwitchTo(cxt);
		e = CopyErrorData();
		FlushErrorState();
		LWLockReleaseAll();
		/* The error zeroed both, and the worker holds cancels off but for its reruns: an allocation that fails goes on with them as they were. */
		InterruptHoldoffCount = interrupts;
		QueryCancelHoldoffCount = cancels;
		HOLD_INTERRUPTS();
		ereport(LOG, (errmsg("kyber: could not grow %s: %s", what, e->message)));
		RESUME_INTERRUPTS();
		FreeErrorData(e);
	}
	PG_END_TRY();
	return p;
}

/*
 * Memory from one of kyber's areas, or invalid; `what` names the area in the log. A shared memory
 * device that is full (Docker's /dev/shm is 64 MB unless told otherwise) raises an error, with the
 * area's lock held, and is the same answer. The caller holds no lock of its own.
 *
 * Postgres keeps a size class's last superblock mapped when its last piece is freed (dsa_free), for
 * the next piece of that size. Empty, it holds nothing any count of kyber's sees, so no eviction frees
 * it, yet it pins its segment, and a few of them can leave no run of pages long enough for a large
 * piece in an area that holds nothing. So a piece the area refuses is asked for once more after
 * dsa_trim gives those back: only then, since keeping them is what spares a size class making and
 * freeing a superblock with every piece.
 */
dsa_pointer
kyber_area_allocate(dsa_area *a, Size size, const char *what)
{
	dsa_pointer p = map_piece(a, size, what, false);

	if (!DsaPointerIsValid(p))
		p = map_piece(a, size, what, true);
	return p;
}

static dsa_pointer
try_map(Size size)
{
	return kyber_area_allocate(area, size, "its shared memory");
}

/*
 * Memory for a body, or invalid when what bodies hold already leaves no room for it. The area maps
 * twice that at most, since its segments grow by doubling and a large body needs one piece: the
 * difference is what lets a body up to the limit fit while small ones pin parts of old segments, and
 * holds the requests, which have limits of their own and so never take a body's room. Superblocks
 * that small bodies left empty pin them too, and are given back before the area says no
 * (kyber_area_allocate).
 */
static dsa_pointer
try_allocate(Size size)
{
	if (pg_atomic_read_u64(&delivery->bytes) + size > area_limit())
		return InvalidDsaPointer;
	return try_map(size);
}

/* Memory from the area that no body's budget counts, or invalid: a few kilobytes per database, kept for the server's life (worker.c's floors of subscriptions). */
dsa_pointer
kyber_delivery_allocate_fixed(Size size)
{
	kyber_delivery_attach();
	return try_map(size);
}

void
kyber_delivery_free_fixed(dsa_pointer p)
{
	kyber_delivery_attach();
	dsa_free(area, p);
}

static uint32
bucket_of(const ChannelKey *key)
{
	return hash_bytes((const unsigned char *) key, sizeof(ChannelKey)) % CHANNEL_BUCKETS;
}

/* With channels_lock, in either mode. */
static KyberChannel *
lookup(const ChannelKey *key)
{
	int32		i;

	for (i = table->buckets[bucket_of(key)]; i >= 0; i = table->channels[i].chain)
		if (memcmp(&table->channels[i].key, key, sizeof(ChannelKey)) == 0)
			return &table->channels[i];
	return NULL;
}

static void
make_key(ChannelKey *key, int64 channel, Oid owner)
{
	memset(key, 0, sizeof(ChannelKey));
	key->dboid = MyDatabaseId;
	key->owner = owner;
	key->channel = channel;
}

/* Lets go of a body's text; the last to hold it frees it. */
void
kyber_text_release(dsa_pointer p, Size len)
{
	KyberText  *t;

	if (!DsaPointerIsValid(p))
		return;
	t = dsa_get_address(area, p);
	if (pg_atomic_fetch_sub_u32(&t->refs, 1) == 1)
	{
		pg_atomic_sub_fetch_u64(&delivery->bytes, TEXT_SIZE(len));
		dsa_free(area, p);
	}
}

/*
 * The texts this worker holds a reference of its own to, between making one and letting go of it: an
 * error or a signal between the two would otherwise leave it counted in shared memory, and reachable
 * from nothing, until the server restarts.
 */
#define MAX_HELD_TEXTS 16
static struct
{
	dsa_pointer text;
	Size		len;
}			held_texts[MAX_HELD_TEXTS];
static int	nheld_texts = 0;

/* Lets go of the worker's own reference to a text it made. */
void
kyber_text_let_go(dsa_pointer p, Size len)
{
	int			i;

	if (!DsaPointerIsValid(p))
		return;
	for (i = 0; i < nheld_texts; i++)
		if (held_texts[i].text == p)
		{
			held_texts[i] = held_texts[--nheld_texts];
			break;
		}
	kyber_text_release(p, len);
}

void
kyber_texts_let_go_all(void)
{
	while (nheld_texts > 0)
	{
		nheld_texts--;
		kyber_text_release(held_texts[nheld_texts].text, held_texts[nheld_texts].len);
	}
}

/* Frees a body, and returns the next. */
static dsa_pointer
free_body(dsa_pointer p)
{
	KyberBody  *b = dsa_get_address(area, p);
	dsa_pointer next = b->next;

	kyber_text_release(b->text, b->len);
	pg_atomic_sub_fetch_u64(&delivery->bytes, sizeof(KyberBody));
	dsa_free(area, p);
	return next;
}

/* Frees a channel's queue. With its lock exclusive. */
static void
free_queue(KyberChannel *c)
{
	dsa_pointer p = c->head;

	while (DsaPointerIsValid(p))
		p = free_body(p);
	c->head = c->tail = InvalidDsaPointer;
	c->bytes = 0;
}

/* Its subscriptions are dropped: the worker sees the new lease number, and its client is told. With its lock exclusive. */
static void
lose_lease(KyberChannel *c)
{
	free_queue(c);
	c->lease = pg_atomic_fetch_add_u64(&delivery->next_lease, 1);
	c->tell = true;
	c->waiting = false;
	c->held = 0;
}

/*
 * Counts a channel taken from its client, and says so in the log at most every ten seconds, since a
 * client can have this happen as often as it likes. Interrupts wait: logging checks for them, and the
 * worker may be holding a body's text here. No lock of a channel's may be held.
 */
static void
note_eviction(const char *why)
{
	uint64		total = pg_atomic_add_fetch_u64(&delivery->evictions, 1);
	TimestampTz now = GetCurrentTimestamp();
	uint64		logged = pg_atomic_read_u64(&delivery->evictions_logged);

	if (now - (TimestampTz) logged < 10 * USECS_PER_SEC || !pg_atomic_compare_exchange_u64(&delivery->evictions_logged, &logged, (uint64) now))
		return;
	HOLD_INTERRUPTS();
	ereport(LOG,
			(errmsg("kyber took a channel from a live query client, which will subscribe again: %s (%llu so far, in kyber.server(); this line at most every 10 seconds)", why, (unsigned long long) total)));
	RESUME_INTERRUPTS();
}

/* Takes a channel from its client, if the slot still holds it. */
static void
evict_channel(KyberChannel *c, const ChannelKey *key, const char *why)
{
	bool		same;

	LWLockAcquire(&c->lock, LW_EXCLUSIVE);
	same = memcmp(&c->key, key, sizeof(ChannelKey)) == 0;
	if (same)
		lose_lease(c);
	LWLockRelease(&c->lock);
	if (!same)
		return;
	ConditionVariableBroadcast(&c->cv);
	kyber_worker_wake(key->dboid, true);
	note_eviction(why);
}

/*
 * What each database, and each of its roles, holds of what the server shares, added up when it runs
 * short: nothing is kept per tenant while there is room, and nothing is reserved for one. An open
 * table with a generation, so that using it clears nothing. Roles and databases together are fewer
 * than twice the channels. In this process's own memory, untouched unless it is used.
 */
#define TALLY_SLOTS (4 * KYBER_MAX_CHANNELS)

typedef struct Tally
{
	uint32		generation;
	Oid			db;
	Oid			role;			/* invalid for the database's total */
	uint64		held;
} Tally;

static Tally tallies[TALLY_SLOTS];
static int32 tally_used[TALLY_SLOTS];
static int	ntally_used = 0;
static uint32 tally_generation = 0;

static Tally *
tally_of(Oid db, Oid role)
{
	uint32		i = (db * UINT64CONST(2654435761) + role * UINT64CONST(40503)) % TALLY_SLOTS;

	for (;; i = (i + 1) % TALLY_SLOTS)
	{
		Tally	   *t = &tallies[i];

		if (t->generation != tally_generation)
		{
			t->generation = tally_generation;
			t->db = db;
			t->role = role;
			t->held = 0;
			tally_used[ntally_used++] = (int32) i;
			return t;
		}
		if (t->db == db && t->role == role)
			return t;
	}
}

/*
 * The channel to take when `me` needs `need` more of what the server shares, slots or bytes: from the
 * database holding the most, then its role holding the most, so that a tenant gets what it needs from
 * whoever holds more than it would then hold itself, and otherwise from itself (*mine). In that
 * tenant, the channel that has acknowledged nothing for longest, past SILENT_SECONDS, else the one holding the most bytes, or for a slot the longest silent. NULL when no channel
 * holds any. A role is its own tenant wherever it runs, and a tenant with room to spare is never
 * asked for any. With channels_lock, in either mode. Its cost is one pass over the table, and only
 * when the server has run short.
 */
static KyberChannel *
choose_channel(const ChannelKey *me, bool by_bytes, Size need, ChannelKey *chosen, bool *mine)
{
	TimestampTz silent_since = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), -SILENT_SECONDS * 1000);
	KyberChannel *best = NULL;
	KyberChannel *silent = NULL;
	Oid			db = me->dboid;
	Oid			role = me->owner;
	uint64		my_db;
	uint64		my_role;
	uint64		most;
	int			i;

	tally_generation++;
	ntally_used = 0;
	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		KyberChannel *c = &table->channels[i];
		uint64		held = by_bytes ? c->bytes : 1;

		if (!OidIsValid(c->key.dboid) || held == 0)
			continue;
		tally_of(c->key.dboid, InvalidOid)->held += held;
		tally_of(c->key.dboid, c->key.owner)->held += held;
	}
	my_db = tally_of(me->dboid, InvalidOid)->held;
	my_role = tally_of(me->dboid, me->owner)->held;

	/* The database holding the most: this one, unless another holds more than it would. */
	most = my_db + need;
	for (i = 0; i < ntally_used; i++)
	{
		Tally	   *t = &tallies[tally_used[i]];

		if (!OidIsValid(t->role) && t->held >= most && t->db != me->dboid)
		{
			db = t->db;
			most = t->held + 1;
		}
	}
	/* In it, the role holding the most: in another database, whichever; in this one, this role, unless another holds more than it would. */
	most = db == me->dboid ? my_role + need : 0;
	for (i = 0; i < ntally_used; i++)
	{
		Tally	   *t = &tallies[tally_used[i]];

		if (t->db == db && OidIsValid(t->role) && t->held >= most && (db != me->dboid || t->role != me->owner))
		{
			role = t->role;
			most = t->held + 1;
		}
	}

	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		KyberChannel *c = &table->channels[i];

		if (c->key.dboid != db || c->key.owner != role || (by_bytes && c->bytes == 0))
			continue;
		if (best == NULL || (by_bytes ? c->bytes > best->bytes : c->seen < best->seen))
			best = c;
		if (by_bytes && c->seen < silent_since && (silent == NULL || c->seen < silent->seen))
			silent = c;
	}
	/*
	 * For bytes, the tenant's channel that stopped reading goes before its fullest: one small body keeps a whole superblock of the area's, so a client that stopped reading can leave no piece that fits with most of the area free, and evicting those that were reading would not give it back.
	 */
	if (silent != NULL)
		best = silent;
	if (best == NULL)
		return NULL;
	*chosen = best->key;
	*mine = db == me->dboid && role == me->owner;
	return best;
}

/*
 * Memory from the area for `me`'s body. When there is none, a tenant holding more than `me` would
 * loses its fullest channel. A first result (`first`) goes no further, and waits for its own client to
 * read: a client subscribing to a lot at once would otherwise only evict itself. Any other body takes
 * the tenant's own fullest channel. Invalid when it found nothing to take.
 */
static dsa_pointer
allocate_for(const ChannelKey *me, Size size, bool first)
{
	for (;;)
	{
		dsa_pointer p = try_allocate(size);
		KyberChannel *victim;
		ChannelKey	key;
		bool		mine = false;

		if (DsaPointerIsValid(p))
			return p;
		LWLockAcquire(&table->channels_lock, LW_SHARED);
		victim = choose_channel(me, true, size, &key, &mine);
		LWLockRelease(&table->channels_lock);
		if (victim == NULL || (mine && first))
			return InvalidDsaPointer;
		evict_channel(victim, &key, mine ? "shared memory is full and its role holds the most" : "shared memory is full and another role, holding less, needs room");
	}
}

/*
 * What requests may hold, as parts of kyber.delivery_memory: one request, all a database's that its
 * worker has not read, and all the server's. A worker reads them with each pass, so they are small and
 * brief even when thousands of clients subscribe at once.
 */
Size
kyber_request_limit(void)
{
	return area_limit() / 16;
}

Size
kyber_request_database_limit(void)
{
	return area_limit() / 8;
}

/* Memory for a request. A backend evicts nobody: past the limits, its transaction fails with the reason. */
dsa_pointer
kyber_request_allocate(Size size)
{
	dsa_pointer p;

	kyber_delivery_attach();
	if (pg_atomic_add_fetch_u64(&delivery->request_bytes, size) > area_limit() / 4)
	{
		pg_atomic_sub_fetch_u64(&delivery->request_bytes, size);
		return InvalidDsaPointer;
	}
	p = try_map(size);
	if (!DsaPointerIsValid(p))
		pg_atomic_sub_fetch_u64(&delivery->request_bytes, size);
	return p;
}

void
kyber_request_free(dsa_pointer p, Size size)
{
	dsa_free(area, p);
	pg_atomic_sub_fetch_u64(&delivery->request_bytes, size);
}

/*
 * Empties a slot for another channel: what it queued is freed, and its key finds nothing any more.
 * A client waiting on it wakes, and its database's worker looks for the subscriptions that went with
 * it. With channels_lock exclusive and the slot's own lock exclusive, which it releases.
 */
static void
vacate_slot(KyberChannel *c)
{
	Oid			dboid = c->key.dboid;
	int32	   *link;

	free_queue(c);
	for (link = &table->buckets[bucket_of(&c->key)]; &table->channels[*link] != c; link = &table->channels[*link].chain)
		;
	*link = c->chain;
	c->key.dboid = InvalidOid;
	LWLockRelease(&c->lock);
	ConditionVariableBroadcast(&c->cv);
	kyber_worker_wake(dboid, true);
}

/*
 * A free slot, else a lost channel's, else one taken from the tenant holding the most slots. *taken
 * says the last, for the caller to count once it holds no lock: only that one takes anything from a
 * client. With channels_lock exclusive.
 *
 * A channel is lost once it has gone a lease with no progress from its client. Its worker drops its
 * subscriptions at its next pass, if it has not yet, and its client is told so at its next read,
 * whichever slot answers it: a channel new to the table says what one that lost its lease says
 * (kyber_channel_touch). So a channel that takes its slot takes from its client nothing it still
 * had. A client that has gone, a database dropped and a worker that ended all leave such channels,
 * which nothing else clears: counted as evictions, they would have an operator raise
 * kyber.delivery_memory, which gives the table no slot.
 */
static KyberChannel *
take_slot(const ChannelKey *me, bool *taken)
{
	TimestampTz lost_since = TimestampTzPlusMilliseconds(GetCurrentTimestamp(), -KYBER_LEASE_SECONDS * 1000);
	KyberChannel *oldest;
	ChannelKey	key;
	bool		mine;
	int			i;

	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		KyberChannel *c = &table->channels[i];

		if (!OidIsValid(c->key.dboid))
			return c;
	}
	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		KyberChannel *c = &table->channels[i];

		/* Read again with its lock: a client reaching it now renews it, and holds that lock while it does. */
		if (c->seen >= lost_since)
			continue;
		LWLockAcquire(&c->lock, LW_EXCLUSIVE);
		if (c->seen < lost_since)
		{
			vacate_slot(c);
			return c;
		}
		LWLockRelease(&c->lock);
	}
	/* Every slot is some client's, so someone loses one: `me`, if nobody else holds more than `me` would. */
	oldest = choose_channel(me, false, 1, &key, &mine);
	*taken = true;
	LWLockAcquire(&oldest->lock, LW_EXCLUSIVE);
	vacate_slot(oldest);
	return oldest;
}

/*
 * Renews a channel's lease, and frees what its client acknowledged. A lease renews only on progress:
 * when the client acknowledges something, or has nothing unread. A client that reads without
 * acknowledging, or only subscribes, would otherwise hold what it never reads for good. A channel with
 * no lease starts one. For a client reading (`reading`), *tell says its subscriptions were dropped since it last
 * read, and it is told once: a channel new to the table was, as far as anyone knows, dropped and
 * forgotten. A client subscribing is not told here, and a channel it makes has nobody to tell at its
 * next read: the place a channel loses to a full table keeps nothing of it (take_slot). So *lease is
 * the lease its subscription joins, which kyber.subscribe returns: a client that holds subscriptions
 * of another lease knows from that number that they are gone, and no slot has to remember a client
 * that may never come back.
 */
KyberChannel *
kyber_channel_touch(int64 channel, int64 after, Oid owner, bool reading, bool *tell, uint64 *lease)
{
	ChannelKey	key;
	KyberChannel *c;
	bool		wake = false;
	bool		taken = false;

	make_key(&key, channel, owner);
	kyber_delivery_attach();
	*tell = false;
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c == NULL)
	{
		LWLockRelease(&table->channels_lock);
		LWLockAcquire(&table->channels_lock, LW_EXCLUSIVE);
		c = lookup(&key);
		if (c == NULL)
		{
			uint32		bucket = bucket_of(&key);

			c = take_slot(&key, &taken);
			LWLockAcquire(&c->lock, LW_EXCLUSIVE);
			c->key = key;
			c->chain = table->buckets[bucket];
			table->buckets[bucket] = (int32) (c - table->channels);
			c->lease = pg_atomic_fetch_add_u64(&delivery->next_lease, 1);
			c->tell = reading;
			/* Every lease before this one is lost, which each position says (kyber_channel_told), whichever call made the channel. */
			c->told = c->lease;
			c->waiting = false;
			c->held = 0;
			c->published = 0;
			c->nudges = 0;
			c->head = c->tail = InvalidDsaPointer;
			c->bytes = 0;
			/* None of the last channel's floors: generation 0 is no worker's, so this one has none until the worker sets its first. */
			c->floor_gen = 0;
			c->floor = InvalidXLogRecPtr;
			c->seen = GetCurrentTimestamp();
			LWLockRelease(&c->lock);
		}
	}
	LWLockAcquire(&c->lock, LW_EXCLUSIVE);
	LWLockRelease(&table->channels_lock);
	if (!DsaPointerIsValid(c->head))
		c->seen = GetCurrentTimestamp();
	*lease = c->lease;
	if (reading)
	{
		*tell = c->tell;
		if (c->tell)
			c->told = c->lease;
		c->tell = false;
		while (DsaPointerIsValid(c->head))
		{
			KyberBody  *b = dsa_get_address(area, c->head);

			if (b->seq > after)
				break;
			c->bytes -= BODY_SIZE(b->len);
			c->head = free_body(c->head);
			c->seen = GetCurrentTimestamp();
		}
		if (!DsaPointerIsValid(c->head))
			c->tail = InvalidDsaPointer;
		if (c->waiting && c->bytes < channel_budget())
		{
			c->waiting = false;
			wake = true;
		}
	}
	LWLockRelease(&c->lock);
	if (wake)
		kyber_worker_wake(MyDatabaseId, false);
	if (taken)
		note_eviction("the table of channels is full and its role holds the most");
	return c;
}

ConditionVariable *
kyber_channel_cv(KyberChannel *c)
{
	return &c->cv;
}

/* Asks a reader waiting on the channel to return, so that its client can read again as it now wants. */
void
kyber_channel_nudge(KyberChannel *c)
{
	LWLockAcquire(&c->lock, LW_EXCLUSIVE);
	c->nudges++;
	LWLockRelease(&c->lock);
	ConditionVariableBroadcast(&c->cv);
}

uint64
kyber_channel_nudges(KyberChannel *c)
{
	uint64		n;

	LWLockAcquire(&c->lock, LW_SHARED);
	n = c->nudges;
	LWLockRelease(&c->lock);
	return n;
}

/*
 * Whether only its client's acknowledgements make room in the channel: the first result the worker
 * holds for room there does not fit beside the bodies it holds, every one already read, or those are
 * more than half its budget. A read sent ahead does not wait on such a channel, since the
 * acknowledgements are in the reads behind it. The room is kyber_channel_room's.
 */
bool
kyber_channel_crowded(KyberChannel *c)
{
	bool		crowded;

	LWLockAcquire(&c->lock, LW_SHARED);
	crowded = c->bytes > channel_budget() / 2 || (c->held > 0 && c->bytes > 0 && c->bytes + c->held >= channel_budget());
	LWLockRelease(&c->lock);
	return crowded;
}

typedef struct BodyCopy
{
	int64		seq;
	int64		sub;
	text	   *body;
} BodyCopy;

/*
 * Copies out what follows `after`, up to `limit` bodies and a bound in bytes, into a tuple store,
 * and says the last seq it copied and whether it left any behind. The copy is made under the
 * channel's lock and stored after it, since a tuple store may write to disk.
 */
int
kyber_channel_read(KyberChannel *c, int64 channel, Oid owner, int64 after, int limit, Tuplestorestate *store, TupleDesc desc, int64 *last, bool *more)
{
	ChannelKey	key;
	BodyCopy   *rows = palloc(sizeof(BodyCopy) * limit);
	Size		bytes = 0;
	dsa_pointer p;
	int			n = 0;
	int			i;

	make_key(&key, channel, owner);
	*more = false;
	LWLockAcquire(&c->lock, LW_SHARED);
	if (memcmp(&c->key, &key, sizeof(ChannelKey)) == 0)
	{
		for (p = c->head; DsaPointerIsValid(p);)
		{
			KyberBody  *b = dsa_get_address(area, p);

			if (b->seq > after)
			{
				if (b->seq > c->published)
					break;
				if (n == limit || (n > 0 && bytes + b->len > READ_BYTES))
				{
					*more = true;
					break;
				}
				rows[n].seq = b->seq;
				rows[n].sub = b->sub;
				if (b->last)
					rows[n].body = cstring_to_text_with_len(((KyberText *) dsa_get_address(area, b->text))->text, (int) b->len);
				else
				{
					/* The text is shared across channels, but its place in the publication is not. */
					static const char suffix[] = ",\"continues\":true}";
					Size		len = b->len - 1 + sizeof(suffix) - 1;
					text	   *copy = palloc(VARHDRSZ + len);

					SET_VARSIZE(copy, VARHDRSZ + len);
					memcpy(VARDATA(copy), ((KyberText *) dsa_get_address(area, b->text))->text, b->len - 1);
					memcpy(VARDATA(copy) + b->len - 1, suffix, sizeof(suffix) - 1);
					rows[n].body = copy;
				}
				bytes += b->len;
				n++;
			}
			p = b->next;
		}
	}
	LWLockRelease(&c->lock);
	for (i = 0; i < n; i++)
	{
		Datum		values[3] = {Int64GetDatum(rows[i].seq), Int64GetDatum(rows[i].sub), PointerGetDatum(rows[i].body)};
		bool		nulls[3] = {false, false, false};

		tuplestore_putvalues(store, desc, values, nulls);
		*last = rows[i].seq;
		pfree(rows[i].body);
	}
	pfree(rows);
	return n;
}

/*
 * The lease this channel began when it was last told of having lost one, or when it took its place in the table: every subscription of a lease before it is gone. A client reads with several connections, so one read's reply saying it lost its subscriptions can come after another's saying a position has passed: the second says this too, so that the client does not take the position for its result. Numbers only rise, so a channel that lost its slot and came back says so as well, and one that came back by subscribing, which no read tells, says so here before that call's own reply may have been read.
 */
uint64
kyber_channel_told(int64 channel, Oid owner)
{
	ChannelKey	key;
	KyberChannel *c;
	uint64		told = 0;

	make_key(&key, channel, owner);
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c != NULL)
	{
		LWLockAcquire(&c->lock, LW_SHARED);
		told = c->told;
		LWLockRelease(&c->lock);
	}
	LWLockRelease(&table->channels_lock);
	return told;
}

/* A channel's lease number as the worker takes in a subscription; 0 for none. */
uint64
kyber_channel_lease(int64 channel, Oid owner)
{
	ChannelKey	key;
	KyberChannel *c;
	uint64		lease = 0;

	make_key(&key, channel, owner);
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c)
	{
		LWLockAcquire(&c->lock, LW_SHARED);
		lease = c->lease;
		LWLockRelease(&c->lock);
	}
	LWLockRelease(&table->channels_lock);
	return lease;
}

/* Whether a channel's own share has room for a first result `need` bytes long: if so, a first result held for it waits for the server's. */
bool
kyber_channel_holds(int64 channel, Oid owner, uint64 lease, Size need)
{
	ChannelKey	key;
	KyberChannel *c;
	bool		holds = false;

	make_key(&key, channel, owner);
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c)
	{
		LWLockAcquire(&c->lock, LW_SHARED);
		holds = c->lease == lease && (c->bytes == 0 || c->bytes + need < channel_budget());
		LWLockRelease(&c->lock);
	}
	LWLockRelease(&table->channels_lock);
	return holds;
}

/*
 * Whether a first result `need` bytes long (0 when it is not known yet) may be made for this
 * channel now. Told no, the worker holds it. Its channel's own room comes back as its client reads,
 * which wakes the worker. The server's, it may take from a tenant holding more than its own would.
 * `reserve` is the server's room kept for a first result its tenant asked for earlier: this one
 * fits only beside it.
 */
KyberRoom
kyber_channel_room(int64 channel, Oid owner, uint64 lease, Size need, Size reserve)
{
	ChannelKey	key;
	KyberChannel *c;
	KyberRoom	room = KYBER_ROOM_GONE;
	bool		held = false;

	make_key(&key, channel, owner);
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c)
	{
		LWLockAcquire(&c->lock, LW_EXCLUSIVE);
		if (c->lease == lease)
		{
			if (c->bytes == 0 || c->bytes + need < channel_budget())
				room = KYBER_ROOM;
			else
			{
				room = KYBER_ROOM_NONE;
				c->waiting = true;
				held = c->held != need;
				c->held = need;
			}
		}
		LWLockRelease(&c->lock);
		/* A read sent ahead and waiting here returns, for the acknowledgements behind it (kyber_channel_crowded). */
		if (held)
			ConditionVariableBroadcast(&c->cv);
	}
	LWLockRelease(&table->channels_lock);
	while (room == KYBER_ROOM && pg_atomic_read_u64(&delivery->bytes) + need + reserve > area_limit())
	{
		ChannelKey	victim_key;
		KyberChannel *victim;
		bool		mine = false;

		LWLockAcquire(&table->channels_lock, LW_SHARED);
		victim = choose_channel(&key, true, need + reserve, &victim_key, &mine);
		LWLockRelease(&table->channels_lock);
		if (victim == NULL || mine)
			room = KYBER_ROOM_NONE;
		else
			evict_channel(victim, &victim_key, "shared memory is full and another role, holding less, needs room");
	}
	return room;
}

/*
 * Appends a body to a subscription's channel. A first result (`first`) waits for room; any other
 * body that does not fit evicts the channel, since its client lags. Says what became of it:
 * KYBER_QUEUED, KYBER_NO_ROOM (only for a first result: nothing was queued), KYBER_GONE (the
 * subscription's lease is over, and nothing more will reach it) or KYBER_TOO_BIG (the area could
 * not hold it, were it alone there).
 *
 * *shared_text is the same text already in the area, which this body shares, or invalid, when it
 * is set to the copy made here. The caller holds a reference to it, and lets go with
 * kyber_text_release when it has no more bodies to share it.
 */
KyberQueued
kyber_channel_queue(int64 channel, Oid owner, uint64 lease, int64 seq, int64 sub, const char *text, Size len, bool first, dsa_pointer *shared_text)
{
	ChannelKey	key;
	KyberChannel *c;
	Size		size = BODY_SIZE(len);
	dsa_pointer p;
	KyberBody  *b;
	bool		evict = false;

	make_key(&key, channel, owner);
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c == NULL)
	{
		LWLockRelease(&table->channels_lock);
		return KYBER_GONE;
	}
	LWLockAcquire(&c->lock, LW_EXCLUSIVE);
	LWLockRelease(&table->channels_lock);
	if (c->lease != lease)
	{
		LWLockRelease(&c->lock);
		return KYBER_GONE;
	}
	if (c->bytes > 0 && c->bytes + size > channel_budget())
	{
		if (first)
		{
			bool		held = c->held != size;

			c->waiting = true;
			c->held = size;
			LWLockRelease(&c->lock);
			/* A read sent ahead and waiting here returns, for the acknowledgements behind it (kyber_channel_crowded). */
			if (held)
				ConditionVariableBroadcast(&c->cv);
			return KYBER_NO_ROOM;
		}
		evict = true;
	}
	LWLockRelease(&c->lock);
	if (evict)
	{
		evict_channel(c, &key, "it fell behind by more than a channel may hold");
		return KYBER_GONE;
	}

	if (!DsaPointerIsValid(*shared_text))
	{
		dsa_pointer t;

		if (TEXT_SIZE(len) > area_limit())
			return KYBER_TOO_BIG;
		t = allocate_for(&key, TEXT_SIZE(len), first);
		if (!DsaPointerIsValid(t))
		{
			if (first)
				return pg_atomic_read_u64(&delivery->bytes) > 0 ? KYBER_NO_ROOM : KYBER_TOO_BIG;
			/* It fits, but not now, with nothing left to take: its client subscribes again, and waits as a first result does. */
			evict_channel(c, &key, "shared memory is full, with nothing left to take");
			return KYBER_GONE;
		}
		pg_atomic_init_u32(&((KyberText *) dsa_get_address(area, t))->refs, 1);
		memcpy(((KyberText *) dsa_get_address(area, t))->text, text, len);
		pg_atomic_add_fetch_u64(&delivery->bytes, TEXT_SIZE(len));
		*shared_text = t;
		if (nheld_texts < MAX_HELD_TEXTS)
		{
			held_texts[nheld_texts].text = t;
			held_texts[nheld_texts].len = len;
			nheld_texts++;
		}
	}
	p = allocate_for(&key, sizeof(KyberBody), first);
	if (!DsaPointerIsValid(p))
	{
		if (first)
			return KYBER_NO_ROOM;
		evict_channel(c, &key, "shared memory is full, with nothing left to take");
		return KYBER_GONE;
	}
	b = dsa_get_address(area, p);
	b->next = InvalidDsaPointer;
	b->text = *shared_text;
	b->seq = seq;
	b->sub = sub;
	b->len = len;
	b->last = false;
	pg_atomic_fetch_add_u32(&((KyberText *) dsa_get_address(area, *shared_text))->refs, 1);
	pg_atomic_add_fetch_u64(&delivery->bytes, sizeof(KyberBody));

	/* Allocating may have evicted this very channel, and nothing else takes a body from under it. */
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	if (lookup(&key) != c)
	{
		LWLockRelease(&table->channels_lock);
		(void) free_body(p);
		return KYBER_GONE;
	}
	LWLockAcquire(&c->lock, LW_EXCLUSIVE);
	LWLockRelease(&table->channels_lock);
	if (c->lease != lease)
	{
		LWLockRelease(&c->lock);
		(void) free_body(p);
		return KYBER_GONE;
	}
	if (DsaPointerIsValid(c->tail))
		((KyberBody *) dsa_get_address(area, c->tail))->next = p;
	else
		c->head = p;
	c->tail = p;
	c->bytes += size;
	if (first)
		c->held = 0;
	LWLockRelease(&c->lock);
	if (!queued[c - table->channels])
	{
		queued[c - table->channels] = true;
		touched[ntouched++] = c;
	}
	return KYBER_QUEUED;
}

/*
 * The worker's floors: a channel with a subscription whose query it put off (its share, a lock) has gotten only as far as that query, though the database's worker has gotten further. Floors are of one generation, `gen`: a channel of another has none. The first floor of a generation replaces the last; the next lowers it.
 */
void
kyber_channel_set_floor(int64 channel, Oid owner, uint64 gen, XLogRecPtr floor)
{
	ChannelKey	key;
	KyberChannel *c;

	make_key(&key, channel, owner);
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	c = lookup(&key);
	if (c != NULL)
	{
		LWLockAcquire(&c->lock, LW_EXCLUSIVE);
		if (c->floor_gen != gen || floor < c->floor)
			c->floor = floor;
		c->floor_gen = gen;
		LWLockRelease(&c->lock);
	}
	LWLockRelease(&table->channels_lock);
}

/* A channel's floor of generation `gen`, if it has one. */
bool
kyber_channel_floor(KyberChannel *c, uint64 gen, XLogRecPtr *floor)
{
	bool		has;

	LWLockAcquire(&c->lock, LW_SHARED);
	has = c->floor_gen == gen;
	*floor = c->floor;
	LWLockRelease(&c->lock);
	return has;
}

/* Wakes the clients of the channels this worker queued to, once for any number of bodies. */
bool
kyber_channels_wake(void)
{
	int			i;

	if (ntouched == 0)
		return false;
	for (i = 0; i < ntouched; i++)
	{
		KyberChannel *c = touched[i];

		queued[c - table->channels] = false;
		LWLockAcquire(&c->lock, LW_EXCLUSIVE);
		/* Eviction can have handed the slot to a different database's worker since the append. */
		if (c->key.dboid == MyDatabaseId && DsaPointerIsValid(c->tail))
		{
			KyberBody  *last = dsa_get_address(area, c->tail);

			last->last = true;
			c->published = last->seq;
		}
		LWLockRelease(&c->lock);
		ConditionVariableBroadcast(&c->cv);
	}
	ntouched = 0;
	return true;
}

/*
 * The worker's pass over its database's channels: those silent since `cutoff` lose their leases.
 * Fills `leases` (room for every channel) with every lease number of the database, and returns how
 * many.
 */
int
kyber_channels_expire(TimestampTz cutoff, uint64 *leases)
{
	int			n = 0;
	int			i;

	LWLockAcquire(&table->channels_lock, LW_SHARED);
	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		KyberChannel *c = &table->channels[i];

		if (c->key.dboid != MyDatabaseId)
			continue;
		LWLockAcquire(&c->lock, LW_EXCLUSIVE);
		if (c->seen < cutoff)
			lose_lease(c);
		leases[n++] = c->lease;
		LWLockRelease(&c->lock);
	}
	LWLockRelease(&table->channels_lock);
	return n;
}

int
kyber_channels_max(void)
{
	return KYBER_MAX_CHANNELS;
}

/*
 * A worker of this database starts or ends: nothing is queued any more, and no client has anything
 * to be told but the new epoch, which it learns first. Waiting clients look at the epoch again.
 */
void
kyber_channels_reset(Oid dboid)
{
	int			i;

	kyber_delivery_attach();
	LWLockAcquire(&table->channels_lock, LW_SHARED);
	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
	{
		KyberChannel *c = &table->channels[i];

		if (c->key.dboid != dboid)
			continue;
		LWLockAcquire(&c->lock, LW_EXCLUSIVE);
		free_queue(c);
		c->tell = false;
		c->waiting = false;
		c->held = 0;
		c->published = 0;
		LWLockRelease(&c->lock);
		ConditionVariableBroadcast(&c->cv);
	}
	LWLockRelease(&table->channels_lock);
	memset(queued, 0, sizeof(queued));
	ntouched = 0;
}

/* What a database's channels hold, unread. */
Size
kyber_channels_bytes(Oid dboid)
{
	Size		bytes = 0;
	int			i;

	LWLockAcquire(&table->channels_lock, LW_SHARED);
	for (i = 0; i < KYBER_MAX_CHANNELS; i++)
		if (table->channels[i].key.dboid == dboid)
			bytes += table->channels[i].bytes;
	LWLockRelease(&table->channels_lock);
	return bytes;
}

void
kyber_delivery_stats(uint64 *bytes, uint64 *request_bytes, uint64 *evictions)
{
	*bytes = pg_atomic_read_u64(&delivery->bytes);
	*request_bytes = pg_atomic_read_u64(&delivery->request_bytes);
	*evictions = pg_atomic_read_u64(&delivery->evictions);
}
