/*
 *	BIRD -- Route Attribute Cache
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Route attribute cache
 *
 * Each route entry carries a set of route attributes. Several of them
 * vary from route to route, but most attributes are usually common
 * for a large number of routes. To conserve memory, we've decided to
 * store only the varying ones directly in the &rte and hold the rest
 * in a special structure called &rta which is shared among all the
 * &rte's with these attributes.
 *
 * Each &rta contains all the static attributes of the route (i.e.,
 * those which are always present) as structure members and a list of
 * dynamic attributes represented by a linked list of &ea_list
 * structures, each of them consisting of an array of &eattr's containing
 * the individual attributes. An attribute can be specified more than once
 * in the &ea_list chain and in such case the first occurrence overrides
 * the others. This semantics is used especially when someone (for example
 * a filter) wishes to alter values of several dynamic attributes, but
 * it wants to preserve the original attribute lists maintained by
 * another module.
 *
 * Each &eattr contains an attribute identifier (split to protocol ID and
 * per-protocol attribute ID), protocol dependent flags, a type code (consisting
 * of several bit fields describing attribute characteristics) and either an
 * embedded 32-bit value or a pointer to a &adata structure holding attribute
 * contents.
 *
 * There exist two variants of &rta's -- cached and un-cached ones. Un-cached
 * &rta's can have arbitrarily complex structure of &ea_list's and they
 * can be modified by any module in the route processing chain. Cached
 * &rta's have their attribute lists normalized (that means at most one
 * &ea_list is present and its values are sorted in order to speed up
 * searching), they are stored in a hash table to make fast lookup possible
 * and they are provided with a use count to allow sharing.
 *
 * Routing tables always contain only cached &rta's.
 */

#include "nest/bird.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "nest/iface.h"
#include "nest/cli.h"
#include "nest/attrs.h"
#include "lib/alloca.h"
#include "lib/hash.h"
#include "lib/idm.h"
#include "lib/resource.h"
#include "lib/string.h"

#include <stddef.h>
#if defined(CONFIG_MEMORY_OPTIMIZATIONS) && defined(__GLIBC__)
#include <malloc.h>
#endif

const adata null_adata;		/* adata of length 0 */

const char * const rta_src_names[RTS_MAX] = {
  [RTS_STATIC]		= "static",
  [RTS_INHERIT]		= "inherit",
  [RTS_DEVICE]		= "device",
  [RTS_STATIC_DEVICE]	= "static-device",
  [RTS_REDIRECT]	= "redirect",
  [RTS_RIP]		= "RIP",
  [RTS_OSPF]		= "OSPF",
  [RTS_OSPF_IA]		= "OSPF-IA",
  [RTS_OSPF_EXT1]	= "OSPF-E1",
  [RTS_OSPF_EXT2]	= "OSPF-E2",
  [RTS_BGP]		= "BGP",
  [RTS_PIPE]		= "pipe",
  [RTS_BABEL]		= "Babel",
  [RTS_RPKI]		= "RPKI",
  [RTS_PERF]		= "Perf",
  [RTS_L3VPN]		= "L3VPN",
  [RTS_AGGREGATED]	= "aggregated",
  [RTS_BRIDGE]		= "bridge",
  [RTS_EVPN]		= "EVPN",
};

const char * rta_dest_names[RTD_MAX] = {
  [RTD_NONE]		= "",
  [RTD_UNICAST]		= "unicast",
  [RTD_BLACKHOLE]	= "blackhole",
  [RTD_UNREACHABLE]	= "unreachable",
  [RTD_PROHIBIT]	= "prohibited",
};

pool *rta_pool;

static slab *rta_slab_[4];
#define RTA_PACKED_LIMIT 384
#define RTA_PACKED_STEP 16
static slab *rta_packed[RTA_PACKED_LIMIT / RTA_PACKED_STEP];
static slab *nexthop_slab_[4];
static slab *rte_src_slab;

static struct idm src_ids;
#define SRC_ID_INIT_SIZE 4

/* rte source hash */

#define RSH_KEY(n)		n->proto, n->private_id
#define RSH_NEXT(n)		n->next
#define RSH_EQ(p1,n1,p2,n2)	p1 == p2 && n1 == n2
#define RSH_FN(p,n)		p->hash_key ^ u64_hash(n)

#define RSH_REHASH		rte_src_rehash
#define RSH_PARAMS		/2, *2, 1, 1, 8, 20
#define RSH_INIT_ORDER		6

static HASH(struct rte_src) src_hash;

static void
rte_src_init(void)
{
  rte_src_slab = sl_new(rta_pool, sizeof(struct rte_src));

  idm_init(&src_ids, rta_pool, SRC_ID_INIT_SIZE);

  HASH_INIT(src_hash, rta_pool, RSH_INIT_ORDER);
}


HASH_DEFINE_REHASH_FN(RSH, struct rte_src)

struct rte_src *
rt_find_source(struct proto *p, u64 id)
{
  return HASH_FIND(src_hash, RSH, p, id);
}

struct rte_src *
rt_get_source(struct proto *p, u64 id)
{
  struct rte_src *src = rt_find_source(p, id);

  if (src)
    return src;

  src = sl_allocz(rte_src_slab);
  src->proto = p;
  src->private_id = id;
  src->global_id = idm_alloc(&src_ids);
  src->uc = 0;

  HASH_INSERT2(src_hash, RSH, rta_pool, src);

  return src;
}

void
rt_prune_sources(void)
{
  HASH_WALK_FILTER(src_hash, next, src, sp)
  {
    if (src->uc == 0)
    {
      HASH_DO_REMOVE(src_hash, RSH, sp);
      idm_free(&src_ids, src->global_id);
      sl_free(src);
    }
  }
  HASH_WALK_FILTER_END;

  HASH_MAY_RESIZE_DOWN(src_hash, RSH, rta_pool);
}


/*
 *	Multipath Next Hop
 */

static inline u32
nexthop_hash(struct nexthop *x)
{
  u32 h = 0;
  for (; x; x = x->next)
  {
    h ^= ipa_hash(x->gw) ^ (h << 5) ^ (h >> 9);

    for (int i = 0; i < x->labels; i++)
      h ^= x->label[i] ^ (h << 6) ^ (h >> 7);
  }

  return h;
}

static inline int
nexthop_equal_1(struct nexthop *x, struct nexthop *y)
{
  if (!ipa_equal(x->gw, y->gw) || (x->iface != y->iface) ||
      (x->flags != y->flags) || (x->weight != y->weight) ||
      (x->labels != y->labels))
    return 0;

  for (int i = 0; i < x->labels; i++)
    if (x->label[i] != y->label[i])
      return 0;

  return 1;
}

int
nexthop_equal_(struct nexthop *x, struct nexthop *y)
{
  /* Like nexthop_same(), but ignores difference between local labels and labels from hostentry */

  for (; x && y; x = x->next, y = y->next)
    if (!nexthop_equal_1(x, y))
      return 0;

  return x == y;
}

int
nexthop__same(struct nexthop *x, struct nexthop *y)
{
  for (; x && y; x = x->next, y = y->next)
    if (!nexthop_equal_1(x, y) ||
	(x->labels_orig != y->labels_orig))
      return 0;

  return x == y;
}

static int
nexthop_compare_node(const struct nexthop *x, const struct nexthop *y)
{
  int r;

  if (!x)
    return 1;

  if (!y)
    return -1;

  /* Should we also compare flags ? */

  r = ((int) y->weight) - ((int) x->weight);
  if (r)
    return r;

  r = ipa_compare(x->gw, y->gw);
  if (r)
    return r;

  r = ((int) y->labels) - ((int) x->labels);
  if (r)
    return r;

  for (int i = 0; i < y->labels; i++)
  {
    r = ((int) y->label[i]) - ((int) x->label[i]);
    if (r)
      return r;
  }

  return ((int) x->iface->index) - ((int) y->iface->index);
}

static inline struct nexthop *
nexthop_copy_node(const struct nexthop *src, linpool *lp)
{
  struct nexthop *n = lp_alloc(lp, nexthop_size(src));

  memcpy(n, src, nexthop_size(src));
  n->next = NULL;

  return n;
}

/**
 * nexthop_merge - merge nexthop lists
 * @x: list 1
 * @y: list 2
 * @rx: reusability of list @x
 * @ry: reusability of list @y
 * @max: max number of nexthops
 * @lp: linpool for allocating nexthops
 *
 * The nexthop_merge() function takes two nexthop lists @x and @y and merges them,
 * eliminating possible duplicates. The input lists must be sorted and the
 * result is sorted too. The number of nexthops in result is limited by @max.
 * New nodes are allocated from linpool @lp.
 *
 * The arguments @rx and @ry specify whether corresponding input lists may be
 * consumed by the function (i.e. their nodes reused in the resulting list), in
 * that case the caller should not access these lists after that. To eliminate
 * issues with deallocation of these lists, the caller should use some form of
 * bulk deallocation (e.g. stack or linpool) to free these nodes when the
 * resulting list is no longer needed. When reusability is not set, the
 * corresponding lists are not modified nor linked from the resulting list.
 */
struct nexthop *
nexthop_merge(struct nexthop *x, struct nexthop *y, int rx, int ry, int max, linpool *lp)
{
  struct nexthop *root = NULL;
  struct nexthop **n = &root;

  while ((x || y) && max--)
  {
    int cmp = nexthop_compare_node(x, y);

    if (cmp < 0)
    {
      ASSUME(x);
      *n = rx ? x : nexthop_copy_node(x, lp);
      x = x->next;
    }
    else if (cmp > 0)
    {
      ASSUME(y);
      *n = ry ? y : nexthop_copy_node(y, lp);
      y = y->next;
    }
    else
    {
      ASSUME(x && y);
      *n = rx ? x : (ry ? y : nexthop_copy_node(x, lp));
      x = x->next;
      y = y->next;
    }
    n = &((*n)->next);
  }
  *n = NULL;

  return root;
}

void
nexthop_insert(struct nexthop **n, struct nexthop *x)
{
  for (; *n; n = &((*n)->next))
  {
    int cmp = nexthop_compare_node(*n, x);

    if (cmp < 0)
      continue;
    else if (cmp > 0)
      break;
    else
      return;
  }

  x->next = *n;
  *n = x;
}

struct nexthop *
nexthop_sort(struct nexthop *x)
{
  struct nexthop *s = NULL;

  /* Simple insert-sort */
  while (x)
  {
    struct nexthop *n = x;
    x = n->next;
    n->next = NULL;

    nexthop_insert(&s, n);
  }

  return s;
}

int
nexthop_is_sorted(struct nexthop *x)
{
  for (; x && x->next; x = x->next)
    if (nexthop_compare_node(x, x->next) >= 0)
      return 0;

  return 1;
}

static inline slab *
nexthop_slab(struct nexthop *nh)
{
  return nexthop_slab_[MIN(nh->labels, 3)];
}

static struct nexthop *
nexthop_copy(struct nexthop *o)
{
  struct nexthop *first = NULL;
  struct nexthop **last = &first;

  for (; o; o = o->next)
    {
      struct nexthop *n = sl_allocz(nexthop_slab(o));
      n->gw = o->gw;
      n->iface = o->iface;
      n->next = NULL;
      n->flags = o->flags;
      n->weight = o->weight;
      n->labels_orig = o->labels_orig;
      n->labels = o->labels;
      for (int i=0; i<o->labels; i++)
	n->label[i] = o->label[i];

      *last = n;
      last = &(n->next);
    }

  return first;
}

static void
nexthop_free(struct nexthop *o)
{
  struct nexthop *n;

  while (o)
    {
      n = o->next;
      sl_free(o);
      o = n;
    }
}


/*
 *	Extended Attributes
 */

#ifdef CONFIG_FAST_HELPERS
struct ea_index {
  u64 present;
  byte offset[7];
};

static inline uint
ea_slot(uint id)
{
  if (EA_PROTO(id) != PROTOCOL_BGP) return 7;
  switch (EA_ID(id))
  {
  case 2: return 0;
  case 3: return 1;
  case 4: return 2;
  case 5: return 3;
  case 8: return 4;
  case 16: return 5;
  case 32: return 6;
  default: return 7;
  }
}

static inline u64
ea_presence(uint id)
{
  return 1ULL << ea_presence_bit(id);
}

u64
ea_presence_mask(const ea_list *list)
{
  if (!list) return 0;
  if (!(list->flags & EALF_INDEXED)) return UINT64_MAX;
  return ((const struct ea_index *) list - 1)->present;
}

static void
ea_index_init(ea_list *list)
{
  struct ea_index *index = (struct ea_index *) list - 1;
  *index = (struct ea_index) {};
  for (uint pos = list->count; pos; pos--)
  {
    uint id = list->attrs[pos - 1].id;
    index->present |= ea_presence(id);
    uint slot = ea_slot(id);
    if (slot < 7) index->offset[slot] = pos;
  }
  list->flags |= EALF_INDEXED;
}
#endif

static inline eattr *
ea__find(ea_list *e, unsigned id)
{
  eattr *a;
  int l, r, m;

  while (e)
    {
#ifdef CONFIG_FAST_HELPERS
      if (e->flags & EALF_INDEXED)
      {
	const struct ea_index *index = (const struct ea_index *) e - 1;
	if (!(index->present & ea_presence(id))) return NULL;
	uint slot = ea_slot(id);
	if (slot < 7)
	  return index->offset[slot] ? e->attrs + (index->offset[slot] - 1) : NULL;
      }
#endif
      if (e->flags & EALF_BISECT)
	{
	  l = 0;
	  r = e->count - 1;
	  while (l <= r)
	    {
	      m = (l+r) / 2;
	      a = &e->attrs[m];
	      if (a->id == id)
		return a;
	      else if (a->id < id)
		l = m+1;
	      else
		r = m-1;
	    }
	}
      else
	for(m=0; m<e->count; m++)
	  if (e->attrs[m].id == id)
	    return &e->attrs[m];
      e = e->next;
    }
  return NULL;
}

/**
 * ea_find - find an extended attribute
 * @e: attribute list to search in
 * @id: attribute ID to search for
 *
 * Given an extended attribute list, ea_find() searches for a first
 * occurrence of an attribute with specified ID, returning either a pointer
 * to its &eattr structure or %NULL if no such attribute exists.
 */
eattr *
ea_find(ea_list *e, unsigned id)
{
  eattr *a = ea__find(e, id & EA_CODE_MASK);

  if (a && a->undef && !(id & EA_ALLOW_UNDEF))
    return NULL;
  return a;
}

/**
 * ea_walk - walk through extended attributes
 * @s: walk state structure
 * @id: start of attribute ID interval
 * @max: length of attribute ID interval
 *
 * Given an extended attribute list, ea_walk() walks through the list looking
 * for first occurrences of attributes with ID in specified interval from @id to
 * (@id + @max - 1), returning pointers to found &eattr structures, storing its
 * walk state in @s for subsequent calls.
 *
 * The function ea_walk() is supposed to be called in a loop, with initially
 * zeroed walk state structure @s with filled the initial extended attribute
 * list, returning one found attribute in each call or %NULL when no other
 * attribute exists. The extended attribute list or the arguments should not be
 * modified between calls. The maximum value of @max is 128.
 */
eattr *
ea_walk(struct ea_walk_state *s, uint id, uint max)
{
  ea_list *e = s->eattrs;
  eattr *a = s->ea;
  eattr *a_max;

  max = id + max;

  if (a)
    goto step;

  for (; e; e = e->next)
  {
    if (e->flags & EALF_BISECT)
    {
      int l, r, m;

      l = 0;
      r = e->count - 1;
      while (l < r)
      {
	m = (l+r) / 2;
	if (e->attrs[m].id < id)
	  l = m + 1;
	else
	  r = m;
      }
      a = e->attrs + l;
    }
    else
      a = e->attrs;

  step:
    a_max = e->attrs + e->count;
    for (; a < a_max; a++)
      if ((a->id >= id) && (a->id < max))
      {
	int n = a->id - id;

	if (BIT32_TEST(s->visited, n))
	  continue;

	BIT32_SET(s->visited, n);

	if (a->undef)
	  continue;

	s->eattrs = e;
	s->ea = a;
	return a;
      }
      else if (e->flags & EALF_BISECT)
	break;
  }

  return NULL;
}

/**
 * ea_get_int - fetch an integer attribute
 * @e: attribute list
 * @id: attribute ID
 * @def: default value
 *
 * This function is a shortcut for retrieving a value of an integer attribute
 * by calling ea_find() to find the attribute, extracting its value or returning
 * a provided default if no such attribute is present.
 */
uintptr_t
ea_get_int(ea_list *e, unsigned id, uintptr_t def)
{
  eattr *a = ea_find(e, id);
  if (!a)
    return def;
  return a->u.data;
}

/* Policy edits precede an already sorted tail. Insert from the right and
 * keep newer values first when IDs match, as required by ea_do_prune(). */
static inline void
ea_sort_short(ea_list *list)
{
  for (uint pos = list->count; pos > 1; pos--)
  {
    uint index = pos - 2;
    eattr edited = list->attrs[index];
    while ((index + 1 < list->count) && (edited.id > list->attrs[index + 1].id))
    {
      list->attrs[index] = list->attrs[index + 1];
      index++;
    }
    list->attrs[index] = edited;
  }
}

static inline void
ea_do_sort(ea_list *e)
{
  unsigned n = e->count;
  if (n <= 12)
  {
    ea_sort_short(e);
    return;
  }

  eattr *a = e->attrs;
  eattr *b = alloca(n * sizeof(eattr));
  unsigned s, ss;

  /* We need to use a stable sorting algorithm, hence mergesort */
  do
    {
      s = ss = 0;
      while (s < n)
	{
	  eattr *p, *q, *lo, *hi;
	  p = b;
	  ss = s;
	  *p++ = a[s++];
	  while (s < n && p[-1].id <= a[s].id)
	    *p++ = a[s++];
	  if (s < n)
	    {
	      q = p;
	      *p++ = a[s++];
	      while (s < n && p[-1].id <= a[s].id)
		*p++ = a[s++];
	      lo = b;
	      hi = q;
	      s = ss;
	      while (lo < q && hi < p)
		if (lo->id <= hi->id)
		  a[s++] = *lo++;
		else
		  a[s++] = *hi++;
	      while (lo < q)
		a[s++] = *lo++;
	      while (hi < p)
		a[s++] = *hi++;
	    }
	}
    }
  while (ss);
}

/**
 * In place discard duplicates and undefs in sorted ea_list. We use stable sort
 * for this reason.
 **/
static inline void
ea_do_prune(ea_list *e)
{
  eattr *s, *d, *l, *s0;
  int i = 0;

  s = d = e->attrs;	    /* Beginning of the list. @s is source, @d is destination. */
  l = e->attrs + e->count;  /* End of the list */

  /* Walk from begin to end. */
  while (s < l)
    {
      s0 = s++;
      /* Find a consecutive block of the same attribute */
      while (s < l && s->id == s[-1].id)
	s++;

      /* Now s0 is the most recent version, s[-1] the oldest one */
      /* Drop undefs */
      if (s0->undef)
	continue;

      /* Copy the newest version to destination */
      *d = *s0;

      /* Preserve info whether it originated locally */
      d->originated = s[-1].originated;

      /* Not fresh any more, we prefer surstroemming */
      d->fresh = 0;

      /* Next destination */
      d++;
      i++;
    }

  e->count = i;
}

/**
 * ea_sort - sort an attribute list
 * @e: list to be sorted
 *
 * This function takes a &ea_list chain and sorts the attributes
 * within each of its entries.
 *
 * If an attribute occurs multiple times in a single &ea_list,
 * ea_sort() leaves only the first (the only significant) occurrence.
 */
void
ea_sort(ea_list *e)
{
  while (e)
    {
      if (!(e->flags & EALF_SORTED))
	{
	  ea_do_sort(e);
	  ea_do_prune(e);
	  e->flags |= EALF_SORTED;
	}
      if (e->count > 5)
	e->flags |= EALF_BISECT;
      e = e->next;
    }
}

/**
 * ea_scan - estimate attribute list size
 * @e: attribute list
 *
 * This function calculates an upper bound of the size of
 * a given &ea_list after merging with ea_merge().
 */
unsigned
ea_scan(ea_list *e)
{
  unsigned cnt = 0;

  while (e)
    {
      cnt += e->count;
      e = e->next;
    }
  return sizeof(ea_list) + sizeof(eattr)*cnt;
}

/**
 * ea_merge - merge segments of an attribute list
 * @e: attribute list
 * @t: buffer to store the result to
 *
 * This function takes a possibly multi-segment attribute list
 * and merges all of its segments to one.
 *
 * The primary use of this function is for &ea_list normalization:
 * first call ea_scan() to determine how much memory will the result
 * take, then allocate a buffer (usually using alloca()), merge the
 * segments with ea_merge() and finally sort and prune the result
 * by calling ea_sort().
 */
void
ea_merge(ea_list *e, ea_list *t)
{
  eattr *d = t->attrs;

  t->flags = 0;
  t->count = 0;
  t->next = NULL;
  while (e)
    {
      memcpy(d, e->attrs, sizeof(eattr)*e->count);
      t->count += e->count;
      d += e->count;
      e = e->next;
    }
}

/**
 * ea_same - compare two &ea_list's
 * @x: attribute list
 * @y: attribute list
 *
 * ea_same() compares two normalized attribute lists @x and @y and returns
 * 1 if they contain the same attributes, 0 otherwise.
 */
int
ea_same(ea_list *x, ea_list *y)
{
  int c;

  if (!x || !y)
    return x == y;
  ASSERT(!x->next && !y->next);
  if (x->count != y->count)
    return 0;
  for(c=0; c<x->count; c++)
    {
      eattr *a = &x->attrs[c];
      eattr *b = &y->attrs[c];

      if (a->id != b->id ||
	  a->flags != b->flags ||
	  a->type != b->type ||
	  a->originated != b->originated ||
	  a->fresh != b->fresh ||
	  a->undef != b->undef ||
	  ((a->type & EAF_EMBEDDED) ? a->u.data != b->u.data : !adata_same(a->u.ptr, b->u.ptr)))
	return 0;
    }
  return 1;
}

#ifdef CONFIG_MEMORY_OPTIMIZATIONS
#define SHARED_LIMIT (64u << 20)
#define SHARED_BUCKETS (1u << 15)
struct shared_attr {
  struct shared_attr *next;
  uint refs, bucket;
  u64 bloom;
  adata value;
};

/* Like rta_hash_table, owned exclusively by the routing thread. */
static struct {
  struct shared_attr **buckets;
  uint bytes, peak, bloom_bytes, bloom_peak, skips;
} shared;

static struct shared_attr *
shared_get(const eattr *attr)
{
  const adata *value = attr->u.ptr;
  if (value->length < 24) return NULL;
  if (attr->type != EAF_TYPE_AS_PATH && attr->type != EAF_TYPE_INT_SET &&
      attr->type != EAF_TYPE_EC_SET && attr->type != EAF_TYPE_LC_SET) return NULL;
  if (!shared.buckets)
  {
    shared.bytes = SHARED_BUCKETS * sizeof(*shared.buckets);
    shared.buckets = mb_allocz(rta_pool, shared.bytes);
  }
  uint slot = mem_hash(value->data, value->length) & (SHARED_BUCKETS - 1);
  for (struct shared_attr *entry = shared.buckets[slot]; entry; entry = entry->next)
    if (adata_same(&entry->value, value))
    {
      entry->refs++;
      return entry;
    }

  uint size = sizeof(struct shared_attr) + value->length;
  if (size > SHARED_LIMIT - shared.bytes) { shared.skips++; return NULL; }
  struct shared_attr *entry = mb_alloc(rta_pool, size);
  *entry = (struct shared_attr) { .next = shared.buckets[slot], .bucket = slot, .refs = 1 };
  memcpy(&entry->value, value, sizeof(adata) + value->length);
  shared.buckets[slot] = entry;
  shared.bytes += size;
  shared.peak = MAX(shared.bytes, shared.peak);
#ifdef CONFIG_FAST_HELPERS
  if (value->length >= 16 * sizeof(u32) && value->length % sizeof(u32) == 0)
  {
    const u32 *words = (const u32 *) value->data;
    for (uint pos = 0; pos < value->length / sizeof(u32); pos++)
      entry->bloom |= 1ULL << (u32_hash(words[pos]) >> 26);
    shared.bloom_bytes += sizeof(u64);
    shared.bloom_peak = MAX(shared.bloom_bytes, shared.bloom_peak);
  }
#endif
  return entry;
}

static void
shared_put(const adata *value)
{
  struct shared_attr *entry = SKIP_BACK(struct shared_attr, value, (adata *) value);
  if (--entry->refs) return;
  struct shared_attr **link = shared.buckets + entry->bucket;
  while (*link != entry) link = &(*link)->next;
  *link = entry->next;
  shared.bytes -= sizeof(*entry) + value->length;
  if (entry->bloom) shared.bloom_bytes -= sizeof(u64);
  mb_free(entry);
  if (shared.bytes == SHARED_BUCKETS * sizeof(*shared.buckets))
  {
    mb_free(shared.buckets);
    shared.buckets = NULL;
    shared.bytes = 0;
  }
}
#endif

u64
ea_bloom(const ea_list *list UNUSED, const eattr *attr UNUSED)
{
#if defined(CONFIG_MEMORY_OPTIMIZATIONS) && defined(CONFIG_FAST_HELPERS)
  if (list && (list->flags & EALF_CACHED) && list->shared)
  {
    uint pos = attr - list->attrs;
    if (pos < 32 && (list->shared & (1u << pos)))
      return SKIP_BACK(struct shared_attr, value, attr->u.ptr)->bloom;
  }
#endif
  return 0;
}

#ifdef RTA_INDEX_STATS
static void rta_show_stats(struct cli *);
#endif

void
rta_show_sharing(struct cli *c UNUSED)
{
#ifdef RTA_INDEX_STATS
  rta_show_stats(c);
#endif
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
  cli_printf(c, -1018, "Shared attributes: %u bytes, peak %u, limit %u, bypassed %u",
	     shared.bytes, shared.peak, SHARED_LIMIT, shared.skips);
  cli_printf(c, -1018, "Bloom indexes: %u bytes, peak %u, within shared attribute limit",
	     shared.bloom_bytes, shared.bloom_peak);
#endif
}

/* The normalized list and its optional index have the same lifetime as
 * the cached rta. Keep the variable-length MPLS stack ahead of both. */
static inline rta *
rta_alloc_with_list(rta *source, size_t list_size)
{
  size_t extra = 0;
#ifdef CONFIG_FAST_HELPERS
  if (source->eattrs->count >= 4 && source->eattrs->count <= 255)
    extra = sizeof(struct ea_index);
#endif
  size_t offset = BIRD_ALIGN(rta_size(source), CPU_STRUCT_ALIGN) + extra;
  size_t size = offset + list_size;
  byte flags = source->eattrs->flags & ~(EALF_INDEXED | EALF_SLAB);
  rta *copy;
  if (size <= RTA_PACKED_LIMIT)
  {
    uint slot = (size - 1) / RTA_PACKED_STEP;
    if (!rta_packed[slot])
      rta_packed[slot] = sl_new(rta_pool, (slot + 1) * RTA_PACKED_STEP);

    copy = sl_alloc(rta_packed[slot]);
    flags |= EALF_SLAB;
  }
  else
  {
    ASSERT_DIE(size <= UINT32_MAX);
    copy = mb_alloc(rta_pool, size);
  }

  memcpy(copy, source, rta_size(source));
  ea_list *list = (void *) ((byte *) copy + offset);
  copy->eattrs = list;
  memcpy(list, source->eattrs, sizeof(ea_list) + sizeof(eattr) * source->eattrs->count);
  list->flags = flags | EALF_CACHED;
#ifdef CONFIG_FAST_HELPERS
  if (extra)
    ea_index_init(list);
#endif
  return copy;
}

static inline rta *
rta_copy_with_list(rta *source)
{
  ea_list *list = source->eattrs;
  ASSERT(!list->next);
  size_t offset = sizeof(ea_list) + sizeof(eattr) * list->count;
  size_t size = offset;
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
  struct shared_attr *copies[32];
  uint interned = 0;
#endif
  for (uint pos = 0; pos < list->count; pos++)
  {
    eattr *attr = &list->attrs[pos];
    if (attr->type & EAF_EMBEDDED)
      continue;
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
    if (pos < ARRAY_SIZE(copies) && (copies[pos] = shared_get(attr)))
    {
      interned |= 1u << pos;
      continue;
    }
#endif
    size += BIRD_ALIGN(sizeof(adata) + attr->u.ptr->length, EA_DATA_ALIGN);
  }

  rta *copy = rta_alloc_with_list(source, size);
  ea_list *result = copy->eattrs;
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
  result->shared = interned;
#endif
  for (uint pos = 0; pos < result->count; pos++)
  {
    eattr *attr = &result->attrs[pos];
    if (attr->type & EAF_EMBEDDED)
      continue;
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
    if (pos < ARRAY_SIZE(copies) && (interned & (1u << pos)))
    {
      attr->u.ptr = &copies[pos]->value;
      continue;
    }
#endif
    size_t bytes = sizeof(adata) + attr->u.ptr->length;
    ASSERT_DIE(offset + bytes <= size);
    attr->u.ptr = memcpy((byte *) result + offset, attr->u.ptr, bytes);
    offset += BIRD_ALIGN(bytes, EA_DATA_ALIGN);
  }
  ASSERT_DIE(offset == size);
  return copy;
}

static inline void
rta_free_storage(rta *attrs)
{
  ea_list *list = attrs->eattrs;
  if (!list)
  {
    sl_free(attrs);
    return;
  }

  ASSERT(!list->next);
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
  for (uint mask = list->shared; mask; mask &= mask - 1)
    shared_put(list->attrs[__builtin_ctz(mask)].u.ptr);
#endif
  if (list->flags & EALF_SLAB)
    sl_free(attrs);
  else
    mb_free(attrs);
}

static int
get_generic_attr(const eattr *a, byte **buf, int buflen)
{
  byte *end = (*buf) + buflen;

  switch (a->id)
  {
  case EA_GEN_IGP_METRIC:
    *buf += bsprintf(*buf, "igp_metric");
    return GA_NAME;

  case EA_MPLS_LABEL:
    *buf += bsprintf(*buf, "mpls_label");
    return GA_NAME;

  case EA_MPLS_POLICY:
    *buf += bsprintf(*buf, "mpls_policy");
    return GA_NAME;

  case EA_MPLS_CLASS:
    *buf += bsprintf(*buf, "mpls_class");
    return GA_NAME;

  case EA_ASPA_PROVIDERS:
    *buf += bsprintf(*buf, "aspa_providers");
    *(*buf)++ = ':';
    *(*buf)++ = ' ';
    *buf += int_set_format(a->u.ptr, ISF_NUMBERS, -1, *buf, end - *buf);
    return GA_FULL;

  case EA_EVPN_ESI:
    if (a->u.ptr->length == 10)
      *buf += bsprintf(*buf, "evpn_esi: %10b", a->u.ptr->data);
    else
      *buf += bsprintf(*buf, "evpn_esi: <invalid>");
    return GA_FULL;

  default:
    return GA_UNKNOWN;
  }
}

void
ea_format_bitfield(const struct eattr *a, byte *buf, int bufsize, const char **names, int min, int max)
{
  byte *bound = buf + bufsize - 32;
  u32 data = a->u.data;
  int i;

  for (i = min; i < max; i++)
    if ((data & (1u << i)) && names[i])
    {
      if (buf > bound)
      {
	strcpy(buf, " ...");
	return;
      }

      buf += bsprintf(buf, " %s", names[i]);
      data &= ~(1u << i);
    }

  if (data)
    bsprintf(buf, " %08x", data);

  return;
}

static inline void
opaque_format(const struct adata *ad, byte *buf, uint size)
{
  byte *bound = buf + size - 10;
  uint i;

  for(i = 0; i < ad->length; i++)
    {
      if (buf > bound)
	{
	  strcpy(buf, " ...");
	  return;
	}
      if (i)
	*buf++ = ' ';

      buf += bsprintf(buf, "%02x", ad->data[i]);
    }

  *buf = 0;
  return;
}

static inline void
ea_show_int_set(struct cli *c, const struct adata *ad, int way, byte *pos, byte *buf, byte *end)
{
  int i = int_set_format(ad, way, 0, pos, end - pos);
  cli_printf(c, -1012, "\t%s", buf);
  while (i)
    {
      i = int_set_format(ad, way, i, buf, end - buf - 1);
      cli_printf(c, -1012, "\t\t%s", buf);
    }
}

static inline void
ea_show_ec_set(struct cli *c, const struct adata *ad, byte *pos, byte *buf, byte *end)
{
  int i = ec_set_format(ad, 0, pos, end - pos);
  cli_printf(c, -1012, "\t%s", buf);
  while (i)
    {
      i = ec_set_format(ad, i, buf, end - buf - 1);
      cli_printf(c, -1012, "\t\t%s", buf);
    }
}

static inline void
ea_show_lc_set(struct cli *c, const struct adata *ad, byte *pos, byte *buf, byte *end)
{
  int i = lc_set_format(ad, 0, pos, end - pos);
  cli_printf(c, -1012, "\t%s", buf);
  while (i)
    {
      i = lc_set_format(ad, i, buf, end - buf - 1);
      cli_printf(c, -1012, "\t\t%s", buf);
    }
}

/**
 * ea_show - print an &eattr to CLI
 * @c: destination CLI
 * @e: attribute to be printed
 *
 * This function takes an extended attribute represented by its &eattr
 * structure and prints it to the CLI according to the type information.
 *
 * If the protocol defining the attribute provides its own
 * get_attr() hook, it's consulted first.
 */
void
ea_show(struct cli *c, const eattr *e)
{
  struct protocol *p;
  int status = GA_UNKNOWN;
  const struct adata *ad = (e->type & EAF_EMBEDDED) ? NULL : e->u.ptr;
  byte buf[CLI_MSG_SIZE];
  byte *pos = buf, *end = buf + sizeof(buf);

  if (EA_IS_CUSTOM(e->id))
    {
      const char *name = ea_custom_name(e->id);
      if (name)
        {
	  pos += bsprintf(pos, "%s", name);
	  status = GA_NAME;
	}
      else
	pos += bsprintf(pos, "%02x.", EA_PROTO(e->id));
    }
  else if (p = class_to_protocol[EA_PROTO(e->id)])
    {
      pos += bsprintf(pos, "%s.", p->name);
      if (p->get_attr)
	status = p->get_attr(e, pos, end - pos);
      pos += strlen(pos);
    }
  else if (EA_PROTO(e->id))
    pos += bsprintf(pos, "%02x.", EA_PROTO(e->id));
  else
    status = get_generic_attr(e, &pos, end - pos);

  if (status < GA_NAME)
    pos += bsprintf(pos, "%02x", EA_ID(e->id));
  if (status < GA_FULL)
    {
      *pos++ = ':';
      *pos++ = ' ';

      if (e->undef)
	bsprintf(pos, "undefined");
      else
      switch (e->type & EAF_TYPE_MASK)
	{
	case EAF_TYPE_INT:
	  bsprintf(pos, "%u", e->u.data);
	  break;
	case EAF_TYPE_OPAQUE:
	  opaque_format(ad, pos, end - pos);
	  break;
	case EAF_TYPE_IP_ADDRESS:
	  bsprintf(pos, "%I", *(ip_addr *) ad->data);
	  break;
	case EAF_TYPE_MAC_ADDRESS:
	  bsprintf(pos, "%6b", ad->data);
	  break;
	case EAF_TYPE_ROUTER_ID:
	  bsprintf(pos, "%R", e->u.data);
	  break;
	case EAF_TYPE_AS_PATH:
	  as_path_format(ad, pos, end - pos);
	  break;
	case EAF_TYPE_BITFIELD:
	  bsprintf(pos, "%08x", e->u.data);
	  break;
	case EAF_TYPE_INT_SET:
	  ea_show_int_set(c, ad, ISF_COMMUNITY_LIST, pos, buf, end);
	  return;
	case EAF_TYPE_EC_SET:
	  ea_show_ec_set(c, ad, pos, buf, end);
	  return;
	case EAF_TYPE_LC_SET:
	  ea_show_lc_set(c, ad, pos, buf, end);
	  return;
	case EAF_TYPE_STRING:
	  bsnprintf(pos, end - pos, "%s", (const char *) ad->data);
	  break;
	default:
	  bsprintf(pos, "<type %02x>", e->type);
	}
    }

  if (status != GA_HIDDEN)
    cli_printf(c, -1012, "\t%s", buf);
}

/**
 * ea_dump - dump an extended attribute
 * @e: attribute to be dumped
 *
 * ea_dump() dumps contents of the extended attribute given to
 * the debug output.
 */
void
ea_dump(struct dump_request *dreq, ea_list *e)
{
  int i;

  if (!e)
    {
      RDUMP("NONE");
      return;
    }
  while (e)
    {
      RDUMP("[%c%c%c]",
	    (e->flags & EALF_SORTED) ? 'S' : 's',
	    (e->flags & EALF_BISECT) ? 'B' : 'b',
	    (e->flags & EALF_CACHED) ? 'C' : 'c');
      for(i=0; i<e->count; i++)
	{
	  eattr *a = &e->attrs[i];
	  RDUMP(" %02x:%02x.%02x", EA_PROTO(a->id), EA_ID(a->id), a->flags);
	  RDUMP("=%c", "?iO?I?P???S?????" [a->type & EAF_TYPE_MASK]);
	  if (a->originated)
	    RDUMP("o");
	  if (a->type & EAF_EMBEDDED)
	    RDUMP(":%08x", a->u.data);
	  else
	    {
	      int j, len = a->u.ptr->length;
	      RDUMP("[%d]:", len);
	      for(j=0; j<len; j++)
		RDUMP("%02x", a->u.ptr->data[j]);
	    }
	}
      if (e = e->next)
	RDUMP(" | ");
    }
}

/**
 * ea_hash - calculate an &ea_list hash key
 * @e: attribute list
 *
 * ea_hash() takes an extended attribute list and calculated a hopefully
 * uniformly distributed hash value from its contents.
 */
inline uint
ea_hash(ea_list *e)
{
  const u64 mul = 0x68576150f3d6847;
  u64 h = 0xafcef24eda8b29;
  int i;

  if (e)			/* Assuming chain of length 1 */
    {
      for(i=0; i<e->count; i++)
	{
	  struct eattr *a = &e->attrs[i];
	  h ^= a->id; h *= mul;
	  if (a->type & EAF_EMBEDDED)
	    h ^= a->u.data;
	  else
	    {
	      const struct adata *d = a->u.ptr;
	      h ^= mem_hash(d->data, d->length);
	    }
	  h *= mul;
	}
    }
  return (h >> 32) ^ (h & 0xffffffff);
}

/**
 * ea_append - concatenate &ea_list's
 * @to: destination list (can be %NULL)
 * @what: list to be appended (can be %NULL)
 *
 * This function appends the &ea_list @what at the end of
 * &ea_list @to and returns a pointer to the resulting list.
 */
ea_list *
ea_append(ea_list *to, ea_list *what)
{
  ea_list *res;

  if (!to)
    return what;
  res = to;
  while (to->next)
    to = to->next;
  to->next = what;
  return res;
}

/*
 *	rta's
 */

static inline uint
rta_hash(rta *a)
{
  u64 h;
  mem_hash_init(&h);
#define MIX(f) mem_hash_mix(&h, &(a->f), sizeof(a->f));
#define BMIX(f) mem_hash_mix_num(&h, a->f);
  MIX(hostentry);
  MIX(from);
  MIX(igp_metric);
  BMIX(source);
  BMIX(scope);
  BMIX(dest);
  MIX(pref);
#undef MIX

  return mem_hash_value(&h) ^ nexthop_hash(&(a->nh)) ^ ea_hash(a->eattrs);
}

static inline int
rta_same(rta *x, rta *y)
{
  return (x->source == y->source &&
	  x->scope == y->scope &&
	  x->dest == y->dest &&
	  x->pref == y->pref &&
	  x->igp_metric == y->igp_metric &&
	  ipa_equal(x->from, y->from) &&
	  x->hostentry == y->hostentry &&
	  nexthop_same(&(x->nh), &(y->nh)) &&
	  ea_same(x->eattrs, y->eattrs));
}

static inline slab *
rta_slab(rta *a)
{
  return rta_slab_[a->nh.labels > 2 ? 3 : a->nh.labels];
}

static rta *
rta_copy(rta *o)
{
  rta *r;
  if (o->eattrs)
    r = rta_copy_with_list(o);
  else
  {
    r = sl_alloc(rta_slab(o));
    memcpy(r, o, rta_size(o));
  }
  r->uc = 1;
  r->nh.next = nexthop_copy(o->nh.next);
  return r;
}

#include "nest/rta-index.h"

static void
rta_alloc_hash(void)
{
  uint bytes = sizeof(rta *) * rta_cache_size;
  rta_cache_mask = rta_cache_size - 1;
#ifdef RTA_INDEX_SWISS
  /* Beyond the budget, chains can still store new entries without growing
   * the slot array. Re-enable controls after a shrink. */
  rta_deleted = 0;
  rta_control = NULL;
  if (rta_cache_count < rta_cache_size * 3 / 4)
  {
    rta_cache_limit = rta_cache_size - rta_cache_size / 8;
    rta_hash_table = mb_allocz(rta_pool, bytes + rta_cache_size);
    rta_control = (byte *) (rta_hash_table + rta_cache_size);
    memset(rta_control, RTA_EMPTY, rta_cache_size);
    RTA_COUNT(rta_record_size(bytes + rta_cache_size));
    return;
  }
#endif
  rta_cache_limit = RTA_CAN_SIZE(2 * rta_cache_size) ? 2 * rta_cache_size : ~0u;
  rta_hash_table = mb_allocz(rta_pool, bytes);
  RTA_COUNT(rta_record_size(bytes));
}

static inline void
rta_insert(rta *r)
{
  uint h = r->hash_key & rta_cache_mask;
  r->next = rta_hash_table[h];
  if (r->next)
    r->next->pprev = &r->next;
  r->pprev = &rta_hash_table[h];
  rta_hash_table[h] = r;
}

static void
rta_rehash(uint size)
{
  uint ohs = rta_cache_size;
  uint h;
  rta *r, *n;
  rta **oht = rta_hash_table;

  rta_cache_size = size;
  RTA_COUNT(rta_stats.rebuilds++);
  DBG("Rehashing rta cache from %d to %d entries.\n", ohs, rta_cache_size);
  rta_alloc_hash();
  for(h=0; h<ohs; h++)
    for(r=oht[h]; r; r=n)
      {
	n = r->next;
#ifdef RTA_INDEX_SWISS
	if (rta_control)
	  rta_insert_fresh(r);
	else
#endif
	  rta_insert(r);
      }
  mb_free(oht);
#if defined(CONFIG_MEMORY_OPTIMIZATIONS) && defined(__GLIBC__)
  /* A large withdrawal releases variable-length eattrs into the libc heap.
   * Trim once per growth cycle, never on individual route withdrawals. */
  static int large_cache;
  if (size >= 4096)
    large_cache = 1;
  if (large_cache && size <= 256)
  {
    large_cache = 0;
    malloc_trim(0);
  }
#endif
}

static inline rta *
rta_find_chain(rta *key, uint hash)
{
#ifdef RTA_INDEX_STATS
  uint examined = 0;
#endif
  for (rta *entry = rta_hash_table[hash & rta_cache_mask]; entry; entry = entry->next)
  {
    RTA_COUNT(examined++);
    if (entry->hash_key == hash && rta_same(entry, key))
    {
      RTA_COUNT(rta_record_depth(examined, 1));
      return entry;
    }
  }
  RTA_COUNT(rta_record_depth(examined, 0));
  return NULL;
}

#ifdef RTA_INDEX_SWISS
static void
rta_rebuild_index(void)
{
  /* Tombstones alone can exhaust the 7/8 load limit. Compact in place
   * below 3/4 live; otherwise grow or switch to chains at the budget. */
  if ((rta_cache_count >= rta_cache_size * 3 / 4) && RTA_CAN_SIZE(rta_cache_size * 2))
    rta_rehash(rta_cache_size * 2);
  else
    rta_rehash(rta_cache_size);
}
#endif

/* Weak reference on the routing thread. The unmodified input of the next
 * UPDATE should not evict the most recent normalized policy output. */
static rta *last_edited;

/* A single UPDATE can supply the same immutable input for many prefixes.
 * Only the normalization result is reusable. Every policy still runs. */
static struct {
  rta *base, *result;
  const eattr *values[2];
  uint count;
} edit_cache;

static inline int
same_edit(const eattr *edit, const eattr *cached)
{
  if ((edit->id != cached->id) || (edit->type != cached->type) ||
      (edit->flags != cached->flags))
    return 0;
  return (edit->type & EAF_EMBEDDED) ? (edit->u.data == cached->u.data) :
    adata_same(edit->u.ptr, cached->u.ptr);
}

static rta *rta_lookup_normalized(rta *key, int edited);

/* The cached tail is already ordered. Keep edits ahead of the old values
 * for equal IDs so pruning inherits the original provenance. */
static inline void
ea_merge_edits(ea_list *result, const ea_list *base, const eattr **edits, uint count)
{
  ASSERT((base->flags & EALF_SORTED) && !base->next);
  uint first = (count == 2) && (edits[1]->id < edits[0]->id);
  eattr *out = result->attrs;
  uint pos = 0;
  for (uint index = 0; index < count; index++)
  {
    const eattr *edit = edits[index ^ first];
    while (pos < base->count && base->attrs[pos].id < edit->id)
      *out++ = base->attrs[pos++];
    *out++ = *edit;
  }
  memcpy(out, base->attrs + pos, (base->count - pos) * sizeof(eattr));
  *result = (ea_list) { .count = base->count + count, .flags = EALF_SORTED };
  ea_do_prune(result);
  ea_sort(result);
}

static rta *
rta_lookup_edits(const rta *base, ea_list *pending, const eattr **edits, uint count)
{
  /* The caller retains base through lookup. Only a cache miss needs an
   * owned copy of the additional next hops, made by rta_copy(). */
  rta *copy = alloca(RTA_MAX_SIZE);
  memcpy(copy, base, rta_size(base));
  copy->cached = 0;
  copy->uc = 0;
  if (count && base->eattrs && base->eattrs->count <= 16)
  {
    copy->eattrs = alloca(sizeof(ea_list) + (base->eattrs->count + count) * sizeof(eattr));
    ea_merge_edits(copy->eattrs, base->eattrs, edits, count);
    return rta_lookup_normalized(copy, 1);
  }

  copy->eattrs = pending;
  return rta_lookup(copy);
}

rta *
rta_apply_edits(rta *base, ea_list *pending, linpool *pool UNUSED)
{
  ASSERT(base->cached);
  const eattr *edits[2];
  uint count = 0;
  for (ea_list *part = pending; part != base->eattrs; part = part->next)
  {
    if (!part || count == ARRAY_SIZE(edits) || part->count != 1 || part->attrs[0].undef ||
        !part->attrs[0].originated || (count && edits[0]->id == part->attrs[0].id))
    {
      count = 0;
      break;
    }
    edits[count++] = part->attrs;
  }

  if (count && (edit_cache.base == base) && (edit_cache.count == count) &&
      same_edit(edits[0], edit_cache.values[0]) &&
      ((count == 1) || same_edit(edits[1], edit_cache.values[1])))
    return rta_clone(edit_cache.result);

  rta *result = rta_lookup_edits(base, pending, edits, count);
  if (count)
  {
    edit_cache.base = base;
    edit_cache.result = result;
    edit_cache.count = count;
    for (uint pos = 0; pos < count; pos++)
      edit_cache.values[pos] = ea_find(result->eattrs, edits[pos]->id);
  }
  return result;
}

static inline rta *
rta_remember(rta *attrs, int edited)
{
  if (edited)
    last_edited = attrs;
  return attrs;
}

/**
 * rta_lookup - look up a &rta in attribute cache
 * @o: a un-cached &rta
 *
 * rta_lookup() gets an un-cached &rta structure and returns its cached
 * counterpart. It starts with examining the attribute cache to see whether
 * there exists a matching entry. If such an entry exists, it's returned and
 * its use count is incremented, else a new entry is created with use count
 * set to 1.
 *
 * The extended attribute lists attached to the &rta are automatically
 * converted to the normalized form.
 */
rta *
rta_lookup(rta *o)
{
  ASSERT(!o->cached);
  int edited = o->eattrs && o->eattrs->next;
  if (o->eattrs)
    ea_normalize(o->eattrs);
  return rta_lookup_normalized(o, edited);
}

static rta *
rta_lookup_normalized(rta *o, int edited)
{
  rta *r;
  uint h;
  if (edited && last_edited && rta_same(last_edited, o))
  {
    RTA_COUNT(rta_record_depth(0, 1));
    return rta_clone(last_edited);
  }

  h = rta_hash(o);
#ifdef RTA_INDEX_SWISS
  uint slot = 0;
  r = rta_control ? rta_probe(o, h, &slot) : rta_find_chain(o, h);
#else
  r = rta_find_chain(o, h);
#endif
  if (r)
    return rta_remember(rta_clone(r), edited);

  r = rta_copy(o);
  r->hash_key = h;
  r->cached = 1;
  rt_lock_hostentry(r->hostentry);
  rta_cache_count++;
  RTA_COUNT(rta_stats.peak_count = MAX(rta_stats.peak_count, rta_cache_count));
#ifdef RTA_INDEX_SWISS
  if (rta_control)
  {
    rta_place(r, slot);
    if (rta_cache_count + rta_deleted > rta_cache_limit)
      rta_rebuild_index();
    return rta_remember(r, edited);
  }
#endif
  rta_insert(r);
  if (rta_cache_count > rta_cache_limit)
    rta_rehash(rta_cache_size * 2);

  return rta_remember(r, edited);
}

void
rta__free(rta *a)
{
  ASSERT(rta_cache_count && a->cached);
  if (last_edited == a)
    last_edited = NULL;
  if ((edit_cache.base == a) || (edit_cache.result == a))
    edit_cache = (typeof(edit_cache)) {};
  rta_cache_count--;
#ifdef RTA_INDEX_SWISS
  if (rta_control)
    rta_remove_slot(a);
  else
#endif
  {
    *a->pprev = a->next;
    if (a->next)
      a->next->pprev = a->pprev;
  }
  rt_unlock_hostentry(a->hostentry);
  if (a->nh.next)
    nexthop_free(a->nh.next);
  a->cached = 0;
  rta_free_storage(a);
#if defined(CONFIG_MEMORY_OPTIMIZATIONS) || defined(RTA_INDEX_DYNAMIC) || defined(RTA_INDEX_SWISS)
  if (rta_cache_size > RTA_MIN_SIZE && rta_cache_count < rta_cache_size / 4)
    rta_rehash(rta_cache_size / 2);
#endif
}

rta *
rta_do_cow(rta *o, linpool *lp)
{
  rta *r = lp_alloc(lp, RTA_MAX_SIZE);
  memcpy(r, o, rta_size(o));
  for (struct nexthop **nhn = &(r->nh.next), *nho = o->nh.next; nho; nho = nho->next)
    {
      *nhn = lp_alloc(lp, nexthop_size(nho));
      memcpy(*nhn, nho, nexthop_size(nho));
      nhn = &((*nhn)->next);
    }
  r->cached = 0;
  r->uc = 0;
  return r;
}

/**
 * rta_dump - dump route attributes
 * @a: attribute structure to dump
 *
 * This function takes a &rta and dumps its contents to the debug output.
 */
void
rta_dump(struct dump_request *dreq, rta *a)
{
  static char *rts[] = { "", "RTS_STATIC", "RTS_INHERIT", "RTS_DEVICE",
			 "RTS_STAT_DEV", "RTS_REDIR", "RTS_RIP",
			 "RTS_OSPF", "RTS_OSPF_IA", "RTS_OSPF_EXT1",
			 "RTS_OSPF_EXT2", "RTS_BGP", "RTS_PIPE", "RTS_BABEL",
			 "RTS_RPKI", "RTS_PERF", "RTS_AGGREGATED", "RTS_BRIDGE", "RTS_EVPN" };
  static char *rtd[] = { "", " DEV", " HOLE", " UNREACH", " PROHIBIT" };

  RDUMP("pref=%d uc=%d %s %s%s h=%04x",
	a->pref, a->uc, rts[a->source], ip_scope_text(a->scope),
	rtd[a->dest], a->hash_key);
  if (!a->cached)
    RDUMP(" !CACHED");
  RDUMP(" <-%I", a->from);
  if (a->dest == RTD_UNICAST)
    for (struct nexthop *nh = &(a->nh); nh; nh = nh->next)
      {
	if (ipa_nonzero(nh->gw)) RDUMP(" ->%I", nh->gw);
	if (nh->labels) RDUMP(" L %d", nh->label[0]);
	for (int i=1; i<nh->labels; i++)
	  RDUMP("/%d", nh->label[i]);
	RDUMP(" [%s]", nh->iface ? nh->iface->name : "???");
      }
  if (a->eattrs)
    {
      RDUMP(" EA: ");
      ea_dump(dreq, a->eattrs);
    }
}

/**
 * rta_dump_all - dump attribute cache
 *
 * This function dumps the whole contents of route attribute cache
 * to the debug output.
 */
void
rta_dump_all(struct dump_request *dreq)
{
  rta *a;
  uint h;

  RDUMP("Route attribute cache (%d entries, rehash at %d):\n", rta_cache_count, rta_cache_limit);
  for(h=0; h<rta_cache_size; h++)
    for(a=rta_hash_table[h]; a; a=a->next)
      {
	RDUMP("%p ", a);
	rta_dump(dreq, a);
	RDUMP("\n");
      }
  RDUMP("\n");
}

void
rta_show(struct cli *c, rta *a)
{
  cli_printf(c, -1008, "\tType: %s %s", rta_src_names[a->source], ip_scope_text(a->scope));

  for(ea_list *eal = a->eattrs; eal; eal=eal->next)
    for(int i=0; i<eal->count; i++)
      ea_show(c, &eal->attrs[i]);
}

/**
 * rta_init - initialize route attribute cache
 *
 * This function is called during initialization of the routing
 * table module to set up the internals of the attribute cache.
 */
void
rta_init(void)
{
  last_edited = NULL;
  edit_cache = (typeof(edit_cache)) {};
  rta_pool = rp_new(&root_pool, "Attributes");

  memset(rta_packed, 0, sizeof(rta_packed));
  rta_slab_[0] = sl_new(rta_pool, sizeof(rta));
  rta_slab_[1] = sl_new(rta_pool, sizeof(rta) + sizeof(u32));
  rta_slab_[2] = sl_new(rta_pool, sizeof(rta) + sizeof(u32)*2);
  rta_slab_[3] = sl_new(rta_pool, sizeof(rta) + sizeof(u32)*MPLS_MAX_LABEL_STACK);

  nexthop_slab_[0] = sl_new(rta_pool, sizeof(struct nexthop));
  nexthop_slab_[1] = sl_new(rta_pool, sizeof(struct nexthop) + sizeof(u32));
  nexthop_slab_[2] = sl_new(rta_pool, sizeof(struct nexthop) + sizeof(u32)*2);
  nexthop_slab_[3] = sl_new(rta_pool, sizeof(struct nexthop) + sizeof(u32)*MPLS_MAX_LABEL_STACK);

  rta_alloc_hash();
  rte_src_init();
}

/*
 *  Documentation for functions declared inline in route.h
 */
#if 0

/**
 * rta_clone - clone route attributes
 * @r: a &rta to be cloned
 *
 * rta_clone() takes a cached &rta and returns its identical cached
 * copy. Currently it works by just returning the original &rta with
 * its use count incremented.
 */
static inline rta *rta_clone(rta *r)
{ DUMMY; }

/**
 * rta_free - free route attributes
 * @r: a &rta to be freed
 *
 * If you stop using a &rta (for example when deleting a route which uses
 * it), you need to call rta_free() to notify the attribute cache the
 * attribute is no longer in use and can be freed if you were the last
 * user (which rta_free() tests by inspecting the use count).
 */
static inline void rta_free(rta *r)
{ DUMMY; }

#endif
