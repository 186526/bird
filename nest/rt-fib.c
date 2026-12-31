/*
 *	BIRD -- Forwarding Information Base -- Data Structures
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Forwarding Information Base
 *
 * FIB is a data structure designed for storage of routes indexed by their
 * network prefixes. It supports insertion, deletion, searching by prefix,
 * `routing' (in CIDR sense, that is searching for a longest prefix matching
 * a given IP address) and (which makes the structure very tricky to implement)
 * asynchronous reading, that is enumerating the contents of a FIB while other
 * modules add, modify or remove entries.
 *
 * Internally, each FIB is represented as a collection of nodes of type &fib_node
 * indexed using a sophisticated hashing mechanism.
 * The high bits of a 32-bit primary key determine the bucket. The primary
 * key is independent of table size.
 * The lists of nodes in each bucket are sorted according to the primary hash
 * key, hence if we keep the total number of buckets to be a power of two,
 * re-hashing of the structure keeps the relative order of the nodes.
 *
 * To get the asynchronous reading consistent over node deletions, we need to
 * keep a list of readers for each node. When a node gets deleted, its readers
 * are automatically moved to the next node in the table.
 *
 * Basic FIB operations are performed by functions defined by this module,
 * enumerating of FIB contents is accomplished by using the FIB_WALK() macro
 * or FIB_ITERATE_START() if you want to do it asynchronously.
 *
 * For simple iteration just place the body of the loop between FIB_WALK() and
 * FIB_WALK_END(). You can't modify the FIB during the iteration (you can modify
 * data in the node, but not add or remove nodes).
 *
 * If you need more freedom, you can use the FIB_ITERATE_*() group of macros.
 * First, you initialize an iterator with FIB_ITERATE_INIT(). Then you can put
 * the loop body in between FIB_ITERATE_START() and FIB_ITERATE_END(). In
 * addition, the iteration can be suspended by calling FIB_ITERATE_PUT().
 * This'll link the iterator inside the FIB. While suspended, you may modify the
 * FIB, exit the current function, etc. To resume the iteration, enter the loop
 * again. You can use FIB_ITERATE_UNLINK() to unlink the iterator (while
 * iteration is suspended) in cases like premature end of FIB iteration.
 *
 * Note that the iterator must not be destroyed when the iteration is suspended,
 * the FIB would then contain a pointer to invalid memory. Therefore, after each
 * FIB_ITERATE_INIT() or FIB_ITERATE_PUT() there must be either
 * FIB_ITERATE_START() or FIB_ITERATE_UNLINK() before the iterator is destroyed.
 */

#undef LOCAL_DEBUG

#include "nest/bird.h"
#include "nest/route.h"
#include "lib/string.h"

/*
 * The FIB rehash values are maintaining FIB count between N/5 and 2N. What
 * does it mean?
 *
 * +------------+--------+---------+-----------+----------+-----------+
 * | Table size | Memory | Min cnt | net + rte |  Max cnt | net + rte |
 * +------------+--------+---------+-----------+----------+-----------+
 * |         1k |     8k |    0    |      0    |       2k |    192  k |
 * |         2k |    16k |  409    |     38.3k |       4k |    384  k |
 * |         4k |    32k |  819    |     76.8k |       8k |    768  k |
 * |         8k |    64k |    1.6k |    153.6k |      16k |      1.5M |
 * |        16k |   128k |    3.2k |    307.1k |      32k |      3  M |
 * |        32k |   256k |    6.4k |    614.3k |      64k |      6  M |
 * |        64k |   512k |   12.8k |      1.2M |     128k |     12  M |
 * |       128k |  1024k |   25.6k |      2.4M |     256k |     24  M |
 * |       256k |     2M |   51.2k |      4.8M |     512k |     48  M |
 * |       512k |     4M |  102.4k |      9.6M |       1M |     96  M |
 * |         1M |     8M |  204.8k |     19.2M |       2M |    192  M |
 * |         2M |    16M |  409.6k |     38.4M |       4M |    384  M |
 * |         4M |    32M |  819.2k |     76.8M |       8M |    768  M |
 * |         8M |    64M |    1.6M |    153.6M |      16M |   1536  M |
 * |        16M |   128M |    3.2M |    307.2M | infinity |  infinity |
 * +------------+--------+---------+-----------+----------+-----------+
 *
 * Table size	shows how many slots are in FIB table.
 * Memory	shows the bucket pointers on 64-bit systems. Add one byte
 *		per bucket for the hash lower bounds.
 * Min cnt	minimal number of nets in table of given size
 * Max cnt	maximal number of nets in table of given size
 * net + rte	memory eaten by 1 net and one route in it for min cnt and max cnt
 *
 * Example: If we have 750,000 network entries in a table:
 * * the table size may be 512k if we have never had more
 * * the table size may be 1M or 2M if we at least happened to have more
 * * 256k is too small, 8M is too big
 *
 * Large tables normally grow by two orders per rebuild. IP tables also
 * use three-order steps, leaving 1/4 occupancy above the 1/5 shrink
 * threshold. After shrinking two orders it is at most 4/5, below the
 * growth threshold of 2.
 *
 */


#define HASH_DEF_ORDER 10
#define HASH_HI_MARK * 2
#define HASH_HI_STEP 2
#define HASH_HI_MAX 24
#define HASH_LO_MARK / 5
#define HASH_LO_STEP 2
#define HASH_LO_MIN 10

/* Cross the middle range in two rebuilds instead of three. The last
 * step ends on the same order as ordinary fourfold growth. */
static inline uint
fib_growth_step(uint type, uint order)
{
  if (order < 12)
    return 1;
  if ((order == 14 || order == 17) && net_val_match(type, NB_IP))
    return 3;
  return HASH_HI_STEP;
}

/* A byte per bucket gives a lower bound on its first hash, comparing the
 * eight bits after the bucket index. Deleting the head can only increase
 * the minimum, so a stale bound merely causes an extra chain lookup. */
static inline byte *
fib_bounds(struct fib *fib)
{
  return (byte *) (fib->hash_table + fib->hash_size);
}

static inline byte
fib_tag(const struct fib *fib, u32 hash)
{
  return (hash << fib->hash_order) >> 24;
}

static void
fib_ht_alloc(struct fib *f)
{
  f->feed_order = 0;
  f->hash_size = 1 << f->hash_order;
  f->hash_shift = 32 - f->hash_order;
  if (f->hash_order >= HASH_HI_MAX)
    f->entries_max = ~0;
  else
    f->entries_max = f->hash_size HASH_HI_MARK;
  if (f->hash_order < HASH_LO_MIN + HASH_LO_STEP)
    f->entries_min = 0;
  else
    f->entries_min = f->hash_size HASH_LO_MARK;
  DBG("Allocating FIB hash of order %d: %d entries, %d low, %d high\n",
      f->hash_order, f->hash_size, f->entries_min, f->entries_max);
  f->hash_table = mb_alloc(f->fib_pool, f->hash_size * (sizeof(struct fib_node *) + 1));
  memset(fib_bounds(f), 0, f->hash_size);
}

static inline void
fib_ht_free(struct fib_node **h)
{
  mb_free(h);
}


/**
 * fib_init - initialize a new FIB
 * @f: the FIB to be initialized (the structure itself being allocated by the caller)
 * @p: pool to allocate the nodes in
 * @node_size: node size to be used (each node consists of a standard header &fib_node
 * followed by user data)
 * @hash_order: initial hash order (a binary logarithm of hash table size), 0 to use default order
 * (recommended)
 * @init: pointer a function to be called to initialize a newly created node
 *
 * This function initializes a newly allocated FIB and prepares it for use.
 */
void
fib_init(struct fib *f, pool *p, uint addr_type, uint node_size, uint node_offset, uint hash_order, fib_init_fn init)
{
  /* Ethernet-only MACs dominate bridge feeds. Longer EVPN keys still
   * need the variable-size allocator, including MACs with an IP. */
  uint addr_length = (addr_type == NET_EVPN) ? sizeof(net_addr_evpn_mac) : net_addr_length[addr_type];

  if (!hash_order)
    hash_order = HASH_DEF_ORDER;
  f->fib_pool = p;
  f->fib_slab = addr_length ? sl_new(p, node_size + addr_length) : NULL;
  f->addr_type = addr_type;
  f->node_size = node_size;
  f->node_offset = node_offset;
  f->hash_order = MIN(hash_order, HASH_HI_MAX);
  fib_ht_alloc(f);
  bzero(f->hash_table, f->hash_size * sizeof(struct fib_node *));
  f->entries = 0;
  f->entries_min = 0;
  f->init = init;
  memset(f->prefix_lengths, 0, sizeof(f->prefix_lengths));
}

/* Adjacent buckets already cover disjoint, ascending hash ranges. Only
 * follow a chain to its tail when another nonempty chain follows it. */
static void
fib_shrink(struct fib *table)
{
  /* Rejoin the even-order sequence without shrinking eightfold, which
   * would put the table close to another growth on modest churn. */
  const uint step = (table->hash_order == 17 && net_val_match(table->addr_type, NB_IP)) ? 1 : HASH_LO_STEP;
  const uint width = 1u << step;
  struct fib_node **old = table->hash_table;
  const byte *bounds = fib_bounds(table);
  table->hash_order -= step;
  fib_ht_alloc(table);

  for (uint index = 0; index < table->hash_size; index++)
  {
    uint start = index * width;
    struct fib_node *head = NULL;
    uint bound = 0;
    for (uint offset = width; offset--;)
    {
      struct fib_node *chain = old[start + offset];
      if (!chain)
        continue;

      if (head)
      {
        struct fib_node *tail = chain;
        while (tail->next)
          tail = tail->next;
        tail->next = head;
      }

      head = chain;
      /* The discarded bucket bits become the high bits of the tag.
       * A stale lower bound remains conservative after the shift. */
      bound = ((offset << 8) | bounds[start + offset]) >> step;
    }
    table->hash_table[index] = head;
    fib_bounds(table)[index] = bound;
  }
  fib_ht_free(old);
}

/* Bucket order is a prefix of the full hash order. Each child bucket
 * is one contiguous run, so only links crossing a boundary change. */
static inline void
fib_split_chain(struct fib *table, struct fib_node *node)
{
  struct fib_node *previous = NULL;
  uint last = ~0u;
  for (; node; node = node->next)
  {
    u32 hash = net_hash(node->addr);
    uint index = hash >> table->hash_shift;
    if (index != last)
    {
      if (previous)
        previous->next = NULL;
      table->hash_table[index] = node;
      fib_bounds(table)[index] = fib_tag(table, hash);
      last = index;
    }
    previous = node;
  }
}

static void
fib_expand(struct fib *table, uint step)
{
  struct fib_node **old = table->hash_table;
  uint count = table->hash_size;
  table->hash_order += step;
  fib_ht_alloc(table);
  memset(table->hash_table, 0, table->hash_size * sizeof(*table->hash_table));

  /* At normal growth there are two nodes per bucket on average. Fetch
   * both levels before splitting any of the chains in this block. */
  const uint width = 32;
  for (uint start = 0; start < count; start += width)
  {
    uint end = MIN(start + width, count);
    for (uint pos = start; pos < end; pos++)
      __builtin_prefetch(old[pos]);
    for (uint pos = start; pos < end; pos++)
      if (old[pos])
        __builtin_prefetch(old[pos]->next);
    for (uint pos = start; pos < end; pos++)
      fib_split_chain(table, old[pos]);
  }
  fib_ht_free(old);
}

static void
fib_grow(struct fib *table)
{
  uint order = table->hash_order;
  uint step = fib_growth_step(table->addr_type, order);
  if ((order >= 14) && (order + 2 * HASH_HI_STEP <= table->feed_order))
  {
    /* Only the destination's own growth triggers a rebuild. Never reserve
     * the full source size for a VRF that may import a small subset. */
    fib_expand(table, 2 * HASH_HI_STEP);
    /* Occupancy starts at 1/8. Avoid shrinking on the first withdrawal. */
    table->entries_min = table->entries / 2;
    return;
  }

  fib_expand(table, MIN(step, HASH_HI_MAX - order));
}

/* A known load needs just one allocation. Keep the smaller fourfold
 * steps here, as extra capacity cannot save intermediate rebuilds. */
void
fib_reserve(struct fib *fib, uint networks)
{
  if ((fib->hash_order >= HASH_HI_MAX) || (networks <= fib->entries_max + 1u))
    return;

  uint order = fib->hash_order;
  while ((order < HASH_HI_MAX) && (networks > ((1u << order) HASH_HI_MARK) + 1))
    order = MIN(order + (order < 12 ? 1 : HASH_HI_STEP), HASH_HI_MAX);

  if (fib->entries)
  {
    fib_expand(fib, order - fib->hash_order);
    return;
  }

  fib_ht_free(fib->hash_table);
  fib->hash_order = order;
  fib_ht_alloc(fib);
  memset(fib->hash_table, 0, fib->hash_size * sizeof(*fib->hash_table));
}

void
fib_reserve_empty(struct fib *fib, uint networks)
{
  if (!fib->entries)
    fib_reserve(fib, networks);
}

#define CAST(t) (const net_addr_##t *)

#define FIB_HASH(f,a,t) (net_hash_##t(CAST(t) a) >> f->hash_shift)

#define FIB_FIND(f,a,t)							\
  ({									\
    struct fib_node *e = f->hash_table[FIB_HASH(f, a, t)];		\
    while (e && !net_equal_##t(CAST(t) e->addr, CAST(t) a))		\
      e = e->next;							\
    fib_node_to_user(f, e);						\
  })

static inline u32
fib_hash(struct fib *f, const net_addr *a)
{
  /* Same as FIB_HASH() */
  return net_hash(a) >> f->hash_shift;
}

void *
fib_get_chain(struct fib *f, const net_addr *a)
{
  ASSERT(f->addr_type == a->type);

  struct fib_node *e = f->hash_table[fib_hash(f, a)];
  return e;
}

/**
 * fib_find - search for FIB node by prefix
 * @f: FIB to search in
 * @n: network address
 *
 * Search for a FIB node corresponding to the given prefix, return
 * a pointer to it or %NULL if no such node exists.
 */
void *
fib_find(struct fib *f, const net_addr *a)
{
  ASSERT(f->addr_type == a->type);

  switch (f->addr_type)
  {
  case NET_IP4: return FIB_FIND(f, a, ip4);
  case NET_IP6: return FIB_FIND(f, a, ip6);
  case NET_VPN4: return FIB_FIND(f, a, vpn4);
  case NET_VPN6: return FIB_FIND(f, a, vpn6);
  case NET_ROA4: return FIB_FIND(f, a, roa4);
  case NET_ROA6: return FIB_FIND(f, a, roa6);
  case NET_FLOW4: return FIB_FIND(f, a, flow4);
  case NET_FLOW6: return FIB_FIND(f, a, flow6);
  case NET_IP6_SADR: return FIB_FIND(f, a, ip6_sadr);
  case NET_ETH: return FIB_FIND(f, a, eth);
  case NET_MPLS: return FIB_FIND(f, a, mpls);
  case NET_ASPA: return FIB_FIND(f, a, aspa);
  case NET_EVPN: return FIB_FIND(f, a, evpn);
  case NET_NEIGHBOR: return FIB_FIND(f, a, nbr);
  default: bug("invalid type");
  }
}

/* Save the insertion point during lookup. Equal hashes can denote different
 * routes (e.g. ROAs with the same prefix), so search the entire equal run
 * but insert before it to preserve the order seen by suspended iterators. */
#define FIB_SLOT(type) do {                                              \
  const net_addr_##type *key = CAST(type) addr;                          \
  u32 hash = net_hash_##type(key);                                      \
  uint index = hash >> fib->hash_shift;                                 \
  struct fib_node **link = fib->hash_table + index;                      \
  byte *bound = fib_bounds(fib) + index;                                \
  byte tag = fib_tag(fib, hash);                                        \
  if (!*link || (tag < *bound))                                         \
  {                                                                     \
    *bound = tag;                                                       \
    *slot = link;                                                       \
    return NULL;                                                        \
  }                                                                     \
  for (struct fib_node *node = *link; node; node = node->next)           \
  {                                                                     \
    const net_addr_##type *current = CAST(type) node->addr;             \
    if (net_equal_##type(current, key))                                 \
      return fib_node_to_user(fib, node);                               \
    u32 order = net_hash_##type(current);                               \
    if (order > hash) break;                                            \
    if (order < hash) link = &node->next;                               \
  }                                                                     \
  *slot = link;                                                         \
  return NULL;                                                          \
} while (0)

static inline void *
fib_find_slot(struct fib *fib, const net_addr *addr, struct fib_node ***slot)
{
  switch (fib->addr_type)
  {
  case NET_IP4: FIB_SLOT(ip4);
  case NET_IP6: FIB_SLOT(ip6);
  case NET_VPN4: FIB_SLOT(vpn4);
  case NET_VPN6: FIB_SLOT(vpn6);
  case NET_ROA4: FIB_SLOT(roa4);
  case NET_ROA6: FIB_SLOT(roa6);
  case NET_FLOW4: FIB_SLOT(flow4);
  case NET_FLOW6: FIB_SLOT(flow6);
  case NET_IP6_SADR: FIB_SLOT(ip6_sadr);
  case NET_ETH: FIB_SLOT(eth);
  case NET_MPLS: FIB_SLOT(mpls);
  case NET_ASPA: FIB_SLOT(aspa);
  case NET_EVPN: FIB_SLOT(evpn);
  case NET_NEIGHBOR: FIB_SLOT(nbr);
  default: bug("invalid type");
  }
}

static inline int
fib_uses_slab(const struct fib *table, const net_addr *key)
{
  return table->fib_slab &&
    ((table->addr_type != NET_EVPN) || (key->length <= sizeof(net_addr_evpn_mac)));
}

/**
 * fib_get - find or create a FIB node
 * @f: FIB to work with
 * @n: network address
 *
 * Search for a FIB node corresponding to the given prefix and
 * return a pointer to it. If no such node exists, create it.
 */
void *
fib_get(struct fib *f, const net_addr *a)
{
  ASSERT(f->addr_type == a->type);
  struct fib_node **slot = NULL;
  void *b = fib_find_slot(f, a, &slot);
  if (b)
    return b;

  if (fib_uses_slab(f, a))
    b = sl_alloc(f->fib_slab);
  else
    b = mb_alloc(f->fib_pool, f->node_size + a->length);

  struct fib_node *e = fib_user_to_node(f, b);
  e->readers = NULL;
  net_copy(e->addr, a);
  e->next = *slot;
  *slot = e;
  /* Keep a conservative set until the last node disappears. A stale bit
   * only costs a probe, and deleting one of many peers cannot hide them. */
  f->prefix_lengths[a->pxlen >> 5] |= 1u << (a->pxlen & 31);

  memset(b, 0, f->node_offset);
  if (f->init)
    f->init(f, b);

  if (f->entries++ > f->entries_max)
    fib_grow(f);

  return b;
}

/**
 * fib_route - CIDR routing lookup
 * @f: FIB to search in
 * @n: network address
 *
 * Search for a FIB node with longest prefix matching the given
 * network, that is a node which a CIDR router would use for routing
 * that network.
 */
void *
fib_route(struct fib *f, const net_addr *n)
{
  ASSERT(f->addr_type == n->type);

  net_addr *n0 = alloca(n->length);
  net_copy(n0, n);

  int ipv4 = net_val_match(n->type, NB_IP4 | NB_VPN4 | NB_ROA4 | NB_FLOW4);
  if (!ipv4 && !net_val_match(n->type, NB_IP6 | NB_VPN6 | NB_ROA6 | NB_FLOW6))
    return NULL;

  int length = fib_prefix_length(f, n->pxlen);
  while (length >= 0)
  {
    n0->pxlen = length;
    if (ipv4)
      net_normalize_ip4((net_addr_ip4 *) n0);
    else
      net_normalize_ip6((net_addr_ip6 *) n0);

    void *match = fib_find(f, n0);
    if (match || !length)
      return match;
    length = fib_prefix_length(f, length - 1);
  }
  return NULL;
}


static inline void
fib_merge_readers(struct fib_iterator *i, struct fib_node *to)
{
  if (to)
    {
      struct fib_iterator *j = to->readers;
      if (!j)
	{
	  /* Fast path */
	  to->readers = i;
	  i->prev = (struct fib_iterator *) to;
	}
      else
	{
	  /* Really merging */
	  while (j->next)
	    j = j->next;
	  j->next = i;
	  i->prev = j;
	}
      while (i && i->node)
	{
	  i->node = NULL;
	  i = i->next;
	}
    }
  else					/* No more nodes */
    while (i)
      {
	i->prev = NULL;
	i = i->next;
      }
}

/**
 * fib_delete - delete a FIB node
 * @f: FIB to delete from
 * @E: entry to delete
 *
 * This function removes the given entry from the FIB,
 * taking care of all the asynchronous readers by shifting
 * them to the next node in the canonical reading order.
 */
void
fib_delete(struct fib *f, void *E)
{
  struct fib_node *e = fib_user_to_node(f, E);
  uint h = fib_hash(f, e->addr);
  struct fib_node **ee = f->hash_table + h;
  struct fib_iterator *it;

  while (*ee)
    {
      if (*ee == e)
	{
	  *ee = e->next;
	  if (it = e->readers)
	    {
	      struct fib_node *l = e->next;
	      while (!l)
		{
		  h++;
		  if (h >= f->hash_size)
		    break;
		  else
		    l = f->hash_table[h];
		}
	      fib_merge_readers(it, l);
	    }

	  if (fib_uses_slab(f, e->addr))
	    sl_free(E);
	  else
	    mb_free(E);

	  if (f->entries-- < f->entries_min)
	    fib_shrink(f);
	  if (!f->entries)
	    memset(f->prefix_lengths, 0, sizeof(f->prefix_lengths));
	  return;
	}
      ee = &((*ee)->next);
    }
  bug("fib_delete() called for invalid node");
}

/**
 * fib_free - delete a FIB
 * @f: FIB to be deleted
 *
 * This function deletes a FIB -- it frees all memory associated
 * with it and all its entries.
 */
void
fib_free(struct fib *f)
{
  fib_ht_free(f->hash_table);
  rfree(f->fib_slab);
}

void
fit_init(struct fib_iterator *i, struct fib *f)
{
  unsigned h;
  struct fib_node *n;

  i->efef = 0xff;
  for(h=0; h<f->hash_size; h++)
    if (n = f->hash_table[h])
      {
	i->prev = (struct fib_iterator *) n;
	if (i->next = n->readers)
	  i->next->prev = i;
	n->readers = i;
	i->node = n;
	return;
      }
  /* The fib is empty, nothing to do */
  i->prev = i->next = NULL;
  i->node = NULL;
}

struct fib_node *
fit_get(struct fib *f, struct fib_iterator *i)
{
  struct fib_node *n;
  struct fib_iterator *j, *k;

  if (!i->prev)
    {
      /* We are at the end */
      i->hash = ~0 - 1;
      return NULL;
    }
  if (!(n = i->node))
    {
      /* No node info available, we are a victim of merging. Try harder. */
      j = i;
      while (j->efef == 0xff)
	j = j->prev;
      n = (struct fib_node *) j;
    }
  j = i->prev;
  if (k = i->next)
    k->prev = j;
  j->next = k;
  i->hash = fib_hash(f, n->addr);
  return n;
}

void
fit_put(struct fib_iterator *i, struct fib_node *n)
{
  struct fib_iterator *j;

  i->node = n;
  if (j = n->readers)
    j->prev = i;
  i->next = j;
  n->readers = i;
  i->prev = (struct fib_iterator *) n;
}

void
fit_put_next(struct fib *f, struct fib_iterator *i, struct fib_node *n, uint hpos)
{
  if (n = n->next)
    goto found;

  while (++hpos < f->hash_size)
    if (n = f->hash_table[hpos])
      goto found;

  /* We are at the end */
  i->prev = i->next = NULL;
  i->node = NULL;
  return;

found:
  fit_put(i, n);
}

void
fit_put_end(struct fib_iterator *i)
{
  i->prev = i->next = NULL;
  i->node = NULL;
  i->hash = ~0 - 1;
}

void
fit_copy(struct fib *f, struct fib_iterator *dst, struct fib_iterator *src)
{
  struct fib_iterator *nxt = src->next;

  fit_get(f, dst);

  if (!src->prev)
  {
    /* We are at the end */
    fit_put_end(dst);
    return;
  }

  src->next = dst;
  dst->prev = src;

  dst->next = nxt;
  if (nxt)
    nxt->prev = dst;

  dst->node = src->node;
  dst->hash = src->hash;
}


#ifdef DEBUGGING

/**
 * fib_check - audit a FIB
 * @f: FIB to be checked
 *
 * This debugging function audits a FIB by checking its internal consistency.
 * Use when you suspect somebody of corrupting innocent data structures.
 */
void
fib_check(struct fib *f)
{
  uint i, ec, nulls;

  ec = 0;
  for(i=0; i<f->hash_size; i++)
    {
      struct fib_node *n;
      for(n=f->hash_table[i]; n; n=n->next)
	{
	  struct fib_iterator *j, *j0;
	  uint h0 = fib_hash(f, n->addr);
	  if (h0 != i)
	    bug("fib_check: mishashed %x->%x (order %d)", h0, i, f->hash_order);
	  j0 = (struct fib_iterator *) n;
	  nulls = 0;
	  for(j=n->readers; j; j=j->next)
	    {
	      if (j->prev != j0)
		bug("fib_check: iterator->prev mismatch");
	      j0 = j;
	      if (!j->node)
		nulls++;
	      else if (nulls)
		bug("fib_check: iterator nullified");
	      else if (j->node != n)
		bug("fib_check: iterator->node mismatch");
	    }
	  ec++;
	}
    }
  if (ec != f->entries)
    bug("fib_check: invalid entry count (%d != %d)", ec, f->entries);
  return;
}

/*
int
fib_histogram(struct fib *f)
{
  log(L_WARN "Histogram dump start %d %d", f->hash_size, f->entries);

  int i, j;
  struct fib_node *e;

  for (i = 0; i < f->hash_size; i++)
    {
      j = 0;
      for (e = f->hash_table[i]; e != NULL; e = e->next)
	j++;
      if (j > 0)
	log(L_WARN "Histogram line %d: %d", i, j);
    }

  log(L_WARN "Histogram dump end");
}
*/

#endif

#ifdef TEST

#include "lib/resource.h"

struct fib f;

void dump(char *m)
{
  uint i;

  debug("%s ... order=%d, size=%d, entries=%d\n", m, f.hash_order, f.hash_size, f.hash_size);
  for(i=0; i<f.hash_size; i++)
    {
      struct fib_node *n;
      struct fib_iterator *j;
      for(n=f.hash_table[i]; n; n=n->next)
	{
	  debug("%04x %08x %p %N", i, ipa_hash(n->prefix), n, n->addr);
	  for(j=n->readers; j; j=j->next)
	    debug(" %p[%p]", j, j->node);
	  debug("\n");
	}
    }
  fib_check(&f);
  debug("-----\n");
}

void init(struct fib_node *n)
{
}

int main(void)
{
  struct fib_node *n;
  struct fib_iterator i, j;
  ip_addr a;
  int c;

  log_init_debug(NULL);
  resource_init();
  fib_init(&f, &root_pool, sizeof(struct fib_node), 4, init);
  dump("init");

  a = ipa_from_u32(0x01020304); n = fib_get(&f, &a, 32);
  a = ipa_from_u32(0x02030405); n = fib_get(&f, &a, 32);
  a = ipa_from_u32(0x03040506); n = fib_get(&f, &a, 32);
  a = ipa_from_u32(0x00000000); n = fib_get(&f, &a, 32);
  a = ipa_from_u32(0x00000c01); n = fib_get(&f, &a, 32);
  a = ipa_from_u32(0xffffffff); n = fib_get(&f, &a, 32);
  dump("fill");

  fit_init(&i, &f);
  dump("iter init");

  fib_expand(&f, HASH_LO_STEP);
  dump("rehash up");

  fib_shrink(&f);
  dump("rehash down");

next:
  c = 0;
  FIB_ITERATE_START(&f, &i, z)
    {
      if (c)
	{
	  FIB_ITERATE_PUT(&i, z);
	  dump("iter");
	  goto next;
	}
      c = 1;
      debug("got %p\n", z);
    }
  FIB_ITERATE_END(z);
  dump("iter end");

  fit_init(&i, &f);
  fit_init(&j, &f);
  dump("iter init 2");

  n = fit_get(&f, &i);
  dump("iter step 2");

  fit_put(&i, n->next);
  dump("iter step 3");

  a = ipa_from_u32(0xffffffff); n = fib_get(&f, &a, 32);
  fib_delete(&f, n);
  dump("iter step 3");

  return 0;
}

#endif
