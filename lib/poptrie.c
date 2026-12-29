/*
 *	BIRD -- Read-only indexes for large prefix sets
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "nest/bird.h"
#include "lib/bitops.h"
#include "lib/resource.h"
#include "lib/poptrie.h"
#include "filter/filter.h"
#include "filter/data.h"

struct prefix_index {
  size_t size;
  uint shift4;
  union {
    struct entry4 *root4;
    struct level6 *root6;
  };
};

struct index_pool {
  linpool *pool;
  size_t remaining;
};

static void *
reserve_index(struct index_pool *pool, size_t bytes)
{
  if (bytes > pool->remaining)
    return NULL;

  pool->remaining -= bytes;
  return lp_allocz(pool->pool, bytes);
}

/*
 * IPv4: medium sets skip the first 12 bits without allocating /24 pages.
 * Large sets use a /16 table, optional /24 pages and bitmaps of exact /32
 * decisions. The ordinary walk handles sparse tails and short queries.
 */
struct entry4 {
  const struct f_trie_node4 *frame;
  ip4_addr accept;
  union {
    struct entry4 *page;
    u64 *hosts;
  };
};

/* At a table boundary all skipped local bits refer to shorter lengths. */
static struct entry4
advance4(struct entry4 entry, ip4_addr addr, uint depth)
{
  const struct f_trie_node4 *node = entry.frame;
  while (node && node->plen < depth)
  {
    if (!ip4_prefix_equal(node->addr, addr, node->plen))
    {
      node = NULL;
      break;
    }
    entry.accept = ip4_or(entry.accept, node->accept);
    node = node->c[ip4_getbits(addr, node->plen, TRIE_STEP)];
  }
  /* A compressed edge can cross the page boundary without branching.
   * Only one of the covered slots can lead to the descendant. */
  entry.frame = node && ip4_prefix_equal(node->addr, addr, depth) ? node : NULL;
  entry.page = NULL;
  return entry;
}

static int
branching4(const struct f_trie_node4 *node, uint depth)
{
  if (!node || (node->plen >= depth))
    return 0;

  uint children = 0;
  for (uint slot = 0; slot < ARRAY_SIZE(node->c); slot++)
    if (node->c[slot] && (++children >= 2))
      return 1;
  return 0;
}

static u64 *
build_hosts(struct index_pool *pool, struct entry4 entry, u32 prefix)
{
  u64 *bitmap = reserve_index(pool, 4 * sizeof(u64));
  if (!bitmap)
    return NULL;

  for (uint low = 0; low < 256; low++)
  {
    ip4_addr addr = ip4_from_u32(prefix | low);
    struct entry4 leaf = advance4(entry, addr, 32);
    const struct f_trie_node4 *node = leaf.frame;
    if (ip4_getbit(leaf.accept, 31) ||
	(node && ip4_equal(node->addr, addr) &&
	 ((node->local & 2) || ip4_getbit(node->accept, 31))))
      bitmap[low / 64] |= 1ULL << (low % 64);
  }
  return bitmap;
}

static struct entry4 *
build_page(struct index_pool *pool, struct entry4 entry, u32 base)
{
  struct entry4 *page = reserve_index(pool, 256 * sizeof(*page));
  if (!page)
    return NULL;

  for (uint slot = 0; slot < 256; slot++)
  {
    u32 prefix = base | (slot << 8);
    page[slot] = advance4(entry, ip4_from_u32(prefix), 24);
    if (branching4(page[slot].frame, 32))
      page[slot].hosts = build_hosts(pool, page[slot], prefix);
  }
  return page;
}

static struct entry4 *
build4(struct index_pool *pool, const struct f_trie_node4 *root, uint depth)
{
  uint slots = 1u << depth;
  struct entry4 *table = reserve_index(pool, slots * sizeof(*table));
  if (!table)
    return NULL;

  struct entry4 start = { .frame = root };
  for (uint slot = 0; slot < slots; slot++)
  {
    u32 base = slot << (32 - depth);
    table[slot] = advance4(start, ip4_from_u32(base), depth);
    if (depth == 16 && branching4(table[slot].frame, 24))
      table[slot].page = build_page(pool, table[slot], base);
  }
  return table;
}

static inline const struct entry4 *
root_entry4(const struct prefix_index *index, ip4_addr addr)
{
  return index->root4 + (_I(addr) >> index->shift4);
}

int
poptrie4_lookup(const struct prefix_index *index, ip4_addr addr, uint plen,
		const struct f_trie_node4 **frame)
{
  const struct entry4 *entry = root_entry4(index, addr);
  if ((plen >= 24) && entry->page)
  {
    entry = entry->page + ip4_getbits(addr, 16, 8);
    if ((plen == 32) && entry->hosts)
    {
      uint low = _I(addr) & 255;
      *frame = NULL;
      return (entry->hosts[low / 64] >> (low % 64)) & 1;
    }
  }

  *frame = entry->frame;
  return ip4_getbit(entry->accept, plen - 1);
}

/*
 * IPv6: two successive 6-bit ranks consume a whole number of original
 * trie steps, for both 4-way and 16-way tries. Store only paths crossing
 * the 12-bit boundary. A missing rank resumes the original walk, as a
 * shorter prefix on that path could still admit the requested length.
 */
struct entry6 {
  const struct f_trie_node6 *frame;
  struct level6 *next;
  ip6_addr accept;
};

struct bucket6 {
  u64 slots;
  uint first;
};

struct level6 {
  u64 groups;
  struct entry6 *entries;
  struct bucket6 buckets[];
};

struct span6 {
  uint base;
  uint count;
  u64 groups;
  struct level6 *level;
};

/* ip6_getbits() reads a single 32-bit word. */
static inline uint
window6(ip6_addr addr, uint base)
{
  uint width = 32 - (base % 32);
  if (width >= 12)
    return ip6_getbits(addr, base, 12);

  return (ip6_getbits(addr, base, width) << (12 - width)) |
    ip6_getbits(addr, base + width, 12 - width);
}

static inline uint
rank6(u64 bitmap, u64 bit)
{
  return u64_popcount(bitmap & (bit - 1));
}

static void
collect6(struct span6 *span, const struct f_trie_node6 *node, ip6_addr accept)
{
  if (node->plen < span->base + 12)
  {
    accept = ip6_or(accept, node->accept);
    for (uint slot = 0; slot < ARRAY_SIZE(node->c); slot++)
      if (node->c[slot])
	collect6(span, node->c[slot], accept);
    return;
  }

  uint key = window6(node->addr, span->base);
  u64 group = 1ULL << (key >> 6);
  span->groups |= group;
  if (span->level)
  {
    /* Walking children in address order gives increasing ranks. */
    struct bucket6 *bucket = &span->level->buckets[rank6(span->groups, group)];
    if (!bucket->slots)
      bucket->first = span->count;
    bucket->slots |= 1ULL << (key & 63);
    span->level->entries[span->count] = (struct entry6) { .frame = node, .accept = accept };
  }
  span->count++;
}

static struct level6 *
build6(struct index_pool *pool, const struct f_trie_node6 *root)
{
  if (root->plen > 116)
    return NULL;

  struct span6 span = { .base = root->plen };
  collect6(&span, root, IP6_NONE);
  if (!span.count)
    return NULL;

  size_t head = sizeof(struct level6) + u64_popcount(span.groups) * sizeof(struct bucket6);
  struct level6 *level = reserve_index(pool, head + span.count * sizeof(struct entry6));
  if (!level)
    return NULL;

  level->entries = (struct entry6 *) ((byte *) level + head);
  level->groups = span.groups;
  span.level = level;
  span.count = 0;
  collect6(&span, root, IP6_NONE);

  for (uint pos = 0; pos < span.count; pos++)
    level->entries[pos].next = build6(pool, level->entries[pos].frame);

  return level;
}

static inline const struct entry6 *
lookup_entry6(const struct level6 *level, uint key)
{
  u64 group = 1ULL << (key >> 6);
  if (!(level->groups & group))
    return NULL;

  const struct bucket6 *bucket = &level->buckets[rank6(level->groups, group)];
  u64 bit = 1ULL << (key & 63);
  if (!(bucket->slots & bit))
    return NULL;

  return &level->entries[bucket->first + rank6(bucket->slots, bit)];
}

/* Prefetch the first address-dependent entry without walking the cold path. */
const void *
trie_prefetch_target(const struct f_trie *trie, const net_addr *net)
{
  if (net->pxlen < TRIE_STEP)
    return &trie->root;

  if (trie->ipv4 == 1 && (net->type == NET_IP4 || net->type == NET_VPN4 || net->type == NET_ROA4))
  {
    ip4_addr addr = net4_prefix(net);
    if (trie->index && net->pxlen >= 16)
      return root_entry4(trie->index, addr);
    const struct f_trie_node4 *root = &trie->root.v4;
    return root->c[ip4_getbits(addr, 0, TRIE_STEP)] ?: root;
  }

  if (trie->ipv4 == 0 && (net->type == NET_IP6 || net->type == NET_VPN6 || net->type == NET_ROA6))
  {
    ip6_addr addr = net6_prefix(net);
    if (trie->index && net->pxlen >= 12)
    {
      const struct entry6 *entry = lookup_entry6(trie->index->root6, window6(addr, 0));
      if (entry) return entry;
    }
    const struct f_trie_node6 *root = &trie->root.v6;
    return root->c[ip6_getbits(addr, 0, TRIE_STEP)] ?: root;
  }

  return &trie->root;
}

int
poptrie6_lookup(const struct prefix_index *index, ip6_addr addr, uint plen,
		const struct f_trie_node6 **frame)
{
  const struct level6 *level = index->root6;
  while (level && (plen >= (*frame)->plen + 12u))
  {
    /* Compressed paths may skip bits between two indexed windows. */
    if (!ip6_prefix_equal((*frame)->addr, addr, (*frame)->plen))
    {
      *frame = NULL;
      break;
    }

    const struct entry6 *entry = lookup_entry6(level, window6(addr, (*frame)->plen));
    if (!entry)
      break;

    if (ip6_getbit(entry->accept, plen - 1))
      return 1;
    *frame = entry->frame;
    level = entry->next;
  }
  return 0;
}

size_t
trie_index_size(const struct f_trie *trie)
{
  return trie->index ? trie->index->size : 0;
}

void
trie_index_build_limit(struct f_trie *trie, size_t budget)
{
#ifndef CONFIG_FAST_HELPERS
  return;
#endif
  const uint threshold = trie->ipv4 ? POPTRIE4_MIN_PREFIXES : POPTRIE6_MIN_PREFIXES;
  if (trie->index || trie->entry_count < threshold || budget <= sizeof(struct prefix_index))
    return;

  budget = MIN(budget, POPTRIE_MAX_BYTES);
  struct index_pool pool = { trie->lp, budget - sizeof(struct prefix_index) };
  struct prefix_index index = {};
  if (trie->ipv4)
  {
    uint depth = trie->entry_count < POPTRIE4_PAGED_PREFIXES ? 12 : 16;
    index.shift4 = 32 - depth;
    index.root4 = build4(&pool, &trie->root.v4, depth);
    if (!index.root4)
      return;
  }
  else
  {
    index.root6 = build6(&pool, &trie->root.v6);
    if (!index.root6)
      return;
  }
  index.size = budget - pool.remaining;
  trie->index = lp_alloc(trie->lp, sizeof(index));
  *trie->index = index;
}

void
trie_index_build(struct f_trie *trie)
{
  trie_index_build_limit(trie, POPTRIE_MAX_BYTES);
}
