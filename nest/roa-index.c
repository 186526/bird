#include "nest/bird.h"
#include "nest/roa-index.h"
#include "nest/cli.h"
#include "lib/bitops.h"

#ifdef CONFIG_FAST_HELPERS
#define ROA_BUDGET (64u << 20)
#define ROA4_DIRECT_MIN (1u << 16)
#define ROA4_DIRECT_SIZE (65536u * sizeof(struct roa_node *))
#define ROA_INSERT_RESERVE 16384u

/* A partial stride terminates at the parent. The high bits of key are
 * compared against the address, including for queries shorter than a stride. */
struct vrp {
  u32 asn;
  byte maxlen, length, key, mask;
};

struct roa_node {
  u64 bitmap;
  struct roa_node **children;
  struct vrp *records;
  uint count;
};

struct roa_index {
  pool *pool;
  struct roa_node root;
  struct roa_node **direct4;
  uint bytes, peak, records;
};

struct roa_change {
  struct roa_index *index;
  const net_addr *prefix;
  struct vrp record;
  int insert;
};

struct roa_query {
  const net_addr *prefix;
  u32 asn;
  uint width;
};

static uint
roa_bits(const net_addr *prefix, uint pos, uint width)
{
  if (width == 8)
    return ip4_getbits(net4_prefix(prefix), pos, width);

  ip6_addr address = net6_prefix(prefix);
  uint first = MIN(width, 32 - pos % 32);
  uint rest = MIN(width - first, 128 - pos - first);
  uint value = ip6_getbits(address, pos, first) << (width - first);
  return rest ? value | ip6_getbits(address, pos + first, rest) : value;
}

static void *
resize(struct roa_index *index, void *data, uint from, uint to)
{
  index->bytes = index->bytes - from + to;
  index->peak = MAX(index->peak, index->bytes);
  if (!to)
  {
    mb_free(data);
    return NULL;
  }
  return data ? mb_realloc(data, to) : mb_allocz(index->pool, to);
}

static void
change_record(struct roa_change *change, struct roa_node *node, uint pos, uint width)
{
  struct vrp record = change->record;
  uint length = record.length - pos;
  record.mask = 0xff << (width - length);
  record.key = length ? roa_bits(change->prefix, pos, width) & record.mask : 0;
  uint bytes = node->count * sizeof(record);
  if (change->insert)
  {
    node->records = resize(change->index, node->records, bytes, bytes + sizeof(record));
    node->records[node->count++] = record;
    return;
  }

  for (uint slot = 0; slot < node->count; slot++)
  {
    struct vrp *current = &node->records[slot];
    if ((current->key == record.key) && (current->length == record.length) &&
        (current->asn == record.asn) && (current->maxlen == record.maxlen))
    {
      *current = node->records[--node->count];
      node->records = resize(change->index, node->records, bytes, bytes - sizeof(record));
      return;
    }
  }
  bug("Missing VRP in ROA index");
}

/* IPv4 allocates a direct 256-entry page only for populated subtrees.
 * IPv6 stores just the children selected by the stride bitmap. */
static struct roa_node *
add_child(struct roa_index *index, struct roa_node *node, uint key, uint width)
{
  if (width == 8)
  {
    if (!node->children)
      node->children = resize(index, NULL, 0, 256 * sizeof(*node->children));
    if (!node->children[key])
    {
      node->bitmap++;
      node->children[key] = resize(index, NULL, 0, sizeof(*node));
    }
    return node->children[key];
  }

  u64 bit = 1ULL << key;
  uint slot = u64_popcount(node->bitmap & (bit - 1));
  if (!(node->bitmap & bit))
  {
    uint count = u64_popcount(node->bitmap);
    uint size = sizeof(*node->children);
    node->children = resize(index, node->children, count * size, (count + 1) * size);
    memmove(node->children + slot + 1, node->children + slot, (count - slot) * size);
    node->children[slot] = resize(index, NULL, 0, sizeof(*node));
    node->bitmap |= bit;
  }
  return node->children[slot];
}

static void
drop_child(struct roa_index *index, struct roa_node *node, uint key, uint width)
{
  uint size = sizeof(*node->children);
  if (width == 8)
  {
    node->children[key] = resize(index, node->children[key], sizeof(*node), 0);
    if (!--node->bitmap)
      node->children = resize(index, node->children, 256 * size, 0);
    return;
  }

  u64 bit = 1ULL << key;
  uint slot = u64_popcount(node->bitmap & (bit - 1));
  uint count = u64_popcount(node->bitmap);
  resize(index, node->children[slot], sizeof(*node), 0);
  memmove(node->children + slot, node->children + slot + 1, (count - slot - 1) * size);
  node->children = resize(index, node->children, count * size, (count - 1) * size);
  node->bitmap &= ~bit;
}

static void
roa_update_node(struct roa_change *change, struct roa_node *node, uint pos, uint width)
{
  if (change->record.length <= pos + width)
    return change_record(change, node, pos, width);

  uint key = roa_bits(change->prefix, pos, width);
  struct roa_node *child = add_child(change->index, node, key, width);
  roa_update_node(change, child, pos + width, width);
  if (!child->count && !child->children)
    drop_child(change->index, node, key, width);

  /* Update the borrowed /16 pointer before the /8 page can disappear. */
  if (pos == 8 && change->index->direct4)
  {
    uint slot = ip4_getbits(net4_prefix(change->prefix), 0, 16);
    change->index->direct4[slot] = node->children ? node->children[key] : NULL;
  }
}

/* Only the sparse trie owns subtrees. The flat /16 directory bypasses both
 * root pages for long lookups and can be dropped without rebuilding the trie.
 * The two short strides keep one copy of each covering VRP, even for /0. */
static void
roa4_resize_directory(struct roa_index *index)
{
  if (index->direct4)
  {
    if (index->records < ROA4_DIRECT_MIN / 2 ||
        index->bytes > ROA_BUDGET - ROA_INSERT_RESERVE)
      index->direct4 = resize(index, index->direct4, ROA4_DIRECT_SIZE, 0);
    return;
  }

  if (index->records < ROA4_DIRECT_MIN ||
      index->bytes > ROA_BUDGET - ROA4_DIRECT_SIZE - 2 * ROA_INSERT_RESERVE)
    return;

  index->direct4 = resize(index, NULL, 0, ROA4_DIRECT_SIZE);
  if (index->root.children)
    for (uint high = 0; high < 256; high++)
    {
      struct roa_node *page = index->root.children[high];
      if (page && page->children)
        memcpy(index->direct4 + (high << 8), page->children, 256 * sizeof(*page->children));
    }
}

void
roa_index_update(rtable *table, const net *network)
{
  struct roa_index *index = table->roa_index;
  if (!index)
  {
    table->roa_index = index = mb_allocz(table->rp, sizeof(*index));
    index->pool = rp_new(table->rp, "VRP index");
  }
  if (!index->pool)
    return;

  const net_addr *prefix = network->n.addr;
  const net_addr_roa4 *v4 = (const void *) prefix;
  const net_addr_roa6 *v6 = (const void *) prefix;
  int ipv4 = prefix->type == NET_ROA4;
  struct roa_change change = {
    .index = index, .prefix = prefix, .insert = rte_is_valid(network->routes),
    .record = { ipv4 ? v4->asn : v6->asn, ipv4 ? v4->max_pxlen : v6->max_pxlen, prefix->pxlen, 0, 0 },
  };

  /* Reserve enough for the largest insertion before mutating any node.
   * Once dropped, never answer from a partially rebuilt index. */
  if (change.insert && (index->bytes > ROA_BUDGET - ROA_INSERT_RESERVE))
  {
    rfree(index->pool);
    index->pool = NULL;
    index->direct4 = NULL;
    index->bytes = index->records = 0;
    return;
  }
  roa_update_node(&change, &index->root, 0, ipv4 ? 8 : 6);
  index->records += change.insert ? 1 : -1;
  if (ipv4)
    roa4_resize_directory(index);
}

static int
roa_check_strides(const struct roa_node *node, const struct roa_query *query, uint pos, uint limit)
{
  const net_addr *prefix = query->prefix;
  uint width = query->width;
  int result = ROA_UNKNOWN;
  for (; node; pos += width)
  {
    uint key = roa_bits(prefix, pos, width);
    for (uint slot = 0; slot < node->count; slot++)
    {
      const struct vrp *record = &node->records[slot];
      if ((record->length > prefix->pxlen) || ((key & record->mask) != record->key))
        continue;
      if (query->asn && (record->asn == query->asn) && (prefix->pxlen <= record->maxlen))
        return ROA_VALID;
      result = ROA_INVALID;
    }
    if (!node->children || (limit <= pos + width))
      break;
    if (width == 8)
      node = node->children[key];
    else
    {
      u64 bit = 1ULL << key;
      if (!(node->bitmap & bit))
        break;
      node = node->children[u64_popcount(node->bitmap & (bit - 1))];
    }
  }
  return result;
}

const void *
roa_prefetch_target(const rtable *table, const net_addr *prefix)
{
  const struct roa_index *index = table->roa_index;
  if (!index || !index->pool) return table;
  if (prefix->type == NET_IP4 && index->direct4 && prefix->pxlen > 16)
    return index->direct4 + ip4_getbits(net4_prefix(prefix), 0, 16);
  if (prefix->type == NET_IP6 && table->addr_type == NET_ROA6 && index->root.children)
  {
    u64 bit = 1ULL << roa_bits(prefix, 0, 6);
    if (index->root.bitmap & bit)
      return index->root.children[u64_popcount(index->root.bitmap & (bit - 1))];
  }
  return &index->root;
}

int
roa_index_check(rtable *table, const net_addr *prefix, u32 asn)
{
  const struct roa_index *index = table->roa_index;
  if (!index || !index->pool)
    return -1;
  const struct roa_query query = { prefix, asn, prefix->type == NET_IP4 ? 8 : 6 };
  if (!index->direct4 || prefix->pxlen <= 16)
    return roa_check_strides(&index->root, &query, 0, prefix->pxlen);

  uint slot = ip4_getbits(net4_prefix(prefix), 0, 16);
  int result = roa_check_strides(index->direct4[slot], &query, 16, prefix->pxlen);
  if (result == ROA_VALID)
    return result;

  /* A less specific VRP may authorize an otherwise invalid announcement.
   * Limit the walk to /16 without changing the max-length comparison. */
  int covering = roa_check_strides(&index->root, &query, 0, 16);
  return covering == ROA_UNKNOWN ? result : covering;
}

void
roa_index_show(struct cli *session)
{
  rtable *table;
  node *link;
  WALK_LIST2(table, link, routing_tables, n)
  {
    const struct roa_index *index = table->roa_index;
    if (index)
      cli_printf(session, -1018, "ROA index %s: %u records, %u bytes, peak %u, budget %u, evictions %u, direct /16 %u",
                 table->name, index->records, index->bytes, index->peak, ROA_BUDGET, !index->pool,
                 index->direct4 ? (uint) ROA4_DIRECT_SIZE : 0);
  }
}
#endif
