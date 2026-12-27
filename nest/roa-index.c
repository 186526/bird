#include "nest/bird.h"
#include "nest/roa-index.h"
#include "nest/cli.h"
#include "lib/bitops.h"

#ifdef CONFIG_FAST_HELPERS
#define ROA_BUDGET (64u << 20)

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
  uint bytes, peak, records;
};

struct roa_change {
  struct roa_index *index;
  const net_addr *prefix;
  struct vrp record;
  int insert;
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
  if (change.insert && (index->bytes > ROA_BUDGET - 16384))
  {
    rfree(index->pool);
    index->pool = NULL;
    index->bytes = index->records = 0;
    return;
  }
  roa_update_node(&change, &index->root, 0, ipv4 ? 8 : 6);
  index->records += change.insert ? 1 : -1;
}

int
roa_index_check(rtable *table, const net_addr *prefix, u32 asn)
{
  if (!table->roa_index || !table->roa_index->pool)
    return -1;

  const struct roa_node *node = &table->roa_index->root;
  uint width = prefix->type == NET_IP4 ? 8 : 6;
  int result = ROA_UNKNOWN;
  for (uint pos = 0; node; pos += width)
  {
    uint key = roa_bits(prefix, pos, width);
    for (uint slot = 0; slot < node->count; slot++)
    {
      const struct vrp *record = &node->records[slot];
      if ((record->length > prefix->pxlen) || ((key & record->mask) != record->key))
        continue;
      if (asn && (record->asn == asn) && (prefix->pxlen <= record->maxlen))
        return ROA_VALID;
      result = ROA_INVALID;
    }
    if (!node->children || (prefix->pxlen <= pos + width))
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

void
roa_index_show(struct cli *session)
{
  rtable *table;
  node *link;
  WALK_LIST2(table, link, routing_tables, n)
  {
    const struct roa_index *index = table->roa_index;
    if (index)
      cli_printf(session, -1018, "ROA index %s: %u records, %u bytes, peak %u, budget %u, evictions %u",
                 table->name, index->records, index->bytes, index->peak, ROA_BUDGET, !index->pool);
  }
}
#endif
