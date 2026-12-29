/* BIRD -- channel-local unicast transmit queue
 *
 * Copyright (c) 2026 BIRD contributors
 * Can be freely distributed and used under the terms of the GNU GPL.
 */

#include <stdlib.h>
#include "nest/bird.h"
#include "nest/iface.h"
#include "nest/protocol.h"
#include "nest/route.h"
#include "nest/attrs.h"
#include "conf/conf.h"
#include "lib/string.h"
#include "bgp.h"
#include "txqueue.h"

#define TX_CHUNK 256
#define TX_SENT 255

/* Zero is the end of either chain. A replaced item stays in its original
 * bucket until skipped. A sent item stays in the hash until swept. Neither
 * kind of tombstone belongs to both lists, so a free slot is never aliased. */
struct tx_item {
  u32 next, chain;
  byte net[];
};

_Static_assert(sizeof(struct tx_item) + sizeof(net_addr_ip4) == 16, "IPv4 queue item layout");

struct bgp_txq {
  resource resource;
  byte **chunks;
  u32 *heads;
  byte *tags;
  uint allocated, used, stride, mask, free, high, live, garbage;
  uint sweep;
  u32 max_net_hash;
  struct bgp_bucket *cursor;
  uint prev;
};

static inline struct tx_item *
tx_at(struct bgp_txq *queue, uint index)
{
  index--;
  return (void *) (queue->chunks[index / TX_CHUNK] + (index % TX_CHUNK) * queue->stride);
}

static inline uint
tx_hash(u32 hash)
{
  return u32_hash(hash ^ (hash >> 16));
}

static inline void
tx_recycle(struct bgp_txq *queue, uint index)
{
  struct tx_item *item = tx_at(queue, index);
  item->chain = queue->free;
  queue->free = index;
  queue->garbage--;
}

static void
tx_drop_chunk(struct bgp_txq *queue)
{
  byte *chunk = queue->chunks[--queue->used];
  if (TX_CHUNK * queue->stride == page_size)
    free_page(chunk);
  else
    xfree(chunk);
}

static void
tx_destroy(resource *resource)
{
  struct bgp_txq *queue = (void *) resource;
  while (queue->used)
    tx_drop_chunk(queue);
  xfree(queue->chunks);
}

static struct resmem
tx_memsize(resource *res)
{
  struct bgp_txq *queue = (void *) res;
  return (struct resmem) {
    .effective = sizeof(*queue) + queue->used * TX_CHUNK * queue->stride +
                 queue->allocated * sizeof(byte *),
    .overhead = 2 * ALLOC_OVERHEAD,
  };
}

static void
tx_dump(struct dump_request *dreq, resource *res)
{
  struct bgp_txq *queue = (void *) res;
  RDUMP("(%u pending, %u blocks)\n", queue->live, queue->used);
}

static const struct resclass tx_class = {
  .name = "BGP TX", .size = sizeof(struct bgp_txq),
  .free = tx_destroy, .dump = tx_dump, .memsize = tx_memsize,
};

/* A stale bit can only force a full comparison. Clear bits on rebuild
 * or full drain, never on removal of one member of a collision chain. */
static inline byte
tx_tag(u32 hash)
{
  return 1u << (hash >> 29);
}

static void
tx_heads(struct bgp_channel *channel, uint size)
{
  struct bgp_txq *queue = channel->txq;
  queue->mask = size - 1;
  queue->heads = mb_allocz(channel->pool, size * (sizeof(u32) + 1));
  queue->tags = (byte *) (queue->heads + size);
}

void
bgp_tx_init(struct bgp_channel *channel)
{
  struct bgp_txq *queue = ralloc(channel->pool, &tx_class);
  queue->stride = 8 + net_addr_length[channel->c.net_type];
  channel->txq = queue;
  tx_heads(channel, TX_CHUNK);
  queue->allocated = 4;
  queue->chunks = xmalloc(queue->allocated * sizeof(byte *));
}

void
bgp_tx_free(struct bgp_channel *channel)
{
  mb_free(channel->txq->heads);
  rfree(channel->txq);
  channel->txq = NULL;
}

uint
bgp_tx_bytes(struct bgp_channel *channel)
{
  struct bgp_txq *queue = channel->txq;
  if (!queue)
    return HASH_SIZE(channel->prefix_hash) * sizeof(void *) +
      channel->prefix_hash.count * (sizeof(struct bgp_prefix) + net_addr_length[channel->c.net_type]);

  return sizeof(*queue) + queue->allocated * sizeof(void *) +
    (queue->mask + 1) * (sizeof(u32) + 1) + queue->used * TX_CHUNK * queue->stride;
}

void
bgp_tx_reset(struct bgp_channel *channel)
{
  struct bgp_txq *queue = channel->txq;
  if (!queue || !queue->high)
    return;

  ASSERT_DIE(!queue->live);
  while (queue->used > 1)
    tx_drop_chunk(queue);
  if (queue->mask >= 2 * TX_CHUNK)
  {
    mb_free(queue->heads);
    tx_heads(channel, TX_CHUNK);
  }
  else
    memset(queue->heads, 0, (queue->mask + 1) * (sizeof(u32) + 1));

  queue->free = queue->high = queue->garbage = queue->sweep = queue->prev = 0;
  queue->max_net_hash = 0;
  queue->cursor = NULL;
}

static void
tx_grow(struct bgp_channel *channel)
{
  struct bgp_txq *queue = channel->txq;
  if (queue->used == queue->allocated)
  {
    queue->allocated *= 2;
    queue->chunks = xrealloc(queue->chunks, queue->allocated * sizeof(byte *));
  }
  uint bytes = TX_CHUNK * queue->stride;
  queue->chunks[queue->used++] = (bytes == page_size) ? alloc_page() : xmalloc(bytes);
}

static inline void
tx_reindex(struct bgp_txq *queue, struct tx_item *item, uint index)
{
  u32 hash = tx_hash(net_hash((const net_addr *) item->net));
  uint slot = (hash >> 8) & queue->mask;
  queue->tags[slot] |= tx_tag(hash);
  item->chain = queue->heads[slot];
  queue->heads[slot] = index;
}

static void
tx_resize(struct bgp_channel *channel)
{
  struct bgp_txq *queue = channel->txq;
  uint size = queue->mask + 1;
  u32 *old = queue->heads;
  tx_heads(channel, size * 2);
  /* With every allocated index live, the chunks themselves enumerate the
   * hash members. Rebuild in storage order without following old chains. */
  if (queue->live == queue->high)
  {
    for (uint index = 1; index <= queue->high; index++)
      tx_reindex(queue, tx_at(queue, index), index);
    mb_free(old);
    return;
  }

  for (uint pos = 0; pos < size; pos++)
    for (uint index = old[pos], next; index; index = next)
    {
      struct tx_item *item = tx_at(queue, index);
      next = item->chain;
      if (item->net[0] == TX_SENT)
      {
        tx_recycle(queue, index);
        continue;
      }
      tx_reindex(queue, item, index);
    }
  mb_free(old);
}

/* Reclaim dead records during prolonged backpressure, even if no bucket
 * drains. A non-mutating peek must preserve the cursor across notifications. */
static void
tx_sweep(struct bgp_channel *channel)
{
  struct bgp_txq *queue = channel->txq;
  for (uint step = 0; step < 16; step++)
  {
    u32 *link = &queue->heads[queue->sweep++ & queue->mask];
    while (*link)
    {
      uint index = *link;
      struct tx_item *item = tx_at(queue, index);
      if (item->net[0] != TX_SENT)
      {
        link = &item->chain;
        continue;
      }
      *link = item->chain;
      tx_recycle(queue, index);
    }
  }

  for (uint step = 0; step < 64; step++)
  {
    struct bgp_bucket *bucket = queue->cursor;
    if (!bucket)
    {
      bucket = channel->withdraw_bucket ?: HEAD(channel->bucket_queue);
      if (!channel->withdraw_bucket && EMPTY_LIST(channel->bucket_queue))
        return;
      queue->cursor = bucket;
      queue->prev = 0;
    }
    u32 *link = queue->prev ? &tx_at(queue, queue->prev)->next : &bucket->first;
    if (!*link)
    {
      struct bgp_bucket *next = bucket == channel->withdraw_bucket ?
        HEAD(channel->bucket_queue) : NODE_NEXT(bucket);
      queue->cursor = NODE_VALID(next) ? next : NULL;
      queue->prev = 0;
      if (!queue->cursor)
        break;
      continue;
    }
    uint index = *link;
    struct tx_item *item = tx_at(queue, index);
    if (item->net[0])
      queue->prev = index;
    else
    {
      *link = item->next;
      if (!*link)
        bucket->last = queue->prev;
      tx_recycle(queue, index);
    }
  }
}

static inline void
tx_append(struct bgp_bucket *bucket, uint index)
{
  if (bucket->last)
    tx_at(bucket->queue, bucket->last)->next = index;
  else
    bucket->first = index;
  bucket->last = index;
}

void
bgp_tx_put(struct bgp_channel *channel, struct bgp_bucket *bucket, const net_addr *net)
{
  struct bgp_txq *queue = channel->txq;
  if ((queue->high >= 512) && (queue->garbage > queue->high / 2))
    tx_sweep(channel);
  if (queue->live >= 3 * (queue->mask + 1))
    tx_resize(channel);

  /* FIB walks visit prefixes in hash order. A strict new maximum cannot
   * match any queued prefix, even if unrelated updates interleave. Keep
   * indexing every item for later replacements and equal-hash keys. */
  u32 key = net_hash(net);
  int new_max = key > queue->max_net_hash;
  if (new_max)
    queue->max_net_hash = key;

  u32 hash = tx_hash(key);
  uint slot = (hash >> 8) & queue->mask;
  u32 *head = &queue->heads[slot];
  byte tag = tx_tag(hash);
  int possible = !new_max && (queue->tags[slot] & tag);
  queue->tags[slot] |= tag;
  for (u32 *link = head; possible && *link; )
  {
    struct tx_item *old = tx_at(queue, *link);
    if ((old->net[0] != TX_SENT) && net_equal((const net_addr *) old->net, net))
    {
      *link = old->chain;
      old->net[0] = 0;
      queue->live--;
      queue->garbage++;
      break;
    }
    link = &old->chain;
  }

  uint index = queue->free;
  if (index)
    queue->free = tx_at(queue, index)->chain;
  else
  {
    if (queue->high == TX_CHUNK * queue->used)
      tx_grow(channel);
    index = ++queue->high;
  }

  struct tx_item *item = tx_at(queue, index);
  item->next = 0;
  item->chain = *head;
  *head = index;
  memcpy(item->net, net, net->length);
  tx_append(bucket, index);
  queue->live++;
}

int
bgp_tx_empty(struct bgp_bucket *bucket)
{
  struct bgp_txq *queue = bucket->queue;
  while (bucket->first)
  {
    uint index = bucket->first;
    struct tx_item *item = tx_at(queue, index);
    if (item->net[0])
      return 0;
    if ((queue->cursor == bucket) && (queue->prev == index))
      queue->prev = 0;
    bucket->first = item->next;
    tx_recycle(queue, index);
  }
  if (queue->cursor == bucket)
    queue->cursor = NULL;
  bucket->last = 0;
  return 1;
}

uint
bgp_bucket_pending(struct bgp_bucket *bucket)
{
  uint count = 0;
  if (bucket->compact)
    for (uint index = bucket->first; index; index = tx_at(bucket->queue, index)->next)
      count += !!tx_at(bucket->queue, index)->net[0];
  else
  {
    node *entry;
    WALK_LIST(entry, bucket->prefixes)
      count++;
  }
  return count;
}

uint
bgp_tx_encode(struct bgp_bucket *bucket, byte *dest, uint size, uint reserve)
{
  struct bgp_txq *queue = bucket->queue;
  byte *start = dest;
  while ((size >= reserve) && !bgp_tx_empty(bucket))
  {
    uint index = bucket->first;
    struct tx_item *item = tx_at(queue, index);
    uint length = (item->net[1] + 7) / 8;
    *dest++ = item->net[1];
    if (item->net[0] == NET_IP4)
    {
      ip4_addr prefix = ip4_hton(((net_addr_ip4 *) item->net)->prefix);
      memcpy(dest, &prefix, length);
    }
    else
    {
      ip6_addr prefix = ip6_hton(((net_addr_ip6 *) item->net)->prefix);
      memcpy(dest, &prefix, length);
    }
    dest += length;
    size -= length + 1;
    item->net[0] = TX_SENT;
    if ((queue->cursor == bucket) && (queue->prev == index))
      queue->prev = 0;
    bucket->first = item->next;
    queue->live--;
    queue->garbage++;
  }
  if (!bucket->first)
    bucket->last = 0;
  return dest - start;
}

void
bgp_tx_withdraw(struct bgp_channel *channel, struct bgp_bucket *bucket)
{
  struct bgp_txq *queue = channel->txq;
  struct bgp_bucket *withdraw = channel->withdraw_bucket;
  while (!bgp_tx_empty(bucket))
  {
    uint index = bucket->first;
    struct tx_item *item = tx_at(bucket->queue, index);
    log(L_ERR "%s: - withdrawing %N", channel->c.proto->name, item->net);
    if ((queue->cursor == bucket) && (queue->prev == index))
      queue->prev = 0;
    bucket->first = item->next;
    item->next = 0;
    tx_append(withdraw, index);
  }
}
