/* Run with bash test/txqueue_collision.sh after building bird. */
#include <assert.h>
#include <stdio.h>
#include "proto/bgp/attrs.c"
#include "proto/bgp/txqueue.c"
#include "sysdep/unix/unix.h"
#include "lib/unaligned.h"

static net_addr_union
network(uint family, u32 id)
{
  net_addr_union address;
  if (family == NET_IP4)
    address.ip4 = NET_ADDR_IP4(_MI4(id), 32);
  else
    address.ip6 = NET_ADDR_IP6(_MI6(id, 0, 0, 0), 128);
  return address;
}

static u32
find_collision(const net_addr *first)
{
  u32 target = tx_hash(net_hash(first));
  for (u32 id = 2; id < (1u << 24); id++)
  {
    net_addr_union candidate = network(first->type, id);
    u32 hash = tx_hash(net_hash(&candidate.n));
    /* Require the collision to survive two doublings of the slot count. */
    if ((tx_tag(hash) == tx_tag(target)) &&
        !(((hash ^ target) >> 8) & (4 * TX_CHUNK - 1)))
      return id;
  }
  abort();
}

static void
expect_prefix(struct bgp_bucket *bucket, uint family, u32 id)
{
  byte wire[17], expected[17] = { family == NET_IP4 ? 32 : 128 };
  put_u32(expected + 1, id);
  uint length = 1 + expected[0] / 8;
  assert(bgp_tx_encode(bucket, wire, sizeof(wire), sizeof(wire)) == length);
  assert(!memcmp(wire, expected, length));
}

static void
check_collisions(uint family)
{
  struct bgp_channel channel = { .pool = rp_new(&root_pool, "collision"), .c.net_type = family };
  bgp_tx_init(&channel);
  struct bgp_txq *queue = channel.txq;
  struct bgp_bucket pending = { .queue = queue, .compact = 1 };
  struct bgp_bucket moved = { .queue = queue, .compact = 1 };
  net_addr_union first = network(family, 1);
  u32 other_id = find_collision(&first.n);
  net_addr_union other = network(family, other_id);

  for (uint pass = 0; pass < 2; pass++)
  {
    bgp_tx_put(&channel, &pending, &first.n);
    bgp_tx_put(&channel, &pending, &other.n);
    u32 start = 1u << 24;
    u32 next = start;
    for (uint growth = 1; growth <= 2; growth++)
    {
      uint initial = queue->mask;
      while (queue->mask == initial)
      {
        assert(next - start < 8192);
        net_addr_union filler = network(family, next++);
        bgp_tx_put(&channel, &pending, &filler.n);
      }
      assert(queue->live == next - start + 2);
      bgp_tx_put(&channel, &moved, &first.n);
      assert(queue->live == next - start + 2);
    }
    expect_prefix(&pending, family, other_id);
    for (u32 id = start; id < next; id++)
      expect_prefix(&pending, family, id);
    expect_prefix(&moved, family, 1);
    assert(bgp_tx_empty(&pending) && bgp_tx_empty(&moved) && !queue->live);
    bgp_tx_reset(&channel);
    assert(queue->mask == TX_CHUNK - 1);
    for (uint slot = 0; slot <= queue->mask; slot++)
      assert(!queue->heads[slot] && !queue->tags[slot]);
  }
  rfree(channel.pool);
}

static void
check_interleaved_walk(uint family)
{
  struct bgp_channel channel = { .pool = rp_new(&root_pool, "walk"), .c.net_type = family };
  bgp_tx_init(&channel);
  struct bgp_txq *queue = channel.txq;
  struct bgp_bucket pending = { .queue = queue, .compact = 1 };
  struct bgp_bucket moved = { .queue = queue, .compact = 1 };
  net_addr_union low = network(family, 1);
  net_addr_union high = network(family, 2);
  int ordered = net_hash(&low.n) < net_hash(&high.n);
  uint first = ordered ? 1 : 2, last = ordered ? 2 : 1;
  low = network(family, first);
  high = network(family, last);
  assert(net_hash(&high.n) > net_hash(&low.n));

  bgp_tx_put(&channel, &pending, &low.n);
  bgp_tx_put(&channel, &pending, &high.n);
  bgp_tx_put(&channel, &moved, &low.n);
  bgp_tx_put(&channel, &moved, &high.n);
  assert(queue->live == 2 && bgp_tx_empty(&pending));
  expect_prefix(&moved, family, first);
  expect_prefix(&moved, family, last);
  bgp_tx_reset(&channel);
  assert(!queue->max_net_hash);
  rfree(channel.pool);
}

static void
check_equal_hash(void)
{
  struct bgp_channel channel = { .pool = rp_new(&root_pool, "equal"), .c.net_type = NET_IP4 };
  bgp_tx_init(&channel);
  struct bgp_bucket pending = { .queue = channel.txq, .compact = 1 };
  net_addr_union host = network(NET_IP4, 0);
  net_addr_union pair = { .ip4 = NET_ADDR_IP4(_MI4(0xb4000000), 31) };
  assert(net_hash(&host.n) == net_hash(&pair.n));
  bgp_tx_put(&channel, &pending, &host.n);
  bgp_tx_put(&channel, &pending, &pair.n);
  bgp_tx_put(&channel, &pending, &host.n);
  assert(channel.txq->live == 2);
  byte wire[5];
  assert(bgp_tx_encode(&pending, wire, sizeof(wire), sizeof(wire)) == 5);
  assert(wire[0] == 31 && get_u32(wire + 1) == 0xb4000000);
  expect_prefix(&pending, NET_IP4, 0);
  assert(bgp_tx_empty(&pending));
  rfree(channel.pool);
}

static void
check_origin_lifetime(uint family)
{
  struct bgp_proto peer = {};
  struct bgp_channel_config config = {};
  struct bgp_channel channel = { .pool = rp_new(&root_pool, "origins"), .cf = &config };
  channel.c.net_type = family;
  channel.afi = family == NET_IP4 ? BGP_AF_IPV4 : BGP_AF_IPV6;
  channel.c.export_state = ES_FEEDING;
  channel.c.feed_active = channel.c.refeeding = 1;
  struct proto source = { .proto_state = PS_UP };
  struct rte_src owner = { .global_id = 1, .proto = &source };
  rta attrs = { .cached = 1, .uc = 2, .source = RTS_STATIC };
  rte route = { .src = &owner, .attrs = &attrs };
  ea_list *input = NULL;
  bgp_set_attr_u32(&input, tmp_linpool, BA_ORIGIN, 0, 0);
  bgp_init_bucket_table(&channel);
  bgp_init_prefix_table(&channel);

  for (uint id = 1; id <= 512; id++)
  {
    net_addr_union prefix = network(family, id);
    struct bgp_origin_slot *slot = bgp_origin_lookup(&peer, &channel, &route);
    assert(slot && !slot->bucket && attrs.uc == 2);
    struct bgp_bucket *bucket = bgp_get_bucket(&channel, input);
    bgp_tx_put(&channel, bucket, &prefix.n);
    bgp_origin_bind(&channel, slot, bucket, &route);
    assert(bgp_origin_lookup(&peer, &channel, &route)->bucket == bucket && attrs.uc == 3);
    if (id % 2)
    {
      source.last_state_change++;
      assert(!bgp_origin_lookup(&peer, &channel, &route)->bucket && attrs.uc == 2);
      assert(!bucket->origin_slot);
    }
    expect_prefix(bucket, family, id);
    assert(bgp_bucket_empty(bucket));
    bgp_free_bucket(&channel, bucket);
    assert(!slot->bucket && attrs.uc == 2);
    bgp_tx_reset(&channel);
  }
  bgp_free_bucket_table(&channel);
  bgp_free_prefix_table(&channel);
  assert(!bgp_origin_bytes(&channel));
  rfree(channel.pool);
  tmp_flush();
}

static void
check_communities(void)
{
  struct bgp_caps remote = {};
  struct bgp_conn conn = { .remote_caps = &remote };
  struct bgp_proto peer = { .conn = &conn };
  adata *list = lp_alloc_adata(tmp_linpool, 3 * sizeof(u32));
  u32 *values = int_set_get_data(list);
  values[0] = 0x12340001;
  values[1] = 0xffffabcd;
  values[2] = 0;
  assert(!bgp_blocked_community(&peer, list));
  values[2] = BGP_COMM_LLGR_STALE;
  assert(bgp_blocked_community(&peer, list));
  remote.llgr_aware = 1;
  assert(!bgp_blocked_community(&peer, list));
  values[2] = BGP_COMM_NO_EXPORT;
  assert(bgp_blocked_community(&peer, list));
  peer.is_interior = 1;
  assert(!bgp_blocked_community(&peer, list));
  values[2] = BGP_COMM_NO_EXPORT_SUBCONFED;
  assert(bgp_blocked_community(&peer, list));
  peer.is_internal = 1;
  assert(!bgp_blocked_community(&peer, list));
  values[2] = BGP_COMM_NO_ADVERTISE;
  assert(bgp_blocked_community(&peer, list));
  tmp_flush();
}

static void
check_direct_origin(void)
{
  struct iface first = { .index = 5 }, replacement = { .index = 5 };
  struct neighbor incoming = { .iface = &first }, outgoing = { .iface = &first };
  struct bgp_proto peer = { .neigh = &outgoing };
  struct bgp_proto from = { .p.proto = &proto_bgp, .p.proto_state = PS_UP, .neigh = &incoming };
  struct bgp_channel_config config = {};
  struct bgp_channel channel = { .pool = rp_new(&root_pool, "direct"), .cf = &config,
                                .afi = BGP_AF_IPV4, .c.net_type = NET_IP4 };
  struct rte_src owner = { .global_id = 2, .proto = &from.p };
  rta attrs = { .cached = 1, .uc = 2, .source = RTS_BGP, .nh.iface = &first };
  rte route = { .src = &owner, .attrs = &attrs };
  bgp_tx_init(&channel);
  struct bgp_bucket pending = { .queue = channel.txq, .compact = 1 };
  net_addr_union prefix = network(NET_IP4, 1);
  bgp_tx_put(&channel, &pending, &prefix.n);
  struct bgp_origin_slot *slot = bgp_origin_lookup(&peer, &channel, &route);
  assert(slot && !slot->bucket);
  bgp_origin_bind(&channel, slot, &pending, &route);
  assert(bgp_origin_lookup(&peer, &channel, &route)->bucket == &pending);
  incoming.iface = &replacement;
  assert(!bgp_origin_lookup(&peer, &channel, &route)->bucket && attrs.uc == 2);
  from.neigh = NULL;
  slot = bgp_origin_lookup(&peer, &channel, &route);
  bgp_origin_bind(&channel, slot, &pending, &route);
  outgoing.iface = &replacement;
  assert(!bgp_origin_lookup(&peer, &channel, &route)->bucket && attrs.uc == 2);
  from.is_interior = 1;
  assert(!bgp_origin_lookup(&peer, &channel, &route));
  rfree(channel.pool);
}

int main(void)
{
  resource_init();
  ev_init_list(&global_event_list);
  ev_init_list(&global_work_list);
  log_switch(1, NULL, NULL);
  check_collisions(NET_IP4);
  check_collisions(NET_IP6);
  check_interleaved_walk(NET_IP4);
  check_interleaved_walk(NET_IP6);
  check_equal_hash();
  check_communities();
  check_direct_origin();
  check_origin_lifetime(NET_IP4);
  check_origin_lifetime(NET_IP6);
  puts("PASS origin lifetimes");
  puts("PASS IPv4 and IPv6 collision, dense and sparse resize, reset");
  return 0;
}
