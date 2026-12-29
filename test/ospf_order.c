#include <assert.h>
#include <stdio.h>
#include "proto/ospf/topology.c"
#include "proto/ospf/rt.c"
#include "sysdep/unix/unix.h"

static void
check_shared_nexthops(struct ospf_proto *proto)
{
  struct ospf_sync_checks checks = {};
  struct nexthop shared = { .weight = 1 };
  struct nexthop changed = { .weight = 2 };
  rta attrs = { .nh = shared, .source = RTS_OSPF_EXT2, .dest = RTD_UNICAST };
  ort route = {
    .n = { .nhs = &shared, .type = RTS_OSPF_EXT2, .metric2 = 100 },
    .old_metric2 = 100, .old_rta = &attrs
  };
  assert(ospf_sync_unchanged(proto, &checks, &route, 0));
  assert(checks.valid);
  ort other = route;
  assert(ospf_sync_unchanged(proto, &checks, &other, 0));
  assert(!ospf_sync_unchanged(proto, &checks, &other, 1));
  other.n.metric2++;
  assert(!ospf_sync_unchanged(proto, &checks, &other, 0));
  other = route;
  other.n.nhs = &changed;
  assert(!ospf_sync_unchanged(proto, &checks, &other, 0));

  /* A new pass can reuse the scratch address for a different next hop. */
  checks.valid = 0;
  shared.weight++;
  assert(!ospf_sync_unchanged(proto, &checks, &route, 0));
  assert(!checks.valid);
}

static void
verify(struct ospf_proto *proto)
{
  struct top_hash_entry *entry;
  uint count = 0;
  WALK_SLIST(entry, proto->lsal)
  {
    assert(count < proto->lsa_order.used);
    assert(entry == proto->lsa_order.data[count++]);
  }
  assert(count == proto->lsa_order.used);
  assert(count == proto->gr->hash_entries);
}

static void
check_route_hints(struct ospf_proto *proto, pool *storage)
{
  uint family = proto->ospf2 ? NET_IP4 : NET_IP6;
  fib_init(&proto->rtf, storage, family, sizeof(ort), OFFSETOF(ort, fn), 0, NULL);
  BUFFER_INIT(proto->ext_routes, storage, 8);
  ospf_prepare_ext_routes(proto, 4097);
  net_addr_union prefix = {};
  for (uint index = 0; index < 4097; index++)
  {
    if (proto->ospf2)
      prefix.ip4 = NET_ADDR_IP4(_MI4(index), 32);
    else
      prefix.ip6 = NET_ADDR_IP6(_MI6(index, 0, 0, 0), 128);
    ort *route = ospf_ext_route(proto, index, &prefix.n);
    assert(route == fib_find(&proto->rtf, &prefix.n));
  }

  /* Two advertisements for one prefix, then remove their shared route. */
  ort *last = ospf_ext_route(proto, 4096, &prefix.n);
  assert(ospf_ext_route(proto, 0, &prefix.n) == last);
  ospf_delete_route(proto, last);
  assert(!proto->ext_routes.used);
  ospf_prepare_ext_routes(proto, 1);
  assert(!proto->ext_routes.data[0]);
  ospf_prepare_ext_routes(proto, 4097);
  assert(!proto->ext_routes.data[4096]);
  assert(!fib_find(&proto->rtf, &prefix.n));
  ort *added = ospf_ext_route(proto, 4096, &prefix.n);
  assert(added == fib_find(&proto->rtf, &prefix.n));
}

static void
run_check(int version2)
{
  struct ospf_proto proto = { .ospf2 = version2, .router_id = 1 };
  pool *storage = rp_new(&root_pool, "test");
  check_shared_nexthops(&proto);
  check_route_hints(&proto, storage);
  proto.gr = ospf_top_new(&proto, storage);
  s_init_list(&proto.lsal);
  BUFFER_INIT(proto.lsa_order, storage, 64);
  for (uint cycle = 0; cycle < 4; cycle++)
  {
    for (uint index = 0; index < 4097; index++)
    {
      struct top_hash_entry *entry = ospf_hash_get(proto.gr, 0, index, index + 2, LSA_T_EXT);
      ospf_link_lsa(&proto, entry);
      ospf_link_lsa(&proto, entry);
      entry->inst_time = current_time();
      entry->lsa.age = (index % 3 || cycle == 3) ? LSA_MAXAGE : 0;
    }
    verify(&proto);
    siterator cursor = {};
    s_put(&cursor, SNODE proto.lsa_order.data[1]);
    snode *expected = proto.lsal.head;
    while (expected != SNODE proto.lsa_order.data[1])
      expected = expected->next;
    while (expected->next && ((struct top_hash_entry *) expected)->lsa.age == LSA_MAXAGE)
      expected = expected->next;
    ospf_update_lsadb(&proto);
    assert(s_get(&cursor) == expected);
    verify(&proto);
    assert(proto.lsa_order.used == (cycle == 3 ? 0 : 1366));
  }
  rfree(storage);
  printf("OSPFv%d order, iterator, removal, reinsertion passed\n", version2 ? 2 : 3);
}

int
main(void)
{
  resource_init();
  ev_init_list(&global_event_list);
  ev_init_list(&global_work_list);
  log_switch(1, NULL, NULL);
  timeloop_set_current(&main_timeloop);
  times_init(&main_timeloop);
  run_check(0);
  run_check(1);
}
