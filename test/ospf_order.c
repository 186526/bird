#include <assert.h>
#include <stdio.h>
#include "proto/ospf/topology.c"
#include "sysdep/unix/unix.h"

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
run_check(int version2)
{
  struct ospf_proto proto = { .ospf2 = version2, .router_id = 1 };
  pool *storage = rp_new(&root_pool, "test");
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
