/* Exercise the actual FIB iterator and the RIPng packet store. */
#include <assert.h>
#include <stdio.h>
#include "proto/rip/packets.c"
#include "sysdep/unix/unix.h"

static void
populate(struct rip_proto *proto)
{
  fib_init(&proto->rtable, proto->p.pool, NET_IP6, sizeof(struct rip_entry),
           OFFSETOF(struct rip_entry, n), 0, rip_table_insert);
  for (uint index = 0; index < 4096; index++)
  {
    net_addr_ip6 key = NET_ADDR_IP6(_MI6(0x20010db8, 0, 0, index), 128);
    struct rip_entry *entry = fib_get(&proto->rtable, (net_addr *) &key);
    entry->valid = RIP_ENTRY_VALID;
  }
}

static void
verify_resume(struct rip_proto *proto, struct rip_iface *iface)
{
  struct fib *table = &proto->rtable;
  struct fib_iterator *cursor = &iface->tx_fit;
  struct { struct rip_packet header; struct rip_block_ng payload; } original = {}, copy = {};
  rip_begin_responses(proto, iface);
  assert(iface->updates.active);
  fit_init(cursor, table);
  struct fib_node *first = fit_get(table, cursor);
  struct rip_block block = { .metric = 3, .tag = 513 };
  rip_fill_header(iface, &original.header, RIP_CMD_RESPONSE);
  rip_put_block(proto, (byte *) &original.payload, &block, first->addr);
  fit_put_next(table, cursor, first, cursor->hash);
  struct fib_node *second = cursor->node;
  assert(second && second != first);
  rip_save_response(iface, &original.header, sizeof(original));
  fit_get(table, cursor);
  fit_put_end(cursor);
  rip_save_response(iface, &original.header, sizeof(original));

  rip_begin_responses(proto, iface);
  fit_init(cursor, table);
  assert(rip_restore_response(proto, iface, &copy.header) == sizeof(original));
  assert(!memcmp(&copy, &original, sizeof(original)) && cursor->node == second);
  assert(rip_restore_response(proto, iface, &copy.header) == sizeof(original));
  assert(!cursor->prev && !cursor->node);

  rip_begin_responses(proto, iface);
  fit_init(cursor, table);
  assert(rip_restore_response(proto, iface, &copy.header) == sizeof(original));
  rip_table_delete(proto, fib_node_to_user(table, second));
  assert(!rip_restore_response(proto, iface, &copy.header));
  assert(fit_get(table, cursor));
  fit_put_end(cursor);
}

int
main(void)
{
  resource_init();
  ev_init_list(&global_event_list);
  ev_init_list(&global_work_list);
  log_switch(1, NULL, NULL);
  struct rip_proto proto = {};
  proto.p.pool = rp_new(&root_pool, "RIPng test");
  struct rip_iface_config config = { .version = 1 };
  struct rip_iface iface = { .rip = &proto, .cf = &config };
  populate(&proto);
  verify_resume(&proto, &iface);
  net_addr_ip6 key = NET_ADDR_IP6(_MI6(0x20010db8, 0, 0, 5000), 128);
  fib_get(&proto.rtable, (net_addr *) &key);
  rip_begin_responses(&proto, &iface);
  assert(iface.updates.active && !iface.updates.packets.used);
  rip_invalidate_responses(&iface);
  assert(!iface.updates.active);
  config.demand_circuit = 1;
  rip_begin_responses(&proto, &iface);
  assert(!iface.updates.active);
  config.demand_circuit = 0;
  iface.tx_changed = 1;
  rip_begin_responses(&proto, &iface);
  assert(!iface.updates.active);
  rfree(proto.p.pool);
  puts("RIPng packet bytes, resume, deletion and invalidation passed");
}
