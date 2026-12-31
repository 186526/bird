/*
 *	BIRD -- Forwarding Information Base -- Tests
 *
 *	(c) 2023 CZ.NIC z.s.p.o.
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "test/birdtest.h"
#include "test/bt-utils.h"

#include "nest/route.h"
#include "nest/protocol.h"


#define TESTS_NUM		10
#define PREFIXES_NUM 		400000
#define PREFIX_TESTS_NUM 	200000
#define PREFIX_BENCH_MAX 	1000000
#define PREFIX_BENCH_NUM 	10000000

struct test_node
{
  int pos;
  struct fib_node n;
};

static inline int net_match(struct test_node *tn, net_addr *query, net_addr *data)
{ return (tn->pos < PREFIXES_NUM) && net_equal(query, &data[tn->pos]); }

static int
t_match_random_net(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);

  for (int round = 0; round < TESTS_NUM; round++)
  {
    int type = !(round & 1) ? NET_IP4 : NET_IP6;

    pool *p = rp_new(&root_pool, "FIB pool");
    net_addr *nets = bt_random_nets(type, PREFIXES_NUM);

    /* Make FIB structure */
    struct fib f;
    fib_init(&f, &root_pool, type, sizeof(struct test_node), OFFSETOF(struct test_node, n), 4, NULL);

    for (int i = 0; i < PREFIXES_NUM; i++)
    {
      struct test_node *tn = fib_get(&f, &nets[i]);
      bt_assert(!tn->pos || net_match(tn, &nets[i], nets));
      tn->pos = i;
    }

    /* Test (mostly) negative matches */
    for (int i = 0; i < PREFIX_TESTS_NUM; i++)
    {
      net_addr net;
      bt_random_net(&net, type);

      struct test_node *tn = fib_find(&f, &net);
      bt_assert(!tn || net_match(tn, &net, nets));
    }

    /* Test positive matches */
    for (int i = 0; i < PREFIX_TESTS_NUM; i++)
    {
      int j = bt_random_n(PREFIXES_NUM);

      struct test_node *tn = fib_find(&f, &nets[j]);
      bt_assert(tn && net_match(tn, &nets[j], nets));
    }

    rfree(p);
    tmp_flush();
  }

  bt_bird_cleanup();
  return 1;
}

static int
t_fib_walk(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);

  for (int round = 0; round < TESTS_NUM; round++)
  {
    int type = !(round & 1) ? NET_IP4 : NET_IP6;

    pool *p = rp_new(&root_pool, "FIB pool");
    net_addr *nets = bt_random_nets(type, PREFIXES_NUM);
    byte *marks = tmp_allocz(PREFIXES_NUM);

    /* Make FIB structure */
    struct fib f;
    fib_init(&f, p, type, sizeof(struct test_node), OFFSETOF(struct test_node, n), 4, NULL);

    for (int i = 1; i < PREFIXES_NUM; i++)
    {
      struct test_node *tn = fib_get(&f, &nets[i]);
      bt_assert(!tn->pos || net_match(tn, &nets[i], nets));
      if (tn->pos)
      {
	/* Mark dupicate nets */
	bt_assert(!marks[tn->pos]);
	marks[tn->pos] = 1;
      }
      tn->pos = i;
    }

    /* Walk FIB and mark nets */
    FIB_WALK(&f, struct test_node, tn)
    {
      bt_assert(!marks[tn->pos]);
      marks[tn->pos] = 1;
    }
    FIB_WALK_END;

    /* Check in all nets are marked */
    for (int i = 1; i < PREFIXES_NUM; i++)
      bt_assert(marks[i]);

    rfree(p);
    tmp_flush();
  }

  bt_bird_cleanup();
  return 1;
}

static int
benchmark_fib_dataset(const char *filename, int type)
{
  net_addr *nets, *test_r, *test_s;
  uint n = PREFIX_BENCH_MAX;
  int tn = PREFIX_BENCH_NUM;
  int match;

  bt_reset_suite_case_timer();
  bt_log_suite_case_result(1, "Reading %s", filename, n);
  nets = bt_read_net_file(filename, type, &n);
  bt_log_suite_case_result(1, "Read net data, %u nets", n);
  bt_reset_suite_case_timer();

  pool *p = rp_new(&root_pool, "FIB pool");

  /* Make FIB structure */
  struct fib f;
  fib_init(&f, p, type, sizeof(struct test_node), OFFSETOF(struct test_node, n), 0, NULL);

  for (int i = 0; i < (int) n; i++)
  {
    struct test_node *tn = fib_get(&f, &nets[i]);
    tn->pos = i;
  }

  bt_log_suite_case_result(1, "Fill FIB structure, %u nets, order %u", n, f.hash_order);
  bt_reset_suite_case_timer();

  /* Compute FIB size */
  size_t fib_size = rmemsize(p).effective * 1000 / (1024*1024);
  bt_log_suite_case_result(1, "FIB size: %u.%03u MB", (uint) (fib_size / 1000), (uint) (fib_size % 1000));

  /* Compute FIB histogram */
  uint hist[16] = {};
  uint sum = 0;
  for (uint i = 0; i < f.hash_size; i++)
  {
    int len = 0;
    for (struct fib_node *fn = f.hash_table[i]; fn; fn = fn->next)
      len++;

    sum += len;
    len = MIN(len, 15);
    hist[len]++;
  }
  bt_log_suite_case_result(1, "FIB histogram:");
  for (uint i = 0; i < 16; i++)
    if (hist[i])
      bt_log_suite_case_result(1, "%02u: %8u", i, hist[i]);

  uint avg = (sum * 1000) / (f.hash_size - hist[0]);
  bt_log_suite_case_result(1, "FIB chain length: %u.%03u", (uint) (avg / 1000), (uint) (avg % 1000));
  bt_reset_suite_case_timer();

  /* Make test data */
  test_r = bt_random_nets(type, tn);
  test_s = bt_random_net_subset(nets, n, tn);

  bt_log_suite_case_result(1, "Make test data, 2x %u nets", tn);
  bt_reset_suite_case_timer();

  /* Test (mostly negative) random matches */
  match = 0;
  for (int i = 0; i < tn; i++)
    if (fib_find(&f, &test_r[i]))
      match++;

  bt_log_suite_case_result(1, "Random match, %d / %d matches", match, tn);
  bt_reset_suite_case_timer();

  /* Test (positive) subset matches */
  match = 0;
  for (int i = 0; i < tn; i++)
    if (fib_find(&f, &test_s[i]))
      match++;

  bt_log_suite_case_result(1, "Subset match, %d / %d matches", match, tn);
  bt_log_suite_case_result(1, "");
  bt_reset_suite_case_timer();

  rfree(p);
  tmp_flush();
  return 1;
}

static int
t_fib_equal_hash(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  pool *storage = rp_new(&root_pool, "ROA chain");
  struct fib table;
  fib_init(&table, storage, NET_ROA4, sizeof(struct test_node), OFFSETOF(struct test_node, n), 4, NULL);
  net_addr_union key = { .roa4 = NET_ADDR_ROA4(ip4_from_u32(0x0a000000), 8, 24, 1) };
  struct test_node *oldest = fib_get(&table, &key.n);
  struct fib_iterator cursor;
  fit_init(&cursor, &table);
  for (uint asn = 2; asn <= 100; asn++)
  {
    key.roa4.asn = asn;
    struct test_node *latest = fib_get(&table, &key.n);
    bt_assert(fib_get_chain(&table, &key.n) == &latest->n);
    key.roa4.asn = 1;
    bt_assert(fib_get(&table, &key.n) == oldest);
    bt_assert(table.entries == asn);
  }
  /* A multi-order split must keep the entire equal-hash run in order. */
  fib_reserve(&table, 200000);
  bt_assert(fit_get(&table, &cursor) == &oldest->n);
  struct fib_node *node = fib_get_chain(&table, &key.n);
  for (uint asn = 100; asn; asn--)
  {
    key.roa4.asn = asn;
    bt_assert(node && net_equal(node->addr, &key.n));
    if (node)
      node = node->next;
  }
  bt_assert(!node);
  rfree(storage);
  bt_bird_cleanup();
  return 1;
}

static void
fill_vpn_key(net_addr *key, uint family, uint id)
{
  vpn_rd rd = rd_from_u64(65000);
  switch (family)
  {
  case NET_VPN4: net_fill_vpn4(key, ip4_from_u32(id), 32, rd); break;
  case NET_VPN6: net_fill_vpn6(key, ip6_build(0, 0, 0, id), 128, rd); break;
  case NET_ETH: net_fill_eth(key, mac_from_u64(id), 1); break;
  case NET_EVPN:
    if (id & 1)
      net_fill_evpn_mac(key, rd, 1, mac_from_u64(id));
    else
      net_fill_evpn_mac_ip(key, rd, 1, mac_from_u64(id), ipa_from_u32(id));
    break;
  }
}

static int
t_evpn_node_sizes(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  pool *storage = rp_new(&root_pool, "EVPN allocation");
  struct fib table;
  fib_init(&table, storage, NET_EVPN, sizeof(struct test_node), OFFSETOF(struct test_node, n), 4, NULL);
  net_addr_union keys[3] = {};
  byte data[sizeof(net_addr_evpn_mac) - NET_EVPN_HDR_LENGTH + 1] = {};
  struct test_node *nodes[ARRAY_SIZE(keys)];
  for (uint index = 0; index < ARRAY_SIZE(keys); index++)
  {
    net_fill_evpn_raw(&keys[index].n, 99, data, sizeof(data) - 2 + index);
    nodes[index] = fib_get(&table, &keys[index].n);
  }

  uint size = sizeof(struct test_node) + sizeof(net_addr_evpn_mac);
  bt_assert(rmemsize(table.fib_slab).effective == 2 * size);
  fib_delete(&table, nodes[1]);
  bt_assert(rmemsize(table.fib_slab).effective == size);
  nodes[1] = fib_get(&table, &keys[1].n);
  for (uint index = 0; index < ARRAY_SIZE(keys); index++)
  {
    bt_assert(fib_find(&table, &keys[index].n) == nodes[index]);
    fib_delete(&table, nodes[index]);
  }
  bt_assert(!rmemsize(table.fib_slab).effective);
  fib_free(&table);
  rfree(storage);
  bt_bird_cleanup();
  return 1;
}

static int
t_vpn_rehash(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  const uint families[] = { NET_VPN4, NET_VPN6, NET_ETH, NET_EVPN };
  for (uint pos = 0; pos < ARRAY_SIZE(families); pos++)
  {
    pool *storage = rp_new(&root_pool, "VPN FIB");
    struct fib table;
    fib_init(&table, storage, families[pos], sizeof(struct test_node), OFFSETOF(struct test_node, n), 12, NULL);
    net_addr_union key = {};
    struct test_node *routes[8300];
    for (uint id = 0; id < ARRAY_SIZE(routes); id++)
    {
      fill_vpn_key(&key.n, families[pos], id);
      routes[id] = fib_get(&table, &key.n);
    }
    bt_assert(table.hash_order == 14);
    u32 previous = 0;
    FIB_WALK(&table, struct test_node, route)
    {
      u32 hash = net_hash(route->n.addr);
      bt_assert(hash >= previous);
      previous = hash;
    }
    FIB_WALK_END;
    for (uint id = 0; id < ARRAY_SIZE(routes); id++)
    {
      fill_vpn_key(&key.n, families[pos], id);
      bt_assert(fib_get(&table, &key.n) == routes[id]);
      fib_delete(&table, routes[id]);
    }
    bt_assert(!table.entries && table.hash_order == 10);
    rfree(storage);
  }
  bt_bird_cleanup();
  return 1;
}

static int
t_fib_head_delete(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  pool *storage = rp_new(&root_pool, "FIB bucket bounds");
  struct fib table;
  fib_init(&table, storage, NET_IP4, sizeof(struct test_node), OFFSETOF(struct test_node, n), 4, NULL);

  /* Three separate tags in bucket zero, in increasing hash order. */
  net_addr_union keys[3] = {};
  uint found = 0;
  for (uint id = 1; (id < 65536) && (found != 7); id++)
  {
    net_addr_ip4 addr = NET_ADDR_IP4(ip4_from_u32(id), 32);
    uint group = net_hash_ip4(&addr) >> 26;
    if (group < ARRAY_SIZE(keys))
    {
      keys[group].ip4 = addr;
      found |= 1U << group;
    }
  }
  bt_assert(found == 7);
  struct test_node *last = fib_get(&table, &keys[2].n);
  struct test_node *first = fib_get(&table, &keys[0].n);
  bt_assert(first->n.next == &last->n);
  fib_delete(&table, first);
  struct test_node *middle = fib_get(&table, &keys[1].n);
  bt_assert(middle->n.next == &last->n);
  bt_assert(fib_get(&table, &keys[2].n) == last);
  bt_assert(fib_get(&table, &keys[1].n) == middle);
  fib_delete(&table, middle);
  fib_delete(&table, last);
  first = fib_get(&table, &keys[0].n);
  bt_assert(fib_get(&table, &keys[0].n) == first && table.entries == 1);
  fib_free(&table);
  rfree(storage);
  bt_bird_cleanup();
  return 1;
}

/* Pick two hash ranges in each of buckets 1, 2 and 3 at order 12.
 * All six keys land in bucket zero at order 10. */
static void
fill_merge_keys(net_addr_ip4 keys[8])
{
  uint found = 0;
  for (uint id = 1; (id < 65536) && (found != 0xfc); id++)
  {
    net_addr_ip4 addr = NET_ADDR_IP4(ip4_from_u32(id), 32);
    uint group = net_hash_ip4(&addr) >> 19;
    if ((group >= 2) && (group < 8))
    {
      keys[group] = addr;
      found |= 1u << group;
    }
  }
  bt_assert(found == 0xfc);
}

static int
t_fib_merge_chains(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  pool *storage = rp_new(&root_pool, "FIB merge");
  struct fib table;
  fib_init(&table, storage, NET_IP4, sizeof(struct test_node), OFFSETOF(struct test_node, n), 10, NULL);
  fib_reserve_empty(&table, 5000);
  bt_assert(table.hash_order == 12);

  net_addr_ip4 keys[8] = {};
  fill_merge_keys(keys);
  struct test_node *routes[8];
  for (uint pos = 2; pos < ARRAY_SIZE(keys); pos++)
    routes[pos] = fib_get(&table, (net_addr *) &keys[pos]);

  struct fib_iterator cursor;
  fit_init(&cursor, &table);
  /* Deleting the head leaves a stale bound and moves the reader. */
  fib_delete(&table, routes[2]);
  bt_assert(table.hash_order == 10 && table.entries == 5);
  bt_assert(fit_get(&table, &cursor) == &routes[3]->n && cursor.hash == 0);
  routes[2] = fib_get(&table, (net_addr *) &keys[2]);
  for (uint pos = 2; pos < ARRAY_SIZE(keys); pos++)
  {
    bt_assert(fib_get(&table, (net_addr *) &keys[pos]) == routes[pos]);
    bt_assert(routes[pos]->n.next == ((pos == 7) ? NULL : &routes[pos + 1]->n));
  }
  bt_assert(table.entries == 6);
  fit_put(&cursor, &routes[4]->n);
  fib_reserve(&table, 5000);
  bt_assert(table.hash_order == 12 && fit_get(&table, &cursor) == &routes[4]->n);
  bt_assert(cursor.hash == 2 && !table.hash_table[0]);
  for (uint pos = 2; pos < ARRAY_SIZE(keys); pos += 2)
  {
    bt_assert(table.hash_table[pos / 2] == &routes[pos]->n);
    bt_assert(routes[pos]->n.next == &routes[pos + 1]->n);
    bt_assert(!routes[pos + 1]->n.next);
  }
  rfree(storage);
  bt_bird_cleanup();
  return 1;
}

static int
t_sparse_lengths(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  const uint families[] = { NET_IP4, NET_IP6, NET_VPN4, NET_VPN6 };
  for (uint pos = 0; pos < ARRAY_SIZE(families); pos++)
  {
    rtable table = { .addr_type = families[pos] };
    fib_init(&table.fib, &root_pool, table.addr_type, sizeof(net), OFFSETOF(net, n), 0, NULL);
    net_addr_union key = {};
    if (table.addr_type == NET_IP4)
      net_fill_ip4(&key.n, ip4_from_u32(0), 32);
    else if (table.addr_type == NET_IP6)
      net_fill_ip6(&key.n, ip6_build(0, 0, 0, 0), 128);
    else
      fill_vpn_key(&key.n, table.addr_type, 0);

    net_addr_union parent = key, fallback = key;
    parent.n.pxlen /= 2;
    fallback.n.pxlen = 0;
    rte accepted = {}, filtered = { .flags = REF_FILTERED };
    net *root = net_get(&table, &fallback.n);
    net *middle = net_get(&table, &parent.n);
    net *host = net_get(&table, &key.n);
    root->routes = host->routes = &accepted;
    middle->routes = &filtered;
    bt_assert(net_route(&table, &key.n) == host);
    bt_assert(net_route(&table, &parent.n) == root);
    fib_delete(&table.fib, host);
    bt_assert(fib_route(&table.fib, &key.n) == middle);
    bt_assert(net_route(&table, &key.n) == root);
    fib_delete(&table.fib, root);
    bt_assert(!net_route(&table, &key.n));
    fib_delete(&table.fib, middle);
    bt_assert(fib_prefix_length(&table.fib, key.n.pxlen) == -1);
    fib_free(&table.fib);
  }
  bt_bird_cleanup();
  return 1;
}

static int
t_ip4_lookup(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  rtable table = { .addr_type = NET_IP4 };
  fib_init(&table.fib, &root_pool, NET_IP4, sizeof(net), OFFSETOF(net, n), 0, NULL);
  net_addr_ip4 query = NET_ADDR_IP4(ip4_from_u32(0xc0000237), 32);
  net *routes[33];
  rte accepted = {}, damped = { .flags = REF_DAMPED };
  for (uint length = 0; length <= 32; length++)
  {
    net_addr_ip4 prefix = query;
    prefix.pxlen = length;
    net_normalize_ip4(&prefix);
    routes[length] = net_get(&table, (net_addr *) &prefix);
    routes[length]->routes = length % 7 ? &damped : &accepted;
    bt_assert(net_route(&table, (net_addr *) &prefix) == routes[length - length % 7]);
  }
  for (int length = 32; length >= 0; length--)
  {
    bt_assert(net_route(&table, (net_addr *) &query) == routes[length - length % 7]);
    fib_delete(&table.fib, routes[length]);
  }
  bt_assert(!net_route(&table, (net_addr *) &query));
  fib_free(&table.fib);
  bt_bird_cleanup();
  return 1;
}

static int
t_fib_reserve(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  pool *storage = rp_new(&root_pool, "reserved FIB");
  struct fib table;
  fib_init(&table, storage, NET_IP4, sizeof(struct test_node), OFFSETOF(struct test_node, n), 0, NULL);
  uint original = table.hash_size;
  fib_reserve_empty(&table, table.entries_max + 1);
  bt_assert(table.hash_size == original);
  fib_reserve_empty(&table, 50000);
  uint reserved = table.hash_size;
  bt_assert(reserved > original && table.entries_max >= 50000);
  net_addr_ip4 key = NET_ADDR_IP4(_MI4(0x0a000001), 32);
  void *node = fib_get(&table, (net_addr *) &key);
  fib_reserve_empty(&table, 500000);
  bt_assert(table.hash_size == reserved && fib_find(&table, (net_addr *) &key) == node);
  struct fib_iterator cursor;
  fit_init(&cursor, &table);
  fib_reserve(&table, 500000);
  bt_assert(table.entries_max >= 500000 && table.entries == 1);
  bt_assert(fit_get(&table, &cursor) == fib_user_to_node(&table, node));
  bt_assert(fib_find(&table, (net_addr *) &key) == node);
  fib_free(&table);
  rfree(storage);
  bt_bird_cleanup();
  return 1;
}

static int
t_fib_ip_growth(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  const uint families[] = { NET_IP4, NET_IP6 };
  for (uint pos = 0; pos < ARRAY_SIZE(families); pos++)
  {
    pool *storage = rp_new(&root_pool, "IP FIB growth");
    struct fib table;
    fib_init(&table, storage, families[pos], sizeof(struct test_node), OFFSETOF(struct test_node, n), 14, NULL);
    uint count = table.entries_max + 2;
    struct test_node **nodes = mb_alloc(storage, count * sizeof(*nodes));
    struct fib_iterator cursor;
    struct fib_node *first = NULL;
    for (uint id = 0; id < count; id++)
    {
      net_addr_union key;
      if (families[pos] == NET_IP4)
        net_fill_ip4(&key.n, ip4_from_u32(id), 32);
      else
        net_fill_ip6(&key.n, ip6_build(0, 0, 0, id), 128);
      if (id == count - 1)
      {
        fit_init(&cursor, &table);
        first = cursor.node;
      }
      nodes[id] = fib_get(&table, &key.n);
    }
    bt_assert(table.hash_order == 17 && fit_get(&table, &cursor) == first);
    for (uint id = 0; id < count; id++)
    {
      bt_assert(fib_find(&table, nodes[id]->n.addr) == nodes[id]);
      fib_delete(&table, nodes[id]);
    }
    bt_assert(!table.entries && table.hash_order == 10);
    fib_reserve_empty(&table, 300000);
    bt_assert(table.hash_order == 18);
    rfree(storage);
  }
  bt_bird_cleanup();
  return 1;
}

static int
t_fib_feed(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  pool *storage = rp_new(&root_pool, "feed FIB");
  struct fib table, source;
  fib_init(&table, storage, NET_VPN6, sizeof(struct test_node), OFFSETOF(struct test_node, n), 14, NULL);
  fib_init(&source, storage, NET_IP6, sizeof(struct test_node), OFFSETOF(struct test_node, n), 16, NULL);
  net_addr_union key = {};
  uint limit = table.entries_max;
  for (uint id = 0; id <= limit; id++)
  {
    fill_vpn_key(&key.n, NET_VPN6, id);
    fib_get(&table, &key.n);
  }
  fib_hint_feed(&table, &source);
  bt_assert(table.hash_order == 14 && table.feed_order == 16);
  fib_reserve_empty(&source, 800000);
  struct fib_iterator cursor;
  fit_init(&cursor, &table);
  struct fib_node *first = cursor.node;
  fib_hint_feed(&table, &source);
  fib_get(&table, &key.n);
  bt_assert(table.hash_order == 14 && table.entries == limit + 1);
  limit++;
  fill_vpn_key(&key.n, NET_VPN6, limit);
  fib_get(&table, &key.n);
  bt_assert(table.hash_order == 18 && !table.feed_order);
  bt_assert(fit_get(&table, &cursor) == first);
  for (uint id = 0; id <= limit; id++)
  {
    fill_vpn_key(&key.n, NET_VPN6, id);
    struct test_node *route = fib_find(&table, &key.n);
    bt_assert(route);
    fib_delete(&table, route);
    if (!id)
      bt_assert(table.hash_order == 18);
  }
  bt_assert(!table.entries && table.hash_order == 10);
  rfree(storage);
  bt_bird_cleanup();
  return 1;
}

static int UNUSED
t_bench_fib_datasets(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);

  /* Specific datasets, not included */
  benchmark_fib_dataset("fib-data-bgp-v4-1",  NET_IP4);
  benchmark_fib_dataset("fib-data-bgp-v4-10", NET_IP4);
  benchmark_fib_dataset("fib-data-bgp-v6-1",  NET_IP6);
  benchmark_fib_dataset("fib-data-bgp-v6-10", NET_IP6);

  bt_bird_cleanup();

  return 1;
}

static int
t_route_replace(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  struct rtable_config cfg = { .name = "replace", .addr_type = NET_IP4, .gc_threshold = 64 };
  rtable *table = rt_setup(&root_pool, &cfg);
  struct proto owner = { .name = "source" };
  struct channel channel = { .proto = &owner, .table = table, .channel_state = CS_UP };
  struct rte_src source = { .proto = &owner }, other = { .proto = &owner };
  net_addr_union first, second;
  net_fill_ip4(&first.n, ip4_from_u32(0xc0000200), 24);
  net_fill_ip4(&second.n, ip4_from_u32(0xc6336400), 24);
  rta key = { .source = RTS_STATIC, .dest = RTD_BLACKHOLE, .pref = 100 };
  rta *attrs = rta_lookup(&key);
  rte *initial = rte_get_temp(rta_clone(attrs), &source);
  rte_update2(&channel, &first.n, initial, &source);
  uint id = initial->id;
  initial->pflags = 7;
  key.pref++;
  rte *replacement = rte_get_temp(rta_lookup(&key), &source);
  rte_update2(&channel, &first.n, replacement, &source);
  bt_assert(net_find(table, &first.n)->routes == replacement && replacement->id == id);
  bt_assert(source.uc == 1 && attrs->uc == 1);

  rte *reused = rte_get_temp(attrs, &other);
  bt_assert(reused == initial && !reused->next && !reused->sender && !reused->net);
  bt_assert(!reused->pflags && !reused->flags && !reused->id && !reused->import_verdict);
  rte_update2(&channel, &second.n, reused, &other);
  bt_assert(net_find(table, &second.n)->routes == reused && reused->id != id);
  rte_update2(&channel, &first.n, NULL, &source);
  rte_update2(&channel, &second.n, NULL, &other);
  bt_assert(!source.uc && !other.uc && !table->rt_count && !channel.stats.imp_routes);
  bt_bird_cleanup();
  return 1;
}

static int
t_path_sources(void)
{
  bt_bird_init();
  bt_config_parse(BT_CONFIG_SIMPLE);
  struct rtable_config cfg = { .name = "paths", .addr_type = NET_IP4, .gc_threshold = 64 };
  rtable *table = rt_setup(&root_pool, &cfg);
  struct proto owner = { .name = "paths" };
  struct channel channel = { .proto = &owner, .table = table, .channel_state = CS_UP };
  struct rte_src sources[9] = {};
  net_addr_union prefix;
  net_fill_ip4(&prefix.n, ip4_from_u32(0xc0000200), 24);
  rta key = { .source = RTS_STATIC, .dest = RTD_BLACKHOLE };
  for (uint index = 0; index < ARRAY_SIZE(sources); index++)
  {
    struct rte_src *source = &sources[index];
    source->proto = &owner;
    source->global_id = index;
    key.pref = index == 3 ? 50 : 100 + index;
    rte_update2(&channel, &prefix.n, rte_get_temp(rta_lookup(&key), source), source);
  }
  net *network = net_find(table, &prefix.n);
  bt_assert(network->routes->src == &sources[8]);
  rte *tail = network->routes;
  while (tail->next)
    tail = tail->next;
  bt_assert(tail->src == &sources[3]);
  rte_update2(&channel, &prefix.n, NULL, &sources[8]);
  bt_assert(network->routes->src == &sources[7]);
  key.pref = 200;
  rte_update2(&channel, &prefix.n, rte_get_temp(rta_lookup(&key), sources), sources);
  bt_assert(network->routes->src == sources && table->rt_count == 8);
  for (uint index = 0; index < 8; index++)
  {
    rte_update2(&channel, &prefix.n, NULL, &sources[index]);
    bt_assert(!sources[index].uc);
  }
  bt_assert(!sources[8].uc && !table->rt_count && !channel.stats.imp_routes);
  bt_bird_cleanup();
  return 1;
}

int
main(int argc, char *argv[])
{
  bt_init(argc, argv);
  bt_test_suite(t_route_replace, "Reuse a replaced route across prefixes and sources");
  bt_test_suite(t_path_sources, "Preserve path order and replace colliding sources");
  bt_test_suite(t_sparse_lengths, "Sparse IP and VPN prefix lengths");
  bt_test_suite(t_ip4_lookup, "IPv4 longest match across damped and withdrawn prefixes");
  bt_test_suite(t_fib_reserve, "Reserve capacity and retain existing nodes");
  bt_test_suite(t_fib_ip_growth, "Grow and shrink IP indexes with stable nodes and readers");
  bt_test_suite(t_fib_feed, "Bound feed growth and retain suspended readers");

  bt_test_suite(t_match_random_net, "Testing random prefix matching");
  bt_test_suite(t_fib_walk, "Testing FIB_WALK() on random FIB");
  bt_test_suite(t_fib_equal_hash, "Finding distinct ROAs with equal hashes across rehash");
  bt_test_suite(t_evpn_node_sizes, "Mix short and long EVPN keys across the slab boundary");
  bt_test_suite(t_vpn_rehash, "VPN FIB grows and shrinks without changing lookup or walk order");
  bt_test_suite(t_fib_head_delete, "FIB insertion after deleting the smallest hash in a bucket");
  bt_test_suite(t_fib_merge_chains, "Shrink adjacent chains with a suspended reader and a stale bound");

  // bt_test_suite(t_bench_fib_datasets, "Benchmark FIB from datasets by random subset of nets");

  return bt_exit_value();
}
