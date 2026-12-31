/* bash test/rta_index.sh after building bird. */
#include <stdio.h>
#include <assert.h>
#include "nest/rt-attr.c"
#include "sysdep/unix/unix.h"

/* ea_hash deliberately does not hash flags. These entries share a full
 * hash, not just a short tag, but ea_same must distinguish them. */
static rta *
get_attribute(uint metric, byte flags)
{
  struct ea_one_attr_list list = {
    .l = { .flags = EALF_SORTED, .count = 1 },
    .a = { .id = EA_GEN_IGP_METRIC, .type = EAF_TYPE_INT, .flags = flags }
  };
  rta key = { .source = RTS_STATIC, .igp_metric = metric, .eattrs = &list.l };
  return rta_lookup(&key);
}

static rta *
edited_metric(uint value)
{
  struct ea_one_attr_list base = {
    .l.count = 1,
    .a = { .id = EA_GEN_IGP_METRIC, .type = EAF_TYPE_INT, .u.data = 10 }
  };
  struct ea_one_attr_list edit = {
    .l = { .next = &base.l, .count = 1 },
    .a = { .id = EA_GEN_IGP_METRIC, .type = EAF_TYPE_INT, .u.data = value,
           .originated = 1, .fresh = 1 }
  };
  rta key = { .source = RTS_STATIC, .eattrs = &edit.l };
  return rta_lookup(&key);
}

static void
check_edits(void)
{
  rta *first = edited_metric(42);
  assert(first->eattrs->count == 1 && first->eattrs->attrs[0].u.data == 42);
  assert(!first->eattrs->attrs[0].fresh && !first->eattrs->attrs[0].originated);
  rta *same = edited_metric(42);
  assert(first == same && first->uc == 2);
  rta_free(same);
  rta *other = edited_metric(17);
  assert(other != first && other->eattrs->attrs[0].u.data == 17);
  rta_free(other);
  assert(!last_edited);
  rta_free(first);
  assert(!rta_cache_count);
}

static void
check_pending(void)
{
  linpool *pool = lp_new(&root_pool);
  rta *base = get_attribute(1, 0);
  ea_list *pending = base->eattrs;
  eattr *metric = ea_set_attr(&pending, pool, EA_GEN_IGP_METRIC, 0, EAF_TYPE_INT, 42);
  metric->originated = metric->fresh = 1;
  rta *first = rta_apply_edits(base, pending, pool);
  assert(first == edit_cache.result && !first->eattrs->attrs[0].originated);
  rta *same = rta_apply_edits(base, pending, pool);
  assert(first == same && same->uc == 2);
  rta_free(same);
  metric->u.data = 43;
  rta *other = rta_apply_edits(base, pending, pool);
  assert(other != first && other->eattrs->attrs[0].u.data == 43);
  rta_free(first);
  rta_free(other);
  assert(!edit_cache.base && !edit_cache.result);
  other = rta_apply_edits(base, pending, pool);
  rta_free(base);
  assert(!edit_cache.base && !edit_cache.result);
  rta_free(other);
  rfree(pool);
  assert(!rta_cache_count);
}

static void
check_edit_order(bool reverse)
{
  linpool *pool = lp_new(&root_pool);
  rta *key = lp_allocz(pool, RTA_MAX_SIZE);
  key->source = RTS_BGP;
  key->dest = RTD_UNICAST;
  key->nh.labels = 2;
  key->nh.label[0] = 101;
  key->nh.label[1] = 102;
  key->nh.next = lp_allocz(pool, NEXTHOP_MAX_SIZE);
  key->nh.next->labels = 1;
  key->nh.next->label[0] = 201;
  const uint pref = EA_CODE(PROTOCOL_BGP, 5);
  const uint community = EA_CODE(PROTOCOL_BGP, 8);
  ea_set_attr_u32(&key->eattrs, pool, pref, 0, EAF_TYPE_INT, 100);
  rta *base = rta_lookup(key);

  ea_list *pending = base->eattrs;
  adata *values = lp_alloc_adata(pool, sizeof(u32));
  memset(values->data, 0x55, values->length);
  for (uint pos = 0; pos < 2; pos++)
  {
    eattr *edit = (pos == reverse) ?
      ea_set_attr(&pending, pool, pref, 0, EAF_TYPE_INT, 200) :
      ea_set_attr(&pending, pool, community, 0, EAF_TYPE_INT_SET, (uintptr_t) values);
    edit->fresh = edit->originated = 1;
  }

  rta *actual = rta_apply_edits(base, pending, pool);
  key->eattrs = pending;
  rta *reference = rta_lookup(key);
  assert(actual == reference && actual->uc == 2);
  assert(ea_get_int(base->eattrs, pref, 0) == 100);
  rta_free(reference);
  rta_free(base);
  rfree(pool);

  assert(actual->nh.labels == 2 && actual->nh.label[1] == 102);
  assert(actual->nh.next->labels == 1 && actual->nh.next->label[0] == 201);
  eattr *updated = ea_find(actual->eattrs, pref);
  eattr *added = ea_find(actual->eattrs, community);
  assert(!updated->fresh && !updated->originated && updated->u.data == 200);
  assert(!added->fresh && added->originated && added->u.ptr->data[3] == 0x55);
  rta_free(actual);
  assert(!rta_cache_count);
}

static void
check_empty_edit(void)
{
  linpool *pool = lp_new(&root_pool);
  rta key = { .source = RTS_STATIC };
  rta *base = rta_lookup(&key);
  eattr *metric = ea_set_attr(&key.eattrs, pool, EA_GEN_IGP_METRIC, 0, EAF_TYPE_INT, 42);
  metric->fresh = metric->originated = 1;
  rta *actual = rta_apply_edits(base, key.eattrs, pool);
  rta *reference = rta_lookup(&key);
  assert(actual == reference && actual->eattrs->attrs[0].fresh);
  rta_free(reference);
  rta_free(actual);
  rta_free(base);
  rfree(pool);
  assert(!rta_cache_count);
}

static void
check_storage(uint labels, uint length)
{
  linpool *pool = lp_new(&root_pool);
  rta *source = lp_allocz(pool, RTA_MAX_SIZE);
  source->source = RTS_STATIC;
  source->nh.labels = labels;
  for (uint pos = 0; pos < labels; pos++)
    source->nh.label[pos] = 100 + pos;

  rta *plain = rta_lookup(source);
  assert(!plain->eattrs);
  rta_free(plain);

  adata *payload = lp_alloc_adata(pool, length);
  memset(payload->data, 0x55, length);
  ea_set_attr_ptr(&source->eattrs, pool, EA_CODE(PROTOCOL_BGP, 8), 0, EAF_TYPE_INT_SET, payload);
  ea_set_attr_ptr(&source->eattrs, pool, EA_CODE(PROTOCOL_BGP, 99), 0, EAF_TYPE_OPAQUE, payload);
  for (uint code = 3; code <= 5; code++)
    ea_set_attr_u32(&source->eattrs, pool, EA_CODE(PROTOCOL_BGP, code), 0, EAF_TYPE_INT, code);

  /* rta_lookup normalizes a chain in temporary storage. */
  ea_list *original = source->eattrs;
  rta *cached = rta_lookup(source);
  source->eattrs = original;
  rta *same = rta_lookup(source);
  assert(cached == same && cached->uc == 2);
  rta_free(same);
  assert(!!(cached->eattrs->flags & EALF_SLAB) == (length == 24));
  assert((uintptr_t) cached->eattrs % alignof(ea_list) == 0);
  assert(ea_find(cached->eattrs, EA_CODE(PROTOCOL_BGP, 5))->u.data == 5);
  assert(adata_same(payload, ea_find(cached->eattrs, EA_CODE(PROTOCOL_BGP, 8))->u.ptr));
  assert(adata_same(payload, ea_find(cached->eattrs, EA_CODE(PROTOCOL_BGP, 99))->u.ptr));
  for (uint pos = 0; pos < labels; pos++)
    assert(cached->nh.label[pos] == 100 + pos);

  rfree(pool);
  assert(ea_find(cached->eattrs, EA_CODE(PROTOCOL_BGP, 99))->u.ptr->data[length - 1] == 0x55);
  rta_free(cached);
  assert(!rta_cache_count);
}

static void
check_bgp_index(void)
{
  linpool *pool = lp_new(&root_pool);
  const uint codes[] = { 1, 2, 3, 4, 5, 8, 16, 32, 99 };
  const uint origin = EA_CODE(PROTOCOL_BGP, 1);
  rta key = { .source = RTS_BGP };
  for (uint pos = 0; pos < ARRAY_SIZE(codes); pos++)
    ea_set_attr_u32(&key.eattrs, pool, EA_CODE(PROTOCOL_BGP, codes[pos]), 0,
                    EAF_TYPE_INT, codes[pos]);

  rta *cached = rta_lookup(&key);
  ea_list *pending = cached->eattrs;
#ifdef CONFIG_FAST_HELPERS
  assert(pending->flags & EALF_INDEXED);
#endif
  for (uint code = 0; code <= 255; code++)
  {
    uint id = EA_CODE(PROTOCOL_BGP, code);
    assert(ea_find_fast(pending, id) == ea_find(pending, id));
  }
  for (uint pos = 0; pos < ARRAY_SIZE(codes); pos++)
    assert(ea_find_fast(pending, EA_CODE(PROTOCOL_BGP, codes[pos]))->u.data == codes[pos]);

  /* Code 65 aliases ORIGIN in the presence mask. */
  assert(!ea_find_fast(pending, EA_CODE(PROTOCOL_BGP, 65)));
  ea_unset_attr(&pending, pool, true, origin);
  assert(!ea_find_fast(pending, origin));
  assert(ea_find_fast(pending, origin | EA_ALLOW_UNDEF) == &pending->attrs[0]);
  ea_set_attr_u32(&pending, pool, origin, 0, EAF_TYPE_INT, 2);
  assert(ea_find_fast(pending, origin)->u.data == 2);
  assert(ea_find_fast(cached->eattrs, origin)->u.data == 1);
  rta_free(cached);
  rfree(pool);
  assert(!rta_cache_count);
}

static void
check_collisions(void)
{
  rta *entries[24];
  for (uint pos = 0; pos < ARRAY_SIZE(entries); pos++)
  {
    entries[pos] = get_attribute(0, pos);
    assert(entries[pos]->hash_key == entries[0]->hash_key);
    assert(entries[pos]->uc == 1 && entries[pos]->eattrs->attrs[0].flags == pos);
  }

  rta_free(entries[0]);
#ifdef RTA_INDEX_SWISS
  assert(rta_deleted == 1);
#endif
  rta *last = get_attribute(0, 23);
  assert(last == entries[23] && last->uc == 2);
  rta_free(last);
  entries[0] = get_attribute(0, 24);
#ifdef RTA_INDEX_SWISS
  assert(!rta_deleted);
#endif
  for (uint pos = 0; pos < ARRAY_SIZE(entries); pos++)
    rta_free(entries[pos]);
  assert(!rta_cache_count);
}

static void
check_resize(void)
{
  static rta *entries[80000];
  for (uint pos = 0; pos < ARRAY_SIZE(entries); pos++)
    entries[pos] = get_attribute(pos, 0);

#if defined(RTA_INDEX_DYNAMIC)
  assert(rta_cache_size > 32768);
#elif defined(RTA_INDEX_SWISS)
  assert((rta_control != NULL) == RTA_CAN_SIZE(131072));
#else
  assert(rta_cache_size == 32768);
#endif
  for (uint pos = 0; pos < ARRAY_SIZE(entries); pos++)
  {
    rta *again = get_attribute(pos, 0);
    assert(again == entries[pos] && again->uc == 2);
    assert(*again->pprev == again);
    rta_free(again);
    rta_free(entries[pos]);
  }
  assert(!rta_cache_count);
#if defined(CONFIG_MEMORY_OPTIMIZATIONS) || defined(RTA_INDEX_DYNAMIC) || defined(RTA_INDEX_SWISS)
  assert(rta_cache_size == RTA_MIN_SIZE);
#endif
#ifdef RTA_INDEX_SWISS
  assert(rta_control);
#endif
}

static void
check_churn(void)
{
  rta *entries[1000];
  for (uint pos = 0; pos < ARRAY_SIZE(entries); pos++)
    entries[pos] = get_attribute(pos, 0);

  for (uint round = 0; round < 200; round++)
    for (uint pos = 0; pos < ARRAY_SIZE(entries); pos += 2)
    {
      rta_free(entries[pos]);
      uint metric = pos + (round + 1) * ARRAY_SIZE(entries);
      entries[pos] = get_attribute(metric, 0);
      assert(entries[pos]->uc == 1 && entries[pos]->igp_metric == metric);
      rta *stable = get_attribute(pos + 1, 0);
      assert(stable == entries[pos + 1]);
      rta_free(stable);
    }

  for (uint pos = 0; pos < ARRAY_SIZE(entries); pos++)
    rta_free(entries[pos]);
  assert(!rta_cache_count);
}

int
main(void)
{
  resource_init();
  ev_init_list(&global_event_list);
  ev_init_list(&global_work_list);
  log_switch(1, NULL, NULL);
  rta_init();
  check_edits();
  check_pending();
  check_empty_edit();
  check_edit_order(false);
  check_edit_order(true);
  check_storage(0, 24);
  check_storage(1, 24);
  check_storage(MPLS_MAX_LABEL_STACK, 512);
  check_bgp_index();
  check_collisions();
  check_resize();
  check_churn();
#ifdef RTA_INDEX_STATS
  assert(rta_stats.peak_count == 80000);
#if defined(RTA_INDEX_DYNAMIC) || defined(RTA_INDEX_SWISS)
  assert(rta_stats.peak_bytes <= RTA_INDEX_BUDGET);
#endif
  printf("PASS collisions, resize, churn, peak %u entries, %u rebuilds\n",
         rta_stats.peak_count, rta_stats.rebuilds);
#endif
  rfree(rta_pool);
  return 0;
}
