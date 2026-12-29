/*
 *	BIRD -- Route Display Routines
 *
 *	(c) 1998--2000 Martin Mares <mj@ucw.cz>
 *	(c) 2017       Jan Moskyto Matejka <mq@jmq.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#undef LOCAL_DEBUG

#include "nest/bird.h"
#include "nest/route.h"
/* A CLI scan can warm more routes at once than a notification walk. */
#ifndef RT_FEED_PREFETCH
#define RT_FEED_PREFETCH 32
#endif
#include "nest/rt-prefetch.h"
#include "nest/rt-order.h"
#include "nest/protocol.h"
#include "nest/cli.h"
#include "nest/iface.h"
#include "nest/damping.h"
#include "lib/string.h"
#include "filter/filter.h"
#include "filter/compiler.h"
#include "filter/data.h"
#include "sysdep/unix/krt.h"

struct rt_show_output {
  struct rt_show_data *query;
  btime lastmod;
  char time[TM_DATETIME_BUFFER_SIZE];
  const char *dest, *proto, *marker;
  char info[256];
  const byte *suffix;
  uint suffix_length;
  const struct proto *static_source;
  uint static_pref;
  uint count_pos, count_end;
};

static const char *
rt_show_time(struct cli *client, btime lastmod)
{
  struct rt_show_output *output = client->rover;
  if (!output->time[0] || (output->lastmod != lastmod))
  {
    tm_format_time(output->time, client->tf ?: &config->tf_route, lastmod);
    output->lastmod = lastmod;
    output->suffix = NULL;
  }
  return output->time;
}

static void
rt_show_table(struct cli *c, struct rt_show_data *d)
{
  /* No table blocks in 'show route count' */
  if (d->stats == 2)
    return;

  if (d->last_table) cli_printf(c, -1007, "");
  cli_printf(c, -1007, "Table %s:", d->tab->table->name);
  d->last_table = d->tab;
}

static inline struct krt_proto *
rt_show_get_kernel(struct rt_show_data *d)
{
  struct proto_config *krt = d->tab->table->config->krt_attached;
  return krt ? (struct krt_proto *) krt->proto : NULL;
}

struct rt_show_header {
  const char *prefix, *dest, *proto, *time, *from, *marker, *info;
};

static inline void
rt_show_header(struct cli *client, const struct rt_show_header *line, rte *route, int preferred)
{
  struct rt_show_output *output = client->rover;
  struct cli_out *out = client->tx_write;
  /* The CLI owns all output blocks until the continuation returns. Reuse
   * only complete continuation lines without a varying source address. */
  byte *start = (out && (client->last_reply == 1007) && !line->from[0]) ? out->wpos : NULL;
  size_t prefix = start ? strlen(line->prefix) : 0;
  size_t width = MAX(20, prefix);

  if (start && output->suffix && (output->dest == line->dest) &&
      (output->proto == line->proto) && (output->marker == line->marker) &&
      !strcmp(output->info, line->info))
  {
    size_t size = 1 + width + output->suffix_length;
    if ((size < CLI_LINE_SIZE) && (size <= (size_t) (out->end - start)))
    {
      *start++ = ' ';
      memcpy(start, line->prefix, prefix);
      memset(start + prefix, ' ', width - prefix);
      memcpy(start + width, output->suffix, output->suffix_length);
      out->wpos += size;
      return;
    }
  }

  cli_printf(client, -1007, "%-20s %s [%s %s%s]%s%s", line->prefix, line->dest,
             line->proto, line->time, line->from, line->marker, line->info);
  if (start && (out == client->tx_write) && (client->last_reply == 1007))
  {
    output->dest = line->dest;
    output->proto = line->proto;
    output->marker = line->marker;
    strcpy(output->info, line->info);
    output->suffix = start + 1 + width;
    output->suffix_length = out->wpos - output->suffix;
    /* static_get_route_info() prints just the preference without an IGP metric. */
    output->static_source = preferred && (route->src->proto->proto->class == PROTOCOL_STATIC) &&
      !ea_find(route->attrs->eattrs, EA_GEN_IGP_METRIC) ? route->src->proto : NULL;
    output->static_pref = route->attrs->pref;
  }
}

/* Repeated primary static routes only need a different prefix. Keep the
 * normal path for labels, metrics, multiple paths and extra output lines. */
static inline int
rt_show_repeat_static(struct cli *client, rte *route)
{
  struct rt_show_output *output = client->rover;
  const net_addr *addr = route->net->n.addr;
  rta *attrs = route->attrs;
  if (!output->suffix || (output->static_source != route->src->proto) || (addr->type != NET_IP4) ||
      (output->static_pref != attrs->pref) || (output->lastmod != route->lastmod) ||
      (attrs->dest == RTD_UNICAST) ||
      (output->dest != rta_dest_name(attrs->dest)) || ipa_nonzero(attrs->from) ||
      (client->last_reply != 1007))
    return 0;

  /* Both attributes are at the beginning of the sorted attribute space. */
  ea_list *list = attrs->eattrs;
  if (list && (!(list->flags & EALF_SORTED) || list->next ||
               (list->count && (list->attrs[0].id <= EA_MPLS_LABEL))))
    return 0;

  struct cli_out *out = client->tx_write;
  uint size = 21 + output->suffix_length;
  if ((size >= CLI_LINE_SIZE) || (out->end - out->wpos < size))
    return 0;

  byte *start = out->wpos;
  *start = ' ';
  char *end = ip4_px_ntop(net4_prefix(addr), net4_pxlen(addr), start + 1);
  memset(end, ' ', (char *) start + 21 - end);
  memcpy(start + 21, output->suffix, output->suffix_length);
  out->wpos += size;
  return 1;
}

static void
rt_show_rte(struct cli *c, byte *ia, rte *e, struct rt_show_data *d, int primary)
{
  byte from[IPA_MAX_TEXT_LENGTH+8];
  byte info[256];
  rta *a = e->attrs;
  int sync_error = d->kernel ? krt_get_sync_error(d->kernel, e) : 0;
  void (*get_route_info)(struct rte *, byte *buf);
  struct nexthop *nh;

  const char *tm = rt_show_time(c, e->lastmod);
  if (ipa_nonzero(a->from) && !ipa_equal(a->from, a->nh.gw))
    bsprintf(from, " from %I", a->from);
  else
    from[0] = 0;

  /* Need to normalize the extended attributes */
  if (d->verbose && !rta_is_cached(a) && a->eattrs)
    ea_normalize(a->eattrs);

  get_route_info = e->src->proto->proto->get_route_info;
  if (get_route_info)
    get_route_info(e, info);
  else
    bsprintf(info, " (%d)", a->pref);

  if (d->last_table != d->tab)
    rt_show_table(c, d);

  rt_show_header(c, &(struct rt_show_header) {
    .prefix = (char *) ia, .dest = rta_dest_name(a->dest),
    .proto = e->src->proto->name, .time = tm, .from = (char *) from,
    .marker = primary ? (sync_error ? " !" : " *") : "", .info = (char *) info,
  }, e, primary && !sync_error);

  if (d->verbose)
    damping_show_route(c, e);

  if (a->dest == RTD_UNICAST)
    for (nh = &(a->nh); nh; nh = nh->next)
    {
      char mpls[MPLS_MAX_LABEL_STRING], *lsp = mpls;
      char *onlink = (nh->flags & RNF_ONLINK) ? " onlink" : "";
      char weight[16] = "";

      if (nh->labels)
	{
	  lsp += bsprintf(lsp, " mpls %d", nh->label[0]);
	  for (int i=1;i<nh->labels; i++)
	    lsp += bsprintf(lsp, "/%d", nh->label[i]);
	}
      *lsp = '\0';

      if (a->nh.next)
	bsprintf(weight, " weight %d", nh->weight + 1);

      if (ipa_nonzero(nh->gw))
	cli_printf(c, -1007, "\tvia %I on %s%s%s%s",
		   nh->gw, nh->iface->name, mpls, onlink, weight);
      else
	cli_printf(c, -1007, "\tdev %s%s%s",
		   nh->iface->name, mpls,  onlink, weight);
    }

  if (d->verbose)
    rta_show(c, a);
}

static inline int
rt_show_plain_count(const struct rt_show_data *show)
{
  return (show->stats == 2) && !show->addr && !show->primary_only &&
    !show->filtered && !show->damped && !show->export_mode &&
    !show->tab->export_channel && !show->show_protocol &&
    (show->filter == FILTER_ACCEPT);
}

static inline int
rt_show_yield(struct rt_show_data *d)
{
#ifdef CONFIG_CLI_SCHEDULING
  return d->deadline && (!d->remaining || d->examined >= 4096 ||
    (!(d->examined & 31) && current_time_now() >= d->deadline));
#else
  return 0;
#endif
}

static void
rt_show_net(struct cli *c, net *n, struct rt_show_data *d, uint verdict)
{
  rte *e, *ee;
  byte ia[NET_MAX_TEXT_LENGTH+16+1];
  struct channel *ec = d->tab->export_channel;

  /* The Clang static analyzer complains that ec may be NULL.
   * It should be ensured to be not NULL by rt_show_prepare_tables() */
  ASSUME(!d->export_mode || ec);

  int first = 1;
  int first_show = 1;
  int last_label = 0;
  int pass = 0;

  int primary = n->routes && !rte_is_damped(n->routes);
  net_addr *resume_addr = d->resume_net;

  e = n->routes;
  if (d->resume_net)
  {
    while (e && e->id != d->resume_id) e = e->next;
    first = d->resume_first;
    first_show = d->resume_show;
    last_label = d->resume_label;
    pass = d->resume_pass;
    d->resume_net = NULL;
  }

  for (; e; e = e->next)
    {
      if (e != n->routes && rt_show_yield(d))
      {
	if (!resume_addr)
	{
	  resume_addr = lp_alloc(c->parser_pool, n->n.addr->length);
	  net_copy(resume_addr, n->n.addr);
	}
	d->resume_net = resume_addr;
	d->resume_id = e->id;
	d->resume_first = first;
	d->resume_show = first_show;
	d->resume_label = last_label;
	d->resume_pass = pass;
	return;
      }
      d->examined++;
      if (d->filtered && !rte_is_filtered(e))
	continue;
      if (d->damped && !(rte_is_damped(e) && !rte_is_filtered(e)))
	continue;
      if (!d->filtered && !d->damped && !rte_is_valid(e))
	continue;

      d->rt_counter++;
      d->net_counter += first;
      first = 0;

      if (pass)
	continue;

      ee = e;

      /* Export channel is down, do not try to export routes to it */
      if (ec && (ec->export_state == ES_DOWN))
	goto skip;

      if (d->export_mode == RSEM_EXPORTED)
        {
	  if (!bmap_test(&ec->export_map, ee->id))
	    goto skip;

	  // if (ec->ra_mode != RA_ANY)
	  //   pass = 1;
        }
      else if ((d->export_mode == RSEM_EXPORT) && (ec->ra_mode == RA_MERGED))
	{
	  /* Special case for merged export */
	  rte *rt_free;
	  e = rt_export_merged(ec, n, &rt_free, c->show_pool, 1);
	  pass = 1;

	  if (!e)
	  { e = ee; goto skip; }
	}
      else if (d->export_mode)
	{
	  struct proto *ep = ec->proto;
	  int ic = ep->preexport ? ep->preexport(ec, e) : 0;

	  if (ec->ra_mode == RA_OPTIMAL || ec->ra_mode == RA_MERGED)
	    pass = 1;

	  if (ic < 0)
	    goto skip;

	  if (d->export_mode > RSEM_PREEXPORT)
	    {
	      /*
	       * FIXME - This shows what should be exported according to current
	       * filters, but not what was really exported. 'configure soft'
	       * command may change the export filter and do not update routes.
	       */
	      int do_export = (ic > 0) ||
		(f_run(ec->out_filter, &e, c->show_pool, FF_SILENT) <= F_ACCEPT);

	      if (do_export != (d->export_mode == RSEM_EXPORT))
		goto skip;

	      if ((d->export_mode == RSEM_EXPORT) && (ec->ra_mode == RA_ACCEPTED))
		pass = 1;
	    }
	}

      if (d->show_protocol && (d->show_protocol != e->src->proto))
	goto skip;

      if ((verdict == BIRD_FC_CONTINUE ? (uint) f_run(d->filter, &e, c->show_pool, 0) : verdict) > F_ACCEPT)
	goto skip;

      if ((d->stats < 2) && !(primary && (e == n->routes) && !e->next &&
                             !d->verbose && !d->kernel && rt_show_repeat_static(c, e)))
      {
	int label = (int) ea_get_int(e->attrs->eattrs, EA_MPLS_LABEL, (uint) -1);

	if (first_show || (last_label != label))
	{
	  if (label < 0)
	    net_format(n->n.addr, ia, sizeof(ia));
	  else
	    bsnprintf(ia, sizeof(ia), "%N mpls %d", n->n.addr, label);
	}
	else
	  ia[0] = 0;

	rt_show_rte(c, ia, e, d, primary && (e->net->routes == ee));
	first_show = 0;
	last_label = label;
      }

      d->show_counter++;
      if (d->remaining && !rt_show_plain_count(d)) d->remaining--;

    skip:
      if (e != ee)
      {
	rte_free(e);
	e = ee;
      }
      lp_flush(c->show_pool);

      if (d->primary_only)
	break;
    }
}

static void
rt_show_cleanup(struct cli *c)
{
  struct rt_show_output *output = c->rover;
  struct rt_show_data *d = output->query;
  struct rt_show_data_rtable *tab;
  if (d->query_config) fc_destroy(d->query_config);

  /* Unlink the iterator */
  if (d->table_open && !d->trie_walk && !output->count_end)
    fit_get(&d->tab->table->fib, &d->fit);

  if (d->walk_lock)
    rt_unlock_trie(d->tab->table, d->walk_lock);

  /* Unlock referenced tables */
  WALK_LIST(tab, d->tables)
    rt_unlock_table(tab->table);
}

static void
rt_show_batch(struct cli *c, struct rt_show_data *d, rte **routes, uint count)
{
  uint results[BIRD_FC_WIDTH];
  uint done = fc_batch(d->filter, routes, count, results);
  /* Only single, valid routes reach this batch. A completed pure
   * predicate needs no temporary route, formatting or pool flush. */
  if ((done == count) && (d->stats == 2) && !d->filtered && !d->damped &&
      !d->show_protocol && !d->tab->export_channel && !d->resume_net)
  {
    uint accepted = 0;
    for (uint pos = 0; pos < count; pos++)
      accepted += results[pos] == F_ACCEPT;
    d->examined += count;
    d->rt_counter += count;
    d->net_counter += count;
    d->show_counter += accepted;
    if (d->remaining)
      d->remaining -= accepted;
    return;
  }
  for (uint pos = 0; pos < count; pos++)
    rt_show_net(c, routes[pos]->net, d, pos < done ? results[pos] : BIRD_FC_CONTINUE);
}

static int
rt_show_exact(struct cli *c, struct rt_show_data *d)
{
  rtable *table = d->tab->table;
  d->kernel = rt_show_get_kernel(d);

  /* Keep the original longest match across yields, even if the table changes. */
  net *match;
  if (d->resume_net)
    match = net_find(table, d->resume_net);
  else if (d->addr_mode == RSD_ADDR_FOR)
    match = net_route(table, d->addr);
  else
    match = net_find(table, d->addr);

  if (match)
    rt_show_net(c, match, d, BIRD_FC_CONTINUE);
  else
    d->resume_net = NULL;

  if (d->resume_net)
    return 0;

  d->tab = NODE_NEXT(d->tab);
  if (NODE_VALID(d->tab))
    return 0;

  if (d->rt_counter)
    cli_printf(c, 0, "");
  else
    cli_printf(c, 8001, "Network not found");
  return 1;
}

/* A plain count has no filter or export callbacks. Keep pointers only
 * within the step, and reattach the iterator before yielding to the CLI. */
static uint
rt_count_collect(struct fib *fib, struct fib_iterator *cursor, net **batch, uint limit)
{
  uint used = 0;
  FIB_ITERATE_START(fib, cursor, net, network)
  {
    if (used == limit)
    {
      FIB_ITERATE_PUT(cursor);
      return used;
    }

    if ((hpos_ + 32) < fib->hash_size)
      __builtin_prefetch(fib->hash_table[hpos_ + 32]);

    batch[used++] = network;
    rte *head = network->routes;
    if (head)
    {
      __builtin_prefetch(head);
      __builtin_prefetch(&head->flags);
    }
  }
  FIB_ITERATE_END;
  FIB_ITERATE_PUT_END(cursor);
  return used;
}

static int
rt_show_count_step(struct cli *client, struct rt_show_data *show, struct fib *fib, uint limit)
{
  struct fib_iterator *cursor = &show->fit;
  net *batch[64];

  do
  {
    uint count = MIN(MIN(limit, 4096 - show->examined), ARRAY_SIZE(batch));
    uint used = rt_count_collect(fib, cursor, batch, count);
    uint visible = 0, pos = 0;
    for (; pos < used; pos++)
    {
      rte *head = batch[pos]->routes;
      if (show->examined >= 4096)
        break;
      if (head && head->next)
      {
        rt_show_net(client, batch[pos], show, BIRD_FC_CONTINUE);
        if (show->resume_net || rt_show_yield(show))
        {
          pos++;
          break;
        }
      }
      else
      {
        show->examined++;
        visible += rte_is_valid(head);
      }
    }

    show->rt_counter += visible;
    show->show_counter += visible;
    show->net_counter += visible;
    if (pos < used)
    {
      fit_get(fib, cursor);
      fit_put(cursor, &batch[pos]->n);
      return 1;
    }

    limit -= used;
    if (show->resume_net)
      return 1;
  }
  while (cursor->prev && limit && (show->examined < 4096) &&
         (!show->deadline || current_time_now() < show->deadline));
  return cursor->prev != NULL;
}

/* A read-only full-table count exposes no prefix order. The numeric
 * cursor survives CLI yields, unlike pointers to routes or their pages. */
static int
rt_count_ordered(struct cli *client, struct rt_show_data *show, uint budget)
{
  struct rt_show_output *output = client->rover;
  struct rt_order *order = show->tab->table->order;
  uint end = MIN(output->count_end, order->end);
  rte *batch[CONFIG_FILTER_BATCH_WIDTH];
  uint used = 0;

  while (output->count_pos < end && budget-- && !rt_show_yield(show))
  {
    net *network = rt_order_read(order, output->count_pos++, 0);
    rte *route = network ? network->routes : NULL;
    if (route && route->next)
    {
      if (used)
        rt_show_batch(client, show, batch, used);
      used = 0;
      if (rt_show_yield(show))
      {
        output->count_pos--;
        return 1;
      }
      rt_show_net(client, network, show, BIRD_FC_CONTINUE);
      if (show->resume_net)
        return 1;
    }
    else if (!rte_is_valid(route))
      show->examined++;
    else if (!show->filter)
    {
      show->examined++;
      show->net_counter++;
      show->rt_counter++;
      show->show_counter++;
    }
    else
      batch[used++] = route;

    if (used && (used == ARRAY_SIZE(batch) || used == show->remaining || show->examined + used >= 4096))
    {
      rt_show_batch(client, show, batch, used);
      used = 0;
    }
  }
  if (used)
    rt_show_batch(client, show, batch, used);
  return output->count_pos < end;
}

static void
rt_show_cont(struct cli *c)
{
  struct rt_show_output *output = c->rover;
  /* The event loop holds both clocks fixed only until we yield. */
  output->time[0] = 0;
  output->suffix = NULL;
  struct rt_show_data *d = output->query;
  struct rtable *tab = d->tab->table;
  d->examined = 0;
#ifdef CONFIG_CLI_SCHEDULING
  unsigned max = 4096;
  d->remaining = 256;
  d->deadline = current_time_now() + 5 MS_;
#elif defined(DEBUGGING)
  unsigned max = 4;
#else
  unsigned max = 64;
#endif
  struct fib *fib = &tab->fib;
  struct fib_iterator *it = &d->fit;

  if (d->running_on_config && (d->running_on_config != config))
  {
    cli_printf(c, 8004, "Stopped due to reconfiguration");
    goto done;
  }

  if (d->addr && (d->addr_mode != RSD_ADDR_IN))
  {
    if (!rt_show_exact(c, d))
      return;
    goto done;
  }

  if (!d->table_open)
  {
    /* We use either trie-based walk or fib-based walk */
    d->trie_walk = tab->trie &&
      (d->addr_mode == RSD_ADDR_IN) &&
      net_val_match(tab->addr_type, NB_IP);

    if (d->trie_walk && !d->walk_state)
      d->walk_state = lp_allocz(c->parser_pool, sizeof (struct f_trie_walk_state));

    output->count_pos = output->count_end = 0;
    if (tab->order && fib->entries >= 4096 && d->stats == 2 && !d->addr &&
        !d->primary_only && !d->filtered && !d->damped && !d->export_mode &&
        !d->tab->export_channel && !d->show_protocol &&
        (!d->filter || fc_can_batch(d->filter)))
      output->count_end = tab->order->end;
    else if (d->trie_walk)
    {
      d->walk_lock = rt_lock_trie(tab);
      trie_walk_init(d->walk_state, tab->trie, d->addr);
    }
    else
      FIB_ITERATE_INIT(&d->fit, &tab->fib);

    d->table_open = 1;
    d->table_counter++;
    d->kernel = rt_show_get_kernel(d);

    d->show_counter_last = d->show_counter;
    d->rt_counter_last   = d->rt_counter;
    d->net_counter_last  = d->net_counter;

    if (d->tables_defined_by & RSD_TDB_SET)
      rt_show_table(c, d);
  }

  if (d->resume_net)
  {
    net *resume = net_find(tab, d->resume_net);
    if (resume)
      rt_show_net(c, resume, d, BIRD_FC_CONTINUE);
    else
      d->resume_net = NULL;
    if (d->resume_net || rt_show_yield(d)) return;
  }

  if (output->count_end && tab->order)
  {
    if (rt_count_ordered(c, d, max))
      return;
  }
  else if (rt_show_plain_count(d))
  {
    if (rt_show_count_step(c, d, fib, max))
      return;
  }
  else if (d->trie_walk)
  {
    /* Trie-based walk */
    net_addr addr;
    while (!rt_show_yield(d) && max && trie_walk_next(d->walk_state, &addr))
    {
      max--;
      net *n = net_find(tab, &addr);
      if (!n)
      { d->examined++; continue; }

      rt_show_net(c, n, d, BIRD_FC_CONTINUE);
      if (d->resume_net) return;
    }
    if (!max || rt_show_yield(d)) return;

    rt_unlock_trie(tab, d->walk_lock);
    d->walk_lock = NULL;
  }
  else
  {
    /* fib-based walk */
    rte *batch[CONFIG_FILTER_BATCH_WIDTH];
    uint used = 0, warm = 0;
    FIB_ITERATE_START(fib, it, net, n)
    {
      if (d->stats == 2 && hpos_ + 16 < fib->hash_size)
        __builtin_prefetch(fib->hash_table[hpos_ + 16]);
      if (d->stats != 2 && !warm && fib->entries >= 4096)
        warm = rt_feed_prefetch(fib, n, hpos_);
      if (warm) warm--;
      if (!max-- || rt_show_yield(d))
      {
	if (used) rt_show_batch(c, d, batch, used);
	FIB_ITERATE_PUT(it);
	return;
      }
      if (!n->routes || ((d->addr_mode == RSD_ADDR_IN) && !net_in_netX(n->n.addr, d->addr)))
	d->examined++;
      else if (!d->export_mode && !n->routes->next && fc_can_batch(d->filter) &&
	       rte_is_valid(n->routes))
      {
        __builtin_prefetch(n->routes->attrs);
	batch[used++] = n->routes;
	if (used == ARRAY_SIZE(batch) || used >= d->remaining || d->examined + used >= 4096)
	{
	  rt_show_batch(c, d, batch, used);
	  used = 0;
	}
      }
      else
      {
	if (used) rt_show_batch(c, d, batch, used);
	used = 0;
	if (rt_show_yield(d)) { FIB_ITERATE_PUT(it); return; }
	rt_show_net(c, n, d, BIRD_FC_CONTINUE);
	if (d->resume_net) { FIB_ITERATE_PUT_NEXT(it, fib); return; }
      }
    }
    FIB_ITERATE_END;
    if (used) rt_show_batch(c, d, batch, used);
  }

  if (d->stats)
  {
    if (d->last_table != d->tab)
      rt_show_table(c, d);

    cli_printf(c, -1007, "%d of %d routes for %d networks in table %s",
	       d->show_counter - d->show_counter_last, d->rt_counter - d->rt_counter_last,
	       d->net_counter - d->net_counter_last, tab->name);
  }

  d->kernel = NULL;
  d->table_open = 0;
  d->tab = NODE_NEXT(d->tab);

  if (NODE_VALID(d->tab))
    return;

  if (d->stats && (d->table_counter > 1))
  {
    if (d->last_table) cli_printf(c, -1007, "");
    cli_printf(c, 14, "Total: %d of %d routes for %d networks in %d tables",
	       d->show_counter, d->rt_counter, d->net_counter, d->table_counter);
  }
  else
    cli_printf(c, 0, "");

done:
  rt_show_cleanup(c);
  c->cont = c->cleanup = NULL;
}

struct rt_show_data_rtable *
rt_show_add_table(struct rt_show_data *d, rtable *t)
{
  struct rt_show_data_rtable *tab = cfg_allocz(sizeof(struct rt_show_data_rtable));
  tab->table = t;
  add_tail(&(d->tables), &(tab->n));
  return tab;
}

static inline void
rt_show_get_default_tables(struct rt_show_data *d)
{
  struct channel *c;
  struct rt_show_data_rtable *tab;

  if (d->export_channel)
  {
    c = d->export_channel;
    tab = rt_show_add_table(d, c->table);
    tab->export_channel = c;
    return;
  }

  if (d->export_protocol)
  {
    WALK_LIST(c, d->export_protocol->channels)
    {
      if (c->export_state == ES_DOWN)
	continue;

      tab = rt_show_add_table(d, c->table);
      tab->export_channel = c;
    }
    return;
  }

  if (d->show_protocol)
  {
    WALK_LIST(c, d->show_protocol->channels)
      rt_show_add_table(d, c->table);
    return;
  }

  for (int i=1; i<NET_MAX; i++)
    if (config->def_tables[i] && config->def_tables[i]->table)
      rt_show_add_table(d, config->def_tables[i]->table);
}

static inline void
rt_show_prepare_tables(struct rt_show_data *d)
{
  struct rt_show_data_rtable *tab, *tabx;

  /* Add implicit tables if no table is specified */
  if (EMPTY_LIST(d->tables))
    rt_show_get_default_tables(d);

  WALK_LIST_DELSAFE(tab, tabx, d->tables)
  {
    /* Ensure there is defined export_channel for each table */
    if (d->export_mode)
    {
      if (!tab->export_channel && d->export_channel &&
	  (tab->table == d->export_channel->table))
	tab->export_channel = d->export_channel;

      if (!tab->export_channel && d->export_protocol)
	tab->export_channel = proto_find_channel_by_table(d->export_protocol, tab->table);

      if (!tab->export_channel)
      {
	if (d->tables_defined_by & RSD_TDB_NMN)
	  cf_error("No export channel for table %s", tab->table->name);

	rem_node(&(tab->n));
	continue;
      }
    }

    /* Ensure specified network is compatible with each table */
    if (d->addr && (tab->table->addr_type != d->addr->type))
    {
      if (d->tables_defined_by & RSD_TDB_NMN)
	cf_error("Incompatible type of prefix/ip for table %s", tab->table->name);

      rem_node(&(tab->n));
      continue;
    }
  }

  /* Ensure there is at least one table */
  if (EMPTY_LIST(d->tables))
    cf_error("No valid tables");
}

void
rt_show(struct rt_show_data *d)
{
  struct rt_show_data_rtable *tab;

  /* Filtered and damped routes are neither exported nor have sensible ordering */
  int invalid = d->filtered || d->damped;
  if ((invalid && (d->export_mode || d->primary_only)) ||
      (d->filtered && d->damped))
    cf_error("Incompatible show route options");

  rt_show_prepare_tables(d);

  WALK_LIST(tab, d->tables)
    rt_lock_table(tab->table);

  /* There is at least one table */
  d->tab = HEAD(d->tables);
  if ((!d->addr || (d->addr_mode == RSD_ADDR_IN)) &&
      new_config->filter_roots && d->filter == new_config->filter_roots)
  {
    d->query_config = cfg_allocz(sizeof(struct config));
    d->query_config->mem = this_cli->parser_pool;
    d->query_config->filter_roots = new_config->filter_roots;
    /* A queued compilation can be retried after a configuration switch. */
    if (config->compiler_name)
      d->query_config->compiler_name = lp_strdup(d->query_config->mem, config->compiler_name);
    if (config->compiler_options)
      d->query_config->compiler_options = lp_strdup(d->query_config->mem, config->compiler_options);
    d->query_config->compiler_mode = config->compiler_mode;
    fc_commit(d->query_config);
  }
  struct rt_show_output *output = cfg_allocz(sizeof(*output));
  output->query = d;
  this_cli->cont = rt_show_cont;
  this_cli->cleanup = rt_show_cleanup;
  this_cli->rover = output;
}
