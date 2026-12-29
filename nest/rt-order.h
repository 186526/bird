/* BIRD -- iteration in network allocation order on external IP tables */
#ifndef BIRD_RT_ORDER_H
#define BIRD_RT_ORDER_H

#include "lib/buffer.h"

#define RT_ORDER_PAGE 1024

struct rt_order {
  BUFFER_(net **) pages;
  struct hmap occupied;
  uint end;
  uint prune;
  uint prune_end;
  int limited;
  int cleaning;
};

static inline net **
rt_order_slot(struct rt_order *order, uint index)
{
  return &order->pages.data[index / RT_ORDER_PAGE][index % RT_ORDER_PAGE];
}

static inline void
rt_order_init(rtable *table)
{
  struct rt_order *order = table->order = mb_allocz(table->rp, sizeof(*order));
  BUFFER_INIT(order->pages, table->rp, 4);
  hmap_init(&order->occupied, table->rp, RT_ORDER_PAGE / 8);
}

/* Only the main table prune walk deletes these networks. Reuse holes
 * without shifting a cursor held by an interrupted feed. */
static inline void
rt_order_add(rtable *table, net *network)
{
  struct rt_order *order = table->order;
  uint index = hmap_alloc(&order->occupied);
  if (index / RT_ORDER_PAGE == order->pages.used)
    BUFFER_PUSH(order->pages) = mb_alloc(table->rp, RT_ORDER_PAGE * sizeof(net *));
  *rt_order_slot(order, index) = network;
  order->end = MAX(order->end, index + 1);
}

static inline void
rt_order_remove(struct rt_order *order)
{
  *rt_order_slot(order, order->prune) = NULL;
  hmap_clear(&order->occupied, order->prune);
}

static inline void
rt_order_trim(struct rt_order *order)
{
  while (order->end && !*rt_order_slot(order, order->end - 1))
    order->end--;
  while (order->pages.used && (order->pages.used - 1) * RT_ORDER_PAGE >= order->end)
    mb_free(order->pages.data[--order->pages.used]);
}

/* Fetch each address again after notifications. Only the integer offset
 * survives the call, even if a new page reallocates the page directory. */
static inline net *
rt_order_read(struct rt_order *order, uint pos, int pruning UNUSED)
{
#if RT_FEED_PREFETCH > 0
  uint distance = RT_FEED_PREFETCH;
  if (order->end - pos > 4 * distance)
    __builtin_prefetch(*rt_order_slot(order, pos + 4 * distance));
  if (order->end - pos > 3 * distance)
  {
    net *ahead = *rt_order_slot(order, pos + 3 * distance);
    if (ahead)
      __builtin_prefetch(ahead->routes);
  }
#ifndef RT_PREFETCH_ROUTES_ONLY
  if (pruning && (order->end - pos > 2 * distance))
  {
    net *ahead = *rt_order_slot(order, pos + 2 * distance);
    if (ahead && ahead->routes)
      __builtin_prefetch(ahead->routes->next);
  }
  if (order->end - pos > distance)
  {
    net *ahead = *rt_order_slot(order, pos + distance);
    rte *route = ahead ? ahead->routes : NULL;
    if (route)
    {
      if (pruning && route->next && route->sender->flush_active)
        route = route->next;
      __builtin_prefetch(route->attrs);
      __builtin_prefetch(route->attrs->eattrs);
    }
  }
#endif
#endif
  return *rt_order_slot(order, pos);
}

#endif
