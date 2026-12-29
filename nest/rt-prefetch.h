/* Bounded lookahead shared by route table walks. */
#ifndef BIRD_RT_PREFETCH_H
#define BIRD_RT_PREFETCH_H

#include "nest/route.h"
#include "nest/protocol.h"

#ifndef RT_FEED_PREFETCH
#define RT_FEED_PREFETCH 8
#endif

/* Only prefetch during this call. Notifications can change the table. */
static inline uint
rt_walk_prefetch(struct fib *fib, net *first, uint start, int pruning UNUSED)
{
#if RT_FEED_PREFETCH == 0
  (void) fib;
  (void) first;
  (void) start;
  return 0;
#else
  rte *routes[RT_FEED_PREFETCH];
  uint count = 0;
  uint end = MIN(start + ARRAY_SIZE(routes), fib->hash_size);

  for (uint pos = start + 1; pos < end; pos++)
    __builtin_prefetch(fib->hash_table[pos]);

  for (uint pos = start; (pos < end) && (count < ARRAY_SIZE(routes)); pos++)
  {
    struct fib_node *node = (pos == start) ? &first->n : fib->hash_table[pos];
    for (; node && (count < ARRAY_SIZE(routes)); node = node->next)
    {
      net *network = fib_node_to_user(fib, node);
      routes[count++] = network->routes;
      __builtin_prefetch(network->routes);
    }
  }

#ifndef RT_PREFETCH_ROUTES_ONLY
  /* During a flush the next candidate is likely to be exported. Do not
   * retain either route across the notification that removes the winner. */
  if (pruning)
    for (uint pos = 0; pos < count; pos++)
    {
      rte *best = routes[pos];
      if (best && best->next && best->sender->flush_active)
      {
        routes[pos] = best->next;
        __builtin_prefetch(routes[pos]);
      }
    }

  for (uint pos = 0; pos < count; pos++)
    if (routes[pos])
      __builtin_prefetch(routes[pos]->attrs);

  for (uint pos = 0; pos < count; pos++)
    if (routes[pos])
      __builtin_prefetch(routes[pos]->attrs->eattrs);

#endif
  return count;
#endif
}

static inline uint
rt_feed_prefetch(struct fib *fib, net *first, uint start)
{
  return rt_walk_prefetch(fib, first, start, 0);
}

#endif
