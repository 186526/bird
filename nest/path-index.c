#include "nest/bird.h"
#include "nest/path-index.h"
#include "lib/hash.h"
#include "lib/bitops.h"

#ifdef CONFIG_BGP_OPTIMIZATIONS
#define PATH_THRESHOLD 128

struct path_array {
  struct path_array *next;
  net *network;
  rte **routes;
  uint count, capacity;
};

struct path_index {
  HASH(struct path_array) arrays;
};

#define PATH_EQ(left, right) ((left) == (right))
#define PATH_FN(network) ptr_hash(network)
#define PATH_KEY(array) ((array)->network)
#define PATH_NEXT(array) ((array)->next)
#define PATH_PARAMS /2, *2, 1, 1, 4, 20
HASH_DEFINE_REHASH_FN(PATH, struct path_array);

static struct path_array *
get_paths(rtable *table, net *network)
{
  return table->path_index ? HASH_FIND(table->path_index->arrays, PATH, network) : NULL;
}

void
path_index_forget(rtable *table, net *network)
{
  struct path_array *array = get_paths(table, network);
  if (!array)
    return;
  HASH_REMOVE2(table->path_index->arrays, PATH, table->rp, array);
  mb_free(array->routes);
  mb_free(array);
  if (!table->path_index->arrays.count)
  {
    HASH_FREE(table->path_index->arrays);
    mb_free(table->path_index);
    table->path_index = NULL;
  }
}

void
path_index_remove(rtable *table, net *network, uint slot)
{
  struct path_array *array = get_paths(table, network);
  if (!array)
    return;
  if (--array->count < PATH_THRESHOLD / 2)
    return path_index_forget(table, network);
  memmove(array->routes + slot, array->routes + slot + 1,
          (array->count - slot) * sizeof(rte *));
  if (array->count <= array->capacity / 4)
  {
    array->capacity /= 2;
    array->routes = mb_realloc(array->routes, array->capacity * sizeof(rte *));
  }
}

static struct path_array *
build_paths(rtable *table, net *network, uint scanned)
{
  if (!table->path_index)
  {
    table->path_index = mb_allocz(table->rp, sizeof(struct path_index));
    HASH_INIT(table->path_index->arrays, table->rp, 4);
  }
  struct path_array *array = mb_allocz(table->rp, sizeof(*array));
  array->network = network;
  array->capacity = scanned + 1;
  array->routes = mb_alloc(table->rp, array->capacity * sizeof(rte *));
  for (rte *route = network->routes; route; route = route->next)
    array->routes[array->count++] = route;
  HASH_INSERT2(table->path_index->arrays, PATH, table->rp, array);
  return array;
}

/* Only preference and eligibility have an unconditional order. Equal
 * preferences must keep the original scan order for conditional MED. */
static uint
find_position(const struct path_array *array, rte *route, uint start)
{
  uint end = array->count;
  while (start < end)
  {
    uint middle = start + (end - start) / 2;
    rte *current = array->routes[middle];
    if (rte_is_valid(current) &&
        (!rte_is_valid(route) || (current->attrs->pref > route->attrs->pref)))
      start = middle + 1;
    else
      end = middle;
  }
  while (start < array->count && !rte_better(route, array->routes[start]))
    start++;
  return start;
}

rte **
path_index_insert(rtable *table, net *network, rte *route, struct path_position position)
{
  struct path_array *array = get_paths(table, network);
  if (!array)
  {
    /* A replacement stops at the old source. Build only after a complete scan. */
    if (position.scanned < PATH_THRESHOLD - 1)
      return NULL;
    array = build_paths(table, network, position.scanned);
  }
  if (array->count == array->capacity)
  {
    array->capacity *= 2;
    array->routes = mb_realloc(array->routes, array->capacity * sizeof(rte *));
  }
  uint slot = find_position(array, route, position.start);
  memmove(array->routes + slot + 1, array->routes + slot,
          (array->count - slot) * sizeof(rte *));
  array->routes[slot] = route;
  array->count++;
  return slot ? &array->routes[slot - 1]->next : &network->routes;
}
#endif
