/* Private to one filter invocation. Filter edits replace the immutable
 * path, so its address also identifies the version used by these lookups. */
#ifndef BIRD_FILTER_PATH_CACHE_H
#define BIRD_FILTER_PATH_CACHE_H

#include "nest/attrs.h"

#ifdef CONFIG_FAST_HELPERS
struct f_path_cache {
  const adata *source;
  adata *numbers;
  uint capacity;
  uint length;
  u32 last, nonaggregated;
  byte has_set, decoded;
};

static inline struct f_path_cache *
f_path_summary(struct f_path_cache *cache, const adata *path)
{
  if (cache->source == path)
    return cache;

  cache->source = path;
  cache->length = cache->last = cache->nonaggregated = 0;
  cache->has_set = cache->decoded = 0;

  const byte *end = path->data + path->length;
  for (const byte *segment = path->data; segment < end; segment += 2 + 4 * segment[1])
  {
    uint type = segment[0], count = segment[1];
    if (type == AS_PATH_SEQUENCE)
      cache->length += count;
    if (type == AS_PATH_SET)
      cache->length++;
    if (!count)
      continue;

    if (type == AS_PATH_SET || type == AS_PATH_CONFED_SET)
    {
      cache->last = 0;
      cache->has_set = 1;
      continue;
    }

    cache->last = get_u32(segment + 2 + 4 * (count - 1));
    if (!cache->has_set)
      cache->nonaggregated = cache->last;
  }
  return cache;
}

/* Keep the segmented input for masks. Only operations that enumerate every
 * ASN (including members of AS sets and confederations) use this array. */
static inline const adata *
f_path_numbers(struct f_path_cache *cache, linpool *pool)
{
  if (cache->decoded)
    return cache->numbers;
  const adata *path = cache->source;
  if (!path->length)
    return &null_adata;

  if (path->length > cache->capacity)
  {
    cache->capacity = MAX(path->length, 2 * cache->capacity);
    cache->numbers = lp_alloc_adata(pool, cache->capacity);
  }

  u32 *words = int_set_get_data(cache->numbers);
  uint used = 0;
  const byte *pos = path->data;
  const byte *end = pos + path->length;
  while (pos < end)
  {
    uint count = pos[1];
    pos += 2;
    get_u32s(pos, words + used, count);
    used += count;
    pos += sizeof(u32) * count;
  }
  cache->numbers->length = used * sizeof(u32);
  cache->decoded = 1;
  return cache->numbers;
}
#endif
#endif
