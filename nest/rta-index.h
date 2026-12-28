/*
 * Private route attribute index experiments. Select RTA_INDEX_DYNAMIC or
 * RTA_INDEX_SWISS at build time. RTA_INDEX_SCALAR forces portable masks.
 * RTA_INDEX_STATS is only for diagnostic builds (show memory).
 */
#ifndef _BIRD_RTA_INDEX_H_
#define _BIRD_RTA_INDEX_H_

#if defined(RTA_INDEX_DYNAMIC) && defined(RTA_INDEX_SWISS)
#error "Select only one experimental route attribute index"
#endif

#define RTA_MIN_SIZE 32u
static uint rta_cache_count;
static uint rta_cache_size = RTA_MIN_SIZE;
static uint rta_cache_limit;
static uint rta_cache_mask;
static rta **rta_hash_table;

#ifdef RTA_INDEX_STATS
static struct {
  u64 depth[2][6];
  u64 groups;
  uint peak_count, bytes, peak_bytes, rebuilds;
} rta_stats;

static void
rta_record_size(uint bytes)
{
  rta_stats.peak_bytes = MAX(rta_stats.peak_bytes, rta_stats.bytes + bytes);
  rta_stats.bytes = bytes;
}

static inline void
rta_record_depth(uint examined, int hit)
{
  uint bin = examined;
  if (examined > 2)
    bin = 3 + (examined > 4) + (examined > 8);
  rta_stats.depth[hit][bin]++;
}

static void
rta_show_stats(struct cli *session)
{
  cli_printf(session, -1018, "Attribute index: %u live, %u peak, %u slots, %u peak bytes, %u rebuilds, %lu groups",
             rta_cache_count, rta_stats.peak_count, rta_cache_size, rta_stats.peak_bytes,
             rta_stats.rebuilds, rta_stats.groups);
  for (uint hit = 0; hit <= 1; hit++)
  {
    const u64 *bins = rta_stats.depth[hit];
    cli_printf(session, -1018, "Attribute %s candidates (0/1/2/3-4/5-8/9+): %lu %lu %lu %lu %lu %lu",
               hit ? "hit" : "miss", bins[0], bins[1], bins[2], bins[3], bins[4], bins[5]);
  }
}
#define RTA_COUNT(statement) do { statement; } while (0)
#else
#define RTA_COUNT(statement) do { } while (0)
#endif

#if defined(RTA_INDEX_DYNAMIC) || defined(RTA_INDEX_SWISS)
#ifndef RTA_INDEX_BUDGET
#define RTA_INDEX_BUDGET (16u << 20)
#endif
/* Reserve room for both arrays during a same-size tombstone rebuild. */
#define RTA_CAN_SIZE(size) ((size) <= RTA_INDEX_BUDGET / (2 * RTA_SLOT_BYTES))
#else
#define RTA_CAN_SIZE(size) ((size) <= 32768u)
#endif

#ifdef RTA_INDEX_SWISS
#include "lib/bitops.h"
#if defined(__SSE2__) && !defined(RTA_INDEX_SCALAR)
#include <emmintrin.h>
#endif

#define RTA_SLOT_BYTES (sizeof(rta *) + 1)
#define RTA_GROUP 16u
#define RTA_EMPTY 0x80
#define RTA_DELETED 0xfe
static byte *rta_control;
static uint rta_deleted;

static inline uint
rta_group_matches(const byte *control, byte tag)
{
#if defined(__SSE2__) && !defined(RTA_INDEX_SCALAR)
  __m128i group = _mm_loadu_si128((const __m128i *) control);
  return _mm_movemask_epi8(_mm_cmpeq_epi8(group, _mm_set1_epi8(tag)));
#else
  uint mask = 0;
  for (uint pos = 0; pos < RTA_GROUP; pos++)
    mask |= (control[pos] == tag) << pos;
  return mask;
#endif
}

static inline uint
rta_group_start(uint hash)
{
  return hash & rta_cache_mask & ~(RTA_GROUP - 1);
}

static inline void
rta_place(rta *entry, uint slot)
{
  rta_deleted -= rta_control[slot] == RTA_DELETED;
  rta_control[slot] = entry->hash_key >> 25;
  entry->next = NULL;
  entry->pprev = &rta_hash_table[slot];
  *entry->pprev = entry;
}

/* pprev still points to the owning slot, so deletion never has to probe.
 * Once a group contains an empty slot no live search can pass through it. */
static inline void
rta_remove_slot(rta *entry)
{
  uint slot = entry->pprev - rta_hash_table;
  uint group = slot & ~(RTA_GROUP - 1);
  *entry->pprev = NULL;
  if (rta_group_matches(rta_control + group, RTA_EMPTY))
    rta_control[slot] = RTA_EMPTY;
  else
  {
    rta_control[slot] = RTA_DELETED;
    rta_deleted++;
  }
}

/* A hole does not end a search. Reuse the first one only after a group
 * with a never-occupied slot has ruled out a duplicate. */
static inline rta *
rta_probe(rta *key, uint hash, uint *vacancy)
{
  uint hole = rta_cache_size;
  uint group = rta_group_start(hash);
#ifdef RTA_INDEX_STATS
  uint examined = 0;
#endif
  for (;; group = (group + RTA_GROUP) & rta_cache_mask)
  {
    const byte *control = rta_control + group;
    uint matches = rta_group_matches(control, hash >> 25);
    RTA_COUNT(rta_stats.groups++);
    while (matches)
    {
      rta *entry = rta_hash_table[group + u32_ctz(matches)];
      RTA_COUNT(examined++);
      if (entry->hash_key == hash && rta_same(entry, key))
      {
        RTA_COUNT(rta_record_depth(examined, 1));
        return entry;
      }
      matches &= matches - 1;
    }

    if (rta_deleted && hole == rta_cache_size)
    {
      uint deleted = rta_group_matches(control, RTA_DELETED);
      if (deleted)
        hole = group + u32_ctz(deleted);
    }
    uint empty = rta_group_matches(control, RTA_EMPTY);
    if (empty)
    {
      *vacancy = hole < rta_cache_size ? hole : group + u32_ctz(empty);
      RTA_COUNT(rta_record_depth(examined, 0));
      return NULL;
    }
  }
}

static inline void
rta_insert_fresh(rta *entry)
{
  uint group = rta_group_start(entry->hash_key);
  uint empty;
  while (!(empty = rta_group_matches(rta_control + group, RTA_EMPTY)))
    group = (group + RTA_GROUP) & rta_cache_mask;
  rta_place(entry, group + u32_ctz(empty));
}

#else
#define RTA_SLOT_BYTES sizeof(rta *)
#endif

#if defined(RTA_INDEX_DYNAMIC) || defined(RTA_INDEX_SWISS)
_Static_assert(RTA_CAN_SIZE(RTA_MIN_SIZE), "RTA_INDEX_BUDGET is too small");
_Static_assert(RTA_INDEX_BUDGET <= 0xffffffffu, "attribute index must fit mb_alloc");
#endif

#endif
