/*
 * RTA_INDEX_DYNAMIC enables budgeted growth.
 * RTA_INDEX_STATS is only for diagnostic builds (show memory).
 */
#ifndef _BIRD_RTA_INDEX_H_
#define _BIRD_RTA_INDEX_H_

#define RTA_MIN_SIZE 32u
static uint rta_cache_count;
static uint rta_cache_size = RTA_MIN_SIZE;
static uint rta_cache_limit;
static uint rta_cache_mask;
static rta **rta_hash_table;

#ifdef RTA_INDEX_STATS
static struct {
  u64 depth[2][6];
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
  cli_printf(session, -1018, "Attribute index: %u live, %u peak, %u slots, %u peak bytes, %u rebuilds",
             rta_cache_count, rta_stats.peak_count, rta_cache_size, rta_stats.peak_bytes,
             rta_stats.rebuilds);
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

#if defined(RTA_INDEX_DYNAMIC)
#ifndef RTA_INDEX_BUDGET
#define RTA_INDEX_BUDGET (16u << 20)
#endif
/* Reserve room for both arrays during a rehash. */
#define RTA_CAN_SIZE(size) ((size) <= RTA_INDEX_BUDGET / (2 * RTA_SLOT_BYTES))
#else
#define RTA_CAN_SIZE(size) ((size) <= 32768u)
#endif

#define RTA_SLOT_BYTES sizeof(rta *)

#if defined(RTA_INDEX_DYNAMIC)
_Static_assert(RTA_CAN_SIZE(RTA_MIN_SIZE), "RTA_INDEX_BUDGET is too small");
_Static_assert(RTA_INDEX_BUDGET <= 0xffffffffu, "attribute index must fit mb_alloc");
#endif

#endif
