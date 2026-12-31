/* Private index of normalized extended attributes. */
#ifndef BIRD_EA_INDEX_H
#define BIRD_EA_INDEX_H

#include "nest/route.h"
#include "nest/protocol.h"

#ifdef CONFIG_FAST_HELPERS
enum { EA_INDEX_SLOTS = 8 };

struct ea_index {
  u64 present;
  byte offset[EA_INDEX_SLOTS];
};

static inline uint
ea_slot(uint id)
{
  if (EA_PROTO(id) != PROTOCOL_BGP)
    return EA_INDEX_SLOTS;

  switch (EA_ID(id))
  {
  case 1: return 0;
  case 2: return 1;
  case 3: return 2;
  case 4: return 3;
  case 5: return 4;
  case 8: return 5;
  case 16: return 6;
  case 32: return 7;
  default: return EA_INDEX_SLOTS;
  }
}

static inline u64
ea_presence(uint id)
{
  return 1ULL << ea_presence_bit(id);
}

#endif

/* Constant attribute IDs let the compiler fold the slot and mask. */
static inline eattr *
ea_find_fast(ea_list *list, uint id)
{
#ifdef CONFIG_FAST_HELPERS
  if (list && (list->flags & EALF_INDEXED))
  {
    const struct ea_index *index = (const struct ea_index *) list - 1;
    uint code = id & EA_CODE_MASK;
    uint slot = ea_slot(code);
    if (slot < ARRAY_SIZE(index->offset))
    {
      uint pos = index->offset[slot];
      if (!pos)
        return NULL;
      eattr *attr = &list->attrs[pos - 1];
      return attr->undef && !(id & EA_ALLOW_UNDEF) ? NULL : attr;
    }
    if (!(index->present & ea_presence(code)))
      return NULL;
  }
#endif
  return ea_find(list, id);
}
#endif
