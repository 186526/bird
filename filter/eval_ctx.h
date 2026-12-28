#ifndef BIRD_FILTER_EVAL_CTX_H
#define BIRD_FILTER_EVAL_CTX_H

#include "filter/compiler_plugin.h"
#include "filter/path_cache.h"

struct f_eval_ctx {
  struct filter_state *state;
  struct rte *route;
  const struct fc_program *program;
  u64 *ir_steps;
  struct ea_list *edited;
  uint iterator_pos, iterator_value;
#ifdef CONFIG_FAST_HELPERS
  /* Attribute codes are 16-bit. Zero means no lookup, including after edits. */
  uint attr_key;
  const struct eattr *last_attr;
  struct f_path_cache path;
  struct { adata *data; uint capacity; } scratch;
#endif
};

struct f_line_item;
struct linpool *fc_edit_pool(struct f_eval_ctx *ctx);
void fc_store_edit(struct f_eval_ctx *ctx, const struct f_line_item *item, uintptr_t value);

#endif
