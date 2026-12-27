#ifndef BIRD_FILTER_EVAL_CTX_H
#define BIRD_FILTER_EVAL_CTX_H

#include "filter/compiler_plugin.h"
#include "filter/path_cache.h"

struct f_eval_ctx {
  struct filter_state *state;
  struct rte *route;
  const struct fc_program *program;
  u64 *ir_steps;
#ifdef CONFIG_FAST_HELPERS
  struct f_path_cache path;
#endif
};

#endif
