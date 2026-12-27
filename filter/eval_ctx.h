#ifndef BIRD_FILTER_EVAL_CTX_H
#define BIRD_FILTER_EVAL_CTX_H

#include "filter/compiler_plugin.h"

struct f_eval_ctx {
  struct filter_state *state;
  struct rte *route;
  const struct fc_program *program;
};

#endif
