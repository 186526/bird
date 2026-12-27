#ifndef BIRD_FC_LLVM_BACKEND_H
#define BIRD_FC_LLVM_BACKEND_H
#include "filter/compiler_plugin.h"
#include <llvm-c/Core.h>
#include <llvm-c/TargetMachine.h>

struct backend {
  const struct bird_fc_host_api *host;
  const char *pipeline;
};

int emit_object(const struct backend *, const struct f_opt_ir *, const char *);
#endif
