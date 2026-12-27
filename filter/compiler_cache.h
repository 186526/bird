#ifndef BIRD_FC_CACHE_H
#define BIRD_FC_CACHE_H
#include "filter/compiler_plugin.h"
#include <limits.h>

#define FC_CACHE_LIMIT (256u * 1024 * 1024)
struct fc_build {
  const struct bird_fc_plugin *plugin;
  void *instance;
  struct f_opt_ir ir;
  char path[PATH_MAX];
  struct bird_fc_compiled *result;
  int hit;
};
struct fc_program;
int fc_cache_path(struct fc_build *, const struct fc_program *, const char *opts);
int fc_cache_load(struct fc_build *);
int fc_compile(struct fc_build *);
#endif
