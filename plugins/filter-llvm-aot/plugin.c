#include "backend.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <spawn.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <stdatomic.h>
#include <time.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <llvm/Config/llvm-config.h>
#include <llvm-c/Target.h>

extern char **environ;
struct llvm_instance {
  struct backend target;
  _Atomic uint64_t cpu_us, peak_kib, jobs;
};

/* Optional diagnostic entry point. Counters belong to one configuration. */
void
bird_fc_child_usage_v1(void *instance, uint64_t *cpu_us, uint64_t *peak_kib, uint64_t *jobs)
{
  struct llvm_instance *compiler = instance;
  *cpu_us = atomic_load(&compiler->cpu_us);
  *peak_kib = atomic_load(&compiler->peak_kib);
  *jobs = atomic_load(&compiler->jobs);
}

static void
account(struct llvm_instance *compiler, const struct rusage *usage)
{
  uint64_t seconds = usage->ru_utime.tv_sec + usage->ru_stime.tv_sec;
  uint64_t micros = usage->ru_utime.tv_usec + usage->ru_stime.tv_usec;
  atomic_fetch_add(&compiler->cpu_us, seconds * 1000000 + micros);
  atomic_fetch_add(&compiler->jobs, 1);
  uint64_t rss = usage->ru_maxrss;
#ifdef __APPLE__
  rss /= 1024;
#endif
  uint64_t old = atomic_load(&compiler->peak_kib);
  while (rss > old && !atomic_compare_exchange_weak(&compiler->peak_kib, &old, rss)) {}
}

typedef uint32_t (*read_fn)(struct f_eval_ctx *, uint32_t);
typedef const void *(*prefetch_fn)(struct f_eval_ctx *, uint32_t);
typedef uint64_t (*probe_fn)(struct f_eval_ctx *, uint32_t);
struct artifact {
  struct bird_fc_compiled api;
  const struct bird_fc_host_api *host;
  void *handle;
  uint32_t (*eval)(struct f_eval_ctx *, read_fn, read_fn, probe_fn);
  void (*batch)(struct f_eval_ctx *const *, uint32_t, uint32_t *, read_fn, read_fn, prefetch_fn, probe_fn);
};

static uint32_t
eval(struct bird_fc_compiled *self, struct f_eval_ctx *ctx)
{
  struct artifact *obj = self->priv;
  const struct bird_fc_helpers *helpers = obj->host->helpers;
  uint32_t result = obj->eval(ctx, helpers->read, obj->host->fallback_step, helpers->probe);
  if (result >> 8)
    obj->host->helpers->account_native(ctx, result >> 8);
  return result & 0xff;
}

static size_t
batch(struct bird_fc_compiled *self, struct f_eval_ctx *const *contexts, size_t count, uint32_t *out)
{
  struct artifact *obj = self->priv;
  if (!count || count > BIRD_FC_WIDTH) return 0;
  const struct bird_fc_helpers *helpers = obj->host->helpers;
  obj->batch(contexts, count, out, helpers->read, obj->host->fallback_step,
             helpers->prefetch, helpers->probe);
  if (out[0] >> 8)
  {
    uint32_t total = 0;
    for (size_t pos = 0; pos < count; pos++)
    {
      total += out[pos] >> 8;
      out[pos] &= 0xff;
    }
    obj->host->helpers->account_native(contexts[0], total);
  }
  return count;
}

static void
release(struct bird_fc_compiled *self)
{
  struct artifact *obj = self->priv;
  dlclose(obj->handle);
  free(obj);
}

static int
load(void *instance, const char *path, struct bird_fc_compiled **out)
{
  struct llvm_instance *compiler = instance;
  struct artifact *obj = calloc(1, sizeof(*obj));
  if (!obj) return -1;
  obj->handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!obj->handle) { free(obj); return -1; }
  obj->api = (struct bird_fc_compiled) { sizeof(obj->api), obj, eval, batch, release };
  obj->host = compiler->target.host;
  obj->eval = dlsym(obj->handle, "bird_eval_v1");
  obj->batch = dlsym(obj->handle, "bird_batch_v1");
  if (!obj->eval || !obj->batch) { release(&obj->api); return -1; }
  *out = &obj->api;
  return 0;
}

static int64_t
monotonic_ms(void)
{
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
  return (int64_t) now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int
spawn_tool(pid_t *child, char *const *argv)
{
  posix_spawn_file_actions_t actions;
  if (posix_spawn_file_actions_init(&actions)) return -1;
  int status = 0;
#ifdef __GLIBC__
#if __GLIBC_PREREQ(2, 34)
  status = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
#endif
#endif
  if (!status)
    status = posix_spawn(child, argv[0], &actions, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&actions);
  return status;
}

static int
run(struct llvm_instance *compiler, char *const *argv, int64_t deadline)
{
  pid_t child;
  int64_t now = monotonic_ms();
  if (now < 0 || now >= deadline || spawn_tool(&child, argv)) return -1;
  int status, expired = 0;
  struct rusage usage;
  for (;;)
  {
    pid_t result = wait4(child, &status, expired ? 0 : WNOHANG, &usage);
    if (result == child)
    {
      account(compiler, &usage);
      return !expired && WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : -1;
    }
    if (result < 0 && errno != EINTR) return -1;
    if (expired) continue;
    now = monotonic_ms();
    if (now < 0 || now >= deadline)
    {
      kill(child, SIGKILL);
      expired = 1;
      continue;
    }
    nanosleep(&(struct timespec) { .tv_nsec = 2000000 }, NULL);
  }
}

static int
compile(void *instance, const struct f_opt_ir *ir, const char *output, struct bird_fc_compiled **out)
{
  (void) out;
  if (!output || !ir->count || ir->count > BIRD_FC_SLOTS) return -1;
  int64_t start = monotonic_ms();
  if (start < 0) return -1;
  int64_t deadline = start + 30000;
  size_t len = strlen(output) + 3;
  char *object = malloc(len);
  if (!object) return -1;
  snprintf(object, len, "%s.o", output);
  const char *dir = getenv("BIRD_FC_DIR");
  char driver[PATH_MAX];
  struct llvm_instance *compiler = instance;
  int result = -1;
  int size = snprintf(driver, sizeof(driver), "%s/bird-llvm-compile", dir ?: BIRD_FC_DIR);
  FILE *stream = fopen(output, "wbe");
  if (stream)
  {
    size_t count = fwrite(ir->code, sizeof(*ir->code), ir->count, stream);
    if (!fclose(stream) && count == ir->count && size > 0 && size < (int) sizeof(driver))
      result = run(compiler, (char *[]) { driver, (char *) compiler->target.pipeline,
                   (char *) ir->name, (char *) output, object, NULL }, deadline);
  }
  if (!result)
    result = run(compiler, (char *[]) { BIRD_LLD, "-shared", "-z", "defs", "-z", "noexecstack",
                 "-Bsymbolic", "-o", (char *) output, object, NULL }, deadline);
  unlink(object);
  free(object);
  return result;
}

static void *
init(const struct bird_fc_host_api *host, const char *options)
{
  if (host->abi_version != BIRD_FC_ABI_VERSION || host->size < sizeof(*host)) return NULL;
  if (host->helpers->size < sizeof(*host->helpers) || !host->helpers->account_native ||
      !host->helpers->probe) return NULL;
  if (*options && strcmp(options, "opt-level=2") && strcmp(options, "opt-level=3")) return NULL;
  struct llvm_instance *compiler = calloc(1, sizeof(*compiler));
  if (!compiler) return NULL;
  compiler->target.host = host;
  compiler->target.pipeline = !strcmp(options, "opt-level=2") ? "default<O2>" : "default<O3>";
  atomic_init(&compiler->cpu_us, 0);
  atomic_init(&compiler->peak_kib, 0);
  atomic_init(&compiler->jobs, 0);
  return compiler;
}

#if defined(BIRD_FC_HOST_PREFETCH) || defined(BIRD_FC_NO_PREFETCH)
#define FC_CODE_VERSION "1.5-single-loop-"
#else
#define FC_CODE_VERSION "1.4-o3-"
#endif

const struct bird_fc_plugin bird_fc_plugin_v1 = {
  BIRD_FC_ABI_VERSION, sizeof(struct bird_fc_plugin),
  BIRD_FC_CAP_AOT | BIRD_FC_CAP_BATCH_CORO | BIRD_FC_CAP_LOOPS,
  "llvm-aot", FC_CODE_VERSION LLVM_VERSION_STRING "-" LLVM_DEFAULT_TARGET_TRIPLE,
  init, compile, load, free
};
