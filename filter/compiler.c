#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "nest/bird.h"
#include "lib/aux_worker.h"
#include "lib/timer.h"
#include "nest/cli.h"
#include "filter/f-inst.h"
#include "filter/compiler.h"
#include "filter/compiler_cache.h"
#include "filter/eval_ctx.h"
#include "filter/opt_ir.h"
#ifdef CONFIG_FILTER_COMPILER
#include <dlfcn.h>
#endif

struct fc_config {
  const struct bird_fc_plugin *plugin;
  void *handle, *instance;
  uint refs, active, hits, loaded, missed, failed, skipped;
  u64 calls, batches, fallbacks;
  int profile, scalar_only;
  uint64_t bytecode;
  u64 native, ir;
  struct fc_metadata metadata;
  struct fc_program *pending, *tail;
  timer *retry;
  btime queue_deadline;
};

static struct fc_config *
profile_state(void)
{
  struct fc_config *state = config ? config->compiler : NULL;
  return state && state->profile ? state : NULL;
}

uint64_t *
fc_bytecode_counter(void)
{
  struct fc_config *state = profile_state();
  return state ? &state->bytecode : NULL;
}

struct fc_task {
  struct aux_job job;
  struct fc_build build;
  struct fc_config *owner;
  struct fc_program *program;
  btime deadline;
  int success;
  struct bird_fc_insn copy[BIRD_FC_SLOTS];
  char name[256];
};

void
fc_register(struct config *cfg, struct filter *f)
{
  f->next_root = cfg->filter_roots;
  cfg->filter_roots = f;
}

uint32_t
fc_fallback(struct f_eval_ctx *ctx, uint32_t pc)
{
  if (!ctx->state) return F_ERROR;
  if (pc != ctx->program->resume_pc)
  {
    const struct f_opt_ir *ir = &ctx->program->ir;
    uint pos = 0;
    while (pos < ir->count && (ir->code[pos].op != FC_STEP || ir->code[pos].imm != pc)) pos++;
    if (pos == ir->count) return F_ERROR;
  }
  ctx->program->owner->fallbacks++;
  return fc_resume(ctx->state, ctx->program->root, pc);
}

#ifdef CONFIG_FILTER_COMPILER
static void
fc_log(int level UNUSED, const char *message)
{
  fprintf(stderr, "bird filter compiler: %s\n", message);
}

static void
account_native(struct f_eval_ctx *ctx UNUSED, uint32_t instructions)
{
  struct fc_config *state = profile_state();
  if (state)
    state->native += instructions;
}

static const struct bird_fc_helpers helpers = {
  sizeof(helpers), fc_read, fc_prefetch, account_native, fc_probe
};
static const struct bird_fc_host_api host = {
  BIRD_FC_ABI_VERSION, sizeof(host), &helpers, fc_fallback, malloc, free, fc_log
};

static int
fc_load(struct fc_config *state, const char *name, const char *opts)
{
  const char *dir = getenv("BIRD_FC_DIR");
  if (!dir) dir = BIRD_FC_DIR;
  char path[PATH_MAX];
  if (!*name || strchr(name, '/') || dir[0] != '/' ||
      snprintf(path, sizeof(path), "%s/%s.so", dir, name) >= (int) sizeof(path))
    return 0;
  state->handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
  if (!state->handle) return 0;
  const struct bird_fc_plugin *plugin = dlsym(state->handle, "bird_fc_plugin_v1");
  if (!plugin || plugin->abi_version != BIRD_FC_ABI_VERSION ||
      plugin->size < sizeof(*plugin) || !plugin->name || strcmp(name, plugin->name) ||
      !plugin->version || !plugin->compile || !plugin->init || !plugin->shutdown ||
      ((plugin->capabilities & BIRD_FC_CAP_AOT) && !plugin->load))
    return 0;
  state->instance = plugin->init(&host, opts);
  if (!state->instance) return 0;
  state->plugin = plugin;
  return 1;
}
#endif

static void
fc_unref(struct fc_config *owner)
{
  if (--owner->refs) return;
#ifdef CONFIG_FILTER_COMPILER
  if (owner->plugin) owner->plugin->shutdown(owner->instance);
  if (owner->handle) dlclose(owner->handle);
#endif
  free(owner);
}

void
fc_destroy(struct config *cfg)
{
  if (!cfg->compiler) return;
  cfg->compiler->active = 0;
  if (cfg->compiler->retry)
    rfree(cfg->compiler->retry);
  for (struct filter *f = cfg->filter_roots; f; f = f->next_root)
  {
    if (f->program && f->program->compiled)
      f->program->compiled->release(f->program->compiled);
    f->program = NULL;
  }
  fc_unref(cfg->compiler);
  cfg->compiler = NULL;
}

static void
build_task(struct aux_job *job)
{
  struct fc_task *task = (struct fc_task *) job;
  task->success = !fc_compile(&task->build);
}

static void
finish_task(struct aux_job *job)
{
  struct fc_task *task = (struct fc_task *) job;
  struct fc_config *state = task->owner;
  struct bird_fc_compiled *result = task->build.result;
  if (state->active && task->success && result && result->size >= sizeof(*result) &&
      result->eval_one && result->release && current_time_now() <= task->deadline)
  {
    task->program->compiled = result;
    state->loaded++;
    state->hits += task->build.hit;
  }
  else
  {
    if (result && result->size >= sizeof(*result) && result->release) result->release(result);
    if (state->active && !state->failed++)
      log(L_WARN "Filter compiler failed or timed out for %s, using interpreter", task->name);
  }
  fc_unref(state);
  free(task);
}

static int
prepare_program(struct config *cfg, struct fc_program *program, const char *opts)
{
  struct fc_config *state = cfg->compiler;
  struct fc_task *task = calloc(1, sizeof(*task));
  if (!task) { state->failed++; return 1; }
  task->job = (struct aux_job) { .work = build_task, .finish = finish_task, .bytes = sizeof(*task) };
  task->owner = state;
  task->program = program;
  task->deadline = current_time_now() + 30 S_;
  task->build.plugin = state->plugin;
  task->build.instance = state->instance;
  task->build.ir = program->ir;
  snprintf(task->name, sizeof(task->name), "%s", program->ir.name);
  task->build.ir.name = task->name;
  memcpy(task->copy, program->ir.code, program->ir.count * sizeof(*task->copy));
  task->build.ir.code = task->copy;
  state->refs++;

  if (state->plugin->capabilities & BIRD_FC_CAP_AOT)
  {
    int error = fc_cache_path(&task->build, program, opts);
    if (error || !fc_cache_load(&task->build))
    {
      task->success = !error;
      finish_task(&task->job);
      return 1;
    }
  }
#ifdef CONFIG_AUX_WORKERS
  if (cfg->compiler_mode == FC_ASYNC)
  {
    if (!aux_submit(&task->job))
    {
      fc_unref(state);
      free(task);
      return 0;
    }
    state->missed++;
    return 1;
  }
#endif
  state->missed++;
  build_task(&task->job);
  finish_task(&task->job);
  return 1;
}

static void submit_pending(struct config *cfg);

static void
retry_pending(timer *retry)
{
  submit_pending(retry->data);
}

static void
submit_pending(struct config *cfg)
{
  struct fc_config *state = cfg->compiler;
  while (state->pending)
  {
    struct fc_program *program = state->pending;
    if (!prepare_program(cfg, program, cfg->compiler_options ?: ""))
    {
      /* Retain just the config-owned cursor, never a queue of IR copies. */
      if (!state->retry)
	state->retry = tm_new_init(&root_pool, retry_pending, cfg, 0, 0);
      if (!state->queue_deadline)
	state->queue_deadline = current_time_now() + 30 S_;
      if (current_time_now() < state->queue_deadline)
	return tm_start(state->retry, 10 MS_);
      if (!state->failed++)
	log(L_WARN "Filter compiler queue timed out, using interpreter");
    }
    state->pending = program->next_pending;
    program->next_pending = NULL;
  }
  state->tail = NULL;
  state->queue_deadline = 0;
}

static void
queue_program(struct fc_program *program)
{
  struct fc_config *state = program->owner;
  if (state->tail)
    state->tail->next_pending = program;
  else
    state->pending = program;
  state->tail = program;
}

static void
schedule_programs(struct config *cfg, uint count)
{
  struct fc_config *state = cfg->compiler;
  int defer = 0;
#if defined(CONFIG_AUX_WORKERS) && defined(CONFIG_LLVM_AOT) && defined(CONFIG_FILTER_IR_OPT)
  /* More than one full worker queue of cold policies can delay startup.
   * An explicitly selected backend still requests eager compilation. */
  defer = !cfg->compiler_name && cfg->compiler_mode == FC_ASYNC && count > 64;
  if (defer)
    state->retry = tm_new_init(&root_pool, retry_pending, cfg, 0, 0);
#else
  (void) count;
#endif
  for (struct filter *filter = cfg->filter_roots; filter; filter = filter->next_root)
  {
    struct fc_program *program = filter->program;
    if (!program || (program->loops && !(state->plugin->capabilities & BIRD_FC_CAP_LOOPS)))
      continue;
    if (defer)
      program->deferred = 1;
    else
      queue_program(program);
  }
  submit_pending(cfg);
}

void
fc_commit(struct config *cfg)
{
  int profile = getenv("BIRD_FC_PROFILE") != NULL;
  if (cfg->shutdown || cfg->compiler || (!cfg->filter_roots && !profile)) return;
  struct fc_config *state = cfg->compiler = calloc(1, sizeof(*state));
  if (!state) return;
  state->refs = state->active = 1;
  state->profile = profile;
  state->scalar_only = getenv("BIRD_FC_NO_BATCH") != NULL;
  if (!cfg->filter_roots) return;
#ifdef CONFIG_FILTER_COMPILER
  const char *opts = cfg->compiler_options ?: "";
  const char *name = cfg->compiler_name;
#ifdef CONFIG_LLVM_AOT
  if (!name) name = "llvm-aot";
#endif
  if (name && cfg->compiler_mode != FC_OFF && !fc_load(state, name, opts))
    log(L_WARN "Cannot initialize filter compiler %s, using interpreter", name);
#endif
  uint count = 0;
  for (struct filter *f = cfg->filter_roots; f; f = f->next_root)
  {
    f->program = fc_lower(cfg, f, &state->metadata);
    if (!f->program) { state->skipped++; continue; }
    f->program->owner = state;
    count++;
  }
  if (state->plugin)
    schedule_programs(cfg, count);
}

uint32_t
fc_run(const struct filter *filter, struct filter_state *fs, struct rte *route)
{
  struct fc_program *program = filter->program;
  struct f_eval_ctx ctx = { .state = fs, .route = route, .program = program };
  if (program->compiled)
  {
    program->owner->calls++;
    return program->compiled->eval_one(program->compiled, &ctx);
  }
#ifdef CONFIG_FILTER_IR_OPT
  if (program->deferred)
  {
    program->deferred = 0;
    queue_program(program);
    timer *retry = program->owner->retry;
    if (!tm_active(retry))
      tm_start(retry, 0);
  }
  struct fc_config *state = profile_state();
  if (state) ctx.ir_steps = &state->ir;
  return fc_interpret(&ctx);
#else
  return BIRD_FC_CONTINUE;
#endif
}

int
fc_can_batch(const struct filter *filter)
{
#ifdef CONFIG_FILTER_BATCH
  if (!filter || filter == FILTER_REJECT || !filter->program) return 0;
  const struct fc_program *program = filter->program;
  if (!program->pure || program->owner->scalar_only)
    return 0;
#ifdef CONFIG_FILTER_IR_OPT
  if (!program->compiled)
    return program->owner->plugin && !program->deferred;
#endif
  return program->compiled && program->compiled->eval_batch;
#else
  (void) filter;
  return 0;
#endif
}

int
fc_batch(const struct filter *filter, struct rte **routes, uint32_t count, uint32_t *results)
{
#ifdef CONFIG_FILTER_BATCH
  if (!count || count > BIRD_FC_WIDTH || !fc_can_batch(filter))
    return 0;
  struct fc_program *program = filter->program;
  struct bird_fc_compiled *code = program->compiled;

  struct f_eval_ctx contexts[BIRD_FC_WIDTH], *refs[BIRD_FC_WIDTH];
  for (uint pos = 0; pos < count; pos++)
  {
    contexts[pos] = (struct f_eval_ctx) { .route = routes[pos], .program = program };
    refs[pos] = contexts + pos;
  }
#ifdef BIRD_FC_HOST_PREFETCH
  for (uint target = 0; target < program->prefetch_count; target++)
    for (uint pos = 0; pos < count; pos++)
      __builtin_prefetch(fc_prefetch(refs[pos], program->prefetch_ids[target]), 0, 2);
#endif
#ifdef CONFIG_FILTER_IR_OPT
  /* The same complete, read-only IR can run while the worker compiles it.
   * Do not count these calls as native batches. */
  if (!code)
  {
    struct fc_config *profile = profile_state();
    for (uint pos = 0; pos < count; pos++)
    {
      if (profile)
        refs[pos]->ir_steps = &profile->ir;
      results[pos] = fc_interpret(refs[pos]);
      if (results[pos] != F_ACCEPT && results[pos] != F_REJECT)
        return pos;
    }
    return count;
  }
#endif
  size_t done = code->eval_batch(code, refs, count, results);
  if (done > count) return 0;
  for (uint pos = 0; pos < done; pos++)
    if (results[pos] != F_ACCEPT && results[pos] != F_REJECT)
      return 0;
  program->owner->batches++;
  return done;
#else
  (void) filter; (void) routes; (void) count; (void) results;
  return 0;
#endif
}

void
fc_stop(void)
{
  aux_shutdown();
  if (config) fc_destroy(config);
}

void
fc_show(struct cli *c)
{
  struct fc_config *state = config->compiler;
  if (!state) return;
  cli_printf(c, -1018, "Filter IR metadata: %u bytes, peak %u, budget %u, declined %u",
             state->metadata.bytes, state->metadata.peak, FC_METADATA_LIMIT, state->metadata.declined);
  if (state->profile)
    cli_printf(c, -1018, "Filter instructions: native %lu, optimized IR %lu, bytecode %lu",
               state->native, state->ir, (u64) state->bytecode);
  cli_printf(c, -1018, "Filter compiler: %s, loaded %u, hits %u, misses %u, failed %u, interpreted %u",
             state->plugin ? state->plugin->name : "off", state->loaded, state->hits,
             state->missed, state->failed, state->skipped);
  cli_printf(c, -1018, "Filter calls: %lu, batches %lu, fallbacks %lu, cache limit %u MiB",
             state->calls, state->batches, state->fallbacks, FC_CACHE_LIMIT >> 20);
#ifdef CONFIG_FILTER_COMPILER
  if (!state->handle || !state->instance)
    return;

  void (*usage)(void *, uint64_t *, uint64_t *, uint64_t *) =
    dlsym(state->handle, "bird_fc_child_usage_v1");
  if (usage)
  {
    uint64_t cpu, peak, jobs;
    usage(state->instance, &cpu, &peak, &jobs);
    cli_printf(c, -1018, "Compiler children: %lu jobs, %lu us CPU, peak %lu KiB",
               (u64) jobs, (u64) cpu, (u64) peak);
  }
#endif
}
