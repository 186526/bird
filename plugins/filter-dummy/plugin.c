/* Reference plugin: execute the public IR without daemon-private symbols. */
#include "filter/compiler_plugin.h"
#include <stdlib.h>

struct reference {
  struct bird_fc_compiled api;
  const struct bird_fc_host_api *host;
  struct bird_fc_insn code[BIRD_FC_SLOTS];
};

static uint32_t
eval(struct bird_fc_compiled *self, struct f_eval_ctx *ctx)
{
  struct reference *ref = self->priv;
  uint32_t values[BIRD_FC_SLOTS] = {};
  uint32_t locals[BIRD_FC_LOCALS] = {};
  for (unsigned pc = 0; pc < BIRD_FC_SLOTS; pc++)
  {
    struct bird_fc_insn op = ref->code[pc];
    uint32_t left = values[op.left], right = values[op.right];
    switch (op.op)
    {
    case FC_IMM: values[pc] = op.imm; break;
    case FC_LOCAL: values[pc] = locals[op.imm]; break;
    case FC_STORE: locals[op.imm] = left; break;
    case FC_REPEAT: pc = op.imm - 1; break;
    case FC_DIV_CONST: values[pc] = left / op.imm; break;
    case FC_PAIR_ASN: values[pc] = left >> 16; break;
    case FC_READ: values[pc] = ref->host->helpers->read(ctx, op.imm); break;
    case FC_ADD: values[pc] = left + right; break;
    case FC_SUB: values[pc] = left - right; break;
    case FC_MUL: values[pc] = left * right; break;
    case FC_EQ: values[pc] = left == right; break;
    case FC_NE: values[pc] = left != right; break;
    case FC_LT: values[pc] = left < right; break;
    case FC_LE: values[pc] = left <= right; break;
    case FC_NOT: values[pc] = !left; break;
    case FC_COPY: values[pc] = left; break;
    case FC_BRANCH: pc = (left ? op.imm : op.right) - 1; break;
    case FC_RETURN: return op.imm;
    case FC_STEP: return ref->host->fallback_step(ctx, op.imm);
    }
  }
  return BIRD_FC_CONTINUE;
}

static size_t
batch(struct bird_fc_compiled *self, struct f_eval_ctx *const *ctx, size_t count, uint32_t *results)
{
  for (size_t pos = 0; pos < count; pos++)
    results[pos] = eval(self, ctx[pos]);
  return count;
}

static void release(struct bird_fc_compiled *self) { free(self->priv); }
static void shutdown_plugin(void *host) { (void) host; }

static void *
init(const struct bird_fc_host_api *host, const char *opts)
{
  return host->abi_version == BIRD_FC_ABI_VERSION && !*opts ? (void *) host : NULL;
}

static int
compile(void *host, const struct f_opt_ir *ir, const char *path, struct bird_fc_compiled **out)
{
  if (path || !ir->count || ir->count > BIRD_FC_SLOTS) return -1;
  struct reference *ref = calloc(1, sizeof(*ref));
  if (!ref) return -1;
  ref->api = (struct bird_fc_compiled) { sizeof(ref->api), ref, eval, batch, release };
  ref->host = host;
  for (uint32_t pos = 0; pos < ir->count; pos++)
    ref->code[pos] = ir->code[pos];
  *out = &ref->api;
  return 0;
}

const struct bird_fc_plugin bird_fc_plugin_v1 = {
  BIRD_FC_ABI_VERSION, sizeof(struct bird_fc_plugin), BIRD_FC_CAP_LOOPS, "dummy", "2",
  init, compile, NULL, shutdown_plugin
};
