#include "nest/bird.h"
#include "lib/mac.h"
#include "lib/sha256.h"
#include "lib/unaligned.h"
#include "filter/opt_ir.h"
#include <string.h>
#if defined(__i386__) || defined(__x86_64__)
#include <cpuid.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#endif

/* Coalesce small fields in the normalized stream before updating SHA-256. */
struct ir_writer {
  struct hash_context hash;
  byte buffer[4096];
  uint used;
};

static void
flush_words(struct ir_writer *ctx)
{
  if (ctx->used)
    sha256_update(&ctx->hash, ctx->buffer, ctx->used);
  ctx->used = 0;
}

static inline void
hash_word(struct ir_writer *ctx, uint32_t value)
{
  if (ctx->used == sizeof(ctx->buffer))
    flush_words(ctx);
  put_u32(ctx->buffer + ctx->used, value);
  ctx->used += 4;
}

static void
hash_string(struct ir_writer *ctx, const char *value)
{
  flush_words(ctx);
  sha256_update(&ctx->hash, (const byte *) value, strlen(value) + 1);
}

static void
hash_target(struct ir_writer *ctx)
{
  hash_string(ctx, BIRD_VERSION);
  hash_string(ctx, __VERSION__);
#ifdef BIRD_FC_BUILD_ID
  hash_string(ctx, BIRD_FC_BUILD_ID);
#endif
  hash_word(ctx, __BYTE_ORDER__);
  hash_word(ctx, sizeof(void *));
  hash_word(ctx, sizeof(struct bird_fc_insn));
  hash_word(ctx, sizeof(struct bird_fc_helpers));
  hash_word(ctx, sizeof(struct bird_fc_compiled));
  hash_word(ctx, BIRD_FC_WIDTH);
#if defined(__i386__) || defined(__x86_64__)
  unsigned model, flags, extensions, features;
  if (__get_cpuid(1, &model, &flags, &extensions, &features))
  {
    /* EBX includes the current processor ID, which varies across workers. */
    hash_word(ctx, model);
    hash_word(ctx, extensions);
    hash_word(ctx, features);
  }
  if (__get_cpuid_count(7, 0, &model, &flags, &extensions, &features))
  {
    hash_word(ctx, flags);
    hash_word(ctx, extensions);
    hash_word(ctx, features);
  }
#elif defined(__linux__)
  uint64_t features = getauxval(AT_HWCAP);
  hash_word(ctx, features >> 32);
  hash_word(ctx, features);
#ifdef AT_HWCAP2
  features = getauxval(AT_HWCAP2);
  hash_word(ctx, features >> 32);
  hash_word(ctx, features);
#endif
#endif
}

void
fc_digest(const struct fc_program *program, const char *version, const char *opts, char hex[65])
{
  const struct f_opt_ir *ir = &program->ir;
  struct ir_writer ctx = { .used = 0 };
  sha256_init(&ctx.hash);
  hash_word(&ctx, BIRD_FC_ABI_VERSION);
  hash_word(&ctx, sizeof(struct bird_fc_host_api));
  hash_target(&ctx);
  hash_string(&ctx, version);
  hash_string(&ctx, opts);
  hash_string(&ctx, ir->name);
  /* Only the instructions and name cross the plugin boundary. Helper
   * IDs address tables owned by the configuration evaluating the route. */
  hash_string(&ctx, "live-helpers-v1");
  hash_word(&ctx, ir->count);
  for (uint pos = 0; pos < ir->count; pos++)
  {
    const struct bird_fc_insn *op = &ir->code[pos];
    hash_word(&ctx, op->op);
    hash_word(&ctx, op->left);
    hash_word(&ctx, op->right);
    hash_word(&ctx, op->imm);
  }

  flush_words(&ctx);
  const byte *digest = sha256_final(&ctx.hash);
  const char digits[] = "0123456789abcdef";
  for (uint pos = 0; pos < SHA256_SIZE; pos++)
  {
    hex[2*pos] = digits[digest[pos] >> 4];
    hex[2*pos+1] = digits[digest[pos] & 15];
  }
  hex[64] = 0;
}
