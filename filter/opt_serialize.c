#include "nest/bird.h"
#include "lib/mac.h"
#include "lib/sha256.h"
#include "lib/unaligned.h"
#include "filter/opt_ir.h"
#include "filter/filter.h"
#include "filter/data.h"
#include <string.h>
#if defined(__i386__) || defined(__x86_64__)
#include <cpuid.h>
#elif defined(__linux__)
#include <sys/auxv.h>
#endif

static void
hash_word(struct hash_context *ctx, uint32_t value)
{
  byte bytes[4];
  put_u32(bytes, value);
  sha256_update(ctx, bytes, sizeof(bytes));
}

static void
hash_string(struct hash_context *ctx, const char *value)
{
  sha256_update(ctx, (const byte *) value, strlen(value) + 1);
}

static void
hash_target(struct hash_context *ctx)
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

/* A prefix set may encode a range of accepted lengths at a single node.
 * Walking only exact networks would omit the length mask. */
static void
hash_prefix4(struct hash_context *ctx, const struct f_trie_node4 *node)
{
  hash_word(ctx, node->plen);
  hash_word(ctx, _I(node->addr));
  hash_word(ctx, _I(node->accept));
  hash_word(ctx, node->local);
  for (uint slot = 0; slot < ARRAY_SIZE(node->c); slot++)
    if (node->c[slot])
      hash_prefix4(ctx, node->c[slot]);
  hash_word(ctx, UINT32_MAX);
}

static void
hash_prefix6(struct hash_context *ctx, const struct f_trie_node6 *node)
{
  hash_word(ctx, node->plen);
  for (uint word = 0; word < 4; word++)
  {
    hash_word(ctx, node->addr.addr[word]);
    hash_word(ctx, node->accept.addr[word]);
  }
  hash_word(ctx, node->local);
  for (uint slot = 0; slot < ARRAY_SIZE(node->c); slot++)
    if (node->c[slot])
      hash_prefix6(ctx, node->c[slot]);
  hash_word(ctx, UINT32_MAX);
}

void
fc_digest(const struct fc_program *program, const char *version, const char *opts, char hex[65])
{
  const struct f_opt_ir *ir = &program->ir;
  struct hash_context ctx;
  sha256_init(&ctx);
  hash_word(&ctx, BIRD_FC_ABI_VERSION);
  hash_word(&ctx, sizeof(struct bird_fc_host_api));
  hash_target(&ctx);
  hash_string(&ctx, version);
  hash_string(&ctx, opts);
  hash_string(&ctx, ir->name);
  const struct f_trie *prefixes = program->prefixes;
  hash_word(&ctx, prefixes ? 1 : 0);
  if (prefixes)
  {
    hash_word(&ctx, prefixes->ipv4);
    hash_word(&ctx, prefixes->zero);
    if (prefixes->ipv4)
      hash_prefix4(&ctx, &prefixes->root.v4);
    else
      hash_prefix6(&ctx, &prefixes->root.v6);
  }
  hash_word(&ctx, ir->count);
  for (uint pos = 0; pos < ir->count; pos++)
  {
    const struct bird_fc_insn *op = &ir->code[pos];
    hash_word(&ctx, op->op);
    hash_word(&ctx, op->left);
    hash_word(&ctx, op->right);
    hash_word(&ctx, op->imm);
  }

  const byte *digest = sha256_final(&ctx);
  const char digits[] = "0123456789abcdef";
  for (uint pos = 0; pos < SHA256_SIZE; pos++)
  {
    hex[2*pos] = digits[digest[pos] >> 4];
    hex[2*pos+1] = digits[digest[pos] & 15];
  }
  hex[64] = 0;
}
