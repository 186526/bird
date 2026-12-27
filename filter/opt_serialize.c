#include "nest/bird.h"
#include "lib/mac.h"
#include "lib/sha256.h"
#include "lib/unaligned.h"
#include "filter/opt_ir.h"
#include "filter/filter.h"
#include "filter/f-inst.h"
#include "filter/data.h"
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

/* A prefix set may encode a range of accepted lengths at a single node.
 * Walking only exact networks would omit the length mask. */
static void
hash_prefix4(struct ir_writer *ctx, const struct f_trie_node4 *node)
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
hash_prefix6(struct ir_writer *ctx, const struct f_trie_node6 *node)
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

static void
hash_key(struct ir_writer *ctx, const struct f_val *key)
{
  hash_word(ctx, key->type);
  switch (key->type)
  {
  case T_EC:
    hash_word(ctx, key->val.ec >> 32);
    hash_word(ctx, key->val.ec);
    break;
  case T_LC:
    hash_word(ctx, key->val.lc.asn);
    hash_word(ctx, key->val.lc.ldp1);
    hash_word(ctx, key->val.lc.ldp2);
    break;
  default:
    hash_word(ctx, key->val.i);
  }
}

static void
hash_ranges(struct ir_writer *ctx, const struct f_tree *tree)
{
  if (!tree) return;
  hash_ranges(ctx, tree->left);
  hash_key(ctx, &tree->from);
  hash_key(ctx, &tree->to);
  hash_ranges(ctx, tree->right);
}

static void
hash_cases(struct ir_writer *ctx, const struct f_tree *tree)
{
  if (!tree) return;
  hash_cases(ctx, tree->left);
  hash_key(ctx, &tree->from);
  hash_key(ctx, &tree->to);
  const struct f_line *line = tree->data;
  hash_key(ctx, &line->items[0].i_FI_CONSTANT.val);
  hash_cases(ctx, tree->right);
}

static void
hash_mask(struct ir_writer *ctx, const struct f_path_mask *mask)
{
  hash_word(ctx, mask->len);
  for (uint part = 0; part < mask->len; part++)
  {
    const struct f_path_mask_item *item = mask->item + part;
    hash_word(ctx, item->kind);
    switch (item->kind)
    {
    case PM_ASN:
      hash_word(ctx, item->asn);
      break;
    case PM_ASN_RANGE:
      hash_word(ctx, item->from);
      hash_word(ctx, item->to);
      break;
    case PM_ASN_SET:
      hash_ranges(ctx, item->set);
      hash_word(ctx, UINT32_MAX);
      break;
    }
  }
}

static void
hash_match(struct ir_writer *ctx, const struct f_val *constant)
{
  if (constant->type == T_SET)
  {
    hash_word(ctx, T_SET);
    hash_ranges(ctx, constant->val.t);
    hash_word(ctx, UINT32_MAX);
  }
  else if (constant->type == T_PATH_MASK)
  {
    hash_word(ctx, T_PATH_MASK);
    hash_mask(ctx, constant->val.path_mask);
  }
  else if (constant->type == T_PREFIX_SET)
  {
    const struct f_trie *prefixes = constant->val.ti;
    hash_word(ctx, T_PREFIX_SET);
    hash_word(ctx, prefixes->ipv4);
    hash_word(ctx, prefixes->zero);
    if (prefixes->ipv4)
      hash_prefix4(ctx, &prefixes->root.v4);
    else
      hash_prefix6(ctx, &prefixes->root.v6);
  }
  else
    hash_key(ctx, constant);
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
  hash_word(&ctx, program->match_count);
  for (uint pos = 0; pos < program->match_count; pos++)
    hash_match(&ctx, program->matches[pos]);
  hash_word(&ctx, program->check_count);
  for (uint pos = 0; pos < program->check_count; pos++)
  {
    const struct fc_roa *check = program->checks + pos;
    hash_string(&ctx, check->table->name);
    hash_word(&ctx, check->table->addr_type);
    hash_word(&ctx, check->asn);
  }
  hash_word(&ctx, program->case_count);
  for (uint pos = 0; pos < program->case_count; pos++)
  {
    hash_word(&ctx, program->cases[pos].selector);
    hash_cases(&ctx, program->cases[pos].tree);
    hash_word(&ctx, UINT32_MAX);
  }
  hash_word(&ctx, program->edit_count);
  for (uint pos = 0; pos < program->edit_count; pos++)
  {
    const struct fc_edit *edit = program->edits + pos;
    const struct f_dynamic_attr attr = edit->target->i_FI_EA_SET.da;
    hash_word(&ctx, attr.ea_code);
    hash_word(&ctx, attr.flags);
    hash_word(&ctx, attr.type);
    hash_word(&ctx, edit->operation);
    hash_word(&ctx, edit->asn);
    hash_word(&ctx, edit->data1);
    hash_word(&ctx, edit->path_code);
    if (edit->operand) hash_match(&ctx, edit->operand);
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
