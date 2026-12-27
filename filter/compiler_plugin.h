/* Public BIRD filter compiler interface. No private daemon headers required. */
#ifndef BIRD_COMPILER_PLUGIN_H
#define BIRD_COMPILER_PLUGIN_H

#include <stdint.h>
#include <stddef.h>

#define BIRD_FC_ABI_VERSION 1u
#define BIRD_FC_CAP_AOT 1u
#define BIRD_FC_CAP_JIT 2u
#define BIRD_FC_CAP_BATCH_CORO 4u
#define BIRD_FC_SLOTS 64u
#define BIRD_FC_WIDTH 16u
#define BIRD_FC_CONTINUE UINT32_MAX

/* The output slot is the instruction index. FC_BRANCH tests left and
 * jumps to imm (true) or right (false). FC_READ calls read(ctx, imm).
 * FC_RETURN returns imm. FC_STEP resumes the interpreter at imm and
 * returns its final verdict. Other arithmetic is unsigned, modulo 2^32. */
enum bird_fc_opcode {
  FC_IMM, FC_READ, FC_ADD, FC_SUB, FC_MUL, FC_EQ, FC_NE, FC_LT, FC_LE,
  FC_NOT, FC_BRANCH, FC_RETURN, FC_STEP, FC_COPY,
  FC_LOCAL, FC_STORE, FC_REPEAT, FC_DIV_CONST, FC_PAIR_ASN
};

/* FC_LOCAL reads local[imm], FC_STORE assigns left to local[imm].
 * FC_REPEAT returns to an advancing iterator read at imm. FC_DIV_CONST
 * divides left by nonzero imm. FC_PAIR_ASN returns left >> 16. */
#define BIRD_FC_LOCALS 16u
#define BIRD_FC_CAP_LOOPS 8u

/* Optional FC_READ acceleration. Backends may always call read(ctx, imm).
 * left selects a probe, right is the bit number for mask probes.
 * A zero bit proves absence. A set bit requires the normal read.
 * The path probe packs segment type, count, first ASN into bits 47..0
 * in that order, or returns zero when fewer than six bytes are present. */
enum bird_fc_probe {
  FC_PROBE_NONE, FC_PROBE_PRESENCE, FC_PROBE_BLOOM, FC_PROBE_FIRST
};

struct bird_fc_insn {
  uint32_t op, left, right, imm;
};

struct f_opt_ir {
  uint32_t size, count;
  const struct bird_fc_insn *code;
  const char *name;
};

struct f_eval_ctx;
struct bird_fc_helpers {
  uint32_t size;
  uint32_t (*read)(struct f_eval_ctx *, uint32_t id);
  const void *(*prefetch)(struct f_eval_ctx *, uint32_t id);
  void (*account_native)(struct f_eval_ctx *, uint32_t instructions);
  uint64_t (*probe)(struct f_eval_ctx *, uint32_t id);
};

struct bird_fc_host_api {
  uint32_t abi_version, size;
  const struct bird_fc_helpers *helpers;
  uint32_t (*fallback_step)(struct f_eval_ctx *, uint32_t pc);
  void *(*alloc_exec_meta)(size_t);
  void (*free_exec_meta)(void *);
  void (*log_msg)(int level, const char *message);
};

struct bird_fc_compiled {
  uint32_t size;
  void *priv;
  uint32_t (*eval_one)(struct bird_fc_compiled *, struct f_eval_ctx *);
  /* Returns the completed prefix. Unfinished contexts remain untouched. */
  size_t (*eval_batch)(struct bird_fc_compiled *, struct f_eval_ctx *const *, size_t, uint32_t *);
  void (*release)(struct bird_fc_compiled *);
};

struct bird_fc_plugin {
  uint32_t abi_version, size, capabilities;
  const char *name, *version;
  void *(*init)(const struct bird_fc_host_api *, const char *options);
  /* output is a private temporary pathname for AOT and NULL for JIT. */
  int (*compile)(void *, const struct f_opt_ir *, const char *output, struct bird_fc_compiled **);
  int (*load)(void *, const char *path, struct bird_fc_compiled **);
  void (*shutdown)(void *);
};

extern const struct bird_fc_plugin bird_fc_plugin_v1;
#endif
