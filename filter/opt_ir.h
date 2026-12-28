#ifndef BIRD_OPT_IR_H
#define BIRD_OPT_IR_H
#include "filter/compiler_plugin.h"
struct filter;
struct config;
struct f_line;
struct f_line_item;

struct fc_edit {
  const struct f_line_item *target;
  const struct f_val *operand;
  uint32_t operation, asn, data1, path_code, offset;
  uint32_t case_selector, data2;
};

int fc_parse_edit(const struct f_line *line, uint32_t *pos, struct fc_edit *edit);
void fc_apply_edit(struct f_eval_ctx *ctx, const struct fc_edit *edit);

struct fc_case {
  uint32_t selector;
  const struct f_tree *tree;
};

struct fc_roa {
  const struct rtable_config *table;
  uint32_t asn;
};

struct fc_program {
  struct f_opt_ir ir;
  struct bird_fc_compiled *compiled;
  struct fc_config *owner;
  struct fc_program *next_pending;
  int deferred;
  const struct f_line *root;
  const struct f_val **matches;
  uint32_t match_count;
  const struct fc_case *cases;
  uint32_t case_count;
  const struct fc_edit *edits;
  uint32_t edit_count;
  const struct fc_roa *checks;
  uint32_t check_count;
  uint32_t resume_pc;
  int pure;
  int loops;
#ifdef BIRD_FC_HOST_PREFETCH
  uint32_t prefetch_count;
  const uint32_t *prefetch_ids;
#endif
};

enum fc_iterator_read { FC_NEXT_PATH = 115, FC_NEXT_PAIR, FC_ITER_VALUE };
uint32_t fc_lower_loop(const struct f_line *, struct bird_fc_insn *);

struct fc_metadata {
  uint32_t bytes, peak, declined;
};
#define FC_METADATA_LIMIT (16u << 20)
struct fc_program *fc_lower(struct config *, struct filter *, struct fc_metadata *);
void fc_digest(const struct fc_program *, const char *version, const char *opts, char hex[65]);
uint32_t fc_interpret(struct f_eval_ctx *);
uint32_t fc_read(struct f_eval_ctx *, uint32_t);
uint64_t fc_probe(struct f_eval_ctx *, uint32_t);
const void *fc_prefetch(struct f_eval_ctx *, uint32_t);
uint32_t fc_fallback(struct f_eval_ctx *, uint32_t);
#endif
