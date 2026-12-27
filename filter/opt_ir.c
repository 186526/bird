/* Lower side-effect-free filter expressions to typed, forward-only code.
 * A continuation may start only at an empty stack and with no live locals. */
#include "nest/bird.h"
#include "nest/route.h"
#include "nest/attrs.h"
#include "filter/f-inst.h"
#include "filter/eval_ctx.h"
#include "filter/opt_ir.h"

enum read_kind { READ_LENGTH = 100, READ_PREFIX, READ_FIRST, READ_LAST, READ_PATH_LEN };
struct value_slot { uint index; enum f_type type; };
struct builder {
  struct bird_fc_insn code[BIRD_FC_SLOTS];
  struct value_slot stack[BIRD_FC_SLOTS];
  uint top, count;
  const struct f_trie *prefixes;
};

static uint
calculate(uint op, uint left, uint right)
{
  switch (op)
  {
  case FC_ADD: return left + right;
  case FC_SUB: return left - right;
  case FC_MUL: return left * right;
  case FC_EQ: return left == right;
  case FC_NE: return left != right;
  case FC_LT: return left < right;
  case FC_LE: return left <= right;
  case FC_NOT: return !left;
  default: bug("Invalid scalar operation");
  }
}

static int
push(struct builder *b, struct bird_fc_insn op, enum f_type type)
{
  if (b->count == BIRD_FC_SLOTS || b->top == BIRD_FC_SLOTS)
    return 0;

#ifdef CONFIG_FILTER_IR_OPT
  if (op.op == FC_READ)
    for (uint pos = 0; pos < b->count; pos++)
      if (b->code[pos].op == FC_READ && b->code[pos].imm == op.imm)
      {
        b->stack[b->top++] = (struct value_slot) { pos, type };
        return 1;
      }
#endif

  b->stack[b->top++] = (struct value_slot) { b->count, type };
  b->code[b->count++] = op;
  return 1;
}

static int
binary(struct builder *b, uint op)
{
  if (b->top < 2)
    return 0;

  struct value_slot right = b->stack[--b->top];
  struct value_slot left = b->stack[--b->top];
  if (left.type != right.type || (op <= FC_MUL && left.type != T_INT))
    return 0;

  struct bird_fc_insn instruction = { op, left.index, right.index, 0 };
#ifdef CONFIG_FILTER_IR_OPT
  const struct bird_fc_insn *lhs = b->code + left.index;
  const struct bird_fc_insn *rhs = b->code + right.index;
  if (lhs->op == FC_IMM && rhs->op == FC_IMM)
    instruction = (struct bird_fc_insn) { .op = FC_IMM, .imm = calculate(op, lhs->imm, rhs->imm) };
#endif
  return push(b, instruction, op <= FC_MUL ? T_INT : T_BOOL);
}

static int
route_read(struct builder *b, const struct f_line *line, uint *pos)
{
  if (*pos + 1 >= line->len)
    return 0;

  const struct f_line_item *item = &line->items[++*pos];
  uint id;
  enum f_type type = T_INT;
  if (item->fi_code == FI_RTA_GET)
  {
    id = item->i_FI_RTA_GET.sa.sa_code;
    type = item->i_FI_RTA_GET.sa.f_type;
    if (id == SA_NET && *pos + 1 < line->len)
    {
      item = &line->items[++*pos];
      if (item->fi_code == FI_METHOD__T_NET__len)
        id = READ_LENGTH, type = T_INT;
      else if (item->fi_code == FI_CONSTANT && item->i_FI_CONSTANT.val.type == T_PREFIX_SET &&
               *pos + 1 < line->len && line->items[*pos + 1].fi_code == FI_MATCH && !b->prefixes)
      {
        b->prefixes = item->i_FI_CONSTANT.val.val.ti;
        (*pos)++;
        id = READ_PREFIX, type = T_BOOL;
      }
      else return 0;
    }
    else if (id != SA_PREF && id != SA_SOURCE && id != SA_SCOPE && id != SA_DEST && id != SA_WEIGHT)
      return 0;
  }
  else if (item->fi_code == FI_EA_GET && item->i_FI_EA_GET.da.f_type == T_PATH && *pos + 1 < line->len)
  {
    switch (line->items[++*pos].fi_code)
    {
    case FI_METHOD__T_PATH__first: id = READ_FIRST; break;
    case FI_METHOD__T_PATH__last: id = READ_LAST; break;
    case FI_METHOD__T_PATH__len: id = READ_PATH_LEN; break;
    default: return 0;
    }
    id |= item->i_FI_EA_GET.da.ea_code << 8;
  }
  else return 0;
  return push(b, (struct bird_fc_insn) { .op = FC_READ, .imm = id }, type);
}

static int
expression(struct builder *b, const struct f_line *line, uint *pos, uint depth)
{
  const struct f_line_item *item = line->items + *pos;
  switch (item->fi_code)
  {
  case FI_CONSTANT:
  {
    struct f_val value = item->i_FI_CONSTANT.val;
    if (value.type == T_ROUTE && !value.val.rte)
      return route_read(b, line, pos);
    if (value.type == T_VOID)
      return push(b, (struct bird_fc_insn) { .op = FC_IMM }, T_VOID);
    if (value.type != T_INT && value.type != T_BOOL && (value.type < T_ENUM_LO || value.type > T_ENUM_HI))
      return 0;
    return push(b, (struct bird_fc_insn) { .op = FC_IMM, .imm = value.val.i }, value.type);
  }
  case FI_ADD: return binary(b, FC_ADD);
  case FI_SUBTRACT: return binary(b, FC_SUB);
  case FI_MULTIPLY: return binary(b, FC_MUL);
  case FI_EQ: return binary(b, FC_EQ);
  case FI_NEQ: return binary(b, FC_NE);
  case FI_LT: return binary(b, FC_LT);
  case FI_LTE: return binary(b, FC_LE);
  case FI_NOT:
    if (!b->top || b->stack[b->top-1].type != T_BOOL) return 0;
    return push(b, (struct bird_fc_insn) { .op = FC_NOT, .left = b->stack[--b->top].index }, T_BOOL);
#ifdef CONFIG_FILTER_IR_OPT
  case FI_CALL:
  {
    const struct f_line *fn = item->i_FI_CALL.sym->function;
    if (depth >= 4 || fn->args || fn->vars || fn->len < 2 || fn->len > 16 ||
        fn->items[fn->len-1].fi_code != FI_RETURN || !b->top ||
        b->stack[b->top-1].type != T_VOID || (item->flags & FIF_RECURSIVE))
      return 0;
    uint base = --b->top;
    for (uint part = 0; part < fn->len - 1; part++)
      if (!expression(b, fn, &part, depth + 1)) return 0;
    return b->top == base + 1;
  }
#endif
  default: return 0;
  }
}

static int
verdict(const struct f_line *line)
{
  if (!line || !line->len || line->items[0].fi_code != FI_DIE)
    return 0;
  return line->items[0].i_FI_DIE.fret;
}

/* A successful guard terminates the filter. Only its false edge reaches
 * subsequent expressions, so reads from earlier guards dominate all uses. */
static int
lower_guard(struct builder *builder, const struct f_line_item *item)
{
  if (builder->top != 1 || builder->stack[0].type != T_BOOL)
    return 0;

  uint yes = F_ACCEPT, no = F_REJECT;
  if (item->fi_code == FI_CONDITION)
  {
    const struct f_line *otherwise = item->i_FI_CONDITION.fl3;
    yes = verdict(item->i_FI_CONDITION.fl2);
    no = verdict(otherwise);
    if (!yes || (!no && otherwise && otherwise->len))
      return 0;
  }

  uint branch = builder->count++;
  uint condition = builder->stack[--builder->top].index;
  builder->code[branch] = (struct bird_fc_insn) { FC_BRANCH, condition, branch+2, branch+1 };
  builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_RETURN, .imm = yes };
  if (no)
    builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_RETURN, .imm = no };
  return 1;
}

static int
lower(struct builder *builder, struct fc_program *program)
{
  const struct f_line *line = program->root;
  uint checkpoint = 0;
  const struct f_trie *prefixes = NULL;
  for (uint pos = 0; pos < line->len && builder->count + 3 <= BIRD_FC_SLOTS; pos++)
  {
    const struct f_line_item *item = line->items + pos;
    if (item->fi_code == FI_DIE && !builder->top)
    {
      builder->code[builder->count++] = (struct bird_fc_insn) {
        .op = FC_RETURN, .imm = item->i_FI_DIE.fret
      };
      return 1;
    }
    if (item->fi_code != FI_CONDITION && item->fi_code != FI_RETURN)
    {
      if (!expression(builder, line, &pos, 0)) break;
      continue;
    }

    uint start = builder->count;
    if (!lower_guard(builder, item)) break;
    if (builder->count == start + 3) return 1;
    checkpoint = builder->count;
    prefixes = builder->prefixes;
    program->resume_pc = pos + 1;
  }

  /* Discard an incomplete expression and resume with an empty value stack.
   * The interpreter executes the remaining statements exactly once. */
  if (!checkpoint) return 0;
  builder->prefixes = prefixes;
  builder->count = checkpoint;
  builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_STEP, .imm = program->resume_pc };
  program->pure = 0;
  return 1;
}

struct fc_program *
fc_lower(struct config *cfg, struct filter *filter)
{
  if (filter->root->args || filter->root->vars)
    return NULL;

  struct builder b = {};
  struct fc_program result = { .root = filter->root, .pure = 1 };
  if (!lower(&b, &result))
    return NULL;

  struct fc_program *program = lp_alloc(cfg->mem, sizeof(*program));
  struct bird_fc_insn *code = lp_alloc(cfg->mem, b.count * sizeof(*code));
  memcpy(code, b.code, b.count * sizeof(*code));
  result.prefixes = b.prefixes;
  result.ir = (struct f_opt_ir) { sizeof(result.ir), b.count, code, filter_name(filter) };
  *program = result;
  return program;
}

uint32_t
fc_read(struct f_eval_ctx *ctx, uint32_t id)
{
  const rta *attrs = ctx->route->attrs;
  switch (id & 255)
  {
  case READ_LENGTH: return net_pxlen(ctx->route->net->n.addr);
  case READ_PREFIX: return trie_match_net(ctx->program->prefixes, ctx->route->net->n.addr);
  case SA_SOURCE: return attrs->source;
  case SA_PREF: return attrs->pref;
  case SA_SCOPE: return attrs->scope;
  case SA_DEST: return attrs->dest;
  case SA_WEIGHT: return attrs->nh.weight + 1;
  default:
  {
    const eattr *attr = ea_find(attrs->eattrs, id >> 8);
    if (!attr) return 0;
    uint asn = 0;
    if ((id & 255) == READ_FIRST)
    {
      as_path_get_first(attr->u.ptr, &asn);
      return asn;
    }
#ifdef CONFIG_FAST_HELPERS
    const struct f_path_cache *summary = f_path_summary(&ctx->path, attr->u.ptr);
    return (id & 255) == READ_LAST ? summary->last : summary->length;
#else
    if ((id & 255) == READ_PATH_LEN)
      return as_path_getlen(attr->u.ptr);
    as_path_get_last(attr->u.ptr, &asn);
    return asn;
#endif
  }
  }
}

const void *
fc_prefetch(struct f_eval_ctx *ctx, uint32_t id)
{
  if (id == READ_PREFIX) return ctx->program->prefixes;
  if (id == READ_LENGTH) return ctx->route->net;
  return id >> 8 ? (void *) ctx->route->attrs->eattrs : (void *) ctx->route->attrs;
}

uint32_t
fc_interpret(struct f_eval_ctx *ctx)
{
  const struct f_opt_ir *ir = &ctx->program->ir;
  uint values[BIRD_FC_SLOTS];
  for (uint pc = 0; pc < ir->count; pc++)
  {
    struct bird_fc_insn op = ir->code[pc];
    switch (op.op)
    {
    case FC_IMM: values[pc] = op.imm; break;
    case FC_READ: values[pc] = fc_read(ctx, op.imm); break;
    case FC_BRANCH: pc = (values[op.left] ? op.imm : op.right) - 1; break;
    case FC_RETURN: return op.imm;
    case FC_STEP: return fc_fallback(ctx, op.imm);
    case FC_COPY: values[pc] = values[op.left]; break;
    default: values[pc] = calculate(op.op, values[op.left], values[op.right]);
    }
  }
  return F_ERROR;
}
