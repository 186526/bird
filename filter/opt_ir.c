/* Lower filter expressions to typed code.
 * A continuation may start only at an empty stack and with no live locals. */
#include "nest/bird.h"
#include "nest/route.h"
#include "nest/attrs.h"
#include "nest/roa-index.h"
#include "lib/poptrie.h"
#include "lib/unaligned.h"
#include "filter/f-inst.h"
#include "filter/eval_ctx.h"
#include "filter/opt_ir.h"

/* An opaque helper ID packs the operation, EA code and constant index
 * into 8, 16 and 8 bits. No daemon address crosses the plugin boundary. */
enum read_kind {
  READ_LENGTH = 100, READ_PREFIX, READ_FIRST, READ_LAST, READ_PATH_LEN,
  READ_CLIST_LEN, READ_ECLIST_LEN, READ_LCLIST_LEN, READ_FIRST_SET, READ_LAST_SET,
  READ_DEFINED, READ_CASE, APPLY_EDIT, READ_ROA, READ_MATCH = 128
};
struct value_slot { uint index; enum f_type type; };
/* Each bit identifies one conditional branch whose target is still unknown.
 * A logical negation exchanges the two groups without changing the branch. */
struct edges { u64 taken, skipped; };
struct predicate { struct edges yes, no; };
struct inline_frame {
  struct value_slot locals[BIRD_FC_LOCALS];
  uint base, limit;
  struct edges exits;
};
struct builder {
  struct bird_fc_insn code[BIRD_FC_SLOTS];
  struct value_slot stack[BIRD_FC_SLOTS];
  uint top, count, first_read;
  struct inline_frame *frame;
  struct predicate pending;
  const struct f_val *matches[BIRD_FC_SLOTS];
  uint match_count;
  struct fc_case cases[BIRD_FC_SLOTS];
  uint case_count;
  struct fc_edit edits[BIRD_FC_SLOTS];
  uint edit_count;
  struct fc_roa checks[BIRD_FC_SLOTS];
  uint check_count;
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
  if (op.op == FC_READ || (op.op == FC_IMM && type != T_VOID) ||
      (op.op >= FC_ADD && op.op <= FC_NOT) || op.op == FC_DIV_CONST)
    for (uint pos = b->first_read; pos < b->count; pos++)
      if (b->code[pos].op == op.op && b->code[pos].imm == op.imm &&
          b->code[pos].left == op.left && b->code[pos].right == op.right)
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
matches_type(enum f_type type, const struct f_val *constant)
{
  if (constant->type == T_PATH_MASK)
  {
    const struct f_path_mask *mask = constant->val.path_mask;
    for (uint part = 0; part < mask->len; part++)
      if (mask->item[part].kind == PM_ASN_EXPR) return 0;
    return type == T_PATH;
  }
  if (constant->type != T_SET) return 0;
  const struct f_tree *tree = constant->val.t;
  if (!tree) return 1;
  switch (type)
  {
  case T_PATH: case T_INT: return tree->from.type == T_INT;
  case T_CLIST:
    return tree->from.type == T_INT || tree->from.type == T_PAIR || tree->from.type == T_QUAD;
  case T_ECLIST: return eclist_set_type(tree);
  case T_LCLIST: return lclist_set_type(tree);
  default: return 0;
  }
}

#ifdef CONFIG_FILTER_IR_OPT
/* Never walk large sets to compare keys. Pointers are local to this lowering
 * pass; only the slot number becomes part of the compiled program. */
static int
same_match_key(const struct f_val *key, const struct f_val *other)
{
  if (key->type != other->type) return 0;
  switch (key->type)
  {
  case T_SET: return key->val.t == other->val.t;
  case T_PREFIX_SET: return key->val.ti == other->val.ti;
  case T_PATH_MASK: return key->val.path_mask == other->val.path_mask;
  default: return val_same(key, other);
  }
}
#endif

static int
match_read(struct builder *builder, uint id, const struct f_val *constant, uint op)
{
  if (op != FI_MATCH && op != FI_NOT_MATCH) return 0;
  uint slot = builder->match_count;
#ifdef CONFIG_FILTER_IR_OPT
  for (slot = 0; slot < builder->match_count; slot++)
    if (same_match_key(constant, builder->matches[slot]))
      break;
#endif
  if (slot == BIRD_FC_SLOTS) return 0;
  if (slot == builder->match_count)
    builder->matches[builder->match_count++] = constant;
  id |= slot << 24;
  if (!push(builder, (struct bird_fc_insn) { .op = FC_READ, .imm = id }, T_BOOL))
    return 0;
  if (op == FI_MATCH) return 1;
  uint value = builder->stack[--builder->top].index;
  return push(builder, (struct bird_fc_insn) { .op = FC_NOT, .left = value }, T_BOOL);
}

static int
member_read(struct builder *builder, const struct f_line *line, uint *pos)
{
  const struct f_line_item *items = line->items + *pos;
  if (line->len - *pos < 4 || items[1].fi_code != FI_CONSTANT ||
      items[1].i_FI_CONSTANT.val.type != T_ROUTE || items[1].i_FI_CONSTANT.val.val.rte ||
      items[2].fi_code != FI_EA_GET) return 0;
  const struct f_val *key = &items[0].i_FI_CONSTANT.val;
  struct f_dynamic_attr attr = items[2].i_FI_EA_GET.da;
  switch (attr.f_type)
  {
  case T_PATH: if (key->type != T_INT) return 0; break;
  case T_CLIST: if (key->type != T_PAIR && key->type != T_INT && key->type != T_QUAD) return 0; break;
  case T_ECLIST: if (key->type != T_EC) return 0; break;
  case T_LCLIST: if (key->type != T_LC) return 0; break;
  default: return 0;
  }
  *pos += 3;
  uint id = (attr.ea_code << 8) | (READ_MATCH + attr.f_type);
  return match_read(builder, id, key, items[3].fi_code);
}

static int
dynamic_read(struct builder *builder, const struct f_line *line, uint *pos)
{
  struct f_dynamic_attr attr = line->items[*pos].i_FI_EA_GET.da;
  if (*pos + 1 >= line->len || (attr.f_type != T_CLIST && attr.f_type != T_ECLIST &&
      attr.f_type != T_LCLIST && attr.f_type != T_PATH)) return 0;
  const struct f_line_item *item = &line->items[++*pos];
  uint code = attr.ea_code << 8, kind;
  switch (item->fi_code)
  {
  case FI_DEFINED:
    return push(builder, (struct bird_fc_insn) { .op = FC_READ, .imm = code | READ_DEFINED }, T_BOOL);
  case FI_CONSTANT:
    if (*pos + 1 >= line->len || !matches_type(attr.f_type, &item->i_FI_CONSTANT.val)) return 0;
    return match_read(builder, code | (READ_MATCH + attr.f_type), &item->i_FI_CONSTANT.val,
                      line->items[++*pos].fi_code);
  case FI_METHOD__T_PATH__first: kind = READ_FIRST; break;
  case FI_METHOD__T_PATH__last: kind = READ_LAST; break;
  case FI_METHOD__T_PATH__len: kind = READ_PATH_LEN; break;
  case FI_METHOD__T_CLIST__len: kind = READ_CLIST_LEN; break;
  case FI_METHOD__T_ECLIST__len: kind = READ_ECLIST_LEN; break;
  case FI_METHOD__T_LCLIST__len: kind = READ_LCLIST_LEN; break;
  default: return 0;
  }
  if ((kind == READ_FIRST || kind == READ_LAST) && *pos + 2 < line->len &&
      item[1].fi_code == FI_CONSTANT && matches_type(T_INT, &item[1].i_FI_CONSTANT.val))
  {
    *pos += 2;
    kind = kind == READ_FIRST ? READ_FIRST_SET : READ_LAST_SET;
    return match_read(builder, code | kind, &item[1].i_FI_CONSTANT.val, item[2].fi_code);
  }
  return push(builder, (struct bird_fc_insn) { .op = FC_READ, .imm = code | kind }, T_INT);
}

static int
route_read(struct builder *builder, const struct f_line *line, uint *pos)
{
  if (*pos + 1 >= line->len) return 0;
  const struct f_line_item *item = &line->items[++*pos];
  if (item->fi_code == FI_EA_GET) return dynamic_read(builder, line, pos);
  if (item->fi_code != FI_RTA_GET) return 0;

  uint id = item->i_FI_RTA_GET.sa.sa_code;
  enum f_type type = item->i_FI_RTA_GET.sa.f_type;
  if (id == SA_NET && *pos + 1 < line->len)
  {
    item = &line->items[++*pos];
    if (item->fi_code == FI_CONSTANT && item->i_FI_CONSTANT.val.type == T_INT &&
        *pos + 1 < line->len && item[1].fi_code == FI_ROA_CHECK_EXPLICIT)
    {
      const struct rtable_config *table = item[1].i_FI_ROA_CHECK_EXPLICIT.rtc;
      if ((table->addr_type != NET_ROA4 && table->addr_type != NET_ROA6) ||
          builder->check_count == BIRD_FC_SLOTS) return 0;
      id = READ_ROA | (builder->check_count << 8);
      builder->checks[builder->check_count++] = (struct fc_roa) { table, item->i_FI_CONSTANT.val.val.i };
      (*pos)++;
      return push(builder, (struct bird_fc_insn) { .op = FC_READ, .imm = id }, T_ENUM_ROA);
    }
    if (item->fi_code == FI_CONSTANT && item->i_FI_CONSTANT.val.type == T_PREFIX_SET &&
        *pos + 1 < line->len)
      return match_read(builder, READ_PREFIX, &item->i_FI_CONSTANT.val, line->items[++*pos].fi_code);
    if (item->fi_code != FI_METHOD__T_NET__len) return 0;
    id = READ_LENGTH;
    type = T_INT;
  }
  else if (id != SA_PREF && id != SA_SOURCE && id != SA_SCOPE && id != SA_DEST && id != SA_WEIGHT)
    return 0;
  return push(builder, (struct bird_fc_insn) { .op = FC_READ, .imm = id }, type);
}

static int expression(struct builder *, const struct f_line *, uint *, uint);

static int
has_edges(const struct builder *builder)
{
  return builder->pending.yes.taken || builder->pending.yes.skipped;
}

static void
merge_edges(struct edges *group, struct edges extra)
{
  group->taken |= extra.taken;
  group->skipped |= extra.skipped;
}

static void
resolve(struct builder *builder, struct edges edges)
{
  for (u64 mask = edges.taken; mask; mask &= mask - 1)
    builder->code[__builtin_ctzll(mask)].imm = builder->count;
  for (u64 mask = edges.skipped; mask; mask &= mask - 1)
    builder->code[__builtin_ctzll(mask)].right = builder->count;
  /* A short-circuit join can skip reads in any of its predecessors. */
  u64 incoming = edges.taken | edges.skipped;
  if (incoming & (incoming - 1)) builder->first_read = builder->count;
}

static int
branch(struct builder *builder)
{
  if (has_edges(builder)) return 1;
  uint base = builder->frame ? builder->frame->base : 0;
  if (builder->top != base + 1 || builder->stack[base].type != T_BOOL ||
      builder->count == BIRD_FC_SLOTS) return 0;
  uint index = builder->count++;
  builder->code[index] = (struct bird_fc_insn) { FC_BRANCH, builder->stack[base].index };
  builder->pending.yes.taken = builder->pending.no.skipped = UINT64_C(1) << index;
  builder->top = base;
  return 1;
}

static int
short_circuit(struct builder *builder, const struct f_line_item *item, uint depth)
{
  if (!branch(builder)) return 0;
  int conjunction = item->fi_code == FI_AND;
  const struct f_line *rhs = conjunction ? item->i_FI_AND.fl2 : item->i_FI_OR.fl2;
  struct predicate lhs = builder->pending;
  resolve(builder, conjunction ? lhs.yes : lhs.no);
  builder->pending = (struct predicate) {};
  for (uint part = 0; part < rhs->len; part++)
    if (!expression(builder, rhs, &part, depth)) return 0;
  if (!branch(builder)) return 0;
  if (conjunction)
    merge_edges(&builder->pending.no, lhs.no);
  else
    merge_edges(&builder->pending.yes, lhs.yes);
  return 1;
}

static int
boolean_return(const struct f_line *line)
{
  if (!line || line->len != 2 || line->items[0].fi_code != FI_CONSTANT ||
      line->items[0].i_FI_CONSTANT.val.type != T_BOOL || line->items[1].fi_code != FI_RETURN)
    return 0;
  return line->items[0].i_FI_CONSTANT.val.val.i ? F_ACCEPT : F_REJECT;
}

#ifdef CONFIG_FILTER_IR_OPT
static int
constant_cases(const struct f_tree *tree)
{
  if (!tree) return 1;
  const struct f_line *line = tree->data;
  return (tree->from.type == T_INT || tree->from.type == T_VOID) &&
    tree->to.type == tree->from.type && line && line->len == 2 &&
    line->items[0].fi_code == FI_CONSTANT && line->items[0].i_FI_CONSTANT.val.type == T_INT &&
    line->items[1].fi_code == FI_RETURN && constant_cases(tree->left) && constant_cases(tree->right);
}

/* Keep the next selector lazy. A previous case may already have returned,
 * so evaluating all attributes before dispatch would waste the common hit. */
static int
inline_cases(struct builder *builder, const struct f_line *fn)
{
  uint first = builder->case_count;
  struct f_val otherwise = { .type = T_VOID };
  for (uint pos = 0; pos < fn->len; pos++)
  {
    const struct f_line_item *item = fn->items + pos;
    if (item->fi_code != FI_CONSTANT || item->i_FI_CONSTANT.val.type != T_ROUTE ||
        item->i_FI_CONSTANT.val.val.rte || builder->case_count == BIRD_FC_SLOTS)
      return 0;

    /* Reuse the normal attribute recognizer, but do not emit its read. */
    uint count = builder->count;
    if (!route_read(builder, fn, &pos)) return 0;
    struct value_slot key = builder->stack[--builder->top];
    struct bird_fc_insn selector = builder->code[key.index];
    builder->count = count;
    if (key.type != T_INT || selector.op != FC_READ || ++pos >= fn->len ||
        fn->items[pos].fi_code != FI_SWITCH)
      return 0;

    const struct f_tree *tree = fn->items[pos].i_FI_SWITCH.tree;
    if (!constant_cases(tree)) return 0;
    builder->cases[builder->case_count++] = (struct fc_case) { selector.imm, tree };
    if (find_tree(tree, &otherwise))
    {
      uint id = READ_CASE | (first << 8) | (builder->case_count << 16);
      return push(builder, (struct bird_fc_insn) { .op = FC_READ, .imm = id }, T_INT);
    }
  }
  return 0;
}

/* A classified large community takes one field from a constant-return
 * case function. Keep the selector and trees in the current configuration. */
static int
case_community(struct builder *builder, const struct f_line *line, uint *pos)
{
  const struct f_line_item *items = line->items + *pos;
  if (line->len - *pos < 9 || items[0].fi_code != FI_CONSTANT ||
      items[0].i_FI_CONSTANT.val.type != T_ROUTE || items[0].i_FI_CONSTANT.val.val.rte ||
      items[1].fi_code != FI_EA_GET || items[1].i_FI_EA_GET.da.f_type != T_LCLIST ||
      items[2].fi_code != FI_CONSTANT || items[2].i_FI_CONSTANT.val.type != T_INT ||
      items[3].fi_code != FI_CONSTANT || items[3].i_FI_CONSTANT.val.type != T_VOID ||
      items[4].fi_code != FI_CALL || (items[4].flags & FIF_RECURSIVE) ||
      items[5].fi_code != FI_CONSTANT || items[5].i_FI_CONSTANT.val.type != T_INT ||
      items[6].fi_code != FI_LC_CONSTRUCT || items[7].fi_code != FI_LCLIST_ADD_LC ||
      items[8].fi_code != FI_EA_SET || items[8].i_FI_EA_SET.da.f_type != T_LCLIST ||
      items[8].i_FI_EA_SET.da.ea_code != items[1].i_FI_EA_GET.da.ea_code)
    return 0;

  const struct f_line *fn = items[4].i_FI_CALL.sym->function;
  if (fn->args || fn->vars || fn->return_type != T_INT || fn->len > BIRD_FC_SLOTS) return 0;
  uint count = builder->count, cases = builder->case_count, top = builder->top;
  int complete = inline_cases(builder, fn);
  builder->count = count;
  builder->top = top;
  if (!complete)
  {
    builder->case_count = cases;
    return 0;
  }
  builder->edits[builder->edit_count] = (struct fc_edit) {
    .target = items + 8, .operation = FI_LCLIST_ADD_LC, .asn = items[2].i_FI_CONSTANT.val.val.i,
    .case_selector = builder->code[builder->stack[top].index].imm,
    .data2 = items[5].i_FI_CONSTANT.val.val.i
  };
  *pos += 8;
  return 1;
}

static int
emit_edit(struct builder *builder, const struct f_line *line, uint *pos)
{
  if (has_edges(builder) || builder->count == BIRD_FC_SLOTS ||
      builder->edit_count == BIRD_FC_SLOTS ||
      (!fc_parse_edit(line, pos, &builder->edits[builder->edit_count]) &&
       !case_community(builder, line, pos)))
    return 0;

  uint id = APPLY_EDIT | (builder->edit_count++ << 8);
  builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_READ, .imm = id };
  builder->first_read = builder->count;
  return 1;
}

/* Immutable IR values can be aliased directly. A reassignment only changes
 * the mapping for subsequent reads in this activation, not the caller. */
static int
local_value(struct builder *builder, const struct symbol *symbol, int read)
{
  struct inline_frame *frame = builder->frame;
  enum f_type type = symbol->class & T_MASK;
  if (!frame || symbol->offset >= frame->limit || (type != T_INT && type != T_BOOL))
    return 0;

  struct value_slot *local = frame->locals + symbol->offset;
  if (read)
  {
    if (local->type != type || builder->top == BIRD_FC_SLOTS) return 0;
    builder->stack[builder->top++] = *local;
    return 1;
  }

  if (builder->top != frame->base + 1 || builder->stack[frame->base].type != type)
    return 0;
  *local = builder->stack[--builder->top];
  return 1;
}

static int
divide_constant(struct builder *builder)
{
  if (builder->top < 2) return 0;
  struct value_slot right = builder->stack[--builder->top];
  struct value_slot left = builder->stack[--builder->top];
  struct bird_fc_insn divisor = builder->code[right.index];
  if (left.type != T_INT || right.type != T_INT || divisor.op != FC_IMM || !divisor.imm)
    return 0;
  return push(builder, (struct bird_fc_insn) { FC_DIV_CONST, left.index, 0, divisor.imm }, T_INT);
}

static int
bind_arguments(struct builder *builder, struct inline_frame *frame, const struct f_line *fn)
{
  if (builder->top <= fn->args || fn->args + fn->vars > BIRD_FC_LOCALS)
    return 0;
  frame->base = builder->top - fn->args - 1;
  if (builder->stack[frame->base].type != T_VOID) return 0;
  frame->limit = fn->args + fn->vars;
  const struct f_arg *arg = fn->arg_list;
  for (uint index = 0; index < fn->args; index++, arg = arg->next)
  {
    struct value_slot value = builder->stack[frame->base + 1 + index];
    if ((value.type != T_INT && value.type != T_BOOL) ||
        value.type != (arg->arg->class & T_MASK)) return 0;
    frame->locals[index] = value;
  }
  builder->top = frame->base;
  return 1;
}

/* Integer guards write a private result slot, then jump to its shared load.
 * No value computed in a skipped branch may be reused after that branch. */
static int
store_result(struct builder *builder, uint depth)
{
  uint base = builder->frame->base;
  if (has_edges(builder) || builder->top != base + 1 || builder->stack[base].type != T_INT ||
      builder->count == BIRD_FC_SLOTS) return 0;
  uint index = builder->stack[--builder->top].index;
  builder->code[builder->count++] = (struct bird_fc_insn) { FC_STORE, index, 0, depth };
  builder->first_read = builder->count;
  return 1;
}

static int
integer_guard(struct builder *builder, const struct f_line *body, uint depth)
{
  if (!body || body->len < 2 || body->len > BIRD_FC_SLOTS ||
      body->items[body->len-1].fi_code != FI_RETURN || !branch(builder)) return 0;
  struct inline_frame fallthrough = *builder->frame;
  struct predicate test = builder->pending;
  resolve(builder, test.yes);
  builder->pending = (struct predicate) {};
  for (uint pos = 0; pos < body->len - 1; pos++)
    if (!expression(builder, body, &pos, depth + 1)) return 0;
  if (!store_result(builder, depth) || builder->count == BIRD_FC_SLOTS) return 0;
  *builder->frame = fallthrough;
  uint jump = builder->count++;
  builder->code[jump] = (struct bird_fc_insn) { FC_BRANCH, builder->code[jump-1].left };
  builder->frame->exits.taken |= UINT64_C(1) << jump;
  builder->frame->exits.skipped = builder->frame->exits.taken;
  resolve(builder, test.no);
  return 1;
}

static int
inline_body(struct builder *builder, const struct f_line *fn, uint depth)
{
  struct inline_frame *frame = builder->frame;
  if (fn->items[fn->len-1].fi_code == FI_SWITCH && fn->return_type == T_INT)
    return inline_cases(builder, fn);
  if (fn->items[fn->len-1].fi_code != FI_RETURN) return 0;
  struct predicate returns = {};
  int guarded = 0;
  for (uint part = 0; part < fn->len - 1; part++)
  {
    const struct f_line_item *step = fn->items + part;
    if (step->fi_code == FI_CONSTANT && builder->top == frame->base && emit_edit(builder, fn, &part))
      continue;
    if (step->fi_code != FI_CONDITION)
    {
      if (!expression(builder, fn, &part, depth + 1)) return 0;
      continue;
    }
    const struct f_line *otherwise = step->i_FI_CONDITION.fl3;
    if (otherwise && otherwise->len) return 0;
    if (fn->return_type == T_INT)
    {
      if (!integer_guard(builder, step->i_FI_CONDITION.fl2, depth)) return 0;
      continue;
    }
    int result = boolean_return(step->i_FI_CONDITION.fl2);
    if (!result || !branch(builder)) return 0;
    guarded = 1;
    merge_edges(result == F_ACCEPT ? &returns.yes : &returns.no, builder->pending.yes);
    resolve(builder, builder->pending.no);
    builder->pending = (struct predicate) {};
  }
  if (frame->exits.taken)
  {
    if (!store_result(builder, depth)) return 0;
    resolve(builder, frame->exits);
    return push(builder, (struct bird_fc_insn) { .op = FC_LOCAL, .imm = depth }, T_INT);
  }
  if (!guarded)
    return has_edges(builder) ? fn->return_type == T_BOOL :
      builder->top == frame->base + 1 && builder->stack[frame->base].type == fn->return_type;
  if (!branch(builder)) return 0;
  merge_edges(&builder->pending.yes, returns.yes);
  merge_edges(&builder->pending.no, returns.no);
  return 1;
}

static int
inline_call(struct builder *builder, const struct f_line_item *item, uint depth)
{
  const struct f_line *fn = item->i_FI_CALL.sym->function;
  if (depth >= 8 || depth >= BIRD_FC_LOCALS || fn->len < 2 || fn->len > BIRD_FC_SLOTS ||
      (item->flags & FIF_RECURSIVE)) return 0;

  struct inline_frame frame = {};
  if (!bind_arguments(builder, &frame, fn)) return 0;
  struct inline_frame *caller = builder->frame;
  builder->frame = &frame;
  int result = inline_body(builder, fn, depth);
  builder->frame = caller;
  return result;
}
#endif

static int
constant(struct builder *builder, const struct f_line *line, uint *pos)
{
  const struct f_val *value = &line->items[*pos].i_FI_CONSTANT.val;
  if (value->type == T_ROUTE && !value->val.rte)
    return route_read(builder, line, pos);
  if (value->type == T_VOID)
    return push(builder, (struct bird_fc_insn) { .op = FC_IMM }, T_VOID);
  if (line->len - *pos >= 4 && (line->items[*pos + 3].fi_code == FI_MATCH ||
                               line->items[*pos + 3].fi_code == FI_NOT_MATCH))
    return member_read(builder, line, pos);
  if (value->type != T_INT && value->type != T_BOOL &&
      (value->type < T_ENUM_LO || value->type > T_ENUM_HI)) return 0;
  return push(builder, (struct bird_fc_insn) { .op = FC_IMM, .imm = value->val.i }, value->type);
}

static int
expression(struct builder *builder, const struct f_line *line, uint *pos, uint depth)
{
  const struct f_line_item *item = line->items + *pos;
  if (item->fi_code == FI_AND || item->fi_code == FI_OR)
    return short_circuit(builder, item, depth);
  if (has_edges(builder))
  {
    if (item->fi_code != FI_NOT) return 0;
    struct predicate original = builder->pending;
    builder->pending = (struct predicate) { original.no, original.yes };
    return 1;
  }
  switch (item->fi_code)
  {
  case FI_CONSTANT: return constant(builder, line, pos);
  case FI_ADD: return binary(builder, FC_ADD);
  case FI_SUBTRACT: return binary(builder, FC_SUB);
  case FI_MULTIPLY: return binary(builder, FC_MUL);
  case FI_EQ: return binary(builder, FC_EQ);
  case FI_NEQ: return binary(builder, FC_NE);
  case FI_LT: return binary(builder, FC_LT);
  case FI_LTE: return binary(builder, FC_LE);
  case FI_NOT:
  {
    if (!builder->top || builder->stack[builder->top-1].type != T_BOOL) return 0;
    uint value = builder->stack[--builder->top].index;
    return push(builder, (struct bird_fc_insn) { .op = FC_NOT, .left = value }, T_BOOL);
  }
#ifdef CONFIG_FILTER_IR_OPT
  case FI_VAR_GET: return local_value(builder, item->i_FI_VAR_GET.sym, 1);
  case FI_VAR_SET: return local_value(builder, item->i_FI_VAR_SET.sym, 0);
  case FI_VAR_INIT:
    if (!builder->frame || builder->frame->limit == BIRD_FC_LOCALS ||
        item->i_FI_VAR_INIT.sym->offset != builder->frame->limit) return 0;
    builder->frame->limit++;
    return local_value(builder, item->i_FI_VAR_INIT.sym, 0);
  case FI_DIVIDE: return divide_constant(builder);
  case FI_CALL: return inline_call(builder, item, depth);
#endif
  default: return 0;
  }
}

static int
verdict(const struct f_line *line)
{
  if (!line || !line->len) return 0;
  if (line->items[0].fi_code == FI_DIE) return line->items[0].i_FI_DIE.fret;
  return boolean_return(line);
}

#ifdef CONFIG_FILTER_IR_OPT
static int edit_block(struct builder *, const struct f_line *, uint);

/* An edit-only conditional is one atomic continuation unit. Both paths must
 * finish on an empty stack before the caller can advance its checkpoint. */
static int
edit_condition(struct builder *builder, const struct f_line_item *item, uint depth)
{
  if (depth >= 8 || !branch(builder)) return 0;
  struct predicate test = builder->pending;
  builder->pending = (struct predicate) {};
  resolve(builder, test.yes);
  if (!edit_block(builder, item->i_FI_CONDITION.fl2, depth + 1)) return 0;

  const struct f_line *otherwise = item->i_FI_CONDITION.fl3;
  if (otherwise && otherwise->len)
  {
    /* A forward branch with identical destinations is an unconditional jump. */
    if (builder->count + 2 >= BIRD_FC_SLOTS) return 0;
    uint condition = builder->count;
    builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_IMM, .imm = 1 };
    uint jump = builder->count++;
    resolve(builder, test.no);
    builder->first_read = builder->count;
    if (!edit_block(builder, otherwise, depth + 1)) return 0;
    builder->code[jump] = (struct bird_fc_insn) { FC_BRANCH, condition, builder->count, builder->count };
  }
  else resolve(builder, test.no);

  builder->first_read = builder->count;
  return builder->count < BIRD_FC_SLOTS;
}

static int
edit_block(struct builder *builder, const struct f_line *line, uint depth)
{
  if (!line || !line->len || line->len > BIRD_FC_SLOTS) return 0;
  for (uint pos = 0; pos < line->len; pos++)
  {
    const struct f_line_item *step = line->items + pos;
    if (step->fi_code == FI_CONSTANT && !builder->top && emit_edit(builder, line, &pos))
      continue;
    if (step->fi_code == FI_CONDITION)
    {
      if (!edit_condition(builder, step, depth)) return 0;
    }
    else if (!expression(builder, line, &pos, depth)) return 0;
  }
  return !builder->top && !has_edges(builder);
}
#endif

/* Each accepted guard has either two terminating paths or one empty
 * fallthrough path. Only the latter is a legal interpreter checkpoint. */
static int
lower_guard(struct builder *builder, const struct f_line_item *item, struct fc_program *program)
{
  if (!branch(builder) || builder->count + 2 > BIRD_FC_SLOTS) return 0;
  uint yes = F_ACCEPT, no = F_REJECT;
  struct bird_fc_insn taken;
  if (item->fi_code == FI_CONDITION)
  {
    const struct f_line *otherwise = item->i_FI_CONDITION.fl3;
    yes = verdict(item->i_FI_CONDITION.fl2);
    no = verdict(otherwise);
#ifdef CONFIG_FILTER_IR_OPT
    const struct f_line *yes_body = item->i_FI_CONDITION.fl2;
    if (!yes && yes_body && yes_body->len && yes_body->items[yes_body->len-1].fi_code != FI_DIE)
      return edit_condition(builder, item, 0);
#endif
    if (!no && otherwise && otherwise->len) return 0;
    if (!yes)
    {
      /* Replay only the current pure predicate when its taken arm must log.
       * Earlier committed edits belong to the caller and must not repeat. */
      const struct f_line *body = item->i_FI_CONDITION.fl2;
      if (!body || body->len < 3 || body->items[body->len-2].fi_code != FI_FLUSH ||
          body->items[body->len-1].fi_code != FI_DIE || builder->edit_count != program->edit_count)
        return 0;
      taken = (struct bird_fc_insn) { .op = FC_STEP, .imm = program->resume_pc };
      program->pure = 0;
    }
  }

  resolve(builder, builder->pending.yes);
  builder->code[builder->count++] = yes ?
    (struct bird_fc_insn) { .op = FC_RETURN, .imm = yes } : taken;
  resolve(builder, builder->pending.no);
  builder->pending = (struct predicate) {};
  if (!no) return 1;
  builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_RETURN, .imm = no };
  return 2;
}

static int
lower(struct builder *builder, struct fc_program *program)
{
  const struct f_line *line = program->root;
  uint checkpoint = 0;
  for (uint pos = 0; pos < line->len && builder->count < BIRD_FC_SLOTS; pos++)
  {
    const struct f_line_item *item = line->items + pos;
    if (item->fi_code == FI_DIE && !builder->top && !has_edges(builder))
    {
      builder->code[builder->count++] = (struct bird_fc_insn) {
        .op = FC_RETURN, .imm = item->i_FI_DIE.fret
      };
      return 1;
    }
    if (item->fi_code == FI_CONDITION || item->fi_code == FI_RETURN)
    {
      int paths = lower_guard(builder, item, program);
      if (!paths) break;
      if (paths == 2) return 1;
    }
#ifdef CONFIG_FILTER_IR_OPT
    else if (item->fi_code == FI_CONSTANT && !builder->top && emit_edit(builder, line, &pos))
    {
      /* The edit has consumed its entire expression. Resume after the store. */
      if (builder->count == BIRD_FC_SLOTS) break;
    }
#endif
    else
    {
      if (!expression(builder, line, &pos, 0)) break;
      continue;
    }

    checkpoint = builder->count;
    program->match_count = builder->match_count;
    program->case_count = builder->case_count;
    program->edit_count = builder->edit_count;
    program->check_count = builder->check_count;
    program->resume_pc = pos + 1;
  }

  /* Discard an incomplete expression and resume with an empty value stack.
   * The interpreter executes the remaining statements exactly once. */
  if (!checkpoint) return 0;
  builder->match_count = program->match_count;
  builder->case_count = program->case_count;
  builder->edit_count = program->edit_count;
  builder->check_count = program->check_count;
  builder->count = checkpoint;
  builder->code[builder->count++] = (struct bird_fc_insn) { .op = FC_STEP, .imm = program->resume_pc };
  program->pure = 0;
  return 1;
}

#ifdef CONFIG_FAST_HELPERS
static void
select_probes(struct builder *builder)
{
  for (uint pos = 0; pos < builder->count; pos++)
  {
    struct bird_fc_insn *op = builder->code + pos;
    if (op->op != FC_READ) continue;
    uint kind = op->imm & 255;
    if (kind == READ_FIRST)
      op->left = FC_PROBE_FIRST;
    if (kind == READ_DEFINED)
    {
      op->left = FC_PROBE_PRESENCE;
      op->right = ea_presence_bit((op->imm >> 8) & EA_CODE_MASK);
    }
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
    if (kind == READ_MATCH + T_CLIST || kind == READ_MATCH + T_LCLIST)
    {
      const struct f_val *value = builder->matches[op->imm >> 24];
      if (value->type == T_SET) continue;
      uint key = value->type == T_LC ? value->val.lc.asn : value->val.i;
      op->left = FC_PROBE_BLOOM;
      op->right = u32_hash(key) >> 26;
    }
#endif
  }
}
#endif

#ifdef BIRD_FC_HOST_PREFETCH
/* Different attribute codes and constants can target the very same
 * EA list. Prefix tries and live ROA tables still need their own keys. */
static uint
plan_prefetch(const struct builder *builder, uint *ids)
{
  uint count = 0;
  for (uint pos = 0; pos < builder->count; pos++)
  {
    const struct bird_fc_insn *op = builder->code + pos;
    if (op->op != FC_READ) continue;
    uint id = op->imm;
    if ((id & 255) == READ_CASE)
      id = builder->cases[(id >> 8) & 255].selector;
    uint kind = id & 255;
    if (kind != READ_LENGTH && kind != READ_PREFIX && kind != READ_ROA)
      id = (id >> 8) ? 256 : 0;

    uint index = 0;
    while (index < count && ids[index] != id) index++;
    if (index == count) ids[count++] = id;
  }
  return count;
}
#endif

struct fc_program *
fc_lower(struct config *cfg, struct filter *filter, struct fc_metadata *metadata)
{
  if (filter->root->args || filter->root->vars)
    return NULL;

  struct builder b = {};
  struct fc_program result = { .root = filter->root, .pure = 1 };
  if (!lower(&b, &result))
  {
#ifdef CONFIG_FILTER_IR_OPT
    b = (struct builder) {};
    b.count = fc_lower_loop(filter->root, b.code);
    if (!b.count) return NULL;
    result = (struct fc_program) { .root = filter->root, .pure = 1, .loops = 1 };
#else
    return NULL;
#endif
  }

  /* The same capability gates the extended scalar opcodes and loops. */
  for (uint pos = 0; pos < b.count; pos++)
    if (b.code[pos].op >= FC_LOCAL) result.loops = 1;

  /* Account for the entire program before allocating from the linear pool.
   * Partial programs cannot be reclaimed until the configuration is freed. */
  uint bytes = sizeof(result) + b.count * sizeof(*b.code) +
    b.match_count * sizeof(*b.matches) + b.case_count * sizeof(*b.cases) +
    b.edit_count * sizeof(*b.edits) + b.check_count * sizeof(*b.checks);
#ifdef BIRD_FC_HOST_PREFETCH
  uint ids[BIRD_FC_SLOTS];
  result.prefetch_count = result.pure && !b.edit_count ? plan_prefetch(&b, ids) : 0;
  uint prefetch_bytes = result.prefetch_count * sizeof(*ids);
  bytes += prefetch_bytes;
#endif
  if (bytes > FC_METADATA_LIMIT - metadata->bytes)
  {
    metadata->declined++;
    return NULL;
  }
  metadata->bytes += bytes;
  metadata->peak = metadata->bytes;
#ifdef CONFIG_FAST_HELPERS
  select_probes(&b);
#endif
  struct fc_program *program = lp_alloc(cfg->mem, sizeof(*program));
#ifdef BIRD_FC_HOST_PREFETCH
  if (prefetch_bytes)
    result.prefetch_ids = memcpy(lp_alloc(cfg->mem, prefetch_bytes), ids, prefetch_bytes);
#endif
  struct bird_fc_insn *code = lp_alloc(cfg->mem, b.count * sizeof(*code));
  memcpy(code, b.code, b.count * sizeof(*code));
  if (b.check_count)
  {
    uint size = b.check_count * sizeof(*b.checks);
    result.checks = memcpy(lp_alloc(cfg->mem, size), b.checks, size);
    result.check_count = b.check_count;
  }
  if (b.match_count)
  {
    uint bytes = b.match_count * sizeof(*b.matches);
    result.matches = lp_alloc(cfg->mem, bytes);
    result.match_count = b.match_count;
    memcpy(result.matches, b.matches, bytes);
  }
  if (b.case_count)
  {
    uint bytes = b.case_count * sizeof(*b.cases);
    result.cases = memcpy(lp_alloc(cfg->mem, bytes), b.cases, bytes);
    result.case_count = b.case_count;
  }
  if (b.edit_count)
  {
    uint bytes = b.edit_count * sizeof(*b.edits);
    result.edits = memcpy(lp_alloc(cfg->mem, bytes), b.edits, bytes);
    result.edit_count = b.edit_count;
    result.pure = 0;
  }
  result.ir = (struct f_opt_ir) { sizeof(result.ir), b.count, code, filter_name(filter) };
  *program = result;
  return program;
}

static uint
path_value(struct f_eval_ctx *ctx UNUSED, const adata *path, uint kind)
{
  uint asn = 0;
  if (kind == READ_FIRST || kind == READ_FIRST_SET)
  {
    as_path_get_first(path, &asn);
    return asn;
  }
#ifdef CONFIG_FAST_HELPERS
  const struct f_path_cache *summary = f_path_summary(&ctx->path, path);
  return kind == READ_PATH_LEN ? summary->length : summary->last;
#else
  if (kind == READ_PATH_LEN) return as_path_getlen(path);
  as_path_get_last(path, &asn);
  return asn;
#endif
}

static uint
list_match(struct f_eval_ctx *ctx, const eattr *attr, uint id)
{
  const struct f_val *constant = ctx->program->matches[id >> 24];
  struct f_val list = { .type = (id & 255) - READ_MATCH,
                        .val.ad = attr ? attr->u.ptr : &null_adata };
  if (constant->type == T_SET || constant->type == T_PATH_MASK)
    return !!val_in_range(&list, constant);
#ifdef CONFIG_FAST_HELPERS
  if (attr && (list.type == T_CLIST || list.type == T_LCLIST) &&
      attr->u.ptr->length >= 16 * sizeof(u32))
  {
    u64 bloom = ea_bloom(ctx->edited ?: ctx->route->attrs->eattrs, attr);
    uint key = list.type == T_CLIST ? constant->val.i : constant->val.lc.asn;
    if (bloom && !(bloom & (UINT64_C(1) << (u32_hash(key) >> 26)))) return 0;
  }
#endif
  return !!val_in_range(constant, &list);
}

static uint
case_value(struct f_eval_ctx *ctx, uint id)
{
  uint end = id >> 16;
  for (uint pos = (id >> 8) & 255; pos < end; pos++)
  {
    const struct fc_case *entry = ctx->program->cases + pos;
    struct f_val key = { .type = T_INT, .val.i = fc_read(ctx, entry->selector) };
    const struct f_tree *arm = find_tree(entry->tree, &key);
    if (!arm && pos + 1 == end)
    {
      key.type = T_VOID;
      arm = find_tree(entry->tree, &key);
    }
    if (arm)
    {
      const struct f_line *line = arm->data;
      return line->items[0].i_FI_CONSTANT.val.val.i;
    }
  }
  bug("Incomplete integer case");
}

/* A probe followed by a match, or successive iterator steps, reads the
 * same immutable attribute. Cache absence as well as a successful lookup. */
static inline const eattr *
read_attr(struct f_eval_ctx *ctx, uint id)
{
  uint code = (id >> 8) & EA_CODE_MASK;
#ifdef CONFIG_FAST_HELPERS
  if (ctx->attr_key == code + 1)
    return ctx->last_attr;
  ctx->attr_key = code + 1;
  ctx->last_attr = ea_find(ctx->edited ?: ctx->route->attrs->eattrs, code);
  return ctx->last_attr;
#else
  return ea_find(ctx->edited ?: ctx->route->attrs->eattrs, code);
#endif
}

uint64_t
fc_probe(struct f_eval_ctx *ctx, uint32_t id)
{
  ea_list *list = ctx->edited ?: ctx->route->attrs->eattrs;
#ifdef CONFIG_FAST_HELPERS
  if ((id & 255) == READ_DEFINED)
    return ea_presence_mask(list);
#endif
  const eattr *attr = read_attr(ctx, id);
  if (!attr) return 0;
  if ((id & 255) == READ_FIRST)
  {
    const adata *path = attr->u.ptr;
    if (path->length < 6) return 0;
    return ((u64) get_u16(path->data) << 32) | get_u32(path->data + 2);
  }
  /* Zero means that no index was built. Every key remains possible. */
  return ea_bloom(list, attr) ?: UINT64_MAX;
}

uint32_t
fc_read(struct f_eval_ctx *ctx, uint32_t id)
{
  const rta *attrs = ctx->route->attrs;
  uint kind = id & 255;
  switch (kind)
  {
  case READ_LENGTH: return net_pxlen(ctx->route->net->n.addr);
  case READ_ROA:
  {
    const struct fc_roa *check = ctx->program->checks + (id >> 8);
    const net_addr *prefix = ctx->route->net->n.addr;
    if (check->table->addr_type != (prefix->type == NET_IP4 ? NET_ROA4 : NET_ROA6))
      return ROA_UNKNOWN;
    return net_roa_check(check->table->table, prefix, check->asn);
  }
  case READ_CASE: return case_value(ctx, id);
  case FC_ITER_VALUE: return ctx->iterator_value;
  case APPLY_EDIT:
    fc_apply_edit(ctx, ctx->program->edits + (id >> 8));
    return 0;
  case READ_PREFIX:
    return trie_match_net(ctx->program->matches[id >> 24]->val.ti, ctx->route->net->n.addr);
  case SA_SOURCE: return attrs->source;
  case SA_PREF: return attrs->pref;
  case SA_SCOPE: return attrs->scope;
  case SA_DEST: return attrs->dest;
  case SA_WEIGHT: return attrs->nh.weight + 1;
  }

  const eattr *attr = read_attr(ctx, id);
  if (kind >= READ_MATCH) return list_match(ctx, attr, id);
  if (kind == READ_DEFINED) return attr && attr->u.ptr != &null_adata;
  const adata *data = attr ? attr->u.ptr : &null_adata;
  switch (kind)
  {
  case FC_NEXT_PAIR:
  case FC_NEXT_PATH:
  {
    int more = kind == FC_NEXT_PAIR ?
      int_set_walk(data, &ctx->iterator_pos, &ctx->iterator_value) :
      as_path_walk(data, &ctx->iterator_pos, &ctx->iterator_value);
    if (!more) ctx->iterator_pos = 0;
    return more;
  }
  case READ_CLIST_LEN: return int_set_get_size(data);
  case READ_ECLIST_LEN: return ec_set_get_size(data);
  case READ_LCLIST_LEN: return lc_set_get_size(data);
  case READ_FIRST_SET: case READ_LAST_SET:
  {
    struct f_val asn = { .type = T_INT, .val.i = path_value(ctx, data, kind) };
    return !!val_in_range(&asn, ctx->program->matches[id >> 24]);
  }
  default: return path_value(ctx, data, kind);
  }
}

const void *
fc_prefetch(struct f_eval_ctx *ctx, uint32_t id)
{
  if ((id & 255) == READ_CASE) id = ctx->program->cases[(id >> 8) & 255].selector;
  if ((id & 255) == READ_PREFIX)
    return trie_prefetch_target(ctx->program->matches[id >> 24]->val.ti, ctx->route->net->n.addr);
  if (id == READ_LENGTH) return ctx->route->net;
#ifdef CONFIG_FAST_HELPERS
  if ((id & 255) == READ_ROA)
    return roa_prefetch_target(ctx->program->checks[id >> 8].table->table, ctx->route->net->n.addr);
#endif
  return id >> 8 ? (void *) ctx->route->attrs->eattrs : (void *) ctx->route->attrs;
}

uint32_t
fc_interpret(struct f_eval_ctx *ctx)
{
  const struct f_opt_ir *ir = &ctx->program->ir;
  uint values[BIRD_FC_SLOTS], locals[BIRD_FC_LOCALS];
  for (uint pc = 0; pc < ir->count; pc++)
  {
    if (ctx->ir_steps) (*ctx->ir_steps)++;
    struct bird_fc_insn op = ir->code[pc];
    switch (op.op)
    {
    case FC_IMM: values[pc] = op.imm; break;
    case FC_LOCAL: values[pc] = locals[op.imm]; break;
    case FC_STORE: locals[op.imm] = values[op.left]; break;
    case FC_REPEAT: pc = op.imm - 1; break;
    case FC_DIV_CONST: values[pc] = values[op.left] / op.imm; break;
    case FC_PAIR_ASN: values[pc] = values[op.left] >> 16; break;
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
