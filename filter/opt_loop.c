/* Typed lowering for finite AS path and community traversals. Refuse a
 * whole expression if any path would use an uninitialized local, a nested
 * iterator, or an operation requiring an interpreter exception frame. */
#include "nest/bird.h"
#include "filter/f-inst.h"
#include "filter/opt_ir.h"

struct operand {
  uint value;
  enum f_type type;
};

struct loop_builder {
  struct bird_fc_insn *code;
  uint count, top, slots, initialized;
  struct operand stack[BIRD_FC_SLOTS];
  struct operand locals[BIRD_FC_LOCALS];
  uint depth, iterations;
  int in_loop;
};

static int lower_line(struct loop_builder *, const struct f_line *, uint, uint);

static int
emit(struct loop_builder *builder, struct bird_fc_insn op)
{
  if (builder->count >= BIRD_FC_SLOTS) return 0;
  builder->code[builder->count++] = op;
  return 1;
}

static int
push(struct loop_builder *builder, uint value, enum f_type type)
{
  if (builder->top == BIRD_FC_SLOTS) return 0;
  builder->stack[builder->top++] = (struct operand) { value, type };
  return 1;
}

static int
scalar(struct loop_builder *builder, struct bird_fc_insn op, enum f_type type)
{
  return push(builder, builder->count, type) && emit(builder, op);
}

static int
store(struct loop_builder *builder, uint slot, struct operand value)
{
  if (slot >= BIRD_FC_LOCALS) return 0;
  builder->slots = MAX(builder->slots, slot + 1);
  builder->locals[slot] = value;
  builder->initialized |= 1u << slot;
  if (value.type == T_PATH || value.type == T_CLIST) return 1;
  return emit(builder, (struct bird_fc_insn) { FC_STORE, value.value, 0, slot });
}

static int
load(struct loop_builder *builder, uint slot)
{
  if (slot >= builder->slots || !(builder->initialized & (1u << slot))) return 0;
  struct operand local = builder->locals[slot];
  if (local.type == T_PATH || local.type == T_CLIST)
    return push(builder, local.value, local.type);
  return scalar(builder, (struct bird_fc_insn) { .op = FC_LOCAL, .imm = slot }, local.type);
}

static int
call(struct loop_builder *builder, const struct f_line_item *item)
{
  const struct f_line *fn = item->i_FI_CALL.sym->function;
  if (builder->depth >= 8 || (item->flags & FIF_RECURSIVE) || fn->len < 2 ||
      fn->items[fn->len - 1].fi_code != FI_RETURN || fn->return_type != T_INT ||
      builder->top <= fn->args)
    return 0;
  uint base = builder->slots, saved = builder->initialized;
  uint first = builder->top - fn->args;
  if (builder->stack[first - 1].type != T_VOID || base + fn->args + fn->vars > BIRD_FC_LOCALS)
    return 0;
  struct f_arg *arg = fn->arg_list;
  for (uint pos = 0; pos < fn->args; pos++, arg = arg->next)
  {
    struct operand value = builder->stack[first + pos];
    if (value.type != (arg->arg->class & 255) || !store(builder, base + pos, value))
      return 0;
  }
  builder->slots = base + fn->args + fn->vars;
  builder->top = first - 1;
  builder->depth++;
  if (!lower_line(builder, fn, base, fn->len - 1) || builder->top != first ||
      builder->stack[first - 1].type != fn->return_type)
    return 0;
  builder->depth--;
  builder->slots = base;
  builder->initialized = saved;
  return 1;
}

static int
iterate(struct loop_builder *builder, const struct f_line_item *item, uint base)
{
  if (builder->in_loop || builder->top < 3) return 0;
  int path = item->fi_code == FI_PATH_FOR_NEXT;
  const struct f_line *body = path ? item->i_FI_PATH_FOR_NEXT.fl2 : item->i_FI_CLIST_FOR_NEXT.fl2;
  if (!body->len || body->items->fi_code != FI_FOR_LOOP_START) return 0;
  uint slot = base + body->items->i_FI_FOR_LOOP_START.sym->offset;
  uint saved = builder->initialized, slots = builder->slots;
  builder->top -= 3;
  uint top = builder->top;
  struct operand list = builder->stack[top];
  if (list.type != (path ? T_PATH : T_CLIST) || builder->stack[top + 1].type != T_VOID)
    return 0;
  uint start = builder->count;
  uint selector = (list.value << 8) | (path ? FC_NEXT_PATH : FC_NEXT_PAIR);
  if (!start && !emit(builder, (struct bird_fc_insn) { FC_IMM })) return 0;
  start = builder->count;
  if (!emit(builder, (struct bird_fc_insn) { FC_READ, 0, 0, selector }) ||
      !emit(builder, (struct bird_fc_insn) { FC_BRANCH, start, 0, start + 2 }) ||
      !emit(builder, (struct bird_fc_insn) { FC_READ, 0, 0, FC_ITER_VALUE }) ||
      !store(builder, slot, (struct operand) { start + 2, path ? T_INT : T_PAIR }))
    return 0;
  builder->iterations++;
  builder->in_loop = 1;
  if (!lower_line(builder, body, base, body->len) || builder->top != top ||
      !emit(builder, (struct bird_fc_insn) { .op = FC_REPEAT, .imm = start }))
    return 0;
  builder->code[start + 1].right = builder->count;
  builder->in_loop = 0;
  builder->initialized = saved;
  builder->slots = slots;
  return 1;
}

static int
conditional(struct loop_builder *builder, const struct f_line_item *item, uint base)
{
  const struct f_line *yes = item->i_FI_CONDITION.fl2;
  const struct f_line *no = item->i_FI_CONDITION.fl3;
  if (!builder->top || !yes || (no && no->len)) return 0;
  struct operand test = builder->stack[--builder->top];
  uint top = builder->top, start = builder->count, saved = builder->initialized;
  if (test.type != T_BOOL ||
      !emit(builder, (struct bird_fc_insn) { FC_BRANCH, test.value, 0, start + 1 }) ||
      !lower_line(builder, yes, base, yes->len) || builder->top != top)
    return 0;
  builder->code[start].right = builder->count;
  builder->initialized = saved;
  return 1;
}

static int
arithmetic(struct loop_builder *builder, enum f_instruction_code instruction)
{
  if (builder->top < 2) return 0;
  struct operand right = builder->stack[--builder->top], left = builder->stack[--builder->top];
  if (left.type != T_INT || right.type != T_INT) return 0;
  uint op;
  switch (instruction)
  {
  case FI_ADD: op = FC_ADD; break;
  case FI_SUBTRACT: op = FC_SUB; break;
  case FI_MULTIPLY: op = FC_MUL; break;
  case FI_EQ: op = FC_EQ; break;
  case FI_NEQ: op = FC_NE; break;
  case FI_LT: op = FC_LT; break;
  case FI_LTE: op = FC_LE; break;
  case FI_DIVIDE:
    if (builder->code[right.value].op != FC_IMM || !builder->code[right.value].imm) return 0;
    return scalar(builder, (struct bird_fc_insn) { FC_DIV_CONST, left.value, 0,
                                                 builder->code[right.value].imm }, T_INT);
  default: return 0;
  }
  return scalar(builder, (struct bird_fc_insn) { op, left.value, right.value, 0 },
                op <= FC_MUL ? T_INT : T_BOOL);
}

static int
constant(struct loop_builder *builder, const struct f_val *value)
{
  if (value->type == T_VOID || (value->type == T_ROUTE && !value->val.rte))
    return push(builder, 0, value->type);
  if (value->type != T_INT && value->type != T_PAIR) return 0;
  return scalar(builder, (struct bird_fc_insn) { .op = FC_IMM, .imm = value->val.i }, value->type);
}

static int
lower_item(struct loop_builder *builder, const struct f_line_item *item, uint base)
{
  switch (item->fi_code)
  {
  case FI_CONSTANT: return constant(builder, &item->i_FI_CONSTANT.val);
  case FI_EA_GET:
  {
    struct f_dynamic_attr attr = item->i_FI_EA_GET.da;
    return builder->top && builder->stack[--builder->top].type == T_ROUTE &&
      (attr.f_type == T_PATH || attr.f_type == T_CLIST) &&
      push(builder, attr.ea_code, attr.f_type);
  }
  case FI_VAR_GET: return load(builder, base + item->i_FI_VAR_GET.sym->offset);
  case FI_VAR_SET:
  {
    const struct symbol *symbol = item->i_FI_VAR_SET.sym;
    return builder->top && (symbol->class & 255) == T_INT &&
      builder->stack[builder->top - 1].type == T_INT &&
      store(builder, base + symbol->offset, builder->stack[--builder->top]);
  }
  case FI_METHOD__T_PAIR__asn:
    return builder->top && builder->stack[builder->top - 1].type == T_PAIR &&
      scalar(builder, (struct bird_fc_insn) { FC_PAIR_ASN, builder->stack[--builder->top].value }, T_INT);
  case FI_PATH_FOR_NEXT:
  case FI_CLIST_FOR_NEXT: return iterate(builder, item, base);
  case FI_CALL: return call(builder, item);
  case FI_CONDITION: return conditional(builder, item, base);
  default: return arithmetic(builder, item->fi_code);
  }
}

static int
lower_line(struct loop_builder *builder, const struct f_line *line, uint base, uint end)
{
  if (end > BIRD_FC_SLOTS) return 0;
  for (uint pos = 0; pos < end; pos++)
  {
    const struct f_line_item *item = line->items + pos;
    if (!pos && item->fi_code == FI_FOR_LOOP_START && builder->in_loop) continue;
    if (!lower_item(builder, item, base)) return 0;
  }
  return 1;
}

static int
decision(const struct f_line *line)
{
  if (!line || line->len != 1 || line->items->fi_code != FI_DIE) return 0;
  uint result = line->items->i_FI_DIE.fret;
  return result == F_ACCEPT || result == F_REJECT ? result : 0;
}

uint32_t
fc_lower_loop(const struct f_line *line, struct bird_fc_insn *code)
{
  struct loop_builder builder = { .code = code };
  uint end = line->len;
  if (end < 2) return 0;
  int otherwise = 0;
  const struct f_line_item *last = &line->items[end - 1];
  if (last->fi_code == FI_DIE)
  {
    otherwise = last->i_FI_DIE.fret;
    last--;
    end--;
  }
  if (last->fi_code != FI_CONDITION) return 0;
  int yes = decision(last->i_FI_CONDITION.fl2);
  const struct f_line *no = last->i_FI_CONDITION.fl3;
  if (no && no->len) otherwise = decision(no);
  if (!yes || !otherwise || !lower_line(&builder, line, 0, end - 1) || !builder.iterations ||
      builder.top != 1 || builder.stack->type != T_BOOL)
    return 0;
  uint branch = builder.count;
  if (!emit(&builder, (struct bird_fc_insn) { FC_BRANCH, builder.stack->value, branch + 2, branch + 1 }) ||
      !emit(&builder, (struct bird_fc_insn) { .op = FC_RETURN, .imm = yes }) ||
      !emit(&builder, (struct bird_fc_insn) { .op = FC_RETURN, .imm = otherwise }))
    return 0;
  return builder.count;
}
