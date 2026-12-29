/* Lower complete attribute edits. Every accepted sequence ends at FI_EA_SET
 * with an empty value stack, so a later interpreter resume cannot replay it. */
#include "nest/bird.h"
#include "nest/route.h"
#include "filter/f-inst.h"
#include "filter/eval_ctx.h"
#include "filter/opt_ir.h"

static int
is_constant(const struct f_line_item *item, enum f_type type)
{
  return item->fi_code == FI_CONSTANT && item->i_FI_CONSTANT.val.type == type;
}

static int
reads_current(const struct f_line_item *items)
{
  return is_constant(items, T_ROUTE) && !items->i_FI_CONSTANT.val.val.rte &&
    items[1].fi_code == FI_EA_GET;
}

static int
parse_last_asn(const struct f_line_item *items, struct fc_edit *edit)
{
  if (!is_constant(items + 2, T_INT) || !is_constant(items + 3, T_INT) ||
      !reads_current(items + 4) || items[5].i_FI_EA_GET.da.f_type != T_PATH ||
      items[6].fi_code != FI_METHOD__T_PATH__last || items[7].fi_code != FI_LC_CONSTRUCT ||
      items[8].fi_code != FI_LCLIST_ADD_LC || items[9].fi_code != FI_EA_SET)
    return 0;

  edit->operation = FI_LCLIST_ADD_LC;
  edit->target = items + 9;
  edit->asn = items[2].i_FI_CONSTANT.val.val.i;
  edit->data1 = items[3].i_FI_CONSTANT.val.val.i;
  edit->path_code = items[5].i_FI_EA_GET.da.ea_code;
  return 1;
}

static int
parse_list(const struct f_line_item *items, uint available, struct fc_edit *edit)
{
  if (available < 5 || !reads_current(items) || items[2].fi_code != FI_CONSTANT)
    return 0;
  enum f_type type = items[1].i_FI_EA_GET.da.f_type;
  if (type == T_PATH && available >= 7 && reads_current(items + 2) &&
      items[3].i_FI_EA_GET.da.f_type == T_PATH &&
      items[3].i_FI_EA_GET.da.ea_code == items[1].i_FI_EA_GET.da.ea_code &&
      items[4].fi_code == FI_METHOD__T_PATH__first &&
      items[5].fi_code == FI_PATH_PREPEND && items[6].fi_code == FI_EA_SET)
  {
    /* No literal operand. Both reads refer to the same current path. */
    edit->operation = FI_PATH_PREPEND;
    edit->target = items + 6;
    return 1;
  }
  if (items[4].fi_code != FI_EA_SET)
    return type == T_LCLIST && available >= 10 && parse_last_asn(items, edit);

  edit->operand = &items[2].i_FI_CONSTANT.val;
  edit->operation = items[3].fi_code;
  edit->target = items + 4;
  switch (edit->operation)
  {
  case FI_ECLIST_DELETE_SET:
  case FI_ECLIST_FILTER_SET:
    return type == T_ECLIST && edit->operand->type == T_SET && eclist_set_type(edit->operand->val.t);
  case FI_LCLIST_DELETE_SET:
  case FI_LCLIST_FILTER_SET:
    return type == T_LCLIST && edit->operand->type == T_SET && lclist_set_type(edit->operand->val.t);
  case FI_CLIST_FILTER_SET:
  case FI_CLIST_DELETE_SET:
    return type == T_CLIST && edit->operand->type == T_SET &&
      (!edit->operand->val.t || edit->operand->val.t->from.type != T_IP) &&
      clist_set_type(edit->operand->val.t, &(struct f_val) {});
  case FI_CLIST_DELETE_PAIR:
  case FI_CLIST_ADD_PAIR:
    return type == T_CLIST && edit->operand->type == T_PAIR;
  case FI_LCLIST_DELETE_LC:
  case FI_LCLIST_ADD_LC:
    return type == T_LCLIST && edit->operand->type == T_LC;
  case FI_ECLIST_DELETE_EC:
  case FI_ECLIST_ADD_EC:
    return type == T_ECLIST && edit->operand->type == T_EC;
  case FI_PATH_PREPEND:
    return type == T_PATH && edit->operand->type == T_INT;
  default:
    return 0;
  }
}

/* Recognize first, first +/- delta and base + (first +/- delta).
 * BIRD integers use unsigned arithmetic, including for an absent path. */
static int
parse_path_offset(const struct f_line_item *items, uint available, struct fc_edit *edit)
{
  uint base = is_constant(items, T_INT);
  if (available < base + 4 || !reads_current(items + base) ||
      items[base+1].i_FI_EA_GET.da.f_type != T_PATH ||
      items[base+2].fi_code != FI_METHOD__T_PATH__first)
    return 0;

  uint pos = base + 3;
  u32 offset = 0;
  if (available - pos >= 3 && is_constant(items + pos, T_INT))
  {
    offset = items[pos++].i_FI_CONSTANT.val.val.i;
    if (items[pos].fi_code == FI_SUBTRACT) offset = 0u - offset;
    else if (items[pos].fi_code != FI_ADD) return 0;
    pos++;
  }
  if (base)
  {
    if (available - pos < 2 || items[pos++].fi_code != FI_ADD) return 0;
    offset += items->i_FI_CONSTANT.val.val.i;
  }
  if (items[pos].fi_code != FI_EA_SET) return 0;
  edit->target = items + pos;
  edit->operation = FI_EA_SET;
  edit->offset = offset;
  edit->path_code = items[base+1].i_FI_EA_GET.da.ea_code;
  return 1;
}

int
fc_parse_edit(const struct f_line *line, uint32_t *pos, struct fc_edit *edit)
{
  const struct f_line_item *items = line->items + *pos;
  uint available = line->len - *pos;
  struct fc_edit result = {};
  if (available >= 2 && is_constant(items, T_INT) && items[1].fi_code == FI_EA_SET)
  {
    result.operation = FI_EA_SET;
    result.target = items + 1;
    result.operand = &items->i_FI_CONSTANT.val;
  }
  else if (!parse_path_offset(items, available, &result))
  {
    if (!parse_list(items, available, &result)) return 0;
    const struct f_dynamic_attr source = items[1].i_FI_EA_GET.da;
    const struct f_dynamic_attr target = result.target->i_FI_EA_SET.da;
    if (source.ea_code != target.ea_code || source.f_type != target.f_type) return 0;
  }

  if (result.operation == FI_EA_SET)
  {
    const struct f_dynamic_attr target = result.target->i_FI_EA_SET.da;
    if (target.type != EAF_TYPE_INT || target.f_type != T_INT) return 0;
  }

  *edit = result;
  *pos = result.target - line->items;
  return 1;
}

static const adata *
read_data(struct f_eval_ctx *ctx, uint code)
{
  const eattr *attr = ea_find(ctx->edited ?: ctx->route->attrs->eattrs, code);
  return attr ? attr->u.ptr : &null_adata;
}

static lcomm
large_community(struct f_eval_ctx *ctx, const struct fc_edit *edit)
{
  if (edit->operand) return edit->operand->val.lc;
  if (edit->case_selector)
    return (lcomm) { edit->asn, fc_read(ctx, edit->case_selector), edit->data2 };
  const adata *path = read_data(ctx, edit->path_code);
  uint last = 0;
#ifdef CONFIG_FAST_HELPERS
  last = f_path_summary(&ctx->path, path)->last;
#else
  as_path_get_last(path, &last);
#endif
  return (lcomm) { edit->asn, edit->data1, last };
}

#ifdef CONFIG_FAST_HELPERS
/* Only the current version can be mutable. A different attribute may still
 * reference the previous allocation through the pending EA list. */
static adata *
scratch_list(struct f_eval_ctx *ctx, const adata *original, uint extra)
{
  uint required = original->length + extra;
  if (original == ctx->scratch.data && required <= ctx->scratch.capacity)
    return ctx->scratch.data;

  uint capacity = required + MAX(16u, required / 2);
  adata *list = lp_alloc_adata(fc_edit_pool(ctx), capacity);
  list->length = original->length;
  memcpy(list->data, original->data, original->length);
  ctx->scratch.data = list;
  ctx->scratch.capacity = capacity;
  return list;
}

static const adata *
append_community(struct f_eval_ctx *ctx, const adata *original, const struct fc_edit *edit)
{
  uint words[3], bytes;
  if (edit->operation == FI_CLIST_ADD_PAIR)
  {
    words[0] = edit->operand->val.i;
    if (int_set_contains(original, words[0])) return original;
    bytes = sizeof(u32);
  }
  else if (edit->operation == FI_ECLIST_ADD_EC)
  {
    u64 value = edit->operand->val.ec;
    if (ec_set_contains(original, value)) return original;
    ec_put(words, 0, value);
    bytes = ECOMM_LENGTH;
  }
  else
  {
    lcomm value = large_community(ctx, edit);
    if (lc_set_contains(original, value)) return original;
    lc_put(words, value);
    bytes = LCOMM_LENGTH;
  }
  adata *list = scratch_list(ctx, original, bytes);
  memcpy(list->data + list->length, words, bytes);
  list->length += bytes;
  return list;
}

static const adata *
compact_communities(struct f_eval_ctx *ctx, const adata *original, const struct fc_edit *edit)
{
  const struct f_val *operand = edit->operand;
  int keep = edit->operation == FI_CLIST_FILTER_SET || edit->operation == FI_LCLIST_FILTER_SET ||
    edit->operation == FI_ECLIST_FILTER_SET;
  enum f_type type = edit->target->i_FI_EA_SET.da.f_type;
  struct f_val value = { .type = type == T_CLIST ? T_PAIR : type == T_LCLIST ? T_LC : T_EC };
  if (type == T_CLIST && operand->type == T_SET)
    clist_set_type(operand->val.t, &value);

  const u32 *words = int_set_get_data(original);
  uint width = type == T_CLIST ? 1 : type == T_LCLIST ? 3 : 2;
  uint length = int_set_get_size(original), written = 0;
  adata *list = NULL;
  for (uint pos = 0; pos < length; pos += width)
  {
    if (type == T_CLIST) value.val.i = words[pos];
    if (type == T_ECLIST) value.val.ec = ec_get(words, pos);
    if (type == T_LCLIST) value.val.lc = lc_get(words, pos);
    int match = operand->type == T_SET ? !!find_tree(operand->val.t, &value) : val_same(&value, operand);
    if (match != keep)
    {
      if (!list) list = scratch_list(ctx, original, 0);
      continue;
    }
    if (list)
      memcpy(int_set_get_data(list) + written, words + pos, width * sizeof(u32));
    written += width;
  }
  if (!list) return original;
  list->length = written * sizeof(u32);
  return list;
}
#else
static const adata *
edit_community(struct f_eval_ctx *ctx, const adata *original, const struct fc_edit *edit)
{
  linpool *pool = fc_edit_pool(ctx);
  const struct f_val *operand = edit->operand;
  switch (edit->operation)
  {
  case FI_CLIST_FILTER_SET:
  case FI_CLIST_DELETE_SET:
    return original->length ? clist_filter(pool, original, operand, edit->operation == FI_CLIST_FILTER_SET) : original;
  case FI_ECLIST_FILTER_SET:
  case FI_ECLIST_DELETE_SET:
    return original->length ? eclist_filter(pool, original, operand, edit->operation == FI_ECLIST_FILTER_SET) : original;
  case FI_LCLIST_FILTER_SET:
  case FI_LCLIST_DELETE_SET:
    return original->length ? lclist_filter(pool, original, operand, edit->operation == FI_LCLIST_FILTER_SET) : original;
  case FI_CLIST_DELETE_PAIR:
    return int_set_del(pool, original, operand->val.i);
  case FI_LCLIST_DELETE_LC:
    return lc_set_del(pool, original, operand->val.lc);
  case FI_ECLIST_DELETE_EC:
    return ec_set_del(pool, original, operand->val.ec);
  case FI_CLIST_ADD_PAIR:
    return int_set_add(pool, original, operand->val.i);
  case FI_LCLIST_ADD_LC:
    return lc_set_add(pool, original, large_community(ctx, edit));
  case FI_ECLIST_ADD_EC:
    return ec_set_add(pool, original, operand->val.ec);
  default:
    bug("Unknown compiled attribute edit");
  }
}
#endif

void
fc_apply_edit(struct f_eval_ctx *ctx, const struct fc_edit *edit)
{
  if (edit->operation == FI_EA_SET)
  {
    if (edit->operand)
      return fc_store_edit(ctx, edit->target, edit->operand->val.i);

    uint first = 0;
    as_path_get_first(read_data(ctx, edit->path_code), &first);
    return fc_store_edit(ctx, edit->target, first + edit->offset);
  }

  const adata *original = read_data(ctx, edit->target->i_FI_EA_SET.da.ea_code);
  const adata *result;
  if (edit->operation == FI_PATH_PREPEND)
  {
    u32 asn = 0;
    if (edit->operand)
      asn = edit->operand->val.i;
    else
      as_path_get_first(original, &asn);
    result = as_path_prepend(fc_edit_pool(ctx), original, asn);
  }
#ifdef CONFIG_FAST_HELPERS
  else if (edit->operation == FI_CLIST_ADD_PAIR || edit->operation == FI_ECLIST_ADD_EC ||
           edit->operation == FI_LCLIST_ADD_LC)
    result = append_community(ctx, original, edit);
  else
    result = compact_communities(ctx, original, edit);

  /* A private list already has a fresh pending EA pointing to it. */
  if (result == original && original == ctx->scratch.data) return;
#else
  else
    result = edit_community(ctx, original, edit);
#endif
  fc_store_edit(ctx, edit->target, (uintptr_t) result);
}
