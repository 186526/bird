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
  if (items[4].fi_code != FI_EA_SET)
    return type == T_LCLIST && available >= 10 && parse_last_asn(items, edit);

  edit->operand = &items[2].i_FI_CONSTANT.val;
  edit->operation = items[3].fi_code;
  edit->target = items + 4;
  switch (edit->operation)
  {
  case FI_CLIST_DELETE_SET:
    return type == T_CLIST && edit->operand->type == T_SET &&
      (!edit->operand->val.t || edit->operand->val.t->from.type != T_IP) &&
      clist_set_type(edit->operand->val.t, &(struct f_val) {});
  case FI_CLIST_ADD_PAIR:
    return type == T_CLIST && edit->operand->type == T_PAIR;
  case FI_LCLIST_ADD_LC:
    return type == T_LCLIST && edit->operand->type == T_LC;
  case FI_ECLIST_ADD_EC:
    return type == T_ECLIST && edit->operand->type == T_EC;
  case FI_PATH_PREPEND:
    return type == T_PATH && edit->operand->type == T_INT;
  default:
    return 0;
  }
}

int
fc_parse_edit(const struct f_line *line, uint32_t *pos, struct fc_edit *edit)
{
  const struct f_line_item *items = line->items + *pos;
  uint available = line->len - *pos;
  struct fc_edit result = {};
  if (available >= 2 && is_constant(items, T_INT) && items[1].fi_code == FI_EA_SET)
  {
    const struct f_dynamic_attr target = items[1].i_FI_EA_SET.da;
    if (target.type != EAF_TYPE_INT || target.f_type != T_INT) return 0;
    result.operation = FI_EA_SET;
    result.target = items + 1;
    result.operand = &items->i_FI_CONSTANT.val;
  }
  else
  {
    if (!parse_list(items, available, &result)) return 0;
    const struct f_dynamic_attr source = items[1].i_FI_EA_GET.da;
    const struct f_dynamic_attr target = result.target->i_FI_EA_SET.da;
    if (source.ea_code != target.ea_code || source.f_type != target.f_type) return 0;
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
  const adata *path = read_data(ctx, edit->path_code);
  uint last = 0;
#ifdef CONFIG_FAST_HELPERS
  last = f_path_summary(&ctx->path, path)->last;
#else
  as_path_get_last(path, &last);
#endif
  return (lcomm) { edit->asn, edit->data1, last };
}

void
fc_apply_edit(struct f_eval_ctx *ctx, const struct fc_edit *edit)
{
  if (edit->operation == FI_EA_SET)
    return fc_store_edit(ctx, edit->target, edit->operand->val.i);

  linpool *pool = fc_edit_pool(ctx);
  const adata *original = read_data(ctx, edit->target->i_FI_EA_SET.da.ea_code);
  const adata *result;
  switch (edit->operation)
  {
  case FI_CLIST_DELETE_SET:
    result = original->length ? clist_filter(pool, original, edit->operand, 0) : original;
    break;
  case FI_CLIST_ADD_PAIR:
    result = int_set_add(pool, original, edit->operand->val.i);
    break;
  case FI_LCLIST_ADD_LC:
    result = lc_set_add(pool, original, large_community(ctx, edit));
    break;
  case FI_ECLIST_ADD_EC:
    result = ec_set_add(pool, original, edit->operand->val.ec);
    break;
  case FI_PATH_PREPEND:
    result = as_path_prepend(pool, original, edit->operand->val.i);
    break;
  default:
    bug("Unknown compiled attribute edit");
  }
  fc_store_edit(ctx, edit->target, (uintptr_t) result);
}
