/*
 *	Filters: utility functions
 *
 *	Copyright 1998 Pavel Machek <pavel@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "lib/alloca.h"
#include "nest/bird.h"
#include "conf/conf.h"
#include "filter/filter.h"
#include "filter/data.h"

#if defined(CONFIG_FAST_HELPERS) || defined(CONFIG_FILTER_IR_OPT)
struct pair_run {
  u32 first, last, offset;
};

struct f_tree_index {
  uint base, size, ranges;
  bool dense;
  const struct pair_run *runs;
  const struct f_tree *otherwise;
  const struct f_tree *entries[];
};

#ifdef CONFIG_FILTER_IR_OPT
/* Case labels are sorted, disjoint and share their original command lines.
 * Skip the leading T_VOID label and leave holes for the usual else lookup. */
static struct f_tree_index *
index_cases(struct f_tree **nodes, uint count)
{
  const struct f_tree *otherwise = NULL;
  if (nodes[0]->from.type == T_VOID)
  {
    otherwise = *nodes++;
    count--;
  }
  if (count < 4 || count > (1u << 20))
    return NULL;
  for (uint pos = 0; pos < count; pos++)
    if (nodes[pos]->from.type != T_INT || nodes[pos]->to.type != T_INT ||
        nodes[pos]->from.val.i > nodes[pos]->to.val.i)
      return NULL;

  uint base = nodes[0]->from.val.i;
  uint width = nodes[count-1]->to.val.i - base;
  if (width >= 4 * count)
    return NULL;
  uint size = width + 1;
  struct f_tree_index *index = cfg_allocz(sizeof(*index) + size * sizeof(nodes[0]));
  *index = (struct f_tree_index) { .base = base, .size = size, .dense = true, .otherwise = otherwise };
  for (uint pos = 0; pos < count; pos++)
  {
    uint end = nodes[pos]->to.val.i - base;
    for (uint slot = nodes[pos]->from.val.i - base; slot <= end; slot++)
      index->entries[slot] = nodes[pos];
  }
  return index;
}
#endif

#ifdef CONFIG_FAST_HELPERS
static inline uint
tree_hash(const struct f_val *key)
{
  if (key->type == T_EC) return u64_hash(key->val.ec);
  if (key->type == T_LC)
  {
    lcomm lc = key->val.lc;
    return u64_hash(((u64) lc.asn << 32) | lc.ldp1) ^ u32_hash(lc.ldp2);
  }
  uint hash = u32_hash(key->val.i);
  return hash ^ (hash >> 16);
}

static struct f_tree_index *
index_pair_runs(struct f_tree **nodes, uint count)
{
  /* A wildcard in the first half of a community expands into up to
   * 65536 intervals. Store consecutive congruent intervals as one run.
   * Keep the node pointers because callers can need the exact case arm. */
  struct pair_run runs[16];
  uint used = 0;
  for (uint pos = 0; pos < count; pos++)
  {
    u32 first = nodes[pos]->from.val.i, last = nodes[pos]->to.val.i;
    if ((first >> 16) != (last >> 16)) return NULL;
    if (pos && first - nodes[pos-1]->from.val.i == 65536 &&
        last - nodes[pos-1]->to.val.i == 65536)
      runs[used-1].last = last;
    else
    {
      if (used == ARRAY_SIZE(runs)) return NULL;
      runs[used++] = (struct pair_run) { first, last, pos };
    }
  }
  if (used * 4 > count) return NULL;

  struct f_tree_index *index = cfg_allocz(sizeof(*index) + count * sizeof(*nodes));
  uint bytes = used * sizeof(*runs);
  index->runs = memcpy(cfg_alloc(bytes), runs, bytes);
  index->size = used;
  memcpy(index->entries, nodes, count * sizeof(*nodes));
  return index;
}

static const struct f_tree *
find_pair_run(const struct f_tree_index *index, u32 key)
{
  for (uint pos = 0; pos < index->size; pos++)
  {
    const struct pair_run *run = index->runs + pos;
    if (key > run->last) continue;
    u32 low = key & 0xffff;
    if (key < run->first || low < (run->first & 0xffff) || low > (run->last & 0xffff))
      return NULL;
    return index->entries[run->offset + ((key - (run->first & 0xffff0000)) >> 16)];
  }
  return NULL;
}

static struct f_tree_index *
index_tree(struct f_tree **nodes, uint count)
{
  if (count < 8 || count > (1u << 20)) return NULL;
  enum f_type type = nodes[0]->from.type;
  if (type != T_INT && type != T_PAIR && type != T_QUAD && type != T_EC && type != T_LC)
    return NULL;

  uint ranges = 0;
  for (uint pos = 0; pos < count; pos++)
  {
    const struct f_tree *node = nodes[pos];
    if (node->from.type != type || node->to.type != type) return NULL;
    ranges += !!val_compare(&node->from, &node->to);
  }
  if (type == T_PAIR && count >= 64)
  {
    struct f_tree_index *index = index_pair_runs(nodes, count);
    if (index) return index;
  }
  uint size = 1;
  while (size < 2 * (count - ranges)) size *= 2;
  uint base = type == T_INT ? nodes[0]->from.val.i : 0;
  bool dense = type == T_INT && !ranges && nodes[count-1]->to.val.i - base < 2 * count;
  if (dense) size = nodes[count-1]->to.val.i - base + 1;
  struct f_tree_index *index = cfg_allocz(sizeof(*index) + (size + ranges) * sizeof(nodes[0]));
  *index = (struct f_tree_index) { .base = base, .size = size, .ranges = ranges, .dense = dense };
  uint range = size;
  for (uint pos = 0; pos < count; pos++)
  {
    const struct f_tree *node = nodes[pos];
    if (val_compare(&node->from, &node->to))
      index->entries[range++] = node;
    else
    {
      uint slot = dense ? node->from.val.i - base : tree_hash(&node->from) & (size - 1);
      while (index->entries[slot]) slot = (slot + 1) & (size - 1);
      index->entries[slot] = node;
    }
  }
  return index;
}
#endif

static const struct f_tree *
find_indexed(const struct f_tree_index *index, const struct f_val *key)
{
  if (index->dense)
  {
    uint slot = key->val.i - index->base;
    return slot < index->size ? index->entries[slot] : NULL;
  }
#ifdef CONFIG_FAST_HELPERS
  if (index->runs) return find_pair_run(index, key->val.i);
  uint slot = tree_hash(key) & (index->size - 1);
  while (index->entries[slot])
  {
    const struct f_tree *node = index->entries[slot];
    if (!val_compare(&node->from, key)) return node;
    slot = (slot + 1) & (index->size - 1);
  }
  uint low = index->size, high = low + index->ranges;
  while (low < high)
  {
    uint mid = (low + high) / 2;
    const struct f_tree *node = index->entries[mid];
    if (val_compare(&node->from, key) > 0) high = mid;
    else if (val_compare(&node->to, key) < 0) low = mid + 1;
    else return node;
  }
#endif
  return NULL;
}
#endif

/**
 * find_tree
 * @t: tree to search in
 * @val: value to find
 *
 * Search for given value in the tree. I relies on fact that sorted tree is populated
 * by &f_val structures (that can be compared by val_compare()). In each node of tree, 
 * either single value (then t->from==t->to) or range is present.
 *
 * Both set matching and |switch() { }| construction is implemented using this function,
 * thus both are as fast as they can be.
 */
const struct f_tree *
find_tree(const struct f_tree *t, const struct f_val *val)
{
  if (!t)
    return NULL;
#if defined(CONFIG_FAST_HELPERS) || defined(CONFIG_FILTER_IR_OPT)
  if (t->index)
  {
    if (val->type == T_VOID) return t->index->otherwise;
    if (t->from.type == val->type) return find_indexed(t->index, val);
  }
#endif
  if ((val->type == T_INT) || (val->type == T_PAIR))
  {
    while (t && (t->from.type == val->type) && (t->to.type == val->type))
    {
      if (val->val.i < t->from.val.i)
        t = t->left;
      else if (val->val.i > t->to.val.i)
        t = t->right;
      else
        return t;
    }
  }
  if (!t) return NULL;
  int order = val_compare(&t->from, val);
  if ((order != 1) && (val_compare(&t->to, val) != -1))
    return t;
  return find_tree(order == -1 ? t->right : t->left, val);
}

/**
 * find_tree_linear
 * @t: tree to search in
 * @val: value to find
 *
 * Search for given value in the degenerated linear tree, which is generated by
 * parser before build_tree() is applied. The tree is not sorted and all nodes
 * are linked by left ptr.
 */
const struct f_tree *
find_tree_linear(const struct f_tree *t, const struct f_val *val)
{
  for (; t; t = t->left)
    if ((val_compare(&(t->from), val) != 1) &&
	(val_compare(&(t->to), val) != -1))
      return t;

  return NULL;
}

static struct f_tree *
build_tree_rec(struct f_tree **buf, int l, int h)
{
  struct f_tree *n;
  int pos;

  if (l >= h)
    return NULL;

  pos = (l+h)/2;
  n = buf[pos];
  n->left = build_tree_rec(buf, l, pos);
  n->right = build_tree_rec(buf, pos+1, h);
  return n;
}

static int 
tree_compare(const void *p1, const void *p2)
{
  return val_compare(&((* (struct f_tree **) p1)->from), &((* (struct f_tree **) p2)->from));
}

/**
 * build_tree
 * @from: degenerated tree (linked by @tree->left) to be transformed into form suitable for find_tree()
 *
 * Transforms degenerated tree into balanced tree.
 */
struct f_tree *
build_tree(struct f_tree *from, bool merge)
{
  struct f_tree *tmp, *root = NULL;
  struct f_tree **buf;
  int len, i;

  if (from == NULL)
    return NULL;

  len = 0;
  for (tmp = from; tmp != NULL; tmp = tmp->left)
    len++;

  if (len <= 1024)
    buf = alloca(len * sizeof(struct f_tree *));
  else
    buf = xmalloc(len * sizeof(struct f_tree *));

  /* Convert a degenerated tree into an sorted array */
  i = 0;
  for (tmp = from; tmp != NULL; tmp = tmp->left)
    buf[i++] = tmp;

  qsort(buf, len, sizeof(struct f_tree *), tree_compare);

  int wpos = 0, rpos = 1;

  /*
   * We maintain two indices: write position (wpos) for the current interval and
   * read position (rpos) for the next interval. If the current interval overlaps
   * with the next interval, we extend the current interval's end to encompass
   * the next interval, and advance the read position. If not, we advance both
   * positions and compact the output sequence, so the new current interval at
   * wpos is the previous next interval.
   */
  while (rpos < len)
  {
    if (val_compare(&buf[wpos]->to, &buf[rpos]->from) < 0)
    {
      wpos++;

      if (wpos != rpos)
	buf[wpos] = buf[rpos];

      rpos++;
    }
    else
    {
      /* When not merging intervals, overlaping intervals are not allowed */
      if (!merge)
	goto done;

      if (val_compare(&buf[wpos]->to, &buf[rpos]->to) < 0)
	buf[wpos]->to = buf[rpos]->to;

      rpos++;
    }
  }

  root = build_tree_rec(buf, 0, wpos + 1);
#ifdef CONFIG_FILTER_IR_OPT
  if (!merge)
    root->index = index_cases(buf, wpos + 1);
#endif
#ifdef CONFIG_FAST_HELPERS
  if (!root->index)
    root->index = index_tree(buf, wpos + 1);
#endif

done:
  if (len > 1024)
    xfree(buf);

  return root;
}

struct f_tree *
f_new_tree(void)
{
  struct f_tree *ret = cfg_allocz(sizeof(struct f_tree));
  return ret;
}

/**
 * same_tree
 * @t1: first tree to be compared
 * @t2: second one
 *
 * Compares two trees and returns 1 if they are same
 */
int
same_tree(const struct f_tree *t1, const struct f_tree *t2)
{
  if ((!!t1) != (!!t2))
    return 0;
  if (!t1)
    return 1;
  if (val_compare(&(t1->from), &(t2->from)))
    return 0;
  if (val_compare(&(t1->to), &(t2->to)))
    return 0;
  if (!same_tree(t1->left, t2->left))
    return 0;
  if (!same_tree(t1->right, t2->right))
    return 0;
  if (!f_same(t1->data, t2->data))
    return 0;
  return 1;
}

int
tree_node_count(const struct f_tree *t)
{
  if (t == NULL)
    return 0;

  return 1 + tree_node_count(t->left) + tree_node_count(t->right);
}

static void
tree_node_format(const struct f_tree *t, buffer *buf)
{
  if (t == NULL)
    return;

  tree_node_format(t->left, buf);

  val_format(&(t->from), buf);
  if (val_compare(&(t->from), &(t->to)) != 0)
  {
    buffer_puts(buf, "..");
    val_format(&(t->to), buf);
  }
  buffer_puts(buf, ", ");

  tree_node_format(t->right, buf);
}

void
tree_format(const struct f_tree *t, buffer *buf)
{
  buffer_puts(buf, "[");

  tree_node_format(t, buf);

  if (buf->pos == buf->end)
    return;

  /* Undo last separator */
  if (buf->pos[-1] != '[')
    buf->pos -= 2;

  buffer_puts(buf, "]");
}

void
tree_walk(const struct f_tree *t, void (*hook)(const struct f_tree *, void *), void *data)
{
  if (!t)
    return;

  tree_walk(t->left, hook, data);
  hook(t, data);
  tree_walk(t->right, hook, data);
}
