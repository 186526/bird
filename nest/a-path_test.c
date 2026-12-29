/*
 *	BIRD -- Path Operations Tests
 *
 *	(c) 2015 CZ.NIC z.s.p.o.
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#include "test/birdtest.h"
#include "test/bt-utils.h"

#include "nest/route.h"
#include "nest/attrs.h"
#include "lib/resource.h"
#include "lib/unaligned.h"
#include "filter/data.h"

#define TESTS_NUM 30
#define AS_PATH_LENGTH 1000

#if AS_PATH_LENGTH > AS_PATH_MAXLEN
#warning "AS_PATH_LENGTH should be <= AS_PATH_MAXLEN"
#endif

static int
t_as_path_match(void)
{
  int round;
  for (round = 0; round < TESTS_NUM; round++)
  {
    struct adata empty_as_path = {};
    struct adata *as_path = &empty_as_path;
    u32 first_prepended, last_prepended;
    first_prepended = last_prepended = 0;

    struct f_path_mask *mask = alloca(sizeof(struct f_path_mask) + AS_PATH_LENGTH * sizeof(struct f_path_mask_item));
    mask->len = AS_PATH_LENGTH;
    for (int i = AS_PATH_LENGTH - 1; i >= 0; i--)
    {
      u32 val = bt_random();
      as_path = as_path_prepend(tmp_linpool, as_path, val);
      bt_debug("Prepending ASN: %10u \n", val);

      if (i == 0)
	last_prepended = val;
      if (i == AS_PATH_LENGTH-1)
	first_prepended = val;

      mask->item[i].kind = PM_ASN;
      mask->item[i].asn  = val;
    }

    bt_assert_msg(as_path_match(as_path, mask), "Mask should match with AS path");

    u32 asn;

    bt_assert(as_path_get_first(as_path, &asn));
    bt_assert_msg(asn == last_prepended, "as_path_get_first() should return the last prepended ASN");

    bt_assert(as_path_get_last(as_path, &asn));
    bt_assert_msg(asn == first_prepended, "as_path_get_last() should return the first prepended ASN");

    tmp_flush();
  }

  return 1;
}

static int
t_path_mask_sets(void)
{
  const uint types[] = { AS_PATH_SEQUENCE, AS_PATH_SET, AS_PATH_CONFED_SET, AS_PATH_CONFED_SEQUENCE };
  const u32 values[] = { 1, 1, 3, 4, 5, 6, 7, 7 };
  struct adata *path = lp_alloc_adata(tmp_linpool, 40);
  byte *pos = path->data;
  for (uint index = 0; index < ARRAY_SIZE(types); index++)
  {
    *pos++ = types[index];
    *pos++ = 2;
    put_u32(pos, values[index * 2]);
    put_u32(pos + 4, values[index * 2 + 1]);
    pos += 8;
  }

  struct f_tree range = { .from = { .type = T_INT, .val.i = 7 },
                          .to = { .type = T_INT, .val.i = 8 } };
  struct f_path_mask_item parts[] = {
    { .kind = PM_LOOP }, { .kind = PM_ASN, .asn = 1 },
    { .kind = PM_ASN, .asn = 3 }, { .kind = PM_ASN, .asn = 4 },
    { .kind = PM_ASN_RANGE, .from = 5, .to = 6 },
    { .kind = PM_LOOP }, { .kind = PM_ASN_SET, .set = &range },
  };
  struct f_path_mask *mask = tmp_alloc(sizeof(*mask) + sizeof(parts));
  mask->len = ARRAY_SIZE(parts);
  memcpy(mask->item, parts, sizeof(parts));
  bt_assert(as_path_match(path, mask));
  mask->item[3].asn = 2;
  bt_assert(!as_path_match(path, mask));
  mask->item[3].kind = PM_ASTERISK;
  bt_assert(as_path_match(path, mask));
  mask->item[6].set = NULL;
  bt_assert(!as_path_match(path, mask));

  mask->len = 3;
  mask->item[0].kind = mask->item[2].kind = PM_ASTERISK;
  mask->item[1].asn = 4;
  bt_assert(as_path_match(path, mask));
  mask->item[1].asn = 2;
  bt_assert(!as_path_match(path, mask));
  mask->item[1] = (struct f_path_mask_item) { .kind = PM_ASN_SET, .set = &range };
  range.from.val.i = range.to.val.i = 6;
  bt_assert(as_path_match(path, mask));
  range.from.val.i = range.to.val.i = 2;
  bt_assert(!as_path_match(path, mask));
  path->length = 0;
  bt_assert(!as_path_match(path, mask));
  tmp_flush();
  return 1;
}

static int
t_path_mask_boundary(void)
{
  struct adata *path = lp_alloc_adata(tmp_linpool, 2 + 64 * 4);
  path->data[0] = AS_PATH_SEQUENCE;
  struct f_path_mask *mask = tmp_alloc(sizeof(*mask) + 2 * sizeof(mask->item[0]));
  mask->len = 2;
  mask->item[0].kind = PM_LOOP;
  mask->item[1] = (struct f_path_mask_item) { .kind = PM_ASN, .asn = 4200000000U };
  for (uint count = 63; count <= 64; count++)
  {
    path->data[1] = count;
    path->length = 2 + 4 * count;
    for (uint index = 0; index < count; index++)
      put_u32(path->data + 2 + index * 4, 4200000000U);
    bt_assert(as_path_match(path, mask));
    put_u32(path->data + path->length - 4, 23);
    bt_assert(!as_path_match(path, mask));
    mask->item[1].kind = PM_QUESTION;
    bt_assert(as_path_match(path, mask));
    mask->item[1].kind = PM_ASN;
  }
  tmp_flush();
  return 1;
}

static int
t_path_format(void)
{
  struct adata empty_as_path = {};
  struct adata *as_path = &empty_as_path;

  uint i;
  for (i = 4294967285; i <= 4294967294; i++)
  {
    as_path = as_path_prepend(tmp_linpool, as_path, i);
    bt_debug("Prepending ASN: %10u \n", i);
  }

#define BUFFER_SIZE 120
  byte buf[BUFFER_SIZE] = {};

  as_path_format(&empty_as_path, buf, BUFFER_SIZE);
  bt_assert_msg(strcmp(buf, "") == 0, "Buffer(%zu): '%s'", strlen(buf), buf);

  as_path_format(as_path, buf, BUFFER_SIZE);
  bt_assert_msg(strcmp(buf, "4294967294 4294967293 4294967292 4294967291 4294967290 4294967289 4294967288 4294967287 4294967286 4294967285") == 0, "Buffer(%zu): '%s'", strlen(buf), buf);

#define SMALL_BUFFER_SIZE 25
  byte buf2[SMALL_BUFFER_SIZE] = {};
  as_path_format(as_path, buf2, SMALL_BUFFER_SIZE);
  bt_assert_msg(strcmp(buf2, "4294967294 42...") == 0, "Small Buffer(%zu): '%s'", strlen(buf2), buf2);

  tmp_flush();

  return 1;
}

static int
count_asn_in_array(const u32 *array, u32 asn)
{
  int counts_of_contains = 0;
  int u;
  for (u = 0; u < AS_PATH_LENGTH; u++)
    if (array[u] == asn)
	counts_of_contains++;
  return counts_of_contains;
}

static int
t_path_include(void)
{
  struct adata empty_as_path = {};
  struct adata *as_path = &empty_as_path;

  u32 as_nums[AS_PATH_LENGTH] = {};
  int i;
  for (i = 0; i < AS_PATH_LENGTH; i++)
  {
    u32 val = bt_random();
    as_nums[i] = val;
    as_path = as_path_prepend(tmp_linpool, as_path, val);
  }

  for (i = 0; i < AS_PATH_LENGTH; i++)
  {
    int counts_of_contains = count_asn_in_array(as_nums, as_nums[i]);
    bt_assert_msg(as_path_contains(as_path, as_nums[i], counts_of_contains), "AS Path should contains %d-times number %d", counts_of_contains, as_nums[i]);

    struct f_val v = { .type = T_INT, .val.i = as_nums[i] };
    bt_assert(as_path_filter(tmp_linpool, as_path, &v, 0) != NULL);
    bt_assert(as_path_filter(tmp_linpool, as_path, &v, 1) != NULL);
  }

  for (i = 0; i < 10000; i++)
  {
    u32 test_val = bt_random();
    int counts_of_contains = count_asn_in_array(as_nums, test_val);
    int result = as_path_contains(as_path, test_val, (counts_of_contains == 0 ? 1 : counts_of_contains));

    if (counts_of_contains)
      bt_assert_msg(result, "As path should contain %d-times the number %u", counts_of_contains, test_val);
    else
      bt_assert_msg(result == 0, "As path should not contain the number %u", test_val);
  }

  tmp_flush();

  return 1;
}

#if 0
static int
t_as_path_converting(void)
{
  struct adata empty_as_path = {};
  struct adata *as_path = &empty_as_path;
#define AS_PATH_LENGTH_FOR_CONVERTING_TEST 10

  int i;
  for (i = 0; i < AS_PATH_LENGTH_FOR_CONVERTING_TEST; i++)
    as_path = as_path_prepend(tmp_linpool, as_path, i);

  bt_debug("data length: %u \n", as_path->length);

  byte buffer[100] = {};
  int used_size = as_path_convert_to_new(as_path, buffer, AS_PATH_LENGTH_FOR_CONVERTING_TEST-1);
  bt_debug("as_path_convert_to_new: len %d \n%s\n", used_size, buffer);
  for (i = 0; i < used_size; i++)
  {
    bt_debug("\\03%d", buffer[i]);
  }
  bt_debug("\n");
  bt_assert(memcmp(buffer,
		   "\032\039\030\030\030\030\030\030\030\039\030\030\030\030\030\030\030\038\030\030\030\030\030\030"
		   "\030\037\030\030\030\030\030\030\030\036\030\030\030\030",
		   38));

  bzero(buffer, sizeof(buffer));
  int new_used;
  used_size = as_path_convert_to_old(as_path, buffer, &new_used);
  bt_debug("as_path_convert_to_old: len %d, new_used: %d \n", used_size, new_used);
  for (i = 0; i < used_size; i++)
  {
    bt_debug("\\03%d", buffer[i]);
  }
  bt_debug("\n");
  bt_assert(memcmp(buffer,
		   "\032\0310\030\039\030\038\030\037\030\036\030\035\030\034\030\033\030\032\030\031\030\030",
		   22));

  return 1;
}
#endif

int
main(int argc, char *argv[])
{
  bt_init(argc, argv);

  bt_test_suite(t_as_path_match, "Testing AS path matching and some a-path utilities.");
  bt_test_suite(t_path_mask_sets, "Repeated AS sets and confederation segments");
  bt_test_suite(t_path_mask_boundary, "Path masks on both sides of the bitset limit");
  bt_test_suite(t_path_format, "Testing formating as path into byte buffer");
  bt_test_suite(t_path_include, "Testing including a AS number in AS path");
  // bt_test_suite(t_as_path_converting, "Testing as_path_convert_to_*() output constancy");

  return bt_exit_value();
}
