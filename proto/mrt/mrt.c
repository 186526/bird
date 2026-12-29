/*
 *	BIRD -- Multi-Threaded Routing Toolkit (MRT) Protocol
 *
 *	(c) 2017--2018 Ondrej Zajicek <santiago@crfreenet.org>
 *	(c) 2017--2018 CZ.NIC z.s.p.o.
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Multi-Threaded Routing Toolkit (MRT) protocol
 *
 * The MRT protocol is implemented in just one file: |mrt.c|. It contains of
 * several parts: Generic functions for preparing MRT messages in a buffer,
 * functions for MRT table dump (called from timer or CLI), functions for MRT
 * BGP4MP dump (called from BGP), and the usual protocol glue. For the MRT table
 * dump, the key structure is struct mrt_table_dump_state, which contains all
 * necessary data and created when the MRT dump cycle is started for the
 * duration of the MRT dump. The MBGP4MP dump is currently not bound to MRT
 * protocol instance and uses the config->mrtdump_file fd.
 *
 * The protocol is simple, just periodically scans routing table and export it
 * to a file. It does not use the regular update mechanism, but a direct access
 * in order to handle iteration through multiple routing tables. The table dump
 * needs to dump all peers first and then use indexes to address the peers, we
 * use a hash table (@peer_hash) to find peer index based on BGP protocol key
 * attributes.
 *
 * One thing worth documenting is the locking. During processing, the currently
 * processed table (@table field in the state structure) is locked and also the
 * explicitly named table is locked (@table_ptr field in the state structure) if
 * specified. Between dumps no table is locked. Also the current config is
 * locked (by config_add_obstacle()) during table dumps as some data (strings,
 * filters) are shared from the config and the running table dump may be
 * interrupted by reconfiguration.
 *
 * Supported standards:
 * - RFC 6396 - MRT format standard
 * - RFC 8050 - ADD_PATH extension
 */

#include <unistd.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>

#include "mrt.h"

#include "nest/cli.h"
/* A dump walks long runs without notifying other channels. */
#ifndef RT_FEED_PREFETCH
#define RT_FEED_PREFETCH 32
#endif
#include "nest/rt-prefetch.h"
#include "lib/aux_worker.h"
#include "filter/filter.h"
#include "proto/bgp/bgp.h"
#include "sysdep/unix/unix.h"


#ifdef PATH_MAX
#define BIRD_PATH_MAX PATH_MAX
#else
#define BIRD_PATH_MAX 4096
#endif

#define mrt_log(s, msg, args...)				\
  ({								\
    if (s->cli)							\
      cli_printf(s->cli, -8009, msg, ## args);			\
    if (s->proto)						\
      log(L_ERR "%s: " msg, s->proto->p.name, ## args);		\
  })


/*
 *	MRT buffer code
 */

static void
mrt_buffer_init(buffer *b, pool *pool, size_t n)
{
  b->start = mb_alloc(pool, n);
  b->pos = b->start;
  b->end = b->start + n;
}

static void
mrt_buffer_grow(buffer *b, size_t n)
{
  size_t used = b->pos - b->start;
  size_t size = b->end - b->start;
  size_t req = used + n;

  while (size < req)
    size = size * 3 / 2;

  b->start = mb_realloc(b->start, size);
  b->pos = b->start + used;
  b->end = b->start + size;
}

static inline void
mrt_buffer_need(buffer *b, size_t n)
{
  if (n > (size_t) (b->end - b->pos))
    mrt_buffer_grow(b, n);
}

static inline uint
mrt_buffer_pos(buffer *b)
{
  return b->pos - b->start;
}

static inline void
mrt_buffer_flush(buffer *b)
{
  b->pos = b->start;
}

#define MRT_DEFINE_TYPE(S, T)						\
  static inline void UNUSED mrt_put_##S##_(buffer *b, T x)		\
  {									\
    put_##S(b->pos, x);							\
    b->pos += sizeof(T);						\
  }									\
									\
  static inline void UNUSED mrt_put_##S(buffer *b, T x)			\
  {									\
    mrt_buffer_need(b, sizeof(T));					\
    put_##S(b->pos, x);							\
    b->pos += sizeof(T);						\
  }

MRT_DEFINE_TYPE(u8, u8)
MRT_DEFINE_TYPE(u16, u16)
MRT_DEFINE_TYPE(u32, u32)
MRT_DEFINE_TYPE(u64, u64)
MRT_DEFINE_TYPE(ip4, ip4_addr)
MRT_DEFINE_TYPE(ip6, ip6_addr)

static inline void
mrt_put_ipa(buffer *b, ip_addr x)
{
  if (ipa_is_ip4(x))
    mrt_put_ip4(b, ipa_to_ip4(x));
  else
    mrt_put_ip6(b, ipa_to_ip6(x));
}

static inline void
mrt_put_data(buffer *b, const void *src, size_t n)
{
  if (!n)
    return;

  mrt_buffer_need(b, n);
  memcpy(b->pos, src, n);
  b->pos += n;
}

static void
mrt_begin_message(buffer *b, u16 type, u16 subtype)
{
  mrt_buffer_need(b, MRT_HDR_LENGTH);

  /* Prepare header */
  mrt_put_u32_(b, current_real_time() TO_S); /* now_real */
  mrt_put_u16_(b, type);
  mrt_put_u16_(b, subtype);

  /* Message length, will be fixed later */
  mrt_put_u32_(b, 0);
}

static int
mrt_write(int fd, const byte *data, uint length, uint *written)
{
  while (*written < length)
  {
    ssize_t result = write(fd, data + *written, length - *written);
    if (result > 0)
      *written += result;
    else if (!result)
      return EIO;
    else if (errno != EINTR)
      return errno;
  }
  return 0;
}

static void
mrt_dump_message(buffer *b, int fd)
{
  uint len = mrt_buffer_pos(b);

  /* Fix message length */
  ASSERT(len >= MRT_HDR_LENGTH);
  put_u32(b->start + 8, len - MRT_HDR_LENGTH);

  if (fd < 0)
    return;

  uint written = 0;
  int error = mrt_write(fd, b->start, len, &written);
  if (error)
    log(L_ERR "Write to MRT file failed: %M", error);
}

/* Table dumps have at most one outstanding append. The worker owns a
 * duplicated fd and a byte snapshot, never a route or a pool allocation. */
#define MRT_CHUNK (64u << 10)

struct mrt_stream {
  struct mrt_table_dump_state dump;
  struct bgp_write_state encoder;
  struct mrt_append *pending;
  timer *retry;
  btime blocked_since, deadline;
  uint written, examined, step_start;
  u32 timestamp;
  int error;
  net_addr_union prefix;
  u32 next_id;
  byte resume;
};

struct mrt_append {
  struct aux_job job;
  struct mrt_stream *stream;	/* Only accessed by main loop */
  int fd, error;
  uint length, written;
  byte data[];
};

static struct mrt_stream *
mrt_stream(struct mrt_table_dump_state *dump)
{
  return SKIP_BACK(struct mrt_stream, dump, dump);
}

static void
mrt_wake(struct mrt_table_dump_state *dump)
{
  if (dump->cli)
  {
    dump->cli->suspended = 0;
    ev_schedule(dump->cli->event);
  }
  else
    ev_schedule(dump->proto->event);
}

static void
mrt_retry(timer *retry)
{
  mrt_wake(retry->data);
}

static void
mrt_write_done(struct mrt_stream *stream, int error, uint written)
{
  struct mrt_table_dump_state *dump = &stream->dump;
  if (error == EAGAIN)
  {
    btime now = current_time_now();
    if (written || !stream->blocked_since)
      stream->blocked_since = now;
    stream->written += written;
    if (now - stream->blocked_since < 10 S_)
    {
      if (!stream->retry)
        stream->retry = tm_new_init(dump->pool, mrt_retry, dump, 0, 0);
      tm_start(stream->retry, 10 MS_);
      if (dump->cli)
        dump->cli->suspended = 1;
      return;
    }
    error = ETIMEDOUT;
  }
  stream->error = error;
  stream->written = 0;
  stream->blocked_since = 0;
  mrt_buffer_flush(&dump->buf);
}

#if defined(CONFIG_AUX_WORKERS) && defined(CONFIG_MEMORY_OPTIMIZATIONS)
static void
mrt_append_work(struct aux_job *job)
{
  struct mrt_append *append = (void *) job;
  append->error = mrt_write(append->fd, append->data, append->length, &append->written);
}

static void
mrt_append_finish(struct aux_job *job)
{
  struct mrt_append *append = (void *) job;
  struct mrt_stream *stream = append->stream;
  close(append->fd);
  if (stream)
  {
    stream->pending = NULL;
    mrt_write_done(stream, append->error, append->written);
    if (!stream->retry || !tm_active(stream->retry))
      mrt_wake(&stream->dump);
  }
  free(append);
}

static int
mrt_submit(struct mrt_stream *stream, byte *data, uint length)
{
  int fd = fcntl(stream->dump.fd, F_DUPFD_CLOEXEC, 0);
  if (fd < 0)
    return 0;

  size_t bytes = sizeof(struct mrt_append) + length;
  struct mrt_append *append = xmalloc(bytes);
  *append = (struct mrt_append) {
    .job = { .work = mrt_append_work, .finish = mrt_append_finish, .bytes = bytes },
    .fd = fd, .length = length, .stream = stream, .error = ECANCELED,
  };
  memcpy(append->data, data, length);
  if (!aux_submit(&append->job))
  {
    close(fd);
    free(append);
    return 0;
  }
  stream->pending = append;
  if (stream->dump.cli)
    stream->dump.cli->suspended = 1;
  return 1;
}
#endif

static int
mrt_flush_chunk(struct mrt_stream *stream)
{
  struct mrt_table_dump_state *dump = &stream->dump;
  byte *data = dump->buf.start + stream->written;
  uint length = dump->buf.pos - data;
  if (!length)
    return 1;
#if defined(CONFIG_AUX_WORKERS) && defined(CONFIG_MEMORY_OPTIMIZATIONS)
  if (!stream->blocked_since && mrt_submit(stream, data, length))
    return 0;
#endif
  uint written = 0;
  int error = mrt_write(dump->fd, data, length, &written);
  mrt_write_done(stream, error, written);
  return !error;
}

static int
bstrsub(char *dst, size_t n, const char *src, const char *key, const char *val)
{
  const char *last, *next;
  char *pos = dst;
  size_t step, klen = strlen(key), vlen = strlen(val);

  for (last = src; next = strstr(last, key); last = next + klen)
  {
    step = next - last;
    if (n <= step + vlen)
      return 0;

    memcpy(pos, last, step);
    ADVANCE(pos, n, step);

    memcpy(pos, val, vlen);
    ADVANCE(pos, n, vlen);
  }

  step = strlen(last);
  if (n <= step)
    return 0;

  memcpy(pos, last, step);
  ADVANCE(pos, n, step);

  pos[0] = 0;
  return 1;
}

static inline rtable *
mrt_next_table_(rtable *tab, rtable *tab_ptr, const char *pattern)
{
  /* Handle explicit table, return it in the first pass */
  if (tab_ptr)
    return !tab ? tab_ptr : NULL;

  /* Walk routing_tables list, starting after tab (if non-NULL) */
  for (node *tn = tab ? tab->n.next : HEAD(routing_tables);
       NODE_VALID(tn);
       tn = tn->next)
  {
    tab = SKIP_BACK(struct rtable, n, tn);
    if (patmatch(pattern, tab->name) &&
	((tab->addr_type == NET_IP4) || (tab->addr_type == NET_IP6)))
      return tab;
  }

  return NULL;
}

static rtable *
mrt_next_table(struct mrt_table_dump_state *s)
{
  rtable *tab = NULL;
  if (s->table_ptr || s->table_expr)
    tab = mrt_next_table_(s->table, s->table_ptr, s->table_expr);
  else
  {
    struct rtable_config *ip4 = s->config->def_tables[NET_IP4];
    struct rtable_config *ip6 = s->config->def_tables[NET_IP6];
    if (!s->table && ip4)
      tab = ip4->table;
    else if (ip6 && (!s->table || s->table->addr_type == NET_IP4))
      tab = ip6->table;
  }

  if (s->table)
    rt_unlock_table(s->table);

  s->table = tab;
  s->ipv4 = tab ? (tab->addr_type == NET_IP4) : 0;

  if (s->table)
    rt_lock_table(s->table);

  return s->table;
}

static int
mrt_open_file(struct mrt_table_dump_state *s)
{
  char fmt1[BIRD_PATH_MAX];
  char name[BIRD_PATH_MAX];
  btime now = current_time();
  btime now_real = current_real_time();

  if (!bstrsub(fmt1, sizeof(fmt1), s->filename, "%N", s->table->name) ||
      !tm_format_real_time(name, sizeof(name), fmt1, now_real))
  {
    mrt_log(s, "Invalid filename '%s'", s->filename);
    return 0;
  }

  int fd = open(name, O_WRONLY | O_APPEND | O_CREAT | O_NONBLOCK | O_CLOEXEC, 0666);
  if (fd >= 0)
    s->file = rf_fdopen(s->pool, fd, "a");
  if (!s->file)
  {
    mrt_log(s, "Unable to open MRT file '%s': %m", name);
    if (fd >= 0)
      close(fd);
    return 0;
  }

  s->fd = rf_fileno(s->file);
  s->time_offset = now_real - now;

  return 1;
}

static void
mrt_close_file(struct mrt_table_dump_state *s)
{
  rfree(s->file);
  s->file = NULL;
  s->fd = -1;
}


/*
 *	MRT Table Dump: Peer Index Table
 */

#define PEER_KEY(n)		n->peer_id, n->peer_as, n->peer_ip
#define PEER_NEXT(n)		n->next
#define PEER_EQ(id1,as1,ip1,id2,as2,ip2) \
  id1 == id2 && as1 == as2 && ipa_equal(ip1, ip2)
#define PEER_FN(id,as,ip)	ipa_hash(ip)

static void
mrt_peer_table_header(struct mrt_table_dump_state *s, u32 router_id, const char *name)
{
  buffer *b = &s->buf;

  /* Collector BGP ID */
  mrt_put_u32(b, router_id);

  /* View Name */
  uint name_length = name ? strlen(name) : 0;
  name_length = MIN(name_length, 65535);
  mrt_put_u16(b, name_length);
  mrt_put_data(b, name, name_length);

  /* Peer Count, will be fixed later */
  s->peer_count = 0;
  s->peer_count_offset = mrt_buffer_pos(b);
  mrt_put_u16(b, 0);

  HASH_INIT(s->peer_hash, s->pool, 10);
}

static void
mrt_peer_table_entry(struct mrt_table_dump_state *s, u32 peer_id, u32 peer_as, ip_addr peer_ip)
{
  buffer *b = &s->buf;

  uint type = MRT_PEER_TYPE_32BIT_ASN;
  if (ipa_is_ip6(peer_ip))
    type |= MRT_PEER_TYPE_IPV6;

  /* Dump peer to buffer */
  mrt_put_u8(b, type);
  mrt_put_u32(b, peer_id);
  mrt_put_ipa(b, peer_ip);
  mrt_put_u32(b, peer_as);

  /* Add peer to hash table */
  struct mrt_peer_entry *n = lp_allocz(s->peer_lp, sizeof(struct mrt_peer_entry));
  n->peer_id = peer_id;
  n->peer_as = peer_as;
  n->peer_ip = peer_ip;
  n->index = s->peer_count++;

  HASH_INSERT(s->peer_hash, PEER, n);
}

static void
mrt_peer_table_dump(struct mrt_table_dump_state *s)
{
  mrt_begin_message(&s->buf, MRT_TABLE_DUMP_V2, MRT_PEER_INDEX_TABLE);
  mrt_peer_table_header(s, config->router_id, s->table->name);

  /* 0 is fake peer for non-BGP routes */
  mrt_peer_table_entry(s, 0, 0, IPA_NONE);

#ifdef CONFIG_BGP
  struct proto *P;
  WALK_LIST(P, proto_list)
    if ((P->proto == &proto_bgp) && (P->proto_state != PS_DOWN))
    {
      struct bgp_proto *p = (void *) P;
      mrt_peer_table_entry(s, p->remote_id, p->remote_as, p->remote_ip);
    }
#endif

  /* Fix Peer Count */
  put_u16(s->buf.start + s->peer_count_offset, s->peer_count);

  put_u32(s->buf.start + 8, mrt_buffer_pos(&s->buf) - MRT_HDR_LENGTH);
}

static void
mrt_peer_table_flush(struct mrt_table_dump_state *s)
{
  lp_flush(s->peer_lp);
  HASH_FREE(s->peer_hash);
}


/*
 *	MRT Table Dump: RIB Table
 */

static void
mrt_rib_table_header(struct mrt_table_dump_state *s, net_addr *n, u16 subtype)
{
  buffer *b = &s->buf;

  /* Reserve the largest RIB header including an IPv6 prefix. */
  mrt_buffer_need(b, MRT_HDR_LENGTH + 4 + 1 + sizeof(ip6_addr) + 2);
  mrt_put_u32_(b, mrt_stream(s)->timestamp);
  mrt_put_u16_(b, MRT_TABLE_DUMP_V2);
  mrt_put_u16_(b, subtype);
  mrt_put_u32_(b, 0);
  mrt_put_u32_(b, s->seqnum);

  /* Network Prefix */
  if (s->ipv4)
  {
    ASSERT(n->type == NET_IP4);
    uint len = net4_pxlen(n);

    mrt_put_u8_(b, len);
    put_ip4(b->pos, net4_prefix(n));
    b->pos += BYTES(len);
  }
  else
  {
    ASSERT(n->type == NET_IP6);
    uint len = net6_pxlen(n);

    mrt_put_u8_(b, len);
    put_ip6(b->pos, net6_prefix(n));
    b->pos += BYTES(len);
  }

  /* Entry Count, will be fixed later */
  s->entry_count = 0;
  s->entry_count_offset = mrt_buffer_pos(b);
  mrt_put_u16_(b, 0);
}

#ifdef CONFIG_BGP
static void
mrt_rib_table_entry_bgp_attrs(struct mrt_table_dump_state *s, rte *r)
{
  struct ea_list *eattrs = r->attrs->eattrs;
  buffer *b = &s->buf;

  if (!eattrs)
    return;

  /* Attribute list must be normalized for bgp_encode_attrs() */
  if (!rta_is_cached(r->attrs))
    ea_normalize(eattrs);

  mrt_buffer_need(b, MRT_ATTR_BUFFER_SIZE);
  byte *pos = b->pos;
  byte *limit = pos + UINT16_MAX;

  s->bws->mp_reach = !s->ipv4;
  s->bws->mp_next_hop = NULL;

  /* Encode BGP attributes */
  int len = bgp_encode_attrs(s->bws, eattrs, pos, limit);
  if (len < 0)
    goto fail;
  pos += len;

  /* Encode IPv6 next hop separately as fake MP_REACH_NLRI attribute */
  if (s->bws->mp_next_hop)
  {
    len = bgp_encode_mp_reach_mrt(s->bws, s->bws->mp_next_hop, pos, limit - pos);
    if (len < 0)
      goto fail;
    pos += len;
  }

  /* Update attribute length and advance buffer pos */
  put_u16(b->pos - 2, pos - b->pos);
  b->pos = pos;
  return;

fail:
  mrt_log(s, "Attribute list too long for %N", r->net->n.addr);
}
#endif

static void
mrt_rib_table_entry(struct mrt_table_dump_state *s, rte *r)
{
  buffer *b = &s->buf;
  uint peer = 0;

#ifdef CONFIG_BGP
  /* Find peer index */
  if (r->src->proto->proto == &proto_bgp)
  {
    struct bgp_proto *p = (void *) r->src->proto;
    struct mrt_peer_entry *n =
      HASH_FIND(s->peer_hash, PEER, p->remote_id, p->remote_as, p->remote_ip);

    peer = n ? n->index : 0;
  }
#endif

  /* Peer Index and Originated Time */
  mrt_buffer_need(b, 2 + 4 + 4 + 2);
  mrt_put_u16_(b, peer);
  mrt_put_u32_(b, (r->lastmod + s->time_offset) TO_S);

  /* Path Identifier */
  if (s->add_path)
    mrt_put_u32_(b, (u32) r->src->private_id);

  /* Route Attributes */
  mrt_put_u16_(b, 0);

#ifdef CONFIG_BGP
  mrt_rib_table_entry_bgp_attrs(s, r);
#endif

  s->entry_count++;
}

static int
mrt_yield(struct mrt_stream *stream)
{
#ifdef CONFIG_MEMORY_OPTIMIZATIONS
  if (mrt_buffer_pos(&stream->dump.buf) - stream->step_start >= MRT_CHUNK)
    return 1;
#endif
#ifdef CONFIG_CLI_SCHEDULING
  if (stream->examined >= 4096 ||
      (!(stream->examined & 31) && current_time_now() >= stream->deadline))
    return 1;
#endif
  return stream->dump.max <= 0;
}

static void
mrt_dump_path(struct mrt_table_dump_state *dump, rte *route)
{
  /* Suppressed routes remain visible to MRT; filtered routes do not. */
  if (rte_is_filtered(route))
    return;
  if (!dump->always_add_path && (!route->src->private_id != !dump->add_path))
  {
    dump->want_add_path = 1;
    return;
  }

  rte *result = route;
  if ((dump->filter == FILTER_ACCEPT) ||
      (f_run(dump->filter, &result, dump->linpool, 0) <= F_ACCEPT))
  {
    mrt_rib_table_entry(dump, result);
    dump->max--;
  }
  if (result != route)
    rte_free(result);
  if (dump->filter != FILTER_ACCEPT)
    lp_flush(dump->linpool);
}

static void
mrt_rib_table_dump(struct mrt_table_dump_state *dump, net *network, int add_path)
{
  struct mrt_stream *stream = mrt_stream(dump);
  dump->add_path = dump->bws->add_path = add_path;
  int subtype = dump->ipv4 ?
    (!add_path ? MRT_RIB_IPV4_UNICAST : MRT_RIB_IPV4_UNICAST_ADDPATH) :
    (!add_path ? MRT_RIB_IPV6_UNICAST : MRT_RIB_IPV6_UNICAST_ADDPATH);

  uint start = mrt_buffer_pos(&dump->buf);
  mrt_rib_table_header(dump, network->n.addr, subtype);
  rte *route = network->routes;
  if (stream->resume)
  {
    while (route && route->id != stream->next_id)
      route = route->next;
    stream->resume = 0;
  }

  for (; route; route = route->next)
  {
    stream->examined++;
    mrt_dump_path(dump, route);
    if (route->next && mrt_yield(stream))
    {
      net_copy(&stream->prefix.n, network->n.addr);
      stream->next_id = route->next->id;
      stream->resume = 1;
      break;
    }
  }

  if (!dump->entry_count)
  {
    dump->buf.pos = dump->buf.start + start;
    return;
  }
  put_u16(dump->buf.start + dump->entry_count_offset, dump->entry_count);
  put_u32(dump->buf.start + start + 8, mrt_buffer_pos(&dump->buf) - start - MRT_HDR_LENGTH);
  dump->seqnum++;
}

/*
 *	MRT Table Dump: main logic
 */

static struct mrt_table_dump_state *
mrt_table_dump_init(pool *pp)
{
  pool *pool = rp_new(pp, "MRT Table Dump");
  struct mrt_stream *stream = mb_allocz(pool, sizeof(*stream));
  struct mrt_table_dump_state *s = &stream->dump;

  s->bws = &stream->encoder;
  s->pool = pool;
  s->linpool = lp_new(pool);
  s->peer_lp = lp_new(pool);
  mrt_buffer_init(&s->buf, pool, 2 * MRT_ATTR_BUFFER_SIZE);

  /* We lock the current config as we may reference it indirectly by filter */
  s->config = config;
  config_add_obstacle(s->config);

  s->fd = -1;

  return s;
}

static void
mrt_table_dump_free(struct mrt_table_dump_state *s)
{
  if (mrt_stream(s)->pending)
    mrt_stream(s)->pending->stream = NULL;

  if (s->table_open)
    FIB_ITERATE_UNLINK(&s->fit, &s->table->fib);

  if (s->table)
    rt_unlock_table(s->table);

  if (s->table_ptr)
    rt_unlock_table(s->table_ptr);

  config_del_obstacle(s->config);

  rfree(s->pool);
}


static void
mrt_scan(struct mrt_stream *stream)
{
  struct mrt_table_dump_state *dump = &stream->dump;
  struct fib *fib = &dump->table->fib;
  uint warm = 0;
  FIB_ITERATE_START(fib, &dump->fit, net, network)
  {
    if (mrt_yield(stream))
    {
      FIB_ITERATE_PUT(&dump->fit);
      return;
    }

    if (!warm && fib->entries >= 4096)
      warm = rt_feed_prefetch(fib, network, hpos_);
    if (warm) warm--;

    /* fit_get() can advance past a deleted network between steps. */
    if (!stream->resume || !net_equal(&stream->prefix.n, network->n.addr))
    {
      stream->resume = 0;
      dump->add_path = dump->want_add_path = dump->always_add_path;
    }
    if (!network->routes)
      stream->examined++;
    if (!dump->add_path)
      mrt_rib_table_dump(dump, network, 0);
    if (!stream->resume && dump->want_add_path)
      mrt_rib_table_dump(dump, network, 1);
    if (stream->resume)
    {
      FIB_ITERATE_PUT(&dump->fit);
      return;
    }
  }
  FIB_ITERATE_END;
  dump->table_open = 0;
  stream->resume = 0;
}

static int
mrt_table_dump_step(struct mrt_table_dump_state *s)
{
  struct mrt_stream *stream = mrt_stream(s);
  stream->encoder = (struct bgp_write_state) { .as4_session = 1, .ignore_non_bgp_attrs = 1 };
#ifdef CONFIG_CLI_SCHEDULING
  stream->deadline = current_time_now() + 5 MS_;
  s->max = 256;
#else
  s->max = 2048;
#endif
  stream->examined = 0;
  if (stream->error)
  {
    mrt_log(s, "Write to MRT file '%s' failed: %M", s->filename, stream->error);
    return 1;
  }

  /* Retry a partial nonblocking write before advancing the table cursor. */
  if (stream->blocked_since && !mrt_flush_chunk(stream))
    return 0;
  if (s->file && !s->table_open)
  {
    mrt_close_file(s);
    mrt_peer_table_flush(s);
  }
  if (!s->table_open)
  {
    do
      if (!mrt_next_table(s))
        return 1;
    while (!mrt_open_file(s));

    mrt_peer_table_dump(s);
    FIB_ITERATE_INIT(&s->fit, &s->table->fib);
    s->table_open = 1;
  }

  /* current_real_time() is fixed for this event loop iteration. */
  stream->timestamp = current_real_time() TO_S;
  mrt_scan(stream);
#if defined(CONFIG_AUX_WORKERS) && defined(CONFIG_MEMORY_OPTIMIZATIONS)
  /* Coalesce small scans without moving the per-step record boundary. */
  if (s->table_open && (mrt_buffer_pos(&s->buf) < MRT_CHUNK))
  {
    stream->step_start = mrt_buffer_pos(&s->buf);
    return 0;
  }
  stream->step_start = 0;
#endif
  mrt_flush_chunk(stream);
  return 0;
}

static void
mrt_timer(timer *t)
{
  struct mrt_proto *p = t->data;
  struct mrt_config *cf = (void *) (p->p.cf);

  if (p->table_dump)
  {
    log(L_WARN "%s: Earlier RIB table dump still not finished, skipping next one", p->p.name);
    return;
  }

  TRACE(D_EVENTS, "RIB table dump started");

  struct mrt_table_dump_state *s = mrt_table_dump_init(p->p.pool);

  s->proto = p;
  s->table_expr = cf->table_expr;
  s->table_ptr = cf->table_cf ? cf->table_cf->table : NULL;
  s->filter = cf->filter;
  s->filename = cf->filename;
  s->always_add_path = cf->always_add_path;

  if (s->table_ptr)
    rt_lock_table(s->table_ptr);

  p->table_dump = s;
  ev_schedule(p->event);
}

static void
mrt_event(void *P)
{
  struct mrt_proto *p = P;

  if (!p->table_dump)
    return;

  if (!mrt_table_dump_step(p->table_dump))
  {
    struct mrt_stream *stream = mrt_stream(p->table_dump);
    if (!stream->pending && (!stream->retry || !tm_active(stream->retry)))
      ev_schedule_work(p->event);
    return;
  }

  mrt_table_dump_free(p->table_dump);
  p->table_dump = NULL;

  TRACE(D_EVENTS, "RIB table dump done");

  if (p->p.proto_state == PS_STOP)
    proto_notify_state(&p->p, PS_DOWN);
}


/*
 *	MRT Table Dump: CLI command
 */

static void
mrt_dump_cont(struct cli *c)
{
  if (!mrt_table_dump_step(c->rover))
    return;

  cli_printf(c, 0, "");
  mrt_table_dump_free(c->rover);
  c->cont = c->cleanup = c->rover = NULL;
}

static void
mrt_dump_cleanup(struct cli *c)
{
  mrt_table_dump_free(c->rover);
  c->rover = NULL;
}

void
mrt_dump_cmd(struct mrt_dump_data *d)
{
  if (cli_access_restricted())
    return;

  if (!d->table_expr && !d->table_ptr)
    cf_error("Table not specified");

  if (!d->filename)
    cf_error("File not specified");

  struct mrt_table_dump_state *s = mrt_table_dump_init(this_cli->pool);

  s->cli = this_cli;
  s->table_expr = d->table_expr;
  s->table_ptr = d->table_ptr;
  s->filter = d->filter;
  s->filename = d->filename;

  if (s->table_ptr)
    rt_lock_table(s->table_ptr);

  this_cli->cont = mrt_dump_cont;
  this_cli->cleanup = mrt_dump_cleanup;
  this_cli->rover = s;
}


/*
 *	MRT BGP4MP dump
 */

static buffer *
mrt_bgp_buffer(void)
{
  /* Static buffer for BGP4MP dump, TODO: change to use MRT protocol */
  static buffer b;

  if (!b.start)
    mrt_buffer_init(&b, &root_pool, 1024);

  return &b;
}

static void
mrt_bgp_header(buffer *b, struct mrt_bgp_data *d)
{
  if (d->as4)
  {
    mrt_put_u32(b, d->peer_as);
    mrt_put_u32(b, d->local_as);
  }
  else
  {
    mrt_put_u16(b, (d->peer_as <= 0xFFFF) ? d->peer_as : AS_TRANS);
    mrt_put_u16(b, (d->local_as <= 0xFFFF) ? d->local_as : AS_TRANS);
  }

  mrt_put_u16(b, (d->index <= 0xFFFF) ? d->index : 0);
  mrt_put_u16(b, d->af);

  if (d->af == BGP_AFI_IPV4)
  {
    mrt_put_ip4(b, ipa_to_ip4(d->peer_ip));
    mrt_put_ip4(b, ipa_to_ip4(d->local_ip));
  }
  else
  {
    mrt_put_ip6(b, ipa_to_ip6(d->peer_ip));
    mrt_put_ip6(b, ipa_to_ip6(d->local_ip));
  }
}

void
mrt_dump_bgp_message(struct mrt_bgp_data *d)
{
  const u16 subtypes[] = {
    MRT_BGP4MP_MESSAGE,			MRT_BGP4MP_MESSAGE_AS4,
    MRT_BGP4MP_MESSAGE_LOCAL,		MRT_BGP4MP_MESSAGE_AS4_LOCAL,
    MRT_BGP4MP_MESSAGE_ADDPATH,		MRT_BGP4MP_MESSAGE_AS4_ADDPATH,
    MRT_BGP4MP_MESSAGE_LOCAL_ADDPATH,	MRT_BGP4MP_MESSAGE_AS4_LOCAL_ADDPATH,
  };

  buffer *b = mrt_bgp_buffer();
  mrt_buffer_flush(b);
  mrt_begin_message(b, MRT_BGP4MP, subtypes[d->as4 + 4*d->add_path]);
  mrt_bgp_header(b, d);
  mrt_put_data(b, d->message, d->msg_len);
  mrt_dump_message(b, config->mrtdump_file);
}

void
mrt_dump_bgp_state_change(struct mrt_bgp_data *d)
{
  /* Convert state from our BS_* values to values used in MRTDump */
  const u16 states[BS_MAX] = {1, 2, 3, 4, 5, 6, 1};

  if (states[d->old_state] == states[d->new_state])
    return;

  /* Always use AS4 mode for STATE_CHANGE */
  d->as4 = 1;

  buffer *b = mrt_bgp_buffer();
  mrt_buffer_flush(b);
  mrt_begin_message(b, MRT_BGP4MP, MRT_BGP4MP_STATE_CHANGE_AS4);
  mrt_bgp_header(b, d);
  mrt_put_u16(b, states[d->old_state]);
  mrt_put_u16(b, states[d->new_state]);
  mrt_dump_message(b, config->mrtdump_file);
}


/*
 *	MRT protocol glue
 */

void
mrt_check_config(struct proto_config *CF)
{
  struct mrt_config *cf = (void *) CF;

  if (!cf->filename)
    cf_error("File not specified");

  if (!cf->period)
    cf_error("Period not specified");
}

static struct proto *
mrt_init(struct proto_config *CF)
{
  struct proto *P = proto_new(CF);

  return P;
}

static int
mrt_start(struct proto *P)
{
  struct mrt_proto *p = (void *) P;
  struct mrt_config *cf = (void *) (P->cf);

  p->timer = tm_new_init(P->pool, mrt_timer, p, cf->period S, 0);
  p->event = ev_new_init(P->pool, mrt_event, p);

  tm_start(p->timer, cf->period S);

  return PS_UP;
}

static int
mrt_shutdown(struct proto *P)
{
  struct mrt_proto *p = (void *) P;

  return p->table_dump ? PS_STOP : PS_DOWN;
}

static int
mrt_reconfigure(struct proto *P, struct proto_config *CF)
{
  struct mrt_proto *p = (void *) P;
  struct mrt_config *old = (void *) (P->cf);
  struct mrt_config *new = (void *) CF;

  if (new->period != old->period)
  {
    TRACE(D_EVENTS, "Changing period from %u to %u s", old->period, new->period);

    btime now = current_time();
    btime new_time = p->timer->expires - (old->period S) + (new->period S);
    p->timer->recurrent = new->period S;
    tm_set(p->timer, MAX(now, new_time));
  }

  return 1;
}

static void
mrt_copy_config(struct proto_config *dest UNUSED, struct proto_config *src UNUSED)
{
  /* Do nothing */
}


struct protocol proto_mrt = {
  .name =		"MRT",
  .template =		"mrt%d",
  .class =		PROTOCOL_MRT,
  .proto_size =		sizeof(struct mrt_proto),
  .config_size =	sizeof(struct mrt_config),
  .init =		mrt_init,
  .start =		mrt_start,
  .shutdown =		mrt_shutdown,
  .reconfigure =	mrt_reconfigure,
  .copy_config =	mrt_copy_config,
};

void
mrt_build(void)
{
  proto_build(&proto_mrt);
}
