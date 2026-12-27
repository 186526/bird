/*
 *	BIRD -- Route Flap Damping
 *
 *	Route flap damping is a property of the import side of a channel. For every
 *	route (network and source) which has flapped, a penalty is kept. It grows with
 *	each flap and decays exponentially. A route is suppressed when its penalty
 *	exceeds the suppress threshold and released when the penalty falls to the
 *	reuse threshold.
 *
 *	A suppressed route stays in the table with REF_DAMPED set, so it is visible
 *	in the CLI, but it is never selected and never exported.
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#undef LOCAL_DEBUG

#include "nest/bird.h"
#include "nest/route.h"
#include "nest/protocol.h"
#include "nest/iface.h"
#include "nest/cli.h"
#include "nest/damping.h"
#include "conf/conf.h"
#include "lib/hash.h"
#include "lib/heap.h"
#include "lib/resource.h"
#include "lib/timer.h"
#include "lib/string.h"
#ifdef CONFIG_BABEL
#include "proto/babel/babel.h"
#define DAMP_EA_BABEL_SEQNO	EA_BABEL_SEQNO
#else
#define DAMP_EA_BABEL_SEQNO	EA_CODE(PROTOCOL_BABEL, 2)
#endif
#define DAMP_MAX_HISTORY		(1U << 19)	/* Upper bound of histories in a channel */
#define DAMP_MAX_ANNOUNCED		(7U << 21)	/* Upper bound of remembered routes */
#define DAMP_RELEASE_BATCH		256		/* Routes released by one run of the timer */
#define DAMP_EXPIRIES_PER_RELEASE	4		/* Histories removed with one released route */
#define DAMP_EXPIRY_SLACK		(5 S)		/* Histories are removed in bulk */
#define DAMP_SHOW_BATCH			64		/* Histories printed by one step */
#define DAMP_HASH_ORDER			10

#define DAMP_CODE_HEADER	2029
#define DAMP_CODE_ROW		1029
#define DAMP_CODE_CLEARED	30
#define DAMP_CODE_NOMATCH	8003
#define DAMP_CODE_ROUTE		1012

/* math.h and birdlib.h disagree about the name of log() */
#undef log
#include <math.h>
#include <stdlib.h>
#define log log_msg

/* One record of an announced route, for the detection of changes and withdraws */
struct dannounced {
  const net_addr *net;
  struct rte_src *src;
  u64 attr_hash;
  struct dannounced *hnext;
};

#define DANN_EQ(a, b) ((a).src == (b).src && net_equal((a).net, (b).net))
#define DANN_FN(a) ((u32) net_hash((a).net) ^ (u32) ptr_hash((a).src))
#define DANN_KEY(a) (*(a))
#define DANN_NEXT(n) ((n)->hnext)
#define DANN_PARAMS /2, *2, 1, 1, 6, 20

HASH_DEFINE_REHASH_FN(DANN, struct dannounced);

/* History of a route which has flapped */
struct dhistory {
  net_addr *net;			/* Copy of the network */
  struct rte_src *src;			/* Source, locked */
  double penalty;			/* Figure of merit at updated */
  btime updated;
  btime due;				/* Planned release or removal */
  u32 flaps;
  byte suppressed;			/* Suppressed now */
  byte withdrawn;			/* The last event was a withdraw */
  uint index;				/* Position in one of the two timer heaps */
  struct dhistory *hnext;		/* Hash chain */
};

#define DHIST_EQ(a, b) ((a).src == (b).src && net_equal((a).net, (b).net))
#define DHIST_FN(a) ((u32) net_hash((a).net) ^ (u32) ptr_hash((a).src) ^ 0x5bd1e995u)
#define DHIST_KEY(a) (*(a))
#define DHIST_NEXT(n) ((n)->hnext)
#define DHIST_PARAMS /2, *2, 1, 1, 6, 20

HASH_DEFINE_REHASH_FN(DHIST, struct dhistory);

typedef BUFFER_(struct dhistory *) history_heap;

/* State of damping of one channel */
struct damping {
  struct channel *c;
  struct damping_config *cf;
  pool *pool;
  struct timer *timer;

  HASH(struct dhistory) hist;
  HASH(struct dannounced) announced;

  history_heap releases;
  history_heap expiries;

  u32 suppressed_count;
  u32 history_count;
  u32 missed;
  u64 evicted, untracked;
  size_t history_keys, announced_keys, peak_bytes;
  struct tbf miss_log;
};

static inline btime
damping_now(void)
{
  return current_time();
}

static void damping_arm(struct damping *);
static void dhist_remove(struct damping *d, struct dhistory *h);
static unsigned damping_run_due(struct damping *d, btime now, unsigned release_limit, unsigned expiry_limit);

/* Parameter arithmetic */

static double
damping_ceiling(struct damping_config *cf)
{
  return cf->reuse * exp2((double) cf->max_suppress_time / (double) cf->half_life);
}

static inline double
damping_decay(struct damping_config *cf, double penalty, btime time)
{
  return penalty * exp2(-(double) MAX(time, 0) / (double) cf->half_life);
}

static btime
damping_time_to(struct damping_config *cf, double penalty, double target)
{
  if (penalty <= target)
    return 0;
  return (btime) ceil((double) cf->half_life * log2(penalty / target));
}

static btime
damping_time_to_forget(struct damping_config *cf, double penalty)
{
  return MAX(damping_time_to(cf, penalty, cf->reuse / 2.0), cf->half_life);
}

struct damping_config *
damping_config_new(void)
{
  struct damping_config *cf = cfg_allocz(sizeof(struct damping_config));
  cf->half_life = 15 * 60 S;
  cf->max_suppress_time = 60 * 60 S;
  cf->reuse = 750;
  cf->suppress = 6000;
  cf->withdraw_penalty = 1000;
  cf->readvertise_penalty = 0;
  cf->change_penalty = 500;
  return cf;
}

void
damping_config_check(struct damping_config *cf)
{
  if ((cf->half_life < 1 S) || (cf->half_life > 24 * 3600 S))
    cf_error("Damping half life must be in range 1 s - 24 h");
  if ((cf->max_suppress_time < 1 S) || (cf->max_suppress_time > 7 * 24 * 3600 S))
    cf_error("Damping max suppress time must be in range 1 s - 7 days");
  if (!cf->reuse)
    cf_error("Damping reuse threshold must be positive");
  if (cf->reuse >= cf->suppress)
    cf_error("Damping reuse threshold must be lower than suppress threshold");
  if ((double) cf->suppress > damping_ceiling(cf))
    cf_error("Damping suppress threshold %u is above maximum penalty %u, which results from reuse, max suppress time and half life",
	     cf->suppress, (uint) damping_ceiling(cf));
  if (!cf->withdraw_penalty && !cf->readvertise_penalty && !cf->change_penalty)
    cf_error("Damping without any penalty");

}

/* Queues of histories by their planned time */

#define HISTORY_EARLIER(left, right) ((left)->due < (right)->due)
#define HISTORY_SWAP(heap, left, right, tmp) \
  (HEAP_SWAP(heap, left, right, tmp), heap[left]->index = (left), heap[right]->index = (right))

static struct dhistory *
dq_first(const history_heap *queue)
{
  return queue->used > 1 ? queue->data[1] : NULL;
}

static void
dq_remove(struct damping *d, struct dhistory *history)
{
  if (!history->index)
    return;

  history_heap *queue = history->suppressed ? &d->releases : &d->expiries;
  uint count = queue->used - 1;
  HEAP_DELETE(queue->data, count, struct dhistory *, HISTORY_EARLIER, HISTORY_SWAP, history->index);
  BUFFER_POP(*queue);
  history->index = 0;
}

static void
dq_insert(struct damping *d, struct dhistory *history)
{
  history_heap *queue = history->suppressed ? &d->releases : &d->expiries;
  history->index = queue->used;
  BUFFER_PUSH(*queue) = history;
  HEAP_INSERT(queue->data, history->index, struct dhistory *, HISTORY_EARLIER, HISTORY_SWAP);
}

/* Histories */

static struct dhistory *
dhist_find(struct damping *d, struct rte_src *src, const net_addr *net)
{
  struct dhistory key = { .src = src, .net = (net_addr *) net };
  return HASH_FIND(d->hist, DHIST, key);
}

static void
dhist_enqueue(struct damping *d, struct dhistory *h)
{
  h->due = h->updated + (h->suppressed ?
			 damping_time_to(d->cf, h->penalty, d->cf->reuse) :
			 damping_time_to_forget(d->cf, h->penalty));
  dq_insert(d, h);
}

static struct dhistory *
dhist_insert(struct damping *d, struct rte_src *src, const net_addr *net, int withdrawn)
{
  if (d->history_count >= DAMP_MAX_HISTORY)
    {
      /* Suppressed routes are never dropped, the least useful history is */
      d->missed++;
      if (!dq_first(&d->expiries))
      {
        d->untracked++;
        return NULL;
      }
      d->evicted++;
      dhist_remove(d, dq_first(&d->expiries));
    }

  struct dhistory *h = mb_allocz(d->pool, sizeof(*h) + net->length);
  h->net = (net_addr *) (h + 1);
  net_copy(h->net, net);
  rt_lock_source(h->src = src);
  h->withdrawn = withdrawn;

  HASH_INSERT2(d->hist, DHIST, d->pool, h);
  d->history_count++;
  d->history_keys += net->length;
  return h;
}

static void
dhist_remove(struct damping *d, struct dhistory *h)
{
  dq_remove(d, h);
  if (h->suppressed)
    d->suppressed_count--;
  HASH_REMOVE(d->hist, DHIST, h);
  d->history_count--;
  d->history_keys -= h->net->length;
  rt_unlock_source(h->src);
  mb_free(h);
}

static void
dhist_unsuppress(struct damping *d, struct dhistory *h)
{
  dq_remove(d, h);
  h->penalty = damping_decay(d->cf, h->penalty, h->due - h->updated);
  h->updated = h->due;
  h->suppressed = 0;
  d->suppressed_count--;
  dhist_enqueue(d, h);
}

struct damping_charge {
  btime now;
  double sum;
  byte flap;
  byte suppress;
};

static void
dhist_charge(struct damping *d, struct dhistory *h, const struct damping_charge *charge)
{
  dq_remove(d, h);

  if (charge->suppress && !h->suppressed)
    d->suppressed_count++;
  h->suppressed = charge->suppress;
  h->penalty = MIN(charge->sum, damping_ceiling(d->cf));
  h->updated = charge->now;
  h->flaps += charge->flap;
  dhist_enqueue(d, h);
}

/* Make a history reflect the present moment, removing it when it is due */
static struct dhistory *
dhist_catch_up(struct damping *d, btime now, struct dhistory *h)
{
  while (h && h->due <= now)
    {
      if (!h->suppressed)
	{
	  dhist_remove(d, h);
	  return NULL;
	}
      dhist_unsuppress(d, h);
    }
  return h;
}

/* Announcements */

static struct dannounced *
dannounced_get(struct damping *d, struct rte_src *src, const net_addr *net)
{
  struct dannounced key = { .src = src, .net = net };
  return HASH_FIND(d->announced, DANN, key);
}

static void
dannounced_remove(struct damping *d, struct dannounced *a)
{
  HASH_REMOVE2(d->announced, DANN, d->pool, a);
  d->announced_keys -= a->net->length;
  rt_unlock_source(a->src);
  mb_free(a);
}

static struct dannounced *
dannounced_set(struct damping *d, struct rte_src *src, const net_addr *net, u64 attr_hash)
{
  struct dannounced *a = dannounced_get(d, src, net);
  if (a)
    {
      a->attr_hash = attr_hash;
      return a;
    }

  if (d->announced.count >= DAMP_MAX_ANNOUNCED)
    {
      /* It is not remembered; its next change is not a flap */
      d->missed++;
      d->untracked++;
      return NULL;
    }

  a = mb_allocz(d->pool, sizeof(*a) + net->length);
  net_copy((net_addr *) (a + 1), net);
  a->net = (net_addr *) (a + 1);
  rt_lock_source(a->src = src);
  a->attr_hash = attr_hash;
  HASH_INSERT2(d->announced, DANN, d->pool, a);
  d->announced_keys += net->length;
  return a;
}

/* Attributes as announced by the neighbor; our own changes are left out */

static void
damping_hash_nexthop(u64 *h, const struct nexthop *nh, int own_labels)
{
  mem_hash_mix(h, &nh->gw, sizeof(nh->gw));
  mem_hash_mix_num(h, nh->flags);
  mem_hash_mix_num(h, nh->weight);

  /* Labels of the route itself are the last ones in the stack */
  int len = own_labels ? MIN(nh->labels, nh->labels_orig) : nh->labels;
  for (int i = nh->labels - len; i < nh->labels; i++)
    mem_hash_mix_num(h, nh->label[i]);

  /* By name, for an interface may be created again */
  if (nh->iface)
    mem_hash_mix_str(h, nh->iface->name);
}

static u64
damping_attr_hash(const net_addr *n, rta *a)
{
  u64 h = 0x9e3779b97f4a7c15ULL;

  mem_hash_mix_num(&h, a->source);
  mem_hash_mix_num(&h, a->scope);
  mem_hash_mix(&h, &a->from, sizeof(a->from));

  if (a->hostentry)
    {
      /* The resolution of a recursive next hop is ours, but its labels are not */
      mem_hash_mix(&h, &a->hostentry->addr, sizeof(a->hostentry->addr));
      mem_hash_mix(&h, &a->hostentry->link, sizeof(a->hostentry->link));
      damping_hash_nexthop(&h, &a->nh, 1);
    }
  else
    {
      /* That of a flow specification is the result of its validation */
      if (!net_type_match(n, NB_FLOW4 | NB_FLOW6))
	mem_hash_mix_num(&h, a->dest);
      for (const struct nexthop *nh = &a->nh; nh; nh = nh->next)
	damping_hash_nexthop(&h, nh, 0);
    }

  for (ea_list *eal = a->eattrs; eal; eal = eal->next)
    for (int i = 0; i < eal->count; i++)
      {
	eattr *e = &eal->attrs[i];
	if (e->undef || (e->id == DAMP_EA_BABEL_SEQNO))
	  continue;

	mem_hash_mix_num(&h, e->id);
	mem_hash_mix_num(&h, e->flags);
	mem_hash_mix_num(&h, e->type);
	if (e->type & EAF_EMBEDDED)
	  mem_hash_mix_num(&h, e->u.data);
	else if (e->u.ptr)
	  {
	    mem_hash_mix_num(&h, e->u.ptr->length);
	    mem_hash_mix(&h, e->u.ptr->data, e->u.ptr->length);
	  }
      }

  return h;
}

/* Import path */

static int
damping_counts_as_withdraw(struct channel *c, rte *r)
{
  /* A lost Babel route is replaced by an unreachable one before it is withdrawn */
  return (c->proto->proto->class == PROTOCOL_BABEL) &&
    (r->attrs->source == RTS_BABEL) &&
    (r->attrs->dest == RTD_UNREACHABLE);
}


struct damping_event {
  const net_addr *network;
  struct rte_src *source;
  rte *route;
  u64 fingerprint;
  byte withdrawn;
};

static int
damping_limit_blocks(const struct channel_limit *limit, u32 count)
{
  return limit->action && limit->action != PLA_WARN &&
    ((limit->state == PLS_BLOCKED) || (count >= limit->limit));
}

/* rte_recalculate() still owns limit notifications and route accounting.
 * Only look up the old route when a limit could actually reject this update. */
static int
damping_refuses_update(struct channel *channel, rte *route, int suppressed)
{
  if (!route || (rte_is_filtered(route) && !channel->in_keep_filtered))
    return 0;

  const struct proto_stats *stats = &channel->stats;
  u32 received = stats->imp_routes + stats->filt_routes + stats->damped_routes;
  int refuse_receive = !channel->in_table && damping_limit_blocks(&channel->rx_limit, received);
  int refuse_import = !suppressed && !rte_is_filtered(route) &&
    damping_limit_blocks(&channel->in_limit, stats->imp_routes);
  if (!refuse_receive && !refuse_import)
    return 0;

  net *network = net_find(channel->table, route->net->n.addr);
  rte *old = network ? rte_find(network, route->src) : NULL;
  return (refuse_receive && !old) || (refuse_import && !rte_is_valid(old));
}

static u32
damping_penalty(const struct damping_config *cf, const struct damping_event *event,
                const struct dannounced *known, const struct dhistory *history)
{
  if (event->withdrawn)
    return known ? cf->withdraw_penalty : 0;

  if (known)
    return (known->attr_hash != event->fingerprint) ? cf->change_penalty : 0;

  return (history && history->withdrawn) ? cf->readvertise_penalty : 0;
}

static int
damping_update(struct damping *d, const struct damping_event *event)
{
  struct rte_src *src = event->source;
  const net_addr *network = event->network;
  btime now = damping_now();
  struct dhistory *history = dhist_catch_up(d, now, dhist_find(d, src, network));
  struct dannounced *known = dannounced_get(d, src, network);
  int suppressed = history && history->suppressed;
  if (event->withdrawn && !known)
    return suppressed;

  u32 penalty = damping_penalty(d->cf, event, known, history);
  double sum = penalty;
  if (history && (penalty || event->withdrawn))
    sum += damping_decay(d->cf, history->penalty, now - history->updated);

  /* Test the uncapped value, since suppress may equal the penalty ceiling.
   * An unreachable Babel replacement remains eligible if the lost route was. */
  struct damping_charge charge = {
    .now = now, .sum = sum, .flap = !!penalty,
    .suppress = suppressed || (penalty && sum > d->cf->suppress)
  };
  int marked = event->withdrawn ? suppressed : charge.suppress;
  if (damping_refuses_update(d->c, event->route, marked))
    return 0;

  if (event->withdrawn)
    dannounced_remove(d, known);
  else if (known)
    known->attr_hash = event->fingerprint;
  else
    dannounced_set(d, src, network, event->fingerprint);

  if (history)
    history->withdrawn = event->withdrawn;

  if (penalty || (event->withdrawn && d->cf->readvertise_penalty))
  {
    if (!history)
      history = dhist_insert(d, src, network, event->withdrawn);
    if (history)
      dhist_charge(d, history, &charge);
  }

  damping_arm(d);
  return history && marked;
}

/* Account an announcement of a route by the protocol, before and after the filter */
void
damping_import(struct channel *c, rte *r, u64 fingerprint)
{
  struct damping *d = c->damping;
  if (!d)
    return;

  const net_addr *net = r->net->n.addr;

  /* `damping = false` in the import filter */
  if (ea_get_int(r->attrs->eattrs, EA_DAMPING, 1) == 0)
    {
      struct dannounced *a = dannounced_get(d, r->src, net);
      if (a)
	dannounced_remove(d, a);

      struct dhistory *h = dhist_find(d, r->src, net);
      if (h)
      {
	dhist_remove(d, h);
        damping_arm(d);
      }
      return;
    }

  struct damping_event event = {
    .network = net, .source = r->src, .route = r,
    .fingerprint = fingerprint, .withdrawn = damping_counts_as_withdraw(c, r)
  };
  if (damping_update(d, &event) && !rte_is_filtered(r))
    r->flags |= REF_DAMPED;
}

u64
damping_fingerprint(rte *r)
{
  return damping_attr_hash(r->net->n.addr, r->attrs);
}

/* Account a withdraw of a route by the protocol, whether the route is in the table or not */
void
damping_withdraw(struct channel *c, const net_addr *n, struct rte_src *src)
{
  struct damping *d = c->damping;
  if (!d)
    return;

  struct damping_event event = { .network = n, .source = src, .withdrawn = 1 };
  damping_update(d, &event);
}

/* A route announced by the neighbor was refused by a limit; it is not remembered */
void
damping_refused(struct channel *c, const net_addr *n, struct rte_src *src)
{
  struct damping *d = c->damping;
  if (!d)
    return;

  struct dannounced *a = dannounced_get(d, src, n);
  if (a)
    dannounced_remove(d, a);
}

/* Timer */

static void
damping_log_missed(struct damping *d)
{
  if (!d->missed || tbf_limit(&d->miss_log))
    return;

  log(L_WARN "%s.%s: Too many routes for damping, it has forgotten some of them",
      d->c->proto->name, d->c->name);
  d->missed = 0;
}

static size_t
damping_bytes(const struct damping *d)
{
  return sizeof(*d) + sizeof(*d->cf) + sizeof(*d->timer) +
    BUFFER_SIZE(d->releases) + BUFFER_SIZE(d->expiries) +
    HASH_SIZE(d->hist) * sizeof(struct dhistory *) +
    HASH_SIZE(d->announced) * sizeof(struct dannounced *) +
    (size_t) d->history_count * sizeof(struct dhistory) + d->history_keys +
    (size_t) d->announced.count * sizeof(struct dannounced) + d->announced_keys;
}

static void
damping_arm(struct damping *d)
{
  d->peak_bytes = MAX(d->peak_bytes, damping_bytes(d));
  btime now = damping_now();
  btime release = dq_first(&d->releases) ? dq_first(&d->releases)->due : 0;
  btime expiry = dq_first(&d->expiries) ? (dq_first(&d->expiries)->due + DAMP_EXPIRY_SLACK) : 0;
  btime due = 0;

  if (release && expiry)
    due = MIN(release, expiry);
  else
    due = release ?: expiry;

  damping_log_missed(d);

  if (!due)
    {
      if (tm_active(d->timer))
	tm_stop(d->timer);
      return;
    }

  /* A timer which is due already would be run again in the same iteration */
  tm_set(d->timer, MAX(due, now + 1));
}

static void
damping_release(struct damping *d, struct dhistory *h)
{
  const net_addr *n = h->net;
  struct rte_src *src = h->src;
  struct channel *c = d->c;

  dhist_unsuppress(d, h);

  if (((c->channel_state == CS_UP) || (c->channel_state == CS_START)) && (c->damping == d))
    rte_release_damped(c, n, src);
}

static void
damping_timer(timer *t)
{
  struct damping *d = t->data;
  btime now = damping_now();

  damping_run_due(d, now, DAMP_RELEASE_BATCH, DAMP_RELEASE_BATCH * DAMP_EXPIRIES_PER_RELEASE);
  HASH_MAY_RESIZE_DOWN(d->hist, DHIST, d->pool);
  damping_arm(d);
}

static unsigned
damping_run_due(struct damping *d, btime now, unsigned release_limit, unsigned expiry_limit)
{
  unsigned released = 0;
  while (dq_first(&d->releases) && (dq_first(&d->releases)->due <= now) && (released < release_limit))
    {
      damping_release(d, dq_first(&d->releases));
      released++;
    }

  for (unsigned i = 0; (i < expiry_limit) && dq_first(&d->expiries) && (dq_first(&d->expiries)->due <= now); i++)
    dhist_remove(d, dq_first(&d->expiries));

  return released;
}

/* Configuration and lifecycle */

static void
damping_start(struct channel *c, struct damping_config *cf)
{
  pool *owner = rp_new(proto_pool, "Route damping");
  struct damping *d = mb_allocz(owner, sizeof(*d));
  d->c = c;
  d->cf = mb_alloc(owner, sizeof(*cf));
  *d->cf = *cf;
  d->pool = owner;
  d->miss_log = (struct tbf) TBF_DEFAULT_LOG_LIMITS;
  BUFFER_INIT(d->releases, owner, 4);
  BUFFER_INIT(d->expiries, owner, 4);
  BUFFER_PUSH(d->releases) = NULL;
  BUFFER_PUSH(d->expiries) = NULL;
  HASH_INIT(d->hist, d->pool, DAMP_HASH_ORDER);
  HASH_INIT(d->announced, d->pool, DAMP_HASH_ORDER);
  d->timer = tm_new_init(d->pool, damping_timer, d, 0, 0);
  d->peak_bytes = damping_bytes(d);
  c->damping = d;
}

static void
damping_forget_announced(struct damping *d)
{
  HASH_WALK_DELSAFE(d->announced, hnext, announced)
  {
    rt_unlock_source(announced->src);
    mb_free(announced);
  }
  HASH_WALK_DELSAFE_END;
  HASH_FREE(d->announced);
  HASH_INIT(d->announced, d->pool, 6);
  d->announced_keys = 0;
}

static void
damping_stop(struct damping *d, int release)
{
  struct channel *c = d->c;

  /* Release suppressed routes, then forget everything */
  while (dq_first(&d->releases))
    {
      struct dhistory *h = dq_first(&d->releases);
      const net_addr *n = h->net;
      struct rte_src *src = h->src;

      dhist_unsuppress(d, h);
      if (release && ((c->channel_state == CS_UP) || (c->channel_state == CS_START)))
	rte_release_damped(c, n, src);
    }

  while (dq_first(&d->expiries))
    dhist_remove(d, dq_first(&d->expiries));

  damping_forget_announced(d);
  HASH_FREE(d->hist);
  HASH_FREE(d->announced);

  if (tm_active(d->timer))
    tm_stop(d->timer);

  c->damping = NULL;
  rfree(d->pool);
}

static inline int
damping_config_same(struct damping_config *a, struct damping_config *b)
{
  return
    (a->half_life == b->half_life) &&
    (a->max_suppress_time == b->max_suppress_time) &&
    (a->reuse == b->reuse) &&
    (a->suppress == b->suppress) &&
    (a->withdraw_penalty == b->withdraw_penalty) &&
    (a->readvertise_penalty == b->readvertise_penalty) &&
    (a->change_penalty == b->change_penalty);
}

void
damping_configure(struct channel *c, struct damping_config *cf)
{
  struct damping *d = c->damping;

  if (!d && !cf)
    return;

  if (d && !cf)
    {
      /* Damping is switched off, suppressed routes are released at once */
      damping_stop(d, 1);
      return;
    }

  if (!d)
    {
      damping_start(c, cf);
      return;
    }

  if (damping_config_same(d->cf, cf))
    return;

  btime now = damping_now();
  /* What became due under the old parameters is done by them */
  damping_run_due(d, now, ~0U, ~0U);

  /* Penalties are kept and decay by the new half life from now on */
  struct damping_config old = *d->cf;
  *d->cf = *cf;

  for (uint i = 0; i < HASH_SIZE(d->hist); i++)
    for (struct dhistory *h = d->hist.data[i]; h; h = h->hnext)
      {
	dq_remove(d, h);
	h->penalty = MIN(damping_decay(&old, h->penalty, now - h->updated), damping_ceiling(cf));
	h->updated = now;
	dhist_enqueue(d, h);
      }

  /* Routes whose suppression is over are released by the new parameters */
  damping_run_due(d, now, ~0U, ~0U);

  damping_arm(d);
}

void
damping_free(struct channel *c)
{
  if (c->damping)
    damping_stop(c->damping, 0);
}

/* The channel is leaving the state Up; the next announcement is the first one */
void
damping_channel_down(struct channel *c)
{
  if (c->damping)
    damping_forget_announced(c->damping);
}

void
damping_refresh(struct channel *c)
{
  damping_channel_down(c);
}

void
damping_show_memory(struct cli *session)
{
  struct proto *protocol;
  struct channel *channel;
  WALK_LIST(protocol, proto_list)
    WALK_LIST(channel, protocol->channels)
    {
      const struct damping *state = channel->damping;
      if (!state)
        continue;
      cli_printf(session, -1018, "Damping %s.%s: %lu bytes, peak %lu, histories %u/%u, announced %u/%u, evicted %lu, untracked %lu",
                 protocol->name, channel->name ?: "", (u64) damping_bytes(state),
                 (u64) state->peak_bytes, state->history_count, DAMP_MAX_HISTORY,
                 state->announced.count, DAMP_MAX_ANNOUNCED, state->evicted, state->untracked);
    }
}

/* Commands */

void
damping_show_route(struct cli *c, rte *r)
{
  struct damping *d = r->sender->damping;
  if (!d)
    return;

  struct dhistory *h = dhist_find(d, r->src, r->net->n.addr);
  if (!h)
    return;

  btime now = damping_now();
  double penalty = damping_decay(d->cf, h->penalty, now - h->updated);

  if (h->suppressed)
    cli_printf(c, -DAMP_CODE_ROUTE, "\tdamping: suppressed, penalty %lu, %u flaps, reuse in %u s",
	       (u64) penalty, h->flaps, (uint) ((MAX(h->due - now, 0) + 999999) / 1000000));
  else
    cli_printf(c, -DAMP_CODE_ROUTE, "\tdamping: penalty %lu, %u flaps", (u64) penalty, h->flaps);
}

struct dselect {
  struct proto *proto;
  struct channel *channel;
  const net_addr *net;
};

static int
damping_count_channels(struct dselect *sel)
{
  struct proto *p;
  struct channel *c;
  int count = 0;

  WALK_LIST(p, proto_list)
    WALK_LIST(c, p->channels)
      if (c->damping && (c->channel_state != CS_DOWN) &&
	  (!sel->proto || (p == sel->proto)) &&
	  (!sel->channel || (c == sel->channel)))
	count++;

  return count;
}

static int
damping_has_net(struct dselect *sel, const net_addr *net)
{
  return !sel->net || net_equal(sel->net, net);
}

struct dshow_cursor {
  struct dshow_cursor *next;
  const char *protocol;
  const char *channel;
  const net_addr *network;
  uint bucket;
  uint offset;
};

static void
damping_format_channel(struct channel *c, char *buf, size_t len)
{
  if (c->name && *c->name)
    bsnprintf(buf, len, "%s.%s", c->proto->name, c->name);
  else
    bsnprintf(buf, len, "%s", c->proto->name);
}

static void
dshow_print_row(struct cli *c, struct channel *sc, struct dhistory *h)
{
  struct damping *d = sc->damping;
  btime now = damping_now();

  double penalty = damping_decay(d->cf, h->penalty, now - h->updated);
  const char *reuse = "---";
  char reuse_buf[16];

  if (h->suppressed)
    {
      bsnprintf(reuse_buf, sizeof(reuse_buf), "%u", (uint) ((MAX(h->due - now, 0) + 999999) / 1000000));
      reuse = reuse_buf;
    }

  const char *state =
    h->suppressed ? (h->withdrawn ? "suppressed, withdrawn" : "suppressed") :
    (h->withdrawn ? "history, withdrawn" : "history");

  char name[128], netbuf[NET_MAX_TEXT_LENGTH];
  damping_format_channel(sc, name, sizeof(name));
  net_format(h->net, netbuf, sizeof(netbuf));

  cli_printf(c, -DAMP_CODE_ROW, "%-20s %-10lu %-16s %8lu %6u %8s  %s",
	     netbuf, (unsigned long) h->src->private_id, name, (u64) penalty, h->flaps, reuse, state);
}

static struct channel *
dshow_find_channel(const char *proto_name, const char *channel_name)
{
  struct proto *p;
  struct channel *c;
  const char *name = channel_name ?: "";

  WALK_LIST(p, proto_list)
    if (strcmp(p->name, proto_name))
      continue;
    else
      WALK_LIST(c, p->channels)
	if ((c->channel_state != CS_DOWN) &&
	    !strcmp(c->name ?: "", name))
	  return c;

  return NULL;
}

/* Never keep references to live channels, routes, or histories across CLI writes. */
static void
dshow_next(struct cli *session)
{
  btime deadline = current_time_now() + 5 MS_;
  uint examined = 0;
  uint printed = 0;
  struct dshow_cursor *cursor;
  while ((cursor = session->rover))
  {
    struct channel *channel = dshow_find_channel(cursor->protocol, cursor->channel);
    struct damping *state = channel ? channel->damping : NULL;
    while (state && cursor->bucket < HASH_SIZE(state->hist))
    {
      struct dhistory *history = state->hist.data[cursor->bucket];
      for (uint skip = 0; history && skip < cursor->offset; skip++)
        history = history->hnext;
      for (; history; history = history->hnext)
      {
        cursor->offset++;
        if (!cursor->network || net_equal(cursor->network, history->net))
        {
          dshow_print_row(session, channel, history);
          printed++;
        }
        if (++examined >= 4096 || printed >= DAMP_SHOW_BATCH)
          return;
      }
      cursor->bucket++;
      cursor->offset = 0;
      if (++examined >= 4096 || (!(examined & 63) && current_time_now() >= deadline))
        return;
    }
    session->rover = cursor->next;
  }

  session->cont = NULL;
  cli_printf(session, 0, "");
}

void
damping_show(struct damping_select sel)
{
  struct cli *session = sel.cli;
  struct dshow_cursor *first = NULL;
  struct dshow_cursor **tail = &first;
  struct proto *protocol;
  struct channel *channel;

  WALK_LIST(protocol, proto_list)
    WALK_LIST(channel, protocol->channels)
    {
      if (!channel->damping || channel->channel_state == CS_DOWN ||
          (sel.proto && sel.proto != protocol) || (sel.channel && sel.channel != channel))
        continue;

      struct dshow_cursor *cursor = lp_allocz(session->parser_pool, sizeof(*cursor));
      cursor->protocol = lp_strdup(session->parser_pool, protocol->name);
      cursor->channel = lp_strdup(session->parser_pool, channel->name ?: "");
      cursor->network = sel.net;
      *tail = cursor;
      tail = &cursor->next;
    }

  if (!first)
  {
    cli_printf(session, DAMP_CODE_NOMATCH, "No channels with damping match");
    return;
  }

  cli_printf(session, -DAMP_CODE_HEADER, "%-20s %-10s %-16s %8s %6s %8s  %s",
             "Network", "Source", "Protocol", "Penalty", "Flaps", "Reuse", "State");
  session->rover = first;
  session->cont = dshow_next;
}

void
damping_show_info(struct cli *c, struct channel *ch)
{
  struct damping *d = ch->damping;
  if (!d)
    return;

  struct damping_config *cf = d->cf;
  cli_printf(c, -1006, "    Damping:        %u suppressed, %u with history",
	     d->suppressed_count, d->history_count);
  cli_printf(c, -1006, "      Thresholds:   suppress %u, reuse %u, maximum %lu",
	     cf->suppress, cf->reuse, (u64) MIN(damping_ceiling(cf), 9e18));
  cli_printf(c, -1006, "      Times:        half life %u s, max suppress %u s",
	     (uint) (cf->half_life / 1000000), (uint) (cf->max_suppress_time / 1000000));
  cli_printf(c, -1006, "      Penalties:    withdraw %u, readvertise %u, change %u",
	     cf->withdraw_penalty, cf->readvertise_penalty, cf->change_penalty);
}

static int
damping_clear_channel(struct dselect *sel, struct channel *sc)
{
  struct damping *d = sc->damping;
  unsigned released = 0;

  for (uint i = 0; i < HASH_SIZE(d->hist); i++)
    {
      struct dhistory *h = d->hist.data[i];
      while (h)
	{
	  struct dhistory *next = h->hnext;
	  if (!damping_has_net(sel, h->net))
	    {
	      h = next;
	      continue;
	    }

	  net_addr *n = tmp_alloc(h->net->length);
          net_copy(n, h->net);
	  struct rte_src *src = h->src;
	  int suppressed = h->suppressed;

	  dhist_remove(d, h);
	  if (suppressed)
	    {
	      released++;
	      if ((sc->channel_state == CS_UP) || (sc->channel_state == CS_START))
		rte_release_damped(sc, n, src);
	    }
	  h = next;
	}
    }

  HASH_MAY_RESIZE_DOWN(d->hist, DHIST, d->pool);
  damping_arm(d);
  return released;
}

void
damping_clear(struct damping_select sel0)
{
  struct cli *c = sel0.cli;
  struct dselect sel = { .proto = sel0.proto, .channel = sel0.channel, .net = sel0.net };

  if (cli_access_restricted())
    return;

  if (!damping_count_channels(&sel))
    {
      cli_printf(c, DAMP_CODE_NOMATCH, "No channels with damping match");
      return;
    }

  unsigned cleared = 0, released = 0;
  struct proto *p;
  struct channel *sc;

  WALK_LIST(p, proto_list)
    WALK_LIST(sc, p->channels)
      {
	struct damping *d = sc->damping;
	if (!d || (sc->channel_state == CS_DOWN) ||
	    (sel.proto && (p != sel.proto)) ||
	    (sel.channel && (sc != sel.channel)))
	  continue;

	unsigned before = d->history_count;
	released += damping_clear_channel(&sel, sc);
	cleared += before - d->history_count;
      }

  cli_printf(c, DAMP_CODE_CLEARED, "%u histories cleared, %u routes released", cleared, released);
}
