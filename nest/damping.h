/*
 *	BIRD -- Route Flap Damping
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#ifndef _BIRD_DAMPING_H_
#define _BIRD_DAMPING_H_

#include "nest/bird.h"
#include "nest/route.h"

struct cli;
struct channel;
struct channel_config;
struct proto;
struct linpool;

/* Parameters of damping of one channel, from `import damping { ... }` */
struct damping_config {
  btime half_life;
  btime max_suppress_time;
  u32 reuse;
  u32 suppress;
  u32 withdraw_penalty;
  u32 readvertise_penalty;
  u32 change_penalty;
};

/* RFC 7196 section 6 default with the common values of vendors */
struct damping_config *damping_config_new(void);
void damping_config_check(struct damping_config *cf);

/* State of damping of one channel, owned by the channel */
struct damping;

void damping_configure(struct channel *, struct damping_config *);
void damping_channel_down(struct channel *);
void damping_refresh(struct channel *);
void damping_free(struct channel *);

u64 damping_fingerprint(rte *);
void damping_import(struct channel *, rte *, u64 fingerprint);
void damping_withdraw(struct channel *, const net_addr *, struct rte_src *);
void damping_refused(struct channel *, const net_addr *, struct rte_src *);
void rte_release_damped(struct channel *, const net_addr *, struct rte_src *);

/* What `show damping` and `clear damping` work with */
struct damping_select {
  struct cli *cli;
  struct proto *proto;
  struct channel *channel;
  const net_addr *net;
};

void damping_show_info(struct cli *, struct channel *);
void damping_show_route(struct cli *, rte *);
void damping_show(struct damping_select);
void damping_clear(struct damping_select);

void damping_show_memory(struct cli *);

#endif
