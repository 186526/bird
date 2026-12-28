/* BIRD -- private unicast transmit queue */
#ifndef BIRD_BGP_TXQUEUE_H
#define BIRD_BGP_TXQUEUE_H

struct bgp_txq;
void bgp_tx_init(struct bgp_channel *channel);
void bgp_tx_free(struct bgp_channel *channel);
void bgp_tx_reset(struct bgp_channel *channel);
void bgp_tx_put(struct bgp_channel *channel, struct bgp_bucket *bucket, const net_addr *net);
uint bgp_tx_encode(struct bgp_bucket *bucket, byte *dest, uint size, uint reserve);
void bgp_tx_withdraw(struct bgp_channel *channel, struct bgp_bucket *bucket);
int bgp_tx_empty(struct bgp_bucket *bucket);
uint bgp_bucket_pending(struct bgp_bucket *bucket);
uint bgp_tx_bytes(struct bgp_channel *channel);

static inline int
bgp_bucket_empty(struct bgp_bucket *bucket)
{
  return bucket->compact ? bgp_tx_empty(bucket) : EMPTY_LIST(bucket->prefixes);
}
#endif
