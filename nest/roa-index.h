#ifndef BIRD_ROA_INDEX_H
#define BIRD_ROA_INDEX_H
#include "nest/route.h"
void roa_index_update(rtable *table, const net *network);
int roa_index_check(rtable *table, const net_addr *prefix, u32 asn);
const void *roa_prefetch_target(const rtable *table, const net_addr *prefix);
void roa_index_show(struct cli *cli);
#endif
