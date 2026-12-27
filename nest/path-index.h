#ifndef BIRD_PATH_INDEX_H
#define BIRD_PATH_INDEX_H
#include "nest/route.h"
struct path_position {
  uint scanned;
  uint start;
};
void path_index_remove(rtable *table, net *network, uint slot);
rte **path_index_insert(rtable *table, net *network, rte *route, struct path_position position);
int rte_better(rte *candidate, rte *current);
void path_index_forget(rtable *table, net *network);
#endif
