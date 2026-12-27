#ifndef BIRD_FILTER_COMPILER_H
#define BIRD_FILTER_COMPILER_H

#include "filter/compiler_plugin.h"

struct config;
struct filter;
struct filter_state;
struct rte;
struct linpool;
struct cli;
struct f_line;

void fc_register(struct config *, struct filter *);
void fc_commit(struct config *);
void fc_destroy(struct config *);
void fc_stop(void);
void fc_show(struct cli *);
uint64_t *fc_bytecode_counter(void);
uint32_t fc_run(const struct filter *, struct filter_state *, struct rte *);
uint32_t fc_resume(struct filter_state *, const struct f_line *, uint32_t);
int fc_batch(const struct filter *, struct rte **, uint32_t count, uint32_t *results);
int fc_can_batch(const struct filter *);
#endif
