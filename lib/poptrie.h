/*
 *	Read-only skip index for prefix sets
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

#ifndef _BIRD_POPTRIE_H_
#define _BIRD_POPTRIE_H_

#include "nest/bird.h"

#define POPTRIE_MAX_BYTES (64u << 20)
#define POPTRIE4_MIN_PREFIXES 4096u
#define POPTRIE4_PAGED_PREFIXES 65536u
#define POPTRIE6_MIN_PREFIXES 4096u

struct f_trie;
struct f_trie_node4;
struct f_trie_node6;
struct prefix_index;

void trie_index_build_limit(struct f_trie *trie, size_t budget);
const void *trie_prefetch_target(const struct f_trie *trie, const net_addr *net);

/* Return true on a match in a skipped node, otherwise resume at *frame. */
int poptrie4_lookup(const struct prefix_index *index, ip4_addr addr, uint plen,
		    const struct f_trie_node4 **frame);
int poptrie6_lookup(const struct prefix_index *index, ip6_addr addr, uint plen,
		    const struct f_trie_node6 **frame);

#endif
