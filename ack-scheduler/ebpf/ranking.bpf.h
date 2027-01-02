// The two rankings of messages. Both order them by level, from 0 to PRIORITY_LEVELS - 1. A higher one is better.
//
//                   queue ranking                         global ranking
//   one for         each queue, so each CPU               the whole machine, shared by all CPUs
//   contains        connections with an ACK in this queue all messages that need the link now
//   tells           which message is the best one         only how many messages are at each level
//   used to decide  which ACK of this queue goes next     if it may go now, or a better message needs the link
//   changed         under the lock of the queue           without a lock
//   exact?          nearly: an ACK that came through two  nearly: may be slightly out of date
//                   queues can be at an older level
#pragma once

#include "kernel.bpf.h"

// ---- Queue ranking: one for each queue ----

// A set of slots (see connection.bpf.h), with one bit for each. It has two layers, so that finding one needs no loop:
// `used_words` tells which of the `words` are not 0.
struct slot_set {
    __u64 used_words;
    __u64 words[MAX_CONNECTIONS / 64];
};

struct queue_ranking {
    __u64 used_levels; // one bit for each level
    struct slot_set slots_at_level[PRIORITY_LEVELS];
};

static __always_inline void add_to_queue_ranking(struct queue_ranking *ranking, __u32 id, __u32 level)
{
    struct slot_set *set = &ranking->slots_at_level[level % PRIORITY_LEVELS];
    __u32 word = id % MAX_CONNECTIONS / 64;

    set->words[word] |= 1ULL << (id % 64);
    set->used_words |= 1ULL << word;
    ranking->used_levels |= 1ULL << (level % PRIORITY_LEVELS);
}

static __always_inline void remove_from_queue_ranking(struct queue_ranking *ranking, __u32 id, __u32 level)
{
    struct slot_set *set = &ranking->slots_at_level[level % PRIORITY_LEVELS];
    __u32 word = id % MAX_CONNECTIONS / 64;

    set->words[word] &= ~(1ULL << (id % 64));
    if (!set->words[word])
        set->used_words &= ~(1ULL << word);
    if (!set->used_words)
        ranking->used_levels &= ~(1ULL << (level % PRIORITY_LEVELS));
}

// The highest level in use. Only if there is any.
static __always_inline __u32 get_best_level_in_queue(struct queue_ranking *ranking)
{
    __u32 level = 63 - __builtin_clzll(ranking->used_levels ?: 1);

    barrier_var(level); // so that the compiler keeps the bounds checks (%) of the callers, which the kernel requires
    return level;
}

// The slot of a message at the highest level. Only if there is any.
static __always_inline __u32 get_best_slot_in_queue(struct queue_ranking *ranking)
{
    __u32 level = get_best_level_in_queue(ranking), word;
    struct slot_set *set;

    set = &ranking->slots_at_level[level % PRIORITY_LEVELS];
    word = __builtin_ctzll(set->used_words ?: 1); // the first word in use
    barrier_var(word);
    word %= MAX_CONNECTIONS / 64;
    return word * 64 + __builtin_ctzll(set->words[word] ?: 1);
}

// ---- Global ranking: one for all queues ----

// How many messages are at each level.
//
// A message is in this ranking if it needs more ACKs, and either an ACK of it waits, or its data is on the way. The
// ACKs that wait are not enough: the best message often has none, because its ACKs go at once.
__u32 global_ranking[PRIORITY_LEVELS] __attribute__((aligned(64)));

#define NOT_RANKED PRIORITY_LEVELS // instead of a level, which is from 0 to PRIORITY_LEVELS - 1

// Move one message to this level of the global ranking. NOT_RANKED: take it out. `global_level` is the field of the
// message that remembers its level, so that we can take it out of the old one.
static __always_inline void set_global_ranking(__u32 *global_level, __u32 level)
{
    __u32 before;

    if (*global_level == level)
        return;
    before = __sync_lock_test_and_set(global_level, level); // writes `level`, returns what it was
    if (before != NOT_RANKED)
        __sync_fetch_and_add(&global_ranking[before % PRIORITY_LEVELS], -1);
    if (level != NOT_RANKED)
        __sync_fetch_and_add(&global_ranking[level % PRIORITY_LEVELS], 1);
}
