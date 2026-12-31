// A ranking of up to MAX_MSGS numbers by level, from 0 to LEVELS - 1. It finds the best one without a loop.
#pragma once

#include "kernel.bpf.h"

// A set of numbers below MAX_MSGS, with one bit for each. It has two layers, so that finding one needs no
// loop: `groups` tells which of the words in `bits` are not 0.
struct set {
    __u64 groups;
    __u64 bits[MAX_MSGS / 64];
};

static __always_inline void set_add(struct set *s, __u32 id)
{
    __u32 group = id % MAX_MSGS / 64;

    s->bits[group] |= 1ULL << (id % 64);
    s->groups |= 1ULL << group;
}

static __always_inline void set_remove(struct set *s, __u32 id)
{
    __u32 group = id % MAX_MSGS / 64;

    s->bits[group] &= ~(1ULL << (id % 64));
    if (!s->bits[group])
        s->groups &= ~(1ULL << group);
}

// The first number in a set. Only if there is any.
static __always_inline __u32 set_first(struct set *s)
{
    __u32 group = __builtin_ctzll(s->groups ?: 1); // the first group in use
    barrier_var(group); // keep the bounds check (%) below, which the kernel requires

    group %= MAX_MSGS / 64;
    return group * 64 + __builtin_ctzll(s->bits[group] ?: 1);
}

struct ranking {
    __u64 levels;           // which levels are in use
    struct set set[LEVELS]; // the numbers at each level
};

static __always_inline void rank_add(struct ranking *r, __u32 id, __u32 level)
{
    level %= LEVELS;
    set_add(&r->set[level], id);
    r->levels |= 1ULL << level;
}

static __always_inline void rank_remove(struct ranking *r, __u32 id, __u32 level)
{
    level %= LEVELS;
    set_remove(&r->set[level], id);
    if (!r->set[level].groups)
        r->levels &= ~(1ULL << level);
}

// The highest level in use. Only if there is any.
static __always_inline __u32 best_level(struct ranking *r)
{
    return 63 - __builtin_clzll(r->levels ?: 1);
}

// A number at the highest level. Only if there is any.
static __always_inline __u32 rank_best(struct ranking *r)
{
    __u32 level = best_level(r);
    barrier_var(level); // keep the bounds checks (%) below, which the kernel requires
    struct set *s = &r->set[level % LEVELS];

    return set_first(s);
}
