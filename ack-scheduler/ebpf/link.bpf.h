// What all CPUs share, and change without a lock:
//   link_free  how much work is planned for the link (book, planned_work)
//   active     who competes for the link (compete, is_best)
#pragma once

#include "kernel.bpf.h"

// When the link has carried all traffic that ACKs have triggered so far. It has its own cache line, so that CPUs
// that change it do not slow down others.
__u64 link_free __attribute__((aligned(64)));

// The planned work: how long the link still needs for this traffic, in ns
static __always_inline __u64 planned_work(__u64 now)
{
    __u64 free = *(volatile __u64 *)&link_free; // read it once, other CPUs may change it

    return free > now ? free - now : 0;
}

// Book time on the link for traffic that we let a sender send. At 100 Gb/s, 40 KB take 3.2 us.
// If link_free is in the past, the link was idle, and we start from now: idle time is lost,
// it does not allow a larger burst later.
static __always_inline void book(__u32 bytes, __u64 now)
{
    __u64 free = link_free;

    if (free < now)
        __sync_val_compare_and_swap(&link_free, free, now);
    __sync_fetch_and_add(&link_free, (__u64)bytes * 8 / rate_gbps); // bits / (Gbit/s) = ns
}

// How many messages compete at each level of progress, over all queues. The levels are numbered 1 to LEVELS.
//
// A message competes if it needs more ACKs, and either an ACK of it waits, or its data is on the way. The ACKs
// that wait are not enough: the best message often has none, because its ACKs go at once.
__u32 active[LEVELS] __attribute__((aligned(64)));

// Count a message at this level, and no longer where it was counted before (`counted`). 0 means nowhere.
static __always_inline void compete(__u32 *counted, __u32 level)
{
    __u32 before;

    if (*counted == level)
        return;
    before = __sync_lock_test_and_set(counted, level); // writes `level`, returns what it was
    if (before)
        __sync_fetch_and_add(&active[(before - 1) % LEVELS], -1);
    if (level)
        __sync_fetch_and_add(&active[(level - 1) % LEVELS], 1);
}

// Is no competing message at a higher level than this one?
static __always_inline bool is_best(__u32 level)
{
    for (int i = LEVELS; i > 0 && i > level; i--)
        if (*(volatile __u32 *)&active[i - 1])
            return false;
    return true;
}
