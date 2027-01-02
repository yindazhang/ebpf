// Our scheduling policy. To schedule in another way, change this file:
//   calculate_priority_level  which message is more important?
//   calculate_ack_wait_time   how long does an ACK have to wait, until the link has room for the traffic it triggers?
//
// The decision depends on two things. All CPUs share them, and change them without a lock:
//   global_ranking  is there a better message that needs the link? See ranking.bpf.h
//   link_free_time  how much work is planned for the link (reserve_link_time, get_time_until_link_free)
#pragma once

#include "ranking.bpf.h"

// The level of a message that still needs `bytes_left`, from 0 to PRIORITY_LEVELS - 1. Less left: a higher level.
//
// We count in units of ranking_unit_bytes, because it is not worth to distinguish less: data moves in groups of packets
// (TSO, GRO). The unit is the same for all connections, so the same level means the same time on the link.
//
// Up to 7 units, each number has its own level. Above that, each time the units double, there are 4 levels, because
// messages can have very different sizes: 10 and 12 units are as different as 1000 and 1200. The lowest level is for
// 114688 units and more.
static __always_inline __u32 calculate_priority_level(__u32 bytes_left)
{
    __u32 units_left = (bytes_left + ranking_unit_bytes - 1) / ranking_unit_bytes, exponent, level;

    if (units_left < 8)
        return PRIORITY_LEVELS - 1 - units_left;
    exponent = 31 - __builtin_clz(units_left); // units_left is 2^exponent or more
    level = (exponent - 1) * 4 + (units_left >> (exponent - 2) & 3); // 0 to 3: how much more
    return level < PRIORITY_LEVELS ? PRIORITY_LEVELS - 1 - level : 0;
}

// When the link has carried all traffic that ACKs have triggered so far. It has its own cache line, so that CPUs
// that change it do not slow down others.
__u64 link_free_time __attribute__((aligned(64)));

// The planned work: how long the link still needs for this traffic, in ns
static __always_inline __u64 get_time_until_link_free(__u64 now)
{
    __u64 free_time = READ_ONCE(link_free_time);

    return free_time > now ? free_time - now : 0;
}

// Reserve time on the link for traffic that we let a sender send. At 100 Gb/s, 40 KB take 3.2 us.
// If link_free_time is in the past, the link was idle, and we start from now: idle time is lost,
// it does not allow a larger burst later.
static __always_inline void reserve_link_time(__u32 bytes, __u64 now)
{
    __u64 free_time = link_free_time;

    if (bytes == 0)
        return;
    if (free_time < now)
        __sync_bool_compare_and_swap(&link_free_time, free_time, now);
    __sync_fetch_and_add(&link_free_time, (__u64)bytes * 8 / rate_gbps); // bits / (Gbit/s) = ns
}

#define SEND_NOW 0 // no time to wait

// How long does an ACK have to wait, in ns? Or SEND_NOW. It lets the sender send `triggered_bytes`, and its
// message is at this level.
//
// It uses only the planned work: the time that the link still needs for everything that ACKs have
// triggered so far. This is also how much data is buffered, as time. Like three colors:
//   green   no planned work: the link would run empty, so every ACK may go
//   yellow  up to t: only ACKs of the best messages may go, those at the highest level of the global ranking
//   red     more than t: none may go
// So worse messages only fill the link when the best ones leave room. The bytes of this ACK do not count,
// so a single ACK may reserve more than t, but then the next one waits longer. On average, ACKs trigger no
// more than the link can carry.
//
// If an ACK would have to wait for less than t / 16 (about 2 us if t is 33 us), it goes now. So we need no timers
// that are too short to be worth it, and the link is not idle because a timer fires late.
//
// Checking and reserving are separate steps. There is no lock between the queues, so
// two CPUs may both see room and both send. The plan may be exceeded a little, but no CPU has to wait.
static __always_inline __u64 calculate_ack_wait_time(__u32 triggered_bytes, __u32 level, __u64 now)
{
    __u64 planned = get_time_until_link_free(now), allowed = burst_ns;

    for (int i = PRIORITY_LEVELS - 1; i > level; i--) {
        if (READ_ONCE(global_ranking[i])) {
            allowed = 0; // a better message needs the link
            break;
        }
    }
    if (!triggered_bytes || planned <= allowed + burst_ns / 16)
        return SEND_NOW;
    return planned - allowed;
}
