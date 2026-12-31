// The policy: when an ACK may go. Only calculations: it changes nothing, and needs nothing but its arguments and
// the settings.
#pragma once

#include "kernel.bpf.h"

// How long does an ACK have to wait, in ns? 0: it may go now.
//   trigger  bytes that it lets the sender send
//   planned  planned work of the link, in ns
//   best     no competing message is further ahead than its message
//
// It uses only the planned work: the time that the link still needs for everything that ACKs have
// triggered so far. This is also how much data is buffered, as time. Like three
// colors:
//   green   no planned work: the link would run empty, so every ACK may go
//   yellow  up to t: only ACKs of the best messages may go
//   red     more than t: none may go
// So worse messages only fill the link when the best ones leave room. The bytes of this ACK do not count,
// so a single ACK may book more than t, but then the next one waits longer. On average, ACKs trigger no
// more than the link can carry.
//
// If an ACK would have to wait for less than t / 16 (about 2 us if t is 33 us), it goes now. So we need no timers
// that are too short to be worth it, and the link is not idle because a timer fires late.
//
// Checking and booking are separate steps. There is no lock between the queues, so
// two CPUs may both see room and both send. The plan may be exceeded a little, but no CPU has to wait.
static __always_inline __u64 time_to_wait(__u32 trigger, __u64 planned, bool best)
{
    __u64 allowed = best ? burst_ns : 0;

    if (!trigger || planned <= allowed + burst_ns / 16)
        return 0;
    return planned - allowed;
}

// The longest time that an ACK may be held. On a slower link, messages take longer, so ACKs have to
// wait longer for their turn: 10 ms at 100 Gb/s, 20 ms at 50 Gb/s, and so on. But at most half
// of STALE_NS, so that a message is not idle just because we hold its ACK. That is also far below
// TCP's timeout of 200 ms.
static __always_inline __u64 max_hold(void)
{
    __u64 ns = MAX_HOLD_NS * 100 / rate_gbps;

    return ns < STALE_NS / 2 ? ns : STALE_NS / 2;
}
