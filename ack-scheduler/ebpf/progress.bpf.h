// The progress of one message: what has arrived, what an ACK triggers, and what is on its way. These functions
// change only the message. They return what else has to be done.
#pragma once

#include "messages.bpf.h"

// Raise a number to `target`, while other CPUs may raise it too. It never goes down.
// Returns by how much this CPU raised it, so that every byte is counted by only one CPU.
// 0 if the number is already high enough, or if another CPU was faster.
static __always_inline __u32 raise(__u32 *number, __u32 target)
{
    __u32 old = *(volatile __u32 *)number;

    if (target <= old || __sync_val_compare_and_swap(number, old, target) != old)
        return 0;
    return target - old;
}

// The level of a message that still needs `left` bytes, from 0 to LEVELS - 1. Fewer bytes left: a higher level.
//
// Messages can have very different sizes, so the levels are not equally wide: each time the bytes double, there
// are 4 levels. So 100 and 120 bytes are as different as 100 and 120 KB. The highest level is for less than 1.25 KB,
// and the lowest one for 56 MB and more.
static __always_inline __u32 level_of(__u32 left)
{
    __u32 exponent, level;

    if (left < 1024)
        return LEVELS - 1;
    exponent = 31 - __builtin_clz(left);                             // left is 2^exponent or more
    level = (exponent - 10) * 4 + (left >> (exponent - 2) & 3);      // 0 to 3: how much more
    return level < LEVELS ? LEVELS - 1 - level : 0;
}

// The level at which a message competes, from 1 to LEVELS. 0 if it needs no more ACKs: a message that only waits
// for its last bytes would hold back the others for nothing.
static __always_inline __u32 competing_level(struct msg *m)
{
    return m->granted < m->size ? level_of(m->size - m->received) + 1 : 0;
}

// Record what an ACK tells us: if it acknowledges n bytes, n bytes have arrived. So we learn about arriving
// data without looking at incoming packets. `number` is the acknowledged sequence number, and `end` tells that
// the connection closes. Returns how many bytes of the message the ACK acknowledges, or 0 if it is an old ACK, for
// an earlier message. Sets `more` to the bytes that are also on their way, as we learn now.
static __always_inline __u32 record_arrival(struct msg *m, __u32 number, bool end, __u64 now, __u32 *more)
{
    __u32 bytes = number - m->start, window = initial_window < m->size ? initial_window : m->size, granted;
    bool first = !m->granted;

    *more = 0;
    if ((__s32)bytes <= 0)
        return 0;
    if (bytes > m->size || end)
        bytes = m->size; // complete, or given up

    // The sender starts with a full first window. Later, more may arrive than we estimated.
    granted = raise(&m->granted, first && bytes < window ? window : bytes);
    if (first && granted > bytes)
        *more = granted - bytes; // the rest of the first packets
    if (raise(&m->received, bytes))
        m->last = now;
    return bytes;
}

// The window that an ACK for `received` bytes of a message announces: how many more bytes the sender may send.
//
// We decide this ourselves. A message starts with 10 packets, and the window grows by one byte for each acknowledged
// byte, as in TCP's slow start. A new connection does the same by itself. But on a connection that has sent messages
// before, TCP would allow much more, so that much of a message would arrive before we can schedule it.
// At the end, the window allows the rest of the message, and the first 10 packets of the next one.
static __always_inline __u32 window_for(__u32 received, __u32 size)
{
    __u32 left = size - received;

    return initial_window + (received < left ? received : left);
}

// How many bytes does an ACK for `received` bytes let the sender send? This is the traffic that it "triggers": what
// its window allows of this message, without what earlier ACKs already allowed.
//
// Example with 14 KB for the first 10 packets: an ACK for 60 KB allows 60 + (14 + 60) = 134 KB in total. If earlier
// ACKs allowed 128 KB, then this one triggers 6 KB.
static __always_inline __u32 trigger_for(struct msg *m, __u32 received)
{
    __u32 allowed = received + window_for(received, m->size), granted = m->granted;

    if (allowed > m->size)
        allowed = m->size;
    return allowed > granted ? allowed - granted : 0;
}

// An ACK for `received` bytes is released. Returns how many bytes it triggers, which are now on their way.
static __always_inline __u32 grant(struct msg *m, __u32 received)
{
    __u32 trigger = trigger_for(m, received), target = m->granted + trigger;

    raise(&m->released, received);
    // Another CPU may have released an ACK since then. Never count more than the message has.
    return trigger ? raise(&m->granted, target < m->size ? target : m->size) : 0;
}

// The data of a message is late. Probably it does not exist: the sender has no more data, a smaller window than
// we thought, or it is gone. So stop counting these bytes. If the data arrives after all, record_arrival counts
// it again. Returns true if no ACK of the message waits either. Then it cannot use the link now.
static __always_inline bool give_up(struct msg *m)
{
    __u32 granted = m->granted, received = m->received;

    if (granted > received)
        __sync_val_compare_and_swap(&m->granted, granted, received);
    return m->released >= received;
}
