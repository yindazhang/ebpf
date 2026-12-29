// Shared by all ACK schedulers.
//
// How a queueing discipline (qdisc) works:
//  - Every packet that this node sends, so also every ACK, goes through the qdisc of the
//    network card. The kernel calls these functions. It holds the lock of the qdisc during
//    enqueue, dequeue and reset, so only one CPU at a time runs them for the same qdisc:
//      enqueue(skb)  TCP hands us a packet. We keep it, or drop it.
//      dequeue()     The kernel asks for the next packet to send. NULL means "none now".
//      init, reset, destroy   The qdisc is attached, emptied, or removed.
//  - The kernel calls dequeue after each enqueue, and again after each packet it has sent.
//  - If dequeue returns NULL although we hold packets, nobody asks again by itself. So we
//    set a timer with bpf_qdisc_watchdog_schedule, which makes the kernel call dequeue.
//  - A packet is a `struct sk_buff *` (skb). The kernel requires that we always do exactly
//    one thing with it: store it in a map, return it, or drop it. bpf_kptr_xchg(place, skb)
//    stores an skb in a map and returns what was there before. With NULL it takes it out.
#pragma once

#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../common.h"

#define SLOTS 64                // held ACKs per queue, one bit each
#define NONE SLOTS              // no slot
#define LEVELS 64               // steps of progress that priorities distinguish
#define MAX_HOLD_NS 10000000ULL // never hold an ACK longer (10 ms, below TCP's 200 ms timeout)
#define NET_XMIT_SUCCESS 0
#define NET_XMIT_DROP 1

// The few kernel structures used here (fields are located at load time)
struct sock_common {
    volatile unsigned char skc_state;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct sk_buff {
    struct sock *sk;
    unsigned int len;
} __attribute__((preserve_access_index));

struct qdisc_skb_head {
    __u32 qlen;
} __attribute__((preserve_access_index));

struct Qdisc {
    __u32 handle;
    struct qdisc_skb_head q;
} __attribute__((preserve_access_index));

struct bpf_sk_buff_ptr {
    struct sk_buff *skb;
};

struct nlattr;
struct netlink_ext_ack;

struct Qdisc_ops {
    char id[16];
    int (*enqueue)(struct sk_buff *, struct Qdisc *, struct sk_buff **);
    struct sk_buff *(*dequeue)(struct Qdisc *);
    int (*init)(struct Qdisc *, struct nlattr *, struct netlink_ext_ack *);
    void (*reset)(struct Qdisc *);
    void (*destroy)(struct Qdisc *);
};

// Kernel functions
extern int bpf_dynptr_from_skb(struct __sk_buff *skb, __u64 flags, struct bpf_dynptr *ptr) __ksym;
extern void *bpf_dynptr_slice(const struct bpf_dynptr *ptr, __u64 offset, void *buf, __u64 size) __ksym;
extern void bpf_kfree_skb(struct sk_buff *skb) __ksym;
extern void bpf_qdisc_skb_drop(struct sk_buff *skb, struct bpf_sk_buff_ptr *to_free) __ksym;
extern void bpf_qdisc_watchdog_schedule(struct Qdisc *sch, __u64 expire, __u64 delta_ns) __ksym;

// __weak: all schedulers share one copy of these.
// Set by receiver.c before loading
const volatile __u32 rate_gbps __weak;      // bandwidth that ACKs may fill
const volatile __u32 mtu __weak;            // largest packet of the senders
const volatile __u32 max_window __weak;     // largest window we assume a sender reaches
const volatile __u32 initial_window __weak; // bytes a sender sends before its first ACK

// The two parameters of the limiter below. Set by receiver.c, which measures the minimum RTT:
__u64 burst_ns __weak;  // t = alpha x minimum RTT
__u32 threshold __weak; // allowed in-flight bytes = bandwidth x t + beta

// A place in a map that can hold one packet
struct packet {
    struct sk_buff __kptr *skb;
};

// Identifies a connection: the address and port of the sender (our port is always PORT)
struct flow_key {
    __u32 addr;
    __u32 port;
};

// What we need to know from the headers of an ACK
struct ack {
    struct flow_key key;
    __u32 number; // acknowledged sequence number
    bool syn;     // new connection
    bool end;     // connection closes
};

// Read the headers of a packet. Returns false if it is not an ACK to a sender, that is, if
// it is not IPv4 TCP from our port. bpf_dynptr_slice returns a pointer to the headers, or
// copies them into `buf` if they are not in one piece.
static __always_inline bool parse_ack(struct sk_buff *skb, struct ack *ack)
{
    struct {
        struct ethhdr eth;
        struct iphdr ip;
        struct tcphdr tcp;
    } __attribute__((packed)) buf, *hdr;
    struct bpf_dynptr ptr;

    if (bpf_dynptr_from_skb((struct __sk_buff *)skb, 0, &ptr))
        return false;
    hdr = bpf_dynptr_slice(&ptr, 0, &buf, sizeof(buf));
    if (!hdr || hdr->eth.h_proto != bpf_htons(ETH_P_IP) || hdr->ip.ihl != 5 ||
        hdr->ip.protocol != IPPROTO_TCP || hdr->tcp.source != bpf_htons(PORT))
        return false;
    ack->key.addr = hdr->ip.daddr;
    ack->key.port = hdr->tcp.dest;
    ack->number = bpf_ntohl(hdr->tcp.ack_seq);
    ack->syn = hdr->tcp.syn;
    ack->end = hdr->tcp.fin || hdr->tcp.rst;
    return true;
}

// How many more bytes would an ACK for `received` bytes let the sender send? This is the
// traffic that the ACK "triggers".
//
// A TCP sender may have one congestion window of bytes on the way beyond what we have
// acknowledged. So in total it may send: received + window. We cannot see the window, so we
// estimate it as in slow start: it starts with 10 packets and grows by one byte for each
// acknowledged byte, up to max_window. Subtract what earlier ACKs already allowed.
//
// Example with a first window of 90 KB: an ACK for 60 KB allows 60 + (90 + 60) = 210 KB in
// total. If earlier ACKs allowed 170 KB, then this one triggers 40 KB.
static __always_inline __u32 trigger_of(__u32 already_granted, __u32 received)
{
    // In slow start, the window grows by one byte for each acknowledged byte
    __u32 granted = initial_window + received;

    if (granted > max_window)
        granted = max_window;
    granted += received;
    if (granted > MSG_SIZE)
        granted = MSG_SIZE;
    return granted > already_granted ? granted - already_granted : 0;
}

// How long the link needs for this many bytes: bits / (Gbit/s) = ns
static __always_inline __u64 time_on_link(__u64 bytes)
{
    return bytes * 8 / rate_gbps;
}

// The limiter: how long must an ACK wait that triggers `trigger` bytes? 0 if it may go now.
//
// It answers with the longer of two times:
//  - Until the burst is small enough. link_free is a clock that runs ahead of the real time:
//    the link is booked until then. Every byte that we trigger moves it forward by the time
//    that the byte needs on the link. It may be at most t ahead. So we never trigger more
//    than bandwidth x t at once, and on average not more than the link can carry.
//  - Until there is room in flight. The clock assumes that data arrives on time. in_flight
//    counts what has really not arrived yet. If data is late, it grows above the threshold,
//    and we wait for as long as the link needs to deliver the excess.
static __always_inline __u64 limiter(__u64 link_free, __s64 in_flight, __u32 trigger, __u64 now)
{
    __u64 allowed = now + burst_ns;
    __u64 burst = link_free > allowed ? link_free - allowed : 0;
    __s64 excess = in_flight + trigger - threshold;
    __u64 late = excess > 0 ? time_on_link(excess) : 0;

    return burst > late ? burst : late;
}

// Messages ranked by progress. All have the same size, so the one with the most bytes
// received is the closest to completion. There is one bit for each slot, and one for
// each level, so finding the best message needs no loop.
struct ranking {
    __u64 levels;        // which levels have messages
    __u64 slots[LEVELS]; // the messages at each level
};

// Progress of a message as a level: 0 (nothing received) to 63 (almost complete)
static __always_inline __u32 level_of(__u32 received)
{
    return (__u64)received * LEVELS / MSG_SIZE % LEVELS;
}

// Put the message in this slot into the ranking: set its bit, and the bit of its level
static __always_inline void rank_add(struct ranking *r, __u32 slot, __u32 level)
{
    level %= LEVELS;
    r->slots[level] |= 1ULL << (slot % SLOTS);
    r->levels |= 1ULL << level;
}

// Take it out again. A level without messages loses its bit.
static __always_inline void rank_remove(struct ranking *r, __u32 slot, __u32 level)
{
    level %= LEVELS;
    r->slots[level] &= ~(1ULL << (slot % SLOTS));
    if (!r->slots[level])
        r->levels &= ~(1ULL << level);
}

// The slot of the message closest to completion, or NONE. The highest bit in `levels` is the
// best level (clz counts the zeros above it). The lowest bit in slots[level] is a message at
// that level (ctz counts the zeros below it). Ties go in slot order, from `oldest` on.
static __always_inline __u32 rank_best(struct ranking *r, __u32 oldest)
{
    __u32 level;
    __u64 slots;

    if (!r->levels)
        return NONE;
    level = 63 - __builtin_clzll(r->levels); // the highest level in use
    barrier_var(level); // keep the bounds check below, which the kernel requires
    slots = r->slots[level % LEVELS];
    if (!slots)
        return NONE;
    oldest %= SLOTS;
    if (oldest) // rotate, so that the oldest message comes first
        slots = slots >> oldest | slots << (64 - oldest);
    return (__builtin_ctzll(slots) + oldest) % SLOTS;
}
