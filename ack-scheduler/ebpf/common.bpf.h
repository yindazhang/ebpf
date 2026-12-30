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

#define MAX_MSGS 4096           // messages (PAC: flows) that we schedule at once
#define TCP_ESTABLISHED 1      // state of an open connection, as in the kernel
#define LEVELS 64               // steps of progress that priorities distinguish
#define MAX_HOLD_NS 10000000ULL // never hold an ACK longer than 10 ms at 100 Gb/s, see max_hold
#define STALE_NS 100000000ULL // a message without new data for 100 ms is idle: give up on it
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
// Set by sched_load in ack_sched.h, before loading
const volatile __u32 port __weak;           // our TCP port: only ACKs sent from it are scheduled
const volatile __u32 msg_size __weak;       // bytes per message
const volatile __u32 rate_gbps __weak;      // bandwidth that ACKs may fill
const volatile __u32 max_window __weak;     // largest window we assume a sender reaches
const volatile __u32 initial_window __weak; // bytes a sender sends before its first ACK

// The two parameters of the limiter below. Set by sched_set_limits in ack_sched.h:
__u64 burst_ns __weak;  // t = alpha x minimum RTT
__u32 threshold __weak; // allowed in-flight bytes = bandwidth x t + beta

// The minimum RTT itself: the RTT without delayed ACKs, for PAC. Also set by sched_set_limits.
__u32 min_rtt_ns __weak;

// A place in a map that can hold one packet
struct packet {
    struct sk_buff __kptr *skb;
};

// Identifies a connection: the address and port of the sender (our port is always `port`)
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
    bool data;    // it also carries data of ours, so it must not be held or dropped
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
        hdr->ip.protocol != IPPROTO_TCP || hdr->tcp.source != bpf_htons(port))
        return false;
    ack->key.addr = hdr->ip.daddr;
    ack->key.port = hdr->tcp.dest;
    ack->number = bpf_ntohl(hdr->tcp.ack_seq);
    ack->syn = hdr->tcp.syn;
    ack->end = hdr->tcp.fin || hdr->tcp.rst;
    ack->data = skb->len > sizeof(hdr->eth) + sizeof(hdr->ip) + hdr->tcp.doff * 4;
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
    if (granted > msg_size)
        granted = msg_size;
    return granted > already_granted ? granted - already_granted : 0;
}

// How long the link needs for this many bytes: bits / (Gbit/s) = ns
static __always_inline __u64 time_on_link(__u64 bytes)
{
    return bytes * 8 / rate_gbps;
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

// The limiter: how long must an ACK wait that triggers `trigger` bytes? 0 if it may go now.
//
// It answers with the longer of two times:
//  - Until the link is not booked too far ahead. link_free is a clock that runs ahead of the
//    real time: the link is booked until then. Every byte that we trigger moves it forward by
//    the time that the byte needs on the link. An ACK may go if the clock is at most t ahead,
//    not counting the bytes of this ACK. So a single ACK may trigger more than bandwidth x t,
//    but then the next one waits longer. On average, we trigger no more than the link can carry.
//  - Until there is room in flight. The clock assumes that data arrives on time. in_flight
//    counts what has really not arrived yet. It must be below `limit`, which is lower for worse
//    messages (limit_of in messages.bpf.h). If not, we wait until the link can have delivered
//    the excess and as much as the ACK triggers. Before that, there is no use in looking again.
static __always_inline __u64 limiter(__u64 link_free, __s64 in_flight, __u32 limit, __u32 trigger, __u64 now)
{
    __u64 allowed = now + burst_ns;
    __u64 ahead = link_free > allowed ? link_free - allowed : 0;
    __u64 late = in_flight >= limit ? time_on_link(in_flight - limit + trigger) : 0;

    return ahead > late ? ahead : late;
}

// Progress of a message as a level: 0 (nothing received) to 63 (almost complete)
static __always_inline __u32 level_of(__u32 received)
{
    return (__u64)received * LEVELS / msg_size % LEVELS;
}

// What TCP knows about a connection
struct tcp_sock {
    __u32 rcv_nxt;        // sequence number of the next byte that we expect
    __u64 bytes_received; // since the connection opened
} __attribute__((preserve_access_index));

// A set of messages, with one bit for each. It has two layers, so that finding a message needs no
// loop: `groups` tells which of the 64 numbers in `bits` are not 0.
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

// The first message in a set. Only if there is any.
static __always_inline __u32 set_first(struct set *s)
{
    __u32 group = __builtin_ctzll(s->groups ?: 1); // the first group in use
    barrier_var(group); // keep the bounds check (%) below, which the kernel requires

    group %= MAX_MSGS / 64;
    return group * 64 + __builtin_ctzll(s->bits[group] ?: 1);
}
