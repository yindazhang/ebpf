// Shared by all ACK schedulers.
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
#define BURST_NS 10000ULL       // ACKs may run this far ahead of the rate limit (10 us)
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
const volatile __u32 rate_gbps __weak;      // bandwidth that ACKs may fill, 0 for no limit
const volatile __u32 max_window __weak;     // largest window we assume a sender reaches
const volatile __u32 initial_window __weak; // bytes a sender sends before its first ACK

// Set by receiver.c while running
__u32 threshold __weak; // allowed in-flight bytes

struct packet {
    struct sk_buff __kptr *skb;
};

struct flow_key {
    __u32 addr;
    __u32 port;
};

struct ack {
    struct flow_key key;
    __u32 number; // acknowledged sequence number
    bool syn;     // new connection
    bool end;     // connection closes
};

// Read the headers of a packet. Returns false if it is not an ACK to a sender.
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

// How many more bytes would an ACK for this many bytes let the sender send?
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

// Messages ranked by progress. All have the same size, so the one with the most bytes
// received is the closest to completion. There is one bit for each slot, and one for
// each level, so finding the best message needs no loop.
struct ranking {
    __u64 levels;        // which levels have messages
    __u64 slots[LEVELS]; // the messages at each level
};

static __always_inline __u32 level_of(__u32 received)
{
    return (__u64)received * LEVELS / MSG_SIZE % LEVELS;
}

static __always_inline void rank_add(struct ranking *r, __u32 slot, __u32 level)
{
    level %= LEVELS;
    r->slots[level] |= 1ULL << (slot % SLOTS);
    r->levels |= 1ULL << level;
}

static __always_inline void rank_remove(struct ranking *r, __u32 slot, __u32 level)
{
    level %= LEVELS;
    r->slots[level] &= ~(1ULL << (slot % SLOTS));
    if (!r->slots[level])
        r->levels &= ~(1ULL << level);
}

// The slot of the message closest to completion. Ties go in slot order, from `oldest` on.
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
