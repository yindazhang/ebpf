// What we use of the kernel: headers, structures and functions.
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
#include "config.bpf.h"

// Has a call of a kernel function worked? Only for functions that return 0 or an error, such as bpf_map_pop_elem.
#define WORKED(call) ((call) == 0)

// Read a variable exactly once, because other CPUs may change it at the same time
#define READ_ONCE(variable) (*(volatile typeof(variable) *)&(variable))

#define AF_INET 2
#define CLOCK_MONOTONIC 1 // the clock of bpf_ktime_get_ns
#define NET_XMIT_SUCCESS 0
#define NET_XMIT_DROP 1

// ---- The few kernel structures used here. Their fields are located at load time ----

// What TCP knows about a connection
struct tcp_options_received {
    __u16 snd_wscale : 4, rcv_wscale : 4;
    __u16 mss_clamp; // largest packet of the sender, without headers
} __attribute__((preserve_access_index));

struct tcp_sock {
    __u32 rcv_nxt;        // sequence number of the next byte that it expects
    __u64 bytes_received; // since the connection opened
    struct tcp_options_received rx_opt;
} __attribute__((preserve_access_index));

// The same while the connection opens
struct request_sock {
    __u16 mss; // as mss_clamp
} __attribute__((preserve_access_index));

struct inet_request_sock {
    struct request_sock req;
    __u16 snd_wscale : 4, rcv_wscale : 4;
} __attribute__((preserve_access_index));

struct tcp_request_sock {
    struct inet_request_sock req;
    __u32 rcv_isn; // sequence number of the opening packet
} __attribute__((preserve_access_index));

struct sk_buff {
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
