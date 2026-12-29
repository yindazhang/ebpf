// Shared by the schedulers that use one queue for all CPUs (single_queue, pac).
// Only one of them is attached at a time.
#pragma once

#include "common.bpf.h"

#define QUEUE_SIZE 8192 // packets that may go at once

// Packets that may go at once: a ring buffer
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, QUEUE_SIZE);
    __type(key, __u32);
    __type(value, struct packet);
} queue __weak SEC(".maps");

__u32 queue_out __weak, queue_len __weak;

// Add a packet to the end of those that may go at once. Drops it if there is no space.
static __always_inline int push(struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u32 index = (queue_out + queue_len) % QUEUE_SIZE;
    struct packet *p = queue_len < QUEUE_SIZE ? bpf_map_lookup_elem(&queue, &index) : NULL;

    if (!p) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    skb = bpf_kptr_xchg(&p->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // never happens: p->skb was empty
    queue_len++;
    sch->q.qlen++;
    return NET_XMIT_SUCCESS;
}

// Take the oldest of these packets, or NULL if there is none
static __always_inline struct sk_buff *pop(struct Qdisc *sch)
{
    __u32 index = queue_out % QUEUE_SIZE;
    struct packet *p = queue_len ? bpf_map_lookup_elem(&queue, &index) : NULL;

    if (!p)
        return NULL;
    // Start over when the queue is empty, to reuse memory that is still in the cache
    queue_len--;
    queue_out = queue_len ? index + 1 : 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&p->skb, NULL);
}
