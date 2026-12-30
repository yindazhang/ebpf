// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
// Version 1: a single queue for all CPUs, which compares all messages exactly.
//
// This is a queueing discipline (qdisc) on the receiver's network card. An ACK waits until
// the link has room for the traffic that it triggers, even without congestion:
//  1. An ACK that triggers no traffic goes at once.
//  2. The others may book the link only a short time t ahead.
//  3. Priority: ACKs of worse messages wait until the link has no planned work left.
// See may_go in messages.bpf.h, which version 2 (multi_queue.bpf.c) uses too. Here, one queue holds all
// ACKs, so the best of them always goes first.
//
// The kernel holds the qdisc lock around enqueue and dequeue, so only one CPU at a time runs
// this code.
#include "messages.bpf.h"
#include "one_queue.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// What happens to an ACK:
//
//   ack_enqueue  classify     which message is it for, and how far is that message?
//                trigger_for  how many bytes would the ACK let the sender send?
//                may_go_first yes: grant (book these bytes) and push (send it now)
//                             no:  hold it in held_acks
//   ack_dequeue  next_ack     take the best held ACK, and ask may_go
//                             yes: grant, take, and send it
//                pop          otherwise send the packets that may go now. Nothing there: set a
//                             timer to look again
//
// Held ACKs come first, so that other traffic of this node cannot block them. All other
// packets, also those that carry data on our connections, are never held.

// Statistics
__u64 delayed_acks;
__u64 max_delay_ns;

static __always_inline void count_delay(__u64 ns)
{
    delayed_acks++;
    if (ns > max_delay_ns)
        max_delay_ns = ns;
}

// TCP sends a packet: send it now, or hold it
SEC("struct_ops")
int BPF_PROG(ack_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u32 index = 0, id = 0, received = 0;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    __u64 now = bpf_ktime_get_ns();
    struct msg *m;
    bool data = false;

    if (!q)
        return push(skb, sch, to_free);
    clean_up(now);
    correct(q, 0, now);
    m = classify(skb, now, &id, &received, &data);
    if (!m)
        return push(skb, sch, to_free); // not an ACK of a message

    struct held_ack *h = held_ack(0, id);
    struct sk_buff *old;

    if (!h)
        return push(skb, sch, to_free);
    if (h->used && h->id != id) { // of an earlier message in the same place
        old = take(q, 0, h, sch);
        if (old)
            push(old, sch, to_free);
    }

    __u32 trigger = trigger_for(m, received);

    if (may_go_first(q, m, trigger, data, queue_len, now)) {
        if (h->used) { // ACKs are cumulative: the new one makes the held one useless
            old = take(q, 0, h, sch);
            if (old)
                bpf_qdisc_skb_drop(old, to_free);
        }
        grant(m, id, trigger, received, now);
        expect(q, 0, m, id, now);
        if (received == msg_size) // complete
            evict(m, id);
        return push(skb, sch, to_free);
    }

    return hold(q, 0, h, m, id, received, skb, now, sch, to_free); // the kernel calls ack_dequeue next
}

// The kernel asks for the next packet: after an enqueue, after each packet that it has
// sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(ack_dequeue, struct Qdisc *sch)
{
    __u32 index = 0;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    __u64 retry = 0;
    struct sk_buff *skb = q ? next_ack(q, 0, sch, &retry) : NULL;

    if (skb)
        return skb;
    if (queue_len)
        return pop(sch); // the kernel asks again after this packet, so we need no timer
    if (retry)
        bpf_qdisc_watchdog_schedule(sch, retry, 0);
    return NULL;
}

// Baseline: an empty queue that sends every packet at once, in order
SEC("struct_ops")
int BPF_PROG(empty_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    return push(skb, sch, to_free);
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(empty_dequeue, struct Qdisc *sch)
{
    return pop(sch);
}

// Nothing to prepare: everything is empty at first, and ack_reset empties it again
SEC("struct_ops")
int BPF_PROG(ack_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    return 0;
}

// Drop everything that is queued, and forget all messages. The kernel calls this when it
// removes the queue.
SEC("struct_ops")
void BPF_PROG(ack_reset, struct Qdisc *sch)
{
    __u32 index = 0;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    struct sk_buff *skb;
    int i;

    bpf_for(i, 0, QUEUE_SIZE) {
        if (!queue_len)
            break;
        skb = pop(sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    bpf_for(i, 0, MAX_MSGS) {
        struct held_ack *h = q ? held_ack(0, i) : NULL;
        struct msg *m = msg_of(i);

        if (h && h->used) {
            skb = take(q, 0, h, sch);
            if (skb)
                bpf_kfree_skb(skb);
        }
        if (m && m->id)
            evict(m, m->id);
    }
    sch->q.qlen = 0;
}

// Nothing to do: the kernel has called ack_reset before
SEC("struct_ops")
void BPF_PROG(ack_destroy, struct Qdisc *sch)
{
}

// Register the functions as qdiscs. sched_attach in ack_sched.h attaches them by their id.
SEC(".struct_ops")
struct Qdisc_ops ack_prio = {
    .id = "ack_prio",
    .enqueue = (void *)ack_enqueue,
    .dequeue = (void *)ack_dequeue,
    .init = (void *)ack_init,
    .reset = (void *)ack_reset,
    .destroy = (void *)ack_destroy,
};

SEC(".struct_ops")
struct Qdisc_ops ack_empty = {
    .id = "ack_empty",
    .enqueue = (void *)empty_enqueue,
    .dequeue = (void *)empty_dequeue,
    .init = (void *)ack_init,
    .reset = (void *)ack_reset,
    .destroy = (void *)ack_destroy,
};
