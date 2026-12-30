// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
// Version 2: one queue for each CPU, which compares messages approximately.
//
// Every hardware queue of the network card has its own instance, with its own lock. So
// CPUs send ACKs in parallel. The rules are simpler than in version 1 (single_queue.bpf.c):
//  1. An ACK that triggers no traffic goes at once.
//  2. Limiter: an ACK waits until the link has room for the traffic that it triggers
//     (limiter in common.bpf.h).
//  3. Priority: there is less room for worse messages (limit_of in messages.bpf.h).
//
// A queue orders its own held ACKs exactly. To work with the other queues, it uses the
// numbers in `shared`, which all CPUs update without a lock. They may be slightly out of
// date, so sometimes an ACK goes a little too early or too late.
#include "messages.bpf.h"

#define FIRST_HANDLE 0x100     // queue i has the qdisc handle FIRST_HANDLE + i (ack_sched.h)
#define QUEUE_SIZE 1024        // packets that may go at once, for each queue
#define MIN_RETRY_NS 2000ULL   // an ACK that has to wait waits at least this long (2 us)

char LICENSE[] SEC("license") = "GPL";

// What happens to an ACK:
//
//   mq_enqueue   classify    which message is it for, and how far is that message?
//                trigger_for how many bytes would the ACK let the sender send?
//                may_go      yes: grant (count these bytes) and push (send it now)
//                            no:  hold it in held_acks
//   mq_dequeue   next_ack    take the best held ACK, and ask may_go again
//                            yes: grant, take, and send it
//                pop         otherwise send the packets that may go now. Nothing there: set a
//                            timer to look again
//
// Held ACKs come first, so that other traffic of this node cannot block them. All other
// packets, also those that carry data on our connections, are never held.
//
// Which CPU changes what:
//   queues, packets, held_acks   only the CPU that holds the lock of this queue
//   msgs, shared                 all CPUs at the same time, so only with atomic operations:
//     __sync_fetch_and_add(&x, n)               add n to x
//     __sync_val_compare_and_swap(&x, old, new) set x to new, but only if it is still old.
//                                               Returns what x was.

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * QUEUE_SIZE);
    __type(key, __u32);
    __type(value, struct packet);
} packets SEC(".maps");

// The number of this queue. sched_attach stores it in the handle when it attaches the queue.
static __always_inline __u32 index_of(struct Qdisc *sch)
{
    return ((sch->handle >> 16) - FIRST_HANDLE) % MAX_QUEUES;
}

// The decision: may an ACK that triggers `trigger` bytes go now? If not, `retry` is the time
// to ask again. The checks are the rules at the top of this file.
//
// Checking and counting (grant) are separate steps, without a lock. So two CPUs may both
// see room and both send. The limits may be exceeded a little, but no CPU has to wait.
static __always_inline bool may_go(struct msg *m, __u32 trigger, __u64 now, __u64 *retry)
{
    // Rule 1: it triggers no traffic
    if (!trigger)
        return true;

    // Rules 2 and 3: how long until there is room for this message?
    __u64 wait = limiter(shared.link_free, shared.in_flight, limit_of(m), trigger, now);

    if (!wait)
        return true;
    *retry = now + (wait > MIN_RETRY_NS ? wait : MIN_RETRY_NS);
    return false;
}

// Add a packet to the end of those that may go at once. Drops it if there is no space.
static __always_inline int push(struct queue *q, __u32 index, struct sk_buff *skb, struct Qdisc *sch,
                                struct bpf_sk_buff_ptr *to_free)
{
    __u32 key = index * QUEUE_SIZE + (q->out + q->len) % QUEUE_SIZE;
    struct packet *p = q->len < QUEUE_SIZE ? bpf_map_lookup_elem(&packets, &key) : NULL;

    if (!p) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    skb = bpf_kptr_xchg(&p->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // never happens: p->skb was empty
    q->len++;
    sch->q.qlen++;
    return NET_XMIT_SUCCESS;
}

// Take the oldest of these packets, or NULL if there is none
static __always_inline struct sk_buff *pop(struct queue *q, __u32 index, struct Qdisc *sch)
{
    __u32 out = q->out % QUEUE_SIZE;
    __u32 key = index * QUEUE_SIZE + out;
    struct packet *p = q->len ? bpf_map_lookup_elem(&packets, &key) : NULL;

    if (!p)
        return NULL;
    // Start over when the queue is empty, to reuse memory that is still in the cache
    q->len--;
    q->out = q->len ? out + 1 : 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&p->skb, NULL);
}

// We keep nothing else about a message
static __always_inline void forget(struct msg *m, __u32 id)
{
}

// TCP on this CPU sends a packet: send it now, or hold it
SEC("struct_ops")
int BPF_PROG(mq_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u32 index = index_of(sch), id = 0, received = 0;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    __u64 now = bpf_ktime_get_ns(), retry;
    struct msg *m;
    bool data = false;

    if (!q) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    clean_up(now);
    correct(q, index, now);
    m = classify(skb, now, &id, &received, &data);
    if (!m)
        return push(q, index, skb, sch, to_free); // not an ACK of a message

    struct held_ack *h = held_ack(index, id);
    struct sk_buff *old;

    if (!h)
        return push(q, index, skb, sch, to_free);
    if (h->used && h->id != id) { // of an earlier message in the same place
        old = take(q, index, h, sch);
        if (old)
            push(q, index, old, sch, to_free);
    }

    __u32 trigger = trigger_for(m, received);

    // Hold the ACK even if it may go, if this queue holds one of a better message, or if other packets
    // are queued. mq_dequeue then sends the best ACK first, and the other packets last.
    bool behind = q->len || (q->held.levels && best_level(&q->held) > level_of(m->received));

    if (data || (may_go(m, trigger, now, &retry) && (!trigger || !behind))) {
        if (h->used) { // ACKs are cumulative: the new one makes the held one useless
            old = take(q, index, h, sch);
            if (old)
                bpf_qdisc_skb_drop(old, to_free);
        }
        grant(m, id, trigger, received, now);
        expect(q, index, m, id, now);
        if (received == msg_size) // complete
            evict(m, id);
        return push(q, index, skb, sch, to_free);
    }

    return hold(q, index, h, m, id, received, skb, now, sch, to_free); // the kernel calls mq_dequeue next
}

// Take the best held ACK of this queue, if it may go now. If not, `retry` is the time to look
// again.
static __always_inline struct sk_buff *next_ack(struct queue *q, __u32 index, struct Qdisc *sch, __u64 *retry)
{
    struct held_ack *h = q->held.levels ? held_ack(index, q->oldest) : NULL;
    __u64 now, deadline;
    bool late;

    if (!h)
        return NULL;
    now = bpf_ktime_get_ns();
    correct(q, index, now);

    // Safety net, in case our estimates are wrong (for example after packet loss): an ACK that has
    // waited for max_hold() goes first
    deadline = h->time + max_hold();
    late = now >= deadline;
    if (!late)
        h = held_ack(index, rank_best(&q->held));

    struct msg *m = h ? msg_of(h->id) : NULL;

    if (!m)
        return NULL;

    if (m->id != h->id)
        return take(q, index, h, sch); // its message is complete: this ACK triggers nothing

    // Other CPUs may have sent ACKs of this message in the meantime, so calculate it again
    __u32 trigger = trigger_for(m, h->received);

    if (!late && !may_go(m, trigger, now, retry)) {
        if (*retry > deadline)
            *retry = deadline;
        return NULL;
    }
    grant(m, h->id, trigger, h->received, now);
    expect(q, index, m, h->id, now);
    __sync_fetch_and_add(&shared.delayed_acks, 1);
    if (now - h->time > shared.max_delay_ns)
        shared.max_delay_ns = now - h->time;
    return take(q, index, h, sch);
}

// The kernel asks this queue for the next packet: after an enqueue, after each packet that
// it has sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_dequeue, struct Qdisc *sch)
{
    __u32 index = index_of(sch);
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    struct sk_buff *skb;
    __u64 retry = 0;

    if (!q)
        return NULL;
    skb = next_ack(q, index, sch, &retry);
    if (skb)
        return skb;
    if (q->len)
        return pop(q, index, sch); // the kernel asks again after this packet, so we need no timer
    if (retry)
        bpf_qdisc_watchdog_schedule(sch, retry, 0);
    return NULL;
}

// Baseline: empty queues that send every packet at once, in order
SEC("struct_ops")
int BPF_PROG(mq_empty_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u32 index = index_of(sch);
    struct queue *q = bpf_map_lookup_elem(&queues, &index);

    if (!q) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    return push(q, index, skb, sch, to_free);
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_empty_dequeue, struct Qdisc *sch)
{
    __u32 index = index_of(sch);
    struct queue *q = bpf_map_lookup_elem(&queues, &index);

    return q ? pop(q, index, sch) : NULL;
}

// Nothing to prepare: the maps are empty at first, and mq_reset empties them again
SEC("struct_ops")
int BPF_PROG(mq_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    return 0;
}

// Drop everything in this queue. The kernel calls this when it removes the queue, and also
// each time another one is attached.
SEC("struct_ops")
void BPF_PROG(mq_reset, struct Qdisc *sch)
{
    __u32 index = index_of(sch);
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    struct sk_buff *skb;
    int i;

    if (!q)
        return;
    bpf_for(i, 0, QUEUE_SIZE) {
        if (!q->len)
            break;
        skb = pop(q, index, sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    bpf_for(i, 0, MAX_MSGS) {
        struct held_ack *h = held_ack(index, i);

        if (!h || !h->used)
            continue;
        skb = take(q, index, h, sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    sch->q.qlen = 0;
}

// Nothing to do: the kernel has called mq_reset before
SEC("struct_ops")
void BPF_PROG(mq_destroy, struct Qdisc *sch)
{
}

// Register the functions as qdiscs. sched_attach in ack_sched.h attaches them by their id.
SEC(".struct_ops")
struct Qdisc_ops ack_mq_prio = {
    .id = "ack_mq_prio",
    .enqueue = (void *)mq_enqueue,
    .dequeue = (void *)mq_dequeue,
    .init = (void *)mq_init,
    .reset = (void *)mq_reset,
    .destroy = (void *)mq_destroy,
};

SEC(".struct_ops")
struct Qdisc_ops ack_mq_empty = {
    .id = "ack_mq_empty",
    .enqueue = (void *)mq_empty_enqueue,
    .dequeue = (void *)mq_empty_dequeue,
    .init = (void *)mq_init,
    .reset = (void *)mq_reset,
    .destroy = (void *)mq_destroy,
};
