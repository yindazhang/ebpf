// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
// Version 1: a single queue for all CPUs, which compares all messages exactly.
//
// This is a queueing discipline (qdisc) on the receiver's network card. An ACK waits until
// the link has room for the traffic that it triggers (limiter in common.bpf.h), even without
// congestion. Messages are served by priority: the one with the fewest bytes left, which can
// finish soonest, ignores the threshold of in-flight bytes. So it waits only if too much
// was triggered at once. The others get what is left, again fewest bytes left first. Those that are
// far behind may only fill the link when it could run empty (limit_of in messages.bpf.h).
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
//                May it go?   yes: grant (count these bytes) and push (send it now)
//                             no:  hold it in held_acks
//   ack_dequeue  next_ack     take the best held ACK. May it go now?
//                             yes: grant, take, and send it
//                pop          otherwise send the packets that may go now. Nothing there: set a
//                             timer to look again
//
// Held ACKs come first, so that other traffic of this node cannot block them. All other
// packets, also those that carry data on our connections, are never held.

// Statistics
__u64 delayed_acks;
__u64 max_delay_ns;

static struct ranking unfinished; // messages with data still to arrive

// Update the position of a message in `unfinished`, after data has arrived
static __always_inline void update_rank(struct msg *m, __u32 id)
{
    __u32 level = level_of(m->received);

    if (m->received >= msg_size || (m->ranked && m->level == level))
        return; // complete, so it will be evicted, or nothing has changed
    if (m->ranked)
        rank_remove(&unfinished, id, m->level);
    rank_add(&unfinished, id, level);
    m->level = level;
    m->ranked = true;
}

static __always_inline void forget(struct msg *m, __u32 id)
{
    if (m->ranked)
        rank_remove(&unfinished, id, m->level);
    m->ranked = false;
}

// How long must an ACK wait? There is less room for worse messages (limit_of in messages.bpf.h).
// The best of all unfinished messages, with or without a held ACK, ignores the bytes in flight.
static __always_inline __u64 wait_of(struct msg *m, __u32 trigger, bool best, __u64 now)
{
    return limiter(shared.link_free, best ? 0 : shared.in_flight, limit_of(m), trigger, now);
}

static __always_inline bool is_best(__u32 id)
{
    return unfinished.levels && rank_best(&unfinished) == id % MAX_MSGS;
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
    update_rank(m, id);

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
    bool best = is_best(id);

    // Most ACKs may go at once, if that does not overtake held ACKs or other packets. If other
    // packets are queued, hold the ACK instead: ack_dequeue sends it before them.
    if (data || !trigger ||
        ((best || !q->held.levels) && !queue_len && !wait_of(m, trigger, best, now))) {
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

// Take the best held ACK, if it may go now. If not, `retry` is the time to look again.
static __always_inline struct sk_buff *next_ack(struct queue *q, struct Qdisc *sch, __u64 *retry)
{
    struct held_ack *h = q->held.levels ? held_ack(0, q->oldest) : NULL;
    __u64 now, deadline, wait;
    bool late;

    if (!h)
        return NULL;
    now = bpf_ktime_get_ns();
    correct(q, 0, now);

    // Safety net, in case our estimates are wrong (for example after packet loss): an ACK that has
    // waited for max_hold() goes first
    deadline = h->time + max_hold();
    late = now >= deadline;
    if (!late)
        h = held_ack(0, rank_best(&q->held));

    struct msg *m = h ? msg_of(h->id) : NULL;

    if (!m)
        return NULL;
    if (m->id != h->id)
        return take(q, 0, h, sch); // its message has lost its place: this ACK triggers nothing

    // Of the held ACKs, this is the one of the message closest to completion. Only the very
    // closest message, with or without a held ACK, may go above the threshold.
    __u32 trigger = trigger_for(m, h->received);

    wait = trigger && !late ? wait_of(m, trigger, is_best(h->id), now) : 0;
    if (wait) {
        *retry = now + wait < deadline ? now + wait : deadline;
        return NULL;
    }
    grant(m, h->id, trigger, h->received, now);
    expect(q, 0, m, h->id, now);
    delayed_acks++;
    if (now - h->time > max_delay_ns)
        max_delay_ns = now - h->time;
    return take(q, 0, h, sch);
}

// The kernel asks for the next packet: after an enqueue, after each packet that it has
// sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(ack_dequeue, struct Qdisc *sch)
{
    __u32 index = 0;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    __u64 retry = 0;
    struct sk_buff *skb = q ? next_ack(q, sch, &retry) : NULL;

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
