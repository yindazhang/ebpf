// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
//
// This is a queueing discipline (qdisc) on the receiver's network card. An ACK waits until
// the link has room for the traffic that it triggers, even without congestion:
//  1. An ACK that triggers no traffic goes at once.
//  2. The others may book the link only a short time t ahead.
//  3. Priority: ACKs of worse messages wait until the link has no planned work left.
// See time_to_wait in policy.bpf.h.
//
// Every hardware queue of the network card has its own instance, with its own lock. Linux sends a packet
// through the queue of the CPU that it runs on, so CPUs send ACKs in parallel.
//
// A queue ranks its own ACKs exactly. To compare them with other queues, it uses `active` (link.bpf.h), which
// may be slightly out of date. So sometimes an ACK goes a little too early or too late.
//
// This file has the functions that the kernel calls, also those of a baseline that sends everything at once
// (ack_mq_empty). It connects the other files, which do not know each other:
//   policy    the decision: how long does an ACK have to wait?
//   progress  one message: what has arrived, and what does an ACK trigger?
//   messages  the table of messages
//   queue     for each CPU: packets that may go now, and ACKs that wait, in the order of ranking
//   link      what all CPUs share: the planned work, and who competes
//   thrift    finds the messages in the data that arrives, and their sizes
//   packet    reads headers
//   config    all settings
//   kernel    what we use of the kernel, and how a qdisc works
// Only three of them use another one: queue uses ranking, progress uses the message of messages, and thrift uses
// packet.
#include "link.bpf.h"
#include "packet.bpf.h"
#include "policy.bpf.h"
#include "progress.bpf.h"
#include "queue.bpf.h"
#include "thrift.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// What happens to a message:
//
//   read_data    next_message    a message starts in this packet: how large is it?
//                add_message     schedule it
//
// What happens to an ACK:
//
//   limit_window window_for      announce only as much as the ACK should trigger
//   mq_enqueue   find_message    which message is it for?
//                record_arrival  how far is that message now?
//                must_wait       no:  release (book what it triggers) and push (send it now)
//                                yes: hold
//   mq_dequeue   check_late      give up on data that should have arrived
//                next_ack        does the best waiting ACK, or one that has waited too long, go now?
//                                yes: release, take, and send it
//                pop             otherwise send the packets that may go now. Nothing there: set a
//                                timer to look again
//
// Waiting ACKs come first, so that other traffic of this node cannot block them. All other
// packets, also those that carry data on our connections, never wait.

// Statistics
__u64 delayed_acks __attribute__((aligned(64)));
__u64 max_delay_ns;

// Remove a message from the table, and from the competition
static __always_inline void forget(struct msg *m, __u32 id)
{
    if (remove_message(m, id))
        compete(&m->counted, 0);
}

// Let a message compete at its present level
static __always_inline void update_competition(struct msg *m, __u32 id)
{
    compete(&m->counted, competing_level(m));
    if (!live_message(id)) // another CPU has removed it at the same time
        compete(&m->counted, 0);
}

// Forget the message that a connection has sent so far
static __always_inline void forget_connection(__u64 conn)
{
    __u32 id;
    struct msg *m = find_message(conn, &id);

    if (m)
        forget(m, id);
}

// How long does an ACK for `received` bytes of this message have to wait? 0: it may go now
static __always_inline __u64 wait_of(struct msg *m, __u32 received, __u64 now)
{
    return time_to_wait(trigger_for(m, received), planned_work(now), is_best(level_of(m->size - m->received) + 1));
}

// Does a new ACK have to wait? Also if a better one waits in this queue, or if other packets are queued: dequeue
// sends the best ACK first, and the other packets last. Packets with data of ours, and ACKs that trigger nothing,
// never wait.
static __always_inline bool must_wait(struct queue *q, struct msg *m, struct ack *ack, __u32 received, __u64 now)
{
    if (ack->data || ack->end || !trigger_for(m, received))
        return false;
    return q->len || better_waits(q, level_of(m->size - received)) || wait_of(m, received, now);
}

// Release an ACK for `received` bytes: the bytes that it triggers are now on their way. They need time on the
// link, and should arrive when the link has carried everything planned, plus a few RTTs because data can be late.
static __always_inline void release(struct queue *q, struct msg *m, __u32 id, __u32 received, __u64 now)
{
    __u32 bytes = grant(m, received);
    __u64 due;

    if (received == m->size) { // complete
        forget(m, id);
        return;
    }
    if (bytes) {
        book(bytes, now);
        update_competition(m, id);
    }
    due = now + planned_work(now) + LATE_RTTS * (__u64)min_rtt_ns;
    if (expect(q, id, due))
        m->due = due;
}

// Look for data that is late. If a message can no longer use the link, it does not compete until data arrives.
// Returns when to look again, or 0 if we expect nothing.
static __always_inline __u64 check_late(struct queue *q, __u64 now)
{
    int i;

    bpf_for(i, 0, 64) {
        struct expected *e = next_expected(q);
        struct msg *m;

        if (!e)
            return 0;
        m = live_message(e->id);
        if (m && m->due == e->due) { // otherwise it is complete, or expects newer data
            if (e->due > now)
                return e->due;
            if (give_up(m))
                compete(&m->counted, 0);
        }
        drop_expected(q);
    }
    return now; // there may be more
}

// The ACK of this queue that goes next, if one may go now. If not, `retry` is the time to look again.
static __always_inline struct held_ack *next_ack(struct queue *q, __u64 now, __u64 *retry)
{
    struct held_ack *h = oldest_ack(q);
    __u64 deadline, wait;
    struct msg *m;

    if (!h)
        return NULL;
    // Safety net, in case our estimates are wrong (for example after packet loss): an ACK that has
    // waited for max_hold() goes first
    deadline = h->time + max_hold();
    if (now >= deadline)
        return h;

    h = best_ack(q);
    m = h ? live_message(h->id) : NULL;
    // Other ACKs of this message may have been sent in the meantime, so we calculate again how long it has to
    // wait. If the message is gone, its ACK triggers nothing.
    wait = m ? wait_of(m, h->received, now) : 0;
    if (!wait)
        return h;
    *retry = now + wait < deadline ? now + wait : deadline;
    return NULL;
}

// A packet has arrived from the network. We only look at it, to find the messages that start in it and their sizes.
SEC("tcx/ingress")
int read_data(struct __sk_buff *skb)
{
    struct segment seg;
    struct stream *s;
    int i;

    if (!parse_segment(skb, &seg))
        return TCX_NEXT;
    if (seg.syn) { // forget an older connection with the same address and port
        open_stream(&seg);
        forget_connection(seg.conn);
        return TCX_NEXT;
    }
    s = bpf_map_lookup_elem(&streams, &seg.conn);
    bpf_for(i, 0, 64) {
        if (!s || !next_message(s, skb, &seg))
            break;
        if (s->start + s->size - seg.seq <= seg.len)
            continue; // it has arrived completely, so there is nothing to schedule
        forget_connection(seg.conn);
        add_message(seg.conn, s->start, s->size, bpf_ktime_get_ns());
    }
    if (seg.end)
        bpf_map_delete_elem(&streams, &seg.conn);
    return TCX_NEXT; // let it pass
}

// We send a packet. Before it reaches the queue, make the window smaller that it announces: only as much as it should
// trigger. Never larger, because TCP may have no memory for more. The queue itself cannot change packets.
SEC("tcx/egress")
int limit_window(struct __sk_buff *skb)
{
    struct announced a;
    struct stream *s;
    __u32 window;
    __s32 received;

    if (!parse_announced(skb, &a))
        return TCX_NEXT;
    s = bpf_map_lookup_elem(&streams, &a.conn);
    if (!s)
        return TCX_NEXT;
    if (a.syn) {
        s->scale = window_scale(skb, &a);
        return TCX_NEXT;
    }
    if (!s->size || s->unknown)
        return TCX_NEXT;
    received = a.number - s->start;
    if (received < 0) // an old ACK, for the message before
        window = initial_window - received;
    else
        window = window_for(received < s->size ? received : s->size, s->size);
    window = (window + (1 << s->scale) - 1) >> s->scale; // round up, or the last packet would not fit
    if (window < a.window)
        set_window(skb, &a, window);
    return TCX_NEXT;
}

// TCP on this CPU sends a packet: send it now, or hold it
SEC("struct_ops")
int BPF_PROG(mq_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    struct queue *q = queue_of(sch);
    __u64 now = bpf_ktime_get_ns();
    struct sk_buff *old;
    struct held_ack *h;
    struct msg *m;
    struct ack ack;
    __u32 id = 0, received, more;

    if (!q) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    m = parse_ack(skb, &ack) ? find_message(ack.conn, &id) : NULL;
    if (!m)
        return push(q, skb, sch, to_free); // not an ACK of a message
    received = record_arrival(m, ack.number, ack.end, now, &more);
    h = held_ack(q, id);
    if (!received || !h)
        return push(q, skb, sch, to_free);
    if (more)
        book(more, now);
    update_competition(m, id);

    if (h->used && h->id != id) { // an ACK of an earlier message in the same place
        old = take(q, h, sch);
        if (old)
            push(q, old, sch, to_free);
    }
    if (must_wait(q, m, &ack, received, now)) // the kernel calls mq_dequeue next
        return hold(q, h, id, level_of(m->size - received), received, skb, now, sch, to_free);

    if (h->used) { // ACKs are cumulative: the new one makes the waiting one useless
        old = take(q, h, sch);
        if (old)
            bpf_qdisc_skb_drop(old, to_free);
    }
    release(q, m, id, received, now);
    return push(q, skb, sch, to_free);
}

// The kernel asks this queue for the next packet: after an enqueue, after each packet that
// it has sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_dequeue, struct Qdisc *sch)
{
    struct queue *q = queue_of(sch);
    __u64 now = bpf_ktime_get_ns(), retry = 0, late;
    struct held_ack *h;
    struct msg *m;

    if (!q)
        return NULL;
    late = check_late(q, now);
    h = next_ack(q, now, &retry);
    if (h) {
        m = live_message(h->id);
        if (m)
            release(q, m, h->id, h->received, now);
        __sync_fetch_and_add(&delayed_acks, 1);
        if (now - h->time > max_delay_ns)
            max_delay_ns = now - h->time;
        return take(q, h, sch);
    }
    if (q->len)
        return pop(q, sch); // the kernel asks again after this packet, so we need no timer
    if (late && (!retry || late < retry))
        retry = late;
    if (retry)
        bpf_qdisc_watchdog_schedule(sch, retry, 0);
    return NULL;
}

// Baseline: empty queues that send every packet at once, in order
SEC("struct_ops")
int BPF_PROG(mq_empty_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    struct queue *q = queue_of(sch);

    if (!q) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    return push(q, skb, sch, to_free);
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_empty_dequeue, struct Qdisc *sch)
{
    struct queue *q = queue_of(sch);

    return q ? pop(q, sch) : NULL;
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
    struct queue *q = queue_of(sch);
    struct sk_buff *skb;
    int i;

    if (!q)
        return;
    bpf_for(i, 0, QUEUE_SIZE) {
        if (!q->len)
            break;
        skb = pop(q, sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    bpf_for(i, 0, MAX_MSGS) {
        struct held_ack *h = held_ack(q, i);
        struct msg *m;

        if (!h || !h->used)
            continue;
        m = live_message(h->id);
        if (m)
            forget(m, h->id); // its ACK is lost, so it cannot compete
        skb = take(q, h, sch);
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
