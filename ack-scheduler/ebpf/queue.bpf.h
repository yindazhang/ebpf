// The queue of each CPU. A packet in it is in one of two places:
//   packets    may go now: first in, first out (push, pop)
//   held_acks  has to wait: ranked, and in a list, oldest first (hold, take, best_ack, oldest_ack)
// It also has a list of data that should arrive soon (expect, next_expected, drop_expected).
//
// The kernel holds the lock of a queue while it runs our functions, so only one CPU at a time changes it.
#pragma once

#include "ranking.bpf.h"

struct queue {
    __u32 index;            // its number
    __u32 out, len;         // ring buffer in `packets`
    __u32 oldest, newest;   // list of held ACKs, in the order in which they must go
    __u32 due_out, due_len; // ring buffer in `expected`
    struct ranking held;    // messages with a held ACK
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES);
    __type(key, __u32);
    __type(value, struct queue);
} queues SEC(".maps");

// Our data for this queue. sched_attach stores the number in the handle when it attaches the queue.
static __always_inline struct queue *queue_of(struct Qdisc *sch)
{
    __u32 index = ((sch->handle >> 16) - FIRST_HANDLE) % MAX_QUEUES;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);

    if (q)
        q->index = index;
    return q;
}

// ---- Packets that may go now ----

// A place in a map that can hold one packet
struct packet {
    struct sk_buff __kptr *skb;
};

// A ring buffer of QUEUE_SIZE entries for each queue
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * QUEUE_SIZE);
    __type(key, __u32);
    __type(value, struct packet);
} packets SEC(".maps");

// Add a packet to the end of those that may go now. Drops it if there is no space.
static __always_inline int push(struct queue *q, struct sk_buff *skb, struct Qdisc *sch,
                                struct bpf_sk_buff_ptr *to_free)
{
    __u32 key = q->index * QUEUE_SIZE + (q->out + q->len) % QUEUE_SIZE;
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
static __always_inline struct sk_buff *pop(struct queue *q, struct Qdisc *sch)
{
    __u32 out = q->out % QUEUE_SIZE;
    __u32 key = q->index * QUEUE_SIZE + out;
    struct packet *p = q->len ? bpf_map_lookup_elem(&packets, &key) : NULL;

    if (!p)
        return NULL;
    // Start over when the queue is empty, to reuse memory that is still in the cache
    q->len--;
    q->out = q->len ? out + 1 : 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&p->skb, NULL);
}

// ---- ACKs that have to wait ----

// ACKs are cumulative, so a queue holds only the newest one of each message. Every message has its
// own place in every queue.
struct held_ack {
    struct sk_buff __kptr *skb;
    __u64 time;     // since when ACKs of this message have been held
    __u32 id;       // message number
    __u32 received; // message bytes that the ACK acknowledges
    __u32 level;    // position in the ranking
    __u32 used;
    __u32 prev, next; // the messages before and after it in the list of held ACKs
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * MAX_MSGS);
    __type(key, __u32);
    __type(value, struct held_ack);
} held_acks SEC(".maps");

// The place for the held ACK of a message in this queue
static __always_inline struct held_ack *held_ack(struct queue *q, __u32 id)
{
    __u32 key = q->index * MAX_MSGS + id % MAX_MSGS;

    return bpf_map_lookup_elem(&held_acks, &key);
}

// Add a newly held ACK to the end of the list, before it is ranked. All ACKs may be held
// equally long, so the first one in the list is always the first that must go.
static __always_inline void list_add(struct queue *q, struct held_ack *h)
{
    struct held_ack *last = q->held.levels ? held_ack(q, q->newest) : NULL;

    if (last)
        last->next = h->id;
    else
        q->oldest = h->id; // the list was empty
    h->prev = q->newest;
    q->newest = h->id;
}

// Connect its neighbours in the list with each other
static __always_inline void list_remove(struct queue *q, struct held_ack *h)
{
    struct held_ack *prev = h->id == q->oldest ? NULL : held_ack(q, h->prev);
    struct held_ack *next = h->id == q->newest ? NULL : held_ack(q, h->next);

    if (prev)
        prev->next = h->next;
    else
        q->oldest = h->next;
    if (next)
        next->prev = h->prev;
    else
        q->newest = h->prev;
}

// Take a held ACK out of this queue, to send or drop it
static __always_inline struct sk_buff *take(struct queue *q, struct held_ack *h, struct Qdisc *sch)
{
    rank_remove(&q->held, h->id, h->level);
    list_remove(q, h);
    h->used = 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&h->skb, NULL);
}

// Hold an ACK of message `id`, which acknowledges `received` bytes, and rank it at this level. If the message already
// holds one, the new one replaces it, but keeps its time and its place in the list, so that no message
// waits longer than allowed.
static __always_inline int hold(struct queue *q, struct held_ack *h, __u32 id, __u32 level, __u32 received,
                                struct sk_buff *skb, __u64 now, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    if (h->used) {
        rank_remove(&q->held, h->id, h->level);
    } else {
        h->time = now;
        h->id = id;
        h->used = 1;
        list_add(q, h);
        sch->q.qlen++;
    }
    h->received = received;
    h->level = level;
    rank_add(&q->held, h->id, h->level);
    skb = bpf_kptr_xchg(&h->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // the one that it replaces
    return NET_XMIT_SUCCESS;
}

// The ACK that has waited longest, or NULL if none waits
static __always_inline struct held_ack *oldest_ack(struct queue *q)
{
    return q->held.levels ? held_ack(q, q->oldest) : NULL;
}

// The ACK with the highest level, or NULL if none waits
static __always_inline struct held_ack *best_ack(struct queue *q)
{
    return q->held.levels ? held_ack(q, rank_best(&q->held)) : NULL;
}

// Does an ACK with a higher level wait?
static __always_inline bool better_waits(struct queue *q, __u32 level)
{
    return q->held.levels && best_level(&q->held) > level;
}

// ---- Data that should arrive soon ----

// Data of message `id` should arrive until `due`
struct expected {
    __u64 due;
    __u32 id;
};

// A ring buffer of MAX_MSGS entries for each queue
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * MAX_MSGS);
    __type(key, __u32);
    __type(value, struct expected);
} expected SEC(".maps");

// Add an entry. `due` must not be earlier than that of the entry before. Returns false if there is no space.
static __always_inline bool expect(struct queue *q, __u32 id, __u64 due)
{
    __u32 key = q->index * MAX_MSGS + (q->due_out + q->due_len) % MAX_MSGS;
    struct expected *e = q->due_len < MAX_MSGS ? bpf_map_lookup_elem(&expected, &key) : NULL;

    if (!e)
        return false;
    e->due = due;
    e->id = id;
    q->due_len++;
    return true;
}

// The entry that is due first, or NULL
static __always_inline struct expected *next_expected(struct queue *q)
{
    __u32 key = q->index * MAX_MSGS + q->due_out % MAX_MSGS;

    return q->due_len ? bpf_map_lookup_elem(&expected, &key) : NULL;
}

// Remove it. Only if there is one.
static __always_inline void drop_expected(struct queue *q)
{
    q->due_out++;
    q->due_len--;
}
