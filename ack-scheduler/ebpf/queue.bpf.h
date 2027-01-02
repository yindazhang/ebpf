// The queue of each CPU. The kernel gives us a packet in mq_enqueue, but we can only send one in mq_dequeue, when the
// network card has room. In between, every packet is in one of two places:
//   held_acks  ACKs of connections that we know. They wait for their turn: in the queue ranking, and in a list, oldest
//              first (add_to_held_acks, take_from_held_acks)
//   mq_queue   all other packets. They only wait for the network card: first in, first out (add_to_mq_queue,
//              take_from_mq_queue)
// mq_dequeue looks at held_acks first.
//
// The kernel holds the lock of a queue while it runs our functions, so only one CPU at a time changes it.
#pragma once

#include "ranking.bpf.h"

// The state of one qdisc instance: each hardware queue of the network card has its own. It contains no packets, only
// where they are in the maps below. The name of each field starts with the name of its map.
struct qdisc_state {
    __u32 queue_index; // which hardware queue, set by mq_init

    // mq_queue, a ring buffer: the position of its oldest packet, and how many packets it has
    __u32 mq_queue_first, mq_queue_count;

    // held_acks, a list: the slots that have been in it longest and shortest, and how many it has
    __u32 held_acks_oldest_slot, held_acks_newest_slot, held_acks_count;

    // The same slots, ordered by priority
    struct queue_ranking ranking;
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES);
    __type(key, __u32);
    __type(value, struct qdisc_state);
} qdisc_states SEC(".maps");

// The number of the hardware queue of this qdisc. sched_attach stores it in the handle when it attaches the qdisc.
static __always_inline __u32 get_queue_index(struct Qdisc *sch)
{
    return ((sch->handle >> 16) - FIRST_HANDLE) % MAX_QUEUES;
}

// Our state of this qdisc
static __always_inline struct qdisc_state *get_qdisc_state(struct Qdisc *sch)
{
    __u32 index = get_queue_index(sch);

    return bpf_map_lookup_elem(&qdisc_states, &index);
}

// ---- mq_queue: all other packets between mq_enqueue and mq_dequeue ----

// One packet. The kernel lets us store it in a map only inside a structure.
struct mq_queue_entry {
    struct sk_buff __kptr *skb;
};

// A ring buffer of MQ_QUEUE_SIZE entries for each queue
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * MQ_QUEUE_SIZE);
    __type(key, __u32);
    __type(value, struct mq_queue_entry);
} mq_queue SEC(".maps");

// Add a packet to the end of mq_queue. Drops it if there is no space.
static __always_inline int add_to_mq_queue(struct qdisc_state *state, struct sk_buff *skb, struct Qdisc *sch,
                                           struct bpf_sk_buff_ptr *to_free)
{
    __u32 key = state->queue_index * MQ_QUEUE_SIZE + (state->mq_queue_first + state->mq_queue_count) % MQ_QUEUE_SIZE;
    struct mq_queue_entry *entry = state->mq_queue_count < MQ_QUEUE_SIZE ? bpf_map_lookup_elem(&mq_queue, &key) : NULL;

    if (!entry) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    skb = bpf_kptr_xchg(&entry->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // never happens: the entry was empty
    state->mq_queue_count++;
    sch->q.qlen++;
    return NET_XMIT_SUCCESS;
}

// Take the oldest packet out of mq_queue, or NULL if there is none
static __always_inline struct sk_buff *take_from_mq_queue(struct qdisc_state *state, struct Qdisc *sch)
{
    __u32 first = state->mq_queue_first % MQ_QUEUE_SIZE;
    __u32 key = state->queue_index * MQ_QUEUE_SIZE + first;
    struct mq_queue_entry *entry = state->mq_queue_count ? bpf_map_lookup_elem(&mq_queue, &key) : NULL;

    if (!entry)
        return NULL;
    // Start over when mq_queue is empty, to reuse memory that is still in the cache
    state->mq_queue_count--;
    state->mq_queue_first = state->mq_queue_count ? first + 1 : 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&entry->skb, NULL);
}

// ---- held_acks: ACKs of connections that we know, between mq_enqueue and mq_dequeue ----

// The newest ACK of a connection, until its turn comes. ACKs are cumulative, so there is only one for each connection,
// in the slot of the connection (see connection.bpf.h). Only packets that are nothing but an ACK may be here, because a
// newer one replaces them.
//
// All queues share the slots, because the ACKs of a connection can come through several queues. The first queue puts
// the slot in its list and its ranking. If another queue gets a newer ACK, it exchanges `skb`, and puts the slot in its
// own ranking too. Then the queue whose turn comes first sends the ACK, and the other one finds an empty slot. This
// needs no lock:
//   skb        changes only with bpf_kptr_xchg, which is atomic. So every packet is taken out exactly once
//   listed_by  changes only under the lock of the queue that has the slot in its list. 0 means none
//   The rest   changes only in that queue too, except peer and id. TCP sends only one ACK of a connection at a time, so
//              no two queues write them together
struct held_ack {
    struct sk_buff __kptr *skb; // NULL: nothing waits. The slot can still be in a list or ranking, which then skips it
    __u64 held_since;           // since when it is in the list, which is in this order
    __u64 peer;                 // connection
    __u32 id;                   // message number
    __u32 slot;                 // id % MAX_CONNECTIONS
    __u32 listed_by;            // the queue that has it in its list: queue_index + 1, or 0
    __u32 queue_level;          // its level in the ranking of that queue
    __u32 prev_slot, next_slot; // the slots before and after it in the list
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_CONNECTIONS);
    __type(key, __u32);
    __type(value, struct held_ack);
} held_acks SEC(".maps");

// The slot for the held ACK of a message, or of a connection
static __always_inline struct held_ack *get_held_ack_slot(__u32 id)
{
    __u32 slot = id % MAX_CONNECTIONS;

    return bpf_map_lookup_elem(&held_acks, &slot);
}

// Add a slot to the list and to the ranking of this queue
static __always_inline void add_to_held_list(struct qdisc_state *state, struct held_ack *held, __u32 level, __u64 now,
                                             struct Qdisc *sch)
{
    struct held_ack *last = state->held_acks_count ? get_held_ack_slot(state->held_acks_newest_slot) : NULL;

    held->slot = held->id % MAX_CONNECTIONS;
    held->held_since = now;
    if (last)
        last->next_slot = held->slot;
    else
        state->held_acks_oldest_slot = held->slot; // the list was empty
    held->prev_slot = state->held_acks_newest_slot;
    state->held_acks_newest_slot = held->slot;
    held->queue_level = level;
    add_to_queue_ranking(&state->ranking, held->slot, level);
    state->held_acks_count++;
    sch->q.qlen++;
    __sync_lock_test_and_set(&held->listed_by, state->queue_index + 1);
}

// Remove a slot from the list and from the ranking of this queue
static __always_inline void remove_from_held_list(struct qdisc_state *state, struct held_ack *held, struct Qdisc *sch)
{
    struct held_ack *prev, *next;

    prev = held->slot == state->held_acks_oldest_slot ? NULL : get_held_ack_slot(held->prev_slot);
    next = held->slot == state->held_acks_newest_slot ? NULL : get_held_ack_slot(held->next_slot);
    if (prev)
        prev->next_slot = held->next_slot;
    else
        state->held_acks_oldest_slot = held->next_slot;
    if (next)
        next->prev_slot = held->prev_slot;
    else
        state->held_acks_newest_slot = held->prev_slot;
    remove_from_queue_ranking(&state->ranking, held->slot, held->queue_level);
    state->held_acks_count--;
    sch->q.qlen--;
    __sync_lock_test_and_set(&held->listed_by, 0);
}

// Take an ACK out of its slot, to send or drop it. It must be the best one of this queue, or one in its list. NULL if
// another queue has already taken it. Only the queue that has the slot in its list can remove it from there, and it
// must do that first (see add_to_held_acks). Another queue only removes it from its own ranking.
static __always_inline struct sk_buff *take_from_held_acks(struct qdisc_state *state, struct held_ack *held,
                                                           struct Qdisc *sch)
{
    if (held->listed_by == state->queue_index + 1)
        remove_from_held_list(state, held, sch);
    else
        remove_from_queue_ranking(&state->ranking, held->slot, get_best_level_in_queue(&state->ranking));
    return bpf_kptr_xchg(&held->skb, NULL);
}

// Hold an ACK of message `id`, at this level. It replaces an older one of the connection, also if that waits in another
// queue. Then both queues can send the new one.
static __always_inline int add_to_held_acks(struct qdisc_state *state, struct held_ack *held, __u64 peer, __u32 id,
                                            __u32 level, struct sk_buff *skb, __u64 now, struct Qdisc *sch,
                                            struct bpf_sk_buff_ptr *to_free)
{
    held->peer = peer;
    held->id = id;
    if (held->listed_by == state->queue_index + 1 && !held->skb)
        remove_from_held_list(state, held, sch); // nothing waits there any more, so it goes to the end of the list
    if (READ_ONCE(held->listed_by) == 0) {
        add_to_held_list(state, held, level, now, sch);
    } else if (held->listed_by == state->queue_index + 1) {
        remove_from_queue_ranking(&state->ranking, held->slot, held->queue_level);
        held->queue_level = level;
        add_to_queue_ranking(&state->ranking, held->slot, level);
    } else { // in the list of another queue
        add_to_queue_ranking(&state->ranking, held->slot, level);
    }

    skb = bpf_kptr_xchg(&held->skb, skb);
    if (skb) {
        bpf_qdisc_skb_drop(skb, to_free); // the older one
    } else if (READ_ONCE(held->listed_by) == 0) {
        // The other queue has removed the slot from its list at the same time. Either it has also taken our ACK, and
        // sends it, or the ACK is still here, and we put the slot in our own list.
        skb = bpf_kptr_xchg(&held->skb, NULL);
        if (skb) {
            add_to_held_list(state, held, level, now, sch);
            skb = bpf_kptr_xchg(&held->skb, skb);
            if (skb)
                bpf_qdisc_skb_drop(skb, to_free); // never happens: the slot was empty
        }
    }
    return NET_XMIT_SUCCESS;
}
