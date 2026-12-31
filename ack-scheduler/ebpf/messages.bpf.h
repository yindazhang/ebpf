// Shared by the Priority schedulers (single_queue, multi_queue): which messages we schedule, how
// far they are, which ACKs are held, and when an ACK may go (may_go).
//
// Only one of them is attached at a time, so they share the maps too. The one-queue version uses
// only queue 0. It needs no atomic operations, but they do no harm.
#pragma once

#include "common.bpf.h"

#define MAX_QUEUES 128
#define LATE_RTTS 5 // stop waiting for data that is late by more than this many minimum RTTs, see expect

// State shared by all queues, if there are several. Each number has its own cache line, so that a CPU that
// changes one does not slow down CPUs that use another.
struct {
    __u64 link_free __attribute__((aligned(64))); // when the link has carried the traffic triggered so far
    __u32 active[8] __attribute__((aligned(64))); // messages that still need ACKs, at each of 8 levels of progress
    __u32 numbered __attribute__((aligned(64)));  // message numbers used at least once
    __u32 cleaned;                                // messages checked by clean_up so far
    __u64 next_cleanup;                           // when clean_up checks the next ones
    __u64 delayed_acks __attribute__((aligned(64)));
    __u64 max_delay_ns;
} shared __weak;

// The messages that we schedule work like a cache with MAX_MSGS places:
//  - admit: a message gets a place when we see its first ACK. If no place is free, its ACKs are
//    sent without scheduling, and we try again at its next ACK.
//  - evict: it loses the place only when it is complete, when its connection closes, or when no
//    data has arrived for STALE_NS. So new messages never push out active ones.
//
// Every message has a number. number % MAX_MSGS is its place. The next message in the same place
// gets a number that is larger by MAX_MSGS, so an ACK of the old one is not taken for a new one.

// Finds the number of the message that a connection is sending
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_MSGS);
    __type(key, struct flow_key);
    __type(value, __u32);
} flows __weak SEC(".maps");

// Numbers for new messages, one for each free place. First in, first out.
struct {
    __uint(type, BPF_MAP_TYPE_QUEUE);
    __uint(max_entries, MAX_MSGS);
    __type(value, __u32);
} free_numbers __weak SEC(".maps");

// A place. granted - received is what is still on its way to us.
struct msg {
    __u32 id;            // number of the message, 0 if the place is free
    __u32 start;         // sequence number of its first byte
    __u32 received;      // message bytes that have arrived
    __u32 granted;       // message bytes that released ACKs allow the sender to send
    __u32 released;      // message bytes that released ACKs acknowledge
    bool starting;       // the first message of the connection, so its window still grows
    __u64 last;          // when data last arrived
    __u64 due;           // when all bytes that it was granted should have arrived
    struct flow_key key; // its connection
    __u32 counted;       // its counter in shared.active, plus 1. 0 if it is not counted
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_MSGS);
    __type(key, __u32);
    __type(value, struct msg);
} msgs __weak SEC(".maps");

// Messages ranked by progress. All have the same size, so the one with the most bytes received is
// the closest to completion.
struct ranking {
    __u64 levels;           // which levels have messages
    struct set set[LEVELS]; // the messages at each level
};

// The queues. The kernel holds the lock of a queue while it runs the functions below.
struct queue {
    __u32 out, len;      // ring buffer of packets that may go at once (multi-queue)
    __u32 oldest, newest; // list of held ACKs, in the order in which they must go
    __u32 due_out, due_len; // ring buffer in `expected`
    struct ranking held; // messages with a held ACK
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES);
    __type(key, __u32);
    __type(value, struct queue);
} queues __weak SEC(".maps");

// Messages that were granted bytes, in the order in which these should arrive: a ring buffer of
// MAX_MSGS entries for each queue
struct expected {
    __u64 due;
    __u32 id;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * MAX_MSGS);
    __type(key, __u32);
    __type(value, struct expected);
} expected __weak SEC(".maps");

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
} held_acks __weak SEC(".maps");

// The place for the held ACK of a message in this queue
static __always_inline struct held_ack *held_ack(__u32 index, __u32 id)
{
    __u32 key = index * MAX_MSGS + id % MAX_MSGS;

    return bpf_map_lookup_elem(&held_acks, &key);
}

static __always_inline void rank_add(struct ranking *r, __u32 id, __u32 level)
{
    level %= LEVELS;
    set_add(&r->set[level], id);
    r->levels |= 1ULL << level;
}

static __always_inline void rank_remove(struct ranking *r, __u32 id, __u32 level)
{
    level %= LEVELS;
    set_remove(&r->set[level], id);
    if (!r->set[level].groups)
        r->levels &= ~(1ULL << level);
}

// The highest level in use. Only if there is any.
static __always_inline __u32 best_level(struct ranking *r)
{
    return 63 - __builtin_clzll(r->levels ?: 1);
}

// The place of the message closest to completion. Only if there is any.
static __always_inline __u32 rank_best(struct ranking *r)
{
    __u32 level = best_level(r);
    barrier_var(level); // keep the bounds checks (%) below, which the kernel requires
    struct set *s = &r->set[level % LEVELS];

    return set_first(s);
}

// The place of a message
static __always_inline struct msg *msg_of(__u32 id)
{
    __u32 key = id % MAX_MSGS;

    return bpf_map_lookup_elem(&msgs, &key);
}

// Raise a number to `target`, while other CPUs may raise it too. It never goes down.
// Returns by how much this CPU raised it, so that every byte is counted by only one CPU.
// 0 if the number is already high enough, or if another CPU was faster.
static __always_inline __u32 raise(__u32 *number, __u32 target)
{
    __u32 old = *(volatile __u32 *)number;

    if (target <= old || __sync_val_compare_and_swap(number, old, target) != old)
        return 0;
    return target - old;
}

// Make a number available for a new message
static __always_inline void free_number(__u32 id)
{
    bpf_map_push_elem(&free_numbers, &id, BPF_ANY);
}

// An ACK was held for this long. Defined by each scheduler, for its statistics.
static __always_inline void count_delay(__u64 ns);

// The progress of a message in 8 levels, which all queues can compare
static __always_inline __u32 coarse_level(struct msg *m)
{
    return level_of(m->received) / (LEVELS / 8);
}

// Move a message to another counter in shared.active, or to none (0)
static __always_inline void count_at(struct msg *m, __u32 to)
{
    __u32 from = __sync_lock_test_and_set(&m->counted, to); // writes `to`, returns what it was

    if (from == to)
        return;
    if (from)
        __sync_fetch_and_add(&shared.active[(from - 1) % 8], -1);
    if (to)
        __sync_fetch_and_add(&shared.active[(to - 1) % 8], 1);
}

// Count a message at its level, as long as it needs more ACKs. Without that condition, a message
// that only waits for its last bytes would hold back the others for nothing.
static __always_inline void count_active(struct msg *m, __u32 id)
{
    __u32 to = m->granted < msg_size ? coarse_level(m) + 1 : 0;

    if (to != m->counted)
        count_at(m, to);
    if (m->id != id) // another CPU has evicted it at the same time
        count_at(m, 0);
}

// A message is good if no message that still needs ACKs is at a higher level
static __always_inline bool is_good(struct msg *m)
{
    __u32 best = 0, i;

    for (i = 1; i < 8; i++)
        if (*(volatile __u32 *)&shared.active[i])
            best = i;
    return coarse_level(m) >= best;
}

// Take the place away from a message. If several CPUs try this at once, only one succeeds.
static __always_inline void evict(struct msg *m, __u32 id)
{
    if (__sync_val_compare_and_swap(&m->id, id, 0) != id)
        return;
    count_at(m, 0);
    bpf_map_delete_elem(&flows, &m->key);
    id += MAX_MSGS;
    free_number(id >= MAX_MSGS ? id : id + MAX_MSGS); // after 4 billion messages, skip 0
}

// Give the message that a connection is sending a place, if one is free. Sets `id` to its number,
// and returns the place, or NULL.
//
// The connection may have sent other messages before, or part of this one. So we ask TCP how
// many bytes it has received. Every msg_size bytes, a new message starts.
static __always_inline struct msg *admit(struct sk_buff *skb, struct flow_key *key, __u64 now, __u32 *id)
{
    struct sock *sk = skb->sk;
    __u32 bytes, next;
    __u64 total;
    struct msg *m;

    if (!sk || sk->__sk_common.skc_state != TCP_ESTABLISHED)
        return NULL;
    next = BPF_CORE_READ((struct tcp_sock *)sk, rcv_nxt);
    total = BPF_CORE_READ((struct tcp_sock *)sk, bytes_received);
    bytes = total % msg_size; // of the current message
    if (!bytes)
        return NULL; // no data yet, or complete

    // First use every number once, then those of evicted messages
    if (shared.numbered < MAX_MSGS) {
        *id = MAX_MSGS + __sync_fetch_and_add(&shared.numbered, 1);
        if (*id >= 2 * MAX_MSGS)
            return NULL;
    } else if (bpf_map_pop_elem(&free_numbers, id)) {
        return NULL; // no place is free
    }
    m = msg_of(*id);
    if (!m)
        return NULL;
    m->start = next - bytes;
    m->received = m->granted = m->released = 0;
    m->starting = total == bytes;
    m->last = now;
    m->key = *key;
    m->id = *id;
    if (bpf_map_update_elem(&flows, key, id, BPF_NOEXIST)) { // another CPU was faster
        m->id = 0;
        free_number(*id);
        return NULL;
    }
    return m;
}

// Evict messages that are idle: no data for STALE_NS. Maybe the sender pauses, or it has reset the
// connection, which we do not see. We check 64 places at a time, so that no queue is blocked for
// long, and all of them once per STALE_NS.
static __always_inline void clean_up(__u64 now)
{
    __u64 next = shared.next_cleanup, interval = STALE_NS / (MAX_MSGS / 64);
    __u32 first, i;

    if (now < next || __sync_val_compare_and_swap(&shared.next_cleanup, next, now + interval) != next)
        return;
    first = __sync_fetch_and_add(&shared.cleaned, 64);
    bpf_for(i, 0, 64) {
        struct msg *m = msg_of(first + i);
        __u32 id = m ? m->id : 0;

        // Another CPU may have set `last` after we read the time, so it can be above `now`
        if (m && id && (__s64)(now - m->last) >= (__s64)STALE_NS)
            evict(m, id);
    }
}

// Book time on the link for traffic that we let a sender send. At 100 Gb/s, 40 KB take 3.2 us.
// If link_free is in the past, the link was idle, and we start from now: idle time is lost,
// it does not allow a larger burst later.
static __always_inline void reserve(__u32 bytes, __u64 now)
{
    __u64 free = shared.link_free;

    if (free < now)
        __sync_val_compare_and_swap(&shared.link_free, free, now);
    __sync_fetch_and_add(&shared.link_free, time_on_link(bytes));
}

// Find the message that an ACK belongs to, and record the progress of the message.
//
// An ACK for n bytes tells us that n bytes have arrived. So we learn about arriving data
// here, without looking at incoming packets. Returns NULL for all other packets, which are
// not delayed. Sets `id` (message number), `received` (bytes that the ACK acknowledges) and
// `data` (the packet also carries data).
static __always_inline struct msg *classify(struct sk_buff *skb, __u64 now, __u32 *id, __u32 *received,
                                            bool *data)
{
    struct ack ack;
    struct msg *m;
    __u32 *found, bytes;

    if (!parse_ack(skb, &ack))
        return NULL;
    found = bpf_map_lookup_elem(&flows, &ack.key);
    if (ack.syn) { // new connection: forget an older one with the same address and port
        m = found ? msg_of(*found) : NULL;
        if (m)
            evict(m, *found);
        return NULL;
    }
    if (found) {
        *id = *found;
        m = msg_of(*id);
    } else {
        m = ack.end ? NULL : admit(skb, &ack.key, now, id);
    }
    if (!m || m->id != *id)
        return NULL; // not scheduled, or just evicted

    bytes = ack.number - m->start;
    if ((__s32)bytes <= 0)
        return NULL; // an old ACK, for an earlier message
    if (bytes > msg_size || ack.end)
        bytes = msg_size; // complete, or given up

    // The sender starts with a full first window. Later, more may arrive than we estimated.
    bool first = !m->granted;
    __u32 granted = raise(&m->granted, first && bytes < initial_window ? initial_window : bytes);
    __u32 arrived = raise(&m->received, bytes);

    if (arrived)
        m->last = now;

    if (first && granted > bytes)
        reserve(granted - bytes, now); // the rest of the first packets
    count_active(m, *id);

    *received = bytes;
    *data = ack.data || ack.end; // TCP also counts the end of a connection as a byte of data
    return m;
}

// Remember when the bytes granted to a message should have arrived: when the link has carried
// everything planned, plus a few RTTs because data can be late.
static __always_inline void expect(struct queue *q, __u32 index, struct msg *m, __u32 id, __u64 now)
{
    __u32 key = index * MAX_MSGS + (q->due_out + q->due_len) % MAX_MSGS;
    struct expected *e = q->due_len < MAX_MSGS ? bpf_map_lookup_elem(&expected, &key) : NULL;
    __u64 free = shared.link_free;

    if (!e || m->granted <= m->received)
        return;
    e->due = m->due = (free > now ? free : now) + LATE_RTTS * (__u64)min_rtt_ns;
    e->id = id;
    q->due_len++;
}

// Bytes that have not arrived by then probably do not exist: the sender has no more data, or a smaller
// window than we thought. Stop counting them. They may also still wait in the switch, mostly on open
// connections. If they arrive after all, classify counts them.
static __always_inline void correct(struct queue *q, __u32 index, __u64 now)
{
    int i;

    bpf_for(i, 0, 64) {
        __u32 key = index * MAX_MSGS + q->due_out % MAX_MSGS;
        struct expected *e = q->due_len ? bpf_map_lookup_elem(&expected, &key) : NULL;
        struct msg *m;

        if (!e || e->due > now)
            break;
        q->due_out++;
        q->due_len--;
        m = msg_of(e->id);
        if (!m || m->id != e->id || m->due > now)
            continue; // complete, or it was granted more bytes since then

        __u32 granted = m->granted, received = m->received;

        if (granted > received)
            __sync_val_compare_and_swap(&m->granted, granted, received);
    }
}

// How many bytes does an ACK for `received` bytes let the sender send?
//
// For the first message of a connection, trigger_of knows the window, because every connection
// starts in the same way. Later, each connection has a different window, which we cannot see. But
// then it hardly changes, so the sender sends as many new bytes as we newly acknowledge.
static __always_inline __u32 trigger_for(struct msg *m, __u32 received)
{
    __u32 granted = m->granted, released = m->released, left, fresh;

    if (m->starting)
        return trigger_of(granted, received);
    left = granted < msg_size ? msg_size - granted : 0;
    fresh = received > released ? received - released : 0;
    return fresh < left ? fresh : left;
}

// Record that an ACK is released: the bytes that it triggers are now on their way, and
// need time on the link
static __always_inline void grant(struct msg *m, __u32 id, __u32 trigger, __u32 received, __u64 now)
{
    raise(&m->released, received);

    // Another CPU may have granted bytes since we calculated `trigger`. Never count more than the
    // message has.
    __u32 target = m->granted + trigger;
    __u32 granted = trigger ? raise(&m->granted, target < msg_size ? target : msg_size) : 0;

    if (!granted)
        return;
    reserve(granted, now);
    count_active(m, id);
}

// Put a held ACK into the ranking
static __always_inline void rank_held(struct queue *q, struct held_ack *h)
{
    __u32 level = h->level % LEVELS;

    rank_add(&q->held, h->id, level);
}

// Take it out of the ranking again
static __always_inline void unrank_held(struct queue *q, struct held_ack *h)
{
    __u32 level = h->level % LEVELS;

    rank_remove(&q->held, h->id, level);
}

// Add a newly held ACK to the end of the list, before it is ranked. All ACKs may be held
// equally long, so the first one in the list is always the first that must go.
static __always_inline void list_add(struct queue *q, __u32 index, struct held_ack *h)
{
    struct held_ack *last = q->held.levels ? held_ack(index, q->newest) : NULL;

    if (last)
        last->next = h->id;
    else
        q->oldest = h->id; // the list was empty
    h->prev = q->newest;
    q->newest = h->id;
}

// Connect its neighbours in the list with each other
static __always_inline void list_remove(struct queue *q, __u32 index, struct held_ack *h)
{
    struct held_ack *prev = h->id == q->oldest ? NULL : held_ack(index, h->prev);
    struct held_ack *next = h->id == q->newest ? NULL : held_ack(index, h->next);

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
static __always_inline struct sk_buff *take(struct queue *q, __u32 index, struct held_ack *h, struct Qdisc *sch)
{
    unrank_held(q, h);
    list_remove(q, index, h);
    h->used = 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&h->skb, NULL);
}

// Hold an ACK. If the message already holds one, the new one replaces it, but keeps its time and its
// place in the list, so that the limit of max_hold() still works.
static __always_inline int hold(struct queue *q, __u32 index, struct held_ack *h, struct msg *m, __u32 id,
                                __u32 received, struct sk_buff *skb, __u64 now, struct Qdisc *sch,
                                struct bpf_sk_buff_ptr *to_free)
{
    if (h->used) {
        unrank_held(q, h);
    } else {
        h->time = now;
        h->id = id;
        h->used = 1;
        list_add(q, index, h);
        sch->q.qlen++;
    }
    h->received = received;
    h->level = level_of(m->received);
    rank_held(q, h);
    skb = bpf_kptr_xchg(&h->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // the one that it replaces
    return NET_XMIT_SUCCESS;
}

// The limiter: may an ACK that triggers `trigger` bytes go now? If not, `retry` is the time to ask again.
//
// It uses only the planned work: the time that the link still needs for everything that ACKs have
// triggered so far (link_free - now, see reserve). This is also how much data is buffered, as time. Like
// three colors:
//   green   no planned work: the link would run empty, so every ACK may go
//   yellow  up to t: only ACKs of good messages may go
//   red     more than t: none may go
// So worse messages only fill the link when the good ones leave room. The bytes of this ACK do not count,
// so a single ACK may book more than t, but then the next one waits longer. On average, ACKs trigger no
// more than the link can carry.
//
// If an ACK would have to wait for less than t / 16 (about 2 us if t is 33 us), it goes now. So we need no timers
// that are too short to be worth it, and the link is not idle because a timer fires late.
//
// Checking and counting (grant) are separate steps. With several queues there is no lock between them, so
// two CPUs may both see room and both send. The plan may be exceeded a little, but no CPU has to wait.
static __always_inline bool may_go(struct msg *m, __u32 trigger, __u64 now, __u64 *retry)
{
    __u64 free, until;

    if (!trigger)
        return true;
    free = *(volatile __u64 *)&shared.link_free; // read it once, other CPUs may change it
    until = now + (is_good(m) ? burst_ns : 0);
    if (free <= until + burst_ns / 16)
        return true;
    *retry = now + (free - until);
    return false;
}

// May a new ACK go at once? Not if this queue holds an ACK of a better message, or if other packets are
// queued (`others`). Then it is held, even if it may go: dequeue sends the best ACK first, and the other
// packets last. Packets with data of ours, and ACKs that trigger nothing, always go.
static __always_inline bool may_go_first(struct queue *q, struct msg *m, __u32 trigger, bool data, bool others,
                                         __u64 now)
{
    __u64 retry;

    if (data || !trigger)
        return true;
    if (others || (q->held.levels && best_level(&q->held) > level_of(m->received)))
        return false;
    return may_go(m, trigger, now, &retry);
}

// Take the best held ACK of this queue, if it may go now. If not, `retry` is the time to look again.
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
        return take(q, index, h, sch); // its message has lost its place: this ACK triggers nothing

    // Other ACKs of this message may have been sent in the meantime, so calculate it again
    __u32 trigger = trigger_for(m, h->received);

    if (!late && !may_go(m, trigger, now, retry)) {
        if (*retry > deadline)
            *retry = deadline;
        return NULL;
    }
    grant(m, h->id, trigger, h->received, now);
    expect(q, index, m, h->id, now);
    count_delay(now - h->time);
    return take(q, index, h, sch);
}
