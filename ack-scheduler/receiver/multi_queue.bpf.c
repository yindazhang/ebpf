// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
// Version 2: one queue for each CPU, which compares messages approximately.
//
// The rules are those of version 1 (single_queue.bpf.c), but every hardware queue of the
// network card has its own instance, with its own lock. So CPUs send ACKs in parallel.
//
// A queue orders its own held ACKs exactly. To compare them with the other queues, it
// reads the few numbers in `shared`, which all CPUs update without a lock. They may be
// slightly out of date, so sometimes an ACK goes a little too early or too late.
#include "common.bpf.h"

#define MAX_QUEUES 128
#define FIRST_HANDLE 0x100     // queue i has the qdisc handle FIRST_HANDLE + i (receiver.c)
#define QUEUE_SIZE 1024        // packets that may go at once, for each queue
#define MAX_MSGS 4096          // unfinished messages tracked at once
#define MIN_RETRY_NS 2000ULL   // wait at least this long before looking again

char LICENSE[] SEC("license") = "GPL";

// State shared by all queues. Each number has its own cache line.
struct {
    __s64 in_flight __attribute__((aligned(64))); // estimated bytes on their way to us
    __u64 link_free __attribute__((aligned(64))); // when the link has carried the traffic triggered so far
    __u64 leader __attribute__((aligned(64)));    // the message closest to completion (see rank_of)
    __u64 waiting __attribute__((aligned(64)));   // held ACKs at each of 8 levels of progress, 8 bits each
    __u32 messages __attribute__((aligned(64)));  // connections seen so far
    __u64 delayed_acks __attribute__((aligned(64)));
    __u64 max_delay_ns;
} shared;

struct flow {
    __u32 start; // sequence number of the first message byte
    __u32 id;    // message number
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct flow_key);
    __type(value, struct flow);
} mq_flows SEC(".maps");

struct msg {
    __u32 received; // message bytes that have arrived
    __u32 granted;  // message bytes that released ACKs allow the sender to send
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_MSGS);
    __type(key, __u32);
    __type(value, struct msg);
} mq_msgs SEC(".maps");

// The queues. The kernel holds the lock of a queue while it runs the functions below.
struct queue {
    __u32 out, len;      // ring buffer of packets that may go at once
    __u64 deadline;      // when the ACK that has waited longest must go
    struct ranking held; // held ACKs
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES);
    __type(key, __u32);
    __type(value, struct queue);
} queues SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * QUEUE_SIZE);
    __type(key, __u32);
    __type(value, struct packet);
} packets SEC(".maps");

// ACKs are cumulative, so a queue holds only the newest one of each message
struct held_ack {
    struct sk_buff __kptr *skb;
    __u64 time;     // since when ACKs of this message have been held
    __u32 id;       // message number
    __u32 received; // message bytes that the ACK acknowledges
    __u32 level;    // position in the ranking
    __u32 used;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_QUEUES * SLOTS);
    __type(key, __u32);
    __type(value, struct held_ack);
} held_acks SEC(".maps");

static __always_inline __u32 index_of(struct Qdisc *sch)
{
    return ((sch->handle >> 16) - FIRST_HANDLE) % MAX_QUEUES;
}

static __always_inline struct held_ack *held_ack(__u32 index, __u32 slot)
{
    __u32 key = index * SLOTS + slot % SLOTS;

    return bpf_map_lookup_elem(&held_acks, &key);
}

static __always_inline struct msg *msg_of(__u32 id)
{
    __u32 key = id % MAX_MSGS;

    return bpf_map_lookup_elem(&mq_msgs, &key);
}

// Raise a number that other CPUs may raise too. Returns by how much this CPU raised it.
static __always_inline __u32 raise(__u32 *number, __u32 target)
{
    __u32 old = *(volatile __u32 *)number;

    if (target <= old || __sync_val_compare_and_swap(number, old, target) != old)
        return 0;
    return target - old;
}

// Reserve time on the link for traffic that we let a sender send
static __always_inline void reserve(__u32 bytes, __u64 now)
{
    __u64 free = shared.link_free;

    if (!rate_gbps)
        return;
    if (free < now)
        __sync_val_compare_and_swap(&shared.link_free, free, now);
    __sync_fetch_and_add(&shared.link_free, bytes * 8ULL / rate_gbps); // bits / (Gbit/s) = ns
}

// A larger rank is closer to completion. Ties go to the older message.
static __always_inline __u64 rank_of(__u32 id, __u32 received)
{
    return (__u64)received << 32 | (__u32)~id;
}

// Is this message the closest to completion? Remember it if so.
static __always_inline bool leads(__u64 rank)
{
    __u64 leader = shared.leader;

    if (rank > leader) {
        __sync_val_compare_and_swap(&shared.leader, leader, rank);
        return true;
    }
    return (__u32)rank == (__u32)leader;
}

// Find the message that an ACK belongs to, and record the progress of the message
static __always_inline struct msg *classify(struct sk_buff *skb, __u64 now, __u32 *id, __u32 *received)
{
    struct flow *flow;
    struct ack ack;
    struct msg *m;

    if (!parse_ack(skb, &ack))
        return NULL;
    if (ack.syn) { // new connection
        struct flow new = {.start = ack.number, .id = __sync_fetch_and_add(&shared.messages, 1)};

        m = msg_of(new.id);
        if (m)
            m->received = m->granted = 0;
        bpf_map_update_elem(&mq_flows, &ack.key, &new, BPF_ANY);
        return NULL;
    }

    flow = bpf_map_lookup_elem(&mq_flows, &ack.key);
    if (!flow || ack.number == flow->start)
        return NULL; // no message data yet
    m = msg_of(flow->id);
    if (!m)
        return NULL;

    __u32 bytes = ack.number - flow->start;

    if (bytes > MSG_SIZE || ack.end)
        bytes = MSG_SIZE; // finished, or given up

    // The sender starts with a full first window. Later, more may arrive than we estimated.
    bool first = !m->granted;
    __u32 granted = raise(&m->granted, first && bytes < initial_window ? initial_window : bytes);
    __u32 arrived = raise(&m->received, bytes);

    if (granted != arrived)
        __sync_fetch_and_add(&shared.in_flight, (__s64)granted - arrived);
    if (first && granted > bytes)
        reserve(granted - bytes, now); // the rest of the first packets

    __u64 rank = rank_of(flow->id, bytes);

    if (bytes < MSG_SIZE) {
        leads(rank);
    } else if (arrived) { // finished: another message may lead
        __u64 leader = shared.leader;

        if ((__u32)leader == (__u32)rank)
            __sync_val_compare_and_swap(&shared.leader, leader, 0);
    }
    *id = flow->id;
    *received = bytes;
    return m;
}

// May an ACK go now? If not, set the time to ask again.
static __always_inline bool may_go(struct msg *m, __u32 id, __u32 trigger, __u64 now, __u64 *retry)
{
    __u32 received = m->received;
    __u64 link_free = shared.link_free;

    if (!trigger)
        return true;
    if (rate_gbps && link_free > now + BURST_NS) {
        *retry = link_free - BURST_NS;
        return false;
    }
    if (leads(rank_of(id, received)))
        return true; // the threshold does not apply to the best message

    // How many ACKs of better messages are waiting? They go first.
    __u64 better = shared.waiting >> 8 >> (level_of(received) / 8 * 8);
    __s64 excess = shared.in_flight + trigger - threshold;

    if (!better && excess <= 0)
        return true;
    better = better * 0x0101010101010101ULL >> 56; // the sum of the 8-bit counts

    // Estimate when the link has carried enough traffic
    __u64 ns = ((excess > 0 ? excess : 0) + better * trigger) * 8 / (rate_gbps ?: 100);

    *retry = now + (ns > MIN_RETRY_NS ? ns : MIN_RETRY_NS);
    return false;
}

// Record that an ACK is released
static __always_inline void grant(struct msg *m, __u32 trigger, __u64 now)
{
    __u32 granted = trigger ? raise(&m->granted, m->granted + trigger) : 0;

    if (!granted)
        return;
    __sync_fetch_and_add(&shared.in_flight, granted);
    reserve(granted, now);
}

// Add a packet to those that may go at once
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

// Take out a held ACK
static __always_inline struct sk_buff *take(struct queue *q, struct held_ack *h, __u32 slot, struct Qdisc *sch)
{
    rank_remove(&q->held, slot, h->level);
    __sync_fetch_and_add(&shared.waiting, -(1ULL << (h->level % LEVELS / 8 * 8)));
    h->used = 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&h->skb, NULL);
}

SEC("struct_ops")
int BPF_PROG(mq_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u32 index = index_of(sch), id = 0, received = 0;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    __u64 now = bpf_ktime_get_ns(), since = now, retry;
    struct msg *m;

    if (!q) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    m = classify(skb, now, &id, &received);
    if (!m)
        return push(q, index, skb, sch, to_free); // not an ACK of a message

    __u32 slot = id % SLOTS;
    struct held_ack *h = held_ack(index, slot);

    if (!h)
        return push(q, index, skb, sch, to_free);
    if (h->used) {
        struct sk_buff *old = take(q, h, slot, sch);

        if (old && h->id == id) { // replaced by the new ACK
            since = h->time;
            bpf_qdisc_skb_drop(old, to_free);
        } else if (old) { // another message with the same slot
            push(q, index, old, sch, to_free);
        }
    }

    __u32 trigger = trigger_of(m->granted, received);

    if (may_go(m, id, trigger, now, &retry)) {
        grant(m, trigger, now);
        return push(q, index, skb, sch, to_free);
    }

    // Hold it. The kernel calls mq_dequeue next, which sets the timer.
    if (!q->held.levels)
        q->deadline = since + MAX_HOLD_NS;
    h->time = since;
    h->id = id;
    h->received = received;
    h->level = level_of(m->received);
    h->used = 1;
    rank_add(&q->held, slot, h->level);
    __sync_fetch_and_add(&shared.waiting, 1ULL << (h->level % LEVELS / 8 * 8));
    skb = bpf_kptr_xchg(&h->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // never happens: h->skb was empty
    sch->q.qlen++;
    return NET_XMIT_SUCCESS;
}

// Find an ACK that has waited too long, and the time when the next one will have
static __always_inline __u32 overdue(struct queue *q, __u32 index, __u64 now)
{
    __u32 slot;

    q->deadline = now + MAX_HOLD_NS;
    bpf_for(slot, 0, SLOTS) {
        struct held_ack *h = held_ack(index, slot);

        if (!h || !h->used)
            continue;
        if (now - h->time >= MAX_HOLD_NS) {
            q->deadline = now; // there may be more
            return slot;
        }
        if (h->time + MAX_HOLD_NS < q->deadline)
            q->deadline = h->time + MAX_HOLD_NS;
    }
    return NONE;
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_dequeue, struct Qdisc *sch)
{
    __u32 index = index_of(sch), slot = NONE;
    struct queue *q = bpf_map_lookup_elem(&queues, &index);
    __u64 now, retry;

    if (!q)
        return NULL;
    if (q->len)
        return pop(q, index, sch);
    if (!q->held.levels)
        return NULL;
    now = bpf_ktime_get_ns();

    if (now >= q->deadline) // safety net
        slot = overdue(q, index, now);

    bool late = slot != NONE;

    if (!late)
        slot = rank_best(&q->held, 0);

    struct held_ack *h = held_ack(index, slot);
    struct msg *m = h ? msg_of(h->id) : NULL;

    if (!m)
        return NULL;

    __u32 trigger = trigger_of(m->granted, h->received);

    if (!late && !may_go(m, h->id, trigger, now, &retry)) {
        bpf_qdisc_watchdog_schedule(sch, retry < q->deadline ? retry : q->deadline, 0);
        return NULL;
    }
    if (late) // the leader may be gone: start over
        shared.leader = rank_of(h->id, m->received);
    grant(m, trigger, now);
    __sync_fetch_and_add(&shared.delayed_acks, 1);
    if (now - h->time > shared.max_delay_ns)
        shared.max_delay_ns = now - h->time;
    return take(q, h, slot, sch);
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

SEC("struct_ops")
int BPF_PROG(mq_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    return 0;
}

// Drop everything in this queue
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
    bpf_for(i, 0, SLOTS) {
        struct held_ack *h = held_ack(index, i);

        if (!h || !h->used)
            continue;
        skb = take(q, h, i, sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    sch->q.qlen = 0;
}

SEC("struct_ops")
void BPF_PROG(mq_destroy, struct Qdisc *sch)
{
}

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
