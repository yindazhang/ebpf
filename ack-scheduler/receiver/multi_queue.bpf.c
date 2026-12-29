// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
// Version 2: one queue for each CPU, which compares messages approximately.
//
// Every hardware queue of the network card has its own instance, with its own lock. So
// CPUs send ACKs in parallel. The rules are simpler than in version 1 (single_queue.bpf.c):
//  1. An ACK that triggers no traffic goes at once.
//  2. Limiter: an ACK waits until the link has room for the traffic that it triggers
//     (limiter in common.bpf.h).
//  3. Priority: if an ACK of a better message is waiting in any queue, the others wait, but
//     only while the link still has planned work.
//
// A queue orders its own held ACKs exactly. To work with the other queues, it uses the
// numbers in `shared`, which all CPUs update without a lock. They may be slightly out of
// date, so sometimes an ACK goes a little too early or too late.
#include "common.bpf.h"

#define MAX_QUEUES 128
#define FIRST_HANDLE 0x100     // queue i has the qdisc handle FIRST_HANDLE + i (receiver.c)
#define QUEUE_SIZE 1024        // packets that may go at once, for each queue
#define MAX_MSGS 4096          // unfinished messages tracked at once
#define ACK_PACKETS 4          // when better ACKs go first, wait for this many packets for each one
#define MIN_RETRY_NS 2000ULL   // an ACK that has to wait waits at least this long (2 us)

char LICENSE[] SEC("license") = "GPL";

// What happens to an ACK:
//
//   mq_enqueue   classify    which message is it for, and how far is that message?
//                trigger_of  how many bytes would the ACK let the sender send?
//                may_go      yes: grant (count these bytes) and push (send it now)
//                            no:  hold it in held_acks
//   mq_dequeue   pop         send the packets that may go now
//                rank_best   otherwise take the best held ACK, and ask may_go again
//                            yes: grant, take, and send it
//                            no:  set a timer to look again
//
// Which CPU changes what:
//   queues, packets, held_acks   only the CPU that holds the lock of this queue
//   mq_msgs, shared              all CPUs at the same time, so only with atomic operations:
//     __sync_fetch_and_add(&x, n)               add n to x
//     __sync_val_compare_and_swap(&x, old, new) set x to new, but only if it is still old.
//                                               Returns what x was.

// State shared by all queues. Each number has its own cache line, so that a CPU that
// changes one does not slow down CPUs that use another.
struct {
    __s64 in_flight __attribute__((aligned(64))); // estimated bytes on their way to us
    __u64 link_free __attribute__((aligned(64))); // when the link has carried the traffic triggered so far
    __u64 waiting __attribute__((aligned(64)));   // held ACKs at each of 8 levels of progress, 8 bits each
    __u32 messages __attribute__((aligned(64)));  // connections seen so far
    __u64 delayed_acks __attribute__((aligned(64)));
    __u64 max_delay_ns;
} shared;

// Finds the message of a connection. Created when the connection opens.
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

// Progress of a message. granted - received is what is still on its way to us.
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

// The number of this queue. receiver.c stores it in the handle when it attaches the queue.
static __always_inline __u32 index_of(struct Qdisc *sch)
{
    return ((sch->handle >> 16) - FIRST_HANDLE) % MAX_QUEUES;
}

// The place for a held ACK in this queue. Each queue has SLOTS places, one after the other.
static __always_inline struct held_ack *held_ack(__u32 index, __u32 slot)
{
    __u32 key = index * SLOTS + slot % SLOTS;

    return bpf_map_lookup_elem(&held_acks, &key);
}

// The progress of a message. Numbers are reused after MAX_MSGS messages.
static __always_inline struct msg *msg_of(__u32 id)
{
    __u32 key = id % MAX_MSGS;

    return bpf_map_lookup_elem(&mq_msgs, &key);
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
// not delayed. Sets `id` (message number) and `received` (bytes that the ACK acknowledges).
static __always_inline struct msg *classify(struct sk_buff *skb, __u64 now, __u32 *id, __u32 *received)
{
    struct flow *flow;
    struct ack ack;
    struct msg *m;

    if (!parse_ack(skb, &ack))
        return NULL;
    if (ack.syn) { // new connection: remember where its bytes start, and give it a number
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

    // Granted bytes are on their way from now on, arrived bytes no longer
    if (granted != arrived)
        __sync_fetch_and_add(&shared.in_flight, (__s64)granted - arrived);
    if (first && granted > bytes)
        reserve(granted - bytes, now); // the rest of the first packets

    *id = flow->id;
    *received = bytes;
    return m;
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

    // Rule 2, limiter: how long until the link has room?
    __u64 link_free = shared.link_free;
    __u64 wait = limiter(link_free, shared.in_flight, trigger, now);

    // Rule 3, priority: the link has room, but ACKs of better messages go first. `waiting` has
    // 8 counters of 8 bits, one for each level of progress. Shift out our own level and all
    // levels below. What remains are the better ones.
    if (!wait) {
        __u64 better = shared.waiting >> 8 >> (level_of(m->received) / 8 * 8);

        // Let them go first only while the link still has planned work. When it runs out, go:
        // a queue cannot wake another one, so the better ACK may still be asleep.
        if (!better || link_free <= now)
            return true;

        // Wait for the traffic of the better ACKs, the same fixed size for each one. So ACKs
        // of similar rank wait for a similar time. The multiplication adds up the 8 counters.
        better = better * 0x0101010101010101ULL >> 56;
        wait = time_on_link(better * ACK_PACKETS * mtu);
        if (wait > link_free - now)
            wait = link_free - now;
    }
    *retry = now + (wait > MIN_RETRY_NS ? wait : MIN_RETRY_NS);
    return false;
}

// Record that an ACK is released: the bytes that it triggers are now on their way, and
// need time on the link
static __always_inline void grant(struct msg *m, __u32 trigger, __u64 now)
{
    __u32 granted = trigger ? raise(&m->granted, m->granted + trigger) : 0;

    if (!granted)
        return;
    __sync_fetch_and_add(&shared.in_flight, granted);
    reserve(granted, now);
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

// Take a held ACK out of this queue, to send, replace, or drop it. The other queues see in
// `waiting` that it is gone.
static __always_inline struct sk_buff *take(struct queue *q, struct held_ack *h, __u32 slot, struct Qdisc *sch)
{
    rank_remove(&q->held, slot, h->level);
    __sync_fetch_and_add(&shared.waiting, -(1ULL << (h->level % LEVELS / 8 * 8)));
    h->used = 0;
    sch->q.qlen--;
    return bpf_kptr_xchg(&h->skb, NULL);
}

// TCP on this CPU sends a packet: send it now, or hold it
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

    // ACKs are cumulative: the new ACK makes an older one of the same message useless. Its
    // waiting time counts from the older one, so that the 10 ms limit still works.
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

    if (may_go(m, trigger, now, &retry)) {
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

// Safety net, in case our estimates are wrong (for example after packet loss): find an ACK
// that has waited for MAX_HOLD_NS. Returns NONE if there is none, and sets `deadline` to the
// time when the next one will have waited that long.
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

// The kernel asks this queue for the next packet: after an enqueue, after each packet that
// it has sent, and when our timer expires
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

    // Other CPUs may have sent ACKs of this message in the meantime, so calculate it again
    __u32 trigger = trigger_of(m->granted, h->received);

    if (!late && !may_go(m, trigger, now, &retry)) {
        bpf_qdisc_watchdog_schedule(sch, retry < q->deadline ? retry : q->deadline, 0);
        return NULL;
    }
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

// Nothing to prepare: the maps are empty at first, and mq_reset empties them again
SEC("struct_ops")
int BPF_PROG(mq_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    return 0;
}

// Drop everything in this queue. The kernel calls this when it removes the queue, and also
// each time receiver.c attaches another one.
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

// Nothing to do: the kernel has called mq_reset before
SEC("struct_ops")
void BPF_PROG(mq_destroy, struct Qdisc *sch)
{
}

// Register the functions as qdiscs. receiver.c attaches them by their id.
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
