// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
// Version 1: a single queue for all CPUs, which compares all messages exactly.
//
// This is a queueing discipline (qdisc) on the receiver's network card. An ACK waits until
// the link has room for the traffic that it triggers (limiter in common.bpf.h), even without
// congestion. Messages are served by priority: the one with the fewest bytes left, which can
// finish soonest, ignores the threshold of in-flight bytes. So it waits only if too much
// was triggered at once. The others get what is left, again fewest bytes left first.
//
// The kernel holds the qdisc lock around enqueue and dequeue, so the global
// variables need no extra locking.
#include "one_queue.bpf.h"

#define MAX_MSGS SLOTS         // unfinished messages tracked at once
#define STALE_NS 1000000000ULL // give up on a message after 1 s without data

char LICENSE[] SEC("license") = "GPL";

// What happens to an ACK:
//
//   ack_enqueue  classify    which message is it for, and how far is that message?
//                trigger_of  how many bytes would the ACK let the sender send?
//                May it go?  yes: grant (count these bytes) and push (send it now)
//                            no:  hold it in msgs
//   ack_dequeue  pop         send the packets that may go now
//                rank_best   otherwise take the best held ACK. May it go now?
//                            yes: release it
//                            no:  set a timer to look again

// Statistics
__u64 delayed_acks;
__u64 max_delay_ns;

// ACKs are cumulative: the newest one replaces all earlier ones. So a message holds
// one ACK at most. Sending every ACK instead takes one CPU several microseconds each,
// and with many messages that CPU, not the link, becomes the limit.
struct msg {
    struct sk_buff __kptr *held;
    __u64 held_time;     // since when ACKs of this message have been held
    __u32 held_received; // message bytes that the held ACK acknowledges
    __u32 received;      // message bytes that have arrived
    __u32 granted;       // message bytes that released ACKs allow the sender to send
    __u32 level;         // position in the unfinished ranking
    __u32 held_level;    // position in the held ranking
    __u64 last;          // when data last arrived
} __attribute__((aligned(64))); // CPUs work on different messages: use separate cache lines

// Messages in arrival order (a ring buffer)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_MSGS);
    __type(key, __u32);
    __type(value, struct msg);
} msgs SEC(".maps");

__u32 head, tail; // unfinished messages are numbered head .. tail - 1
__s64 in_flight;  // estimated bytes on their way to us

static struct ranking unfinished; // messages with data still to arrive
static struct ranking held;       // messages with a held ACK that would trigger traffic

// One bit for each slot in msgs
__u64 waiting; // messages with a held ACK
__u64 urgent;  // those among them whose ACK triggers no traffic, so may go now
__u64 deadline; // when the ACK that has waited longest must go

__u64 link_free; // when the link has carried all the traffic triggered so far

// Book time on the link for traffic that we let a sender send. At 100 Gb/s, 40 KB take 3.2 us.
// If link_free is in the past, the link was idle, and we start from now: idle time is lost,
// it does not allow a larger burst later.
static __always_inline void reserve(__u32 bytes, __u64 now)
{
    if (link_free < now)
        link_free = now;
    link_free += time_on_link(bytes);
}

// How long must an ACK wait? The best message ignores the bytes in flight.
static __always_inline __u64 wait_of(__u32 trigger, bool best, __u64 now)
{
    return limiter(link_free, best ? 0 : in_flight, trigger, now);
}

// Finds the message of a connection. Created when the connection opens.
struct flow {
    __u32 start;  // sequence number of the first message byte
    __u32 number; // message number
    __u32 numbered;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct flow_key);
    __type(value, struct flow);
} flows SEC(".maps");

// Find the message that an ACK belongs to, and record the progress of the message.
//
// An ACK for n bytes tells us that n bytes have arrived. So we learn about arriving data
// here, without looking at incoming packets. Returns the slot of the message in msgs, and
// sets `received` (bytes that the ACK acknowledges). Returns NONE for all other packets,
// which are not delayed.
static __always_inline __u32 classify(struct sk_buff *skb, __u64 now, __u32 *received)
{
    struct ack ack;

    if (!parse_ack(skb, &ack))
        return NONE;
    if (ack.syn) { // new connection
        struct flow new = {.start = ack.number};

        bpf_map_update_elem(&flows, &ack.key, &new, BPF_ANY);
        return NONE;
    }

    struct flow *flow = bpf_map_lookup_elem(&flows, &ack.key);

    if (!flow || ack.number == flow->start)
        return NONE; // no message data yet

    bool is_new = !flow->numbered;

    if (is_new) {
        if (tail - head >= MAX_MSGS)
            return NONE;
        flow->number = tail;
        flow->numbered = 1;
    } else if (flow->number - head >= MAX_MSGS) {
        return NONE; // already finished
    }

    __u32 slot = flow->number % MAX_MSGS;
    struct msg *m = bpf_map_lookup_elem(&msgs, &slot);

    if (!m)
        return NONE;
    if (is_new) {
        m->received = 0;
        m->granted = initial_window;
        in_flight += m->granted;
        tail++;
    }

    __u32 bytes = ack.number - flow->start;

    if (bytes > MSG_SIZE || ack.end)
        bytes = MSG_SIZE; // finished, or given up
    if (bytes > m->received) {
        if (bytes > m->granted) { // more arrived than we estimated
            in_flight += bytes - m->granted;
            m->granted = bytes;
        }
        in_flight -= bytes - m->received;
        m->received = bytes;
        m->last = now;
        if (is_new)
            reserve(m->granted - bytes, now); // the rest of the first packets
        if (!is_new)
            rank_remove(&unfinished, slot, m->level);
        if (bytes < MSG_SIZE) {
            m->level = level_of(bytes);
            rank_add(&unfinished, slot, m->level);
        }
    }
    *received = bytes;
    return slot;
}

// Record that an ACK is released: the bytes that it triggers are now on their way, and
// need time on the link
static __always_inline void grant(struct msg *m, __u32 trigger, __u64 now)
{
    if (!trigger)
        return;
    m->granted += trigger;
    in_flight += trigger;
    reserve(trigger, now);
}

// TCP sends a packet: send it now, or hold it
SEC("struct_ops")
int BPF_PROG(ack_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 received = 0;
    __u32 slot = classify(skb, now, &received);
    struct msg *m = bpf_map_lookup_elem(&msgs, &slot);

    if (!m)
        return push(skb, sch, to_free); // not an ACK of a message

    __u64 bit = 1ULL << (slot % MAX_MSGS);
    __u32 trigger = trigger_of(m->granted, received);
    bool best = slot == rank_best(&unfinished, head);

    // Fast path: most ACKs may go at once, if that does not overtake held ACKs
    if (!(waiting & bit) &&
        (!trigger || ((best || !waiting) && !wait_of(trigger, best, now)))) {
        grant(m, trigger, now);
        return push(skb, sch, to_free);
    }

    // Hold it. It replaces the ACK that this message already holds, if any.
    if (waiting & ~urgent & bit)
        rank_remove(&held, slot, m->held_level);
    m->held_received = received;
    m->held_level = m->level;
    if (trigger) {
        rank_add(&held, slot, m->held_level);
        urgent &= ~bit; // the ACK that it replaces may have been urgent
    } else {
        urgent |= bit;
    }
    skb = bpf_kptr_xchg(&m->held, skb);
    if (skb) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_SUCCESS;
    }
    m->held_time = now;
    if (!waiting)
        deadline = now + MAX_HOLD_NS;
    waiting |= bit;
    sch->q.qlen++;
    return NET_XMIT_SUCCESS;
}

// Take out a held ACK, to send it. Counts the bytes that it triggers.
static __always_inline struct sk_buff *release(struct Qdisc *sch, __u32 slot, __u32 trigger, __u64 now)
{
    struct msg *m = bpf_map_lookup_elem(&msgs, &slot);
    __u64 bit = 1ULL << (slot % MAX_MSGS);

    if (!m)
        return NULL;
    grant(m, trigger, now);
    delayed_acks++;
    if (now - m->held_time > max_delay_ns)
        max_delay_ns = now - m->held_time;
    if (!(urgent & bit))
        rank_remove(&held, slot, m->held_level);
    waiting &= ~bit;
    urgent &= ~bit;
    sch->q.qlen--;
    return bpf_kptr_xchg(&m->held, NULL);
}

// The kernel asks for the next packet: after an enqueue, after each packet that it has
// sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(ack_dequeue, struct Qdisc *sch)
{
    __u32 slot, trigger;
    __u64 now;
    struct msg *m;
    int i;

    if (queue_len)
        return pop(sch);
    if (head == tail)
        return NULL; // no messages
    now = bpf_ktime_get_ns();

    // Forget the oldest messages once they are finished
    bpf_for(i, 0, MAX_MSGS) {
        if (head == tail)
            break;
        slot = head % MAX_MSGS;
        m = bpf_map_lookup_elem(&msgs, &slot);
        if (!m || (waiting & (1ULL << slot)) || (m->received < MSG_SIZE && now - m->last < STALE_NS))
            break;
        in_flight -= (__s64)m->granted - m->received;
        if (m->received < MSG_SIZE)
            rank_remove(&unfinished, slot, m->level);
        head++;
    }

    if (!waiting)
        return NULL;

    if (urgent)
        return release(sch, __builtin_ctzll(urgent) % MAX_MSGS, 0, now);

    // Safety net: release an ACK that has waited too long
    if (now >= deadline) {
        deadline = now + MAX_HOLD_NS;
        bpf_for(slot, 0, MAX_MSGS) {
            if (!(waiting & (1ULL << slot)))
                continue;
            m = bpf_map_lookup_elem(&msgs, &slot);
            if (!m)
                break;
            if (now - m->held_time >= MAX_HOLD_NS) {
                deadline = now; // there may be more
                return release(sch, slot, trigger_of(m->granted, m->held_received), now);
            }
            if (m->held_time + MAX_HOLD_NS < deadline)
                deadline = m->held_time + MAX_HOLD_NS;
        }
    }

    // Of the held ACKs, take the one of the message closest to completion. Only the
    // very closest message, with or without a held ACK, may go above the threshold.
    slot = rank_best(&held, head);
    m = bpf_map_lookup_elem(&msgs, &slot);
    if (!m)
        return NULL;
    trigger = trigger_of(m->granted, m->held_received);

    __u64 wait = wait_of(trigger, slot == rank_best(&unfinished, head), now);

    if (!wait)
        return release(sch, slot, trigger, now);

    // Hold them. The next ACK we send runs this again, and so does the timer.
    bpf_qdisc_watchdog_schedule(sch, now + wait < deadline ? now + wait : deadline, 0);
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
        __u32 slot = i;
        struct msg *m = bpf_map_lookup_elem(&msgs, &slot);

        if (!m)
            break;
        skb = bpf_kptr_xchg(&m->held, NULL);
        if (skb)
            bpf_kfree_skb(skb);
        unfinished.slots[slot % LEVELS] = held.slots[slot % LEVELS] = 0;
    }
    unfinished.levels = held.levels = 0;
    head = tail = 0;
    in_flight = 0;
    waiting = urgent = 0;
    link_free = 0;
    sch->q.qlen = 0;
}

// Nothing to do: the kernel has called ack_reset before
SEC("struct_ops")
void BPF_PROG(ack_destroy, struct Qdisc *sch)
{
}

// Register the functions as qdiscs. receiver.c attaches them by their id.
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
