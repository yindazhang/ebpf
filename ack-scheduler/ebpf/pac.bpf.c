// Receiver (node0): the original PAC (ICNP'14) as a baseline.
// https://cse.hkust.edu.hk/~kaichen/papers/pac-icnp14.pdf
//
// PAC releases an ACK only if in-flight bytes + bytes it triggers <= threshold.
// The differences from our schedulers (single_queue.bpf.c, multi_queue.bpf.c):
//  - PAC does not know message sizes. New flows have high priority, flows that have
//    received more than 20 KB have low priority. Within a priority: round robin.
//  - It keeps every ACK, not only the newest one of each flow.
//  - It estimates triggered bytes from the TCP phase of the flow, and corrects the
//    in-flight bytes when the incoming throughput drops.
//  - It has no rate limit for ACKs.
//
// Our network does not mark packets (ECN). So the paper's fraction of marked packets,
// alpha, is always 0, and the threshold stays at its initial value (equation 2).
// We chose what the paper leaves open: the first window of a flow counts as in flight
// once its first data arrives, smoothing uses a weight of 1/8, and in congestion
// avoidance the window is what arrived in the last RTT. ACKs wait far less than TCP's
// 200 ms timeout, so the paper's handling of timeouts is left out.
#include "one_queue.bpf.h"

#define MAX_FLOWS MAX_MSGS  // flows tracked at once
#define MAX_ACKS 128        // queued ACKs of each flow (a power of two)
#define FLOW_BYTES 20000    // flows above this size have low priority (Table I)
#define TCP_CLOSE_WAIT 8    // the FIN of the sender has arrived
#define MSS (initial_window / 10)
#define SLOWER(rate, before) ((rate) * 10 <= (before) * 8) // lambda = 0.8 (Table I)

char LICENSE[] SEC("license") = "GPL";

// What happens to an ACK (Algorithm 1 in the paper):
//
//   pac_enqueue  Count the data that has arrived, correct the estimates if needed, and add
//                the ACK to the queue of its flow.
//   pac_dequeue  Take the oldest ACK of the flow whose turn it is. If the bytes that it
//                triggers fit under the threshold, send it. If not, wait.

// Statistics
__u64 pac_delayed_acks; // ACKs held for more than 1 us
__u64 pac_max_delay_ns;

// Finds the slot of a connection. Like a cache that never evicts active flows: a flow gets a slot
// with its first data, if one is free. It loses the slot when it ends, or as in the paper, when
// none of its packets are seen for some time (STALE_NS). Then its next data starts a new flow.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_FLOWS);
    __type(key, struct flow_key);
    __type(value, __u32);
} pac_slots SEC(".maps");

struct pac_flow {
    struct flow_key key; // its connection
    __u32 start;    // sequence number of its first byte
    __u64 last;     // when we last saw a packet of it
    bool used;
    __u32 received; // bytes that have arrived
    __u32 acked;    // bytes that released ACKs acknowledge
    __u32 out, len; // ring buffer of queued ACKs
    __u32 rtt;      // base RTT + delay that PAC added
    // To tell slow start from congestion avoidance
    __u64 since;     // start of the current interval of one RTT
    __u32 bytes;     // bytes that arrived in it
    __u64 last_rate; // throughput in the interval before
    __u32 slower;    // consecutive intervals with less throughput
    __u32 window;    // congestion window: bytes that arrived in the last RTT
    bool avoidance;
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_FLOWS);
    __type(key, __u32);
    __type(value, struct pac_flow);
} pac_flows SEC(".maps");

// A queued ACK
struct pac_ack {
    struct sk_buff __kptr *skb;
    __u64 time;     // when it was queued
    __u32 received; // bytes that it acknowledges
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_FLOWS * MAX_ACKS);
    __type(key, __u32);
    __type(value, struct pac_ack);
} pac_acks SEC(".maps");

// Slots in pac_flows
static __u32 active;          // how many are in use
static __u32 numbered;        // how many were in use at least once
static struct set unused;     // those that are free again
static struct set closing;    // flows that have ended, with ACKs still queued
static struct set high, low;  // flows with queued ACKs, with high and low priority
static __u32 next_high, next_low; // whose turn it is (round robin)
static __u64 next_check;      // when to look for idle flows again
static __u32 checked;         // slots checked so far

static __s64 pac_in_flight; // estimated bytes on their way to us

// To correct the estimate, over all flows
static __u64 rtt_sum;          // sum of the RTTs of all flows
static __u64 since;            // start of the current interval of one average RTT
static __u64 bytes;            // bytes that arrived in it
static __s64 smooth_rate;      // BW_S in the paper
static __s64 smooth_in_flight; // in_flight_S in the paper

// The state of the flow in this slot
static __always_inline struct pac_flow *flow_at(__u32 slot)
{
    return bpf_map_lookup_elem(&pac_flows, &slot);
}

// A queued ACK of a flow. Each flow has a ring buffer of MAX_ACKS places.
static __always_inline struct pac_ack *ack_at(__u32 slot, __u32 number)
{
    __u32 key = slot * MAX_ACKS + number % MAX_ACKS;

    return bpf_map_lookup_elem(&pac_acks, &key);
}

// Throughput in bytes per millisecond: n bytes in ns nanoseconds
static __always_inline __u64 rate_of(__u64 n, __u64 ns)
{
    return n * 1000000 / ns;
}

// Has the flow left slow start? The receiver cannot see this, so PAC guesses from the
// throughput of the flow, once per RTT: yes if it drops in two intervals in a row. This
// matters because the window grows more slowly afterwards (see pac_trigger).
static __always_inline void update_phase(struct pac_flow *f, __u64 now)
{
    __u64 ns = now - f->since, rate;

    if (ns < f->rtt)
        return;
    rate = rate_of(f->bytes, ns);
    f->slower = SLOWER(rate, f->last_rate) ? f->slower + 1 : 0;
    if (f->slower >= 2)
        f->avoidance = true;
    f->last_rate = rate;
    f->window = rate * f->rtt / 1000000;
    f->since = now;
    f->bytes = 0;
}

// How often to check the estimate of in-flight bytes: once per average RTT of all flows
static __always_inline __u64 interval(void)
{
    return rtt_sum / (active ?: 1);
}

// Correct the estimate of in-flight bytes (equation 6). ACKs do not always trigger as much as
// we assume, for example at the end of a message. Then the estimate is too high, and PAC
// holds ACKs for no reason. The sign for this: less data arrives than usual. So if the
// throughput falls to 80% of its smoothed value or less, lower the estimate by as much.
static __always_inline void correct_in_flight(__u64 now)
{
    __u64 ns = now - since;
    __s64 rate, limit;

    if (ns < interval() || !ns)
        return;
    rate = rate_of(bytes, ns);
    if (SLOWER(rate, smooth_rate)) {
        limit = smooth_rate ? smooth_in_flight * rate / smooth_rate : 0;
        if (pac_in_flight > limit)
            pac_in_flight = limit;
    }
    smooth_rate = smooth_rate ? smooth_rate + (rate - smooth_rate) / 8 : rate;
    smooth_in_flight = smooth_in_flight ? smooth_in_flight + (pac_in_flight - smooth_in_flight) / 8
                                        : pac_in_flight;
    since = now;
    bytes = 0;
}

// How many bytes does an ACK let the sender send? (equation 3) The acknowledged bytes make
// room for as many new ones. On top, the window grows: by one packet for each ACK in slow
// start, and by one packet for each window of data afterwards.
static __always_inline __u32 pac_trigger(struct pac_flow *f, __u32 received)
{
    __u32 acked = received - f->acked;

    if (!acked)
        return 0; // only a window update
    if (!f->avoidance)
        return acked + MSS;
    return acked + MSS * MSS / (f->window > MSS ? f->window : MSS);
}

// The first data of a flow has arrived: give it a slot and set up its state. Returns NULL if no
// slot is free. Then its ACKs are sent at once, and we try again at its next one.
static __always_inline struct pac_flow *start_flow(struct sk_buff *skb, struct ack *ack, __u32 *slot, __u64 now)
{
    struct sock *sk = skb->sk;
    struct pac_flow *f;
    __u64 total;

    if (!sk || sk->__sk_common.skc_state != TCP_ESTABLISHED)
        return NULL;
    total = BPF_CORE_READ((struct tcp_sock *)sk, bytes_received);
    if (!total)
        return NULL; // no data yet

    if (unused.groups)
        *slot = set_first(&unused);
    else if (numbered < MAX_FLOWS)
        *slot = numbered;
    else
        return NULL;
    f = flow_at(*slot);
    if (!f || bpf_map_update_elem(&pac_slots, &ack->key, slot, BPF_NOEXIST))
        return NULL;
    if (unused.groups)
        set_remove(&unused, *slot);
    else
        numbered++;

    if (!active) { // nothing else is on its way: forget old estimates
        pac_in_flight = 0;
        smooth_rate = smooth_in_flight = 0;
        since = now;
        bytes = 0;
        rtt_sum = 0;
    }
    active++;
    f->used = true;
    f->key = ack->key;
    // On a connection that was idle, only the newest bytes belong to this flow: at most one window
    f->start = ack->number - (total < initial_window ? total : initial_window);
    f->received = f->acked = f->bytes = 0;
    f->out = f->len = 0;
    f->rtt = min_rtt_ns;
    f->since = now;
    f->last_rate = 0;
    f->slower = 0;
    f->window = initial_window;
    f->avoidance = false;
    rtt_sum += f->rtt;
    pac_in_flight += initial_window; // sent without an ACK of ours
    return f;
}

// All ACKs of a finished flow are sent: free its slot
static __always_inline void end_flow(struct pac_flow *f, __u32 slot)
{
    set_remove(&closing, slot);
    set_add(&unused, slot);
    f->used = false;
    active--;
    rtt_sum -= f->rtt;
}

// The connection of a flow ends. Its queued ACKs trigger nothing now, so all of them may go.
static __always_inline void close_flow(struct pac_flow *f, __u32 slot)
{
    bpf_map_delete_elem(&pac_slots, &f->key);
    set_remove(&high, slot);
    set_remove(&low, slot);
    set_add(&closing, slot);
}

// Forget flows that are idle. As in messages.bpf.h: 64 at a time, all of them once per STALE_NS.
static __always_inline void find_idle(__u64 now)
{
    __u32 i;

    if (now < next_check)
        return;
    next_check = now + STALE_NS / (MAX_FLOWS / 64);
    bpf_for(i, 0, 64) {
        __u32 slot = (checked + i) % MAX_FLOWS;
        struct pac_flow *f = flow_at(slot);

        if (f && f->used && !f->len && now - f->last >= STALE_NS) {
            close_flow(f, slot);
            end_flow(f, slot);
        }
    }
    checked += 64;
}

// The next flow in a set, starting from this slot, and from the beginning after the last one.
// Only if there is any.
static __always_inline __u32 set_next(struct set *s, __u32 from)
{
    __u32 group = from % MAX_FLOWS / 64;
    __u64 bits = s->bits[group] & ~0ULL << from % 64;
    __u64 groups = group < 63 ? s->groups & ~0ULL << (group + 1) : 0;

    if (bits)
        return group * 64 + __builtin_ctzll(bits);
    if (!groups)
        return set_first(s);
    group = __builtin_ctzll(groups);
    barrier_var(group); // keep the bounds check (%) below, which the kernel requires
    group %= MAX_FLOWS / 64;
    return group * 64 + __builtin_ctzll(s->bits[group] ?: 1);
}

// TCP sends a packet. ACKs of a flow with data are always queued: pac_dequeue decides.
SEC("struct_ops")
int BPF_PROG(pac_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 slot = 0, *found;
    struct pac_flow *f;
    struct pac_ack *a;
    struct ack ack;

    find_idle(now);
    if (!parse_ack(skb, &ack))
        return push(skb, sch, to_free);
    found = bpf_map_lookup_elem(&pac_slots, &ack.key);
    if (found)
        slot = *found;
    if (ack.syn) { // new connection: forget an older one with the same address and port
        f = found ? flow_at(slot) : NULL;
        if (f) {
            close_flow(f, slot);
            if (!f->len)
                end_flow(f, slot);
        }
        return push(skb, sch, to_free);
    }
    if (found)
        f = flow_at(slot);
    else
        f = ack.end ? NULL : start_flow(skb, &ack, &slot, now);
    if (!f)
        return push(skb, sch, to_free); // no data yet, already closed, or no slot is free
    f->last = now;

    __u32 received = ack.number - f->start;

    if (ack.end && (__s32)(received - f->received) < 0)
        received = f->received; // a reset need not acknowledge anything

    // Packets have arrived
    if ((__s32)(received - f->received) > 0) {
        __u32 arrived = received - f->received;

        f->received = received;
        f->bytes += arrived;
        bytes += arrived;
        pac_in_flight = pac_in_flight > arrived ? pac_in_flight - arrived : 0;
    } else if (received != f->received && !ack.data) {
        bpf_qdisc_skb_drop(skb, to_free); // older than an ACK that is already queued
        return NET_XMIT_SUCCESS;
    }
    update_phase(f, now);
    correct_in_flight(now);

    // The sender has finished, or the connection closes
    struct sock *sk = skb->sk;
    bool ends = ack.end || (sk && sk->__sk_common.skc_state == TCP_CLOSE_WAIT);

    if (ends)
        close_flow(f, slot);

    if (ack.data) { // it carries data of ours, so it is never held
        if (ends && !f->len)
            end_flow(f, slot); // no ACKs are left to send
        return push(skb, sch, to_free);
    }

    if (f->len >= MAX_ACKS) { // full: the new ACK replaces the last one
        a = ack_at(slot, f->out + f->len - 1);
        if (!a) {
            bpf_qdisc_skb_drop(skb, to_free);
            return NET_XMIT_DROP;
        }
    } else {
        a = ack_at(slot, f->out + f->len);
        if (!a) {
            bpf_qdisc_skb_drop(skb, to_free);
            return NET_XMIT_DROP;
        }
        a->time = now;
        f->len++;
        sch->q.qlen++;
    }
    a->received = received;
    skb = bpf_kptr_xchg(&a->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free);

    if (!ends) { // the flow may have changed its priority
        bool is_low = received > FLOW_BYTES;

        set_remove(is_low ? &high : &low, slot);
        set_add(is_low ? &low : &high, slot);
    }
    return NET_XMIT_SUCCESS;
}

// Take the oldest queued ACK of a flow, to send it. Its delay counts as part of the RTT.
static __always_inline struct sk_buff *send_ack(struct Qdisc *sch, struct pac_flow *f, struct pac_ack *a,
                                                __u64 now)
{
    __u64 delay = now - a->time;

    if (delay > 1000)
        pac_delayed_acks++;
    if (delay > pac_max_delay_ns)
        pac_max_delay_ns = delay;
    rtt_sum -= f->rtt;
    f->rtt = min_rtt_ns + delay;
    rtt_sum += f->rtt;
    f->acked = a->received;
    f->out++;
    f->len--;
    sch->q.qlen--;
    return bpf_kptr_xchg(&a->skb, NULL);
}

// Take the oldest ACK of the flow whose turn it is, if it may go now. If not, `retry` is the
// time to look again.
static __always_inline struct sk_buff *next_ack(struct Qdisc *sch, __u64 *retry)
{
    struct pac_flow *f;
    struct pac_ack *a;
    struct sk_buff *skb;
    struct set *turn;
    __u32 slot, trigger;
    __u64 now;
    bool is_low;

    if (!closing.groups && !high.groups && !low.groups)
        return NULL;
    now = bpf_ktime_get_ns();

    // Finished flows: their ACKs trigger nothing, so they need no check
    if (closing.groups) {
        slot = set_first(&closing);
        f = flow_at(slot);
        a = f ? ack_at(slot, f->out) : NULL;
        if (!a)
            return NULL;
        skb = send_ack(sch, f, a, now);
        if (!f->len)
            end_flow(f, slot);
        return skb;
    }

    correct_in_flight(now);

    // Whose turn is it? High priority first. Within a priority: the next flow with queued
    // ACKs, starting from next_high or next_low (round robin).
    is_low = !high.groups;
    turn = is_low ? &low : &high;
    slot = set_next(turn, is_low ? next_low : next_high);

    f = flow_at(slot);
    a = f ? ack_at(slot, f->out) : NULL;
    if (!a)
        return NULL;
    trigger = pac_trigger(f, a->received);
    if (pac_in_flight && pac_in_flight + trigger > threshold) {
        // Hold it. Arriving packets run this again, and so does the end of the interval.
        *retry = since + interval();
        return NULL;
    }
    pac_in_flight += trigger;
    if (is_low)
        next_low = slot + 1;
    else
        next_high = slot + 1;
    skb = send_ack(sch, f, a, now);
    if (!f->len)
        set_remove(turn, slot);
    return skb;
}

// The kernel asks for the next packet: after an enqueue, after each packet that it has
// sent, and when our timer expires. ACKs come first, so that other traffic of this node
// cannot block them.
SEC("struct_ops")
struct sk_buff *BPF_PROG(pac_dequeue, struct Qdisc *sch)
{
    __u64 retry = 0;
    struct sk_buff *skb = next_ack(sch, &retry);

    if (skb)
        return skb;
    if (queue_len)
        return pop(sch); // the kernel asks again after this packet, so we need no timer
    if (retry)
        bpf_qdisc_watchdog_schedule(sch, retry, 0);
    return NULL;
}

// Nothing to prepare: everything is empty at first, and pac_reset empties it again
SEC("struct_ops")
int BPF_PROG(pac_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    return 0;
}

// Drop everything that is queued, and forget all flows. The kernel calls this when it
// removes the queue.
SEC("struct_ops")
void BPF_PROG(pac_reset, struct Qdisc *sch)
{
    struct sk_buff *skb;
    int i, j;

    bpf_for(i, 0, QUEUE_SIZE) {
        if (!queue_len)
            break;
        skb = pop(sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    bpf_for(i, 0, MAX_FLOWS) {
        struct pac_flow *f = flow_at(i);

        if (!f || !f->used)
            continue;
        bpf_for(j, 0, MAX_ACKS) {
            struct pac_ack *a = f->len ? ack_at(i, f->out) : NULL;

            if (!a)
                break;
            skb = bpf_kptr_xchg(&a->skb, NULL);
            if (skb)
                bpf_kfree_skb(skb);
            f->out++;
            f->len--;
        }
        close_flow(f, i);
        end_flow(f, i);
    }
    pac_in_flight = 0;
    sch->q.qlen = 0;
}

// Nothing to do: the kernel has called pac_reset before
SEC("struct_ops")
void BPF_PROG(pac_destroy, struct Qdisc *sch)
{
}

// Register the functions as a qdisc. sched_attach in ack_sched.h attaches it by its id.
SEC(".struct_ops")
struct Qdisc_ops ack_pac = {
    .id = "ack_pac",
    .enqueue = (void *)pac_enqueue,
    .dequeue = (void *)pac_dequeue,
    .init = (void *)pac_init,
    .reset = (void *)pac_reset,
    .destroy = (void *)pac_destroy,
};
