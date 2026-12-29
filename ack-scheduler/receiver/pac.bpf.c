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

#define MAX_FLOWS SLOTS     // flows tracked at once
#define MAX_ACKS 128        // queued ACKs of each flow (a power of two)
#define FLOW_BYTES 20000    // flows above this size have low priority (Table I)
#define BASE_RTT_NS 50000   // RTT without delayed ACKs, measured on our network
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

// Finds the state of a connection. Created when the connection opens.
struct pac_id {
    __u32 start; // sequence number of the first byte
    __u32 slot;  // slot in pac_flows, plus 1. 0 before the first data.
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct flow_key);
    __type(value, struct pac_id);
} pac_ids SEC(".maps");

struct pac_flow {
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

// One bit for each slot in pac_flows
static __u64 active;        // slots in use
static __u64 closing;       // flows that have ended, with ACKs still queued
static __u64 queued[2];     // flows with queued ACKs, with high (0) and low (1) priority
static __u32 next_slot[2];  // whose turn it is (round robin)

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
    return rtt_sum / (__builtin_popcountll(active) ?: 1);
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

// The first data of a flow has arrived: set up its state
static __always_inline void start_flow(struct pac_flow *f, __u32 slot, __u64 now)
{
    if (!active) { // nothing else is on its way: forget old estimates
        pac_in_flight = 0;
        smooth_rate = smooth_in_flight = 0;
        since = now;
        bytes = 0;
        rtt_sum = 0;
    }
    active |= 1ULL << (slot % MAX_FLOWS);
    f->received = f->acked = f->bytes = 0;
    f->out = f->len = 0;
    f->rtt = BASE_RTT_NS;
    f->since = now;
    f->last_rate = 0;
    f->slower = 0;
    f->window = initial_window;
    f->avoidance = false;
    rtt_sum += f->rtt;
    pac_in_flight += initial_window; // sent without an ACK of ours
}

// All ACKs of a finished flow are sent: free its slot
static __always_inline void end_flow(struct pac_flow *f, __u64 bit)
{
    active &= ~bit;
    closing &= ~bit;
    rtt_sum -= f->rtt;
}

// TCP sends a packet. ACKs of a flow with data are always queued: pac_dequeue decides.
SEC("struct_ops")
int BPF_PROG(pac_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u64 now = bpf_ktime_get_ns();
    struct pac_flow *f;
    struct pac_id *id;
    struct pac_ack *a;
    struct ack ack;

    if (!parse_ack(skb, &ack))
        return push(skb, sch, to_free);
    if (ack.syn) { // new connection
        struct pac_id new = {.start = ack.number};

        bpf_map_update_elem(&pac_ids, &ack.key, &new, BPF_ANY);
        return push(skb, sch, to_free);
    }
    id = bpf_map_lookup_elem(&pac_ids, &ack.key);
    if (!id || (!id->slot && (ack.end || ack.number == id->start || !~active)))
        return push(skb, sch, to_free); // no data yet, already closed, or too many flows

    bool is_new = !id->slot;
    __u32 received = ack.number - id->start;
    __u32 slot = is_new ? __builtin_ctzll(~active) : id->slot - 1;
    __u64 bit = 1ULL << (slot % MAX_FLOWS);

    f = flow_at(slot);
    if (!f)
        return push(skb, sch, to_free);
    if (is_new) {
        id->slot = slot + 1;
        start_flow(f, slot, now);
    }

    if (ack.end && (__s32)(received - f->received) < 0)
        received = f->received; // a reset need not acknowledge anything

    // Packets have arrived
    if ((__s32)(received - f->received) > 0) {
        __u32 arrived = received - f->received;

        f->received = received;
        f->bytes += arrived;
        bytes += arrived;
        pac_in_flight = pac_in_flight > arrived ? pac_in_flight - arrived : 0;
    } else if (received != f->received) {
        bpf_qdisc_skb_drop(skb, to_free); // older than an ACK that is already queued
        return NET_XMIT_SUCCESS;
    }
    update_phase(f, now);
    correct_in_flight(now);

    // The sender has finished, or the connection closes. The queued ACKs trigger nothing
    // now, so all of them may go, and we forget the flow.
    struct sock *sk = skb->sk;

    if (ack.end || (sk && sk->__sk_common.skc_state == TCP_CLOSE_WAIT)) {
        bpf_map_delete_elem(&pac_ids, &ack.key);
        queued[0] &= ~bit;
        queued[1] &= ~bit;
        closing |= bit;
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

    if (!(closing & bit)) {
        bool low = received > FLOW_BYTES;

        queued[!low] &= ~bit; // the flow may have changed its priority
        queued[low] |= bit;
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
    f->rtt = BASE_RTT_NS + delay;
    rtt_sum += f->rtt;
    f->acked = a->received;
    f->out++;
    f->len--;
    sch->q.qlen--;
    return bpf_kptr_xchg(&a->skb, NULL);
}

// The kernel asks for the next packet: after an enqueue, after each packet that it has
// sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(pac_dequeue, struct Qdisc *sch)
{
    struct pac_flow *f;
    struct pac_ack *a;
    struct sk_buff *skb;
    __u32 slot, first, trigger;
    __u64 now, flows, bit;
    bool low;

    if (queue_len)
        return pop(sch);
    if (!(closing | queued[0] | queued[1]))
        return NULL;
    now = bpf_ktime_get_ns();

    // Finished flows: their ACKs trigger nothing, so they need no check
    if (closing) {
        slot = __builtin_ctzll(closing) % MAX_FLOWS;
        f = flow_at(slot);
        a = f ? ack_at(slot, f->out) : NULL;
        if (!a)
            return NULL;
        skb = send_ack(sch, f, a, now);
        if (!f->len)
            end_flow(f, 1ULL << slot);
        return skb;
    }

    correct_in_flight(now);

    // Whose turn is it? High priority first. Within a priority: the next flow with queued
    // ACKs, starting from next_slot (round robin).
    low = !queued[0];
    flows = queued[low];
    first = next_slot[low] % MAX_FLOWS;
    if (first)
        flows = flows >> first | flows << (64 - first);
    slot = (__builtin_ctzll(flows) + first) % MAX_FLOWS;
    bit = 1ULL << slot;

    f = flow_at(slot);
    a = f ? ack_at(slot, f->out) : NULL;
    if (!a)
        return NULL;
    trigger = pac_trigger(f, a->received);
    if (pac_in_flight && pac_in_flight + trigger > threshold) {
        // Hold it. Arriving packets run this again, and so does the end of the interval.
        bpf_qdisc_watchdog_schedule(sch, since + interval(), 0);
        return NULL;
    }
    pac_in_flight += trigger;
    next_slot[low] = slot + 1;
    skb = send_ack(sch, f, a, now);
    if (!f->len)
        queued[low] &= ~bit;
    return skb;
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
    int i;

    bpf_for(i, 0, QUEUE_SIZE) {
        if (!queue_len)
            break;
        skb = pop(sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    bpf_for(i, 0, MAX_FLOWS * MAX_ACKS) {
        __u32 key = i;
        struct pac_ack *a = bpf_map_lookup_elem(&pac_acks, &key);

        if (!a)
            break;
        skb = bpf_kptr_xchg(&a->skb, NULL);
        if (skb)
            bpf_kfree_skb(skb);
    }
    active = closing = queued[0] = queued[1] = 0;
    pac_in_flight = 0;
    sch->q.qlen = 0;
}

// Nothing to do: the kernel has called pac_reset before
SEC("struct_ops")
void BPF_PROG(pac_destroy, struct Qdisc *sch)
{
}

// Register the functions as a qdisc. receiver.c attaches it by its id.
SEC(".struct_ops")
struct Qdisc_ops ack_pac = {
    .id = "ack_pac",
    .enqueue = (void *)pac_enqueue,
    .dequeue = (void *)pac_dequeue,
    .init = (void *)pac_init,
    .reset = (void *)pac_reset,
    .destroy = (void *)pac_destroy,
};
