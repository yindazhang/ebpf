// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
//
// This is a queueing discipline (qdisc) on the receiver's network card. Like PAC
// (ICNP'14), it releases a held ACK only if the traffic that the ACK triggers
// still fits under a threshold of in-flight bytes. Messages are served by priority:
// the one with the fewest bytes left, which can finish soonest, is never delayed.
// The others get what is left, again fewest bytes left first.
//
// The kernel holds the qdisc lock around enqueue and dequeue, so the global
// variables need no extra locking.
#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../common.h"

#define MAX_MSGS 64             // unfinished messages tracked at once
#define OTHER MAX_MSGS          // queue for everything that is not scheduled
#define MAX_HOLD_NS 10000000ULL // never hold an ACK longer (10 ms, below TCP's 200 ms timeout)
#define STALE_NS 1000000000ULL  // give up on a message after 1 s without data
#define NET_XMIT_SUCCESS 0
#define NET_XMIT_DROP 1

char LICENSE[] SEC("license") = "GPL";

// The few kernel structures used here (fields are located at load time)
struct sk_buff {
    unsigned int len;
} __attribute__((preserve_access_index));

struct qdisc_skb_head {
    __u32 qlen;
} __attribute__((preserve_access_index));

struct Qdisc {
    struct qdisc_skb_head q;
} __attribute__((preserve_access_index));

struct bpf_sk_buff_ptr {
    struct sk_buff *skb;
};

struct nlattr;
struct netlink_ext_ack;

struct Qdisc_ops {
    char id[16];
    int (*enqueue)(struct sk_buff *, struct Qdisc *, struct sk_buff **);
    struct sk_buff *(*dequeue)(struct Qdisc *);
    int (*init)(struct Qdisc *, struct nlattr *, struct netlink_ext_ack *);
    void (*reset)(struct Qdisc *);
    void (*destroy)(struct Qdisc *);
};

// Kernel functions
extern int bpf_dynptr_from_skb(struct __sk_buff *skb, __u64 flags, struct bpf_dynptr *ptr) __ksym;
extern void *bpf_dynptr_slice(const struct bpf_dynptr *ptr, __u64 offset, void *buf, __u64 size) __ksym;
extern void *bpf_obj_new_impl(__u64 type_id, void *meta) __ksym;
extern void bpf_obj_drop_impl(void *obj, void *meta) __ksym;
extern int bpf_list_push_back_impl(struct bpf_list_head *head, struct bpf_list_node *node, void *meta, __u64 off) __ksym;
extern struct bpf_list_node *bpf_list_pop_front(struct bpf_list_head *head) __ksym;
extern struct bpf_list_node *bpf_list_front(struct bpf_list_head *head) __ksym;
extern void bpf_kfree_skb(struct sk_buff *skb) __ksym;
extern void bpf_qdisc_skb_drop(struct sk_buff *skb, struct bpf_sk_buff_ptr *to_free) __ksym;
extern void bpf_qdisc_watchdog_schedule(struct Qdisc *sch, __u64 expire, __u64 delta_ns) __ksym;

// Set by receiver.c before loading
const volatile __u32 threshold;      // allowed in-flight bytes
const volatile __u32 initial_window; // bytes a sender sends before its first ACK

// Set by receiver.c while running: schedule messages that start from now on?
bool enabled;

// Statistics
__u64 delayed_acks;
__u64 max_delay_ns;

// A queued packet
struct ack {
    struct sk_buff __kptr *skb;
    struct bpf_list_node node;
    __u64 time;     // when it was queued
    __u32 received; // message bytes it acknowledges
};

struct msg {
    struct bpf_spin_lock lock;
    struct bpf_list_head acks __attribute__((btf_decl_tag("contains:ack:node")));
    __u64 last;     // when data last arrived
    __u32 queued;   // packets in the list
    __u32 received; // message bytes that have arrived
    __u32 granted;  // message bytes that released ACKs allow the sender to send
};

// Messages in arrival order (a ring buffer), plus the OTHER queue
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_MSGS + 1);
    __type(key, __u32);
    __type(value, struct msg);
} msgs SEC(".maps");

__u32 head, tail; // unfinished messages are numbered head .. tail - 1
__s64 in_flight;  // estimated bytes on their way to us

struct flow_key {
    __u32 addr;
    __u32 port;
};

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

// Decide which queue a packet belongs to, and record message progress
static __always_inline __u32 classify(struct sk_buff *skb, __u64 now, __u32 *received)
{
    struct {
        struct ethhdr eth;
        struct iphdr ip;
        struct tcphdr tcp;
    } __attribute__((packed)) buf, *hdr;
    struct bpf_dynptr ptr;

    if (bpf_dynptr_from_skb((struct __sk_buff *)skb, 0, &ptr))
        return OTHER;
    hdr = bpf_dynptr_slice(&ptr, 0, &buf, sizeof(buf));
    if (!hdr || hdr->eth.h_proto != bpf_htons(ETH_P_IP) || hdr->ip.ihl != 5 ||
        hdr->ip.protocol != IPPROTO_TCP || hdr->tcp.source != bpf_htons(PORT))
        return OTHER;

    struct flow_key key = {hdr->ip.daddr, hdr->tcp.dest};
    __u32 ack = bpf_ntohl(hdr->tcp.ack_seq);

    if (hdr->tcp.syn) { // new connection
        struct flow new = {.start = ack};

        bpf_map_update_elem(&flows, &key, &new, BPF_ANY);
        return OTHER;
    }

    struct flow *flow = bpf_map_lookup_elem(&flows, &key);

    if (!flow || ack == flow->start)
        return OTHER; // no message data yet

    bool first = !flow->numbered;

    if (first) {
        if (!enabled || tail - head >= MAX_MSGS)
            return OTHER;
        flow->number = tail;
        flow->numbered = 1;
    } else if (flow->number - head >= MAX_MSGS) {
        return OTHER; // already finished
    }

    __u32 slot = flow->number % MAX_MSGS;
    struct msg *m = bpf_map_lookup_elem(&msgs, &slot);

    if (!m)
        return OTHER;
    if (first) {
        m->received = 0;
        m->granted = initial_window;
        in_flight += m->granted;
        tail++;
    }

    __u32 bytes = ack - flow->start;

    if (bytes > MSG_SIZE || hdr->tcp.fin || hdr->tcp.rst)
        bytes = MSG_SIZE; // finished, or given up
    if (bytes > m->received) {
        if (bytes > m->granted) { // more arrived than we estimated
            in_flight += bytes - m->granted;
            m->granted = bytes;
        }
        in_flight -= bytes - m->received;
        m->received = bytes;
        m->last = now;
    }
    *received = bytes;
    return slot;
}

SEC("struct_ops")
int BPF_PROG(ack_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 received = 0;
    __u32 slot = classify(skb, now, &received);
    struct msg *m = bpf_map_lookup_elem(&msgs, &slot);
    struct ack *a = m ? bpf_obj_new_impl(bpf_core_type_id_local(struct ack), NULL) : NULL;

    if (!a) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    a->time = now;
    a->received = received;
    skb = bpf_kptr_xchg(&a->skb, skb);
    if (skb)
        bpf_qdisc_skb_drop(skb, to_free); // never happens: a->skb was empty

    bpf_spin_lock(&m->lock);
    bpf_list_push_back_impl(&m->acks, &a->node, NULL, 0);
    bpf_spin_unlock(&m->lock);
    m->queued++;
    sch->q.qlen++;
    return NET_XMIT_SUCCESS;
}

static __always_inline struct sk_buff *pop(struct msg *m)
{
    struct bpf_list_node *node;
    struct sk_buff *skb;
    struct ack *a;

    bpf_spin_lock(&m->lock);
    node = bpf_list_pop_front(&m->acks);
    bpf_spin_unlock(&m->lock);
    if (!node)
        return NULL;
    m->queued--;
    a = container_of(node, struct ack, node);
    skb = bpf_kptr_xchg(&a->skb, NULL);
    bpf_obj_drop_impl(a, NULL);
    return skb;
}

// How many more bytes would the message's next ACK let the sender send?
static __always_inline __u32 peek(struct msg *m, __u64 *time)
{
    struct bpf_list_node *node;
    __u32 received = 0, granted;

    *time = 0;
    bpf_spin_lock(&m->lock);
    node = bpf_list_front(&m->acks);
    if (node) {
        struct ack *a = container_of(node, struct ack, node);

        received = a->received;
        *time = a->time;
    }
    bpf_spin_unlock(&m->lock);

    // In slow start, each acknowledged byte lets the sender send two more
    granted = initial_window + 2 * received;
    if (granted > MSG_SIZE)
        granted = MSG_SIZE;
    return granted > m->granted ? granted - m->granted : 0;
}

static __always_inline struct sk_buff *release(struct Qdisc *sch, struct msg *m, __u32 trigger, __u64 delay)
{
    struct sk_buff *skb;

    m->granted += trigger;
    in_flight += trigger;
    if (delay > 5000) { // longer than normal processing
        delayed_acks++;
        if (delay > max_delay_ns)
            max_delay_ns = delay;
    }
    skb = pop(m);
    if (skb)
        sch->q.qlen--;
    return skb;
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(ack_dequeue, struct Qdisc *sch)
{
    __u64 now = bpf_ktime_get_ns();
    __u32 slot = OTHER;
    struct msg *m = bpf_map_lookup_elem(&msgs, &slot);
    __u32 first = OTHER, first_received = 0;
    __u32 next = OTHER, next_received = 0, next_trigger = 0;
    __u64 next_time = 0;
    struct sk_buff *skb;
    int i;

    if (m && m->queued) {
        skb = pop(m);
        if (skb)
            sch->q.qlen--;
        return skb;
    }

    // Forget the oldest messages once they are finished
    bpf_for(i, 0, MAX_MSGS) {
        if (head == tail)
            break;
        slot = head % MAX_MSGS;
        m = bpf_map_lookup_elem(&msgs, &slot);
        if (!m || m->queued || (m->received < MSG_SIZE && now - m->last < STALE_NS))
            break;
        in_flight -= (__s64)m->granted - m->received;
        head++;
    }

    // Find the message closest to completion, and the closest one that has an ACK
    // waiting. All messages have the same size, so that is the most bytes received.
    // Messages with equal progress go in arrival order.
    bpf_for(i, 0, MAX_MSGS) {
        __u64 time;
        __u32 trigger;

        if (head + i == tail)
            break;
        slot = (head + i) % MAX_MSGS;
        m = bpf_map_lookup_elem(&msgs, &slot);
        if (!m)
            break;
        if (m->received < MSG_SIZE && (first == OTHER || m->received > first_received)) {
            first = slot;
            first_received = m->received;
        }
        if (!m->queued)
            continue;

        trigger = peek(m, &time);
        if (!trigger || now - time >= MAX_HOLD_NS) // costs nothing, or waited too long
            return release(sch, m, trigger, now - time);
        if (next == OTHER || m->received > next_received) {
            next = slot;
            next_received = m->received;
            next_trigger = trigger;
            next_time = time;
        }
    }
    if (next == OTHER)
        return NULL; // no ACK is waiting

    if (next == first || in_flight + next_trigger <= threshold) {
        m = bpf_map_lookup_elem(&msgs, &next);
        return m ? release(sch, m, next_trigger, now - next_time) : NULL;
    }

    // Hold it. The next ACK we send runs this again; the timer is only a safety net.
    bpf_qdisc_watchdog_schedule(sch, now + MAX_HOLD_NS, 0);
    return NULL;
}

SEC("struct_ops")
int BPF_PROG(ack_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    return 0;
}

// Drop everything that is queued
SEC("struct_ops")
void BPF_PROG(ack_reset, struct Qdisc *sch)
{
    int i, j;

    bpf_for(i, 0, MAX_MSGS + 1) {
        __u32 slot = i;
        struct msg *m = bpf_map_lookup_elem(&msgs, &slot);

        if (!m)
            break;
        bpf_for(j, 0, 100000) {
            struct sk_buff *skb;

            if (!m->queued)
                break;
            skb = pop(m);
            if (skb)
                bpf_kfree_skb(skb);
        }
    }
    head = tail = 0;
    in_flight = 0;
    sch->q.qlen = 0;
}

SEC("struct_ops")
void BPF_PROG(ack_destroy, struct Qdisc *sch)
{
}

SEC(".struct_ops")
struct Qdisc_ops ack_prio = {
    .id = "ack_prio",
    .enqueue = (void *)ack_enqueue,
    .dequeue = (void *)ack_dequeue,
    .init = (void *)ack_init,
    .reset = (void *)ack_reset,
    .destroy = (void *)ack_destroy,
};
