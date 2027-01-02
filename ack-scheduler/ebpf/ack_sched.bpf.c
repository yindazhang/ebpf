// Receiver (node0): schedule incoming messages by delaying outgoing ACKs.
//
// This is a queueing discipline (qdisc) on the receiver's network card. An ACK waits until
// the link has room for the traffic that it triggers, even without congestion:
//  1. An ACK that triggers no traffic goes at once.
//  2. The others may reserve the link only a short time t ahead.
//  3. Priority: ACKs of worse messages wait until the link has no planned work left.
// See calculate_ack_wait_time in schedule.bpf.h.
//
// Every hardware queue of the network card has its own qdisc instance, with its own lock. Linux sends a packet
// through the queue of the CPU that it runs on, so CPUs send ACKs in parallel.
//
// A queue ranks its own ACKs (queue ranking). To compare them with other queues, it uses the global ranking. Both may
// be slightly out of date, so sometimes an ACK goes a little too early or too late. See ranking.bpf.h.
//
// This file is about the ACKs that we send. It has the functions that the kernel calls for them, also those of a
// baseline that sends everything at once (ack_mq_empty). The other files:
//   connection  the connections with their messages: how far is each one, and what does an ACK trigger?
//   queue       for each CPU: packets between mq_enqueue and mq_dequeue: held_acks and mq_queue (all other packets)
//   ranking     which message is the best: in one queue, and in all of them
//   schedule    the policy: which message is more important, and how long does an ACK have to wait?
//   thrift      finds the messages in the data that arrives, and their sizes
//   packet      reads headers
//   config      all settings
//   kernel      what we use of the kernel, and how a qdisc works
#include "connection.bpf.h"
#include "packet.bpf.h"
#include "queue.bpf.h"
#include "schedule.bpf.h"

char LICENSE[] SEC("license") = "GPL";

// What happens to an ACK:
//
//   limit_announced_window   announce only as much as the ACK should trigger
//
//   mq_enqueue               parse_outgoing_packet: which connection is it for?
//                            atomic_raise_to: how far is that message now?
//                            add_to_held_acks: at the level of its message. At the highest one if it triggers nothing
//
//   mq_dequeue               choose_next_held_ack: does the best held ACK, or one that has waited too long, go now?
//                            calculate_ack_wait_time decides this
//                              yes: take_from_held_acks, account_for_released_ack (reserves the link), and send it
//                              no: take_from_mq_queue and send it. If there is none, set a timer to look again
//
//   stop_counting_late_data  the data that the ACK has triggered should have arrived, but has not
//
// Held ACKs come first, so that other traffic of this node cannot block them. All other
// packets, also those that carry data on our connections, never wait.

// Statistics
__u64 max_delay_ns __attribute__((aligned(64))); // of an ACK

// Move a message to its present level in the global ranking, as long as it needs more ACKs. Otherwise take it out: a
// message that only waits for its last bytes would hold back the others for nothing.
static __always_inline void update_global_ranking(struct connection *conn, __u32 id)
{
    __u32 level = calculate_priority_level(conn->message_size - conn->received);

    set_global_ranking(&conn->global_level, conn->allowed_to_send < conn->message_size ? level : NOT_RANKED);
    if (READ_ONCE(conn->message_id) != id) // another CPU has closed the connection at the same time
        set_global_ranking(&conn->global_level, NOT_RANKED);
}

// Update all our state for an ACK that we release: the message, the link, and when the data should arrive. It is the
// newest one of its connection, so it acknowledges all that has arrived. This does not send the ACK.
static __always_inline void account_for_released_ack(struct connection *conn, __u32 id, __u64 now)
{
    __u32 triggered_bytes, received = conn->received;
    __u64 deadline;

    triggered_bytes = atomic_raise_to(&conn->allowed_to_send, calculate_allowed_bytes(conn));
    atomic_raise_to(&conn->acknowledged, received);
    if (received == conn->message_size)
        return; // complete: nothing more will arrive
    if (triggered_bytes) {
        reserve_link_time(triggered_bytes, now);
        update_global_ranking(conn, id);
    }
    // The data should arrive when the link has carried everything planned, plus a few RTTs because it can be late
    deadline = now + get_time_until_link_free(now) + LATE_RTTS * (__u64)min_rtt_ns;
    conn->arrival_deadline = deadline;
    bpf_timer_start(&conn->late_data_timer, deadline - now, 0);
}

// The ACK of this queue that goes next, if one may go now. If not, `retry_time` is when to look again.
static __always_inline struct held_ack *choose_next_held_ack(struct qdisc_state *state, __u64 now, __u64 *retry_time)
{
    struct held_ack *held = state->held_acks_count ? get_held_ack_slot(state->held_acks_oldest_slot) : NULL;
    __u64 max_hold = MAX_HOLD_NS_AT_100G * 100 / rate_gbps, deadline = NEVER, wait;
    struct connection *conn;

    // Safety net, in case our estimates are wrong (for example after packet loss): an ACK that has waited too long goes
    // first. On a slower link, messages take longer, so ACKs have to wait longer for their turn: 10 ms at 100 Gb/s,
    // 20 ms at 50 Gb/s, and so on. But at most 50 ms, which is far below TCP's timeout of 200 ms.
    if (held)
        deadline = held->held_since + (max_hold < MAX_HOLD_NS_ANY_SPEED ? max_hold : MAX_HOLD_NS_ANY_SPEED);
    if (now >= deadline)
        return held;

    if (!state->ranking.used_levels)
        return NULL;
    held = get_held_ack_slot(get_best_slot_in_queue(&state->ranking));
    conn = held ? find_connection_of_message(held->peer, held->id) : NULL;
    if (!conn)
        return held; // the message is gone, so its ACK triggers nothing
    // Other ACKs of this message may have been sent in the meantime, so we calculate again how long it has to wait
    wait = calculate_ack_wait_time(calculate_triggered_bytes(conn),
                                   calculate_priority_level(conn->message_size - conn->received), now);
    if (wait == SEND_NOW)
        return held;
    *retry_time = now + wait < deadline ? now + wait : deadline;
    return NULL;
}

// We send a packet. Before it reaches the queue, make the window smaller that it announces: how many more bytes the
// sender may send. Never larger, because TCP may have no memory for more. The queue itself cannot change packets.
//
// We decide this ourselves. A message starts with 10 packets, and the window grows by one byte for each acknowledged
// byte, as in TCP's slow start. A new connection does the same by itself. But on a connection that has sent messages
// before, TCP would allow much more, so that much of a message would arrive before we can schedule it.
// At the end, the window allows the rest of the message, and the first 10 packets of the next one.
SEC("tcx/egress")
int limit_announced_window(struct __sk_buff *skb)
{
    __u32 tcp_offset = sizeof(struct ethhdr) + sizeof(struct iphdr), bytes_left, window_bytes, window;
    struct outgoing_packet packet;
    struct connection *conn;
    __be16 old_window, new_window;
    __s32 received;

    if (!parse_outgoing_packet(skb, &packet))
        return TCX_NEXT;
    conn = bpf_map_lookup_elem(&connections, &packet.peer);
    if (!conn || conn->message_size == NO_MESSAGE || conn->reader.wrong_format)
        return TCX_NEXT;
    if ((__s32)(packet.ack_seq - conn->reader.next_seq) > 0)
        return TCX_NEXT; // we have missed the start of a message, so we do not know this one: send it as usual
    received = packet.ack_seq - conn->message_start_seq;
    if (received < 0) { // an old ACK, for the message before: allow the first packets of this one
        window_bytes = conn->estimated_initial_window - received;
    } else {
        bytes_left = received < conn->message_size ? conn->message_size - received : 0;
        window_bytes = conn->estimated_initial_window + (received < bytes_left ? received : bytes_left);
    }
    // As it is in the packet: divided by 2^window_scale. Round up, or the last packet would not fit.
    window = (window_bytes + (1 << conn->window_scale) - 1) >> conn->window_scale;
    if (window < packet.window) {
        old_window = bpf_htons(packet.window);
        new_window = bpf_htons(window);
        bpf_l4_csum_replace(skb, tcp_offset + offsetof(struct tcphdr, check), old_window, new_window, 2);
        bpf_skb_store_bytes(skb, tcp_offset + offsetof(struct tcphdr, window), &new_window, 2, 0);
    }
    if (received >= 0)
        conn->receive_window = (window < packet.window ? window : packet.window) << conn->window_scale;
    return TCX_NEXT;
}

// The kernel gives us a packet to send. ACKs of connections that we know go to held_acks, everything else to mq_queue.
// The kernel calls mq_dequeue next, which decides what goes now.
SEC("struct_ops")
int BPF_PROG(mq_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    struct qdisc_state *state = get_qdisc_state(sch);
    __u64 now = bpf_ktime_get_ns();
    struct outgoing_packet packet;
    struct connection *conn;
    struct held_ack *held;
    __u32 id, level, received;

    if (!state) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    conn = parse_outgoing_packet((struct __sk_buff *)skb, &packet) ?
               bpf_map_lookup_elem(&connections, &packet.peer) : NULL;
    // Read it once, before everything else. So update_global_ranking notices if another CPU closes the connection.
    id = conn ? READ_ONCE(conn->message_id) : 0;
    held = conn ? get_held_ack_slot(id) : NULL;
    if (!held)
        return add_to_mq_queue(state, skb, sch, to_free); // not for a connection that we know

    received = packet.ack_seq - conn->message_start_seq; // bytes of the present message that it acknowledges
    if (conn->message_size != NO_MESSAGE && (__s32)received > 0) { // otherwise it is for an earlier message
        if (received > conn->message_size)
            received = conn->message_size; // complete, and the next one starts
        // The first ACK: the rest of the first packets is on its way, and no ACK has reserved the link for it
        if (conn->received == 0 && conn->allowed_to_send > received)
            reserve_link_time(conn->allowed_to_send - received, now);
        // This ACK tells us that these bytes have arrived. So we need not count the data in every packet. More may have
        // arrived than we have estimated, so raise allowed_to_send too, and first: it must never be less than
        // `received`.
        atomic_raise_to(&conn->allowed_to_send, received);
        atomic_raise_to(&conn->received, received);
        update_global_ranking(conn, id);
    }

    if (packet.must_send_now) { // it is not only an ACK, so a newer one must not replace it
        account_for_released_ack(conn, id, now);
        return add_to_mq_queue(state, skb, sch, to_free);
    }
    // An ACK that triggers nothing never has to wait, so it gets the highest level
    level = calculate_triggered_bytes(conn) ?
                calculate_priority_level(conn->message_size - conn->received) : PRIORITY_LEVELS - 1;
    return add_to_held_acks(state, held, packet.peer, id, level, skb, now, sch, to_free);
}

// The kernel asks for the next packet of this queue: after an enqueue, after each packet that
// it has sent, and when our timer expires
SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_dequeue, struct Qdisc *sch)
{
    struct qdisc_state *state = get_qdisc_state(sch);
    __u64 now = bpf_ktime_get_ns(), retry_time = NEVER;
    struct held_ack *held = NULL;
    struct connection *conn;
    __u64 peer, held_since;
    struct sk_buff *ack;
    __u32 id;
    int i;

    if (!state)
        return NULL;
    // Usually the first try finds an ACK. But slots can be empty, if another queue was faster. Skip at most 64 of them,
    // because we hold the lock of the queue.
    bpf_for(i, 0, 64) {
        held = choose_next_held_ack(state, now, &retry_time);
        if (!held)
            break;
        peer = held->peer; // other queues can use the slot as soon as we have taken it
        id = held->id;
        held_since = held->held_since;
        ack = take_from_held_acks(state, held, sch);
        if (!ack)
            continue; // another queue has sent it
        conn = find_connection_of_message(peer, id);
        if (conn)
            account_for_released_ack(conn, id, now);
        if (held_since < now && now - held_since > max_delay_ns) // another CPU can have listed it after `now`
            max_delay_ns = now - held_since;
        return ack;
    }
    if (held)
        retry_time = now; // there may be more empty slots
    if (state->mq_queue_count)
        return take_from_mq_queue(state, sch); // the kernel asks again after this packet, so we need no timer
    if (retry_time != NEVER)
        bpf_qdisc_watchdog_schedule(sch, retry_time, 0);
    return NULL;
}

// Baseline: the same, but without scheduling. It sends every packet at once, in order.
SEC("struct_ops")
int BPF_PROG(mq_empty_enqueue, struct sk_buff *skb, struct Qdisc *sch, struct bpf_sk_buff_ptr *to_free)
{
    struct qdisc_state *state = get_qdisc_state(sch);

    if (!state) {
        bpf_qdisc_skb_drop(skb, to_free);
        return NET_XMIT_DROP;
    }
    return add_to_mq_queue(state, skb, sch, to_free);
}

SEC("struct_ops")
struct sk_buff *BPF_PROG(mq_empty_dequeue, struct Qdisc *sch)
{
    struct qdisc_state *state = get_qdisc_state(sch);

    return state ? take_from_mq_queue(state, sch) : NULL;
}

// The kernel has created this qdisc: store the number of its hardware queue. Everything else is empty at first, and
// mq_reset empties it again.
SEC("struct_ops")
int BPF_PROG(mq_init, struct Qdisc *sch, struct nlattr *opt, struct netlink_ext_ack *extack)
{
    struct qdisc_state *state = get_qdisc_state(sch);

    if (state)
        state->queue_index = get_queue_index(sch);
    return 0;
}

// Drop all packets of this qdisc. The kernel calls this when it removes the qdisc, and also each time another one is
// attached.
SEC("struct_ops")
void BPF_PROG(mq_reset, struct Qdisc *sch)
{
    struct qdisc_state *state = get_qdisc_state(sch);
    struct sk_buff *skb;
    int i;

    if (!state)
        return;
    bpf_for(i, 0, MQ_QUEUE_SIZE) {
        if (!state->mq_queue_count)
            break;
        skb = take_from_mq_queue(state, sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    bpf_for(i, 0, MAX_CONNECTIONS * PRIORITY_LEVELS) {
        struct held_ack *held = get_held_ack_slot(get_best_slot_in_queue(&state->ranking));
        struct connection *conn;

        if (!held || !state->ranking.used_levels)
            break;
        conn = find_connection_of_message(held->peer, held->id);
        if (conn)
            set_global_ranking(&conn->global_level, NOT_RANKED); // its ACK is lost
        skb = take_from_held_acks(state, held, sch);
        if (skb)
            bpf_kfree_skb(skb);
    }
    sch->q.qlen = 0;
}

// Nothing to do: the kernel calls mq_reset before this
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
