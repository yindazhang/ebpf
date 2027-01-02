// The connections: each one opens, sends one message after the other, and closes.
//
//   track_incoming_messages   a packet arrives from the network. With its first data, we add the connection. If a
//                             message starts in the packet, it becomes the present message of the connection.
//   remove_closed_connection  Linux has closed the connection: remove it.
//
// Every open connection has its own state, with its present message. A message stays there until the next one starts.
// We schedule only connections that we know. The packets of all others are sent as usual.
//
// Every message has a number (id). id % MAX_CONNECTIONS is the slot of its connection. The slot belongs to the
// connection as long as it is open, and to no other one. The queues and their rankings use it. A new connection gets it
// again after this one is closed, like a file descriptor. The number grows by MAX_CONNECTIONS with every message. So
// whoever still has an old number can see that the message is gone.
#pragma once

#include "packet.bpf.h"
#include "schedule.bpf.h"
#include "thrift.bpf.h"

#define NEVER (~0ULL) // later than every other time
#define NO_MESSAGE 0 // instead of a size: the connection has not sent a message yet

struct connection {
    struct thrift_reader reader; // how far we have read its data, to find the messages
    __u32 window_scale;          // the windows that we announce are divided by 2^window_scale

    // How much the sender sends of a message before our first ACK for it. For the first message this is a guess, see
    // initialize_connection. Later ones cannot get more, because our ACKs allow only this much
    // (limit_announced_window).
    __u32 estimated_initial_window;

    // The present message: the last one that has started. received <= allowed_to_send <= message_size. What is between
    // the first two is still on its way to us.
    __u32 message_id;        // its number
    __u32 message_start_seq; // sequence number of its first byte
    __u32 message_size;      // bytes, or NO_MESSAGE
    __u32 received;          // bytes that have arrived. Our newest ACK acknowledges them
    __u32 receive_window;    // how many more bytes this ACK allows, as we have written it into the packet
    __u32 allowed_to_send;   // bytes that the sender may send: the first packets, and what our released ACKs allow
    __u32 acknowledged;      // bytes that the released ACKs acknowledge
    __u32 global_level;      // its level in `global_ranking` (ranking.bpf.h), or NOT_RANKED
    __u64 arrival_deadline;  // when all bytes that it was allowed to send should have arrived, or NEVER

    struct bpf_timer late_data_timer; // calls stop_counting_late_data at the deadline
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONNECTIONS);
    __type(key, __u64); // peer: address and port of the sender
    __type(value, struct connection);
} connections SEC(".maps"); // find one with bpf_map_lookup_elem: NULL if we do not know it

// Numbers of closed connections, to use them again
struct {
    __uint(type, BPF_MAP_TYPE_QUEUE);
    __uint(max_entries, MAX_CONNECTIONS);
    __type(value, __u32);
} free_ids SEC(".maps");

// The next number that no connection has had before
__u32 next_unused_id;

// Connections that we could not remember, because more than MAX_CONNECTIONS were open. This must never happen:
// programs have to check it, and report an error.
__u64 connections_over_limit;

// The connection of the message with this number. NULL if the message is gone: the connection has closed, or sends the
// next message.
static __always_inline struct connection *find_connection_of_message(__u64 peer, __u32 id)
{
    struct connection *conn = bpf_map_lookup_elem(&connections, &peer);

    return conn && READ_ONCE(conn->message_id) == id ? conn : NULL;
}

// ---- Open ----

// Set all fields of a connection, except its number, from what its socket knows. Returns false if this packet is not
// the first data of the connection: then we do not know where its messages start.
//
// Often, TCP has not processed the last packet that opens the connection yet, although it has arrived before this one.
// Then there is only a request.
static __always_inline bool initialize_connection(struct connection *conn, struct __sk_buff *skb,
                                                  struct incoming_packet *packet)
{
    struct bpf_sock *sk = bpf_skc_lookup_tcp(skb, &packet->socket_address, sizeof(packet->socket_address.ipv4),
                                             BPF_F_CURRENT_NETNS, 0);
    __u32 largest_packet, first_packets;
    struct tcp_request_sock *request;
    struct tcp_sock *tcp;

    if (!sk)
        return false;
    *conn = (struct connection){.global_level = NOT_RANKED};
    request = bpf_skc_to_tcp_request_sock(sk);
    tcp = request ? NULL : bpf_skc_to_tcp_sock(sk);
    if (request) {
        conn->reader.next_seq = request->rcv_isn + 1;
        conn->window_scale = BPF_CORE_READ_BITFIELD_PROBED(request, req.rcv_wscale);
        largest_packet = request->req.req.mss;
    } else if (tcp && !tcp->bytes_received) {
        conn->reader.next_seq = tcp->rcv_nxt;
        conn->window_scale = BPF_CORE_READ_BITFIELD_PROBED(tcp, rx_opt.rcv_wscale);
        largest_packet = tcp->rx_opt.mss_clamp;
    } else {
        bpf_sk_release(sk);
        return false;
    }
    bpf_sk_release(sk);

    // Linux starts with 10 packets. 12 bytes of each are for the timestamp. But while a connection opens, TCP cannot
    // announce a window of more than 65535 bytes, so the sender cannot send more.
    //
    // TODO: the 10 packets are a guess, because the sender does not tell us its real number. Adjust it later, for
    // example by measuring how much arrives before our first ACK can have an effect.
    first_packets = 10 * (largest_packet - 12);
    conn->estimated_initial_window = first_packets < 65535 ? first_packets : 65535;
    return true;
}

// The timer of a connection has expired: data that should have arrived by now is late. Probably it does not exist: the
// sender has no more, a smaller window than we thought, or it is gone. So stop counting it. If it arrives after all,
// mq_enqueue counts it again.
static int stop_counting_late_data(void *map, __u64 *peer, struct connection *conn)
{
    __u32 allowed = conn->allowed_to_send;

    if (bpf_ktime_get_ns() < conn->arrival_deadline)
        return 0; // in the meantime, we have allowed more data, and started the timer again
    __sync_bool_compare_and_swap(&conn->allowed_to_send, allowed, conn->received); // if it has changed, we keep it
    // If no ACK of the message waits either, it cannot use the link. So take it out until data arrives.
    if (conn->acknowledged >= conn->received)
        set_global_ranking(&conn->global_level, NOT_RANKED);
    return 0;
}

// Add a connection, and give it a number. Returns NULL if there are too many connections.
static __always_inline struct connection *add_connection(__u64 peer, struct connection *new)
{
    struct connection *conn;
    __u32 id;

    // Use the number of a closed connection again. If there is none, take a new number.
    if (!WORKED(bpf_map_pop_elem(&free_ids, &id))) {
        id = __sync_fetch_and_add(&next_unused_id, 1);
        if (id >= MAX_CONNECTIONS) { // all numbers belong to open connections
            __sync_fetch_and_add(&connections_over_limit, 1);
            return NULL;
        }
    }
    new->message_id = id;

    if (!WORKED(bpf_map_update_elem(&connections, &peer, new, BPF_NOEXIST))) { // the map is full
        __sync_fetch_and_add(&connections_over_limit, 1);
        bpf_map_push_elem(&free_ids, &id, BPF_ANY); // give the number back
        return NULL;
    }
    conn = bpf_map_lookup_elem(&connections, &peer);
    if (conn) {
        bpf_timer_init(&conn->late_data_timer, &connections, CLOCK_MONOTONIC);
        bpf_timer_set_callback(&conn->late_data_timer, stop_counting_late_data);
    }
    return conn;
}

// ---- Close ----

// Remove a connection, if we know it. This also stops its timer. Its number can be used again.
static __always_inline void remove_connection(__u64 peer)
{
    struct connection *conn = bpf_map_lookup_elem(&connections, &peer);
    __u32 id;

    if (!conn)
        return;
    conn->message_size = NO_MESSAGE; // so it cannot return to the global ranking
    set_global_ranking(&conn->global_level, NOT_RANKED);
    id = __sync_fetch_and_add(&conn->message_id, MAX_CONNECTIONS) + MAX_CONNECTIONS;
    if (WORKED(bpf_map_delete_elem(&connections, &peer))) // if two CPUs try it, it works for only one
        bpf_map_push_elem(&free_ids, &id, BPF_ANY);
}

// ---- The present message: how far it is, and what our ACKs allow ----

// Raise a number to `target`, while other CPUs may raise it too. It never goes down.
// Returns by how much this CPU raised it, so that every byte is counted by only one CPU.
// 0 if the number is already high enough, or if another CPU was faster.
static __always_inline __u32 atomic_raise_to(__u32 *number, __u32 target)
{
    __u32 old = READ_ONCE(*number);

    if (target <= old || !__sync_bool_compare_and_swap(number, old, target))
        return 0;
    return target - old;
}

// Set the fields of the present message for a new one of `size` bytes, which starts at this sequence number. Nothing of
// it has arrived yet. It gets the next number. Only global_level stays: its first ACK updates it.
static __always_inline void initialize_message(struct connection *conn, __u32 start_seq, __u32 size)
{
    conn->message_size = NO_MESSAGE; // for now, if another CPU looks at it
    __sync_fetch_and_add(&conn->message_id, MAX_CONNECTIONS);
    conn->message_start_seq = start_seq;
    conn->received = conn->acknowledged = 0;
    conn->receive_window = conn->estimated_initial_window; // until its first ACK
    // This needs no ACK
    conn->allowed_to_send = conn->estimated_initial_window < size ? conn->estimated_initial_window : size;
    conn->arrival_deadline = NEVER; // until we release an ACK
    barrier(); // the size must be last
    conn->message_size = size;
}

// How many bytes of the message may the sender have sent in total, after our newest ACK?
//
// Example with 14 KB for the first 10 packets: an ACK for 60 KB has a window of 14 + 60 KB (limit_announced_window), so
// it allows 134 KB.
static __always_inline __u32 calculate_allowed_bytes(struct connection *conn)
{
    __u32 allowed = conn->received + conn->receive_window;

    return allowed < conn->message_size ? allowed : conn->message_size;
}

// How many more bytes does this ACK let the sender send? This is the traffic that it "triggers": what it allows,
// without what was already allowed. If 128 KB were allowed in the example above, the ACK triggers 6 KB.
static __always_inline __u32 calculate_triggered_bytes(struct connection *conn)
{
    __u32 allowed = calculate_allowed_bytes(conn), already_allowed = conn->allowed_to_send;

    return allowed > already_allowed ? allowed - already_allowed : 0;
}

// ---- What the kernel calls ----

// A packet has arrived from the network. Add its connection if it is new, and find the messages that start in the
// packet, with their sizes. This does not change the packet.
SEC("tcx/ingress")
int track_incoming_messages(struct __sk_buff *skb)
{
    struct incoming_packet packet;
    struct connection *conn, new;
    __u32 start_seq, size;
    int i;

    if (!parse_incoming_packet(skb, &packet))
        return TCX_NEXT;
    // A new connection. We can still know an old one with the same address and port, if it sent data but never opened
    // completely, because too many were waiting for accept(). Linux does not report the end of those.
    if (packet.opens_connection)
        remove_connection(packet.peer);
    if (!packet.data_len)
        return TCX_NEXT;
    conn = bpf_map_lookup_elem(&connections, &packet.peer);
    if (!conn && initialize_connection(&new, skb, &packet))
        conn = add_connection(packet.peer, &new);
    if (!conn)
        return TCX_NEXT;
    bpf_for(i, 0, packet.data_len) { // often one message, but there can be many small ones
        if (!find_next_message(&conn->reader, skb, &packet, &start_seq, &size))
            break;
        initialize_message(conn, start_seq, size);
    }
    return TCX_NEXT;
}

// Remove a connection when Linux has closed it. Linux calls this for every TCP connection of this machine, when it
// opens and when its state changes. Unlike tracing programs, it is never skipped.
SEC("sockops")
int remove_closed_connection(struct bpf_sock_ops *sk)
{
    if (sk->family != AF_INET || sk->local_port != port)
        return 1;
    if (sk->op == BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB) // it is open: tell us when its state changes
        bpf_sock_ops_cb_flags_set(sk, BPF_SOCK_OPS_STATE_CB_FLAG);
    else if (sk->op == BPF_SOCK_OPS_STATE_CB && sk->args[1] == BPF_TCP_CLOSE) // args[1] is the new state
        remove_connection(make_peer_key(sk->remote_ip4, sk->remote_port >> 16)); // the port is in the upper half
    return 1; // always: we forbid nothing
}
