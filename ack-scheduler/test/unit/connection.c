// Tests connection.bpf.h: the life of a connection, and its messages
#include "fake.h"

// Only few connections at once, so that the numbers are used again soon
#undef MAX_CONNECTIONS
#define MAX_CONNECTIONS 8
#include "../../ebpf/connection.bpf.h"

#define SENDER bpf_htonl(0x0a0a0102)
#define BEGIN 1000 // sequence number of the first byte

static struct tcp_request_sock request = {.rcv_isn = BEGIN - 1, .req.rcv_wscale = 7, .req.req.mss = 1460};

// The state of a connection. NULL if the scheduler does not know it.
static struct connection *find_connection(__u64 peer)
{
    return bpf_map_lookup_elem(&connections, &peer);
}

// A packet arrives with these bytes of the connection. A message of `size` bytes starts at byte `at`.
static void packet_arrives(int sender_port, bool syn, __u32 from, __u32 len, __u32 at, __u32 size)
{
    struct fake_segment p = {};
    struct headers *h = (struct headers *)p.bytes;

    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.saddr = SENDER;
    h->ip.tot_len = bpf_htons(40 + len);
    h->tcp.source = bpf_htons(sender_port);
    h->tcp.dest = bpf_htons(port);
    h->tcp.seq = bpf_htonl(BEGIN + from);
    h->tcp.doff = 5;
    h->tcp.syn = syn;
    if (size)
        *(__u32 *)(p.bytes + sizeof(*h) + at - from) = bpf_htonl(size - 4);
    CHECK(track_incoming_messages(&p.skb) == TCX_NEXT);
}

// Linux changes the state of the socket
static void change_state(int sender_port, int our_port, int state)
{
    struct bpf_sock_ops sk = {
        .op = BPF_SOCK_OPS_STATE_CB, .args = {BPF_TCP_ESTABLISHED, state}, .family = AF_INET,
        .remote_ip4 = SENDER, .remote_port = bpf_htonl(sender_port), .local_port = our_port,
    };

    remove_closed_connection(&sk);
}

// We must ask for the changes of our connections, and only of ours
static void test_ask_for_changes(void)
{
    struct bpf_sock_ops sk = {.op = BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB, .family = AF_INET, .local_port = 1234};

    remove_closed_connection(&sk);
    CHECK(!sk.bpf_sock_ops_cb_flags);
    sk.local_port = port;
    remove_closed_connection(&sk);
    CHECK(sk.bpf_sock_ops_cb_flags == BPF_SOCK_OPS_STATE_CB_FLAG);
}

// What we learn from the socket with the first data
static void test_initialize(void)
{
    struct tcp_request_sock request = {
        .rcv_isn = 999, .req = {.rcv_wscale = 7, .req.mss = 1460},
    };
    struct tcp_sock tcp = {
        .rcv_nxt = 5000, .rx_opt = {.rcv_wscale = 10, .mss_clamp = 500},
    };
    struct incoming_packet incoming = {};
    struct fake_segment p = {};
    struct connection c;

    CHECK(!initialize_connection(&c, &p.skb, &incoming)); // no socket

    fake_request = &request; // the connection is not completely open yet
    CHECK(initialize_connection(&c, &p.skb, &incoming) && c.reader.next_seq == 1000 && c.window_scale == 7);
    CHECK(c.estimated_initial_window == 14480 && c.message_size == NO_MESSAGE);
    CHECK(c.global_level == NOT_RANKED);
    request.req.req.mss = 8960; // 10 of these packets are more than the first window allows
    CHECK(initialize_connection(&c, &p.skb, &incoming) && c.estimated_initial_window == 65535);
    fake_request = NULL;

    fake_tcp = &tcp; // it is open. This sender has smaller packets
    CHECK(initialize_connection(&c, &p.skb, &incoming) && c.reader.next_seq == 5000 && c.window_scale == 10);
    CHECK(c.estimated_initial_window == 4880);
    tcp.bytes_received = 1; // it has sent data before
    CHECK(!initialize_connection(&c, &p.skb, &incoming));
    fake_tcp = NULL;
}

static void test_initialize_message(void)
{
    struct connection m = {
        .estimated_initial_window = 777, .message_id = 5, .message_size = 100, .received = 100,
        .allowed_to_send = 100, .acknowledged = 100, .arrival_deadline = 100,
    };

    initialize_message(&m, 1000, 5000);
    CHECK(m.message_start_seq == 1000 && m.message_size == 5000);
    CHECK(!m.received && !m.acknowledged && m.arrival_deadline == NEVER);
    CHECK(m.message_id == 5 + MAX_CONNECTIONS); // a new number, but the same connection
    CHECK(m.allowed_to_send == 777); // the first packets need no ACK
    initialize_message(&m, 6000, 500);
    CHECK(m.allowed_to_send == 500); // a small message needs none at all
}

// What does our newest ACK allow?
static void test_allowed(void)
{
    struct connection c = {.estimated_initial_window = 14480};

    initialize_message(&c, 1000, 500000);
    CHECK(calculate_allowed_bytes(&c) == 14480 && calculate_triggered_bytes(&c) == 0); // the first packets
    c.received = 2896;
    c.receive_window = 14480 + 2896;
    CHECK(calculate_allowed_bytes(&c) == 14480 + 2 * 2896 && calculate_triggered_bytes(&c) == 2 * 2896);
    c.allowed_to_send = 14480 + 2 * 2896; // released: the same ACK again triggers nothing
    CHECK(calculate_triggered_bytes(&c) == 0);
    c.receive_window = 5000; // TCP has allowed less: this triggers nothing either
    CHECK(calculate_triggered_bytes(&c) == 0);
    // Never more than the message has
    c.received = 400000;
    c.receive_window = 14480 + 100000;
    c.allowed_to_send = 430000;
    CHECK(calculate_allowed_bytes(&c) == 500000 && calculate_triggered_bytes(&c) == 70000);

    // A small message: all is allowed from the beginning
    initialize_message(&c, 1000, 4000);
    CHECK(calculate_allowed_bytes(&c) == 4000 && calculate_triggered_bytes(&c) == 0);
}

// The timer for late data
static void test_late_data(void)
{
    struct connection c = {.message_size = 500000, .received = 1000, .acknowledged = 1000, .allowed_to_send = 9000,
                           .global_level = NOT_RANKED};

    set_global_ranking(&c.global_level, 5);
    fake_now = 1000;
    c.arrival_deadline = NEVER; // a new message has started: nothing is late
    stop_counting_late_data(NULL, NULL, &c);
    c.arrival_deadline = 1001; // we have allowed more data in the meantime
    stop_counting_late_data(NULL, NULL, &c);
    CHECK(c.allowed_to_send == 9000 && c.global_level == 5);
    c.arrival_deadline = 1000;
    c.acknowledged = 500; // an ACK waits, so the message still needs the link
    stop_counting_late_data(NULL, NULL, &c);
    CHECK(c.allowed_to_send == 1000 && c.global_level == 5);
    c.acknowledged = 1000;
    stop_counting_late_data(NULL, NULL, &c);
    CHECK(c.allowed_to_send == 1000 && c.global_level == NOT_RANKED && !global_ranking[5]);
}

static void test_life(void)
{
    __u64 peer = make_peer_key(SENDER, bpf_htons(40000));
    struct connection *c;
    __u32 id;

    // It opens. Without data, it needs no state.
    fake_request = &request;
    packet_arrives(40000, true, 0, 0, 0, 0);
    packet_arrives(40000, false, 0, 0, 0, 0);
    CHECK(!find_connection(peer));

    // The first data: a complete message of 100 bytes, and the start of a large one
    packet_arrives(40000, false, 0, 100, 0, 100);
    c = find_connection(peer);
    CHECK(c && c->window_scale == 7 && c->message_start_seq == BEGIN && c->message_size == 100);
    CHECK(c->global_level == NOT_RANKED);
    packet_arrives(40000, false, 100, 1448, 100, 500000);
    CHECK(find_connection(peer) == c && c->message_start_seq == BEGIN + 100 && c->message_size == 500000);
    CHECK(c->estimated_initial_window == 14480); // the same for all messages of the connection

    // The next message: a new number, but the same slot
    id = c->message_id;
    CHECK(find_connection_of_message(peer, id) == c);
    packet_arrives(40000, false, 1548, 1448, 0, 0); // in the middle: nothing starts here
    CHECK(find_connection_of_message(peer, id));
    packet_arrives(40000, false, 500100, 1448, 500100, 300000);
    CHECK(c->message_size == 300000 && !find_connection_of_message(peer, id));
    CHECK(c->message_id % MAX_CONNECTIONS == id % MAX_CONNECTIONS);

    // It closes. Its message leaves the global ranking.
    id = c->message_id;
    set_global_ranking(&c->global_level, 5);
    change_state(40000, port, BPF_TCP_CLOSE_WAIT); // only the sender has closed its side
    change_state(40000, 1234, BPF_TCP_CLOSE); // another program of ours
    CHECK(find_connection(peer) == c && global_ranking[5]);
    change_state(40000, port, BPF_TCP_CLOSE);
    CHECK(!find_connection(peer) && !find_connection_of_message(peer, id) && !global_ranking[5]);
    change_state(40000, port, BPF_TCP_CLOSE); // again: nothing happens

    // It opens again, although we have not seen it close: never mistake it for the old one
    packet_arrives(40000, false, 0, 1448, 0, 500000);
    CHECK(find_connection(peer));
    packet_arrives(40000, true, 0, 0, 0, 0);
    CHECK(!find_connection(peer));

    // It has sent data before the scheduler was loaded: we do not know where its messages start
    fake_request = NULL;
    fake_tcp = &(struct tcp_sock){.bytes_received = 1};
    packet_arrives(40000, false, 0, 1448, 0, 500000);
    CHECK(!find_connection(peer));
    fake_tcp = NULL;
}

// More connections than we can remember: this is counted as an error, and the others still work
static void test_limit(void)
{
    fake_request = &request;
    for (int i = 0; i < MAX_CONNECTIONS; i++)
        packet_arrives(41000 + i, false, 0, 1448, 0, 500000);
    CHECK(!connections_over_limit);
    packet_arrives(42000, false, 0, 1448, 0, 500000);
    CHECK(connections_over_limit == 1 && !find_connection(make_peer_key(SENDER, bpf_htons(42000))));
    change_state(41000, port, BPF_TCP_CLOSE);
    packet_arrives(42000, false, 0, 1448, 0, 500000); // now there is a free number
    CHECK(connections_over_limit == 1 && find_connection(make_peer_key(SENDER, bpf_htons(42000))));
    change_state(42000, port, BPF_TCP_CLOSE);
    for (int i = 1; i < MAX_CONNECTIONS; i++)
        change_state(41000 + i, port, BPF_TCP_CLOSE);
}

// Many small messages in one packet: we must find all, and the large one after them
static void test_small_messages(void)
{
    struct fake_segment p = {};
    struct headers *h = (struct headers *)p.bytes;
    __u64 peer = make_peer_key(SENDER, bpf_htons(43000));
    __u8 *data = p.bytes + sizeof(*h);

    fake_request = &request;
    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.saddr = SENDER;
    h->tcp.source = bpf_htons(43000);
    h->tcp.dest = bpf_htons(port);
    h->tcp.seq = bpf_htonl(BEGIN);
    h->tcp.doff = 5;
    h->ip.tot_len = bpf_htons(40 + 200 * 10 + 4);
    for (int i = 0; i < 200; i++)
        *(__u32 *)(data + 10 * i) = bpf_htonl(6);
    *(__u32 *)(data + 2000) = bpf_htonl(500000 - 4);
    CHECK(track_incoming_messages(&p.skb) == TCX_NEXT);
    CHECK(find_connection(peer) && find_connection(peer)->message_start_seq == BEGIN + 2000);
    CHECK(find_connection(peer)->message_size == 500000);
    change_state(43000, port, BPF_TCP_CLOSE);
}

// The map is full, although there is a free number: this is an error too
static void test_full_map(void)
{
    struct connection other = {};
    __u64 peer = 1;
    __u64 before = connections_over_limit;

    CHECK(WORKED(bpf_map_update_elem(&connections, &peer, &other, BPF_NOEXIST)));
    fake_request = &request;
    for (int i = 0; i < MAX_CONNECTIONS; i++)
        packet_arrives(44000 + i, false, 0, 1448, 0, 500000);
    CHECK(connections_over_limit == before + 1);
    CHECK(WORKED(bpf_map_delete_elem(&connections, &peer)));
    packet_arrives(44000 + MAX_CONNECTIONS - 1, false, 0, 1448, 0, 500000); // now it works
    CHECK(connections_over_limit == before + 1 &&
          find_connection(make_peer_key(SENDER, bpf_htons(44000 + MAX_CONNECTIONS - 1))));
    for (int i = 0; i < MAX_CONNECTIONS; i++)
        change_state(44000 + i, port, BPF_TCP_CLOSE);
}

// Open and close connections in random order. All that are open have different slots. No number returns.
static void test_numbers(void)
{
    __u32 last[MAX_CONNECTIONS] = {}; // the last number of each slot
    struct connection new = {.global_level = NOT_RANKED};
    bool open[20] = {};
    int count = 0;

    srand(1);
    for (int step = 0; step < 100000; step++) {
        int conn = rand() % 20;
        struct connection *c = find_connection(1000 + conn);

        CHECK(!c == !open[conn]);
        if (c) {
            remove_connection(1000 + conn);
            open[conn] = false;
            count--;
            continue;
        }
        c = add_connection(1000 + conn, &new);
        CHECK(!c == (count == MAX_CONNECTIONS)); // it fails only if there are too many
        if (!c)
            continue;
        open[conn] = true;
        count++;
        initialize_message(c, 0, 1);
        CHECK(c->message_id > last[c->message_id % MAX_CONNECTIONS]);
        last[c->message_id % MAX_CONNECTIONS] = c->message_id;
        for (int i = 0; i < 20; i++)
            CHECK(i == conn || !open[i] ||
                  (find_connection(1000 + i)->message_id - c->message_id) % MAX_CONNECTIONS != 0);
    }
    for (int i = 0; i < 20; i++)
        if (open[i])
            remove_connection(1000 + i);
}

// Many threads open and close connections at the same time, more than there may be. No two open ones may have the same
// slot.
static int owner[MAX_CONNECTIONS];
static long opened, failed;

static void *worker(void *arg)
{
    struct connection new = {.global_level = NOT_RANKED};
    __u64 peer = 2000 + (long)arg;

    for (int i = 0; i < 20000; i++) {
        struct connection *c = add_connection(peer, &new);
        int slot;

        if (!c) {
            __sync_fetch_and_add(&failed, 1);
            continue;
        }
        __sync_fetch_and_add(&opened, 1);
        slot = c->message_id % MAX_CONNECTIONS;
        CHECK(__sync_lock_test_and_set(&owner[slot], 1) == 0);
        initialize_message(c, i, 77);
        CHECK(c->message_start_seq == i && c->message_id % MAX_CONNECTIONS == slot && find_connection(peer) == c);
        __sync_lock_release(&owner[slot]);
        remove_connection(peer);
    }
    return NULL;
}

static void test_many_cpus(void)
{
    pthread_t threads[16];

    for (long i = 0; i < 16; i++)
        pthread_create(&threads[i], NULL, worker, (void *)i);
    for (int i = 0; i < 16; i++)
        pthread_join(threads[i], NULL);
    CHECK(opened > 0 && failed > 0);        // the test has tested something
    CHECK(fake_count == MAX_CONNECTIONS);          // all numbers are free again
    for (int i = 0; i < 16; i++)
        CHECK(!find_connection(2000 + i));
}

int main(void)
{
    port = 9000;
    test_initialize();
    test_initialize_message();
    test_allowed();
    test_ask_for_changes();
    test_late_data();
    test_life();
    test_limit();
    test_small_messages();
    test_full_map();
    test_numbers();
    test_many_cpus();
}
