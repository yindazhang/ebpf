// Tests ack_sched.bpf.c, and with it how all parts work together: simulates senders, a link, and the kernel
#include "fake.h"
#include "../../ebpf/ack_sched.bpf.c"

#define SENDERS 20
#define SIZE 500000         // bytes per message, if all are equal
#define QUEUES 4
#define CHUNK 2896          // bytes that arrive together, and are acknowledged together
#define HALF_RTT 15000      // ns
#define MAX_EVENTS 200000
#define INITIAL_WINDOW 14480 // 10 packets

// The state of a connection. NULL if the scheduler does not know it.
static struct connection *find_connection(__u64 peer)
{
    return bpf_map_lookup_elem(&connections, &peer);
}

// The ACK that has waited longest, and the one with the highest level. NULL if none waits.
static struct held_ack *oldest_ack(struct qdisc_state *q)
{
    return q->held_acks_count ? get_held_ack_slot(q->held_acks_oldest_slot) : NULL;
}

static struct held_ack *best_ack(struct qdisc_state *q)
{
    return q->held_acks_count ? get_held_ack_slot(get_best_slot_in_queue(&q->ranking)) : NULL;
}

// Something arrives at its time: data at the receiver, or an ACK at a sender
struct event {
    __u64 time;
    int sender;
    __u32 bytes; // up to here
    bool is_ack;
    __u32 window; // that the ACK announces
};

struct sender {
    __u32 size; // of its message
    __u32 sent, received, stops_at;
    __u32 before;    // bytes of earlier messages on this connection
    __u32 allowed;   // by the last window that we announced
    __u32 tcp_window; // congestion window, 0: slow start
    __u64 done;
};

static struct event events[MAX_EVENTS];
static int n_events;
static struct sender senders[SENDERS];
static struct fake_packet *sent_packets[MAX_EVENTS];
static int n_packets;
static struct Qdisc queues_[QUEUES];
static __u64 timers[QUEUES], link_busy;
static bool priority; // or the baseline
static bool with_data; // the next ACKs also carry data of ours

#define SEQUENCE(i) (1000u * (i)) // the first sequence number of a sender
#define SCALE 10                  // our windows are divided by 2^10
#define IN_PACKET(window) ((((window) + (1 << SCALE) - 1) >> SCALE) << SCALE) // rounded up

static void add_event(__u64 time, int sender, __u32 bytes, bool is_ack, __u32 window)
{
    CHECK(n_events < MAX_EVENTS);
    events[n_events++] = (struct event){time, sender, bytes, is_ack, window};
}

// The sender may send until `limit`. The link carries one chunk after the other.
static void send_until(int i, __u32 limit)
{
    struct sender *s = &senders[i];

    if (limit > s->allowed)
        limit = s->allowed;
    if (limit > s->stops_at)
        limit = s->stops_at;
    while (s->sent < limit) {
        __u32 bytes = limit - s->sent < CHUNK ? limit - s->sent : CHUNK;

        if (link_busy < fake_now + HALF_RTT)
            link_busy = fake_now + HALF_RTT;
        link_busy += bytes * 8 / rate_gbps;
        s->sent += bytes;
        add_event(link_busy, i, s->sent, false, 0);
    }
}

// The connection whose timer expires first. NULL if none runs.
static struct connection *next_connection_timer(__u64 *expires)
{
    struct connection *first = NULL;

    for (int i = 0; i < 4096; i++) {
        struct connection *c = (struct connection *)fake_entries[i].value;

        if (fake_entries[i].map == &connections && c->late_data_timer.__opaque[0] &&
            (!first || c->late_data_timer.__opaque[0] < *expires)) {
            first = c;
            *expires = c->late_data_timer.__opaque[0];
        }
    }
    return first;
}

// Call the timers of connections that have expired
static void run_connection_timers(void)
{
    struct connection *c;
    __u64 expires;

    while ((c = next_connection_timer(&expires)) && expires <= fake_now) {
        c->late_data_timer.__opaque[0] = 0;
        ((int (*)(void *, __u64 *, struct connection *))c->late_data_timer.__opaque[1])(NULL, NULL, c);
    }
}

// The kernel asks a queue for packets, until it has none that may go now
static void run_queue(int queue)
{
    unsigned long long args[] = {(unsigned long long)&queues_[queue]};
    struct sk_buff *skb;

    run_connection_timers();
    fake_timer = 0;
    while ((skb = priority ? mq_dequeue(args) : mq_empty_dequeue(args))) {
        struct fake_packet *p = (struct fake_packet *)skb;
        int i = bpf_ntohs(p->headers.tcp.dest) - 40000;

        p->gone++;
        add_event(fake_now + HALF_RTT, i, bpf_ntohl(p->headers.tcp.ack_seq) - SEQUENCE(i) - senders[i].before, true,
                  bpf_ntohs(p->headers.tcp.window) << SCALE);
    }
    timers[queue] = fake_timer;
}

// A packet with these bytes of a connection passes the scheduler. A message of `size` bytes, which is a Thrift frame,
// starts at byte `at`. If the packet carries several messages, `first` is the size of one before it.
static void packet_arrives(int i, __u32 from, __u32 to, __u32 at, __u32 size, __u32 first)
{
    struct fake_segment p = {};
    struct headers *h = (struct headers *)p.bytes;

    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.saddr = bpf_htonl(0x0a0a0102);
    h->ip.tot_len = bpf_htons(40 + to - from);
    h->tcp.source = bpf_htons(40000 + i);
    h->tcp.dest = bpf_htons(port);
    h->tcp.seq = bpf_htonl(SEQUENCE(i) + from);
    h->tcp.doff = 5;
    if (at >= from && at < to)
        *(__u32 *)(p.bytes + sizeof(*h) + at - from) = bpf_htonl(size - 4);
    if (first)
        *(__u32 *)(p.bytes + sizeof(*h)) = bpf_htonl(first - 4);
    if (priority)
        CHECK(track_incoming_messages(&p.skb) == TCX_NEXT);
}

// A connection opens: from now on, Linux has a request for it. The scheduler learns it with the first data.
static struct tcp_request_sock requests[SENDERS];

static void open_socket(int i)
{
    requests[i] = (struct tcp_request_sock){
        .rcv_isn = SEQUENCE(i) - 1, .req = {.rcv_wscale = SCALE, .req.mss = 1460},
    };
    fake_request = &requests[i];
}

// Linux closes the socket
static void close_socket(int i)
{
    struct bpf_sock_ops sk = {
        .op = BPF_SOCK_OPS_STATE_CB, .args = {BPF_TCP_ESTABLISHED, BPF_TCP_CLOSE}, .family = AF_INET,
        .remote_ip4 = bpf_htonl(0x0a0a0102), .remote_port = bpf_htonl(40000 + i), .local_port = port,
    };

    remove_closed_connection(&sk);
}

// Data has arrived: TCP creates an ACK, and gives it to a queue
static void enqueue_ack(int i, __u32 bytes)
{
    struct fake_packet *p = calloc(1, sizeof(*p));
    struct fake_segment out = {};
    struct sender *s = &senders[i];
    unsigned long long args[] = {(unsigned long long)&p->skb, (unsigned long long)&queues_[i % QUEUES], 0};

    if (!s->received && !s->before)
        open_socket(i);
    packet_arrives(i, s->before + s->received, s->before + bytes, s->before, s->size, 0);
    s->received = bytes;
    p->headers.ip.tot_len = bpf_htons(40 + with_data);
    p->headers.eth.h_proto = bpf_htons(ETH_P_IP);
    p->headers.ip.ihl = 5;
    p->headers.ip.protocol = IPPROTO_TCP;
    p->headers.ip.daddr = bpf_htonl(0x0a0a0102);
    p->headers.tcp.source = bpf_htons(port);
    p->headers.tcp.dest = bpf_htons(40000 + i);
    p->headers.tcp.ack_seq = bpf_htonl(SEQUENCE(i) + s->before + bytes);
    p->headers.tcp.window = bpf_htons(1000); // about 1 MB
    p->headers.tcp.doff = 5;
    if (priority) { // it can make the window smaller, but must not change anything else
        memcpy(out.bytes, &p->headers, sizeof(p->headers));
        CHECK(limit_announced_window(&out.skb) == TCX_NEXT);
        p->headers.tcp.window = ((struct headers *)out.bytes)->tcp.window;
        CHECK(!memcmp(out.bytes, &p->headers, sizeof(p->headers)));
    }
    sent_packets[n_packets++] = p;
    if (bytes == s->size)
        s->done = fake_now;
    if (priority)
        mq_enqueue(args);
    else
        mq_empty_enqueue(args);
}

// Run until nothing happens any more, or until `end`
static void simulate(__u64 end)
{
    for (;;) {
        int next = -1, timer = -1;
        __u64 time = end, expires;
        bool late = false;

        for (int i = 0; i < n_events; i++)
            if (events[i].time < time || (next >= 0 && events[i].time == time && i < next))
                time = events[next = i].time;
        for (int i = 0; i < QUEUES; i++)
            if (timers[i] && timers[i] < time)
                time = timers[timer = i];
        if (next_connection_timer(&expires) && expires < time) {
            time = expires;
            late = true;
        }
        if (next < 0 && timer < 0 && !late)
            return;
        if (time > fake_now)
            fake_now = time;
        if (late) {
            run_connection_timers();
            continue;
        }
        if (timer >= 0) {
            run_queue(timer);
            continue;
        }

        struct event e = events[next];

        events[next] = events[--n_events];
        if (e.is_ack) { // slow start
            struct sender *s = &senders[e.sender];
            __u32 window = INITIAL_WINDOW + e.bytes;

            s->allowed = e.bytes + e.window;
            send_until(e.sender, e.bytes + (s->tcp_window ? s->tcp_window : window));
        } else {
            enqueue_ack(e.sender, e.bytes);
            run_queue(e.sender % QUEUES);
        }
    }
}

static void start_simulation(bool with_priority)
{
    for (int i = 0; i < SENDERS; i++)
        close_socket(i);
    priority = with_priority;
    n_events = 0;
    link_busy = 0;
    fake_now += 1000000000;
    memset(senders, 0, sizeof(senders));
    for (int i = 0; i < SENDERS; i++)
        senders[i].size = senders[i].stops_at = SIZE;
    for (int i = 0; i < SENDERS; i++)
        senders[i].allowed = 64000;
}

static void send_first_windows(void)
{
    for (int i = 0; i < SENDERS; i++)
        send_until(i, senders[i].tcp_window ? senders[i].tcp_window : INITIAL_WINDOW);
}

// Every packet was sent or dropped exactly once, and nothing is left
static void check_clean(void)
{
    for (int i = 0; i < n_packets; i++) {
        CHECK(sent_packets[i]->gone == 1);
        free(sent_packets[i]);
    }
    n_packets = 0;
    for (int i = 0; i < QUEUES; i++)
        CHECK(!queues_[i].q.qlen);
    for (int i = 0; i < PRIORITY_LEVELS; i++)
        CHECK(!global_ranking[i]);
}

// Average completion time in microseconds
static double finish_round(__u64 begin)
{
    double sum = 0;

    send_first_windows();
    simulate(~0ULL);
    for (int i = 0; i < SENDERS; i++) {
        CHECK(senders[i].done);
        sum += (senders[i].done - begin) / 1e3 / SENDERS;
    }
    check_clean();
    return sum;
}

static double run_round(bool with_priority)
{
    start_simulation(with_priority);
    return finish_round(fake_now);
}

static void test_priority(void)
{
    double fair = run_round(false), ours = run_round(true);

    // 20 messages of 400 us each: about 8000 us if they share the link, and 4200 us one after the other
    printf("ack_sched: average %.0f us, without priority %.0f us\n", ours, fair);
    CHECK(fair > 7000 && ours < 5500);
    for (int i = 0; i < SENDERS; i++) // the connections are still open, and their messages complete
        CHECK(find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000 + i)))->received == SIZE);
}

// Messages of different sizes, from 50 KB to 1 MB: those with less left go first
static double run_mixed(bool with_priority)
{
    start_simulation(with_priority);
    for (int i = 0; i < SENDERS; i++)
        senders[i].size = senders[i].stops_at = 50000 * (1 + i * 7 % SENDERS);
    return finish_round(fake_now);
}

static void test_mixed(void)
{
    double fair = run_mixed(false), ours = run_mixed(true);
    int inversions = 0;

    // The best possible: one after the other, the smallest first
    double best = 0;

    for (int i = 1; i <= SENDERS; i++)
        best += 50000.0 * i * (i + 1) / 2 * 8 / rate_gbps / 1e3 / SENDERS;
    printf("ack_sched: mixed sizes: average %.0f us, without priority %.0f us, best %.0f us\n", ours, fair, best);
    CHECK(ours < 1.25 * best && ours < 0.75 * fair);
    for (int i = 0; i < SENDERS; i++)
        for (int j = 0; j < SENDERS; j++)
            inversions += senders[i].size < senders[j].size && senders[i].done > senders[j].done;
    CHECK(inversions < SENDERS / 2); // nearly all finish in the order of their sizes
}

// Connections stay open: a second message on each of them. TCP allows 300 KB at once now.
static double run_open(bool with_priority)
{
    run_round(with_priority);
    fake_now += 1000000;
    for (int i = 0; i < SENDERS; i++) {
        struct sender *s = &senders[i];

        s->before += s->size;
        s->allowed -= s->size; // what the last ACK of the first message allows of this one
        s->sent = s->received = s->done = 0;
        s->tcp_window = 300000;
        CHECK(!with_priority || (s->allowed >= INITIAL_WINDOW && s->allowed < INITIAL_WINDOW + (1 << SCALE)));
    }
    return finish_round(fake_now);
}

static void test_open(void)
{
    double fair = run_open(false), ours = run_open(true);

    printf("ack_sched: open connections: average %.0f us, without priority %.0f us\n", ours, fair);
    CHECK(ours < 0.75 * fair);
}

// The window in our packet after limit_announced_window, in bytes. `bytes` of the connection are acknowledged.
static __u32 announced_window_for(__u32 bytes, __u16 tcp_window)
{
    struct fake_segment p = {};
    struct headers *h = (struct headers *)p.bytes;

    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.daddr = bpf_htonl(0x0a0a0102);
    h->tcp.source = bpf_htons(port);
    h->tcp.dest = bpf_htons(40000);
    h->tcp.ack_seq = bpf_htonl(SEQUENCE(0) + bytes);
    h->tcp.window = bpf_htons(tcp_window);
    h->tcp.doff = 5;
    CHECK(limit_announced_window(&p.skb) == TCX_NEXT);
    return bpf_ntohs(h->tcp.window) << SCALE;
}

static void test_window(void)
{
    start_simulation(true);
    open_socket(0);
    CHECK(announced_window_for(0, 1000) == 1000 << SCALE); // we do not know the connection yet: do not change it
    packet_arrives(0, 0, 2, 2, 0, 0);                   // only the first 2 bytes of a length
    CHECK(find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000))));
    CHECK(announced_window_for(2, 1000) == 1000 << SCALE); // no message yet
    close_socket(0);
    packet_arrives(0, 0, CHUNK, 100, 500000, 100);
    CHECK(announced_window_for(100, 1000) == 15 << SCALE); // 14480 bytes, rounded up
    CHECK(announced_window_for(100 + 100000, 1000) == 112 << SCALE);
    CHECK(announced_window_for(100 + 500000, 1000) == 15 << SCALE);
    packet_arrives(0, 500100, 500102, 500102, 0, 0); // the next message starts, but we do not know its size yet
    CHECK(announced_window_for(100 + 500002, 1000) == 15 << SCALE);
    CHECK(announced_window_for(50, 1000) == 15 << SCALE);           // an old ACK allows as much as one for the start
    CHECK(announced_window_for(100 - 100, 1000) == 15 << SCALE);
    find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)))->estimated_initial_window = 4880;
    CHECK(announced_window_for(100 + 500000, 1000) == 5 << SCALE); // a sender with smaller packets
    CHECK(announced_window_for(100 - 100, 1000) == 5 << SCALE);
    find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)))->estimated_initial_window = INITIAL_WINDOW;
    CHECK(announced_window_for(100 + 100000, 1000) == 112 << SCALE); // the connection remembers it
    CHECK(find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)))->receive_window == 112 << SCALE);
    CHECK(announced_window_for(100 + 100000, 7) == 7 << SCALE); // never larger than the window of TCP
    CHECK(find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)))->receive_window == 7 << SCALE);
    CHECK(announced_window_for(50, 1000) == 15 << SCALE); // an ACK for the message before changes nothing
    CHECK(find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)))->receive_window == 7 << SCALE);
    // We have missed the start of a message, so we do not know which one this is: send it as usual
    CHECK(announced_window_for(500102, 1000) == 15 << SCALE); // the end of the last one that we know
    CHECK(announced_window_for(500100 + 3 * CHUNK, 1000) == 1000 << SCALE);
    find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)))->reader.wrong_format = true;
    CHECK(announced_window_for(100 + 100000, 1000) == 1000 << SCALE); // another format: do not change it
}

// An ACK on the connection of sender 0, up to this byte of the connection
static void ack_connection(__u32 bytes)
{
    struct fake_packet *p = calloc(1, sizeof(*p));
    unsigned long long args[] = {(unsigned long long)&p->skb, (unsigned long long)&queues_[0], 0};

    p->headers.ip.tot_len = bpf_htons(40);
    p->headers.eth.h_proto = bpf_htons(ETH_P_IP);
    p->headers.ip.ihl = 5;
    p->headers.ip.protocol = IPPROTO_TCP;
    p->headers.ip.daddr = bpf_htonl(0x0a0a0102);
    p->headers.tcp.source = bpf_htons(port);
    p->headers.tcp.dest = bpf_htons(40000);
    p->headers.tcp.ack_seq = bpf_htonl(SEQUENCE(0) + bytes);
    p->headers.tcp.window = bpf_htons(1000); // about 1 MB
    p->headers.tcp.doff = 5;
    CHECK(limit_announced_window(&p->context) == TCX_NEXT);
    sent_packets[n_packets++] = p;
    mq_enqueue(args);
}

// Which message is an ACK for, and what does it change?
static void test_ack_of_message(void)
{
    struct qdisc_state *q = get_qdisc_state(&queues_[0]);
    struct connection *m;
    __u32 id;

    // The first ACK: the rest of the first packets is on its way, and what this ACK triggers
    start_simulation(true);
    link_free_time = 0;
    open_socket(0);
    packet_arrives(0, 0, CHUNK, 0, 500000, 0);
    m = find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)));
    ack_connection(CHUNK);
    CHECK(q->held_acks_count == 1 && !q->mq_queue_count && m->received == CHUNK);
    run_queue(0);
    CHECK(!q->held_acks_count && n_events == 1);
    CHECK(get_time_until_link_free(fake_now) ==
          (INITIAL_WINDOW - CHUNK) * 8 / 10 + (CHUNK + IN_PACKET(INITIAL_WINDOW + CHUNK) - INITIAL_WINDOW) * 8 / 10);

    // The link is busy, so the next one waits
    reserve_link_time(200000, fake_now);
    ack_connection(2 * CHUNK);
    run_queue(0);
    CHECK(q->held_acks_count == 1 && n_events == 1);

    // The next message starts. An ACK for the one before it does not change it, and goes at once. It replaces the one
    // that waits.
    packet_arrives(0, 500000, 500000 + CHUNK, 500000, 300000, 0);
    id = m->message_id;
    ack_connection(499000);
    CHECK(q->held_acks_count == 1 && get_best_level_in_queue(&q->ranking) == PRIORITY_LEVELS - 1);
    CHECK(!m->received && m->allowed_to_send == INITIAL_WINDOW);
    run_queue(0);
    CHECK(!q->held_acks_count && n_events == 2 && events[1].bytes == 499000);

    // Its first ACK has to wait
    ack_connection(500000 + CHUNK);
    run_queue(0);
    CHECK(q->held_acks_count == 1 && n_events == 2 && best_ack(q)->id == id && m->received == CHUNK);

    // It is complete, and the first bytes of the next one have arrived
    ack_connection(800002);
    CHECK(m->received == 300000 && m->allowed_to_send == 300000);
    run_queue(0);
    CHECK(!q->held_acks_count && n_events == 3);
    fake_now += 1000000000;
    run_queue(0);
    fake_now += 1000000000;
    run_queue(0);
    timers[0] = 0;
    close_socket(0);
    check_clean();
}

// A connection that we do not know: its packets are sent as usual
static void test_unknown(void)
{
    struct qdisc_state *q = get_qdisc_state(&queues_[0]);

    start_simulation(true);
    fake_request = NULL;
    fake_tcp = &(struct tcp_sock){.bytes_received = 1}; // it has sent data before the scheduler was loaded
    reserve_link_time(10000000, fake_now); // the link has no room at all, so ACKs that we schedule would have to wait
    senders[0].before = 1; // so that enqueue_ack does not open a new socket
    enqueue_ack(0, 5 * CHUNK);
    CHECK(q->mq_queue_count == 1 && !best_ack(q));
    run_queue(0);
    CHECK(n_events == 1 && events[0].bytes == 5 * CHUNK);
    CHECK(events[0].window == 1000 << SCALE); // the window of TCP
    fake_tcp = NULL;
    link_free_time = 0;
    check_clean();
}

// When does an ACK wait?
static void test_waiting(void)
{
    struct qdisc_state *q = get_qdisc_state(&queues_[0]);
    __u32 someone = NOT_RANKED;

    // A message in another queue is further ahead: wait until no work is planned
    start_simulation(true);
    set_global_ranking(&someone, PRIORITY_LEVELS - 1);
    reserve_link_time(20000, fake_now); // 16 us, less than t
    enqueue_ack(0, 5 * CHUNK);
    run_queue(0);
    CHECK(best_ack(q) && !n_events && timers[0] > fake_now && timers[0] <= fake_now + HALF_RTT * 2);
    set_global_ranking(&someone, NOT_RANKED); // now it is the best itself
    run_queue(0);
    CHECK(!best_ack(q) && n_events == 1);

    // A better ACK waits in the same queue: a new one waits too, even if it might go now
    reserve_link_time(200000, fake_now);
    enqueue_ack(QUEUES, 300000);
    fake_now += 1000000; // the timer is late: no work is planned any more
    enqueue_ack(2 * QUEUES, 5 * CHUNK);
    CHECK(queues_[0].q.qlen == 2 && !q->mq_queue_count);
    CHECK(best_ack(q)->peer == make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000 + QUEUES)));
    run_queue(0);
    CHECK(events[1].sender == QUEUES); // the better one goes first
    fake_now += 1000000000;
    run_queue(0);
    fake_now += 1000000000;
    run_queue(0);
    timers[0] = 0;
    check_clean();
}

// Packets that never wait, even if the link has no room at all
static void test_never_waiting(void)
{
    struct qdisc_state *q = get_qdisc_state(&queues_[0]);

    start_simulation(true);
    reserve_link_time(10000000, fake_now);
    enqueue_ack(0, 300000);
    CHECK(best_ack(q) && !q->mq_queue_count);
    run_queue(0);
    CHECK(q->held_acks_count == 1 && !n_events);
    with_data = true; // it must not be replaced by a newer ACK, or the data would be lost
    enqueue_ack(QUEUES, 5 * CHUNK);
    with_data = false;
    CHECK(q->mq_queue_count == 1 && q->held_acks_count == 1);
    enqueue_ack(QUEUES, 5 * CHUNK); // the same again, so it triggers nothing: it gets the highest level
    CHECK(q->mq_queue_count == 1 && q->held_acks_count == 2);
    CHECK(get_best_level_in_queue(&q->ranking) == PRIORITY_LEVELS - 1);
    run_queue(0);
    CHECK(!q->mq_queue_count && q->held_acks_count == 1 && n_events == 2); // only the one that triggers data waits

    // Held ACKs go before other packets, also if those came first
    link_free_time = 0;
    with_data = true;
    enqueue_ack(QUEUES, 6 * CHUNK);
    with_data = false;
    enqueue_ack(2 * QUEUES, 400000 - 400000 % CHUNK);
    link_free_time = 0;
    run_queue(0);
    CHECK(events[2].sender == 2 * QUEUES);

    for (int i = 0; i < 3; i++) {
        fake_now += 1000000000;
        run_queue(0);
    }
    timers[0] = 0;
    check_clean();
}

// No ACK waits longer than 10 ms at 100 Gb/s, or 50 ms on slower links, even if the link never has room
static void test_longest_wait(void)
{
    struct qdisc_state *q = get_qdisc_state(&queues_[0]);
    __u64 begin;

    for (rate_gbps = 100; rate_gbps; rate_gbps = rate_gbps == 100 ? 10 : 0) {
        start_simulation(true);
        begin = fake_now;
        link_free_time = fake_now + 1000000000;
        enqueue_ack(0, 5 * CHUNK);
        run_queue(0);
        CHECK(best_ack(q) && timers[0] == begin + (rate_gbps == 100 ? 10000000 : 50000000));
        fake_now = timers[0] - 1;
        run_queue(0);
        CHECK(best_ack(q));
        fake_now++;
        run_queue(0);
        CHECK(!best_ack(q) && n_events == 1);
        fake_now += 2000000000; // everything else is over
        run_queue(0);
        timers[0] = 0;
        check_clean();
    }
    rate_gbps = 10;
}

// A sender dies early. The others must finish as fast as without it, and it must leave the global ranking soon.
static void test_dead_sender(void)
{
    __u64 last = 0;

    start_simulation(true);
    for (int i = 1; i < SENDERS; i++)
        senders[i].stops_at = 0; // only sender 0 at first
    senders[0].stops_at = 200000;
    send_first_windows();
    simulate(fake_now + 400000);
    CHECK(senders[0].received == 200000);
    simulate(fake_now + 400000);
    for (int i = 0; i < PRIORITY_LEVELS; i++)
        CHECK(!global_ranking[i]); // it has left the global ranking

    for (int i = 1; i < SENDERS; i++)
        senders[i].stops_at = SIZE;
    send_first_windows();
    simulate(~0ULL);
    for (int i = 1; i < SENDERS; i++)
        CHECK(senders[i].done);
    check_clean();
}

// The scheduler is removed while ACKs wait
static void test_reset(void)
{
    int waiting = 0;

    start_simulation(true);
    send_first_windows();
    simulate(fake_now + 1000000);
    for (int i = 0; i < QUEUES; i++) {
        unsigned long long args[] = {(unsigned long long)&queues_[i]};

        struct held_ack *h = oldest_ack(get_qdisc_state(&queues_[i]));
        __u32 id = h ? h->id : 0;
        __u64 peer = h ? h->peer : 0;

        CHECK(!h || find_connection_of_message(peer, id));
        waiting += queues_[i].q.qlen;
        mq_reset(args);
        // Its ACK is lost, so the message leaves the global ranking
        CHECK(!h || find_connection_of_message(peer, id)->global_level == NOT_RANKED);
        timers[i] = 0;
        CHECK(!best_ack(get_qdisc_state(&queues_[i])));
        CHECK(!take_from_mq_queue(get_qdisc_state(&queues_[i]), &queues_[i]));
    }
    CHECK(waiting > 0);
    for (int i = 0; i < n_packets; i++)
        CHECK(sent_packets[i]->gone == 1);
}

// A newer ACK of a connection goes at once through another queue. Its slot is empty then, but still in the list of the
// first queue, which must skip it.
static void test_empty_slots(void)
{
    struct qdisc_state *q = get_qdisc_state(&queues_[0]), *second = get_qdisc_state(&queues_[1]);
    struct fake_packet empty[70] = {};

    start_simulation(true);
    link_free_time = 0;
    enqueue_ack(QUEUES, 100000); // the best one
    run_queue(0);
    n_events = 0;
    reserve_link_time(200000, fake_now);
    enqueue_ack(QUEUES, 110000); // both have to wait
    enqueue_ack(2 * QUEUES, 5 * CHUNK);
    CHECK(q->held_acks_count == 2);
    add_to_queue_ranking(&second->ranking, best_ack(q)->slot, 5); // as add_to_held_acks does in the other queue
    bpf_kfree_skb(take_from_held_acks(second, best_ack(q), &queues_[1]));
    CHECK(q->held_acks_count == 2 && !second->ranking.used_levels);
    fake_now += 1000000000;
    run_queue(0);
    CHECK(!q->held_acks_count && n_events == 1 && events[0].sender == 2 * QUEUES);

    // More than it looks at in one go: it must ask the kernel to call it again at once
    for (int i = 0; i < 70; i++) {
        add_to_held_acks(q, get_held_ack_slot(1000 + i), 1, 1000 + i, 5, &empty[i].skb, fake_now, &queues_[0], NULL);
        add_to_queue_ranking(&second->ranking, get_held_ack_slot(1000 + i)->slot, 5);
        take_from_held_acks(second, get_held_ack_slot(1000 + i), &queues_[1]);
    }
    CHECK(q->held_acks_count == 70);
    run_queue(0);
    CHECK(q->held_acks_count == 6 && timers[0] == fake_now);
    run_queue(0);
    CHECK(!q->held_acks_count);
    n_events = 0;
    fake_now += 1000000000;
    run_queue(0);
    for (int i = 0; i < SENDERS; i++)
        close_socket(i);
    check_clean();
}

// Data does not arrive in time: do not count it. Without a waiting ACK, its message leaves the global ranking.
static void test_late_data(void)
{
    struct connection *m;

    start_simulation(true);
    link_free_time = 0;
    open_socket(0);
    packet_arrives(0, 0, CHUNK, 0, 500000, 0);
    m = find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)));
    ack_connection(CHUNK);
    run_queue(0);
    CHECK(m->allowed_to_send - m->received == IN_PACKET(INITIAL_WINDOW + CHUNK) && m->global_level != NOT_RANKED);

    reserve_link_time(2500000, fake_now); // for 2 ms, so the next ACK waits
    ack_connection(2 * CHUNK);
    fake_now += 1000000;
    run_queue(0);
    CHECK(get_qdisc_state(&queues_[0])->held_acks_count == 1 && m->allowed_to_send == m->received);
    CHECK(m->global_level != NOT_RANKED); // its ACK waits

    fake_now += 2000000; // the ACK goes, but the data that it triggers does not arrive
    run_queue(0);
    CHECK(!get_qdisc_state(&queues_[0])->held_acks_count && m->allowed_to_send > m->received);
    CHECK(m->global_level != NOT_RANKED);
    fake_now += 1000000;
    run_queue(0);
    CHECK(m->allowed_to_send == m->received && m->global_level == NOT_RANKED);

    // It arrives after all: count it again
    ack_connection(10 * CHUNK);
    CHECK(m->received == 10 * CHUNK && m->allowed_to_send >= m->received && m->global_level != NOT_RANKED);
    ack_connection(3 * CHUNK); // an older ACK changes nothing
    CHECK(m->received == 10 * CHUNK);
    run_queue(0);

    // The first ACK is already for more than the first packets
    start_simulation(true);
    link_free_time = 0;
    open_socket(0);
    packet_arrives(0, 0, CHUNK, 0, 500000, 0);
    m = find_connection(make_peer_key(bpf_htonl(0x0a0a0102), bpf_htons(40000)));
    reserve_link_time(2500000, fake_now); // the ACK waits, so that it does not change anything else
    ack_connection(10 * CHUNK);
    CHECK(m->received == 10 * CHUNK && m->allowed_to_send == 10 * CHUNK);
    CHECK(get_time_until_link_free(fake_now) == 2000000); // nothing more is on its way
    close_socket(0);
    run_queue(0);
    n_events = 0;
    check_clean();
}

int main(void)
{
    port = 9000;
    rate_gbps = 10;
    ranking_unit_bytes = 5792; // 4 packets
    burst_ns = 30000;
    min_rtt_ns = 30000;
    for (int i = 0; i < QUEUES; i++) {
        unsigned long long args[] = {(unsigned long long)&queues_[i], 0, 0};

        queues_[i].handle = (FIRST_HANDLE + i) << 16;
        CHECK(mq_init(args) == 0 && get_qdisc_state(&queues_[i])->queue_index == i);
    }
    test_priority();
    test_mixed();
    test_open();
    test_window();
    test_ack_of_message();
    test_unknown();
    test_waiting();
    test_never_waiting();
    test_longest_wait();
    test_dead_sender();
    test_empty_slots();
    test_late_data();
    test_reset();
}
