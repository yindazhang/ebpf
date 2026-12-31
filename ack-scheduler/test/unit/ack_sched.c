// Tests ack_sched.bpf.c, and with it how all parts work together: simulates senders, a link, and the kernel
#include "fake.h"
#include "../../ebpf/ack_sched.bpf.c"

#define SENDERS 20
#define SIZE 500000         // bytes per message, if all are equal
#define QUEUES 4
#define CHUNK 2896          // bytes that arrive together, and are acknowledged together
#define HALF_RTT 15000      // ns
#define MAX_EVENTS 200000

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

#define SEQUENCE(i) (1000u * (i)) // the first sequence number of a sender
#define SCALE 10                  // our windows are divided by 2^10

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

// The kernel asks a queue for packets, until it has none that may go now
static void run_queue(int queue)
{
    unsigned long long args[] = {(unsigned long long)&queues_[queue]};
    struct sk_buff *skb;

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
static void arrive(int i, bool syn, __u32 from, __u32 to, __u32 at, __u32 size, __u32 first)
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
    h->tcp.seq = bpf_htonl(SEQUENCE(i) + from - syn);
    h->tcp.doff = 5;
    h->tcp.syn = syn;
    if (at >= from && at < to)
        *(__u32 *)(p.bytes + sizeof(*h) + at - from) = bpf_htonl(size - 4);
    if (first)
        *(__u32 *)(p.bytes + sizeof(*h)) = bpf_htonl(first - 4);
    if (priority)
        CHECK(read_data(&p.skb) == TCX_NEXT);
}

// A connection opens, and we answer. The answer tells the scale of our windows.
static void open_connection(int i)
{
    struct fake_segment p = {};
    struct headers *h = (struct headers *)p.bytes;

    arrive(i, true, 0, 0, 0, 0, 0);
    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.daddr = bpf_htonl(0x0a0a0102);
    h->tcp.source = bpf_htons(port);
    h->tcp.dest = bpf_htons(40000 + i);
    h->tcp.window = bpf_htons(64000);
    h->tcp.syn = 1;
    h->tcp.doff = 6;
    memcpy(h + 1, "\x01\x03\x03\x0a", 4);
    if (priority)
        CHECK(limit_window(&p.skb) == TCX_NEXT && h->tcp.window == bpf_htons(64000));
}

// Data has arrived: TCP creates an ACK, and gives it to a queue
static void enqueue_ack(int i, __u32 bytes)
{
    struct fake_packet *p = calloc(1, sizeof(*p));
    struct fake_segment out = {};
    struct sender *s = &senders[i];
    unsigned long long args[] = {(unsigned long long)&p->skb, (unsigned long long)&queues_[i % QUEUES], 0};

    if (!s->received && !s->before)
        open_connection(i);
    arrive(i, false, s->before + s->received, s->before + bytes, s->before, s->size, 0);
    s->received = bytes;
    p->skb.len = sizeof(p->headers);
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
        CHECK(limit_window(&out.skb) == TCX_NEXT);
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
        __u64 time = end;

        for (int i = 0; i < n_events; i++)
            if (events[i].time < time || (next >= 0 && events[i].time == time && i < next))
                time = events[next = i].time;
        for (int i = 0; i < QUEUES; i++)
            if (timers[i] && timers[i] < time)
                time = timers[timer = i];
        if (next < 0 && timer < 0)
            return;
        if (time > fake_now)
            fake_now = time;
        if (timer >= 0) {
            run_queue(timer);
            continue;
        }

        struct event e = events[next];

        events[next] = events[--n_events];
        if (e.is_ack) { // slow start
            struct sender *s = &senders[e.sender];
            __u32 window = initial_window + e.bytes;

            s->allowed = e.bytes + e.window;
            send_until(e.sender, e.bytes + (s->tcp_window ? s->tcp_window : window));
        } else {
            enqueue_ack(e.sender, e.bytes);
            run_queue(e.sender % QUEUES);
        }
    }
}

static void start(bool with_priority)
{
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
        send_until(i, senders[i].tcp_window ? senders[i].tcp_window : initial_window);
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
    for (int i = 0; i < LEVELS; i++)
        CHECK(!active[i]);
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
    start(with_priority);
    return finish_round(fake_now);
}

static void test_priority(void)
{
    double fair = run_round(false), ours = run_round(true);

    // 20 messages of 400 us each: about 8000 us if they share the link, and 4200 us one after the other
    printf("ack_sched: average %.0f us, without priority %.0f us\n", ours, fair);
    CHECK(fair > 7000 && ours < 5500);
    for (int i = 0; i < MAX_MSGS; i++)
        CHECK(!msg_of(i)->conn); // all messages have left the table
}

// Messages of different sizes, from 50 KB to 1 MB: those with fewer bytes left go first
static double run_mixed(bool with_priority)
{
    start(with_priority);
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
        CHECK(!with_priority || (s->allowed >= initial_window && s->allowed < initial_window + (1 << SCALE)));
    }
    return finish_round(fake_now);
}

static void test_open(void)
{
    double fair = run_open(false), ours = run_open(true);

    printf("ack_sched: open connections: average %.0f us, without priority %.0f us\n", ours, fair);
    CHECK(ours < 0.75 * fair);
}

// The window in our packet after limit_window, in bytes. `bytes` of the connection are acknowledged.
static __u32 window_of(__u32 bytes, __u16 tcp_window)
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
    CHECK(limit_window(&p.skb) == TCX_NEXT);
    return bpf_ntohs(h->tcp.window) << SCALE;
}

static void test_window(void)
{
    start(true);
    open_connection(0);
    CHECK(window_of(0, 1000) == 1000 << SCALE); // no message yet: do not change it
    arrive(0, false, 0, CHUNK, 100, 500000, 100);
    CHECK(window_of(100, 1000) == 15 << SCALE); // 14480 bytes, rounded up
    CHECK(window_of(100 + 100000, 1000) == 112 << SCALE);
    CHECK(window_of(100 + 500000, 1000) == 15 << SCALE);
    CHECK(window_of(100 + 500002, 1000) == 15 << SCALE); // the next message starts, but we do not know its size yet
    CHECK(window_of(50, 1000) == 15 << SCALE);           // an old ACK allows as much as one for the start
    CHECK(window_of(100 - 100, 1000) == 15 << SCALE);
    CHECK(window_of(100 + 100000, 7) == 7 << SCALE); // never larger than the window of TCP
}

// Several messages on one connection: only the one that arrives now is scheduled
static void test_one_connection(void)
{
    __u64 conn = connection(bpf_htonl(0x0a0a0102), bpf_htons(40000));
    __u32 id, old;
    struct msg *m;

    start(true);
    arrive(0, true, 0, 0, 0, 0, 0);
    // A small message that is complete, and the start of a large one, in the same packet
    arrive(0, false, 0, CHUNK, 100, 500000, 100);
    m = find_message(conn, &id);
    CHECK(m && m->start == 100 && m->size == 500000);

    // The next one starts before our last ACK for the one before it has left
    old = id;
    arrive(0, false, 500100, 500100 + CHUNK, 500100, 300000, 0);
    m = find_message(conn, &id);
    CHECK(m && m->start == 500100 && m->size == 300000 && !live_message(old));
    forget(m, id);
    CHECK(!find_message(conn, &id)); // there was only one
}

// When does an ACK wait?
static void test_waiting(void)
{
    struct queue *q = queue_of(&queues_[0]);
    __u32 someone = 0;

    // A message in another queue is further ahead: wait until no work is planned
    start(true);
    compete(&someone, LEVELS);
    book(20000, fake_now); // 16 us, less than t
    enqueue_ack(0, 5 * CHUNK);
    run_queue(0);
    CHECK(best_ack(q) && !n_events && timers[0] > fake_now && timers[0] <= fake_now + HALF_RTT * 2);
    compete(&someone, 0); // now it is the best itself
    run_queue(0);
    CHECK(!best_ack(q) && n_events == 1);

    // A better ACK waits in the same queue: a new one waits too, even if it might go now
    book(200000, fake_now);
    enqueue_ack(QUEUES, 300000);
    fake_now += 1000000; // the timer is late: no work is planned any more
    enqueue_ack(2 * QUEUES, 5 * CHUNK);
    CHECK(queues_[0].q.qlen == 2 && !q->len && best_ack(q)->received == 300000);
    run_queue(0);
    CHECK(events[1].sender == QUEUES); // the better one goes first
    fake_now += 1000000000;
    run_queue(0);
    fake_now += 1000000000;
    run_queue(0);
    timers[0] = 0;
    check_clean();
}

// A sender dies early. The others must finish as fast as without it, and it must not compete for long.
static void test_dead_sender(void)
{
    __u64 last = 0;

    start(true);
    for (int i = 1; i < SENDERS; i++)
        senders[i].stops_at = 0; // only sender 0 at first
    senders[0].stops_at = 200000;
    send_first_windows();
    simulate(fake_now + 400000);
    CHECK(senders[0].received == 200000);
    simulate(fake_now + 400000);
    for (int i = 0; i < LEVELS; i++)
        CHECK(!active[i]); // it does not compete any more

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

    start(true);
    send_first_windows();
    simulate(fake_now + 1000000);
    for (int i = 0; i < QUEUES; i++) {
        unsigned long long args[] = {(unsigned long long)&queues_[i]};

        struct held_ack *h = oldest_ack(queue_of(&queues_[i]));
        __u32 id = h ? h->id : 0;

        CHECK(!h || live_message(id));
        waiting += queues_[i].q.qlen;
        mq_reset(args);
        CHECK(!h || !live_message(id)); // its ACK is lost, so the message is forgotten
        timers[i] = 0;
        CHECK(!best_ack(queue_of(&queues_[i])) && !pop(queue_of(&queues_[i]), &queues_[i]));
    }
    CHECK(waiting > 0);
    for (int i = 0; i < n_packets; i++)
        CHECK(sent_packets[i]->gone == 1);
}

int main(void)
{
    port = 9000;
    rate_gbps = 10;
    initial_window = 14480;
    burst_ns = 30000;
    min_rtt_ns = 30000;
    for (int i = 0; i < QUEUES; i++)
        queues_[i].handle = (FIRST_HANDLE + i) << 16;
    test_priority();
    test_mixed();
    test_open();
    test_window();
    test_one_connection();
    test_waiting();
    test_dead_sender();
    test_reset();
}
