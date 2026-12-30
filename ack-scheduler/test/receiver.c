// Test receiver (node0): attach each ACK scheduler, receive the messages, report times.
// Compares TCP without eBPF, TCP with empty eBPF queues, PAC, and priority scheduling,
// the last one both with one queue for all CPUs and with one queue for each CPU.
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "../ebpf/ack_sched.h"

// Of this test. sender.c must use the same. The schedulers learn them from sched_load.
#define PORT 9000
#define MSG_SIZE 500000 // bytes per message

#define MAX_VALUES 6 // of alpha, and of beta
#define MAX_MODES (3 + 3 * MAX_VALUES * MAX_VALUES)
#define MAX_ROUNDS 10000
#define TIMEOUT_US 200000 // TCP waits at least this long to resend when no ACKs arrive

// One way to handle the ACKs, and its results in every round
struct mode {
    const char *name;
    const char *qdisc; // NULL for the interface's default queues
    double alpha;      // t = alpha x minimum RTT, 0 if the mode has no limiter. Priority: ACKs may book the link t ahead
    double beta;       // KB. Only PAC: its threshold for the bytes in flight is link speed x t + beta
    double burst_us;   // t
    double threshold;  // KB
    double first[MAX_ROUNDS], last[MAX_ROUNDS], average[MAX_ROUNDS];
    double merged[MAX_ROUNDS]; // packets that GRO merged into one, on average
};

static struct mode modes[MAX_MODES];
static double min_rtt = 1e9; // microseconds. The RTT of the network itself, without queueing.
static volatile sig_atomic_t stop;

static void on_signal(int sig)
{
    stop = 1;
}

static double now_us(void)
{
    struct timespec t;

    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int compare(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;

    return (x > y) - (x < y);
}

// The median over all rounds: a rare 200 ms TCP timeout does not distort it
static double median(double *values, int n)
{
    qsort(values, n, sizeof(*values), compare);
    return n % 2 ? values[n / 2] : (values[n / 2 - 1] + values[n / 2]) / 2;
}

// Packets received so far: by the interface, and by IP after GRO has merged them
struct packets {
    unsigned long long arrived, merged;
};

static struct packets count_packets(const char *interface)
{
    struct packets p = {};
    char path[128];
    FILE *f;

    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_packets", interface);
    f = fopen(path, "r");
    if (f) {
        if (fscanf(f, "%llu", &p.arrived) != 1)
            p.arrived = 0;
        fclose(f);
    }
    f = fopen("/proc/net/snmp", "r"); // one line of names, then "Ip: Forwarding DefaultTTL InReceives"
    if (f) {
        if (fscanf(f, "%*[^\n] Ip: %*u %*u %llu", &p.merged) != 1)
            p.merged = 0;
        fclose(f);
    }
    return p;
}

// The RTT of a new connection, in microseconds. TCP measures it once while the connection
// opens. It includes queueing, so we keep the smallest one of all connections.
static double rtt_of(int fd)
{
    struct tcp_info info = {};
    socklen_t size = sizeof(info);

    getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &size);
    return info.tcpi_rtt;
}

// Read a number that Linux reports about the interface, such as "speed" or "mtu". 0 if unknown.
static int interface_value(const char *interface, const char *name)
{
    char path[128];
    int value = 0;
    FILE *f;

    snprintf(path, sizeof(path), "/sys/class/net/%s/%s", interface, name);
    f = fopen(path, "r");
    if (f) {
        if (fscanf(f, "%d", &value) != 1)
            value = 0;
        fclose(f);
    }
    return value > 0 ? value : 0;
}

// One connection, and how many bytes of its message have arrived
struct conn {
    int fd;
    size_t got;
};

// Receive one message on each connection. Store the completion times in order, and how
// many packets GRO merged into one. `conns` has room for `count` connections.
static int run_round(const char *interface, int listener, struct conn *conns, int count, double *times,
                     double *merged)
{
    int accepted = 0, done = 0, epoll = epoll_create1(0);

    while (accepted < count) {
        int fd = accept(listener, NULL, NULL);

        if (fd < 0)
            goto out;

        struct epoll_event event = {.events = EPOLLIN, .data.u32 = accepted};
        double rtt = rtt_of(fd);

        if (rtt > 0 && rtt < min_rtt)
            min_rtt = rtt;
        conns[accepted++] = (struct conn){.fd = fd};
        if (epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event))
            goto out;
    }

    struct packets before = count_packets(interface), after;
    double start = now_us();

    for (int i = 0; i < count; i++)
        if (write(conns[i].fd, "g", 1) != 1) // go signal
            goto out;

    while (done < count) {
        struct epoll_event events[64]; // connections with data, at most 64 at a time
        int ready = epoll_wait(epoll, events, 64, 5000);

        if (ready <= 0) {
            fprintf(stderr, "Interrupted, or no data for 5 seconds\n");
            goto out;
        }
        for (int i = 0; i < ready; i++) {
            struct conn *c = &conns[events[i].data.u32];
            // MSG_TRUNC discards the data without copying it, so that the CPU keeps up
            ssize_t n = recv(c->fd, NULL, MSG_SIZE, MSG_TRUNC);

            if (n <= 0) {
                fprintf(stderr, "A sender disconnected early\n");
                goto out;
            }
            c->got += n;
            if (c->got >= MSG_SIZE) {
                times[done++] = now_us() - start;
                epoll_ctl(epoll, EPOLL_CTL_DEL, c->fd, NULL);
            }
        }
    }
    after = count_packets(interface);
    if (after.merged > before.merged)
        *merged = (double)(after.arrived - before.arrived) / (after.merged - before.merged);
out:
    for (int i = 0; i < accepted; i++)
        close(conns[i].fd);
    close(epoll);
    return done == count ? 0 : -1;
}

// Read a list such as 0.5,1,2. Returns how many values it has, 0 if it is not valid.
static int parse_list(const char *list, double *values)
{
    int n = 0;

    for (const char *p = list; p && n < MAX_VALUES; p = strchr(p, ',')) {
        p += *p == ',';
        values[n] = atof(p);
        if (values[n++] <= 0)
            return 0;
    }
    return n;
}

int main(int argc, char **argv)
{
    int count = 60, rounds = 100, mtu = -1, window_kb = 200, rate = -1, opt, one = 1, err = 1;
    double alphas[MAX_VALUES] = {1}, betas[MAX_VALUES] = {1200};
    int n_alphas = 1, n_betas = 1, n_modes = 0;
    double set_rtt = 0; // minimum RTT set by hand, 0 to measure it
    int rcvbuf = 4 << 20;

    while ((opt = getopt(argc, argv, "n:r:a:b:t:m:w:g:")) != -1) {
        switch (opt) {
        case 'n': count = atoi(optarg); break;
        case 'r': rounds = atoi(optarg); break;
        case 'a': n_alphas = parse_list(optarg, alphas); break;
        case 'b': n_betas = parse_list(optarg, betas); break;
        case 't':
            set_rtt = atof(optarg);
            if (set_rtt <= 0)
                optind = argc; // show the usage
            break;
        case 'g': rate = atoi(optarg); break;
        case 'w': window_kb = atoi(optarg); break;
        case 'm': mtu = atoi(optarg); break;
        default: optind = argc; break;
        }
    }

    // First the baselines, then PAC with each pair of alpha and beta, and Priority with each alpha
    const struct mode schedulers[] = {
        {"PAC", "ack_pac"},
        {"Priority, one queue", "ack_prio"},
        {"Priority, multi-queue", "ack_mq_prio"},
    };

    modes[n_modes++] = (struct mode){"TCP, no eBPF"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF, one queue", "ack_empty"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF, multi-queue", "ack_mq_empty"};
    for (int s = 0; s < 3; s++) {
        int n = s == 0 ? n_betas : 1; // only PAC uses beta

        for (int i = 0; i < n_alphas * n; i++) {
            modes[n_modes] = schedulers[s];
            modes[n_modes].alpha = alphas[i / n];
            modes[n_modes++].beta = s == 0 ? betas[i % n] : 0;
        }
    }

    int ifindex = optind == argc - 1 ? if_nametoindex(argv[optind]) : 0;
    int speed = ifindex ? interface_value(argv[optind], "speed") / 1000 : 0; // Gb/s

    if (rate < 0)
        rate = speed;
    if (ifindex && mtu < 0)
        mtu = interface_value(argv[optind], "mtu");
    if (ifindex && rate <= 0) {
        fprintf(stderr, "Unknown link speed: set it with -g\n");
        return 1;
    }

    if (!ifindex || count < 1 || rounds < 1 || rounds > MAX_ROUNDS || mtu < 1000 ||
        !n_alphas || !n_betas) {
        fprintf(stderr,
                "Usage: %s [options] INTERFACE\n"
                "  -n COUNT      messages per round, from all nodes together (60)\n"
                "  -r ROUNDS     rounds for each mode (100)\n"
                "  -a A,A,...    alpha, values to try: ACKs may book the link t = alpha x minimum RTT ahead (1)\n"
                "  -b KB,KB,...  beta, values to try, only for PAC: link speed x t + beta may be in flight (1200)\n"
                "  -t US         minimum RTT in microseconds (measured during the first baseline)\n"
                "  -w KB         largest TCP window we assume a sender reaches (200)\n"
                "  -g GBPS       rate limit for the traffic that ACKs trigger (link speed)\n"
                "  -m MTU        MTU of the senders (MTU of the interface)\n", argv[0]);
        return 1;
    }

    struct sigaction sa = {.sa_handler = on_signal}; // no SA_RESTART: interrupt accept()

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    // Each connection needs a file descriptor
    struct rlimit files = {count + 100, count + 100};
    struct conn *conns = calloc(count, sizeof(*conns));
    double *times = calloc(count, sizeof(*times));

    if (!conns || !times || setrlimit(RLIMIT_NOFILE, &files)) {
        perror("Too many messages");
        return 1;
    }

    struct sched_config config = {
        .port = PORT, .msg_size = MSG_SIZE, .rate_gbps = rate, .mtu = mtu, .max_window = window_kb * 1000,
    };
    struct ack_sched_bpf *skel = sched_load(&config);
    const char *interface = argv[optind], *attached = NULL;
    double rtt = 0; // the minimum RTT, known after the first baseline
    int listener = -1;

    if (!skel) {
        fprintf(stderr, "Could not load the eBPF program (run with sudo?)\n");
        goto out;
    }
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PORT)};

    listener = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, SOMAXCONN)) {
        perror("listen");
        goto out;
    }
    printf("Waiting for %d connections on port %d...\n", count, PORT);

    // Modes that differ only in alpha and beta take turns, so that they see the same conditions
    for (int from = 0, to; from < n_modes; from = to) {
        struct mode *group = &modes[from];

        for (to = from + 1; to < n_modes && group->qdisc && modes[to].qdisc &&
                            !strcmp(modes[to].qdisc, group->qdisc); to++)
            ;
        if (group->qdisc) {
            if (sched_attach(interface, group->qdisc)) {
                fprintf(stderr, "Could not attach %s to %s\n", group->qdisc, interface);
                goto out;
            }
            attached = group->qdisc;
        }
        // Rounds below 0 are for warming up. They also let the queues see new connections.
        for (int r = -5; r < rounds; r++) {
            for (struct mode *m = group; m < &modes[to]; m++) {
                double merged = 0;

                sched_set_limits(skel, rtt, m->burst_us, m->threshold);
                if (stop || run_round(interface, listener, conns, count, times, &merged))
                    goto out;
                if (r < 0)
                    continue;
                m->first[r] = times[0];
                m->last[r] = times[count - 1];
                m->merged[r] = merged;
                for (int i = 0; i < count; i++)
                    m->average[r] += times[i] / count;
            }
        }
        if (attached)
            sched_detach(interface, attached);
        attached = NULL;

        // The first baseline has measured the minimum RTT, so now we can calculate the limits
        if (from == 0) {
            rtt = set_rtt ? set_rtt : min_rtt;
            printf("Minimum RTT: %.0f us (%s)\n", rtt, set_rtt ? "set with -t" : "measured");
            for (struct mode *m = modes; m < &modes[n_modes]; m++) {
                m->burst_us = m->alpha * rtt;
                m->threshold = rate * m->burst_us / 8 + m->beta; // Gb/s x us / 8 = KB
            }
        }
    }
    printf("Completion time in microseconds: %d messages of %d bytes at once, median of %d rounds\n"
           "%-28s %5s %5s %5s %6s %7s %7s %7s %6s %5s %8s\n", count, MSG_SIZE, rounds,
           "", "alpha", "beta", "t", "limit", "first", "last", "average", "Gb/s", "GRO", "timeouts");
    for (struct mode *m = modes; m < &modes[n_modes]; m++) {
        double end = median(m->last, rounds);
        int timeouts = 0;

        for (int r = 0; r < rounds; r++)
            timeouts += m->last[r] >= TIMEOUT_US;

        printf("%-28s ", m->name);
        if (m->beta)
            printf("%5g %5g %5.0f %6.0f ", m->alpha, m->beta, m->burst_us, m->threshold);
        else if (m->alpha)
            printf("%5g %5s %5.0f %6s ", m->alpha, "-", m->burst_us, "-");
        else
            printf("%5s %5s %5s %6s ", "-", "-", "-", "-");
        printf("%7.0f %7.0f %7.0f %6.1f %5.1f %8d\n", median(m->first, rounds), end, median(m->average, rounds),
               8e-3 * count * MSG_SIZE / end, median(m->merged, rounds), timeouts);
    }
    printf("ACKs delayed, and longest delay in microseconds: PAC %llu, %.0f; "
           "one queue %llu, %.0f; multi-queue %llu, %.0f\n",
           (unsigned long long)skel->bss->pac_delayed_acks, skel->bss->pac_max_delay_ns / 1e3,
           (unsigned long long)skel->bss->delayed_acks, skel->bss->max_delay_ns / 1e3,
           (unsigned long long)skel->bss->shared.delayed_acks, skel->bss->shared.max_delay_ns / 1e3);
    err = 0;
out:
    if (listener >= 0)
        close(listener);
    if (attached)
        sched_detach(interface, attached);
    ack_sched_bpf__destroy(skel);
    free(conns);
    free(times);
    return err;
}
