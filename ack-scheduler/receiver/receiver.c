// Receiver (node0): attach the ACK scheduler, receive the messages, report times.
// Compares TCP without eBPF, TCP with empty eBPF queues, PAC, and priority scheduling,
// the last one both with one queue for all CPUs and with one queue for each CPU.
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <linux/pkt_sched.h>
#include <bpf/libbpf.h>
#include "../common.h"
#include "ack_sched.skel.h"

#define MAX_CONNS 64 // MAX_MSGS in single_queue.bpf.c
#define MAX_VALUES 6 // of alpha, and of beta
#define MAX_MODES (3 + 3 * MAX_VALUES * MAX_VALUES)
#define MAX_QUEUES 128     // as in multi_queue.bpf.c
#define FIRST_HANDLE 0x100 // as in multi_queue.bpf.c
#define MAX_ROUNDS 10000
#define TIMEOUT_US 200000 // TCP waits at least this long to resend when no ACKs arrive

// One way to handle the ACKs, and its results in every round
struct mode {
    const char *name;
    const char *qdisc; // NULL for the interface's default queues
    bool multi;        // one queue for each CPU
    double alpha;      // the limiter allows bursts of t = alpha x minimum RTT, 0 if the mode has no limiter
    double beta;       // KB. Its threshold for the bytes in flight is link speed x t + beta.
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

// Speed of the interface in Gb/s, 0 if unknown
static int link_speed(const char *interface)
{
    char path[128];
    int mbps = 0;
    FILE *f;

    snprintf(path, sizeof(path), "/sys/class/net/%s/speed", interface);
    f = fopen(path, "r");
    if (f) {
        if (fscanf(f, "%d", &mbps) != 1)
            mbps = 0;
        fclose(f);
    }
    return mbps > 0 ? mbps / 1000 : 0;
}

// Receive one message on each connection. Store the completion times in order, and how
// many packets GRO merged into one.
static int run_round(const char *interface, int listener, int count, double *times, double *merged)
{
    struct pollfd conns[MAX_CONNS];
    size_t got[MAX_CONNS] = {};
    int accepted = 0, done = 0;

    while (accepted < count) {
        int fd = accept(listener, NULL, NULL);

        if (fd < 0)
            goto out;

        double rtt = rtt_of(fd);

        if (rtt > 0 && rtt < min_rtt)
            min_rtt = rtt;
        conns[accepted++] = (struct pollfd){.fd = fd, .events = POLLIN};
    }

    struct packets before = count_packets(interface), after;
    double start = now_us();

    for (int i = 0; i < count; i++)
        if (write(conns[i].fd, "g", 1) != 1) // go signal
            goto out;

    while (done < count) {
        if (poll(conns, count, 5000) <= 0) {
            fprintf(stderr, "Interrupted, or no data for 5 seconds\n");
            goto out;
        }
        for (int i = 0; i < count; i++) {
            if (!conns[i].revents)
                continue;

            // MSG_TRUNC discards the data without copying it, so that the CPU keeps up
            ssize_t n = recv(conns[i].fd, NULL, MSG_SIZE, MSG_TRUNC);

            if (n <= 0) {
                fprintf(stderr, "A sender disconnected early\n");
                goto out;
            }
            got[i] += n;
            if (got[i] >= MSG_SIZE) {
                times[done++] = now_us() - start;
                conns[i].events = 0;
            }
        }
    }
    after = count_packets(interface);
    if (after.merged > before.merged)
        *merged = (double)(after.arrived - before.arrived) / (after.merged - before.merged);
out:
    for (int i = 0; i < accepted; i++)
        close(conns[i].fd);
    return done == count ? 0 : -1;
}

static int add_qdisc(int ifindex, __u32 parent, __u32 handle, const char *qdisc)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_QDISC,
                .parent = parent, .handle = handle, .qdisc = qdisc);

    return bpf_tc_hook_create(&hook);
}

// The interface gets its default queues back
static void detach(int ifindex, const struct mode *mode)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_QDISC, .parent = TC_H_ROOT,
                .handle = mode->multi ? 1 << 16 : 0x8000000, .qdisc = mode->multi ? "mq" : mode->qdisc);

    bpf_tc_hook_destroy(&hook);
}

// Replace the queues of the interface
static int attach(const char *interface, const struct mode *mode)
{
    int ifindex = if_nametoindex(interface), err;

    if (!mode->multi)
        return add_qdisc(ifindex, TC_H_ROOT, 0x8000000, mode->qdisc);

    // mq gives each hardware queue its own child: number i + 1 belongs to queue tx-i
    err = add_qdisc(ifindex, TC_H_ROOT, 1 << 16, "mq");
    if (err)
        return err;
    for (int i = 0; i < MAX_QUEUES && !err; i++) {
        char path[128];

        snprintf(path, sizeof(path), "/sys/class/net/%s/queues/tx-%d", interface, i);
        if (access(path, F_OK))
            break;
        err = add_qdisc(ifindex, 1 << 16 | (i + 1), (FIRST_HANDLE + i) << 16, mode->qdisc);
    }
    if (err)
        detach(ifindex, mode);
    return err;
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
    int count = 60, rounds = 100, mtu = 9000, window_kb = 200, rate = -1, opt, one = 1, err = 1;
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

    // First the baselines, then each scheduler with each pair of alpha and beta
    const struct mode schedulers[] = {
        {"PAC", "ack_pac"},
        {"Priority, one queue", "ack_prio"},
        {"Priority, multi-queue", "ack_mq_prio", true},
    };

    modes[n_modes++] = (struct mode){"TCP, no eBPF"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF, one queue", "ack_empty"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF, multi-queue", "ack_mq_empty", true};
    for (int s = 0; s < 3; s++) {
        for (int i = 0; i < n_alphas * n_betas; i++) {
            modes[n_modes] = schedulers[s];
            modes[n_modes].alpha = alphas[i / n_betas];
            modes[n_modes++].beta = betas[i % n_betas];
        }
    }

    int ifindex = optind == argc - 1 ? if_nametoindex(argv[optind]) : 0;
    int speed = ifindex ? link_speed(argv[optind]) : 0;

    if (rate < 0)
        rate = speed;
    if (ifindex && rate <= 0) {
        fprintf(stderr, "Unknown link speed: set it with -g\n");
        return 1;
    }

    if (!ifindex || count < 1 || count > MAX_CONNS || rounds < 1 || rounds > MAX_ROUNDS || mtu < 1000 ||
        !n_alphas || !n_betas) {
        fprintf(stderr,
                "Usage: %s [options] INTERFACE\n"
                "  -n COUNT      messages per round, from all nodes together (60)\n"
                "  -r ROUNDS     rounds for each mode (100)\n"
                "  -a A,A,...    alpha, values to try: ACKs may trigger a burst of t = alpha x minimum RTT (1)\n"
                "  -b KB,KB,...  beta, values to try: link speed x t + beta may be in flight (1200)\n"
                "  -t US         minimum RTT in microseconds (measured during the first baseline)\n"
                "  -w KB         largest TCP window we assume a sender reaches (200)\n"
                "  -g GBPS       rate limit for the traffic that ACKs trigger (link speed)\n"
                "  -m MTU        MTU of the senders (9000)\n", argv[0]);
        return 1;
    }

    struct sigaction sa = {.sa_handler = on_signal}; // no SA_RESTART: interrupt accept()

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    struct ack_sched_bpf *skel = ack_sched_bpf__open();
    const struct mode *attached = NULL;
    int listener = -1;

    if (!skel)
        return 1;
    skel->rodata->rate_gbps = rate;
    skel->rodata->mtu = mtu;
    skel->rodata->max_window = window_kb * 1000;
    skel->rodata->initial_window = 10 * (mtu - 52); // Linux starts with 10 packets
    if (ack_sched_bpf__load(skel) || ack_sched_bpf__attach(skel)) {
        fprintf(stderr, "Could not load the eBPF program (run with sudo?)\n");
        goto out;
    }
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PORT)};

    listener = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, MAX_CONNS)) {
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
            if (attach(argv[optind], group)) {
                fprintf(stderr, "Could not attach %s to %s\n", group->qdisc, argv[optind]);
                goto out;
            }
            attached = group;
        }
        // Rounds below 0 are for warming up. They also let the queues see new connections.
        for (int r = -5; r < rounds; r++) {
            for (struct mode *m = group; m < &modes[to]; m++) {
                double times[MAX_CONNS], merged = 0;

                skel->bss->burst_ns = m->burst_us * 1000;
                skel->bss->threshold = m->threshold * 1000;
                if (stop || run_round(argv[optind], listener, count, times, &merged))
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
            detach(ifindex, attached);
        attached = NULL;

        // The first baseline has measured the minimum RTT, so now we can calculate the limits
        if (from == 0) {
            double rtt = set_rtt ? set_rtt : min_rtt;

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
        if (m->alpha)
            printf("%5g %5g %5.0f %6.0f ", m->alpha, m->beta, m->burst_us, m->threshold);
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
        detach(ifindex, attached);
    ack_sched_bpf__destroy(skel);
    return err;
}
