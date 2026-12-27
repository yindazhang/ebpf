// Receiver (node0): attach the ACK scheduler, receive the messages, report times.
// Compares TCP without eBPF, TCP with empty eBPF queues, PAC, and priority scheduling,
// the last one both with one queue for all CPUs and with one queue for each CPU.
#include <arpa/inet.h>
#include <net/if.h>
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
#define MAX_MODES 24
#define MAX_THRESHOLDS 6
#define MAX_QUEUES 128     // as in multi_queue.bpf.c
#define FIRST_HANDLE 0x100 // as in multi_queue.bpf.c
#define MAX_ROUNDS 10000
#define TIMEOUT_US 200000 // TCP waits at least this long to resend when no ACKs arrive

// One way to handle the ACKs, and its results in every round
struct mode {
    const char *name;
    const char *qdisc; // NULL for the interface's default queues
    bool multi;        // one queue for each CPU
    int threshold;     // KB
    double first[MAX_ROUNDS], last[MAX_ROUNDS], average[MAX_ROUNDS];
};

static struct mode modes[MAX_MODES];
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

// Receive one message on each connection. Store the completion times in order.
static int run_round(int listener, int count, double *times)
{
    struct pollfd conns[MAX_CONNS];
    size_t got[MAX_CONNS] = {};
    int accepted = 0, done = 0;

    while (accepted < count) {
        int fd = accept(listener, NULL, NULL);

        if (fd < 0)
            goto out;
        conns[accepted++] = (struct pollfd){.fd = fd, .events = POLLIN};
    }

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

int main(int argc, char **argv)
{
    int count = 60, rounds = 100, mtu = 9000, window_kb = 200, rate = 100, opt, one = 1, err = 1;
    int thresholds[MAX_THRESHOLDS], n_thresholds = 0, n_modes = 0;
    char *list = "1500,3000";
    int rcvbuf = 4 << 20;

    while ((opt = getopt(argc, argv, "n:r:t:m:w:g:")) != -1) {
        switch (opt) {
        case 'n': count = atoi(optarg); break;
        case 'r': rounds = atoi(optarg); break;
        case 't': list = optarg; break;
        case 'g': rate = atoi(optarg); break;
        case 'w': window_kb = atoi(optarg); break;
        case 'm': mtu = atoi(optarg); break;
        default: optind = argc; break;
        }
    }
    for (char *p = list; p && n_thresholds < MAX_THRESHOLDS; p = strchr(p, ',')) {
        p += *p == ',';
        thresholds[n_thresholds] = atoi(p);
        if (thresholds[n_thresholds++] <= 0)
            optind = argc; // show the usage
    }

    // First the baselines, then priority
    modes[n_modes++] = (struct mode){"TCP, no eBPF"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF, one queue", "ack_empty"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF, multi-queue", "ack_mq_empty", true};
    for (int i = 0; i < n_thresholds; i++)
        modes[n_modes++] = (struct mode){"PAC", "ack_pac", false, thresholds[i]};
    for (int i = 0; i < n_thresholds; i++)
        modes[n_modes++] = (struct mode){"Priority, one queue", "ack_prio", false, thresholds[i]};
    for (int i = 0; i < n_thresholds; i++)
        modes[n_modes++] = (struct mode){"Priority, multi-queue", "ack_mq_prio", true, thresholds[i]};

    int ifindex = optind == argc - 1 ? if_nametoindex(argv[optind]) : 0;

    if (!ifindex || count < 1 || count > MAX_CONNS || rounds < 1 || rounds > MAX_ROUNDS || mtu < 1000 || rate < 0) {
        fprintf(stderr,
                "Usage: %s [options] INTERFACE\n"
                "  -n COUNT      messages per round, from all nodes together (60)\n"
                "  -r ROUNDS     rounds for each mode (100)\n"
                "  -t KB,KB,...  in-flight thresholds to try (1500,3000)\n"
                "  -w KB         largest TCP window we assume a sender reaches (200)\n"
                "  -g GBPS       rate limit for the traffic that ACKs trigger, 0 for none (100)\n"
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

    // Modes that differ only in the threshold take turns, so that they see the same conditions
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
                double times[MAX_CONNS];

                skel->bss->threshold = m->threshold * 1000;
                if (stop || run_round(listener, count, times))
                    goto out;
                if (r < 0)
                    continue;
                m->first[r] = times[0];
                m->last[r] = times[count - 1];
                for (int i = 0; i < count; i++)
                    m->average[r] += times[i] / count;
            }
        }
        if (attached)
            detach(ifindex, attached);
        attached = NULL;
    }
    printf("Completion time in microseconds: %d messages of %d bytes at once, median of %d rounds\n"
           "%-32s %8s %8s %8s %8s %9s\n", count, MSG_SIZE, rounds, "", "first", "last", "average", "Gb/s", "timeouts");
    for (struct mode *m = modes; m < &modes[n_modes]; m++) {
        char name[64];
        double end = median(m->last, rounds);
        int timeouts = 0;

        for (int r = 0; r < rounds; r++)
            timeouts += m->last[r] >= TIMEOUT_US;

        snprintf(name, sizeof(name), m->threshold ? "%s, %d KB" : "%s", m->name, m->threshold);
        printf("%-32s %8.0f %8.0f %8.0f %8.1f %9d\n", name, median(m->first, rounds), end,
               median(m->average, rounds), 8e-3 * count * MSG_SIZE / end, timeouts);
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
