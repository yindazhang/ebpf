// Receiver (node0): attach the ACK scheduler, receive the messages, report times.
// Rounds alternate between normal TCP and priority scheduling, to compare them.
#include <arpa/inet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <linux/pkt_sched.h>
#include <bpf/libbpf.h>
#include "../common.h"
#include "ack_sched.skel.h"

#define MAX_SENDERS 16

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

// Receive one message from each sender. Store the completion times in order.
static int run_round(int listener, int senders, bool *enabled, bool scheduled, double *times)
{
    static char buf[1 << 20];
    struct pollfd conns[MAX_SENDERS];
    size_t got[MAX_SENDERS] = {};
    int accepted = 0, done = 0;

    while (accepted < senders) {
        int fd = accept(listener, NULL, NULL);

        if (fd < 0)
            goto out;
        conns[accepted++] = (struct pollfd){.fd = fd, .events = POLLIN};
    }

    *enabled = scheduled;
    double start = now_us();

    for (int i = 0; i < senders; i++)
        if (write(conns[i].fd, "g", 1) != 1) // go signal
            goto out;

    while (done < senders) {
        if (poll(conns, senders, 5000) <= 0) {
            fprintf(stderr, "Interrupted, or no data for 5 seconds\n");
            goto out;
        }
        for (int i = 0; i < senders; i++) {
            if (!conns[i].revents)
                continue;

            ssize_t n = read(conns[i].fd, buf, sizeof(buf));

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
    return done == senders ? 0 : -1;
}

int main(int argc, char **argv)
{
    int senders = 3, rounds = 200, threshold_kb = 500, mtu = 9000, opt, one = 1, err = 1;
    int rcvbuf = 4 << 20;

    while ((opt = getopt(argc, argv, "n:r:t:m:")) != -1) {
        switch (opt) {
        case 'n': senders = atoi(optarg); break;
        case 'r': rounds = atoi(optarg); break;
        case 't': threshold_kb = atoi(optarg); break;
        case 'm': mtu = atoi(optarg); break;
        default: optind = argc; break;
        }
    }

    int ifindex = optind == argc - 1 ? if_nametoindex(argv[optind]) : 0;

    if (!ifindex || senders < 1 || senders > MAX_SENDERS || rounds < 1 || threshold_kb < 0 || mtu < 1000) {
        fprintf(stderr,
                "Usage: %s [options] INTERFACE\n"
                "  -n SENDERS    number of sender nodes (3)\n"
                "  -r ROUNDS     rounds for each mode (200)\n"
                "  -t KB         in-flight threshold (500)\n"
                "  -m MTU        MTU of the senders (9000)\n", argv[0]);
        return 1;
    }

    struct sigaction sa = {.sa_handler = on_signal}; // no SA_RESTART: interrupt accept()

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    // Load the eBPF qdisc and make it the interface's queue
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_QDISC,
                .parent = TC_H_ROOT, .handle = 0x8000000, .qdisc = "ack_prio");
    struct ack_sched_bpf *skel = ack_sched_bpf__open();
    bool hooked = false;
    int listener = -1;

    if (!skel)
        return 1;
    skel->rodata->threshold = threshold_kb * 1000;
    skel->rodata->initial_window = 10 * (mtu - 52); // Linux starts with 10 packets
    if (ack_sched_bpf__load(skel) || ack_sched_bpf__attach(skel)) {
        fprintf(stderr, "Could not load the eBPF program (run with sudo?)\n");
        goto out;
    }
    if (bpf_tc_hook_create(&hook)) {
        fprintf(stderr, "Could not attach the eBPF qdisc to %s\n", argv[optind]);
        goto out;
    }
    hooked = true;

    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PORT)};

    listener = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, MAX_SENDERS)) {
        perror("listen");
        goto out;
    }
    printf("Waiting for %d senders on port %d...\n", senders, PORT);

    double sum[2][MAX_SENDERS] = {};

    // One warm-up round for each mode, then alternate between them
    for (int r = -2; r < 2 * rounds && !stop; r++) {
        double times[MAX_SENDERS];

        if (run_round(listener, senders, &skel->bss->enabled, r & 1, times))
            goto out;
        for (int i = 0; r >= 0 && i < senders; i++)
            sum[r & 1][i] += times[i];
    }
    if (stop)
        goto out;

    printf("Average completion time of %d-byte messages over %d rounds (microseconds)\n%-12s", MSG_SIZE, rounds, "");
    for (int i = 0; i < senders; i++)
        printf("  finish #%d", i + 1);
    printf("     average\n");
    for (int mode = 0; mode < 2; mode++) {
        double total = 0;

        printf("%-12s", mode ? "Priority" : "Normal TCP");
        for (int i = 0; i < senders; i++) {
            printf("  %9.0f", sum[mode][i] / rounds);
            total += sum[mode][i] / rounds;
        }
        printf("  %10.0f\n", total / senders);
    }
    printf("ACKs delayed: %llu, longest delay: %.0f microseconds\n",
           (unsigned long long)skel->bss->delayed_acks, skel->bss->max_delay_ns / 1e3);
    err = 0;
out:
    if (listener >= 0)
        close(listener);
    if (hooked)
        bpf_tc_hook_destroy(&hook); // the interface gets its default queue back
    ack_sched_bpf__destroy(skel);
    return err;
}
