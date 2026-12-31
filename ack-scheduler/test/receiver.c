// Test receiver (node0): attach each ACK scheduler, receive the messages, report times.
// Compares TCP without eBPF, TCP with empty eBPF queues, and priority scheduling.
#include <net/if.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
#include "../ebpf/ack_sched.h"
#include "server.h"

#define PORT 9000 // the same as in sender.cc
#define MAX_VALUES 6 // of alpha
#define MAX_MODES (2 + MAX_VALUES)
#define MAX_ROUNDS 10000
#define TIMEOUT_US 200000 // TCP waits at least this long to resend when no ACKs arrive

// One way to handle the ACKs, and its results in every round
struct mode {
    const char *name;
    const char *qdisc; // NULL for the interface's default queues
    double alpha;      // t = alpha x minimum RTT, 0 if the mode has no limiter. ACKs may book the link t ahead
    double burst_us;   // t
    double first[MAX_ROUNDS], last[MAX_ROUNDS], average[MAX_ROUNDS];
    double merged[MAX_ROUNDS]; // packets that GRO merged into one, on average
    double cpu;                // CPU time of all rounds together, in ms
};

// What the user has chosen
struct options {
    const char *interface;
    int count, rounds; // messages per round, and rounds for each mode
    int mtu;
    int rate; // Gb/s
    double alphas[MAX_VALUES];
    int n_alphas;
    double set_rtt; // minimum RTT set by hand, 0 to measure it
    bool open;      // keep the connections open, instead of a new one for each message
};

static struct mode modes[MAX_MODES];
static int n_modes;
volatile sig_atomic_t stop;

static void on_signal(int sig)
{
    stop = 1;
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

// What Linux has counted so far
struct counters {
    unsigned long long arrived, merged; // packets received: by the interface, and by IP after GRO has merged them
    double cpu;                         // time that all CPUs were busy, in ms: programs, kernel and interrupts
};

static struct counters read_counters(const char *interface)
{
    unsigned long long user = 0, nice = 0, system = 0, irq = 0, softirq = 0;
    struct counters p = {};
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
    f = fopen("/proc/stat", "r"); // "cpu user nice system idle iowait irq softirq", for all CPUs together
    if (f) {
        if (fscanf(f, "cpu %llu %llu %llu %*u %*u %llu %llu", &user, &nice, &system, &irq, &softirq) == 5)
            p.cpu = (user + nice + system + irq + softirq) * 1000.0 / sysconf(_SC_CLK_TCK);
        fclose(f);
    }
    return p;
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

// What every round needs
struct test {
    struct options options;
    struct ack_sched_bpf *skel;
    double rtt;         // the minimum RTT, 0 until the first baseline has measured it
    double *times;      // completion times of the current round, in order
    long bytes;         // of all its messages
};

// Receive one message from each sender. `keep`: the connections stay open for the next round. Sets `merged`: how
// many packets GRO merged into one, and `cpu`: how long all CPUs were busy, in ms.
static bool run_round(struct test *t, bool keep, double *merged, double *cpu)
{
    struct counters before, after;

    if (!server_wait())
        return false;
    before = read_counters(t->options.interface);
    t->bytes = server_run(t->times, keep);
    after = read_counters(t->options.interface);
    if (after.merged > before.merged)
        *merged = (double)(after.arrived - before.arrived) / (after.merged - before.merged);
    *cpu = after.cpu - before.cpu;
    return t->bytes;
}

// Run all rounds of the modes from `group` up to `end`. They take turns, so that they see the
// same conditions.
static bool run_rounds(struct test *t, struct mode *group, struct mode *end)
{
    int count = t->options.count;

    // Rounds below 0 are for warming up. They also let the queues see new connections.
    for (int r = -5; r < t->options.rounds; r++) {
        for (struct mode *m = group; m < end; m++) {
            double merged = 0, cpu = 0;

            sched_set_limits(t->skel, t->rtt, m->burst_us);
            // The scheduler knows only connections that open after it was attached. So those of the mode before
            // are used only for the first round.
            if (stop || !run_round(t, t->options.open && r > -5, &merged, &cpu))
                return false;
            if (r < 0)
                continue;
            m->first[r] = t->times[0];
            m->last[r] = t->times[count - 1];
            m->merged[r] = merged;
            m->cpu += cpu;
            for (int i = 0; i < count; i++)
                m->average[r] += t->times[i] / count;
        }
    }
    return true;
}

// The end of the group that starts with this mode: modes that differ only in alpha
static struct mode *group_end(struct mode *group)
{
    struct mode *m = group + 1;

    while (m < &modes[n_modes] && group->qdisc && m->qdisc && !strcmp(m->qdisc, group->qdisc))
        m++;
    return m;
}

// The first baseline has measured the minimum RTT, so now we can calculate t of each mode
static void calculate_limits(struct test *t)
{
    double set_rtt = t->options.set_rtt;

    t->rtt = set_rtt ? set_rtt : server_min_rtt();
    printf("Minimum RTT: %.0f us (%s)\n", t->rtt, set_rtt ? "set with -t" : "measured");
    for (struct mode *m = modes; m < &modes[n_modes]; m++)
        m->burst_us = m->alpha * t->rtt;
}

// Run all modes, each group with its scheduler attached to the interface
static bool run_modes(struct test *t)
{
    const char *interface = t->options.interface;

    for (struct mode *group = modes, *end; group < &modes[n_modes]; group = end) {
        end = group_end(group);
        if (group->qdisc && sched_attach(t->skel, interface, group->qdisc)) {
            fprintf(stderr, "Could not attach %s to %s\n", group->qdisc, interface);
            return false;
        }

        bool ok = run_rounds(t, group, end);

        if (group->qdisc)
            sched_detach(t->skel, interface);
        if (!ok)
            return false;
        if (group == modes)
            calculate_limits(t);
    }
    return true;
}

static void print_mode(struct mode *m, const struct test *t)
{
    const struct options *o = &t->options;
    double end = median(m->last, o->rounds);
    int timeouts = 0;

    for (int r = 0; r < o->rounds; r++)
        timeouts += m->last[r] >= TIMEOUT_US;

    printf("%-28s ", m->name);
    if (m->alpha)
        printf("%5g %5.0f ", m->alpha, m->burst_us);
    else
        printf("%5s %5s ", "-", "-");
    printf("%7.0f %7.0f %7.0f %6.1f %5.1f %5.0f %8d\n", median(m->first, o->rounds), end,
           median(m->average, o->rounds), 8e-3 * t->bytes / end, median(m->merged, o->rounds), m->cpu / o->rounds,
           timeouts);
}

static void print_results(struct test *t)
{
    struct ack_sched_bpf *skel = t->skel;

    printf("Completion time in microseconds: %d messages of %ld bytes at once, median of %d rounds\n"
           "%-28s %5s %5s %7s %7s %7s %6s %5s %5s %8s\n", t->options.count, t->bytes / t->options.count,
           t->options.rounds, "", "alpha", "t", "first", "last", "average", "Gb/s", "GRO", "CPU", "timeouts");
    for (int i = 0; i < n_modes; i++)
        print_mode(&modes[i], t);
    printf("ACKs delayed, and longest delay in microseconds: %llu, %.0f\n",
           (unsigned long long)skel->bss->delayed_acks, skel->bss->max_delay_ns / 1e3);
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

static bool usage(const char *program)
{
    fprintf(stderr,
            "Usage: %s [options] INTERFACE\n"
            "  -n COUNT      messages per round, from all nodes together (60)\n"
            "  -r ROUNDS     rounds for each mode (100)\n"
            "  -a A,A,...    alpha, values to try: ACKs may book the link t = alpha x minimum RTT ahead (1)\n"
            "  -t US         minimum RTT in microseconds (measured during the first baseline)\n"
            "  -g GBPS       rate limit for the traffic that ACKs trigger (link speed)\n"
            "  -m MTU        MTU of the senders (MTU of the interface)\n"
            "  -o            keep connections open (a new connection for each message)\n", program);
    return false;
}

// Read the command line. Returns false, after an error message, if it is not valid.
static bool parse_options(int argc, char **argv, struct options *o)
{
    int opt;

    *o = (struct options){.count = 60, .rounds = 100, .mtu = -1, .rate = -1,
                          .alphas = {1}, .n_alphas = 1};
    while ((opt = getopt(argc, argv, "n:r:a:t:m:g:o")) != -1) {
        switch (opt) {
        case 'n': o->count = atoi(optarg); break;
        case 'r': o->rounds = atoi(optarg); break;
        case 'a': o->n_alphas = parse_list(optarg, o->alphas); break;
        case 't':
            o->set_rtt = atof(optarg);
            if (o->set_rtt <= 0)
                return usage(argv[0]);
            break;
        case 'g': o->rate = atoi(optarg); break;
        case 'm': o->mtu = atoi(optarg); break;
        case 'o': o->open = true; break;
        default: return usage(argv[0]);
        }
    }
    if (optind != argc - 1 || !if_nametoindex(argv[optind]))
        return usage(argv[0]);
    o->interface = argv[optind];

    // What was not set comes from the interface
    if (o->rate < 0)
        o->rate = interface_value(o->interface, "speed") / 1000;
    if (o->mtu < 0)
        o->mtu = interface_value(o->interface, "mtu");
    if (o->rate <= 0) {
        fprintf(stderr, "Unknown link speed: set it with -g\n");
        return false;
    }
    if (o->count < 1 || o->rounds < 1 || o->rounds > MAX_ROUNDS || o->mtu < 1000 || !o->n_alphas)
        return usage(argv[0]);
    return true;
}

// First the baselines, then Priority with each alpha
static void add_modes(const struct options *o)
{
    modes[n_modes++] = (struct mode){"TCP, no eBPF"};
    modes[n_modes++] = (struct mode){"TCP, empty eBPF", "ack_mq_empty"};
    for (int i = 0; i < o->n_alphas; i++)
        modes[n_modes++] = (struct mode){"Priority", "ack_mq_prio", o->alphas[i]};
}

static void catch_signals(void)
{
    struct sigaction sa = {.sa_handler = on_signal}; // no SA_RESTART: interrupt accept()

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
}

// Get memory and file descriptors for all connections
static bool prepare_connections(struct test *t)
{
    int count = t->options.count;
    struct rlimit files = {count + 100, count + 100};

    t->times = calloc(count, sizeof(*t->times));
    if (t->times && !setrlimit(RLIMIT_NOFILE, &files))
        return true;
    perror("Too many messages");
    return false;
}

static bool load_schedulers(struct test *t)
{
    struct sched_config config = {
        .port = PORT, .rate_gbps = t->options.rate, .mtu = t->options.mtu,
    };

    t->skel = sched_load(&config);
    if (!t->skel)
        fprintf(stderr, "Could not load the eBPF program (run with sudo?)\n");
    return t->skel;
}

static bool start_server(struct test *t)
{
    if (!server_start(PORT, t->options.count))
        return false;
    printf("Waiting for %d senders on port %d...\n", t->options.count, PORT);
    return true;
}

int main(int argc, char **argv)
{
    struct test t = {};

    if (!parse_options(argc, argv, &t.options))
        return 1;
    add_modes(&t.options);
    catch_signals();

    bool ok = prepare_connections(&t) && load_schedulers(&t) && start_server(&t) && run_modes(&t);

    if (ok)
        print_results(&t);
    ack_sched_bpf__destroy(t.skel);
    free(t.times);
    return ok ? 0 : 1;
}
