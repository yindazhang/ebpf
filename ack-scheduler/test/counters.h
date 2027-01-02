// What we measure on a node during a round, at the receiver and at the senders:
//   GRO, TSO  how many packets the kernel merges into one, when they arrive and when it sends them. The network card
//             counts the packets on the wire, and IP counts them while they are merged.
//   CPU       how long the CPUs are busy
// Everything is for the whole node, so nothing else should run there.
#pragma once

#include <stdio.h>
#include <unistd.h>

// What Linux has counted so far
struct counters {
    unsigned long long card_received, ip_received, card_sent, ip_sent; // packets
    double cpu; // time that all CPUs were busy, in ms: programs, kernel and interrupts
};

// What has happened between two readings of the counters
struct measurements {
    double gro; // packets on the wire for each packet of IP, when they arrived. 0 if there were none
    double tso; // the same for packets that were sent
    double cpu; // ms
};

static inline unsigned long long read_card_counter(const char *interface, const char *name)
{
    unsigned long long value = 0;
    char path[128];
    FILE *f;

    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/%s", interface, name);
    f = fopen(path, "r");
    if (f) {
        if (fscanf(f, "%llu", &value) != 1)
            value = 0;
        fclose(f);
    }
    return value;
}

static inline struct counters read_counters(const char *interface)
{
    unsigned long long user = 0, nice = 0, system = 0, irq = 0, softirq = 0;
    struct counters c = {0, 0, 0, 0, 0};
    FILE *f;

    c.card_received = read_card_counter(interface, "rx_packets");
    c.card_sent = read_card_counter(interface, "tx_packets");
    // One line of names, then the values: InReceives is the 3rd, OutRequests the 10th
    f = fopen("/proc/net/snmp", "r");
    if (f) {
        if (fscanf(f, "%*[^\n] Ip: %*u %*u %llu %*u %*u %*u %*u %*u %*u %llu", &c.ip_received, &c.ip_sent) != 2)
            c.ip_received = c.ip_sent = 0;
        fclose(f);
    }
    f = fopen("/proc/stat", "r"); // "cpu user nice system idle iowait irq softirq", for all CPUs together
    if (f) {
        if (fscanf(f, "cpu %llu %llu %llu %*u %*u %llu %llu", &user, &nice, &system, &irq, &softirq) == 5)
            c.cpu = (user + nice + system + irq + softirq) * 1000.0 / sysconf(_SC_CLK_TCK);
        fclose(f);
    }
    return c;
}

static inline struct measurements calculate_measurements(const struct counters *before, const struct counters *after)
{
    unsigned long long received = after->ip_received - before->ip_received, sent = after->ip_sent - before->ip_sent;
    struct measurements m = {0, 0, 0};

    if (received)
        m.gro = (double)(after->card_received - before->card_received) / received;
    if (sent)
        m.tso = (double)(after->card_sent - before->card_sent) / sent;
    m.cpu = after->cpu - before->cpu;
    return m;
}
