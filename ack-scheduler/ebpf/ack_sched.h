// For programs that use the schedulers: load them, attach one to a network card, and set its limits.
// See test/receiver.c for an example.
#pragma once

#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/pkt_sched.h>
#include <bpf/libbpf.h>
#include "ack_sched.skel.h"

#define MAX_QUEUES 128     // as in messages.bpf.h
#define FIRST_HANDLE 0x100 // as in multi_queue.bpf.c

// What the schedulers must know. It cannot change after loading.
struct sched_config {
    int port;       // the TCP port of the receiver: only ACKs sent from it are scheduled
    int msg_size;   // bytes per message
    int rate_gbps;  // bandwidth that ACKs may fill
    int mtu;        // largest packet of the senders
    int max_window; // largest TCP window that we assume a sender reaches, in bytes
};

// Load all schedulers. Returns NULL if it fails. Free them with ack_sched_bpf__destroy.
static struct ack_sched_bpf *sched_load(const struct sched_config *config)
{
    struct ack_sched_bpf *skel = ack_sched_bpf__open();

    if (!skel)
        return NULL;
    skel->rodata->port = config->port;
    skel->rodata->msg_size = config->msg_size;
    skel->rodata->rate_gbps = config->rate_gbps;
    skel->rodata->max_window = config->max_window;
    skel->rodata->initial_window = 10 * (config->mtu - 52); // Linux starts with 10 packets
    if (ack_sched_bpf__load(skel) || ack_sched_bpf__attach(skel)) {
        ack_sched_bpf__destroy(skel);
        return NULL;
    }
    return skel;
}

// Set the limits. They can change at any time. Priority uses the minimum RTT and burst_us (t), PAC
// the minimum RTT and the threshold.
static void sched_set_limits(struct ack_sched_bpf *skel, double min_rtt_us, double burst_us, double threshold_kb)
{
    skel->bss->min_rtt_ns = min_rtt_us * 1000;
    skel->bss->burst_ns = burst_us * 1000;
    skel->bss->threshold = threshold_kb * 1000;
}

// Does this scheduler have one queue for each CPU?
static bool sched_is_multi(const char *qdisc)
{
    return !strncmp(qdisc, "ack_mq_", 7);
}

static int add_qdisc(int ifindex, __u32 parent, __u32 handle, const char *qdisc)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_QDISC,
                .parent = parent, .handle = handle, .qdisc = qdisc);

    return bpf_tc_hook_create(&hook);
}

// The interface gets its default queues back
static void sched_detach(const char *interface, const char *qdisc)
{
    bool multi = sched_is_multi(qdisc);

    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = if_nametoindex(interface), .attach_point = BPF_TC_QDISC,
                .parent = TC_H_ROOT, .handle = multi ? 1 << 16 : 0x8000000, .qdisc = multi ? "mq" : qdisc);

    bpf_tc_hook_destroy(&hook);
}

// Replace the queues of the interface. qdisc is the id of a scheduler: ack_prio, ack_mq_prio,
// ack_pac, ack_empty or ack_mq_empty.
static int sched_attach(const char *interface, const char *qdisc)
{
    int ifindex = if_nametoindex(interface), err;

    if (!sched_is_multi(qdisc))
        return add_qdisc(ifindex, TC_H_ROOT, 0x8000000, qdisc);

    // mq gives each hardware queue its own child: number i + 1 belongs to queue tx-i
    err = add_qdisc(ifindex, TC_H_ROOT, 1 << 16, "mq");
    if (err)
        return err;
    for (int i = 0; i < MAX_QUEUES && !err; i++) {
        char path[128];

        snprintf(path, sizeof(path), "/sys/class/net/%s/queues/tx-%d", interface, i);
        if (access(path, F_OK))
            break;
        err = add_qdisc(ifindex, 1 << 16 | (i + 1), (FIRST_HANDLE + i) << 16, qdisc);
    }
    if (err)
        sched_detach(interface, qdisc);
    return err;
}
