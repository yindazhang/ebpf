// For programs that use the schedulers: load them, attach one to a network card, and set its limits.
// See test/receiver.c for an example.
#pragma once

#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/pkt_sched.h>
#include <bpf/libbpf.h>
#include "../build/ack_sched.skel.h"

#define MAX_QUEUES 128     // as in config.bpf.h
#define FIRST_HANDLE 0x100 // as in queue.bpf.h

// What the schedulers must know. It cannot change after loading.
struct sched_config {
    int port;       // the TCP port of the receiver: only ACKs sent from it are scheduled
    int rate_gbps;  // bandwidth that ACKs may fill
    int mtu;        // largest packet of the senders
};

// Load the schedulers, but do not attach them yet. Returns NULL if it fails. Free them with ack_sched_bpf__destroy.
static struct ack_sched_bpf *sched_load(const struct sched_config *config)
{
    struct ack_sched_bpf *skel = ack_sched_bpf__open();

    if (!skel)
        return NULL;
    skel->rodata->port = config->port;
    skel->rodata->rate_gbps = config->rate_gbps;
    skel->rodata->initial_window = 10 * (config->mtu - 52); // 10 packets, as Linux starts a connection
    if (ack_sched_bpf__load(skel) || ack_sched_bpf__attach(skel)) {
        ack_sched_bpf__destroy(skel);
        return NULL;
    }
    return skel;
}

// Set the minimum RTT and burst_us (t), how far ahead ACKs may book the link. They can change at any time.
static void sched_set_limits(struct ack_sched_bpf *skel, double min_rtt_us, double burst_us)
{
    skel->bss->min_rtt_ns = min_rtt_us * 1000;
    skel->bss->burst_ns = burst_us * 1000;
}

static int add_qdisc(int ifindex, __u32 parent, __u32 handle, const char *qdisc)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_QDISC,
                .parent = parent, .handle = handle, .qdisc = qdisc);

    return bpf_tc_hook_create(&hook);
}

// The interface gets its default queues back
static void sched_detach(struct ack_sched_bpf *skel, const char *interface)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = if_nametoindex(interface), .attach_point = BPF_TC_QDISC,
                .parent = TC_H_ROOT, .handle = 1 << 16, .qdisc = "mq");

    bpf_tc_hook_destroy(&hook);
    bpf_link__destroy(skel->links.read_data);
    bpf_link__destroy(skel->links.limit_window);
    skel->links.read_data = skel->links.limit_window = NULL;
}

// Replace the queues of the interface. qdisc is the id of a scheduler: ack_mq_prio or ack_mq_empty.
// The network card must have several queues.
//
// ack_mq_prio also reads the data that arrives, to learn the sizes of the messages, and changes the window in our
// ACKs. It works only for connections that open from now on.
static int sched_attach(struct ack_sched_bpf *skel, const char *interface, const char *qdisc)
{
    int ifindex = if_nametoindex(interface), err;

    if (!strcmp(qdisc, "ack_mq_prio")) {
        skel->links.read_data = bpf_program__attach_tcx(skel->progs.read_data, ifindex, NULL);
        skel->links.limit_window = bpf_program__attach_tcx(skel->progs.limit_window, ifindex, NULL);
        if (!skel->links.read_data || !skel->links.limit_window) {
            sched_detach(skel, interface);
            return -1;
        }
    }

    // mq gives each hardware queue its own child: number i + 1 belongs to queue tx-i
    err = add_qdisc(ifindex, TC_H_ROOT, 1 << 16, "mq");
    for (int i = 0; i < MAX_QUEUES && !err; i++) {
        char path[128];

        snprintf(path, sizeof(path), "/sys/class/net/%s/queues/tx-%d", interface, i);
        if (access(path, F_OK))
            break;
        err = add_qdisc(ifindex, 1 << 16 | (i + 1), (FIRST_HANDLE + i) << 16, qdisc);
    }
    if (err)
        sched_detach(skel, interface);
    return err;
}
