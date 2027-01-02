// For programs that use the schedulers: load them, attach one to a network card, and set its limits.
// See test/receiver.c for an example.
#pragma once

#include <fcntl.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <linux/pkt_sched.h>
#include <bpf/libbpf.h>
#include "../build/ack_sched.skel.h"

#define MAX_QUEUES 128     // as in config.bpf.h
#define FIRST_HANDLE 0x100 // as in config.bpf.h

// Has a call worked? Only for functions that return 0 or an error.
#define WORKED(call) ((call) == 0)

// What the schedulers must know. It cannot change after loading.
struct sched_config {
    int port;      // the TCP port of the receiver: only ACKs sent from it are scheduled
    int rate_gbps; // bandwidth that ACKs may fill
    int ranking_unit_bytes; // messages that differ by less are about equal. A few packets, but at most 64 KB, which is
                            // the most that TSO and GRO put together
};

// Load the schedulers, but do not attach them yet. Returns NULL if it fails. Free them with ack_sched_bpf__destroy.
static struct ack_sched_bpf *sched_load(const struct sched_config *config)
{
    struct ack_sched_bpf *skel = config->ranking_unit_bytes > 0 ? ack_sched_bpf__open() : NULL;

    if (!skel)
        return NULL;
    skel->rodata->port = config->port;
    skel->rodata->rate_gbps = config->rate_gbps;
    skel->rodata->ranking_unit_bytes = config->ranking_unit_bytes;
    if (WORKED(ack_sched_bpf__load(skel)) && WORKED(ack_sched_bpf__attach(skel))) {
        // remove_closed_connection belongs to a cgroup. This one contains all programs, so it sees all connections.
        int cgroup = open("/sys/fs/cgroup", O_RDONLY);

        skel->links.remove_closed_connection =
            bpf_program__attach_cgroup(skel->progs.remove_closed_connection, cgroup);
        close(cgroup);
        if (skel->links.remove_closed_connection)
            return skel;
    }
    ack_sched_bpf__destroy(skel);
    return NULL;
}

// Set the minimum RTT and burst_us (t), how far ahead ACKs may reserve the link. They can change at any time.
static void sched_set_limits(struct ack_sched_bpf *skel, double min_rtt_us, double burst_us)
{
    skel->bss->min_rtt_ns = min_rtt_us * 1000;
    skel->bss->burst_ns = burst_us * 1000;
}

static bool add_qdisc(int ifindex, __u32 parent, __u32 handle, const char *qdisc)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_QDISC,
                .parent = parent, .handle = handle, .qdisc = qdisc);

    return WORKED(bpf_tc_hook_create(&hook));
}

// The interface gets its default queues back
static void sched_detach(struct ack_sched_bpf *skel, const char *interface)
{
    LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = if_nametoindex(interface), .attach_point = BPF_TC_QDISC,
                .parent = TC_H_ROOT, .handle = 1 << 16, .qdisc = "mq");

    bpf_tc_hook_destroy(&hook);
    bpf_link__destroy(skel->links.track_incoming_messages);
    bpf_link__destroy(skel->links.limit_announced_window);
    skel->links.track_incoming_messages = NULL;
    skel->links.limit_announced_window = NULL;
}

// Replace the queues of the interface. qdisc is the id of a scheduler: ack_mq_prio or ack_mq_empty.
// The network card must have several queues.
//
// ack_mq_prio also reads the data that arrives, to learn the sizes of the messages, and changes the window in our
// ACKs. It works only for connections that open from now on. Returns false if it fails.
static bool sched_attach(struct ack_sched_bpf *skel, const char *interface, const char *qdisc)
{
    int ifindex = if_nametoindex(interface);
    bool ok;

    if (strcmp(qdisc, "ack_mq_prio") == 0) {
        skel->links.track_incoming_messages =
            bpf_program__attach_tcx(skel->progs.track_incoming_messages, ifindex, NULL);
        skel->links.limit_announced_window =
            bpf_program__attach_tcx(skel->progs.limit_announced_window, ifindex, NULL);
        if (!skel->links.track_incoming_messages || !skel->links.limit_announced_window) {
            sched_detach(skel, interface);
            return false;
        }
    }

    // mq gives each hardware queue its own child: number i + 1 belongs to queue tx-i
    ok = add_qdisc(ifindex, TC_H_ROOT, 1 << 16, "mq");
    for (int i = 0; i < MAX_QUEUES && ok; i++) {
        char path[128];

        snprintf(path, sizeof(path), "/sys/class/net/%s/queues/tx-%d", interface, i);
        if (!WORKED(access(path, F_OK)))
            break; // there are no more queues
        ok = add_qdisc(ifindex, 1 << 16 | (i + 1), (FIRST_HANDLE + i) << 16, qdisc);
    }
    if (!ok)
        sched_detach(skel, interface);
    return ok;
}
