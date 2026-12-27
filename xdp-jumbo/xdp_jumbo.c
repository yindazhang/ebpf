// User side: check whether an interface's driver supports XDP on jumbo TCP packets.
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_link.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "xdp_jumbo.skel.h"

// Attach in the driver (native XDP), not in the slower generic fallback.
// The kernel detaches the program when the returned fd is closed or we exit.
static int attach(struct bpf_program *prog, int ifindex, const char *name)
{
    LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = XDP_FLAGS_DRV_MODE);
    int fd = bpf_link_create(bpf_program__fd(prog), ifindex, BPF_XDP, &opts);

    printf("%-17s %s\n", name, fd < 0 ? strerror(errno) : "attached");
    return fd;
}

int main(int argc, char **argv)
{
    int ifindex = argc == 3 ? if_nametoindex(argv[1]) : 0;
    int seconds = argc == 3 ? atoi(argv[2]) : 0;

    if (!ifindex || seconds <= 0) {
        fprintf(stderr, "Usage: %s INTERFACE SECONDS\n", argv[0]);
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    struct xdp_jumbo_bpf *skel = xdp_jumbo_bpf__open_and_load();

    if (!skel) {
        fprintf(stderr, "Could not load the eBPF programs (run with sudo?)\n");
        return 1;
    }

    int basic = attach(skel->progs.xdp_basic, ifindex, "Basic XDP:");
    if (basic >= 0)
        close(basic); // detach, so that the next one can attach

    int frags = attach(skel->progs.xdp_frags, ifindex, "Multi-buffer XDP:");
    if (frags < 0) {
        xdp_jumbo_bpf__destroy(skel);
        return 1;
    }

    // Count only what the multi-buffer program sees
    memset(skel->bss, 0, sizeof(*skel->bss));
    printf("Counting packets on %s for %d seconds...\n", argv[1], seconds);
    sleep(seconds);
    close(frags);

    unsigned long long tcp = skel->bss->jumbo_tcp;

    printf("Packets: %llu, jumbo: %llu (%llu split over buffers), jumbo TCP: %llu, largest TCP frame: %llu bytes\n",
           skel->bss->packets, skel->bss->jumbo, skel->bss->split, tcp, skel->bss->max_tcp_len);
    printf("%s\n", tcp ? "OK: XDP handled jumbo TCP packets" : "No jumbo TCP packets arrived");
    xdp_jumbo_bpf__destroy(skel);
    return !tcp;
}
