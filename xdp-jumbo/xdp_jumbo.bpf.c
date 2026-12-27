// Kernel side: count large TCP packets at the XDP hook, then pass them on.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define NORMAL_FRAME (ETH_HLEN + 1500)

char LICENSE[] SEC("license") = "GPL";

__u64 packets;     // all packets
__u64 jumbo;       // packets larger than a normal 1500-byte MTU allows
__u64 jumbo_tcp;   // the IPv4 TCP ones among them
__u64 split;       // jumbo packets that are spread over several buffers
__u64 max_tcp_len; // largest TCP frame seen (approximate under parallel load)

static __always_inline int count(struct xdp_md *ctx)
{
    __u64 len = bpf_xdp_get_buff_len(ctx);
    struct {
        struct ethhdr eth;
        struct iphdr ip;
    } __attribute__((packed)) hdr;

    __sync_fetch_and_add(&packets, 1);
    if (len <= NORMAL_FRAME)
        return XDP_PASS;

    __sync_fetch_and_add(&jumbo, 1);
    if (ctx->data_end - ctx->data < len)
        __sync_fetch_and_add(&split, 1);

    // Copy the headers: they may not be in the directly accessible first buffer
    if (bpf_xdp_load_bytes(ctx, 0, &hdr, sizeof(hdr)))
        return XDP_PASS;
    if (hdr.eth.h_proto == bpf_htons(ETH_P_IP) && hdr.ip.protocol == IPPROTO_TCP) {
        __sync_fetch_and_add(&jumbo_tcp, 1);
        if (len > max_tcp_len)
            max_tcp_len = len;
    }
    return XDP_PASS;
}

// Basic XDP: each packet must fit in one buffer
SEC("xdp")
int xdp_basic(struct xdp_md *ctx)
{
    return count(ctx);
}

// Multi-buffer XDP (kernel 5.18+): a packet may span several buffers
SEC("xdp.frags")
int xdp_frags(struct xdp_md *ctx)
{
    return count(ctx);
}
