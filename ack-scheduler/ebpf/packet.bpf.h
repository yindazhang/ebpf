// Reads the headers of packets: ACKs that we send, and data that arrives.
#pragma once

#include "kernel.bpf.h"

struct headers {
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
} __attribute__((packed));

// A connection: the address and port of the sender. Our port is always `port`.
static __always_inline __u64 connection(__u32 addr, __u32 sender_port)
{
    return (__u64)addr << 32 | sender_port;
}

// What we need to know from the headers of an ACK
struct ack {
    __u64 conn;
    __u32 number; // acknowledged sequence number
    bool end;     // connection closes
    bool data;    // it also carries data of ours, so it must not be held or dropped
};

// Read the headers of a packet that we send. Returns false if it is not an ACK to a sender, that is, if
// it is not IPv4 TCP from our port. bpf_dynptr_slice returns a pointer to the headers, or
// copies them into `buf` if they are not in one piece.
static __always_inline bool parse_ack(struct sk_buff *skb, struct ack *ack)
{
    struct headers buf, *hdr;
    struct bpf_dynptr ptr;

    if (bpf_dynptr_from_skb((struct __sk_buff *)skb, 0, &ptr))
        return false;
    hdr = bpf_dynptr_slice(&ptr, 0, &buf, sizeof(buf));
    if (!hdr || hdr->eth.h_proto != bpf_htons(ETH_P_IP) || hdr->ip.ihl != 5 ||
        hdr->ip.protocol != IPPROTO_TCP || hdr->tcp.source != bpf_htons(port))
        return false;
    ack->conn = connection(hdr->ip.daddr, hdr->tcp.dest);
    ack->number = bpf_ntohl(hdr->tcp.ack_seq);
    ack->end = hdr->tcp.fin || hdr->tcp.rst;
    ack->data = skb->len > sizeof(hdr->eth) + sizeof(hdr->ip) + hdr->tcp.doff * 4;
    return true;
}

// What we need to know from a packet that arrives from a sender
struct segment {
    __u64 conn;
    __u32 seq;    // sequence number of its first byte of data
    __u32 len;    // bytes of data
    __u32 offset; // where the data starts in the packet
    bool syn;     // new connection
    bool end;     // connection closes
};

// Read the headers of a packet that arrives. Returns false if it is not IPv4 TCP to our port.
static __always_inline bool parse_segment(struct __sk_buff *skb, struct segment *seg)
{
    struct headers hdr;
    __u32 total;

    if (bpf_skb_load_bytes(skb, 0, &hdr, sizeof(hdr)) || hdr.eth.h_proto != bpf_htons(ETH_P_IP) ||
        hdr.ip.ihl != 5 || hdr.ip.protocol != IPPROTO_TCP || hdr.tcp.dest != bpf_htons(port))
        return false;
    // The length of small packets includes padding, so ask IP. But IP does not know the length if the kernel has
    // merged more than 64 KB (GRO).
    total = hdr.ip.tot_len ? sizeof(hdr.eth) + bpf_ntohs(hdr.ip.tot_len) : skb->len;
    seg->offset = sizeof(hdr.eth) + sizeof(hdr.ip) + hdr.tcp.doff * 4;
    seg->conn = connection(hdr.ip.saddr, hdr.tcp.source);
    seg->seq = bpf_ntohl(hdr.tcp.seq);
    seg->len = total > seg->offset ? total - seg->offset : 0;
    seg->syn = hdr.tcp.syn;
    seg->end = hdr.tcp.fin || hdr.tcp.rst;
    return true;
}

// What we need to know to change the window in a packet that we send
struct announced {
    __u64 conn;
    __u32 number;  // acknowledged sequence number
    __u16 window;  // how much the sender may send beyond it, as in the packet: divided by 2^scale
    __u32 options; // bytes of TCP options
    bool syn;
};

// Read the headers of a packet that we send, before it reaches the queue. Returns false if it is not IPv4 TCP
// from our port.
static __always_inline bool parse_announced(struct __sk_buff *skb, struct announced *a)
{
    struct headers hdr;

    if (bpf_skb_load_bytes(skb, 0, &hdr, sizeof(hdr)) || hdr.eth.h_proto != bpf_htons(ETH_P_IP) ||
        hdr.ip.ihl != 5 || hdr.ip.protocol != IPPROTO_TCP || hdr.tcp.source != bpf_htons(port))
        return false;
    a->conn = connection(hdr.ip.daddr, hdr.tcp.dest);
    a->number = bpf_ntohl(hdr.tcp.ack_seq);
    a->window = bpf_ntohs(hdr.tcp.window);
    a->options = hdr.tcp.doff * 4 - sizeof(hdr.tcp);
    a->syn = hdr.tcp.syn;
    return true;
}

// The scale of all later windows of a connection. TCP tells it only once, in an option of the first packet.
static __always_inline __u32 window_scale(struct __sk_buff *skb, struct announced *a)
{
    __u32 at = 0;
    int i;

    bpf_for(i, 0, 40) {
        __u8 option[3] = {}; // kind, length, value

        if (at + 3 > a->options || bpf_skb_load_bytes(skb, sizeof(struct headers) + at, option, 3))
            break;
        if (option[0] == 3)
            return option[2] < 14 ? option[2] : 14;
        at += option[0] == 1 ? 1 : option[1]; // 1 is only one byte of padding
        if (!option[0] || (option[0] != 1 && option[1] < 2))
            break; // the end, or not valid
    }
    return 0;
}

// Announce a smaller window
static __always_inline void set_window(struct __sk_buff *skb, struct announced *a, __u16 window)
{
    __u32 tcp = sizeof(struct ethhdr) + sizeof(struct iphdr);
    __be16 before = bpf_htons(a->window), after = bpf_htons(window);

    bpf_l4_csum_replace(skb, tcp + offsetof(struct tcphdr, check), before, after, sizeof(after));
    bpf_skb_store_bytes(skb, tcp + offsetof(struct tcphdr, window), &after, sizeof(after), 0);
}
