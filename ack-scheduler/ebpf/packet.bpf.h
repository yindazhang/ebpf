// Reads the headers of packets that arrive from a sender, and of those that we send to it.
#pragma once

#include "kernel.bpf.h"

struct headers {
    struct ethhdr eth;
    struct iphdr ip;
    struct tcphdr tcp;
} __attribute__((packed));

// The key of a connection: the address and port of the sender. Our port is always `port`.
static __always_inline __u64 make_peer_key(__u32 addr, __u32 sender_port)
{
    return (__u64)addr << 32 | sender_port;
}

// What we need to know from a packet that arrives from a sender
struct incoming_packet {
    __u64 peer;
    __u32 data_seq;        // sequence number of its first byte of data
    __u32 data_len;        // bytes of data
    __u32 data_offset;     // where the data starts in the packet
    bool opens_connection; // it is a SYN
    struct bpf_sock_tuple socket_address; // the same connection, in the way that the kernel looks for a socket
};

// Read the headers of a packet that arrives. Returns false if it is not IPv4 TCP to our port.
static __always_inline bool parse_incoming_packet(struct __sk_buff *skb, struct incoming_packet *packet)
{
    struct headers hdr;
    __u32 total;

    if (!WORKED(bpf_skb_load_bytes(skb, 0, &hdr, sizeof(hdr))) || hdr.eth.h_proto != bpf_htons(ETH_P_IP) ||
        hdr.ip.ihl != 5 || hdr.ip.protocol != IPPROTO_TCP || hdr.tcp.dest != bpf_htons(port))
        return false;
    // The length of small packets includes padding, so ask IP. But IP does not know the length if the kernel has
    // merged more than 64 KB (GRO).
    total = hdr.ip.tot_len ? sizeof(hdr.eth) + bpf_ntohs(hdr.ip.tot_len) : skb->len;
    packet->data_offset = sizeof(hdr.eth) + sizeof(hdr.ip) + hdr.tcp.doff * 4;
    packet->peer = make_peer_key(hdr.ip.saddr, hdr.tcp.source);
    packet->data_seq = bpf_ntohl(hdr.tcp.seq);
    packet->data_len = total > packet->data_offset ? total - packet->data_offset : 0;
    packet->opens_connection = hdr.tcp.syn;
    packet->socket_address.ipv4.saddr = hdr.ip.saddr;
    packet->socket_address.ipv4.daddr = hdr.ip.daddr;
    packet->socket_address.ipv4.sport = hdr.tcp.source;
    packet->socket_address.ipv4.dport = hdr.tcp.dest;
    return true;
}

// What we need to know from a packet that we send to a sender. It always acknowledges data, even if it also carries
// data of ours.
struct outgoing_packet {
    __u64 peer;
    __u32 ack_seq;      // acknowledged sequence number
    __u16 window;       // how much the sender may send beyond it, as in the packet: divided by 2^window_scale
    bool must_send_now; // it also carries data of ours, or closes the connection. So it must not be held or dropped
};

// Read the headers of a packet that we send. Returns false if it is not IPv4 TCP from our port.
//
// A qdisc cannot use bpf_skb_load_bytes. bpf_dynptr_slice works everywhere: it returns a pointer to the headers, or
// copies them into `buf` if they are not in one piece.
static __always_inline bool parse_outgoing_packet(struct __sk_buff *skb, struct outgoing_packet *packet)
{
    struct headers buf, *hdr;
    struct bpf_dynptr ptr;

    if (!WORKED(bpf_dynptr_from_skb(skb, 0, &ptr)))
        return false;
    hdr = bpf_dynptr_slice(&ptr, 0, &buf, sizeof(buf));
    if (!hdr || hdr->eth.h_proto != bpf_htons(ETH_P_IP) || hdr->ip.ihl != 5 ||
        hdr->ip.protocol != IPPROTO_TCP || hdr->tcp.source != bpf_htons(port))
        return false;
    packet->peer = make_peer_key(hdr->ip.daddr, hdr->tcp.dest);
    packet->ack_seq = bpf_ntohl(hdr->tcp.ack_seq);
    packet->window = bpf_ntohs(hdr->tcp.window);
    // It carries data if it is longer than its headers. The length is 0 if there are more than 64 KB.
    packet->must_send_now = hdr->tcp.fin || hdr->tcp.rst ||
                            bpf_ntohs(hdr->ip.tot_len) != sizeof(hdr->ip) + hdr->tcp.doff * 4;
    return true;
}
