// Tests packet.bpf.h: reads headers
#include "fake.h"
#include "../../ebpf/packet.bpf.h"

#define SENDER bpf_htonl(0x0a0a0102)

static void test_outgoing(void)
{
    struct fake_packet p = {};
    struct outgoing_packet out;

    p.headers.eth.h_proto = bpf_htons(ETH_P_IP);
    p.headers.ip.ihl = 5;
    p.headers.ip.protocol = IPPROTO_TCP;
    p.headers.ip.daddr = SENDER;
    p.headers.ip.tot_len = bpf_htons(20 + 32);
    p.headers.tcp.source = bpf_htons(9000);
    p.headers.tcp.dest = bpf_htons(40000);
    p.headers.tcp.ack_seq = bpf_htonl(123456);
    p.headers.tcp.window = bpf_htons(1000);
    p.headers.tcp.doff = 8; // with a timestamp

    CHECK(parse_outgoing_packet(&p.context, &out) && out.ack_seq == 123456 && out.window == 1000);
    CHECK(out.peer == make_peer_key(SENDER, bpf_htons(40000)) && !out.must_send_now);
    p.headers.ip.tot_len = bpf_htons(20 + 32 + 1);
    CHECK(parse_outgoing_packet(&p.context, &out) && out.must_send_now); // with data
    p.headers.ip.tot_len = 0;
    CHECK(parse_outgoing_packet(&p.context, &out) && out.must_send_now); // with more than 64 KB
    p.headers.ip.tot_len = bpf_htons(20 + 32);
    p.headers.tcp.fin = 1;
    CHECK(parse_outgoing_packet(&p.context, &out) && out.must_send_now);
    p.headers.tcp.fin = 0;
    p.headers.tcp.rst = 1;
    CHECK(parse_outgoing_packet(&p.context, &out) && out.must_send_now);
    p.headers.tcp.source = bpf_htons(9001); // not our port
    CHECK(!parse_outgoing_packet(&p.context, &out));
    p.headers.tcp.source = bpf_htons(9000);
    p.headers.ip.protocol = IPPROTO_UDP;
    CHECK(!parse_outgoing_packet(&p.context, &out));
}

static void test_incoming(void)
{
    struct fake_segment p = {.skb.len = 70000};
    struct headers *h = (struct headers *)p.bytes;
    struct incoming_packet incoming;

    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.saddr = SENDER;
    h->ip.tot_len = bpf_htons(20 + 32 + 1000);
    h->tcp.source = bpf_htons(40000);
    h->tcp.dest = bpf_htons(9000);
    h->tcp.seq = bpf_htonl(777);
    h->tcp.doff = 8; // with a timestamp

    CHECK(parse_incoming_packet(&p.skb, &incoming) && incoming.data_seq == 777 && incoming.data_len == 1000 &&
          incoming.data_offset == 14 + 20 + 32);
    CHECK(incoming.peer == make_peer_key(SENDER, bpf_htons(40000)) && // the same as for a packet that we send
          !incoming.opens_connection);
    h->ip.tot_len = 0; // merged, more than 64 KB
    CHECK(parse_incoming_packet(&p.skb, &incoming) && incoming.data_len == 70000 - 66);
    h->ip.tot_len = bpf_htons(20 + 32);
    CHECK(parse_incoming_packet(&p.skb, &incoming) && !incoming.data_len);
    h->tcp.syn = 1;
    CHECK(parse_incoming_packet(&p.skb, &incoming) && incoming.opens_connection);
    h->tcp.dest = bpf_htons(9001);
    CHECK(!parse_incoming_packet(&p.skb, &incoming));
}

int main(void)
{
    port = 9000;
    test_outgoing();
    test_incoming();
}
