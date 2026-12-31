// Tests packet.bpf.h: reads headers
#include "fake.h"
#include "../../ebpf/packet.bpf.h"

#define SENDER bpf_htonl(0x0a0a0102)

static void test_ack(void)
{
    struct fake_packet p = {.skb.len = sizeof(struct headers)};
    struct ack ack;

    p.headers.eth.h_proto = bpf_htons(ETH_P_IP);
    p.headers.ip.ihl = 5;
    p.headers.ip.protocol = IPPROTO_TCP;
    p.headers.ip.daddr = SENDER;
    p.headers.tcp.source = bpf_htons(9000);
    p.headers.tcp.dest = bpf_htons(40000);
    p.headers.tcp.ack_seq = bpf_htonl(123456);
    p.headers.tcp.doff = 5;

    CHECK(parse_ack(&p.skb, &ack) && ack.number == 123456 && !ack.end && !ack.data);
    CHECK(ack.conn == connection(SENDER, bpf_htons(40000)));
    p.skb.len++;
    CHECK(parse_ack(&p.skb, &ack) && ack.data);
    p.headers.tcp.fin = 1;
    CHECK(parse_ack(&p.skb, &ack) && ack.end);
    p.headers.tcp.source = bpf_htons(9001); // not our port
    CHECK(!parse_ack(&p.skb, &ack));
    p.headers.tcp.source = bpf_htons(9000);
    p.headers.ip.protocol = IPPROTO_UDP;
    CHECK(!parse_ack(&p.skb, &ack));
}

static void test_segment(void)
{
    struct fake_segment p = {.skb.len = 70000};
    struct headers *h = (struct headers *)p.bytes;
    struct segment seg;

    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.saddr = SENDER;
    h->ip.tot_len = bpf_htons(20 + 32 + 1000);
    h->tcp.source = bpf_htons(40000);
    h->tcp.dest = bpf_htons(9000);
    h->tcp.seq = bpf_htonl(777);
    h->tcp.doff = 8; // with a timestamp

    CHECK(parse_segment(&p.skb, &seg) && seg.seq == 777 && seg.len == 1000 && seg.offset == 14 + 20 + 32);
    CHECK(seg.conn == connection(SENDER, bpf_htons(40000)) && !seg.syn && !seg.end); // the same as for the ACK
    h->ip.tot_len = 0; // merged, more than 64 KB
    CHECK(parse_segment(&p.skb, &seg) && seg.len == 70000 - 66);
    h->ip.tot_len = bpf_htons(20 + 32);
    h->tcp.syn = 1;
    CHECK(parse_segment(&p.skb, &seg) && !seg.len && seg.syn);
    h->tcp.rst = 1;
    CHECK(parse_segment(&p.skb, &seg) && seg.end);
    h->tcp.dest = bpf_htons(9001);
    CHECK(!parse_segment(&p.skb, &seg));
}

static void test_window(void)
{
    struct fake_segment p = {.skb.len = 1000};
    struct headers *h = (struct headers *)p.bytes;
    struct announced a;

    h->eth.h_proto = bpf_htons(ETH_P_IP);
    h->ip.ihl = 5;
    h->ip.protocol = IPPROTO_TCP;
    h->ip.daddr = SENDER;
    h->tcp.source = bpf_htons(9000);
    h->tcp.dest = bpf_htons(40000);
    h->tcp.ack_seq = bpf_htonl(5000);
    h->tcp.window = bpf_htons(1000);
    h->tcp.doff = 10;
    h->tcp.syn = 1;
    CHECK(parse_announced(&p.skb, &a) && a.syn && a.number == 5000 && a.window == 1000 && a.options == 20);
    CHECK(a.conn == connection(SENDER, bpf_htons(40000)));

    // The options as Linux sends them: largest segment, SACK, timestamps, padding, scale
    memcpy(h + 1, "\x02\x04\x05\xb4\x04\x02\x08\x0a\x01\x02\x03\x04\x05\x06\x07\x08\x01\x03\x03\x0a", 20);
    CHECK(window_scale(&p.skb, &a) == 10);
    memcpy(h + 1, "\x02\x04\x05\xb4\x00\x03\x03\x0a", 8); // it ends before the scale
    CHECK(window_scale(&p.skb, &a) == 0);
    memcpy(h + 1, "\x02\x00\x03\x03\x0a", 5); // not valid
    CHECK(window_scale(&p.skb, &a) == 0);
    a.options = 0; // these bytes are data, not options
    memcpy(h + 1, "\x03\x03\x0a", 3);
    CHECK(window_scale(&p.skb, &a) == 0);

    set_window(&p.skb, &a, 15);
    CHECK(parse_announced(&p.skb, &a) && a.window == 15 && a.number == 5000 && h->tcp.doff == 10);
    h->tcp.source = bpf_htons(9001);
    CHECK(!parse_announced(&p.skb, &a));
}

int main(void)
{
    port = 9000;
    test_ack();
    test_segment();
    test_window();
}
