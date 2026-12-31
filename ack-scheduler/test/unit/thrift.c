// Tests thrift.bpf.h: finds messages in the data of a connection
#include "fake.h"
#include "../../ebpf/thrift.bpf.h"

#define BEGIN 4294966000u // the sequence number starts again at 0 soon
#define MESSAGES 200

static __u8 data[400000];
static __u32 total, starts[MESSAGES], sizes[MESSAGES];

static struct stream *new_stream(void)
{
    struct segment syn = {.conn = 7, .seq = BEGIN - 1, .syn = true};
    __u64 conn = 7;

    open_stream(&syn);
    return bpf_map_lookup_elem(&streams, &conn);
}

// A packet with these bytes of the data arrives
static struct fake_segment packet;

static struct segment arrive(__u32 from, __u32 len)
{
    memcpy(packet.bytes + 66, data + from, len);
    return (struct segment){.conn = 7, .seq = BEGIN + from, .len = len, .offset = 66};
}

// All messages must be found, in whatever way the data is divided into packets
static void test_packets(int largest)
{
    struct stream *s = new_stream();
    int found = 0;

    for (__u32 at = 0, len; at < total; at += len) {
        len = 1 + rand() % largest;
        if (len > total - at)
            len = total - at;

        struct segment seg = arrive(at, len);

        while (next_message(s, &packet.skb, &seg)) {
            CHECK(s->start == BEGIN + starts[found] && s->size == sizes[found]);
            found++;
        }
        if (rand() % 4 == 0) // the same packet arrives again
            CHECK(!next_message(s, &packet.skb, &seg));
    }
    CHECK(found == MESSAGES);
}

static void test_loss(void)
{
    struct stream *s = new_stream();
    struct segment seg = arrive(1000, 1000);

    CHECK(!next_message(s, &packet.skb, &seg)); // the packet before it is missing: wait
    seg = arrive(0, 1000);
    CHECK(next_message(s, &packet.skb, &seg) && s->start == BEGIN);
}

static void test_other_format(void)
{
    struct stream *s = new_stream();
    struct segment seg;

    memcpy(data, "\x80\x01\x00\x01", 4); // Thrift without frames
    seg = arrive(0, 1000);
    CHECK(!next_message(s, &packet.skb, &seg) && s->unknown);
    seg = arrive(1000, 1000);
    CHECK(!next_message(s, &packet.skb, &seg));
}

int main(void)
{
    srand(1);
    memset(data, 0xff, sizeof(data)); // would be found if we read a length in the wrong place
    for (int i = 0; i < MESSAGES; i++) {
        __u32 length = 1 + rand() % (i % 2 ? 10 : 3000);

        starts[i] = total;
        sizes[i] = length + 4;
        *(__u32 *)(data + total) = bpf_htonl(length);
        total += length + 4;
    }
    test_packets(1); // even byte by byte
    test_packets(10);
    test_packets(3000);
    test_loss();
    test_other_format();
}
