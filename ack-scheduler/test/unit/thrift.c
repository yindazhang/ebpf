// Tests thrift.bpf.h: finds messages in the data of a connection
#include "fake.h"
#include "../../ebpf/thrift.bpf.h"

#define BEGIN 4294966000u // the sequence number starts again at 0 soon
#define MESSAGES 200

static __u8 data[400000];
static __u32 total, starts[MESSAGES], sizes[MESSAGES];

// A packet with these bytes of the data arrives
static struct fake_segment packet;

static struct incoming_packet packet_arrives(__u32 from, __u32 len)
{
    memcpy(packet.bytes + 66, data + from, len);
    return (struct incoming_packet){.peer = 7, .data_seq = BEGIN + from, .data_len = len, .data_offset = 66};
}

// All messages must be found, in whatever way the data is divided into packets
static void test_packets(int largest)
{
    struct thrift_reader reader = {.next_seq = BEGIN};
    __u32 start, size;
    int found = 0;

    for (__u32 at = 0, len; at < total; at += len) {
        len = 1 + rand() % largest;
        if (len > total - at)
            len = total - at;

        struct incoming_packet incoming = packet_arrives(at, len);

        while (find_next_message(&reader, &packet.skb, &incoming, &start, &size)) {
            CHECK(start == BEGIN + starts[found] && size == sizes[found]);
            found++;
        }
        if (rand() % 4 == 0) // the same packet arrives again
            CHECK(!find_next_message(&reader, &packet.skb, &incoming, &start, &size));
    }
    CHECK(found == MESSAGES);
}

static void test_loss(void)
{
    struct thrift_reader reader = {.next_seq = BEGIN};
    __u32 start, size;
    struct incoming_packet incoming = packet_arrives(1000, 1000);

    CHECK(!find_next_message(&reader, &packet.skb, &incoming, &start, &size)); // the packet before it is missing: wait
    incoming = packet_arrives(0, 1000);
    CHECK(find_next_message(&reader, &packet.skb, &incoming, &start, &size) && start == BEGIN);
}

static void test_other_format(void)
{
    struct thrift_reader reader = {.next_seq = BEGIN};
    __u32 start, size;
    struct incoming_packet incoming;

    memcpy(data, "\x80\x01\x00\x01", 4); // Thrift without frames
    incoming = packet_arrives(0, 1000);
    CHECK(!find_next_message(&reader, &packet.skb, &incoming, &start, &size) && reader.wrong_format);
    incoming = packet_arrives(1000, 1000);
    CHECK(!find_next_message(&reader, &packet.skb, &incoming, &start, &size));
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
