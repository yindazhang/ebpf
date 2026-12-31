// Tests progress.bpf.h: what has arrived, and what does an ACK trigger?
#include "fake.h"
#include "../../ebpf/progress.bpf.h"

static void test_levels(void)
{
    CHECK(level_of(0) == LEVELS - 1 && level_of(1279) == LEVELS - 1 && level_of(1280) == LEVELS - 2);
    CHECK(level_of(4294967295u) == 0);
    for (__u32 left = 1; left < 1u << 30; left += 1 + left / 50) { // fewer bytes left: never a lower level
        CHECK(level_of(left) >= level_of(left + 1 + left / 50) && level_of(left) < LEVELS);
        if (left > 1280 && left < 25000000) // half as many bytes: 4 levels higher
            CHECK(level_of(left) == level_of(2 * left) + 4 || left < 2048);
    }
}

int main(void)
{
    struct msg m = {.start = 1000, .size = 500000};
    __u32 more;

    initial_window = 14480;
    test_levels();

    // The first ACK: 2896 bytes have arrived, and the rest of the first 10 packets is on its way
    CHECK(record_arrival(&m, 1000 + 2896, false, 7, &more) == 2896 && more == 14480 - 2896);
    CHECK(m.received == 2896 && m.granted == 14480 && m.last == 7);
    // Slow start: after n bytes, the sender may have sent n + (14480 + n)
    CHECK(trigger_for(&m, 2896) == 2 * 2896);
    CHECK(grant(&m, 2896) == 2 * 2896 && m.granted == 14480 + 2 * 2896 && m.released == 2896);
    CHECK(trigger_for(&m, 2896) == 0 && grant(&m, 2896) == 0); // the same ACK again triggers nothing
    // Later, up to the end of the message
    CHECK(record_arrival(&m, 1000 + 250000, false, 8, &more) == 250000 && !more);
    CHECK(trigger_for(&m, 250000) == 250000 && competing_level(&m) == level_of(250000) + 1);
    // Old ACKs change nothing
    CHECK(record_arrival(&m, 1000, false, 9, &more) == 0 && record_arrival(&m, 500, false, 9, &more) == 0);
    CHECK(record_arrival(&m, 1000 + 2896, false, 9, &more) == 2896 && m.received == 250000 && m.last == 8);

    // Data is late. The ACK for 250000 is not released, so the message still competes. Later it does not.
    m.released = 100000;
    m.granted = 300000;
    CHECK(!give_up(&m) && m.granted == 250000);
    CHECK(grant(&m, 250000) == 250000 && give_up(&m) && m.granted == 250000);

    // At the end, never more than the message has. Then it needs no more ACKs.
    CHECK(record_arrival(&m, 1000 + 400000, false, 10, &more) == 400000);
    CHECK(grant(&m, 400000) == 100000 && competing_level(&m) == 0);
    CHECK(record_arrival(&m, 1000 + 500001, false, 11, &more) == 500000); // with the FIN

    // The sequence number starts again at 0 in this message
    struct msg other = {.start = 4294967000u, .size = 500000};

    CHECK(record_arrival(&other, 704, false, 1, &more) == 1000 && more == 13480);
    // The connection closes early
    CHECK(record_arrival(&other, 704 + 5000, true, 1, &more) == 500000 && competing_level(&other) == 0);

    // A small message needs no ACK: all of it is on its way from the beginning
    struct msg small = {.start = 0, .size = 5000};

    CHECK(record_arrival(&small, 1448, false, 1, &more) == 1448 && more == 5000 - 1448);
    CHECK(!trigger_for(&small, 1448) && competing_level(&small) == 0);

    // The window that we announce grows as in slow start
    CHECK(window_for(0, 500000) == 14480 && window_for(2896, 500000) == 14480 + 2896);
    CHECK(window_for(250000, 500000) == 14480 + 250000);
    // At the end, the rest of the message and the first 10 packets of the next one
    CHECK(window_for(400000, 500000) == 14480 + 100000 && window_for(500000, 500000) == 14480);
    CHECK(window_for(22, 22) == 14480);
    CHECK(window_for(2000000000, 2147483651u) == 14480 + 147483651); // the largest message
}
