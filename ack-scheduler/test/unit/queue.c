// Tests queue.bpf.h: packets that may go now, ACKs that wait, and expected data
#include "fake.h"
#include "../../ebpf/queue.bpf.h"

static struct fake_packet p[QUEUE_SIZE + 1];
static struct Qdisc sch = {.handle = (FIRST_HANDLE + 3) << 16}, other = {.handle = (FIRST_HANDLE + 4) << 16};

static void hold_ack(struct queue *q, int packet, __u32 id, __u32 level, __u64 now)
{
    hold(q, held_ack(q, id), id, level, level * 1000, &p[packet].skb, now, &sch, NULL);
}

static void test_packets(struct queue *q)
{
    CHECK(!pop(q, &sch));
    for (int i = 0; i < QUEUE_SIZE; i++)
        CHECK(push(q, &p[i].skb, &sch, NULL) == NET_XMIT_SUCCESS);
    CHECK(sch.q.qlen == QUEUE_SIZE);
    CHECK(push(q, &p[QUEUE_SIZE].skb, &sch, NULL) == NET_XMIT_DROP && p[QUEUE_SIZE].gone == 1); // full
    CHECK(!pop(queue_of(&other), &other)); // each queue has its own packets
    for (int i = 0; i < QUEUE_SIZE; i++)
        CHECK(pop(q, &sch) == &p[i].skb); // first in, first out
    CHECK(!pop(q, &sch) && !sch.q.qlen);
}

static void test_acks(struct queue *q)
{
    CHECK(!best_ack(q) && !oldest_ack(q) && !better_waits(q, 0));
    hold_ack(q, 0, 5000, 10, 1);
    hold_ack(q, 1, 5001, 30, 2);
    hold_ack(q, 2, 5002, 20, 3);
    CHECK(sch.q.qlen == 3 && best_ack(q)->id == 5001 && oldest_ack(q)->id == 5000);
    CHECK(better_waits(q, 29) && !better_waits(q, 30));

    // A newer ACK replaces the old one, and gets a new rank, but keeps its age
    hold_ack(q, 3, 5000, 40, 4);
    CHECK(sch.q.qlen == 3 && p[0].gone == 1 && best_ack(q)->id == 5000);
    CHECK(oldest_ack(q)->id == 5000 && oldest_ack(q)->time == 1 && oldest_ack(q)->received == 40000);

    // Take one from the middle, then the first, then the last
    CHECK(take(q, held_ack(q, 5001), &sch) == &p[1].skb && oldest_ack(q)->id == 5000);
    CHECK(take(q, best_ack(q), &sch) == &p[3].skb && oldest_ack(q)->id == 5002 && best_ack(q)->id == 5002);
    CHECK(take(q, oldest_ack(q), &sch) == &p[2].skb && !oldest_ack(q) && !best_ack(q) && !sch.q.qlen);

    // Take the newest one while another waits, and add one after it
    hold_ack(q, 0, 6000, 10, 1);
    hold_ack(q, 1, 6001, 30, 2);
    take(q, held_ack(q, 6001), &sch);
    hold_ack(q, 2, 6002, 20, 3);
    take(q, held_ack(q, 6000), &sch);
    CHECK(oldest_ack(q)->id == 6002 && take(q, oldest_ack(q), &sch) == &p[2].skb && !oldest_ack(q));
}

static void test_expected(struct queue *q)
{
    CHECK(!next_expected(q));
    for (int round = 0; round < 3; round++) { // so that the ring buffer starts again at 0
        for (int i = 0; i < MAX_MSGS; i++)
            CHECK(expect(q, i, 100 + i));
        CHECK(!expect(q, 1, 1)); // full
        for (int i = 0; i < MAX_MSGS; i++) {
            CHECK(next_expected(q)->id == i && next_expected(q)->due == 100 + i);
            drop_expected(q);
        }
        CHECK(!next_expected(q) && expect(q, 1, 1));
        drop_expected(q);
    }
}

int main(void)
{
    struct queue *q = queue_of(&sch);

    CHECK(q && q->index == 3 && queue_of(&other) != q);
    test_packets(q);
    test_acks(q);
    test_expected(q);
}
