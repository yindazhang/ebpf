// Tests queue.bpf.h: held_acks and mq_queue
#include "fake.h"
#include "../../ebpf/queue.bpf.h"

static struct fake_packet p[MQ_QUEUE_SIZE + 1];
static struct Qdisc sch = {.handle = (FIRST_HANDLE + 3) << 16}, other = {.handle = (FIRST_HANDLE + 4) << 16};

// The ACK that has waited longest, and the one with the highest level. NULL if none waits.
static struct held_ack *oldest_ack(struct qdisc_state *q)
{
    return q->held_acks_count ? get_held_ack_slot(q->held_acks_oldest_slot) : NULL;
}

static struct held_ack *best_ack(struct qdisc_state *q)
{
    return q->held_acks_count ? get_held_ack_slot(get_best_slot_in_queue(&q->ranking)) : NULL;
}

static void hold_test_ack(struct qdisc_state *q, int packet, __u32 id, __u32 level, __u64 now)
{
    add_to_held_acks(q, get_held_ack_slot(id), 7, id, level, &p[packet].skb, now, &sch, NULL);
}

static void test_packets(struct qdisc_state *q)
{
    CHECK(!take_from_mq_queue(q, &sch));
    for (int i = 0; i < MQ_QUEUE_SIZE; i++)
        CHECK(add_to_mq_queue(q, &p[i].skb, &sch, NULL) == NET_XMIT_SUCCESS);
    CHECK(sch.q.qlen == MQ_QUEUE_SIZE);
    CHECK(add_to_mq_queue(q, &p[MQ_QUEUE_SIZE].skb, &sch, NULL) == NET_XMIT_DROP && p[MQ_QUEUE_SIZE].gone == 1); // full
    CHECK(!take_from_mq_queue(get_qdisc_state(&other), &other)); // each queue has its own packets
    for (int i = 0; i < MQ_QUEUE_SIZE; i++)
        CHECK(take_from_mq_queue(q, &sch) == &p[i].skb); // first in, first out
    CHECK(!take_from_mq_queue(q, &sch) && !sch.q.qlen);
}

static void test_acks(struct qdisc_state *q)
{
    CHECK(!best_ack(q) && !oldest_ack(q));
    hold_test_ack(q, 0, 5000, 10, 1);
    hold_test_ack(q, 1, 5001, 30, 2);
    hold_test_ack(q, 2, 5002, 20, 3);
    CHECK(sch.q.qlen == 3 && q->held_acks_count == 3 && best_ack(q)->id == 5001 && best_ack(q)->peer == 7 &&
          oldest_ack(q)->id == 5000);
    CHECK(get_best_level_in_queue(&q->ranking) == 30);

    // A newer ACK replaces the old one, and gets a new rank, but keeps its age
    hold_test_ack(q, 3, 5000, 40, 4);
    CHECK(sch.q.qlen == 3 && q->held_acks_count == 3 && p[0].gone == 1 && best_ack(q)->id == 5000);
    CHECK(oldest_ack(q)->id == 5000 && oldest_ack(q)->held_since == 1);

    // Take one from the middle, then the first, then the last
    CHECK(take_from_held_acks(q, get_held_ack_slot(5001), &sch) == &p[1].skb && oldest_ack(q)->id == 5000);
    CHECK(take_from_held_acks(q, best_ack(q), &sch) == &p[3].skb && oldest_ack(q)->id == 5002 &&
          best_ack(q)->id == 5002);
    CHECK(take_from_held_acks(q, oldest_ack(q), &sch) == &p[2].skb && !oldest_ack(q) && !best_ack(q) && !sch.q.qlen);
    CHECK(!q->held_acks_count && !q->ranking.used_levels); // nothing is left in the ranking
    CHECK(!take_from_held_acks(q, get_held_ack_slot(5001), &sch)); // it is empty

    // Take the newest one while another waits, and add one after it
    hold_test_ack(q, 0, 6000, 10, 1);
    hold_test_ack(q, 1, 6001, 30, 2);
    take_from_held_acks(q, get_held_ack_slot(6001), &sch);
    hold_test_ack(q, 2, 6002, 20, 3);
    take_from_held_acks(q, get_held_ack_slot(6000), &sch);
    CHECK(oldest_ack(q)->id == 6002 && take_from_held_acks(q, oldest_ack(q), &sch) == &p[2].skb && !oldest_ack(q));
}

// The ACKs of one connection come through two queues: there is only one slot, so only the newest one waits. Both queues
// can send it.
static void test_two_queues(struct qdisc_state *q)
{
    struct qdisc_state *second = get_qdisc_state(&other);
    struct held_ack *held = get_held_ack_slot(7000);

    for (int i = 0; i < 4; i++)
        p[i].gone = 0;
    hold_test_ack(q, 0, 7000, 10, 1);
    add_to_held_acks(second, held, 7, 7000, 20, &p[1].skb, 2, &other, NULL); // exchanges the packet
    CHECK(p[0].gone == 1 && !p[1].gone && q->held_acks_count == 1 && !second->held_acks_count && !other.q.qlen);
    CHECK(held->held_since == 1 && get_best_level_in_queue(&second->ranking) == 20);
    CHECK(get_held_ack_slot(get_best_slot_in_queue(&second->ranking)) == held && best_ack(q) == held);

    // The second queue is faster. The slot stays in the list of the first one, which finds it empty.
    CHECK(take_from_held_acks(second, held, &other) == &p[1].skb && !second->ranking.used_levels);
    CHECK(q->held_acks_count == 1 && best_ack(q) == held);
    add_to_held_acks(second, held, 7, 7000, 20, &p[2].skb, 4, &other, NULL); // and it can be used again
    CHECK(held->held_since == 1); // only the first queue may change this, because its list is sorted by it

    // The first queue is faster, and the second one finds an empty slot
    CHECK(take_from_held_acks(q, held, &sch) == &p[2].skb && !q->held_acks_count && !q->ranking.used_levels);
    CHECK(second->ranking.used_levels && !take_from_held_acks(second, held, &other) && !second->ranking.used_levels);

    // Another ACK comes through the first queue, after the second one has emptied the slot: it starts to wait anew, so
    // it goes to the end of the list
    for (int i = 0; i < 4; i++)
        p[i].gone = 0;
    hold_test_ack(q, 0, 7000, 10, 5);
    hold_test_ack(q, 1, 7001, 10, 6);
    add_to_queue_ranking(&second->ranking, held->slot, 10);
    CHECK(take_from_held_acks(second, held, &other) == &p[0].skb && oldest_ack(q) == held);
    hold_test_ack(q, 2, 7000, 10, 7);
    CHECK(held->held_since == 7 && oldest_ack(q)->id == 7001 && q->held_acks_count == 2 && sch.q.qlen == 2);
    CHECK(take_from_held_acks(q, oldest_ack(q), &sch) == &p[1].skb && take_from_held_acks(q, held, &sch) == &p[2].skb);
}

// Many CPUs at the same time. Each thread sends ACKs of random connections through its own queue, and takes held ones
// out of it. As in the kernel, a connection sends one ACK at a time, and each queue has a lock.
#define THREADS 8
#define CONNECTIONS 6
#define ACKS 40000 // of each thread

struct test_ack {
    struct fake_packet packet; // must be first
    int connection, number;
    bool sent;
};

static pthread_mutex_t connection_lock[CONNECTIONS], queue_lock[THREADS];
static struct Qdisc thread_sch[THREADS];
static struct test_ack *newest[CONNECTIONS];
static struct test_ack *all_acks[THREADS];
static pthread_barrier_t pause_all;
static long exchanged; // how often a queue has put an ACK into the list of another

static void send_held_ack(int thread)
{
    struct qdisc_state *q = get_qdisc_state(&thread_sch[thread]);
    struct test_ack *ack;

    pthread_mutex_lock(&queue_lock[thread]);
    if (q->ranking.used_levels) {
        ack = (struct test_ack *)take_from_held_acks(q, get_held_ack_slot(get_best_slot_in_queue(&q->ranking)),
                                                     &thread_sch[thread]);
        if (ack) {
            CHECK(!ack->sent && !ack->packet.gone);
            ack->sent = true;
        }
    }
    pthread_mutex_unlock(&queue_lock[thread]);
}

static void *send_acks(void *arg)
{
    int thread = (long)arg;
    struct qdisc_state *q = get_qdisc_state(&thread_sch[thread]);
    unsigned int seed = thread;

    for (int i = 0; i < ACKS; i++) {
        struct test_ack *ack = &all_acks[thread][i];
        int c = rand_r(&seed) % CONNECTIONS;
        struct held_ack *held = get_held_ack_slot(8000 + c);

        pthread_mutex_lock(&connection_lock[c]);
        ack->connection = c;
        ack->number = newest[c] ? newest[c]->number + 1 : 1;
        newest[c] = ack;
        pthread_mutex_lock(&queue_lock[thread]);
        if (held->listed_by && held->listed_by != q->queue_index + 1)
            __sync_fetch_and_add(&exchanged, 1);
        add_to_held_acks(q, held, 7, 8000 + c, rand_r(&seed) % PRIORITY_LEVELS, &ack->packet.skb, i,
                         &thread_sch[thread], NULL);
        pthread_mutex_unlock(&queue_lock[thread]);
        pthread_mutex_unlock(&connection_lock[c]);
        if (rand_r(&seed) % 2)
            send_held_ack(thread);

        // Stop all threads often: an ACK may only wait in a slot that is in the list of a queue. Otherwise nobody sends
        // it.
        if (i % 2 == 0)
            continue;
        pthread_barrier_wait(&pause_all);
        if (thread == 0)
            for (int k = 0; k < CONNECTIONS; k++)
                CHECK(!get_held_ack_slot(8000 + k)->skb || get_held_ack_slot(8000 + k)->listed_by);
        pthread_barrier_wait(&pause_all);
    }
    return NULL;
}

static void test_many_cpus(void)
{
    pthread_t threads[THREADS];

    for (int i = 0; i < CONNECTIONS; i++)
        pthread_mutex_init(&connection_lock[i], NULL);
    for (long i = 0; i < THREADS; i++) {
        pthread_mutex_init(&queue_lock[i], NULL);
        thread_sch[i].handle = (FIRST_HANDLE + 10 + i) << 16;
        get_qdisc_state(&thread_sch[i])->queue_index = 10 + i;
        all_acks[i] = calloc(ACKS, sizeof(struct test_ack));
    }
    pthread_barrier_init(&pause_all, NULL, THREADS);
    fake_pauses = true;
    for (long i = 0; i < THREADS; i++)
        pthread_create(&threads[i], NULL, send_acks, (void *)i);
    for (int i = 0; i < THREADS; i++)
        pthread_join(threads[i], NULL);
    fake_pauses = false;
    for (int i = 0; i < THREADS; i++) { // what still waits
        while (get_qdisc_state(&thread_sch[i])->ranking.used_levels)
            send_held_ack(i);
        CHECK(!thread_sch[i].q.qlen && !get_qdisc_state(&thread_sch[i])->held_acks_count);
    }
    for (int i = 0; i < CONNECTIONS; i++) // the newest ACK of a connection is never lost
        CHECK(newest[i]->sent && !get_held_ack_slot(8000 + i)->skb && !get_held_ack_slot(8000 + i)->listed_by);
    for (int i = 0; i < THREADS; i++) // every ACK was sent or dropped exactly once
        for (int k = 0; k < ACKS; k++)
            CHECK(all_acks[i][k].sent + all_acks[i][k].packet.gone == 1);
    CHECK(exchanged > 1000); // the test has tested something
}

int main(void)
{
    struct qdisc_state *q = get_qdisc_state(&sch);

    CHECK(get_queue_index(&sch) == 3 && get_queue_index(&other) == 4);
    CHECK(q && get_qdisc_state(&other) && get_qdisc_state(&other) != q);
    q->queue_index = 3;
    get_qdisc_state(&other)->queue_index = 4;
    test_packets(q);
    test_acks(q);
    test_two_queues(q);
    test_many_cpus();
}
