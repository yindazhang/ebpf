// Tests messages.bpf.h: the table of messages
#include <pthread.h>
#include "fake.h"

// A tiny table, so that connections collide all the time
#undef MAX_MSGS
#define MAX_MSGS 8
#include "../../ebpf/messages.bpf.h"

// A connection as in real life: 10.10.1.x, and a port
static __u64 connection(int host, int port)
{
    return (__u64)__builtin_bswap32(0x0a0a0100 + host) << 32 | __builtin_bswap16(port);
}

static struct msg *add(__u64 conn, __u32 start, __u64 now, __u32 *id)
{
    struct msg *m = add_message(conn, start, 77, now);

    if (m)
        *id = m->id;
    return m;
}

static void test_add_find_remove(void)
{
    __u64 conn = connection(2, 40000);
    __u32 id = 0, found = 0;
    struct msg *m = add(conn, 1000, 1, &id);

    CHECK(m && m->start == 1000 && m->size == 77 && !m->received);
    CHECK(msg_of(id) == m && live_message(id) == m && find_message(conn, &found) == m && found == id);
    CHECK(!find_message(connection(3, 40000), &found) && !find_message(connection(2, 40002), &found));
    CHECK(remove_message(m, id) && !find_message(conn, &found));
    CHECK(!remove_message(m, id) && !live_message(id)); // only once

    __u32 next = 0;

    CHECK(add(conn, 0, 1, &next) == m && next > id); // same place, new number
    CHECK(!remove_message(m, id) && find_message(conn, &found) == m);          // the old number does no harm
    CHECK(remove_message(m, next));
}

// Add messages until every place is taken. Returns how many connections were tried.
static int fill_table(__u64 now)
{
    int used = 0, port = 0;
    __u32 id;

    for (; used < MAX_MSGS; port++) {
        CHECK(port < 10000);
        used += add(connection(2, port), port, now, &id) != NULL;
    }
    return port;
}

static void empty_table(void)
{
    for (int i = 0; i < MAX_MSGS; i++)
        CHECK(!msg_of(i)->conn || remove_message(msg_of(i), msg_of(i)->id));
}

static void test_collisions(void)
{
    __u64 late = connection(3, 40000);
    int tried = fill_table(1), found = 0;
    __u32 id = 0;

    // Everyone who has a place finds the right message, in spite of the collisions
    for (int port = 0; port < tried; port++) {
        struct msg *m = find_message(connection(2, port), &id);

        CHECK(!m || (m->start == port && m->id == id));
        found += m != NULL;
    }
    CHECK(found == MAX_MSGS);

    // No place is free. If one becomes free, a connection gets it only if it is one of its places
    CHECK(!add(late, 0, 1, &id) && !find_message(late, &id));
    for (int place = 0; place < MAX_MSGS; place++) {
        bool possible = false;
        struct msg *m;

        for (int i = 0; i < HASHES; i++)
            possible |= place_of(late, i) == place;
        CHECK(remove_message(msg_of(place), msg_of(place)->id));
        m = add(late, 0, 1, &id);
        CHECK(possible ? m == msg_of(place) && remove_message(m, id) : !m);
        msg_of(place)->conn = 2; // taken again, by nobody that we look for
    }
    empty_table();
}

static void test_outdated(void)
{
    __u64 late = connection(3, 40000);
    __u32 id = 0;
    struct msg *m;

    fill_table(1);
    CHECK(!add(late, 0, STALE_NS, &id)); // 1 ns too early
    m = add(late, 0, STALE_NS + 1, &id);
    CHECK(m && m->conn == late && find_message(late, &id) == m);
    empty_table();
}

// Many threads add and remove at the same time. Nobody may get or lose the place of another connection. There
// are more threads than places. `now` jumps, so that messages also become outdated.
static long added, taken_over;

static void *worker(void *arg)
{
    unsigned int seed = (long)arg;
    __u64 conn = connection(2, (long)arg);

    for (int i = 0; i < 2000000; i++) {
        __u64 now = i % 8 ? 1 : 1 + STALE_NS;
        __u32 id = 0, found = 0;
        struct msg *m = add(conn, 7, now, &id);

        if (!m)
            continue;
        __sync_fetch_and_add(&added, 1);
        for (int j = rand_r(&seed) % 8; j > 0; j--)
            if (*(volatile __u32 *)&m->id == id) { // our number, so it must not belong to another connection
                __u64 owner = *(volatile __u64 *)&m->conn; // 1: another CPU is just taking it over

                CHECK(owner == conn || owner == 1 || *(volatile __u32 *)&m->id != id);
            }
        if (!remove_message(m, id))
            __sync_fetch_and_add(&taken_over, 1);
        CHECK(!find_message(conn, &found) || *(volatile __u32 *)&m->id != id);
    }
    return NULL;
}

static void test_many_cpus(void)
{
    pthread_t threads[16];

    for (long i = 0; i < 16; i++)
        pthread_create(&threads[i], NULL, worker, (void *)i);
    for (int i = 0; i < 16; i++)
        pthread_join(threads[i], NULL);
    CHECK(added > 0 && taken_over > 0); // the test has tested something
    for (int i = 0; i < MAX_MSGS; i++)
        CHECK(!msg_of(i)->conn); // everything is free again
}

int main(void)
{
    test_add_find_remove();
    test_collisions();
    test_outdated();
    test_many_cpus();
}
