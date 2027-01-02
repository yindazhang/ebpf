// Tests ranking.bpf.h: the ranking of a queue, and the global one
#include "fake.h"
#include "../../ebpf/ranking.bpf.h"

static struct queue_ranking ranking;
static int level_at[MAX_CONNECTIONS]; // level of each number, -1 if it is not in the ranking

static int highest(void)
{
    int best = -1;

    for (int i = 0; i < MAX_CONNECTIONS; i++)
        if (level_at[i] > best)
            best = level_at[i];
    return best;
}

// Compare it with a simple array, which is slow but obviously correct
static void test_queue_ranking(void)
{
    memset(level_at, -1, sizeof(level_at));
    srand(1);
    for (int step = 0; step < 100000; step++) {
        // Few numbers at first, then all, and in the end only the first and last ones
        int id = step < 30000   ? rand() % 10
                 : step < 70000 ? rand() % MAX_CONNECTIONS
                                : rand() % 2 * (MAX_CONNECTIONS - 1);

        if (level_at[id] >= 0) {
            remove_from_queue_ranking(&ranking, id, level_at[id]);
            level_at[id] = -1;
        }
        if (rand() % 2) {
            level_at[id] = rand() % PRIORITY_LEVELS;
            // Numbers of messages are larger than MAX_CONNECTIONS. Only the slot counts.
            add_to_queue_ranking(&ranking, id + MAX_CONNECTIONS * (rand() % 5), level_at[id]);
        }

        int best = highest();

        CHECK(!ranking.used_levels == (best < 0));
        if (best >= 0)
            CHECK(get_best_level_in_queue(&ranking) == best && level_at[get_best_slot_in_queue(&ranking)] == best);
    }
}

static void test_global_ranking(void)
{
    __u32 a = NOT_RANKED, b = NOT_RANKED;

    set_global_ranking(&a, 3);
    set_global_ranking(&b, 6);
    CHECK(global_ranking[3] == 1 && global_ranking[6] == 1);
    set_global_ranking(&a, 6); // a moves up
    CHECK(!global_ranking[3] && global_ranking[6] == 2);
    set_global_ranking(&a, 6); // again: must not count twice
    CHECK(global_ranking[6] == 2);
    set_global_ranking(&a, NOT_RANKED); // a leaves
    set_global_ranking(&a, NOT_RANKED);
    CHECK(global_ranking[6] == 1);
    set_global_ranking(&b, NOT_RANKED);
    for (int i = 0; i < PRIORITY_LEVELS; i++)
        CHECK(!global_ranking[i]);
}

int main(void)
{
    test_queue_ranking();
    test_global_ranking();
}
