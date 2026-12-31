// Tests ranking.bpf.h: compares it with a simple array, which is slow but obviously correct
#include "fake.h"
#include "../../ebpf/ranking.bpf.h"

static struct ranking ranking;
static int level_at[MAX_MSGS]; // level of each number, -1 if it is not in the ranking

static int highest(void)
{
    int best = -1;

    for (int i = 0; i < MAX_MSGS; i++)
        if (level_at[i] > best)
            best = level_at[i];
    return best;
}

int main(void)
{
    memset(level_at, -1, sizeof(level_at));
    srand(1);
    for (int step = 0; step < 100000; step++) {
        // Few numbers at first, then all, and in the end only the first and last ones
        int id = step < 30000 ? rand() % 10 : step < 70000 ? rand() % MAX_MSGS : rand() % 2 * (MAX_MSGS - 1);

        if (level_at[id] >= 0) {
            rank_remove(&ranking, id, level_at[id]);
            level_at[id] = -1;
        }
        if (rand() % 2) {
            level_at[id] = rand() % LEVELS;
            // Numbers of messages are larger than MAX_MSGS. Only the place counts.
            rank_add(&ranking, id + MAX_MSGS * (rand() % 5), level_at[id]);
        }

        int best = highest();

        CHECK(!ranking.levels == (best < 0));
        if (best >= 0)
            CHECK(best_level(&ranking) == best && level_at[rank_best(&ranking)] == best);
    }
}
