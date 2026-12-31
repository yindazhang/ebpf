// Tests link.bpf.h: planned work, and who competes
#include "fake.h"
#include "../../ebpf/link.bpf.h"

int main(void)
{
    __u32 a = 0, b = 0;

    rate_gbps = 10;
    CHECK(planned_work(1000) == 0);
    book(5000, 1000); // 5000 bytes take 4 us
    CHECK(planned_work(1000) == 4000 && planned_work(3000) == 2000);
    book(5000, 3000);
    CHECK(planned_work(3000) == 6000);
    CHECK(planned_work(9000) == 0 && planned_work(20000) == 0);
    book(5000, 20000); // the link was idle: that time is lost, not saved
    CHECK(planned_work(20000) == 4000);

    CHECK(is_best(1)); // nobody competes
    compete(&a, 3);
    CHECK(is_best(3) && is_best(4) && !is_best(2));
    compete(&b, 6);
    CHECK(!is_best(3) && is_best(6));
    compete(&a, 8); // a moves up
    CHECK(!is_best(6) && is_best(8) && !active[2]);
    compete(&a, 8); // again: must not count twice
    CHECK(active[7] == 1);
    compete(&a, 0); // a leaves
    compete(&a, 0);
    CHECK(is_best(6));
    compete(&b, 0);
    for (int i = 0; i < LEVELS; i++)
        CHECK(!active[i]);
}
