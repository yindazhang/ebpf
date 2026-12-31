// Tests policy.bpf.h: when may an ACK go?
#include "fake.h"
#include "../../ebpf/policy.bpf.h"

int main(void)
{
    burst_ns = 32000; // t

    // Green: no planned work, so every ACK may go
    CHECK(time_to_wait(5000, 0, true) == 0);
    CHECK(time_to_wait(5000, 0, false) == 0);
    // Yellow: up to t, only the best
    CHECK(time_to_wait(5000, 20000, true) == 0);
    CHECK(time_to_wait(5000, 20000, false) == 20000); // until no work is planned
    CHECK(time_to_wait(5000, 32000, true) == 0);
    // Red: more than t, none
    CHECK(time_to_wait(5000, 50000, true) == 18000); // until t is left
    CHECK(time_to_wait(5000, 50000, false) == 50000);
    // It is not worth waiting for up to t / 16
    CHECK(time_to_wait(5000, 34000, true) == 0 && time_to_wait(5000, 34001, true) == 2001);
    CHECK(time_to_wait(5000, 2000, false) == 0 && time_to_wait(5000, 2001, false) == 2001);
    // An ACK that triggers nothing never waits
    CHECK(time_to_wait(0, 1000000, false) == 0);

    // Longer on slower links, but at most 50 ms
    rate_gbps = 100;
    CHECK(max_hold() == 10000000);
    rate_gbps = 50;
    CHECK(max_hold() == 20000000);
    rate_gbps = 10;
    CHECK(max_hold() == 50000000);
}
