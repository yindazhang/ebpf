// Tests schedule.bpf.h: priorities, planned work, and how long an ACK has to wait
#include "fake.h"
#include "../../ebpf/schedule.bpf.h"

// The level of a message with this many units left
static __u32 level_of_units(__u32 units)
{
    __u32 level = calculate_priority_level(units * ranking_unit_bytes);

    // All numbers of bytes that need this many units have the same level
    CHECK(units == 0 || calculate_priority_level((units - 1) * ranking_unit_bytes + 1) == level);
    return level;
}

static void test_levels(void)
{
    for (__u32 units = 0; units < 8; units++) // each number has its own level
        CHECK(level_of_units(units) == PRIORITY_LEVELS - 1 - units);
    CHECK(level_of_units(8) == PRIORITY_LEVELS - 9 && level_of_units(9) == PRIORITY_LEVELS - 9);
    CHECK(level_of_units(10) == PRIORITY_LEVELS - 10);
    for (__u32 units = 1; units < 300000; units++) { // less left: never a lower level
        __u32 level = level_of_units(units), next = level_of_units(units + 1);

        CHECK(level < PRIORITY_LEVELS && (next == level || next == level - 1));
        if (units >= 4 && units < 57344) // half as much: 4 levels higher
            CHECK(level == level_of_units(2 * units) + 4);
    }
    CHECK(level_of_units(114687) == 1 && level_of_units(114688) == 0);
    CHECK(calculate_priority_level(2147483651u) == 0); // the largest message
}

// Small differences do not count
static void test_unit(void)
{
    ranking_unit_bytes = 65536;
    CHECK(calculate_priority_level(10) == calculate_priority_level(65536));
    CHECK(calculate_priority_level(65536) == calculate_priority_level(65537) + 1);
    ranking_unit_bytes = 5792;
    CHECK(calculate_priority_level(10) == calculate_priority_level(5792));
    CHECK(calculate_priority_level(5792) == calculate_priority_level(5793) + 1);
}

static void test_planned_work(void)
{
    CHECK(get_time_until_link_free(1000) == 0);
    reserve_link_time(5000, 1000); // 5000 bytes take 4 us
    CHECK(get_time_until_link_free(1000) == 4000 && get_time_until_link_free(3000) == 2000);
    reserve_link_time(5000, 3000);
    CHECK(get_time_until_link_free(3000) == 6000);
    CHECK(get_time_until_link_free(9000) == 0 && get_time_until_link_free(20000) == 0);
    reserve_link_time(5000, 20000); // the link was idle: that time is lost, not saved
    CHECK(get_time_until_link_free(20000) == 4000);
}

// How long does an ACK have to wait that triggers 5000 bytes, if this much work is planned (ns)?
static __u64 ack_wait_with(__u64 planned, __u32 level)
{
    link_free_time = 1000 + planned;
    return calculate_ack_wait_time(5000, level, 1000);
}

static void test_waiting(void)
{
    __u32 best = NOT_RANKED;

    set_global_ranking(&best, 10); // the best message is at level 10

    // Green: no planned work, so every ACK may go
    CHECK(ack_wait_with(0, 10) == SEND_NOW && ack_wait_with(0, 9) == SEND_NOW);
    // Yellow: up to t, only the best
    CHECK(ack_wait_with(20000, 10) == SEND_NOW && ack_wait_with(20000, 11) == SEND_NOW);
    CHECK(ack_wait_with(20000, 9) == 20000 && ack_wait_with(20000, 1) == 20000); // until no work is planned
    CHECK(ack_wait_with(32000, 10) == SEND_NOW);
    // Red: more than t, none
    CHECK(ack_wait_with(50000, 10) == 18000); // until t is left
    CHECK(ack_wait_with(50000, 9) == 50000);
    // It is not worth waiting for up to t / 16
    CHECK(ack_wait_with(34000, 10) == SEND_NOW && ack_wait_with(34001, 10) == 2001);
    CHECK(ack_wait_with(2000, 9) == SEND_NOW && ack_wait_with(2001, 9) == 2001);
    // An ACK that triggers nothing never waits
    link_free_time = 1000000;
    CHECK(calculate_ack_wait_time(0, 1, 1000) == SEND_NOW);

    set_global_ranking(&best, PRIORITY_LEVELS - 1); // also the highest level counts
    CHECK(ack_wait_with(20000, PRIORITY_LEVELS - 2) == 20000 && ack_wait_with(20000, PRIORITY_LEVELS - 1) == SEND_NOW);
    set_global_ranking(&best, 0); // and the lowest one
    CHECK(global_ranking[0] == 1 && ack_wait_with(20000, 0) == SEND_NOW);
    set_global_ranking(&best, NOT_RANKED); // nobody needs the link
    CHECK(ack_wait_with(20000, 0) == SEND_NOW && !global_ranking[0]);
}

int main(void)
{
    rate_gbps = 10;
    burst_ns = 32000; // t
    ranking_unit_bytes = 5792;
    test_levels();
    test_unit();
    test_planned_work();
    test_waiting();
}
