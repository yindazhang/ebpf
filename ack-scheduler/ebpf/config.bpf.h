// The settings: fixed sizes and times, and what programs set through ack_sched.h.
#pragma once

#include <linux/types.h>

#define MAX_QUEUES 128              // hardware queues of the network card, as in ack_sched.h
#define FIRST_HANDLE 0x100          // queue i has the qdisc handle FIRST_HANDLE + i, as in ack_sched.h
#define MQ_QUEUE_SIZE 1024          // packets that wait for the network card in each queue, see queue.bpf.h
#define MAX_CONNECTIONS 4096        // open connections at once. More are an error, see connections_over_limit
#define PRIORITY_LEVELS 64          // levels of both rankings, see calculate_priority_level
#define MAX_HOLD_NS_AT_100G 10000000ULL   // never hold an ACK longer than 10 ms at 100 Gb/s, see choose_next_held_ack
#define MAX_HOLD_NS_ANY_SPEED 50000000ULL // and never longer than 50 ms on slower links
#define LATE_RTTS 5                 // stop expecting data that is late by more than this many minimum RTTs

// Set by sched_load in ack_sched.h, before loading
const volatile __u32 port;      // our TCP port: only ACKs sent from it are scheduled
const volatile __u32 rate_gbps; // bandwidth that ACKs may fill
const volatile __u32 ranking_unit_bytes; // both rankings count what is left in this unit, see calculate_priority_level

// t = alpha x minimum RTT, how far ahead ACKs may reserve the link. Set by sched_set_limits in ack_sched.h
__u64 burst_ns;

// The minimum RTT itself: the RTT without delayed ACKs. Also set by sched_set_limits.
__u32 min_rtt_ns;
