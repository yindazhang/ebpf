// The settings: fixed sizes and times, and what programs set through ack_sched.h.
#pragma once

#include <linux/types.h>

#define MAX_QUEUES 128          // hardware queues of the network card, as in ack_sched.h
#define FIRST_HANDLE 0x100      // queue i has the qdisc handle FIRST_HANDLE + i, as in ack_sched.h
#define QUEUE_SIZE 1024         // packets that may go now, for each queue
#define MAX_MSGS 4096           // places in the table of messages
#define HASHES 2                // possible places of each connection in this table. More: fewer messages find none
#define LEVELS 64               // steps of progress that priorities distinguish, see level_of
#define MAX_HOLD_NS 10000000ULL // never hold an ACK longer than 10 ms at 100 Gb/s, see max_hold
#define STALE_NS 100000000ULL   // without new data for 100 ms, a message may lose its place to another one
#define LATE_RTTS 5             // give up on data that is late by more than this many minimum RTTs, see ack_sched.bpf.c

// Set by sched_load in ack_sched.h, before loading
const volatile __u32 port;           // our TCP port: only ACKs sent from it are scheduled
const volatile __u32 rate_gbps;      // bandwidth that ACKs may fill
const volatile __u32 initial_window; // bytes a sender sends before our first ACK for a message: 10 packets

// t = alpha x minimum RTT, how far ahead ACKs may book the link. Set by sched_set_limits in ack_sched.h
__u64 burst_ns;

// The minimum RTT itself: the RTT without delayed ACKs. Also set by sched_set_limits.
__u32 min_rtt_ns;
