// The RPC server of the test: receives messages in rounds
#pragma once

#include <signal.h>
#include <stdbool.h>
#include "counters.h"

#ifdef __cplusplus
extern "C" {
#endif

// Set by receiver.c to interrupt the functions below
extern volatile sig_atomic_t stop;

// Start to listen. Every round has `count` messages.
bool server_start(int port, int count);

// Wait until all senders of the next round are ready. Returns false if it was interrupted.
bool server_wait(void);

// Let them send, and wait until all messages have arrived. Stores the completion times in microseconds, in order.
// Returns how many bytes of messages have arrived, or 0 if it was interrupted, or if nothing arrives for 5 seconds.
// `keep`: the connections stay open for the next round.
long server_run(double *times, bool keep);

// After server_run: answer the senders, and wait for their reports. `average`: what a sending node has measured, on
// average. Returns false if a report is missing.
bool server_finish_round(struct measurements *average);

// The smallest RTT of all connections so far, in microseconds, as TCP measures it when a connection opens.
// It includes queueing, so only the smallest one is that of the network itself.
double server_min_rtt(void);

#ifdef __cplusplus
}
#endif
