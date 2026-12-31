// The messages that we schedule: a hash table, from the connection to the message that it sends.
//
//   find_message    the message of a connection
//   live_message    the message with this number, if it is not gone yet
//   add_message     give a new message a place
//   remove_message  free its place
//
// Every connection has HASHES possible places in the table. A new message takes the first one that is free, or
// whose message is outdated: no data for STALE_NS. If all are taken, it gets none. So new messages never push
// out active ones.
//
// Every message has a number (id). number % MAX_MSGS is its place. The number of a place grows by MAX_MSGS with
// every change. So whoever still has an old number can see that the message is gone.
//
// All CPUs use the table at the same time. `conn` protects a place: only the CPU that has set it to 1 may add or
// remove a message there. Nobody waits for it: a place that another CPU is changing counts as taken.
//   __sync_val_compare_and_swap(&x, old, new) sets x to new, but only if it is still old. Returns what x was.
#pragma once

#include "kernel.bpf.h"

// A message. granted - received is what is still on its way to us.
struct msg {
    __u64 conn;     // its connection. 0 if the place is free, 1 while a CPU changes it
    __u32 id;       // number of the message
    __u32 start;    // sequence number of its first byte
    __u32 size;     // bytes
    __u32 received; // message bytes that have arrived
    __u32 granted;  // message bytes that released ACKs allow the sender to send
    __u32 released; // message bytes that released ACKs acknowledge
    __u32 counted;  // its level in `active` (link.bpf.h), 0 if it does not compete
    __u64 last;     // when data last arrived
    __u64 due;      // when all bytes that it was granted should have arrived
} __attribute__((aligned(64)));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_MSGS);
    __type(key, __u32);
    __type(value, struct msg);
} msgs SEC(".maps");

// The place of a message
static __always_inline struct msg *msg_of(__u32 id)
{
    __u32 key = id % MAX_MSGS;

    return bpf_map_lookup_elem(&msgs, &key);
}

// The message with this number, or NULL if it is gone
static __always_inline struct msg *live_message(__u32 id)
{
    struct msg *m = msg_of(id);

    return m && *(volatile __u32 *)&m->id == id ? m : NULL;
}

// The possible places of a connection, from 0 to HASHES - 1: a hash with a different seed for each (SplitMix64)
static __always_inline __u32 place_of(__u64 conn, int seed)
{
    __u64 hash = conn + (seed + 1) * 0x9E3779B97F4A7C15ULL;

    hash = (hash ^ hash >> 30) * 0xBF58476D1CE4E5B9ULL;
    hash = (hash ^ hash >> 27) * 0x94D049BB133111EBULL;
    return (hash ^ hash >> 31) % MAX_MSGS;
}

// Find the message of a connection. Sets `id` to its number. Returns NULL if it has no place.
static __always_inline struct msg *find_message(__u64 conn, __u32 *id)
{
    for (int i = 0; i < HASHES; i++) {
        struct msg *m = msg_of(place_of(conn, i));

        if (!m)
            continue;
        *id = *(volatile __u32 *)&m->id; // read it first: if the place is freed meanwhile, the number is outdated
        if (*(volatile __u64 *)&m->conn == conn)
            return m;
    }
    return NULL;
}

// Free the place of a message. Returns false if the message is already gone.
static __always_inline bool remove_message(struct msg *m, __u32 id)
{
    __u64 conn = *(volatile __u64 *)&m->conn;

    if (conn <= 1 || *(volatile __u32 *)&m->id != id || __sync_val_compare_and_swap(&m->conn, conn, 1) != conn)
        return false;
    m->id += MAX_MSGS;
    barrier(); // `conn` must be last: then the place is free
    m->conn = 0;
    return true;
}

// Give a new message a place. `start` is the sequence number of its first byte. Returns NULL if all its places are
// taken.
static __always_inline struct msg *add_message(__u64 conn, __u32 start, __u32 size, __u64 now)
{
    for (int i = 0; i < HASHES; i++) {
        __u32 place = place_of(conn, i);
        struct msg *m = msg_of(place);
        __u64 before;

        if (!m)
            continue;
        before = *(volatile __u64 *)&m->conn;
        // Another CPU may have set `last` after we read the time, so it can be above `now`
        if (before == 1 || (before && (__s64)(now - m->last) < (__s64)STALE_NS))
            continue; // taken, and not outdated
        if (__sync_val_compare_and_swap(&m->conn, before, 1) != before)
            continue; // another CPU was faster

        m->id = (m->id ?: place) + MAX_MSGS;
        m->start = start;
        m->size = size;
        m->received = m->granted = m->released = 0;
        m->last = now;
        barrier(); // `conn` must be last: then other CPUs can find the message
        m->conn = conn;
        return m;
    }
    return NULL;
}
