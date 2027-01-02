// Lets the eBPF files run as normal programs: replaces what the kernel gives them. Include it before the file to test.
#pragma once

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/types.h>
#define const // so that tests can change the settings
#include "../../ebpf/config.bpf.h"
#undef const
#include "../../ebpf/kernel.bpf.h"

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            printf("FAILED: %s, line %d: %s\n", __FILE__, __LINE__, #condition); \
            exit(1); \
        } \
    } while (0)

// Maps: arrays, which are created when they are used for the first time
static void *fake_lookup(void *map, __u32 key, int entries, int size)
{
    static struct {
        void *map;
        char *data;
    } maps[8];
    int i = 0;

    while (maps[i].map && maps[i].map != map)
        i++;
    if (!maps[i].map) {
        maps[i].data = aligned_alloc(64, ((size_t)entries * size + 63) / 64 * 64);
        memset(maps[i].data, 0, (size_t)entries * size);
        maps[i].map = map;
    }
    return key < entries ? maps[i].data + (size_t)key * size : NULL;
}

// Hash maps: a list, which is slow but simple
static pthread_mutex_t fake_lock = PTHREAD_MUTEX_INITIALIZER;
static struct fake_entry {
    void *map;
    __u64 key;
    char value[128] __attribute__((aligned(64)));
} fake_entries[4096];

static struct fake_entry *fake_find(void *map, __u64 key)
{
    for (int i = 0; i < 4096; i++)
        if (fake_entries[i].map == map && fake_entries[i].key == key)
            return &fake_entries[i];
    return NULL;
}

static void *fake_hash_lookup(void *map, __u64 key)
{
    struct fake_entry *e = fake_find(map, key);

    return e ? e->value : NULL;
}

// Fails if the key exists, or if there are already `limit` entries
static int fake_insert(void *map, __u64 key, const void *value, int size, int limit)
{
    struct fake_entry *free = NULL;
    int used = 0;

    pthread_mutex_lock(&fake_lock);
    for (int i = 0; i < 4096; i++) {
        used += fake_entries[i].map == map;
        if (!fake_entries[i].map && !free)
            free = &fake_entries[i];
    }
    if (free && used < limit && !fake_find(map, key)) {
        memcpy(free->value, value, size);
        free->key = key;
        __atomic_store_n(&free->map, map, __ATOMIC_SEQ_CST);
    } else {
        free = NULL;
    }
    pthread_mutex_unlock(&fake_lock);
    return free ? 0 : -1;
}

static int fake_delete(void *map, __u64 key)
{
    struct fake_entry *e;

    pthread_mutex_lock(&fake_lock);
    e = fake_find(map, key);
    if (e)
        e->map = NULL;
    pthread_mutex_unlock(&fake_lock);
    return e ? 0 : -1;
}

// The queue of free numbers
static __u32 fake_numbers[4096];
static int fake_first, fake_count;

static int fake_push(__u32 number)
{
    pthread_mutex_lock(&fake_lock);
    CHECK(fake_count < 4096);
    fake_numbers[(fake_first + fake_count++) % 4096] = number;
    pthread_mutex_unlock(&fake_lock);
    return 0;
}

static int fake_pop(__u32 *number)
{
    int err = -1;

    pthread_mutex_lock(&fake_lock);
    if (fake_count) {
        *number = fake_numbers[fake_first++ % 4096];
        fake_first %= 4096;
        fake_count--;
        err = 0;
    }
    pthread_mutex_unlock(&fake_lock);
    return err;
}

#define ENTRIES(m) (sizeof(*(m)->max_entries) / sizeof(int))
#define IS_HASH(m) (sizeof(*(m)->type) / sizeof(int) == BPF_MAP_TYPE_HASH)
#define bpf_map_lookup_elem(m, key) \
    ((__typeof__((m)->value))(IS_HASH(m) ? fake_hash_lookup(m, *(key)) : \
                                           fake_lookup(m, *(key), ENTRIES(m), sizeof(*(m)->value))))
#define bpf_map_update_elem(m, key, new, flags) fake_insert(m, *(key), new, sizeof(*(new)), ENTRIES(m))
#define bpf_map_delete_elem(m, key) fake_delete(m, *(key))
#define bpf_map_push_elem(m, value, flags) fake_push(*(value))
#define bpf_map_pop_elem(m, value) fake_pop(value)

// Exchanges a packet. With fake_pauses, it waits a random time before and after, so that other threads can come in
// between.
static bool fake_pauses;

static void fake_pause(void)
{
    static __thread unsigned int seed;

    if (fake_pauses && rand_r(&seed) % 4 == 0)
        for (volatile int i = rand_r(&seed) % 2000; i > 0; i--)
            ;
}

static struct sk_buff *fake_exchange(struct sk_buff **place, struct sk_buff *skb)
{
    fake_pause();
    skb = __atomic_exchange_n(place, skb, __ATOMIC_SEQ_CST);
    fake_pause();
    return skb;
}
#define bpf_kptr_xchg(place, skb) fake_exchange((struct sk_buff **)(place), (struct sk_buff *)(skb))

#undef bpf_for
#define bpf_for(i, from, to) for (i = (from); i < (to); i++)

// Packets. The kernel requires that each one is sent or dropped exactly once.
struct fake_packet {
    union { // must be first. A qdisc gets skb, other programs get context
        struct sk_buff skb;
        struct __sk_buff context;
    };
    struct {
        struct ethhdr eth;
        struct iphdr ip;
        struct tcphdr tcp;
    } __attribute__((packed)) headers;
    int gone; // how often it was sent or dropped
};

static int dropped;

static void fake_drop(struct sk_buff *skb)
{
    ((struct fake_packet *)skb)->gone++;
    __sync_fetch_and_add(&dropped, 1);
}

#define bpf_kfree_skb(skb) fake_drop(skb)
#define bpf_qdisc_skb_drop(skb, to_free) fake_drop(skb)
#define bpf_dynptr_from_skb(skb, flags, ptr) (memcpy(ptr, &(struct __sk_buff *){skb}, sizeof(void *)), 0)
#define bpf_dynptr_slice(ptr, offset, buf, size) ((void *)(*(struct __sk_buff **)(ptr) + 1)) // also for fake_segment

// A packet that arrives, with room for some data
struct fake_segment {
    struct __sk_buff skb; // must be first
    __u8 bytes[sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + 3000];
};

static int fake_load(const struct __sk_buff *skb, __u32 offset, void *to, __u32 len)
{
    const struct fake_segment *s = (const struct fake_segment *)skb;

    if (offset + len > sizeof(s->bytes))
        return -1;
    memcpy(to, s->bytes + offset, len);
    return 0;
}

static int fake_store(struct __sk_buff *skb, __u32 offset, const void *from, __u32 len)
{
    memcpy(((struct fake_segment *)skb)->bytes + offset, from, len);
    return 0;
}

#define bpf_skb_load_bytes(skb, offset, to, len) fake_load(skb, offset, to, len)
#define bpf_skb_store_bytes(skb, offset, from, len, flags) fake_store(skb, offset, from, len)
#define bpf_l4_csum_replace(skb, offset, before, after, flags) 0 // checked on the real link

// The socket of a connection. Tests set it: open, opening (only a request), or neither
static struct tcp_sock *fake_tcp;
static struct tcp_request_sock *fake_request;

#define bpf_skc_lookup_tcp(skb, tuple, size, netns, flags) (fake_tcp || fake_request ? (struct bpf_sock *)1 : NULL)
#define bpf_skc_to_tcp_sock(sk) fake_tcp
#define bpf_skc_to_tcp_request_sock(sk) fake_request
#define bpf_sk_release(sk)
#undef BPF_CORE_READ_BITFIELD_PROBED
#define BPF_CORE_READ_BITFIELD_PROBED(s, field) (s)->field
#define bpf_sock_ops_cb_flags_set(sk, flags) ((sk)->bpf_sock_ops_cb_flags = (flags))

// Time
static __u64 fake_now, fake_timer;

#define bpf_ktime_get_ns() fake_now
#define bpf_qdisc_watchdog_schedule(sch, expire, delta) (fake_timer = (expire))

// Timers in maps: when it expires (0: not running), and what it calls. Tests have to call it
#define bpf_timer_init(timer, map, clock) ((timer)->__opaque[0] = 0)
#define bpf_timer_set_callback(timer, callback) ((timer)->__opaque[1] = (unsigned long)(callback))
#define bpf_timer_start(timer, delta, flags) ((timer)->__opaque[0] = fake_now + (delta))
