// Lets the eBPF files run as normal programs: replaces what the kernel gives them. Include it before the file to test.
#pragma once

#include <stddef.h>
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
struct fake_entry {
    void *map;
    __u64 key;
    char value[64];
};

static struct fake_entry fake_entries[4096];

static void *fake_find(void *map, __u64 key)
{
    for (int i = 0; i < 4096; i++)
        if (fake_entries[i].map == map && fake_entries[i].key == key)
            return fake_entries[i].value;
    return NULL;
}

static int fake_update(void *map, __u64 key, const void *value, int size)
{
    char *place = fake_find(map, key);

    for (int i = 0; !place && i < 4096; i++) {
        if (!fake_entries[i].map) {
            fake_entries[i].map = map;
            fake_entries[i].key = key;
            place = fake_entries[i].value;
        }
    }
    memcpy(place, value, size);
    return 0;
}

static int fake_delete(void *map, __u64 key)
{
    char *place = fake_find(map, key);

    if (place)
        ((struct fake_entry *)(place - offsetof(struct fake_entry, value)))->map = NULL;
    return 0;
}

#define IS_HASH(m) (sizeof(*(m)->type) / sizeof(int) == BPF_MAP_TYPE_LRU_HASH)
#define bpf_map_lookup_elem(m, key) \
    ((__typeof__((m)->value))(IS_HASH(m) ? fake_find(m, *(key)) : \
                              fake_lookup(m, *(key), sizeof(*(m)->max_entries) / sizeof(int), sizeof(*(m)->value))))
#define bpf_map_update_elem(m, key, new, flags) fake_update(m, *(key), new, sizeof(*(new)))
#define bpf_map_delete_elem(m, key) fake_delete(m, *(key))
#define bpf_kptr_xchg(place, skb) __atomic_exchange_n(place, (struct sk_buff *)(skb), __ATOMIC_SEQ_CST)

#undef bpf_for
#define bpf_for(i, from, to) for (i = (from); i < (to); i++)

// Packets. The kernel requires that each one is sent or dropped exactly once.
struct fake_packet {
    struct sk_buff skb; // must be first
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
    dropped++;
}

#define bpf_kfree_skb(skb) fake_drop(skb)
#define bpf_qdisc_skb_drop(skb, to_free) fake_drop(skb)
#define bpf_dynptr_from_skb(skb, flags, ptr) (memcpy(ptr, &(struct __sk_buff *){skb}, sizeof(void *)), 0)
#define bpf_dynptr_slice(ptr, offset, buf, size) ((void *)&(*(struct fake_packet **)(ptr))->headers)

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

// Time
static __u64 fake_now, fake_timer;

#define bpf_ktime_get_ns() fake_now
#define bpf_qdisc_watchdog_schedule(sch, expire, delta) (fake_timer = (expire))
