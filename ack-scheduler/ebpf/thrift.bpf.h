// Finds the messages in the data that arrives, and their sizes. This is the only file that knows the format:
// Thrift with its framed transport. Every message starts with 4 bytes, which tell how many bytes follow.
//
// So if we know where one message starts, we know where the next one starts. The first one starts with the
// connection. We follow each connection from message to message, and look only at these 4 bytes.
//
// Limit: if packets are lost, and a sender does not wait for the answer before it sends the next message, we may
// miss the start of a message. Then we do not find later ones of this connection. Their ACKs go at once.
#pragma once

#include "packet.bpf.h"

// How far we have followed a connection
struct stream {
    __u32 next;   // sequence number of the next byte that we have to read
    __u32 length; // what we have read of the 4 bytes
    __u32 read;   // how many of them
    bool unknown; // this is not our format
    __u32 scale;  // of the windows that we announce, see window_scale
    __u32 start;  // the newest message: sequence number of its first byte
    __u32 size;   // and its bytes, with the 4 bytes of the length. 0 if there was none yet
};

// The kernel removes those that were not used for the longest time, if there are too many
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, MAX_MSGS);
    __type(key, __u64);
    __type(value, struct stream);
} streams SEC(".maps");

// A connection opens
static __always_inline void open_stream(struct segment *syn)
{
    struct stream s = {.next = syn->seq + 1};

    bpf_map_update_elem(&streams, &syn->conn, &s, BPF_ANY);
}

// Find the next message that starts in this packet, and set `start` and `size`. More exactly: whose 4 bytes end in
// it. Call it again for the one after it. Returns false if there is none.
static __always_inline bool next_message(struct stream *s, struct __sk_buff *skb, struct segment *seg)
{
    for (int i = 0; i < 4 && !s->unknown; i++) {
        __u32 position = s->next - seg->seq; // very large if `next` is before this packet
        __u8 byte;

        if (position >= seg->len || bpf_skb_load_bytes(skb, seg->offset + position, &byte, 1))
            return false;
        s->length = s->length << 8 | byte;
        s->next++;
        if (++s->read < 4)
            continue;

        s->read = 0;
        if ((__s32)s->length <= 0) {
            s->unknown = true;
            return false;
        }
        s->start = s->next - 4;
        s->size = s->length + 4;
        s->next += s->length;
        return true;
    }
    return false;
}
