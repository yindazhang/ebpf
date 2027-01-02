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

// How far we have read the data of a connection
struct thrift_reader {
    __u32 next_seq;         // sequence number of the next byte that we have to read
    __u32 length;           // what we have read of the 4 bytes
    __u8 length_bytes_read; // how many of them
    bool wrong_format;      // this is not Thrift
};

// Find the next message that starts in this packet. More exactly: whose 4 bytes end in it. Sets `start_seq` to the
// sequence number of its first byte, and `size` to its bytes, with these 4. Call it again for the message after it.
// Returns false if there is none.
static __always_inline bool find_next_message(struct thrift_reader *reader, struct __sk_buff *skb,
                                              struct incoming_packet *packet, __u32 *start_seq, __u32 *size)
{
    if (reader->wrong_format)
        return false;
    for (int i = reader->length_bytes_read; i < 4; i++) {
        __u32 position = reader->next_seq - packet->data_seq; // very large if `next_seq` is before this packet
        __u8 byte;

        if (position >= packet->data_len || !WORKED(bpf_skb_load_bytes(skb, packet->data_offset + position, &byte, 1)))
            return false; // it does not start here, or the rest of the 4 bytes is in the next packet
        reader->length = reader->length << 8 | byte;
        reader->next_seq++;
        reader->length_bytes_read = i + 1;
    }

    reader->length_bytes_read = 0;
    if ((__s32)reader->length <= 0) {
        reader->wrong_format = true;
        return false;
    }
    *start_seq = reader->next_seq - 4;
    *size = reader->length + 4;
    reader->next_seq += reader->length;
    return true;
}
