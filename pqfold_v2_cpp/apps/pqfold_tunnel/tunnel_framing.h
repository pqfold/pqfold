#ifndef PQFOLD_TUNNEL_FRAMING_H
#define PQFOLD_TUNNEL_FRAMING_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define TUNNEL_FRAME_TCP_DATA 0x01u
#define TUNNEL_FRAME_TCP_EOF 0x02u
#define TUNNEL_FRAME_UDP_DGRAM 0x03u
#define TUNNEL_FRAME_IP_PACKET 0x04u
#define TUNNEL_FRAME_FLOW_ACK 0x05u
#define TUNNEL_FRAME_MAX_PAYLOAD 4096u
#define TUNNEL_FRAME_HEADER_SIZE 3u

typedef struct tunnel_frame_decoder {
    uint8_t header[TUNNEL_FRAME_HEADER_SIZE];
    uint8_t payload[TUNNEL_FRAME_MAX_PAYLOAD];
    size_t header_used;
    size_t payload_used;
    uint16_t length;
    int ready;
    int invalid;
} tunnel_frame_decoder;

static inline void tunnel_frame_reset(tunnel_frame_decoder* decoder)
{
    memset(decoder, 0, sizeof(*decoder));
}

static inline int tunnel_frame_header_valid(uint8_t type, uint16_t length)
{
    if (length > TUNNEL_FRAME_MAX_PAYLOAD) return 0;
    switch (type) {
    case TUNNEL_FRAME_TCP_DATA:
    case TUNNEL_FRAME_UDP_DGRAM:
    case TUNNEL_FRAME_IP_PACKET:
        return 1;
    case TUNNEL_FRAME_TCP_EOF:
        return length == 0;
    case TUNNEL_FRAME_FLOW_ACK:
        return length == 4;
    default:
        return 0;
    }
}

/* Returns 1 for a complete frame, 0 for partial input, and -1 for invalid input.
   The caller must handle and reset a complete frame before feeding it again. */
static inline int tunnel_frame_feed(tunnel_frame_decoder* decoder,
                                    const uint8_t* input, size_t input_len,
                                    size_t* consumed)
{
    size_t amount;
    if (!decoder || !consumed || (!input && input_len)) return -1;
    *consumed = 0;
    if (decoder->invalid) return -1;
    if (decoder->ready) return 1;

    while (decoder->header_used < TUNNEL_FRAME_HEADER_SIZE &&
           *consumed < input_len) {
        decoder->header[decoder->header_used++] = input[(*consumed)++];
    }
    if (decoder->header_used < TUNNEL_FRAME_HEADER_SIZE) return 0;
    decoder->length = (uint16_t)(((uint16_t)decoder->header[1] << 8) |
                                 decoder->header[2]);
    if (!tunnel_frame_header_valid(decoder->header[0], decoder->length)) {
        decoder->invalid = 1;
        return -1;
    }

    amount = (size_t)decoder->length - decoder->payload_used;
    if (amount > input_len - *consumed) amount = input_len - *consumed;
    if (amount) {
        memcpy(decoder->payload + decoder->payload_used, input + *consumed, amount);
        decoder->payload_used += amount;
        *consumed += amount;
    }
    if (decoder->payload_used != decoder->length) return 0;
    decoder->ready = 1;
    return 1;
}

static inline size_t tunnel_frame_cells(uint16_t payload_length)
{
    return (TUNNEL_FRAME_HEADER_SIZE + (size_t)payload_length + 451u) / 452u;
}

#endif
