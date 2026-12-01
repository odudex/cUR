#ifndef URTYPES_CBOR_ENCODER_H
#define URTYPES_CBOR_ENCODER_H

#include "byte_buffer.h"
#include "cbor_data.h"
#include <stddef.h>
#include <stdint.h>

#include "../ur_attributes.h"

// CBOR encoder (prefixed to avoid conflicts with bc-ur)
typedef struct {
  byte_buffer_t *buffer;
} urtypes_cbor_encoder_t;

// Create and destroy encoder
UR_WARN_UNUSED_RESULT urtypes_cbor_encoder_t *urtypes_cbor_encoder_new(void);
void urtypes_cbor_encoder_free(urtypes_cbor_encoder_t *encoder);

// Encode CBOR value
UR_WARN_UNUSED_RESULT bool
urtypes_cbor_encoder_encode(urtypes_cbor_encoder_t *encoder,
                            cbor_value_t *value);

// Get encoded data
UR_WARN_UNUSED_RESULT uint8_t *
urtypes_cbor_encoder_get_data(urtypes_cbor_encoder_t *encoder, size_t *out_len);

// Wrapper macros
#define cbor_encoder_t urtypes_cbor_encoder_t
#define cbor_encoder_new urtypes_cbor_encoder_new
#define cbor_encoder_free urtypes_cbor_encoder_free
#define cbor_encoder_encode urtypes_cbor_encoder_encode
#define cbor_encoder_get_data urtypes_cbor_encoder_get_data

// Write a CBOR head (major type + argument value) in its shortest form and
// return its length, 1 to 9 bytes. Shared with bytes_raw_to_cbor(), which
// writes its head without going through an encoder.
UR_WARN_UNUSED_RESULT size_t cbor_write_head(uint8_t out[9], uint8_t major_type,
                                             uint64_t value);

// Convenience function to encode a value to bytes
UR_WARN_UNUSED_RESULT uint8_t *cbor_encode(cbor_value_t *value,
                                           size_t *out_len);

#endif // URTYPES_CBOR_ENCODER_H
