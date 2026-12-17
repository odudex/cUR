#ifndef FOUNTAIN_ENCODER_H
#define FOUNTAIN_ENCODER_H

#include "fountain_types.h"
#include "fountain_utils.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

// Luby Transform rateless fountain encoder.

typedef struct fountain_encoder fountain_encoder_t;

typedef struct {
  uint8_t **fragments;
  size_t *fragment_lens;
  size_t count;
  size_t capacity;
} fragment_array_t;

typedef struct fountain_encoder {
  size_t message_len;
  uint32_t checksum;
  size_t fragment_len;
  fragment_array_t fragments;
  uint32_t seq_num;
  part_indexes_t last_part_indexes;
  // Degree sampler cached across next_part() calls — depends only on seq_len.
  // Interop-critical double math; see fountain_utils.c.
  random_sampler_t degree_sampler;
  // Fragment-selection work buffer (one entry per fragment), reused by
  // next_part() instead of allocating one per call.
  part_index_t *choose_scratch;
} fountain_encoder_t;

// Compute nominal fragment length for a message, or 0 on invalid arguments.
UR_WARN_UNUSED_RESULT size_t fountain_encoder_find_nominal_fragment_length(
    size_t message_len, size_t min_fragment_len, size_t max_fragment_len);

// Partition `message` into equal-sized fragments (tail zero-padded).
// Initializes `fragments`, which must not already hold any; free with
// fragment_array_free().
UR_WARN_UNUSED_RESULT bool
fountain_encoder_partition_message(const uint8_t *message, size_t message_len,
                                   size_t fragment_len,
                                   fragment_array_t *fragments);

// Create a fountain encoder. Requires `message_len >= min_fragment_len`,
// `max_fragment_len >= 10`, and at most FOUNTAIN_MAX_SEQ_LEN fragments.
// `first_seq_num` (typically 0) does not wrap: next_part() fails at UINT32_MAX.
// `min_fragment_len` is typically 10. Returns NULL on error.
UR_WARN_UNUSED_RESULT fountain_encoder_t *
fountain_encoder_new(const uint8_t *message, size_t message_len,
                     size_t max_fragment_len, uint32_t first_seq_num,
                     size_t min_fragment_len);

void fountain_encoder_free(fountain_encoder_t *encoder);
size_t fountain_encoder_seq_len(const fountain_encoder_t *encoder);
UR_WARN_UNUSED_RESULT bool
fountain_encoder_is_single_part(const fountain_encoder_t *encoder);

// Populate caller-owned `part` with the next fountain part (free with
// fountain_encoder_part_free()). Returns false if seq_num would wrap past
// UINT32_MAX or on allocation failure.
UR_WARN_UNUSED_RESULT bool
fountain_encoder_next_part(fountain_encoder_t *encoder,
                           fountain_encoder_part_t *part);

// Encode `part` to CBOR. Allocates `*cbor_out`; free with ur_wipe_and_free().
UR_WARN_UNUSED_RESULT bool
fountain_encoder_part_to_cbor(const fountain_encoder_part_t *part,
                              uint8_t **cbor_out, size_t *cbor_len);

void fountain_encoder_part_free(fountain_encoder_part_t *part);

// Fragment array operations
UR_WARN_UNUSED_RESULT bool fragment_array_init(fragment_array_t *arr,
                                               size_t capacity);
void fragment_array_free(fragment_array_t *arr);
UR_WARN_UNUSED_RESULT bool fragment_array_add(fragment_array_t *arr,
                                              const uint8_t *data, size_t len);

#endif // FOUNTAIN_ENCODER_H
