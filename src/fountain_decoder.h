#ifndef FOUNTAIN_DECODER_H
#define FOUNTAIN_DECODER_H

// #define DEBUG_STATS

#include "fountain_types.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

typedef struct fountain_decoder fountain_decoder_t;

typedef struct {
  uint8_t *data;
  size_t data_len;
  bool is_success;
  bool is_error;
} fountain_decoder_result_t;

UR_WARN_UNUSED_RESULT fountain_decoder_t *fountain_decoder_new(void);
void fountain_decoder_free(fountain_decoder_t *decoder);

// Process one fountain part; returns false on a malformed/mismatched part or
// allocation failure (see fountain_decoder_had_alloc_failure()).
UR_WARN_UNUSED_RESULT bool
fountain_decoder_receive_part(fountain_decoder_t *decoder,
                              fountain_encoder_part_t *part);

// Whether the last fountain_decoder_receive_part() hit an allocation failure
// (distinguishes OOM from a malformed part when receive_part() returns false).
UR_WARN_UNUSED_RESULT bool
fountain_decoder_had_alloc_failure(const fountain_decoder_t *decoder);

UR_WARN_UNUSED_RESULT bool
fountain_decoder_is_complete(fountain_decoder_t *decoder);
UR_WARN_UNUSED_RESULT bool
fountain_decoder_is_success(fountain_decoder_t *decoder);

size_t fountain_decoder_expected_part_count(fountain_decoder_t *decoder);
size_t fountain_decoder_processed_parts_count(fountain_decoder_t *decoder);

// Unique pure fragments recovered so far (out of expected_part_count),
// excluding unreduced mixed frames — suitable for an "n of m" progress display.
size_t fountain_decoder_received_parts_count(fountain_decoder_t *decoder);

// Estimated completion ratio in [0.0, 1.0].
float fountain_decoder_estimated_percent_complete(fountain_decoder_t *decoder);

// Weighted completion ratio in [0.0, 1.0], giving partial credit for fragments
// still only present inside mixed (XOR'd) frames. Never decreases.
float fountain_decoder_estimated_percent_complete_weighted(
    fountain_decoder_t *decoder);

// Borrowed pointer to reassembled message data (or NULL) and its byte length.
uint8_t *fountain_decoder_result_message(fountain_decoder_t *decoder);
size_t fountain_decoder_result_message_len(fountain_decoder_t *decoder);

// Transfer ownership of the reassembled message to the caller (clears internal
// pointer so fountain_decoder_free() will not double-free). Caller must wipe
// and free the buffer with ur_wipe_and_free(). Returns NULL if unavailable.
uint8_t *fountain_decoder_take_result_message(fountain_decoder_t *decoder);

#endif // FOUNTAIN_DECODER_H
