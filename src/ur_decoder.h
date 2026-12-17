#ifndef UR_DECODER_H
#define UR_DECODER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

// Compile-time caps on attacker-controlled fragment header fields, so that a
// malicious QR cannot exhaust the heap (overridable via -D). Exposed here so
// ur_encoder_new() enforces the same limits this decoder accepts.
#ifndef UR_MAX_SEQ_LEN
#define UR_MAX_SEQ_LEN 1024u
#endif
#ifndef UR_MAX_MESSAGE_LEN
#define UR_MAX_MESSAGE_LEN (256u * 1024u)
#endif

/**
 * Decoder state machine returned by ur_decoder_receive_part() and polled by
 * ur_decoder_get_state().
 *
 * - Terminal states (UR_DECODER_OK, UR_DECODER_NO_RESULT,
 *   UR_DECODER_ERROR_INVALID_CHECKSUM, UR_DECODER_ERROR_UNSUPPORTED_SIZE) are
 *   permanent: further receive_part() calls return the terminal state without
 *   processing input.
 * - Other error states are transient: the part was rejected and the next
 *   receive_part() call resets state to UR_DECODER_PROCESSING on entry.
 * - Duplicate frames are accepted: the state stays UR_DECODER_PROCESSING.
 * - The first well-formed multi-part frame locks expected type, length and
 *   checksum; disagreeing frames (including a single-part UR of the same type)
 *   are rejected. Because frames are unauthenticated, recreate the decoder
 *   after sustained errors in case a stray frame locked onto another stream.
 * - ur_decoder_get_result() is non-NULL iff state == UR_DECODER_OK.
 */
typedef enum {
  UR_DECODER_OK = 0,     /* terminal: finished, get_result() non-NULL */
  UR_DECODER_PROCESSING, /* keep feeding parts */
  UR_DECODER_NO_RESULT,  /* terminal: finished without error, no content */

  /* Errors (>= 16 so non-error states can be added above without renumbering).
   * Append new errors at the end and mirror them in uUR.c and python/uUR.c. */
  UR_DECODER_ERROR_INVALID_SCHEME = 16,
  UR_DECODER_ERROR_INVALID_TYPE,
  UR_DECODER_ERROR_INVALID_PATH_LENGTH,
  UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT,
  UR_DECODER_ERROR_INVALID_FRAGMENT,
  UR_DECODER_ERROR_INVALID_PART,
  UR_DECODER_ERROR_INVALID_CHECKSUM, /* terminal */
  UR_DECODER_ERROR_MEMORY,
  UR_DECODER_ERROR_NULL_POINTER,
  /* terminal: first well-formed frame exceeds UR_MAX_SEQ_LEN or
   * UR_MAX_MESSAGE_LEN. Once a message is in progress, an oversized frame from
   * another stream is reported as transient UR_DECODER_ERROR_INVALID_PART. */
  UR_DECODER_ERROR_UNSUPPORTED_SIZE
} ur_decoder_state_t;

static inline bool ur_decoder_state_is_error(ur_decoder_state_t s) {
  return s >= UR_DECODER_ERROR_INVALID_SCHEME;
}

static inline bool ur_decoder_state_is_terminal(ur_decoder_state_t s) {
  return s == UR_DECODER_OK || s == UR_DECODER_NO_RESULT ||
         s == UR_DECODER_ERROR_INVALID_CHECKSUM ||
         s == UR_DECODER_ERROR_UNSUPPORTED_SIZE;
}

typedef struct ur_decoder ur_decoder_t;
typedef struct fountain_decoder fountain_decoder_t;

typedef struct ur_result {
  char *type;
  uint8_t *cbor_data;
  size_t cbor_len;
} ur_result_t;

typedef struct ur_decoder {
  fountain_decoder_t *fountain_decoder;
  char *expected_type;
  ur_result_t *result;
  ur_decoder_state_t state;
} ur_decoder_t;

UR_WARN_UNUSED_RESULT ur_decoder_t *ur_decoder_new(void);
void ur_decoder_free(ur_decoder_t *decoder);

// Process a UR part string and return the resulting state. Returns
// UR_DECODER_ERROR_NULL_POINTER if decoder is NULL, or the sticky terminal
// state if already terminal.
UR_WARN_UNUSED_RESULT ur_decoder_state_t
ur_decoder_receive_part(ur_decoder_t *decoder, const char *part_str);

// Current state without feeding a part (UR_DECODER_ERROR_NULL_POINTER if NULL).
ur_decoder_state_t ur_decoder_get_state(const ur_decoder_t *decoder);

// Borrowed decoded result; non-NULL iff state == UR_DECODER_OK.
UR_WARN_UNUSED_RESULT ur_result_t *ur_decoder_get_result(ur_decoder_t *decoder);

size_t ur_decoder_expected_part_count(ur_decoder_t *decoder);
size_t ur_decoder_processed_parts_count(ur_decoder_t *decoder);

// Unique pure fragments recovered so far (out of expected_part_count).
size_t ur_decoder_received_parts_count(ur_decoder_t *decoder);

// Estimated completion ratio in [0.0, 1.0].
float ur_decoder_estimated_percent_complete(ur_decoder_t *decoder);

// Weighted completion ratio in [0.0, 1.0] (partial credit for mixed frames).
// Never decreases.
float ur_decoder_estimated_percent_complete_weighted(ur_decoder_t *decoder);

void ur_result_free(ur_result_t *result);

#endif // UR_DECODER_H
