#ifndef UR_ENCODER_H
#define UR_ENCODER_H

#include "fountain_encoder.h"
#include "ur.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

typedef struct ur_encoder ur_encoder_t;

// The CBOR payload lives inside fountain_encoder (partitioned into fragments);
// single-part encodes read fragments[0] directly without a second copy.
typedef struct ur_encoder {
  char *type;
  fountain_encoder_t *fountain_encoder;
} ur_encoder_t;

// Encode a single-part UR. `type` must satisfy is_ur_type(). Allocates
// `*ur_string_out`; free it with ur_wipe_and_free_str().
UR_WARN_UNUSED_RESULT bool ur_encoder_encode_single(const char *type,
                                                    const uint8_t *cbor_data,
                                                    size_t cbor_len,
                                                    char **ur_string_out);

// Whether a payload fits within ur_decoder's limits (UR_MAX_SEQ_LEN parts and,
// for multi-part messages, UR_MAX_MESSAGE_LEN bytes). Returns false if over
// limits or not fragmentable with these lengths.
UR_WARN_UNUSED_RESULT bool ur_encoder_within_limits(size_t cbor_len,
                                                    size_t max_fragment_len,
                                                    size_t min_fragment_len);

// Create a single- or multi-part UR encoder. `type` must satisfy is_ur_type(),
// `max_fragment_len >= 10`, `cbor_len >= min_fragment_len`, and the message
// must satisfy ur_encoder_within_limits(). `first_seq_num` is typically 0 and
// `min_fragment_len` typically 10. Returns NULL on validation error or OOM.
UR_WARN_UNUSED_RESULT ur_encoder_t *
ur_encoder_new(const char *type, const uint8_t *cbor_data, size_t cbor_len,
               size_t max_fragment_len, uint32_t first_seq_num,
               size_t min_fragment_len);

void ur_encoder_free(ur_encoder_t *encoder);
size_t ur_encoder_seq_len(const ur_encoder_t *encoder);
UR_WARN_UNUSED_RESULT bool ur_encoder_is_complete(const ur_encoder_t *encoder);
UR_WARN_UNUSED_RESULT bool
ur_encoder_is_single_part(const ur_encoder_t *encoder);

// Generate the next UR part string. Allocates `*ur_part_out`; free it with
// ur_wipe_and_free_str().
UR_WARN_UNUSED_RESULT bool ur_encoder_next_part(ur_encoder_t *encoder,
                                                char **ur_part_out);

#endif // UR_ENCODER_H
