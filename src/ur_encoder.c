// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Uniform Resources (UR) encoder.

#include "ur_encoder.h"
#include "bytewords.h"
#include "ur_decoder.h" // UR_MAX_SEQ_LEN, UR_MAX_MESSAGE_LEN
#include "utils.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char ascii_upper(char c) {
  return (c >= 'a' && c <= 'z') ? (char)(c - ('a' - 'A')) : c;
}

// Build "UR:<TYPE>/<BYTEWORDS>" (when seq_str == NULL) or
// "UR:<TYPE>/<SEQ>/<BYTEWORDS>" in a single allocation routed through
// safe_malloc_uninit() (PSRAM on ESP32), writing uppercase bytewords directly
// into the tail instead of allocating and uppercasing a second full copy.
static UR_WARN_UNUSED_RESULT bool encode_ur_with_payload(const char *type,
                                                         const char *seq_str,
                                                         const uint8_t *payload,
                                                         size_t payload_len,
                                                         char **ur_string_out) {
  size_t bw_len = bytewords_encoded_len(payload_len);
  if (bw_len == 0)
    return false;

  size_t type_len = strlen(type);
  size_t seq_len = seq_str ? strlen(seq_str) : 0;
  // "UR:" (3) + type + "/" (1) + [seq + "/"] + bytewords + NUL (1)
  size_t prefix_len = 3 + type_len + 1 + (seq_str ? seq_len + 1 : 0);
  if (prefix_len > SIZE_MAX - bw_len - 1)
    return false;

  char *result = safe_malloc_uninit(prefix_len + bw_len + 1);
  if (!result)
    return false;

  char *pos = result;
  *pos++ = 'U';
  *pos++ = 'R';
  *pos++ = ':';
  for (size_t i = 0; i < type_len; i++)
    *pos++ = ascii_upper(type[i]);
  *pos++ = '/';
  if (seq_str) {
    memcpy(pos, seq_str, seq_len);
    pos += seq_len;
    *pos++ = '/';
  }

  if (!bytewords_encode_into(payload, payload_len, pos)) {
    free(result);
    return false;
  }

  *ur_string_out = result;
  return true;
}

bool ur_encoder_encode_single(const char *type, const uint8_t *cbor_data,
                              size_t cbor_len, char **ur_string_out) {
  if (!type || !is_ur_type(type) || !cbor_data || cbor_len == 0 ||
      !ur_string_out) {
    return false;
  }

  return encode_ur_with_payload(type, NULL, cbor_data, cbor_len, ur_string_out);
}

bool ur_encoder_within_limits(size_t cbor_len, size_t max_fragment_len,
                              size_t min_fragment_len) {
  size_t fragment_len = fountain_encoder_find_nominal_fragment_length(
      cbor_len, min_fragment_len, max_fragment_len);
  if (fragment_len == 0)
    return false;

  // A single part is not reassembled, so only its own size limits it.
  size_t seq_len = cbor_len / fragment_len + (cbor_len % fragment_len ? 1 : 0);
  return seq_len == 1 ||
         (seq_len <= UR_MAX_SEQ_LEN && cbor_len <= UR_MAX_MESSAGE_LEN);
}

ur_encoder_t *ur_encoder_new(const char *type, const uint8_t *cbor_data,
                             size_t cbor_len, size_t max_fragment_len,
                             uint32_t first_seq_num, size_t min_fragment_len) {
  if (!type || !is_ur_type(type) || !cbor_data || cbor_len == 0) {
    return NULL;
  }

  // Refuse to produce a stream ur_decoder would reject as over its limits.
  if (!ur_encoder_within_limits(cbor_len, max_fragment_len, min_fragment_len)) {
    return NULL;
  }

  ur_encoder_t *encoder = (ur_encoder_t *)safe_malloc(sizeof(ur_encoder_t));
  if (!encoder) {
    return NULL;
  }

  // Copy type
  encoder->type = safe_strdup(type);
  if (!encoder->type) {
    free(encoder);
    return NULL;
  }

  // fountain_encoder_new partitions the payload into its own fragment
  // buffers; we don't need to keep a second copy in the ur_encoder.
  encoder->fountain_encoder = fountain_encoder_new(
      cbor_data, cbor_len, max_fragment_len, first_seq_num, min_fragment_len);

  if (!encoder->fountain_encoder) {
    free(encoder->type);
    free(encoder);
    return NULL;
  }

  return encoder;
}

void ur_encoder_free(ur_encoder_t *encoder) {
  if (!encoder) {
    return;
  }

  free(encoder->type);
  fountain_encoder_free(encoder->fountain_encoder);
  free(encoder);
}

size_t ur_encoder_seq_len(const ur_encoder_t *encoder) {
  if (!encoder || !encoder->fountain_encoder) {
    return 0;
  }
  return fountain_encoder_seq_len(encoder->fountain_encoder);
}

bool ur_encoder_is_complete(const ur_encoder_t *encoder) {
  if (!encoder || !encoder->fountain_encoder) {
    return false;
  }
  return encoder->fountain_encoder->seq_num >=
         encoder->fountain_encoder->fragments.count;
}

bool ur_encoder_is_single_part(const ur_encoder_t *encoder) {
  if (!encoder || !encoder->fountain_encoder) {
    return false;
  }
  return fountain_encoder_is_single_part(encoder->fountain_encoder);
}

// Helper: Encode multi-part UR
static UR_WARN_UNUSED_RESULT bool
encode_part(const char *type, const fountain_encoder_part_t *part,
            char **ur_part_out) {
  if (!type || !part || !ur_part_out) {
    return false;
  }

  // Create sequence string: "seq_num-seq_len"
  char seq_str[64];
  snprintf(seq_str, sizeof(seq_str), "%" PRIu32 "-%" PRIu32, part->seq_num,
           (uint32_t)part->seq_len);

  // Encode part to CBOR
  uint8_t *cbor = NULL;
  size_t cbor_len = 0;
  if (!fountain_encoder_part_to_cbor(part, &cbor, &cbor_len)) {
    return false;
  }

  bool ok = encode_ur_with_payload(type, seq_str, cbor, cbor_len, ur_part_out);
  ur_memzero(cbor, cbor_len);
  free(cbor);
  return ok;
}

bool ur_encoder_next_part(ur_encoder_t *encoder, char **ur_part_out) {
  if (!encoder || !ur_part_out) {
    return false;
  }

  // If single part, encode directly from the fountain encoder's only
  // fragment. For single-part payloads, fragment_len == cbor_len (no
  // tail padding), so we hand it straight to ur_encoder_encode_single.
  // Still advance seq_num so ur_encoder_is_complete() becomes true once
  // the part has been emitted (matching multi-part behaviour).
  if (ur_encoder_is_single_part(encoder)) {
    const fragment_array_t *frags = &encoder->fountain_encoder->fragments;
    if (!ur_encoder_encode_single(encoder->type, frags->fragments[0],
                                  frags->fragment_lens[0], ur_part_out)) {
      return false;
    }
    encoder->fountain_encoder->seq_num++;
    return true;
  }

  // Get next fountain encoder part
  fountain_encoder_part_t part;
  memset(&part, 0, sizeof(part));

  if (!fountain_encoder_next_part(encoder->fountain_encoder, &part)) {
    return false;
  }

  // Encode the part
  bool success = encode_part(encoder->type, &part, ur_part_out);

  fountain_encoder_part_free(&part);

  return success;
}
