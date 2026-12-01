// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Fountain code encoder for multi-part data transmission.

#include "fountain_encoder.h"
#include "crc32.h"
#include "fountain_utils.h"
#include "utils.h"
#include "xor_internal.h"
#include <stdlib.h>
#include <string.h>

#define CBOR_ENCODER_MAX_CAPACITY (1024u * 1024u) /* 1MB ceiling */

// Write a CBOR head (major type + argument value) in its shortest form and
// return its length (1 to 9 bytes).
static size_t write_cbor_head(uint8_t *out, uint8_t major_type,
                              uint64_t value) {
  uint8_t mt = (uint8_t)(major_type << 5);
  if (value < 24) {
    out[0] = mt | (uint8_t)value;
    return 1;
  }

  uint8_t ai = 24;
  size_t nbytes = 1;
  if (value > 0xFFFFFFFFULL) {
    ai = 27;
    nbytes = 8;
  } else if (value > 0xFFFFU) {
    ai = 26;
    nbytes = 4;
  } else if (value > 0xFFU) {
    ai = 25;
    nbytes = 2;
  }

  out[0] = mt | ai;
  for (size_t i = 0; i < nbytes; i++) {
    out[1 + i] = (uint8_t)(value >> ((nbytes - 1 - i) * 8));
  }
  return 1 + nbytes;
}

// Fragment array operations

bool fragment_array_init(fragment_array_t *arr, size_t capacity) {
  if (!arr || capacity == 0)
    return false;

  if (capacity > SIZE_MAX / sizeof(uint8_t *) ||
      capacity > SIZE_MAX / sizeof(size_t)) {
    arr->fragments = NULL;
    arr->fragment_lens = NULL;
    arr->count = 0;
    arr->capacity = 0;
    return false;
  }

  // Allocate through temporaries and commit only once both succeed. Storing
  // the pointers first and freeing them on the error path left them dangling
  // in *arr, so a caller pairing init with fragment_array_free() - the obvious
  // usage for an exported function - would free them a second time.
  uint8_t **fragments = (uint8_t **)safe_malloc(capacity * sizeof(uint8_t *));
  size_t *fragment_lens = (size_t *)safe_malloc(capacity * sizeof(size_t));
  if (!fragments || !fragment_lens) {
    free(fragments);
    free(fragment_lens);
    // Leave the struct inert so cleanup after a failed init is a no-op.
    arr->fragments = NULL;
    arr->fragment_lens = NULL;
    arr->count = 0;
    arr->capacity = 0;
    return false;
  }

  arr->fragments = fragments;
  arr->fragment_lens = fragment_lens;
  arr->count = 0;
  arr->capacity = capacity;
  return true;
}

void fragment_array_free(fragment_array_t *arr) {
  if (!arr)
    return;

  if (arr->fragments) {
    for (size_t i = 0; i < arr->count; i++) {
      if (arr->fragments[i]) {
        ur_memzero(arr->fragments[i], arr->fragment_lens[i]);
        free(arr->fragments[i]);
      }
    }
    safe_free(arr->fragments);
  }

  safe_free(arr->fragment_lens);
  arr->count = 0;
  arr->capacity = 0;
}

bool fragment_array_add(fragment_array_t *arr, const uint8_t *data,
                        size_t len) {
  if (!arr || !data || arr->count >= arr->capacity)
    return false;

  // Through the platform allocator: PSRAM routing and, with the P4 SIMD
  // XOR, the 16-byte alignment the vector path needs on these operands.
  arr->fragments[arr->count] = (uint8_t *)safe_malloc_uninit(len);
  if (!arr->fragments[arr->count])
    return false;

  memcpy(arr->fragments[arr->count], data, len);
  arr->fragment_lens[arr->count] = len;
  arr->count++;
  return true;
}

// Encoder functions

size_t fountain_encoder_find_nominal_fragment_length(size_t message_len,
                                                     size_t min_fragment_len,
                                                     size_t max_fragment_len) {
  if (message_len == 0 || min_fragment_len == 0 ||
      max_fragment_len < min_fragment_len) {
    return 0;
  }

  size_t max_fragment_count = message_len / min_fragment_len;
  if (max_fragment_count == 0)
    return 0;

  // Smallest k in [1, max_fragment_count] such that ceil(message_len / k) <=
  // max_fragment_len, clamped to max_fragment_count (overflow-free).
  size_t fragment_count = (message_len - 1) / max_fragment_len + 1;
  if (fragment_count > max_fragment_count)
    fragment_count = max_fragment_count;

  return (message_len - 1) / fragment_count + 1;
}

bool fountain_encoder_partition_message(const uint8_t *message,
                                        size_t message_len, size_t fragment_len,
                                        fragment_array_t *fragments) {
  if (!message || !fragments || message_len == 0 || fragment_len == 0) {
    return false;
  }

  size_t num_fragments = (message_len - 1) / fragment_len + 1;

  if (!fragment_array_init(fragments, num_fragments)) {
    return false;
  }

  // Install each fragment directly into the array to avoid the extra
  // malloc + memcpy that fragment_array_add would do on top of the
  // local buffer. Only the last fragment may need tail zero-padding.
  size_t offset = 0;
  while (offset < message_len) {
    uint8_t *fragment = (uint8_t *)safe_malloc_uninit(fragment_len);
    if (!fragment) {
      fragment_array_free(fragments);
      return false;
    }

    size_t copy_len = message_len - offset;
    if (copy_len > fragment_len) {
      copy_len = fragment_len;
    }
    memcpy(fragment, message + offset, copy_len);
    if (copy_len < fragment_len) {
      memset(fragment + copy_len, 0, fragment_len - copy_len);
    }

    fragments->fragments[fragments->count] = fragment;
    fragments->fragment_lens[fragments->count] = fragment_len;
    fragments->count++;
    offset += fragment_len;
  }

  return true;
}

fountain_encoder_t *fountain_encoder_new(const uint8_t *message,
                                         size_t message_len,
                                         size_t max_fragment_len,
                                         uint32_t first_seq_num,
                                         size_t min_fragment_len) {
  if (!message || message_len == 0) {
    return NULL;
  }

  // Allocation-safety floor: a tiny max_fragment_len explodes the fragment
  // count (one heap block plus bookkeeping per fragment). The Python bindings
  // clamp to >= 10 as QR-transport policy; enforce the floor here so direct C
  // consumers get the same protection.
  if (max_fragment_len < 10) {
    return NULL;
  }

  fountain_encoder_t *encoder =
      (fountain_encoder_t *)safe_malloc(sizeof(fountain_encoder_t));
  if (!encoder) {
    return NULL;
  }

  encoder->message_len = message_len;
  encoder->checksum = crc32_calculate(message, message_len);
  encoder->fragment_len = fountain_encoder_find_nominal_fragment_length(
      message_len, min_fragment_len, max_fragment_len);

  // Fragment numbers are part_index_t; see FOUNTAIN_MAX_SEQ_LEN.
  if (encoder->fragment_len == 0 ||
      (message_len - 1) / encoder->fragment_len >= FOUNTAIN_MAX_SEQ_LEN) {
    free(encoder);
    return NULL;
  }

  if (!fountain_encoder_partition_message(
          message, message_len, encoder->fragment_len, &encoder->fragments)) {
    free(encoder);
    return NULL;
  }

  encoder->seq_num = first_seq_num;

  // Initialize last_part_indexes (allocate it properly)
  encoder->last_part_indexes.indexes = NULL;
  encoder->last_part_indexes.count = 0;
  encoder->last_part_indexes.capacity = 0;

  // Build the degree sampler once — every next_part call reuses it (the
  // alias table depends only on the fragment count). Mirrors the decoder's
  // cached sampler; draw-for-draw identical to the per-part build. Must
  // stay double: interop-critical math, see fountain_utils.c.
  if (encoder->fragments.count > 0) {
    double *degree_probs =
        safe_malloc(encoder->fragments.count * sizeof(double));
    if (!degree_probs) {
      fountain_encoder_free(encoder);
      return NULL;
    }
    for (size_t i = 0; i < encoder->fragments.count; i++) {
      degree_probs[i] = 1.0 / (i + 1);
    }
    if (!random_sampler_init(&encoder->degree_sampler, degree_probs,
                             encoder->fragments.count)) {
      free(degree_probs);
      fountain_encoder_free(encoder);
      return NULL;
    }
    free(degree_probs);
  }

  encoder->choose_scratch =
      safe_malloc_uninit(encoder->fragments.count * sizeof(part_index_t));
  if (!encoder->choose_scratch) {
    fountain_encoder_free(encoder);
    return NULL;
  }

  return encoder;
}

void fountain_encoder_free(fountain_encoder_t *encoder) {
  if (!encoder) {
    return;
  }

  fragment_array_free(&encoder->fragments);
  // Free indexes array only, not the struct itself (it's embedded)
  free(encoder->last_part_indexes.indexes);
  random_sampler_free(&encoder->degree_sampler);
  free(encoder->choose_scratch);
  free(encoder);
}

size_t fountain_encoder_seq_len(const fountain_encoder_t *encoder) {
  return encoder ? encoder->fragments.count : 0;
}

bool fountain_encoder_is_single_part(const fountain_encoder_t *encoder) {
  return encoder && encoder->fragments.count == 1;
}

// XOR mix fragments
static UR_WARN_UNUSED_RESULT bool
mix_fragments(const fountain_encoder_t *encoder, const part_indexes_t *indexes,
              uint8_t **result_out, size_t *result_len) {
  if (!encoder || !indexes || !result_out || !result_len) {
    return false;
  }

  // safe_malloc_uninit (not bare calloc) so the buffer goes through the
  // platform allocator routing — PSRAM placement and, with
  // UR_XOR_ESP32P4_SIMD, the 16-byte alignment the vector XOR path needs.
  // The first fragment is copied instead of XOR-ed into zeroed memory, so
  // the buffer is written once, not twice (for degree-1 parts — every
  // fixed-rate frame — that halves the work).
  uint8_t *result = safe_malloc_uninit(encoder->fragment_len);
  if (!result) {
    return false;
  }

  if (indexes->count == 0) {
    // Unreachable (part degree is always >= 1); preserve the previous
    // implementation's zero-filled result just in case.
    memset(result, 0, encoder->fragment_len);
  } else {
    size_t first = indexes->indexes[0];
    if (first >= encoder->fragments.count) {
      free(result);
      return false;
    }
    memcpy(result, encoder->fragments.fragments[first], encoder->fragment_len);
  }

  for (size_t i = 1; i < indexes->count; i++) {
    size_t index = indexes->indexes[i];
    if (index >= encoder->fragments.count) {
      free(result);
      return false;
    }

    const uint8_t *fragment = encoder->fragments.fragments[index];
    ur_xor_inplace(result, fragment, encoder->fragment_len);
  }

  *result_out = result;
  *result_len = encoder->fragment_len;
  return true;
}

bool fountain_encoder_next_part(fountain_encoder_t *encoder,
                                fountain_encoder_part_t *part) {
  if (!encoder || !part) {
    return false;
  }

  // Refuse to wrap: seq_num 0 is not a valid part number, and the wrapped
  // counter would ask choose_fragments for fragment index (uint32_t)-1.
  if (encoder->seq_num == UINT32_MAX) {
    return false;
  }

  uint32_t next_seq_num = encoder->seq_num + 1;

  // Reuse encoder->last_part_indexes directly instead of allocating a
  // temporary part_indexes_t and copying it on every frame.
  if (!choose_fragments_with_scratch(
          next_seq_num, encoder->fragments.count, encoder->checksum,
          &encoder->last_part_indexes, &encoder->degree_sampler,
          encoder->choose_scratch)) {
    part_indexes_clear(&encoder->last_part_indexes);
    return false;
  }

  // Mix fragments
  uint8_t *mixed_data = NULL;
  size_t mixed_len = 0;
  if (!mix_fragments(encoder, &encoder->last_part_indexes, &mixed_data,
                     &mixed_len)) {
    part_indexes_clear(&encoder->last_part_indexes);
    return false;
  }

  encoder->seq_num = next_seq_num;

  // Fill part structure
  part->seq_num = encoder->seq_num;
  part->seq_len = encoder->fragments.count;
  part->message_len = encoder->message_len;
  part->checksum = encoder->checksum;
  part->data = mixed_data;
  part->data_len = mixed_len;

  return true;
}

bool fountain_encoder_part_to_cbor(const fountain_encoder_part_t *part,
                                   uint8_t **cbor_out, size_t *cbor_len) {
  if (!part || !cbor_out || !cbor_len || !part->data) {
    return false;
  }

  // Encode the 5-element CBOR array header into a stack buffer first so the
  // heap allocation is exact-sized (no slack, no realloc):
  // 1 (0x85) + 5 (seq_num) + 9 (seq_len) + 9 (message_len) + 5 (checksum) +
  // 9 (data_len) = 38 bytes max.
  uint8_t header[38];
  uint8_t *p = header;
  *p++ = 0x85; // 5-element CBOR array
  p += write_cbor_head(p, 0, part->seq_num);
  p += write_cbor_head(p, 0, part->seq_len);
  p += write_cbor_head(p, 0, part->message_len);
  p += write_cbor_head(p, 0, part->checksum);
  p += write_cbor_head(p, 2, part->data_len);

  size_t header_len = (size_t)(p - header);
  if (part->data_len > CBOR_ENCODER_MAX_CAPACITY - header_len) {
    return false;
  }

  size_t total_len = header_len + part->data_len;
  // Through the platform allocator (PSRAM routing on ESP targets): this
  // fragment-sized staging buffer is allocated and freed once per emitted
  // part, exactly the churn the routing exists to keep off internal RAM.
  uint8_t *buf = (uint8_t *)safe_malloc_uninit(total_len);
  if (!buf) {
    return false;
  }

  memcpy(buf, header, header_len);
  if (part->data_len > 0) {
    memcpy(buf + header_len, part->data, part->data_len);
  }
  *cbor_out = buf;
  *cbor_len = total_len;
  return true;
}

void fountain_encoder_part_free(fountain_encoder_part_t *part) {
  if (!part) {
    return;
  }
  ur_memzero(part->data, part->data_len);
  safe_free(part->data);
  part->data_len = 0;
}
