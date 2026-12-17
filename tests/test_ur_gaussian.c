/*
 * test_ur_gaussian.c
 *
 * Covers controlled mixed-equation (Gaussian elimination) orderings on the
 * fountain decoder:
 *  - fountain parts alone (pinning the fragment count so subset-only and
 *    cross-reduction paths cannot silently regress);
 *  - every mixed part arriving before the pure ones (batch promotion via
 *    reduce_mixed_by());
 *  - a lossy interleaved stream dropping two-thirds of all parts.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "ur_decoder.h"
#include <stdio.h>
#include <stdlib.h>

#define MAX_FRAGMENT_LEN 40
#define PAYLOAD_LEN 500
#define MAX_PARTS 400
#define SUBSET_ONLY_FOUNTAIN_PARTS 17

static void fill_payload(uint8_t *buf, size_t len) {
  uint32_t x = 0x12345678u;
  for (size_t i = 0; i < len; i++) {
    x = x * 1103515245u + 12345u;
    buf[i] = (uint8_t)(x >> 16);
  }
}

static bool decode_range(char **parts, size_t first, size_t last,
                         const uint8_t *expect, size_t expect_len,
                         size_t *parts_used) {
  ur_decoder_t *dec = ur_decoder_new();
  if (!dec)
    return false;

  bool complete = false;
  size_t used = 0;
  for (size_t i = first; i < last; i++) {
    ur_decoder_state_t s = ur_decoder_receive_part(dec, parts[i]);
    used++;
    if (s == UR_DECODER_OK) {
      complete = true;
      break;
    }
    if (ur_decoder_state_is_error(s)) {
      fprintf(stderr, "  unexpected error state %d at part %zu\n", (int)s, i);
      ur_decoder_free(dec);
      return false;
    }
  }

  ur_result_t *r = complete ? ur_decoder_get_result(dec) : NULL;
  bool ok = r && assert_bytes_equal(expect, expect_len, r->cbor_data,
                                    r->cbor_len, "gaussian payload");
  if (parts_used)
    *parts_used = used;
  ur_decoder_free(dec);
  return ok;
}

int main(void) {
  uint8_t payload[PAYLOAD_LEN];
  fill_payload(payload, sizeof(payload));

  size_t seq_len = 0;
  char **parts = ur_encode_parts("bytes", payload, sizeof(payload),
                                 MAX_FRAGMENT_LEN, MAX_PARTS, &seq_len);
  ASSERT(parts != NULL, "encoded the test stream");
  if (!parts)
    return test_finish("UR Gaussian");

  ASSERT(seq_len > 1, "payload splits into multiple fragments");

  size_t used_fountain = 0;
  ASSERT(decode_range(parts, seq_len, MAX_PARTS, payload, sizeof(payload),
                      &used_fountain),
         "decodes from fountain parts alone");
  ASSERT(used_fountain <= SUBSET_ONLY_FOUNTAIN_PARTS,
         "fountain-only decode does not regress its fragment count");
#ifdef ENABLE_CROSS_REDUCTION
  ASSERT(used_fountain < SUBSET_ONLY_FOUNTAIN_PARTS,
         "cross reduction needs fewer fragments than subset-only reduction");
#endif

  // Mixed parts first, then pure parts.
  {
    size_t batch = seq_len * 2;
    if (batch > MAX_PARTS - seq_len)
      batch = MAX_PARTS - seq_len;

    ur_decoder_t *dec = ur_decoder_new();
    ASSERT(dec != NULL, "created decoder for mixed-first stream");
    if (dec) {
      bool complete = false;
      for (size_t i = 0; i < batch && !complete; i++)
        complete =
            ur_decoder_receive_part(dec, parts[seq_len + i]) == UR_DECODER_OK;
      for (size_t i = 0; i < seq_len && !complete; i++)
        complete = ur_decoder_receive_part(dec, parts[i]) == UR_DECODER_OK;

      ur_result_t *r = complete ? ur_decoder_get_result(dec) : NULL;
      ASSERT(r && assert_bytes_equal(payload, sizeof(payload), r->cbor_data,
                                     r->cbor_len, "mixed-first payload"),
             "decodes with every mixed part arriving before the pure ones");
      ur_decoder_free(dec);
    }
  }

  // Lossy interleaved stream (keep every third part).
  {
    ur_decoder_t *dec = ur_decoder_new();
    ASSERT(dec != NULL, "created decoder for interleaved stream");
    if (dec) {
      bool complete = false;
      for (size_t i = 0; i < MAX_PARTS && !complete; i += 3)
        complete = ur_decoder_receive_part(dec, parts[i]) == UR_DECODER_OK;

      ur_result_t *r = complete ? ur_decoder_get_result(dec) : NULL;
      ASSERT(r && assert_bytes_equal(payload, sizeof(payload), r->cbor_data,
                                     r->cbor_len, "interleaved payload"),
             "decodes a lossy interleaved stream");
      ur_decoder_free(dec);
    }
  }

  free_lines(parts, MAX_PARTS);
  return test_finish("UR Gaussian");
}
