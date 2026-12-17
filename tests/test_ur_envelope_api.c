/*
 * test_ur_envelope_api.c
 *
 * Exercises envelope-level API contracts:
 *  - ur_decoder_received_parts_count(): monotonic, <= expected, duplicate-safe,
 *    and equals expected on completion.
 *  - ur_decoder_estimated_percent_complete_weighted(): in [0, 0.99] while
 *    incomplete, strictly monotonic (guaranteed by the decoder's high-water
 *    mark), and exactly 1.0 once complete.
 *  - ur_encoder_is_complete(): single-part (including re-emission for looping)
 *    and multi-part (false before seq_len parts, true once seq_len emitted).
 */

#include "test_harness.h"
#include "test_utils.h"
#include "ur_decoder.h"
#include "ur_encoder.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CASES_DIR "tests/test_cases/bytes"

static bool test_file(const char *filepath) {
  int fragment_count = 0;
  char **fragments = read_fragments_from_file(filepath, &fragment_count);
  ur_decoder_t *dec = NULL;
  bool ok = false;

  if (!fragments || fragment_count == 0) {
    fprintf(stderr, "FAIL: no fragments in %s\n", filepath);
    goto cleanup;
  }

  dec = ur_decoder_new();
  if (!dec) {
    fprintf(stderr, "FAIL: ur_decoder_new returned NULL\n");
    goto cleanup;
  }
  if (ur_decoder_received_parts_count(dec) != 0 ||
      ur_decoder_estimated_percent_complete_weighted(dec) != 0.0f) {
    fprintf(stderr, "FAIL: fresh decoder counters/progress non-zero\n");
    goto cleanup;
  }

  size_t prev_received = 0;
  float prev_weighted = 0.0f;
  for (int i = 0; i < fragment_count; i++) {
    ur_decoder_state_t state = ur_decoder_receive_part(dec, fragments[i]);
    bool complete = ur_decoder_state_is_terminal(state);
    if (complete && state != UR_DECODER_OK) {
      fprintf(stderr, "FAIL: terminal error %d at frame %d\n", state, i);
      goto cleanup;
    }
    if (ur_decoder_state_is_error(state))
      continue;

    size_t received = ur_decoder_received_parts_count(dec);
    size_t expected = ur_decoder_expected_part_count(dec);
    float weighted = ur_decoder_estimated_percent_complete_weighted(dec);

    if (received < prev_received || received > expected) {
      fprintf(stderr, "FAIL: frame %d received %zu (prev %zu, expected %zu)\n",
              i, received, prev_received, expected);
      goto cleanup;
    }
    if (weighted < 0.0f || weighted > 1.0f || (!complete && weighted > 0.99f) ||
        (complete && weighted != 1.0f) || weighted < prev_weighted) {
      fprintf(stderr, "FAIL: frame %d weighted=%.6f (prev=%.6f, complete=%d)\n",
              i, (double)weighted, (double)prev_weighted, complete);
      goto cleanup;
    }
    prev_received = received;
    prev_weighted = weighted;

    // Duplicate of a frame already seen must not change received count or drop
    // weighted progress.
    ur_decoder_state_t dup_state = ur_decoder_receive_part(dec, fragments[i]);
    if (!ur_decoder_state_is_error(dup_state) &&
        (ur_decoder_received_parts_count(dec) != received ||
         ur_decoder_estimated_percent_complete_weighted(dec) < prev_weighted)) {
      fprintf(stderr, "FAIL: frame %d duplicate altered counters\n", i);
      goto cleanup;
    }

    if (complete)
      break;
  }

  if (ur_decoder_get_state(dec) != UR_DECODER_OK) {
    fprintf(stderr, "FAIL: decode did not complete\n");
    goto cleanup;
  }
  if (ur_decoder_received_parts_count(dec) !=
      ur_decoder_expected_part_count(dec)) {
    fprintf(stderr, "FAIL: final received %zu != expected %zu\n",
            ur_decoder_received_parts_count(dec),
            ur_decoder_expected_part_count(dec));
    goto cleanup;
  }
  ok = true;

cleanup:
  ur_decoder_free(dec);
  free_fragments(fragments, fragment_count);
  return ok;
}

static bool test_encoder_completeness(void) {
  const uint8_t cbor[] = {0x50, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                          0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
  ur_encoder_t *enc = ur_encoder_new("bytes", cbor, sizeof(cbor), 100, 0, 10);
  char *part = NULL, *part2 = NULL;
  ur_decoder_t *dec = NULL;
  bool ok = false;

  if (!enc || !ur_encoder_is_single_part(enc) || ur_encoder_is_complete(enc)) {
    fprintf(stderr, "FAIL: single-part encoder initial state\n");
    goto cleanup;
  }
  if (!ur_encoder_next_part(enc, &part) || !ur_encoder_is_complete(enc)) {
    fprintf(stderr, "FAIL: single-part encoder did not complete\n");
    goto cleanup;
  }
  if (!ur_encoder_next_part(enc, &part2) || strcmp(part, part2) != 0) {
    fprintf(stderr, "FAIL: re-emitted single part differs\n");
    goto cleanup;
  }

  dec = ur_decoder_new();
  if (!dec || ur_decoder_receive_part(dec, part) != UR_DECODER_OK) {
    fprintf(stderr, "FAIL: single part did not decode\n");
    goto cleanup;
  }
  ur_result_t *res = ur_decoder_get_result(dec);
  if (!res || strcmp(res->type, "bytes") != 0 ||
      !assert_bytes_equal(cbor, sizeof(cbor), res->cbor_data, res->cbor_len,
                          "single-part roundtrip"))
    goto cleanup;

  // Multi-part encoder: incomplete until all seq_len pure parts are emitted.
  uint8_t msg[200];
  for (size_t i = 0; i < sizeof(msg); i++)
    msg[i] = (uint8_t)(i + 1);
  ur_encoder_free(enc);
  enc = ur_encoder_new("bytes", msg, sizeof(msg), 50, 0, 10);
  size_t seq_len = enc ? ur_encoder_seq_len(enc) : 0;
  if (!enc || seq_len <= 1 || ur_encoder_is_single_part(enc) ||
      ur_encoder_is_complete(enc)) {
    fprintf(stderr, "FAIL: multi-part encoder initial state\n");
    goto cleanup;
  }
  for (size_t i = 0; i < seq_len; i++) {
    char *p = NULL;
    if (!ur_encoder_next_part(enc, &p)) {
      fprintf(stderr, "FAIL: multi-part next_part %zu failed\n", i);
      goto cleanup;
    }
    ur_wipe_and_free_str(p);
    bool expected_done = (i + 1 == seq_len);
    if (ur_encoder_is_complete(enc) != expected_done) {
      fprintf(stderr, "FAIL: multi-part is_complete=%d after %zu/%zu\n",
              ur_encoder_is_complete(enc), i + 1, seq_len);
      goto cleanup;
    }
  }
  // Fountain part past seq_len keeps is_complete true.
  char *extra = NULL;
  if (!ur_encoder_next_part(enc, &extra) || !ur_encoder_is_complete(enc)) {
    fprintf(stderr, "FAIL: multi-part fountain emission/is_complete\n");
    ur_wipe_and_free_str(extra);
    goto cleanup;
  }
  ur_wipe_and_free_str(extra);
  ok = true;

cleanup:
  ur_decoder_free(dec);
  ur_wipe_and_free_str(part2);
  ur_wipe_and_free_str(part);
  ur_encoder_free(enc);
  return ok;
}

int main(int argc, char *argv[]) {
  if (argc > 1)
    return run_test_suite(argc, argv, "UR Envelope API", TEST_CASES_DIR,
                          ".UR_fragments.txt", test_file);

  ASSERT(ur_decoder_received_parts_count(NULL) == 0,
         "received_parts_count(NULL) == 0");
  ASSERT(ur_decoder_estimated_percent_complete(NULL) == 0.0f,
         "estimated_percent_complete(NULL) == 0.0");
  ASSERT(ur_decoder_estimated_percent_complete_weighted(NULL) == 0.0f,
         "estimated_percent_complete_weighted(NULL) == 0.0");
  ASSERT(test_encoder_completeness(),
         "single- and multi-part encoder completeness");

  int rc = test_finish("UR Envelope API (unit)");
  rc |= run_test_suite(argc, argv, "UR Envelope API (fixtures)", TEST_CASES_DIR,
                       ".UR_fragments.txt", test_file);
  return rc;
}
