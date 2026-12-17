/*
 * test_ur_PSBT_decoder.c
 *
 * Decodes .UR_fragments.txt fixtures under tests/test_cases/PSBTs, checks
 * ongoing decoder counters/progress, and compares against .psbt.bin.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/psbt.h"
#include "ur_decoder.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CASES_DIR "tests/test_cases/PSBTs"

static bool test_file(const char *filepath) {
  int count = 0;
  char **fragments = read_fragments_from_file(filepath, &count);
  char expected_path[1024];
  size_t expected_len = 0;
  uint8_t *expected = NULL;
  ur_decoder_t *dec = NULL;
  psbt_data_t *psbt = NULL;
  bool ok = false;

  if (!fragments || count == 0) {
    fprintf(stderr, "FAIL: no fragments in %s\n", filepath);
    goto cleanup;
  }
  if (!replace_suffix(filepath, ".UR_fragments.txt", ".psbt.bin", expected_path,
                      sizeof(expected_path)))
    goto cleanup;

  expected = read_binary_file(expected_path, &expected_len);
  if (!expected) {
    fprintf(stderr, "FAIL: cannot read %s\n", expected_path);
    goto cleanup;
  }

  dec = ur_decoder_new();
  if (!dec)
    goto cleanup;

  ur_decoder_state_t state = UR_DECODER_PROCESSING;
  size_t prev_processed = 0;
  for (int i = 0; i < count; i++) {
    state = ur_decoder_receive_part(dec, fragments[i]);
    if (ur_decoder_state_is_terminal(state))
      break;
    if (ur_decoder_state_is_error(state)) {
      fprintf(stderr, "FAIL: unexpected error %d at fragment %d\n", state, i);
      goto cleanup;
    }
    size_t processed = ur_decoder_processed_parts_count(dec);
    float pct = ur_decoder_estimated_percent_complete(dec);
    if (ur_decoder_expected_part_count(dec) == 0 ||
        processed < prev_processed || pct < 0.0f || pct > 0.99f) {
      fprintf(stderr, "FAIL: bad progress stats at fragment %d (pct=%.4f)\n", i,
              (double)pct);
      goto cleanup;
    }
    prev_processed = processed;
  }

  if (state != UR_DECODER_OK) {
    fprintf(stderr, "FAIL: decode ended in state %d\n", state);
    goto cleanup;
  }
  if (ur_decoder_estimated_percent_complete(dec) != 1.0f) {
    fprintf(stderr, "FAIL: completed decoder progress != 1.0\n");
    goto cleanup;
  }

  ur_result_t *res = ur_decoder_get_result(dec);
  if (!res || strcmp(res->type, "crypto-psbt") != 0) {
    fprintf(stderr, "FAIL: unexpected UR type '%s'\n",
            res ? res->type : "(NULL)");
    goto cleanup;
  }

  psbt = psbt_from_cbor(res->cbor_data, res->cbor_len);
  if (!psbt) {
    fprintf(stderr, "FAIL: psbt_from_cbor failed\n");
    goto cleanup;
  }

  size_t actual_len = 0;
  const uint8_t *actual = psbt_get_data(psbt, &actual_len);
  ok = assert_bytes_equal(expected, expected_len, actual, actual_len,
                          "PSBT bytes");

cleanup:
  psbt_free(psbt);
  ur_decoder_free(dec);
  free(expected);
  free_fragments(fragments, count);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Decoder (PSBT)", TEST_CASES_DIR,
                        ".UR_fragments.txt", test_file);
}
