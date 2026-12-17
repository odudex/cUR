/*
 * test_ur_output_decoder.c
 *
 * Decodes .UR_fragments.txt fixtures under tests/test_cases/output and checks
 * the rendered descriptor against the matching .descriptor.txt file.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "ur_decoder.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CASES_DIR "tests/test_cases/output"

static bool test_file(const char *filepath) {
  char expected_path[1024];
  char *expected = NULL;
  char *actual = NULL;
  ur_decoder_t *dec = NULL;
  bool ok = false;

  if (!replace_suffix(filepath, ".UR_fragments.txt", ".descriptor.txt",
                      expected_path, sizeof(expected_path)))
    goto cleanup;

  expected = read_text_file_first_line(expected_path);
  if (!expected) {
    fprintf(stderr, "FAIL: cannot read %s\n", expected_path);
    goto cleanup;
  }

  dec = ur_decode_file_fragments(filepath, "crypto-output");
  if (!dec)
    goto cleanup;

  ur_result_t *res = ur_decoder_get_result(dec);
  actual = test_decode_and_render_output(res->cbor_data, res->cbor_len, true);
  if (!actual || strcmp(actual, expected) != 0) {
    fprintf(stderr,
            "FAIL: descriptor mismatch\n  expected: %s\n  actual:   %s\n",
            expected, actual ? actual : "(NULL)");
    goto cleanup;
  }
  ok = true;

cleanup:
  free(actual);
  ur_decoder_free(dec);
  free(expected);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Decoder (crypto-output)",
                        TEST_CASES_DIR, ".UR_fragments.txt", test_file);
}
