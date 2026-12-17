/*
 * test_ur_account_descriptor_decoder.c
 *
 * Decodes .UR_fragments.txt fixtures under tests/test_cases/account and checks
 * output_descriptors_from_cbor_account() (all outputs in order) and
 * output_descriptor_from_cbor_account() (first output) against .descriptor.txt.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/output.h"
#include "ur_decoder.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CASES_DIR "tests/test_cases/account"

static bool check_outputs(const uint8_t *cbor, size_t len, char **expected,
                          size_t expected_count) {
  bool ok = true;
  char *first = output_descriptor_from_cbor_account(cbor, len);
  if (!first || strcmp(first, expected[0]) != 0) {
    fprintf(stderr, "FAIL: first output mismatch: %s\n",
            first ? first : "(NULL)");
    ok = false;
  }
  ur_wipe_and_free_str(first);

  size_t count = 0;
  char **all = output_descriptors_from_cbor_account(cbor, len, &count);
  if (!all || count != expected_count) {
    fprintf(stderr, "FAIL: output count mismatch (expected %zu, got %zu)\n",
            expected_count, count);
    output_descriptors_free(all, count);
    return false;
  }
  for (size_t i = 0; i < count; i++) {
    if (!all[i] || strcmp(all[i], expected[i]) != 0) {
      fprintf(stderr,
              "FAIL: output %zu mismatch\n  expected: %s\n  actual:   %s\n", i,
              expected[i], all[i] ? all[i] : "(NULL)");
      ok = false;
    }
  }
  output_descriptors_free(all, count);
  return ok;
}

static bool test_file(const char *filepath) {
  char expected_path[1024];
  size_t expected_count = 0;
  char **expected = NULL;
  ur_decoder_t *dec = NULL;
  bool ok = false;

  if (!replace_suffix(filepath, ".UR_fragments.txt", ".descriptor.txt",
                      expected_path, sizeof(expected_path)))
    goto cleanup;

  expected = read_lines_from_file(expected_path, &expected_count);
  if (!expected || expected_count == 0) {
    fprintf(stderr, "FAIL: no expected descriptors in %s\n", expected_path);
    goto cleanup;
  }

  dec = ur_decode_file_fragments(filepath, "crypto-account");
  if (!dec)
    goto cleanup;

  ur_result_t *res = ur_decoder_get_result(dec);
  ok = check_outputs(res->cbor_data, res->cbor_len, expected, expected_count);

cleanup:
  ur_decoder_free(dec);
  free_lines(expected, expected_count);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Decoder (crypto-account)",
                        TEST_CASES_DIR, ".UR_fragments.txt", test_file);
}
