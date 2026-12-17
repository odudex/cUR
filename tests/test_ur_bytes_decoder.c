/*
 * test_ur_bytes_decoder.c
 *
 * Decodes .UR_fragments.txt fixtures under tests/test_cases/bytes and checks
 * the payload against the matching .bin or .decoded.txt file.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/bytes_type.h"
#include "ur_decoder.h"
#include <stdio.h>
#include <stdlib.h>

#define TEST_CASES_DIR "tests/test_cases/bytes"

static uint8_t *read_expected_bytes(const char *filepath, size_t *out_len) {
  char path[1024];
  if (replace_suffix(filepath, ".UR_fragments.txt", ".bin", path,
                     sizeof(path))) {
    uint8_t *data = read_binary_file(path, out_len);
    if (data)
      return data;
  }
  if (replace_suffix(filepath, ".UR_fragments.txt", ".decoded.txt", path,
                     sizeof(path)))
    return read_binary_file(path, out_len);
  return NULL;
}

static bool test_file(const char *filepath) {
  size_t expected_len = 0;
  uint8_t *expected = read_expected_bytes(filepath, &expected_len);
  ur_decoder_t *dec = NULL;
  bytes_data_t *bytes = NULL;
  bool ok = false;

  if (!expected) {
    fprintf(stderr, "FAIL: missing .bin or .decoded.txt for %s\n", filepath);
    goto cleanup;
  }

  dec = ur_decode_file_fragments(filepath, "bytes");
  if (!dec)
    goto cleanup;

  ur_result_t *res = ur_decoder_get_result(dec);
  bytes = bytes_from_cbor(res->cbor_data, res->cbor_len);
  if (!bytes) {
    fprintf(stderr, "FAIL: bytes_from_cbor failed for %s\n", filepath);
    goto cleanup;
  }

  size_t actual_len = 0;
  const uint8_t *actual = bytes_get_data(bytes, &actual_len);
  ok = assert_bytes_equal(expected, expected_len, actual, actual_len,
                          "bytes data");

cleanup:
  bytes_free(bytes);
  ur_decoder_free(dec);
  free(expected);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Decoder (bytes)", TEST_CASES_DIR,
                        ".UR_fragments.txt", test_file);
}
