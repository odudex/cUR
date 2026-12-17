/*
 * test_ur_bytes_encoder.c
 *
 * Encodes .bin and .decoded.txt fixtures under tests/test_cases/bytes via
 * bytes_to_cbor() and bytes_raw_to_cbor(), round-trips through UR, and checks
 * the decoded payload matches byte for byte.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/bytes_type.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

#define TEST_CASES_DIR "tests/test_cases/bytes"

static bool test_file(const char *filepath) {
  size_t orig_len = 0;
  uint8_t *orig = read_binary_file(filepath, &orig_len);
  bytes_data_t *bytes = NULL;
  bytes_data_t *decoded = NULL;
  uint8_t *cbor = NULL;
  uint8_t *raw_cbor = NULL;
  uint8_t *rt_cbor = NULL;
  size_t cbor_len = 0, raw_len = 0, rt_len = 0;
  bool ok = false;

  if (!orig) {
    fprintf(stderr, "FAIL: cannot read %s\n", filepath);
    goto cleanup;
  }

  bytes = bytes_new(orig, orig_len);
  cbor = bytes ? bytes_to_cbor(bytes, &cbor_len) : NULL;
  raw_cbor = bytes_raw_to_cbor(orig, orig_len, &raw_len);
  if (!bytes || !cbor || !raw_cbor) {
    fprintf(stderr, "FAIL: CBOR encode failed for %s\n", filepath);
    goto cleanup;
  }
  if (!assert_bytes_equal(cbor, cbor_len, raw_cbor, raw_len,
                          "bytes_to_cbor vs bytes_raw_to_cbor"))
    goto cleanup;

  if (!ur_roundtrip_cbor("bytes", cbor, cbor_len, 200, &rt_cbor, &rt_len))
    goto cleanup;

  decoded = bytes_from_cbor(rt_cbor, rt_len);
  if (!decoded) {
    fprintf(stderr, "FAIL: bytes_from_cbor failed after roundtrip\n");
    goto cleanup;
  }

  size_t dec_len = 0;
  const uint8_t *dec_data = bytes_get_data(decoded, &dec_len);
  ok = assert_bytes_equal(orig, orig_len, dec_data, dec_len, "roundtrip bytes");

cleanup:
  bytes_free(decoded);
  ur_wipe_and_free(rt_cbor, rt_len);
  ur_wipe_and_free(raw_cbor, raw_len);
  ur_wipe_and_free(cbor, cbor_len);
  bytes_free(bytes);
  free(orig);
  return ok;
}

int main(int argc, char *argv[]) {
  if (argc > 1)
    return run_test_suite(argc, argv, "UR Encoder (bytes)", TEST_CASES_DIR, "",
                          test_file);
  int rc = 0;
  rc |= run_test_suite(argc, argv, "UR Encoder (bytes .bin)", TEST_CASES_DIR,
                       ".bin", test_file);
  rc |= run_test_suite(argc, argv, "UR Encoder (bytes .decoded.txt)",
                       TEST_CASES_DIR, ".decoded.txt", test_file);
  return rc;
}
