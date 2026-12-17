/*
 * test_ur_PSBT_encoder.c
 *
 * Reads .psbt.bin fixtures, encodes to crypto-psbt CBOR and UR fragments,
 * decodes back, and verifies the PSBT bytes match.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/psbt.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

#define TEST_CASES_DIR "tests/test_cases/PSBTs"

static bool test_file(const char *filepath) {
  size_t orig_len = 0;
  uint8_t *orig = read_binary_file(filepath, &orig_len);
  psbt_data_t *psbt = NULL;
  psbt_data_t *decoded = NULL;
  uint8_t *cbor = NULL;
  uint8_t *rt_cbor = NULL;
  size_t cbor_len = 0, rt_len = 0;
  bool ok = false;

  if (!orig) {
    fprintf(stderr, "FAIL: cannot read %s\n", filepath);
    goto cleanup;
  }

  psbt = psbt_new(orig, orig_len);
  cbor = psbt ? psbt_to_cbor(psbt, &cbor_len) : NULL;
  if (!psbt || !cbor) {
    fprintf(stderr, "FAIL: psbt_to_cbor failed for %s\n", filepath);
    goto cleanup;
  }

  if (!ur_roundtrip_cbor("crypto-psbt", cbor, cbor_len, 200, &rt_cbor, &rt_len))
    goto cleanup;

  decoded = psbt_from_cbor(rt_cbor, rt_len);
  if (!decoded) {
    fprintf(stderr, "FAIL: psbt_from_cbor failed after roundtrip\n");
    goto cleanup;
  }

  size_t dec_len = 0;
  const uint8_t *dec_data = psbt_get_data(decoded, &dec_len);
  ok = assert_bytes_equal(orig, orig_len, dec_data, dec_len, "roundtrip PSBT");

cleanup:
  psbt_free(decoded);
  ur_wipe_and_free(rt_cbor, rt_len);
  ur_wipe_and_free(cbor, cbor_len);
  psbt_free(psbt);
  free(orig);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Encoder (PSBT)", TEST_CASES_DIR,
                        ".psbt.bin", test_file);
}
