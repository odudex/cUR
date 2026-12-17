/*
 * test_ur_output_descriptor_roundtrip.c
 *
 * Round-trips every .descriptor.txt fixture through:
 *   descriptor -> output_from_descriptor_string -> output_to_cbor
 *              -> ur_encoder -> ur_decoder -> output_from_cbor
 *              -> output_descriptor -> compare with input.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CASES_DIR "tests/test_cases/output"

static bool test_file(const char *filepath) {
  char *descriptor = read_text_file_first_line(filepath);
  uint8_t *cbor = NULL;
  uint8_t *rt_cbor = NULL;
  char *rendered = NULL;
  size_t cbor_len = 0, rt_len = 0;
  bool ok = false;

  if (!descriptor) {
    fprintf(stderr, "FAIL: cannot read %s\n", filepath);
    goto cleanup;
  }

  cbor = test_descriptor_to_cbor(descriptor, &cbor_len);
  if (!cbor || cbor_len == 0) {
    fprintf(stderr, "FAIL: failed to parse/encode %s\n", descriptor);
    goto cleanup;
  }

  if (!ur_roundtrip_cbor("crypto-output", cbor, cbor_len, 200, &rt_cbor,
                         &rt_len))
    goto cleanup;

  rendered = test_decode_and_render_output(rt_cbor, rt_len, true);
  if (!rendered || strcmp(descriptor, rendered) != 0) {
    fprintf(stderr,
            "FAIL: descriptor mismatch\n  input:     %s\n  roundtrip: %s\n",
            descriptor, rendered ? rendered : "(NULL)");
    goto cleanup;
  }
  ok = true;

cleanup:
  ur_wipe_and_free_str(rendered);
  ur_wipe_and_free(rt_cbor, rt_len);
  ur_wipe_and_free(cbor, cbor_len);
  free(descriptor);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Output Descriptor Roundtrip",
                        TEST_CASES_DIR, ".descriptor.txt", test_file);
}
