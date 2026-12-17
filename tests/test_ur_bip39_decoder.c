/*
 * test_ur_bip39_decoder.c
 *
 * Decodes .UR.txt fixtures under tests/test_cases/bip39 and compares words
 * against the matching .words.txt file (one word per line).
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/bip39.h"
#include "ur_decoder.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CASES_DIR "tests/test_cases/bip39"

static bool test_file(const char *filepath) {
  char words_path[1024];
  size_t expected_count = 0;
  char **expected = NULL;
  ur_decoder_t *dec = NULL;
  bip39_data_t *bip39 = NULL;
  bool ok = false;

  if (!replace_suffix(filepath, ".UR.txt", ".words.txt", words_path,
                      sizeof(words_path)))
    goto cleanup;

  expected = read_lines_from_file(words_path, &expected_count);
  if (!expected || expected_count == 0) {
    fprintf(stderr, "FAIL: no expected words in %s\n", words_path);
    goto cleanup;
  }

  dec = ur_decode_file_fragments(filepath, "crypto-bip39");
  if (!dec)
    goto cleanup;

  ur_result_t *res = ur_decoder_get_result(dec);
  bip39 = bip39_from_cbor(res->cbor_data, res->cbor_len);
  if (!bip39) {
    fprintf(stderr, "FAIL: bip39_from_cbor failed\n");
    goto cleanup;
  }

  size_t count = 0;
  char **words = bip39_get_words(bip39, &count);
  if (!words || count != expected_count) {
    fprintf(stderr, "FAIL: word count mismatch (expected %zu, got %zu)\n",
            expected_count, count);
    goto cleanup;
  }

  for (size_t i = 0; i < count; i++) {
    if (strcmp(words[i], expected[i]) != 0) {
      fprintf(stderr, "FAIL: word %zu mismatch (expected '%s', got '%s')\n", i,
              expected[i], words[i]);
      goto cleanup;
    }
  }
  ok = true;

cleanup:
  bip39_free(bip39);
  ur_decoder_free(dec);
  free_lines(expected, expected_count);
  return ok;
}

int main(int argc, char *argv[]) {
  return run_test_suite(argc, argv, "UR Decoder (BIP39)", TEST_CASES_DIR,
                        ".UR.txt", test_file);
}
