/*
 * test_ur_cbor.c
 *
 * CBOR decoder/encoder ambiguity and rejection tests, plus simple-type
 * (bytes, psbt, bip39) edge cases.
 */

#include "test_harness.h"
#include "types/bip39.h"
#include "types/bytes_type.h"
#include "types/cbor_decoder.h"
#include "types/psbt.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void test_simple_type_null_and_readonly(void) {
  test_section("simple_type_null_and_readonly");
  ASSERT(bytes_from_cbor(NULL, 0) == NULL,
         "bytes_from_cbor(NULL, 0) returns NULL");
  ASSERT(bytes_from_cbor(NULL, 100) == NULL,
         "bytes_from_cbor(NULL, 100) returns NULL");
  uint8_t buf[1] = {0};
  ASSERT(bytes_from_cbor(buf, 0) == NULL,
         "bytes_from_cbor(buf, 0) returns NULL");

  char *words[] = {(char *)"abandon"};
  bip39_data_t *b = bip39_new(words, 1, "en");
  registry_item_t *ri = b ? bip39_to_registry_item(b) : NULL;
  size_t out_len = 0;
  uint8_t *cbor = ri ? registry_item_to_cbor(ri, &out_len) : NULL;
  ASSERT(b && ri && cbor == NULL,
         "registry_item_to_cbor fails safely when to_data_item is NULL");
  free(cbor);
  free(ri);
  bip39_free(b);
}

static void test_malformed_cbor(void) {
  test_section("malformed_cbor");
  uint8_t truncated_len[] = {0x58};
  ASSERT(bytes_from_cbor(truncated_len, sizeof(truncated_len)) == NULL,
         "rejects CBOR with missing length byte");

  uint8_t len_overrun[] = {0x58, 0x20};
  ASSERT(bytes_from_cbor(len_overrun, sizeof(len_overrun)) == NULL,
         "rejects CBOR with length exceeding buffer");

  uint8_t wrong_type[] = {0x80};
  ASSERT(bytes_from_cbor(wrong_type, sizeof(wrong_type)) == NULL,
         "rejects CBOR with wrong major type for bytes");

  uint8_t psbt_trailing[] = {0x41, 0x00, 0x00};
  ASSERT(psbt_from_cbor(psbt_trailing, sizeof(psbt_trailing)) == NULL,
         "psbt_from_cbor rejects trailing bytes");
}

static void test_empty_bytes_cbor_roundtrip(void) {
  test_section("empty_bytes_cbor_roundtrip");
  bytes_data_t *b = bytes_new(NULL, 0);
  ASSERT(b != NULL, "bytes_new accepts an empty payload");

  size_t cbor_len = 0;
  uint8_t *cbor = b ? bytes_to_cbor(b, &cbor_len) : NULL;
  bytes_free(b);
  ASSERT(cbor != NULL && cbor_len == 1 && cbor[0] == 0x40,
         "empty Bytes encodes to 0x40");

  bytes_data_t *back = cbor ? bytes_from_cbor(cbor, cbor_len) : NULL;
  ASSERT(back != NULL, "empty Bytes CBOR (0x40) decodes");
  if (back) {
    size_t len = 99;
    (void)bytes_get_data(back, &len);
    ASSERT(len == 0, "decoded empty Bytes has length 0");
    bytes_free(back);
  }
  free(cbor);
}

static void test_bytes_raw_limit(void) {
  test_section("bytes_raw_limit");
  size_t len = BYTES_RAW_MAX_LEN + 1;
  uint8_t *data = calloc(len, 1);
  size_t cbor_len = 0;
  uint8_t *cbor = data ? bytes_raw_to_cbor(data, len - 1, &cbor_len) : NULL;
  ASSERT(cbor != NULL && cbor_len == 1024u * 1024u,
         "payload of BYTES_RAW_MAX_LEN encodes to exactly 1 MiB");
  free(cbor);
  cbor = data ? bytes_raw_to_cbor(data, len, &cbor_len) : NULL;
  ASSERT(cbor == NULL, "payload over BYTES_RAW_MAX_LEN is rejected");
  free(cbor);
  free(data);
}

static void test_cbor_ambiguity_rejected(void) {
  test_section("cbor_ambiguity_rejected");

  const uint8_t words[] = {0xa1, 0x01, 0x81, 0x61, 'a'};
  bip39_data_t *bip39 = bip39_from_cbor(words, sizeof(words));
  ASSERT(bip39 != NULL, "well-formed map decodes");
  bip39_free(bip39);

  const uint8_t repeated[] = {0xa2, 0x01, 0x81, 0x61, 'a',
                              0x01, 0x81, 0x61, 'b'};
  ASSERT(bip39_from_cbor(repeated, sizeof(repeated)) == NULL,
         "repeated map key rejected");

  const uint8_t trailing[] = {0xa1, 0x01, 0x81, 0x61, 'a', 0x00};
  ASSERT(bip39_from_cbor(trailing, sizeof(trailing)) == NULL,
         "trailing bytes after item rejected");

  const uint8_t embedded_nul[] = {0xa1, 0x01, 0x81, 0x63, 'a', 0x00, 'b'};
  ASSERT(bip39_from_cbor(embedded_nul, sizeof(embedded_nul)) == NULL,
         "text string with embedded NUL rejected");

  const uint8_t dup_str_key[] = {0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02};
  cbor_value_t *dup_val = cbor_decode(dup_str_key, sizeof(dup_str_key));
  ASSERT(dup_val == NULL, "repeated string map key rejected");
  cbor_value_free(dup_val);

  const uint8_t dup_map_key[] = {0xa2, 0xa2, 0x01, 0x02, 0x03, 0x04, 0x00,
                                 0xa2, 0x03, 0x04, 0x01, 0x02, 0x00};
  dup_val = cbor_decode(dup_map_key, sizeof(dup_map_key));
  ASSERT(dup_val == NULL, "reordered map-valued key rejected as a repeat");
  cbor_value_free(dup_val);

  const uint8_t two_map_keys[] = {0xa2, 0xa2, 0x01, 0x02, 0x03, 0x04, 0x00,
                                  0xa2, 0x03, 0x04, 0x01, 0x05, 0x07};
  const uint8_t reordered_key[] = {0xa2, 0x01, 0x05, 0x03, 0x04};
  const uint8_t absent_key[] = {0xa2, 0x01, 0x05, 0x03, 0x06};
  cbor_value_t *map_val = cbor_decode(two_map_keys, sizeof(two_map_keys));
  cbor_value_t *key_val = cbor_decode(reordered_key, sizeof(reordered_key));
  cbor_value_t *absent_val = cbor_decode(absent_key, sizeof(absent_key));
  ASSERT(map_val != NULL, "map-valued keys differing in one value accepted");
  cbor_value_t *found =
      (map_val && key_val) ? cbor_map_get(map_val, key_val) : NULL;
  ASSERT(found && cbor_value_get_uint(found) == 7,
         "lookup finds a map-valued key written in another order");
  ASSERT(map_val && absent_val && cbor_map_get(map_val, absent_val) == NULL,
         "lookup misses a map-valued key with a different entry");
  cbor_value_free(absent_val);
  cbor_value_free(key_val);
  cbor_value_free(map_val);

  // 10 arrays of 500 1-byte ints = 5011 nodes > 4096.
  uint8_t bomb[1 + 10 * (3 + 500)];
  size_t pos = 0;
  bomb[pos++] = 0x8a;
  for (int i = 0; i < 10; i++) {
    bomb[pos++] = 0x99;
    bomb[pos++] = 0x01;
    bomb[pos++] = 0xf4;
    memset(bomb + pos, 0x00, 500);
    pos += 500;
  }
  cbor_value_t *bomb_val = cbor_decode(bomb, pos);
  ASSERT(bomb_val == NULL, "CBOR payload exceeding global node cap rejected");
  cbor_value_free(bomb_val);
}

int main(void) {
  test_simple_type_null_and_readonly();
  test_malformed_cbor();
  test_empty_bytes_cbor_roundtrip();
  test_bytes_raw_limit();
  test_cbor_ambiguity_rejected();
  return test_finish("UR CBOR");
}
