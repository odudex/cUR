/*
 * test_ur_cbor.c
 *
 * CBOR decoder/encoder ambiguity and rejection tests, plus simple-type
 * (bytes, psbt, bip39) edge cases.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "types/bip39.h"
#include "types/bytes_type.h"
#include "types/cbor_decoder.h"
#include "types/cbor_encoder.h"
#include "types/psbt.h"
#include "utils.h"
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

  // Duplicate and distinct byte-string map keys.
  const uint8_t dup_bytes_key[] = {0xa2, 0x42, 1, 2, 0x01, 0x42, 1, 2, 0x02};
  ASSERT(cbor_decode(dup_bytes_key, sizeof(dup_bytes_key)) == NULL,
         "repeated byte-string map key rejected");
  const uint8_t two_bytes_keys[] = {0xa2, 0x42, 1, 2, 0x05, 0x42, 1, 3, 0x09};
  cbor_value_t *bm = cbor_decode(two_bytes_keys, sizeof(two_bytes_keys));
  const uint8_t bk_raw[] = {1, 3};
  cbor_value_t *bk = cbor_value_new_bytes(bk_raw, 2);
  cbor_value_t *bf = (bm && bk) ? cbor_map_get(bm, bk) : NULL;
  ASSERT(bf && cbor_value_get_uint(bf) == 9,
         "distinct byte-string map keys accepted and found");
  cbor_value_free(bk);
  cbor_value_free(bm);

  // Duplicate and distinct array map keys.
  const uint8_t dup_arr_key[] = {0xa2, 0x82, 1, 2, 0x00, 0x82, 1, 2, 0x01};
  ASSERT(cbor_decode(dup_arr_key, sizeof(dup_arr_key)) == NULL,
         "repeated array map key rejected");
  const uint8_t three_arr_keys[] = {0xa3, 0x82, 1, 2,    0x03, 0x82,
                                    1,    3,    4, 0x81, 1,    0x07};
  cbor_value_t *am = cbor_decode(three_arr_keys, sizeof(three_arr_keys));
  cbor_value_t *ak = cbor_value_new_array();
  bool pushed = ak && cbor_array_append(ak, cbor_value_new_unsigned_int(1)) &&
                cbor_array_append(ak, cbor_value_new_unsigned_int(3));
  cbor_value_t *af = (am && pushed) ? cbor_map_get(am, ak) : NULL;
  ASSERT(af && cbor_value_get_uint(af) == 4,
         "distinct array map keys accepted and found");
  cbor_value_free(ak);
  cbor_value_free(am);
}

static void test_cbor_string_encode_and_get_data(void) {
  test_section("cbor_string_encode_and_get_data");
  size_t out_len = 0;
  ASSERT(urtypes_cbor_encoder_get_data(NULL, &out_len) == NULL,
         "get_data(NULL, &len) == NULL");

  static const char *const strings[] = {"", "hello", "abandon"};
  for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); i++) {
    cbor_value_t *val = cbor_value_new_string(strings[i]);
    urtypes_cbor_encoder_t *enc = urtypes_cbor_encoder_new();
    ASSERT(val && enc && urtypes_cbor_encoder_encode(enc, val),
           "encodes CBOR string");
    ASSERT(urtypes_cbor_encoder_get_data(enc, NULL) == NULL,
           "get_data(enc, NULL) == NULL");
    uint8_t *raw = urtypes_cbor_encoder_get_data(enc, &out_len);
    size_t slen = strlen(strings[i]);
    ASSERT(raw && out_len == 1 + slen && raw[0] == (uint8_t)(0x60 | slen),
           "encoded CBOR string has expected header and length");
    cbor_value_t *dec = raw ? cbor_decode(raw, out_len) : NULL;
    ASSERT(dec && cbor_value_get_type(dec) == CBOR_TYPE_STRING &&
               strcmp(cbor_value_get_string(dec), strings[i]) == 0,
           "CBOR string round-trips");
    cbor_value_free(dec);
    ur_wipe_and_free(raw, out_len);
    urtypes_cbor_encoder_free(enc);
    cbor_value_free(val);
  }
}

static void test_bip39_and_registry(void) {
  test_section("bip39_and_registry");
  // 24-word mnemonic with lang="en".
  static const char *const w24[24] = {
      "abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
      "abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
      "abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
      "abandon", "abandon", "abandon", "abandon", "abandon", "art"};
  cbor_value_t *map = cbor_value_new_map();
  cbor_value_t *arr = cbor_value_new_array();
  bool ok = map && arr;
  for (size_t i = 0; ok && i < 24; i++)
    ok = cbor_array_append(arr, cbor_value_new_string(w24[i]));
  ok = ok && cbor_map_set(map, cbor_value_new_unsigned_int(1), arr) &&
       cbor_map_set(map, cbor_value_new_unsigned_int(2),
                    cbor_value_new_string("en"));
  size_t len = 0;
  uint8_t *cbor = ok ? cbor_encode(map, &len) : NULL;
  cbor_value_free(map);

  bip39_data_t *b = cbor ? bip39_from_cbor(cbor, len) : NULL;
  size_t wc = 0;
  char **words = b ? bip39_get_words(b, &wc) : NULL;
  ASSERT(b && words && wc == 24 && strcmp(words[0], "abandon") == 0 &&
             strcmp(words[23], "art") == 0 && b->lang &&
             strcmp(b->lang, "en") == 0,
         "24-word BIP39 with lang decodes");
  bip39_free(b);
  ur_wipe_and_free(cbor, len);

  // Invalid BIP39 shapes and NULL args.
  ASSERT(bip39_new(NULL, 1, NULL) == NULL, "bip39_new rejects NULL words");
  char *one[] = {(char *)"art"};
  ASSERT(bip39_new(one, 0, NULL) == NULL, "bip39_new rejects 0 words");
  bip39_data_t *no_lang = bip39_new(one, 1, NULL);
  ASSERT(no_lang && no_lang->lang == NULL, "bip39_new accepts NULL lang");
  ASSERT(bip39_get_words(NULL, &wc) == NULL, "bip39_get_words(NULL) == NULL");
  ASSERT(bip39_get_words(no_lang, NULL) == NULL,
         "bip39_get_words(..., NULL) == NULL");

  static const uint8_t not_map[] = {0x80};
  static const uint8_t empty_words[] = {0xa1, 0x01, 0x80};
  static const uint8_t non_str_word[] = {0xa1, 0x01, 0x81, 0x05};
  static const uint8_t tagged_map[] = {0xd9, 0x01, 0x2d, 0xa1,
                                       0x01, 0x81, 0x61, 'a'};
  ASSERT(bip39_from_cbor(not_map, sizeof(not_map)) == NULL,
         "bip39 rejects non-map");
  ASSERT(bip39_from_cbor(empty_words, sizeof(empty_words)) == NULL,
         "bip39 rejects empty word array");
  ASSERT(bip39_from_cbor(non_str_word, sizeof(non_str_word)) == NULL,
         "bip39 rejects non-string word");
  ASSERT(bip39_from_cbor(tagged_map, sizeof(tagged_map)) == NULL,
         "bip39 rejects tagged map");

  // Registry item wrappers for bip39, bytes, psbt.
  registry_item_t *bri = bip39_to_registry_item(no_lang);
  ASSERT(bri && bip39_from_registry_item(bri) == no_lang,
         "bip39_from_registry_item unwraps matching type");
  ASSERT(bip39_from_registry_item(NULL) == NULL,
         "bip39_from_registry_item(NULL) == NULL");
  ASSERT(bytes_from_registry_item(bri) == NULL,
         "bytes_from_registry_item rejects wrong type");
  free(bri);
  bip39_free(no_lang);

  static const uint8_t sample[] = {0xde, 0xad, 0xbe, 0xef};
  bytes_data_t *bd = bytes_new(sample, sizeof(sample));
  registry_item_t *byri = bytes_to_registry_item(bd);
  ASSERT(byri && bytes_from_registry_item(byri) == bd &&
             bytes_from_registry_item(NULL) == NULL &&
             bip39_from_registry_item(byri) == NULL,
         "bytes registry item unwrap checks type");
  cbor_value_t *bdi = bytes_to_data_item(byri);
  ASSERT(bdi && cbor_value_get_type(bdi) == CBOR_TYPE_BYTES,
         "bytes_to_data_item produces CBOR bytes");
  cbor_value_free(bdi);
  free(byri);
  bytes_free(bd);

  psbt_data_t *pd = psbt_new(sample, sizeof(sample));
  registry_item_t *pri = psbt_to_registry_item(pd);
  ASSERT(pri && psbt_from_registry_item(pri) == pd &&
             psbt_from_registry_item(NULL) == NULL,
         "psbt registry item unwrap succeeds");
  cbor_value_t *pdi = psbt_to_data_item(pri);
  ASSERT(pdi && cbor_value_get_type(pdi) == CBOR_TYPE_BYTES,
         "psbt_to_data_item produces CBOR bytes");
  registry_item_t *pri_back = psbt_from_data_item(pdi);
  ASSERT(pri_back && psbt_from_registry_item(pri_back) != NULL &&
             psbt_from_data_item(NULL) == NULL,
         "psbt_from_data_item decodes back and rejects NULL");
  if (pri_back)
    psbt_free(psbt_from_registry_item(pri_back));
  free(pri_back);
  cbor_value_free(pdi);
  free(pri);
  psbt_free(pd);

  // bytes_raw_to_cbor matches bytes_to_cbor across 1-, 2-, and 3-byte heads.
  static const size_t lens[] = {0, 1, 23, 24, 255, 256};
  uint8_t buf[256];
  for (size_t i = 0; i < sizeof(buf); i++)
    buf[i] = (uint8_t)i;
  for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
    size_t l = lens[i], l1 = 0, l2 = 0;
    bytes_data_t *obj = bytes_new(l ? buf : NULL, l);
    uint8_t *c1 = obj ? bytes_to_cbor(obj, &l1) : NULL;
    uint8_t *c2 = bytes_raw_to_cbor(l ? buf : NULL, l, &l2);
    ASSERT(c1 && c2 && assert_bytes_equal(c1, l1, c2, l2, "bytes_raw_to_cbor"),
           "bytes_raw_to_cbor matches bytes_to_cbor across head sizes");
    free(c1);
    free(c2);
    bytes_free(obj);
  }
}

int main(void) {
  test_simple_type_null_and_readonly();
  test_malformed_cbor();
  test_empty_bytes_cbor_roundtrip();
  test_bytes_raw_limit();
  test_cbor_ambiguity_rejected();
  test_cbor_string_encode_and_get_data();
  test_bip39_and_registry();
  return test_finish("UR CBOR");
}
