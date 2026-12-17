/*
 * test_ur_descriptors.c
 *
 * Validation and fail-closed tests for crypto-hdkey, crypto-keypath,
 * crypto-coininfo, crypto-output, crypto-account, and descriptor text parsing.
 */

#include "test_harness.h"
#include "test_utils.h"
#include "test_vectors.h"
#include "types/cbor_decoder.h"
#include "types/cbor_encoder.h"
#include "types/output.h"
#include "utils.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ABSENT UINT64_MAX

static const uint8_t PUBKEY[33] = {
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0,
    0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d,
    0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98};
static const uint8_t CHAIN_CODE[32] = {
    1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

static void map_put(cbor_value_t *map, uint64_t key, cbor_value_t *value) {
  if (!cbor_map_set(map, cbor_value_new_unsigned_int(key), value))
    abort();
}

static void array_push(cbor_value_t *array, cbor_value_t *item) {
  if (!cbor_array_append(array, item))
    abort();
}

// #6.304({1: [index, hardened, ...]}); UINT64_MAX stands for the wildcard.
static cbor_value_t *keypath_item(const uint64_t *index, const bool *hardened,
                                  size_t count) {
  cbor_value_t *components = cbor_value_new_array();
  for (size_t i = 0; i < count; i++) {
    array_push(components, index[i] == UINT64_MAX
                               ? cbor_value_new_array()
                               : cbor_value_new_unsigned_int(index[i]));
    array_push(components, cbor_value_new_bool(hardened[i]));
  }
  cbor_value_t *map = cbor_value_new_map();
  map_put(map, 1, components);
  return cbor_value_new_tag(CRYPTO_KEYPATH_TAG, map);
}

// An hd-key map for [deadbeef/84'/0'/0']xpub/0/*, for tests to alter.
static cbor_value_t *hdkey_map(void) {
  static const uint64_t origin[] = {84, 0, 0};
  static const bool origin_hardened[] = {true, true, true};
  static const uint64_t children[] = {0, UINT64_MAX};
  static const bool children_hardened[] = {false, false};

  cbor_value_t *map = cbor_value_new_map();
  map_put(map, 3, cbor_value_new_bytes(PUBKEY, sizeof(PUBKEY)));
  map_put(map, 4, cbor_value_new_bytes(CHAIN_CODE, sizeof(CHAIN_CODE)));
  cbor_value_t *origin_path = keypath_item(origin, origin_hardened, 3);
  map_put(cbor_value_get_tag_content(origin_path), 2,
          cbor_value_new_unsigned_int(0xdeadbeef));
  map_put(map, 6, origin_path);
  map_put(map, 7, keypath_item(children, children_hardened, 2));
  return map;
}

typedef enum { REJECTED, NOT_RENDERED, RENDERED } hdkey_outcome_t;

static hdkey_outcome_t decode_wpkh(cbor_value_t *map, char **descriptor) {
  cbor_value_t *item = cbor_value_new_tag(
      SCRIPT_EXPR_WPKH, cbor_value_new_tag(CRYPTO_HDKEY_TAG, map));
  size_t len = 0;
  uint8_t *cbor = cbor_encode(item, &len);
  cbor_value_free(item);
  output_data_t *output = cbor ? output_from_cbor(cbor, len) : NULL;
  free(cbor);
  if (!output)
    return REJECTED;
  char *rendered = output_descriptor(output, true);
  output_free(output);
  if (descriptor)
    *descriptor = rendered;
  else
    free(rendered);
  return rendered ? RENDERED : NOT_RENDERED;
}

static void test_hdkey_fields_fail_closed(void) {
  test_section("hdkey_fields_fail_closed");

  char *descriptor = NULL;
  ASSERT(decode_wpkh(hdkey_map(), &descriptor) == RENDERED && descriptor &&
             strncmp(descriptor, "wpkh([deadbeef/84'/0'/0']xpub", 29) == 0 &&
             strstr(descriptor, "/0/*)#"),
         "well-formed key renders with origin and children");
  free(descriptor);

  cbor_value_t *map = hdkey_map();
  map_put(map, 4, cbor_value_new_bytes(CHAIN_CODE, 31));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "31-byte chain code rejected");

  map = hdkey_map();
  map_put(map, 4, cbor_value_new_unsigned_int(7));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "non-bytes chain code rejected");

  cbor_value_t *no_chain = cbor_value_new_map();
  map_put(no_chain, 3, cbor_value_new_bytes(PUBKEY, sizeof(PUBKEY)));
  ASSERT(decode_wpkh(no_chain, NULL) == NOT_RENDERED,
         "key without chain code is not rendered as an xpub");

  static const uint64_t odd_index[] = {0};
  static const bool odd_hardened[] = {false};
  map = hdkey_map();
  cbor_value_t *odd = keypath_item(odd_index, odd_hardened, 1);
  array_push(get_map_value(cbor_value_get_tag_content(odd), 1),
             cbor_value_new_unsigned_int(1));
  map_put(map, 7, odd);
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "malformed children path rejected, not dropped");

  map = hdkey_map();
  map_put(
      map, 6,
      cbor_value_new_tag(CRYPTO_KEYPATH_TAG, cbor_value_new_unsigned_int(7)));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "malformed origin rejected, not dropped");

  map = hdkey_map();
  map_put(map, 8, cbor_value_new_unsigned_int(0x100000000ull));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "parent fingerprint above 32 bits rejected");

  map = hdkey_map();
  map_put(map, 2, cbor_value_new_bool(true));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "is-private key rejected");

  map = hdkey_map();
  map_put(map, 2, cbor_value_new_bytes(CHAIN_CODE, 32));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "legacy bytes field on hdkey key 2 rejected");

  map = hdkey_map();
  map_put(map, 1, cbor_value_new_unsigned_int(1));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "non-bool is-master rejected");

  map = hdkey_map();
  cbor_value_t *wrong_kp = cbor_value_new_map();
  map_put(wrong_kp, 1, cbor_value_new_array());
  map_put(map, 6, cbor_value_new_tag(999, wrong_kp));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "wrong CBOR tag on hdkey origin rejected");

  map = hdkey_map();
  static const uint64_t wc_idx[] = {UINT64_MAX};
  static const bool wc_hard[] = {false};
  map_put(map, 6, keypath_item(wc_idx, wc_hard, 1));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "wildcard in CBOR hdkey origin rejected");

  uint8_t private_data[33] = {0};
  memcpy(private_data + 1, CHAIN_CODE, 32);
  map = hdkey_map();
  map_put(map, 3, cbor_value_new_bytes(private_data, sizeof(private_data)));
  ASSERT(decode_wpkh(map, NULL) == NOT_RENDERED,
         "private key-data is not rendered as an xpub");

  map = hdkey_map();
  map_put(map, 3, cbor_value_new_bytes(PUBKEY + 1, 32));
  ASSERT(decode_wpkh(map, NULL) == NOT_RENDERED,
         "32-byte key-data is not rendered as an xpub");
}

static cbor_value_t *hdkey_map_with_origin(const uint64_t *index,
                                           size_t count) {
  static const bool hardened[] = {true, true, true, true};
  cbor_value_t *map = hdkey_map();
  cbor_value_t *origin = keypath_item(index, hardened, count);
  map_put(cbor_value_get_tag_content(origin), 2,
          cbor_value_new_unsigned_int(0xdeadbeef));
  map_put(map, 6, origin);
  return map;
}

static void test_keypath_components_fail_closed(void) {
  test_section("keypath_components_fail_closed");

  cbor_value_t *range = cbor_value_new_array();
  array_push(range, cbor_value_new_unsigned_int(0));
  array_push(range, cbor_value_new_unsigned_int(99));
  cbor_value_t *components = cbor_value_new_array();
  array_push(components, range);
  array_push(components, cbor_value_new_bool(false));
  cbor_value_t *children = cbor_value_new_map();
  map_put(children, 1, components);
  cbor_value_t *map = hdkey_map();
  map_put(map, 7, cbor_value_new_tag(CRYPTO_KEYPATH_TAG, children));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "child range rejected, not read as a wildcard");

  const uint64_t truncating[] = {0x100000000ull + 84, 0, 0};
  ASSERT(decode_wpkh(hdkey_map_with_origin(truncating, 3), NULL) == REJECTED,
         "index above 32 bits rejected, not truncated");

  const uint64_t hardened_range[] = {0x80000000ull, 0, 0};
  ASSERT(decode_wpkh(hdkey_map_with_origin(hardened_range, 3), NULL) ==
             REJECTED,
         "index at 2^31 rejected");

  map = hdkey_map();
  cbor_value_t *origin = get_map_value(map, 6);
  map_put(cbor_value_get_tag_content(origin), 2,
          cbor_value_new_unsigned_int(0x100000000ull));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "source fingerprint above 32 bits rejected");

  map = hdkey_map();
  origin = get_map_value(map, 6);
  map_put(cbor_value_get_tag_content(origin), 2,
          cbor_value_new_bytes(PUBKEY, 4));
  ASSERT(decode_wpkh(map, NULL) == REJECTED,
         "non-integer source fingerprint rejected");

  map = hdkey_map();
  origin = get_map_value(map, 6);
  map_put(cbor_value_get_tag_content(origin), 3,
          cbor_value_new_unsigned_int(256));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "depth above 255 rejected");

  char *descriptor = NULL;
  if (decode_wpkh(hdkey_map(), &descriptor) == RENDERED && descriptor) {
    const char *at = strstr(descriptor, "/84'/");
    size_t prefix = at ? (size_t)(at - descriptor) + 1 : 0;
    char *hash = strchr(descriptor, '#');
    if (hash)
      *hash = '\0';
    char mutated[512];
    snprintf(mutated, sizeof(mutated), "%.*s2147483648%s", (int)prefix,
             descriptor, at ? at + 3 : "");
    output_data_t *parsed = output_from_descriptor_string(mutated);
    ASSERT(at && !parsed, "descriptor index at 2^31 rejected");
    output_free(parsed);
    snprintf(mutated, sizeof(mutated), "%.*s2147483647%s", (int)prefix,
             descriptor, at ? at + 3 : "");
    parsed = output_from_descriptor_string(mutated);
    ASSERT(at && parsed, "descriptor index 2^31 - 1 accepted");
    output_free(parsed);
  } else {
    ASSERT(false, "rendered reference descriptor");
  }
  free(descriptor);

  ASSERT(keypath_new(NULL, 0, NULL, 256) == NULL &&
             keypath_new(NULL, 0, NULL, -2) == NULL,
         "keypath_new rejects out-of-range depth");
}

static bool descriptor_parses(const char *descriptor) {
  output_data_t *output = output_from_descriptor_string(descriptor);
  bool ok = output != NULL;
  output_free(output);
  return ok;
}

static bool descriptor_key_accepted(const char *origin, const char *key) {
  char descriptor[256];
  snprintf(descriptor, sizeof(descriptor), "wpkh([3442193e/%s]%s/0/*)", origin,
           key);
  return descriptor_parses(descriptor);
}

static void test_descriptor_key_versions(void) {
  test_section("descriptor_key_versions");
  ASSERT(descriptor_key_accepted("84'/0'/0'", TEST_XPUB_84), "xpub accepted");
  ASSERT(descriptor_key_accepted("84'/1'/0'", TEST_TPUB_84), "tpub accepted");

  static const struct {
    const char *origin, *key, *what;
  } rejected[] = {
      {"84'/0'/0'",
       "xprv9y1w5rTFDjHkpZKmdXjpBQZp4qzU84TYce9nNtM9rGGSeRmGo7wTu5vGUJ8CMqB8s3j"
       "KdHyr9hwMiWDnEYHbh9J5iZ6D7wHkdwCYGH4HjaV",
       "xprv rejected"},
      {"84'/1'/0'",
       "tprv8ggPT9EgUnMNjDnkCGJSNNAat6MNuaRorS1dA6QKfndgUwinbZU2DRNzquHE2RHvdeU"
       "qdNu4AUHFMGCpkVWQ3Rn1A8BJAT9hxmUQMudcPGi",
       "tprv rejected"},
      {"84'/0'/0'",
       "zpub6qfp6hKyMTw1jdnUQGr4xihYxp7rQmAPp67pk4YYAcZBdRisqyaqh1Z2N1RVCNtEVW6"
       "c4eLuPZctjUx3QVBQEQPFNaR5uvumrzUbGRQ8voQ",
       "unknown version (zpub) rejected"},
      {"84'/0'/0'",
       "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKdT4No2RXeY"
       "DhWjVNpXnvEKgtCy6HdrvRY6LzFxhKCMgywoYZTV",
       "04-prefixed key-data rejected"},
      {"84'/0'/0'",
       "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKVGUT1KjGnB"
       "KXk6mpTgpKwma8Cn9SztFEZQayG6oZo5n2QBEa3f",
       "00-prefixed (private) key-data under xpub version rejected"},
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++)
    ASSERT(!descriptor_key_accepted(rejected[i].origin, rejected[i].key),
           rejected[i].what);
}

static cbor_value_t *coin_info_map(uint64_t type, uint64_t network) {
  cbor_value_t *info = cbor_value_new_map();
  if (type != ABSENT)
    map_put(info, 1, cbor_value_new_unsigned_int(type));
  if (network != ABSENT)
    map_put(info, 2, cbor_value_new_unsigned_int(network));
  return info;
}

static cbor_value_t *coin_info(uint64_t type, uint64_t network) {
  return cbor_value_new_tag(CRYPTO_COININFO_TAG, coin_info_map(type, network));
}

static void test_use_info(void) {
  test_section("use_info");

  char *descriptor = NULL;
  cbor_value_t *map = hdkey_map();
  map_put(map, 5, coin_info(ABSENT, 1));
  ASSERT(decode_wpkh(map, &descriptor) == RENDERED && descriptor &&
             strstr(descriptor, "']tpub"),
         "testnet use_info gives a tpub on a coin 0' path");
  free(descriptor);

  descriptor = NULL;
  map = hdkey_map();
  map_put(map, 5, coin_info(0, 0));
  ASSERT(decode_wpkh(map, &descriptor) == RENDERED && descriptor &&
             strstr(descriptor, "']xpub"),
         "BTC mainnet use_info gives an xpub");
  free(descriptor);

  struct {
    cbor_value_t *use_info;
    const char *what;
  } rejected[] = {
      {coin_info(60, ABSENT), "non-BTC coin type rejected"},
      {coin_info(ABSENT, 2), "unknown network rejected"},
      {coin_info_map(ABSENT, 1), "untagged coin-info rejected"},
      {cbor_value_new_tag(CRYPTO_KEYPATH_TAG, coin_info_map(ABSENT, 1)),
       "coin-info under another tag rejected"},
      {cbor_value_new_tag(CRYPTO_COININFO_TAG, cbor_value_new_unsigned_int(1)),
       "coin-info that is not a map rejected"},
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++) {
    map = hdkey_map();
    map_put(map, 5, rejected[i].use_info);
    ASSERT(decode_wpkh(map, NULL) == REJECTED, rejected[i].what);
  }

  cbor_value_t *info = coin_info_map(ABSENT, ABSENT);
  map_put(info, 2, cbor_value_new_bytes(PUBKEY, 1));
  map = hdkey_map();
  map_put(map, 5, cbor_value_new_tag(CRYPTO_COININFO_TAG, info));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "non-integer network rejected");

  info = coin_info_map(ABSENT, ABSENT);
  map_put(info, 1, cbor_value_new_bytes(PUBKEY, 1));
  map = hdkey_map();
  map_put(map, 5, cbor_value_new_tag(CRYPTO_COININFO_TAG, info));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "non-integer coin type rejected");

  static const uint8_t TESTNET[] = {0x05, 0xd9, 0x01, 0x31, 0xa1, 0x02, 0x01};
  static const uint8_t MAINNET[] = {0x05, 0xd9, 0x01, 0x31, 0xa1, 0x02, 0x00};
  static const uint8_t COININFO_TAG[] = {0xd9, 0x01, 0x31};
  static const struct {
    const char *origin, *key;
    const uint8_t *expected;
    size_t expected_len;
    const char *what;
  } encoded[] = {
      {"84'/1'/0'", TEST_TPUB_84, TESTNET, sizeof(TESTNET),
       "tpub text encodes testnet use_info"},
      {"84'/0'/0'", TEST_XPUB_84, NULL, 0,
       "xpub text on a coin 0' path leaves mainnet implicit"},
      {"84'/1'/0'", TEST_XPUB_84, MAINNET, sizeof(MAINNET),
       "xpub text on a coin 1' path encodes mainnet use_info"},
  };
  for (size_t i = 0; i < sizeof(encoded) / sizeof(encoded[0]); i++) {
    char text[256];
    snprintf(text, sizeof(text), "wpkh([3442193e/%s]%s/0/*)", encoded[i].origin,
             encoded[i].key);
    size_t len = 0;
    uint8_t *cbor = test_descriptor_to_cbor(text, &len);
    ASSERT(cbor && (encoded[i].expected
                        ? buf_contains(cbor, len, encoded[i].expected,
                                       encoded[i].expected_len)
                        : !buf_contains(cbor, len, COININFO_TAG,
                                        sizeof(COININFO_TAG))),
           encoded[i].what);
    free(cbor);
  }
}

static cbor_value_t *hdkey_map_unsourced(uint64_t depth) {
  static const uint64_t origin[] = {84, 0, 0};
  static const bool hardened[] = {true, true, true};
  cbor_value_t *map = hdkey_map();
  cbor_value_t *path = keypath_item(origin, hardened, 3);
  if (depth != ABSENT)
    map_put(cbor_value_get_tag_content(path), 3,
            cbor_value_new_unsigned_int(depth));
  map_put(map, 6, path);
  return map;
}

static cbor_value_t *account_output(uint64_t script, cbor_value_t *hdkey) {
  return cbor_value_new_tag(
      CRYPTO_OUTPUT_TAG,
      cbor_value_new_tag(script, cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey)));
}

static uint8_t *account_cbor(cbor_value_t *outputs, uint64_t mfp, size_t *len) {
  cbor_value_t *account = cbor_value_new_map();
  if (mfp != ABSENT)
    map_put(account, 1, cbor_value_new_unsigned_int(mfp));
  map_put(account, 2, outputs);
  uint8_t *cbor = cbor_encode(account, len);
  cbor_value_free(account);
  return cbor;
}

static char *decode_account(cbor_value_t *hdkey, uint64_t mfp) {
  cbor_value_t *outputs = cbor_value_new_array();
  array_push(outputs, account_output(SCRIPT_EXPR_WPKH, hdkey));
  size_t len = 0;
  uint8_t *cbor = account_cbor(outputs, mfp, &len);
  char *descriptor =
      cbor ? output_descriptor_from_cbor_account(cbor, len) : NULL;
  free(cbor);
  return descriptor;
}

static void test_account_master_fingerprint(void) {
  test_section("account_master_fingerprint");

  char *descriptor = decode_account(hdkey_map_unsourced(ABSENT), 0x12345678);
  ASSERT(str_has_prefix(descriptor, "wpkh([12345678/84'/0'/0']xpub"),
         "origin without source fingerprint takes master fingerprint");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), 0xdeadbeef);
  ASSERT(str_has_prefix(descriptor, "wpkh([deadbeef/84'/0'/0']xpub"),
         "origin naming master fingerprint is kept");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), 0x12345678);
  ASSERT(!descriptor, "origin naming another fingerprint is refused");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), ABSENT);
  ASSERT(!descriptor, "account without master fingerprint is refused");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), 0x100000000ull);
  ASSERT(!descriptor, "master fingerprint above 32 bits is refused");
  free(descriptor);

  descriptor = decode_account(hdkey_map_unsourced(5), 0x12345678);
  ASSERT(str_has_prefix(descriptor, "wpkh(xpub"),
         "partial origin path is not given master fingerprint");
  free(descriptor);

  descriptor = decode_account(hdkey_map_unsourced(3), 0x12345678);
  ASSERT(str_has_prefix(descriptor, "wpkh([12345678/84'/0'/0']xpub"),
         "origin whose depth matches its length takes master fingerprint");
  free(descriptor);
}

static char **decode_account_outputs(cbor_value_t *outputs, size_t *count) {
  size_t len = 0;
  uint8_t *cbor = account_cbor(outputs, 0x12345678, &len);
  char **descriptors =
      cbor ? output_descriptors_from_cbor_account(cbor, len, count) : NULL;
  free(cbor);
  return descriptors;
}

static char *decode_account_multisig(const char *desc, unsigned unsourced,
                                     uint64_t mfp) {
  output_data_t *output = output_from_descriptor_string(desc);
  if (!output)
    return NULL;
  multi_key_data_t *mk = output->crypto_key.multi_key;
  for (size_t i = 0; i < mk->hd_key_count; i++) {
    if (unsourced & (1u << i))
      safe_free(mk->hd_keys[i]->origin->source_fingerprint);
  }
  size_t out_len = 0;
  uint8_t *out_cbor = output_to_cbor(output, &out_len);
  output_free(output);
  cbor_value_t *out_val = out_cbor ? cbor_decode(out_cbor, out_len) : NULL;
  free(out_cbor);
  cbor_value_t *outputs = cbor_value_new_array();
  if (out_val)
    array_push(outputs, cbor_value_new_tag(CRYPTO_OUTPUT_TAG, out_val));
  size_t acc_len = 0;
  uint8_t *acc = account_cbor(outputs, mfp, &acc_len);
  char *rendered =
      acc ? output_descriptor_from_cbor_account(acc, acc_len) : NULL;
  free(acc);
  return rendered;
}

static void test_account_outputs(void) {
  test_section("account_outputs");

  size_t count = 99;
  cbor_value_t *outputs = cbor_value_new_array();
  array_push(outputs,
             account_output(SCRIPT_EXPR_PKH, hdkey_map_unsourced(ABSENT)));
  array_push(outputs,
             account_output(SCRIPT_EXPR_WPKH, hdkey_map_unsourced(ABSENT)));
  char **descriptors = decode_account_outputs(outputs, &count);
  ASSERT(descriptors && count == 2 &&
             str_has_prefix(descriptors[0], "pkh([12345678/84'/0'/0']xpub") &&
             str_has_prefix(descriptors[1], "wpkh([12345678/84'/0'/0']xpub"),
         "every output decodes, in order, with master fingerprint");
  output_descriptors_free(descriptors, count);

  count = 99;
  outputs = cbor_value_new_array();
  cbor_value_t *bad = hdkey_map_unsourced(ABSENT);
  map_put(bad, 4, cbor_value_new_bytes(CHAIN_CODE, 31));
  array_push(outputs, account_output(SCRIPT_EXPR_PKH, bad));
  array_push(outputs,
             account_output(SCRIPT_EXPR_WPKH, hdkey_map_unsourced(ABSENT)));
  size_t len = 0;
  uint8_t *cbor = account_cbor(outputs, 0x12345678, &len);
  descriptors = output_descriptors_from_cbor_account(cbor, len, &count);
  ASSERT(descriptors && count == 2 && !descriptors[0] &&
             str_has_prefix(descriptors[1], "wpkh([12345678/84'/0'/0']xpub"),
         "undecodable output is NULL and the rest still decode");
  output_descriptors_free(descriptors, count);
  char *first = output_descriptor_from_cbor_account(cbor, len);
  ASSERT(!first, "first-output call fails when output 0 does");
  free(first);
  free(cbor);

  count = 99;
  descriptors = decode_account_outputs(cbor_value_new_array(), &count);
  ASSERT(descriptors && count == 0, "empty outputs array gives count 0");
  output_descriptors_free(descriptors, count);

  count = 99;
  cbor_value_t *item = cbor_value_new_tag(
      SCRIPT_EXPR_WPKH, cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey_map()));
  cbor = cbor_encode(item, &len);
  cbor_value_free(item);
  descriptors = output_descriptors_from_cbor_account(cbor, len, &count);
  ASSERT(!descriptors && count == 0, "non-account input gives NULL");
  free(cbor);

  count = 99;
  outputs = cbor_value_new_array();
  array_push(outputs, account_output(SCRIPT_EXPR_WPKH, hdkey_map()));
  cbor = account_cbor(outputs, ABSENT, &len);
  descriptors = output_descriptors_from_cbor_account(cbor, len, &count);
  ASSERT(!descriptors && count == 0,
         "account without master fingerprint gives NULL");
  free(cbor);

  // Multisig inside crypto-account.
  char desc[512];
  snprintf(desc, sizeof(desc),
           "wsh(sortedmulti(2,[3442193e/84'/1'/0']%s/0/*,"
           "[08c3586c/84'/1'/0']%s/1/*))",
           TEST_TPUB_84, TEST_TPUB_84);
  char *rendered = decode_account_multisig(desc, 0, 0x3442193eu);
  ASSERT(str_has_prefix(rendered, desc),
         "multi-device multisig in crypto-account decodes");
  free(rendered);

  rendered = decode_account_multisig(desc, 0, 0x11111111u);
  ASSERT(!rendered,
         "multisig in crypto-account with no matching cosigner is refused");
  free(rendered);

  rendered = decode_account_multisig(desc, 1u << 0, 0x3442193eu);
  ASSERT(!rendered,
         "cosigner without fingerprint does not stand in beside foreign one");
  free(rendered);

  char desc3[768];
  snprintf(desc3, sizeof(desc3),
           "wsh(sortedmulti(2,[3442193e/84'/1'/0']%s/0/*,"
           "[08c3586c/84'/1'/0']%s/1/*,[aabbccdd/84'/1'/0']%s/2/*))",
           TEST_TPUB_84, TEST_TPUB_84, TEST_TPUB_84);
  rendered = decode_account_multisig(desc3, 1u << 2, 0x3442193eu);
  ASSERT(!rendered,
         "no fingerprint inherited in multisig with a foreign cosigner");
  free(rendered);

  char own[512];
  snprintf(own, sizeof(own),
           "wsh(sortedmulti(2,[3442193e/84'/1'/0']%s/0/*,"
           "[3442193e/84'/1'/0']%s/1/*))",
           TEST_TPUB_84, TEST_TPUB_84);
  rendered = decode_account_multisig(desc, 3u, 0x3442193eu);
  ASSERT(str_has_prefix(rendered, own),
         "single-seed multisig origins inherit master fingerprint");
  free(rendered);
}

static char *descriptor_roundtrip(const char *descriptor) {
  size_t len = 0;
  uint8_t *cbor = test_descriptor_to_cbor(descriptor, &len);
  char *rendered =
      cbor ? test_decode_and_render_output(cbor, len, false) : NULL;
  free(cbor);
  return rendered;
}

static void test_keypath_lengths(void) {
  test_section("keypath_lengths");

  char text[512];
  snprintf(text, sizeof(text), "wpkh([3442193e]%s/84'/0'/0'/0/*)",
           TEST_XPUB_MASTER);
  char *rendered = descriptor_roundtrip(text);
  ASSERT(rendered && strcmp(rendered, text) == 0,
         "fingerprint-only origin round-trips through CBOR");
  free(rendered);

  char *descriptor = NULL;
  cbor_value_t *map = hdkey_map();
  cbor_value_t *origin = keypath_item(NULL, NULL, 0);
  map_put(cbor_value_get_tag_content(origin), 2,
          cbor_value_new_unsigned_int(0xdeadbeef));
  map_put(map, 6, origin);
  ASSERT(decode_wpkh(map, &descriptor) == RENDERED &&
             str_has_prefix(descriptor, "wpkh([deadbeef]xpub"),
         "empty origin path with fingerprint renders as [fingerprint]");
  free(descriptor);

  static uint64_t index[KEYPATH_MAX_COMPONENTS + 1];
  static bool hardened[KEYPATH_MAX_COMPONENTS + 1];
  for (size_t length = KEYPATH_MAX_COMPONENTS;
       length <= KEYPATH_MAX_COMPONENTS + 1; length++) {
    map = hdkey_map();
    origin = keypath_item(index, hardened, length);
    map_put(cbor_value_get_tag_content(origin), 2,
            cbor_value_new_unsigned_int(0xdeadbeef));
    map_put(map, 6, origin);
    if (length <= KEYPATH_MAX_COMPONENTS)
      ASSERT(decode_wpkh(map, NULL) == RENDERED, "255-component path accepted");
    else
      ASSERT(decode_wpkh(map, NULL) == REJECTED, "256-component path rejected");
  }

  static const char HEAD[] = "wpkh([3442193e";
  char long_text[sizeof(HEAD) + 2 * (KEYPATH_MAX_COMPONENTS + 1) +
                 sizeof(TEST_XPUB_84) + 2];
  char *end = long_text;
  memcpy(end, HEAD, sizeof(HEAD) - 1);
  end += sizeof(HEAD) - 1;
  for (size_t i = 0; i <= KEYPATH_MAX_COMPONENTS; i++) {
    *end++ = '/';
    *end++ = '0';
  }
  *end++ = ']';
  memcpy(end, TEST_XPUB_84, sizeof(TEST_XPUB_84) - 1);
  end += sizeof(TEST_XPUB_84) - 1;
  *end++ = ')';
  *end = '\0';
  ASSERT(!descriptor_parses(long_text),
         "256-component path in descriptor text rejected");

  memmove(long_text + sizeof(HEAD) - 1, long_text + sizeof(HEAD) + 1,
          strlen(long_text + sizeof(HEAD) + 1) + 1);
  ASSERT(descriptor_parses(long_text),
         "255-component path in descriptor text accepted");
}

static void test_descriptor_text_strict(void) {
  test_section("descriptor_text_strict");

  static const char BASE[] = "wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*)";
  static const char *const accepted[] = {
      BASE,
      "wpkh([3442193e/84h/0h/0h]" TEST_XPUB_84 "/0/*)",
      "wpkh([3442193E/84'/0'/0']" TEST_XPUB_84 ")",
      "wpkh(" TEST_XPUB_84 "/0/*)",
      "sh(wsh(multi(1,[3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*," TEST_XPUB_84
      ")))",
  };
  for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++)
    ASSERT(descriptor_parses(accepted[i]), accepted[i]);

  static const struct {
    const char *text, *what;
  } rejected[] = {
      {"wpkh([3442193e/84'/0'/0'5]" TEST_XPUB_84 "/0/*)",
       "digits after hardened index"},
      {"wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0*)",
       "wildcard glued to index"},
      {"wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/*5)",
       "index glued to wildcard"},
      {"wpkh([3442193e/84'//0']" TEST_XPUB_84 "/0/*)", "empty path component"},
      {"wpkh([3442193e/84'/0'/0'/]" TEST_XPUB_84 "/0/*)",
       "origin path ending in '/'"},
      {"wpkh([3442193e/]" TEST_XPUB_84 "/0/*)", "origin '/' without a path"},
      {"wpkh([3442193e84'/0'/0']" TEST_XPUB_84 "/0/*)",
       "origin path without '/'"},
      {"wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*/)",
       "children path ending in '/'"},
      {"wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*", "missing ')'"},
      {"wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*))", "extra ')'"},
      {"sh(wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*)",
       "one ')' for two expressions"},
      {"wpkh([3442193e/84'/0'/0']" TEST_XPUB_84 "/0/*)x",
       "text after last ')'"},
      {"wsh(multi(," TEST_TPUB_84 "," TEST_TPUB_84 "))",
       "missing multi threshold"},
      {"wsh(multi(0," TEST_TPUB_84 "))", "zero multi threshold"},
      {"wsh(multi(3," TEST_TPUB_84 "," TEST_TPUB_84 "))",
       "multi threshold exceeding key count"},
      {"wsh(multi(2," TEST_TPUB_84 ",not-a-valid-key))",
       "invalid key inside multi"},
      {"pkh([65fb43fe/4294967296]" TEST_TPUB_84 ")",
       "origin index >= 2^32 rejected"},
      {"pkh([65fb43fe/44'/1'/0']" TEST_TPUB_84 "/4294967296)",
       "child index >= 2^32 rejected"},
      {"pkh([65fb43fe/44'/1'/0']" TEST_TPUB_84 "/4294967296h)",
       "hardened child index >= 2^32 rejected"},
      {"wsh(multi(1" TEST_XPUB_84 "," TEST_XPUB_84 "))",
       "no comma after threshold"},
      {"wsh(multi(1," TEST_XPUB_84 "," TEST_XPUB_84 ",))",
       "comma after last key"},
      {"wsh(multi(1," TEST_XPUB_84 ",," TEST_XPUB_84 "))",
       "empty key between commas"},
      {"wsh(multi(1,))", "multi without keys"},
      {"wpkh(pkh(" TEST_XPUB_84 "))", "key expression inside key expression"},
      {"multi(wpkh(" TEST_XPUB_84 "))", "multi around another expression"},
      {"wsh(wpkh(" TEST_XPUB_84 "))", "wpkh inside wsh"},
      {"sh(tr(" TEST_XPUB_84 "))", "tr inside sh"},
      {"wsh(sh(pkh(" TEST_XPUB_84 ")))", "sh inside wsh"},
      {"sh(" TEST_XPUB_84 ")", "sh around a bare key"},
      {"addr(" TEST_XPUB_84 ")", "addr around a key"},
      {"wpkh(" TEST_XPUB_84 TEST_XPUB_84 ")", "key text longer than an xpub"},
      {"wpkh([3442193e/84'/*]" TEST_XPUB_84 "/0/*)",
       "wildcard in descriptor origin text rejected"},
      {"wpkh([3442193e/84H/0H/0H]" TEST_XPUB_84 "/0/*)",
       "uppercase H hardened marker rejected"},
  };
  for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++)
    ASSERT(!descriptor_parses(rejected[i].text), rejected[i].what);

  // Checksum verification.
  output_data_t *output = output_from_descriptor_string(BASE);
  char *checked = output ? output_descriptor(output, true) : NULL;
  char *unchecked = output ? output_descriptor(output, false) : NULL;
  output_free(output);
  ASSERT(unchecked && strcmp(unchecked, BASE) == 0 && !strchr(unchecked, '#'),
         "output_descriptor(..., false) omits checksum");
  free(unchecked);

  size_t len = checked ? strlen(checked) : 0;
  ASSERT(len > 9 && checked[len - 9] == '#' && descriptor_parses(checked),
         "correct checksum accepted");
  if (len > 9) {
    checked[6] = '4';
    ASSERT(!descriptor_parses(checked), "checksum of another body rejected");
    checked[len - 9] = '\0';
    ASSERT(descriptor_parses(checked), "  -> which parses without it");
    checked[len - 9] = '#';
    checked[6] = '3';

    checked[len - 1] = checked[len - 1] == 'q' ? 'p' : 'q';
    ASSERT(!descriptor_parses(checked), "wrong checksum rejected");
    checked[len - 1] = '\0';
    ASSERT(!descriptor_parses(checked), "7-character checksum rejected");
    checked[len - 8] = '\0';
    ASSERT(!descriptor_parses(checked), "empty checksum rejected");
  }
  free(checked);

  // Deeply nested script-expression prefix DoS.
  char deep[2048];
  size_t n = 0;
  for (int i = 0; i < 400; i++) {
    memcpy(deep + n, "sh(", 3);
    n += 3;
  }
  deep[n] = '\0';
  ASSERT(!descriptor_parses(deep), "deeply nested script prefixes rejected");

  // NULL multi_key on KEY_TYPE_MULTI.
  output_data_t *empty_multi = output_new();
  if (empty_multi) {
    empty_multi->key_type = KEY_TYPE_MULTI;
    empty_multi->crypto_key.multi_key = NULL;
  }
  ASSERT(empty_multi && output_descriptor(empty_multi, true) == NULL,
         "output_descriptor handles NULL multi_key safely");
  output_free(empty_multi);
}

static bool nesting_decodes(uint64_t outer, uint64_t inner) {
  cbor_value_t *item = cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey_map());
  if (inner)
    item = cbor_value_new_tag(inner, item);
  item = cbor_value_new_tag(outer, item);
  size_t len = 0;
  uint8_t *cbor = cbor_encode(item, &len);
  cbor_value_free(item);
  output_data_t *output = cbor ? output_from_cbor(cbor, len) : NULL;
  bool ok = output != NULL;
  free(cbor);
  output_free(output);
  return ok;
}

static void test_script_nesting(void) {
  test_section("script_nesting");
  ASSERT(nesting_decodes(SCRIPT_EXPR_WPKH, 0), "wpkh(key) accepted");
  ASSERT(nesting_decodes(SCRIPT_EXPR_TR, 0), "tr(key) accepted");
  ASSERT(nesting_decodes(SCRIPT_EXPR_SH, SCRIPT_EXPR_WPKH),
         "sh(wpkh(key)) accepted");
  ASSERT(nesting_decodes(SCRIPT_EXPR_WSH, SCRIPT_EXPR_PKH),
         "wsh(pkh(key)) accepted");
  ASSERT(nesting_decodes(SCRIPT_EXPR_SH, SCRIPT_EXPR_COSIGNER),
         "sh(cosigner(key)) accepted");

  ASSERT(!nesting_decodes(SCRIPT_EXPR_WPKH, SCRIPT_EXPR_PKH),
         "wpkh(pkh(key)) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_MULTI, SCRIPT_EXPR_WPKH),
         "multi(wpkh(key)) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_WSH, SCRIPT_EXPR_WPKH),
         "wsh(wpkh(key)) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_WSH, SCRIPT_EXPR_SH),
         "wsh(sh(key)) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_SH, SCRIPT_EXPR_TR),
         "sh(tr(key)) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_SH, 0), "sh(key) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_ADDR, 0), "addr(key) rejected");
  ASSERT(!nesting_decodes(SCRIPT_EXPR_RAW, 0), "raw(key) rejected");
}

// #6.401(#6.406({1: 1, 2: [hdkey, ...]})) with `key_count` keys.
static bool multi_decodes(size_t key_count) {
  cbor_value_t *keys = cbor_value_new_array();
  for (size_t i = 0; i < key_count; i++)
    array_push(keys, cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey_map()));
  cbor_value_t *multi = cbor_value_new_map();
  map_put(multi, 1, cbor_value_new_unsigned_int(1));
  map_put(multi, 2, keys);
  cbor_value_t *item = cbor_value_new_tag(
      SCRIPT_EXPR_WSH, cbor_value_new_tag(SCRIPT_EXPR_MULTI, multi));
  size_t len = 0;
  uint8_t *cbor = cbor_encode(item, &len);
  cbor_value_free(item);
  output_data_t *output = cbor ? output_from_cbor(cbor, len) : NULL;
  bool ok = output != NULL;
  free(cbor);
  output_free(output);
  return ok;
}

static void test_multi_key_count(void) {
  test_section("multi_key_count");
  ASSERT(multi_decodes(1), "CBOR multi with one key accepted");
  ASSERT(!multi_decodes(0), "CBOR multi with an empty key array rejected");
}

static void test_bare_xpub_keeps_its_key(void) {
  test_section("bare_xpub_keeps_its_key");
  char text[256];
  snprintf(text, sizeof(text), "wpkh(%s/0/*)", TEST_XPUB_84);
  char *rendered = descriptor_roundtrip(text);
  output_data_t *before = output_from_descriptor_string(text);
  output_data_t *after =
      rendered ? output_from_descriptor_string(rendered) : NULL;
  ASSERT(before && after, "xpub without origin round-trips");
  if (before && after) {
    const hd_key_data_t *a = before->crypto_key.hd_key;
    const hd_key_data_t *b = after->crypto_key.hd_key;
    ASSERT(a->key_len == 33 && b->key_len == 33 &&
               memcmp(a->key, b->key, 33) == 0 &&
               memcmp(a->chain_code, b->chain_code, 32) == 0 &&
               a->network == b->network,
           "  -> keeps same public key, chain code, and network");
    ASSERT(strcmp(rendered, text) != 0 && strstr(rendered, "/0/*)"),
           "  -> renders as different xpub text without depth/child number");
  }
  output_free(after);
  output_free(before);
  free(rendered);
}

int main(void) {
  test_hdkey_fields_fail_closed();
  test_keypath_components_fail_closed();
  test_descriptor_key_versions();
  test_use_info();
  test_account_master_fingerprint();
  test_account_outputs();
  test_keypath_lengths();
  test_descriptor_text_strict();
  test_script_nesting();
  test_multi_key_count();
  test_bare_xpub_keeps_its_key();
  return test_finish("UR Descriptors");
}
