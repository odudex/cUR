#ifndef URTYPES_OUTPUT_H
#define URTYPES_OUTPUT_H

#include "hd_key.h"
#include "multi_key.h"
#include "registry.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Output tag number
#define CRYPTO_OUTPUT_TAG 308

// Account tag number (for helper function)
#define CRYPTO_ACCOUNT_TAG 311

// Account UR type name. Account has no registry_type_t (it is decoded via the
// output helper), so bindings source the canonical name from here instead of
// hardcoding a literal.
#define CRYPTO_ACCOUNT_TYPE_NAME "crypto-account"

// Script expression tags (from BCR-2020-010)
#define SCRIPT_EXPR_ADDR 307
#define SCRIPT_EXPR_SH 400
#define SCRIPT_EXPR_WSH 401
#define SCRIPT_EXPR_PK 402
#define SCRIPT_EXPR_PKH 403
#define SCRIPT_EXPR_WPKH 404
#define SCRIPT_EXPR_COMBO 405
#define SCRIPT_EXPR_MULTI 406
#define SCRIPT_EXPR_SORTEDMULTI 407
#define SCRIPT_EXPR_RAW 408
#define SCRIPT_EXPR_TR 409
#define SCRIPT_EXPR_COSIGNER 410

// Script expression structure
typedef struct {
  uint64_t tag;
  const char *expression;
} script_expression_t;

// Key type enum
typedef enum { KEY_TYPE_HD, KEY_TYPE_MULTI } key_type_t;

// Output type structure
typedef struct {
  script_expression_t **script_expressions;
  size_t script_expression_count;
  key_type_t key_type;
  union {
    hd_key_data_t *hd_key;
    multi_key_data_t *multi_key;
  } crypto_key;
} output_data_t;

// Output registry type
extern registry_type_t OUTPUT_TYPE;

// Create and destroy Output
UR_WARN_UNUSED_RESULT output_data_t *output_new(void);
void output_free(output_data_t *output);

// Registry item interface for Output
UR_WARN_UNUSED_RESULT registry_item_t *
output_to_registry_item(output_data_t *output);
output_data_t *output_from_registry_item(registry_item_t *item);

// CBOR conversion functions
UR_WARN_UNUSED_RESULT registry_item_t *
output_from_data_item(cbor_value_t *data_item);
UR_WARN_UNUSED_RESULT output_data_t *output_from_cbor(const uint8_t *cbor_data,
                                                      size_t len);
UR_WARN_UNUSED_RESULT cbor_value_t *output_to_data_item(output_data_t *output);
// The CBOR returned holds the output's keys: wipe it with ur_memzero() before
// freeing it.
UR_WARN_UNUSED_RESULT uint8_t *output_to_cbor(output_data_t *output,
                                              size_t *out_len);

// Parse descriptor string into output_data_t
UR_WARN_UNUSED_RESULT output_data_t *
output_from_descriptor_string(const char *descriptor);

// Generate output descriptor string. It holds the output's keys: wipe it with
// ur_memzero() before freeing it.
UR_WARN_UNUSED_RESULT char *output_descriptor(output_data_t *output,
                                              bool include_checksum);

// Decode every output of a crypto-account (BCR-2020-015) to descriptor text
// with checksum, in order. The account's master fingerprint (key 1) is
// required: origins without a source fingerprint take it, and an origin naming
// another fingerprint fails that output.
//
// A multisig output is the exception: its cosigners may name other
// fingerprints, provided one of them names the account's own. No fingerprint
// is inherited in that case, so a cosigner origin without one fails the output.
//
// Returns an array of *count entries, where an entry is NULL for an output
// that could not be decoded, so callers can show what was skipped. Choosing
// an output is the caller's decision. Returns NULL with *count = 0 when the
// input is not a crypto-account. Free with output_descriptors_free(), which
// wipes the descriptors first.
UR_WARN_UNUSED_RESULT char **
output_descriptors_from_cbor_account(const uint8_t *account_cbor, size_t len,
                                     size_t *count);
void output_descriptors_free(char **descriptors, size_t count);

// The first output of a crypto-account only, decoded as above; NULL if the
// account is malformed or its first output cannot be decoded. Kept for the
// bindings: use output_descriptors_from_cbor_account() to see every output.
// The caller frees the descriptor, and wipes it with ur_memzero() first.
UR_WARN_UNUSED_RESULT char *
output_descriptor_from_cbor_account(const uint8_t *account_cbor, size_t len);

// Script expression helpers
const script_expression_t *get_script_expression_by_tag(uint64_t tag);

#endif // URTYPES_OUTPUT_H
