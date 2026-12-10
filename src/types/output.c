#include "output.h"
#include "../sha256/sha256_compat.h"
#include "byte_buffer.h"
#include "cbor_decoder.h"
#include "cbor_encoder.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

// Output registry type (tag 308)
registry_type_t OUTPUT_TYPE = {.name = "crypto-output",
                               .tag = CRYPTO_OUTPUT_TAG};

// Script expression mapping (tag -> expression string)
static const script_expression_t SCRIPT_EXPRESSIONS[] = {
    {SCRIPT_EXPR_ADDR, "addr"},
    {SCRIPT_EXPR_SH, "sh"},
    {SCRIPT_EXPR_WSH, "wsh"},
    {SCRIPT_EXPR_PK, "pk"},
    {SCRIPT_EXPR_PKH, "pkh"},
    {SCRIPT_EXPR_WPKH, "wpkh"},
    {SCRIPT_EXPR_COMBO, "combo"},
    {SCRIPT_EXPR_MULTI, "multi"},
    {SCRIPT_EXPR_SORTEDMULTI, "sortedmulti"},
    {SCRIPT_EXPR_RAW, "raw"},
    {SCRIPT_EXPR_TR, "tr"},
    {SCRIPT_EXPR_COSIGNER, "cosigner"},
    {0, NULL} // Sentinel
};

const script_expression_t *get_script_expression_by_tag(uint64_t tag) {
  for (size_t i = 0; SCRIPT_EXPRESSIONS[i].expression != NULL; i++) {
    if (SCRIPT_EXPRESSIONS[i].tag == tag) {
      return &SCRIPT_EXPRESSIONS[i];
    }
  }
  return NULL;
}

// Create and destroy Output
output_data_t *output_new(void) {
  output_data_t *output = safe_malloc(sizeof(output_data_t));
  if (!output)
    return NULL;

  output->script_expressions = NULL;
  output->script_expression_count = 0;
  output->key_type = KEY_TYPE_HD;
  output->crypto_key.hd_key = NULL;

  return output;
}

void output_free(output_data_t *output) {
  if (!output)
    return;

  free(output->script_expressions);

  // Free the appropriate key type
  switch (output->key_type) {
  case KEY_TYPE_HD:
    hd_key_free(output->crypto_key.hd_key);
    break;
  case KEY_TYPE_MULTI:
    multi_key_free(output->crypto_key.multi_key);
    break;
  }

  free(output);
}

// Whether the script expressions nest the way a descriptor can: an optional
// sh, an optional wsh, then exactly one key expression. No expressions at all
// is a bare key. addr() and raw() take no key, so they have no place around
// one.
static UR_WARN_UNUSED_RESULT bool
script_expressions_nest(script_expression_t *const *expressions, size_t count) {
  if (count == 0)
    return true;

  size_t i = 0;
  bool in_sh = false, in_wsh = false;
  if (expressions[i]->tag == SCRIPT_EXPR_SH) {
    in_sh = true;
    i++;
  }
  if (i < count && expressions[i]->tag == SCRIPT_EXPR_WSH) {
    in_wsh = true;
    i++;
  }
  if (i + 1 != count)
    return false;

  switch (expressions[i]->tag) {
  case SCRIPT_EXPR_PK:
  case SCRIPT_EXPR_PKH:
  case SCRIPT_EXPR_MULTI:
  case SCRIPT_EXPR_SORTEDMULTI:
  case SCRIPT_EXPR_COSIGNER:
    return true;
  case SCRIPT_EXPR_WPKH:
    return !in_wsh;
  case SCRIPT_EXPR_COMBO:
  case SCRIPT_EXPR_TR:
    return !in_sh && !in_wsh;
  default:
    return false;
  }
}

// Parse Output from CBOR data item
registry_item_t *output_from_data_item(cbor_value_t *data_item) {
  if (!data_item)
    return NULL;

  output_data_t *output = output_new();
  if (!output)
    return NULL;

  // Parse script expressions by unwrapping tags
  cbor_value_t *tmp_item = data_item;
  script_expression_t **expressions = NULL;
  size_t expr_count = 0;

  // Collect script expression tags by unwrapping nested tags
  while (tmp_item && cbor_value_get_type(tmp_item) == CBOR_TYPE_TAG) {
    uint64_t tag = cbor_value_get_tag(tmp_item);
    const script_expression_t *expr = get_script_expression_by_tag(tag);

    if (expr) {
      // Add this expression to the list
      expr_count++;
      script_expression_t **new_exprs =
          safe_realloc(expressions, expr_count * sizeof(script_expression_t *));
      if (!new_exprs) {
        free(expressions);
        output_free(output);
        return NULL;
      }
      expressions = new_exprs;
      expressions[expr_count - 1] = (script_expression_t *)expr;

      // Unwrap to the next level
      tmp_item = cbor_value_get_tag_content(tmp_item);
    } else {
      // This tag is not a script expression, must be a key type tag
      break;
    }
  }

  output->script_expressions = expressions;
  output->script_expression_count = expr_count;

  if (!script_expressions_nest(expressions, expr_count)) {
    output_free(output);
    return NULL;
  }

  // Determine if this is a multisig output
  bool is_multi = false;
  if (expr_count > 0) {
    const script_expression_t *last_expr = expressions[expr_count - 1];
    if (strcmp(last_expr->expression, "multi") == 0 ||
        strcmp(last_expr->expression, "sortedmulti") == 0) {
      is_multi = true;
    }
  }

  // Get the innermost item (the actual key data)
  cbor_value_t *key_item = tmp_item;
  uint64_t key_tag = cbor_value_get_tag(key_item);

  // Parse the key based on type
  if (is_multi) {
    // Parse as MultiKey (map with threshold and keys)
    multi_key_data_t *multi_key = multi_key_from_data_item(key_item);
    if (!multi_key) {
      output_free(output);
      return NULL;
    }
    output->key_type = KEY_TYPE_MULTI;
    output->crypto_key.multi_key = multi_key;
  } else if (key_tag == CRYPTO_HDKEY_TAG) {
    // Parse as HDKey - unwrap the tag to get the map content
    cbor_value_t *key_content = cbor_value_get_tag_content(key_item);
    registry_item_t *item = hd_key_from_data_item(key_content);
    if (!item) {
      output_free(output);
      return NULL;
    }
    hd_key_data_t *hd_key = hd_key_from_registry_item(item);
    if (!hd_key) {
      free(item);
      output_free(output);
      return NULL;
    }
    item->data = NULL; // Transfer ownership
    free(item);
    output->key_type = KEY_TYPE_HD;
    output->crypto_key.hd_key = hd_key;
  } else {
    // Unknown key type
    output_free(output);
    return NULL;
  }

  registry_item_t *item = output_to_registry_item(output);
  if (!item)
    output_free(output);
  return item;
}

// Registry item interface
registry_item_t *output_to_registry_item(output_data_t *output) {
  // to_data_item is NULL — output takes a different path for encode
  // (output_to_cbor calls output_to_data_item directly, not through
  // the registry vtable).
  return registry_item_new(&OUTPUT_TYPE, output, NULL, output_from_data_item);
}

output_data_t *output_from_registry_item(registry_item_t *item) {
  if (!item || item->type != &OUTPUT_TYPE)
    return NULL;
  return (output_data_t *)item->data;
}

output_data_t *output_from_cbor(const uint8_t *cbor_data, size_t len) {
  return (output_data_t *)registry_item_unwrap_from_cbor(cbor_data, len,
                                                         output_from_data_item);
}

cbor_value_t *output_to_data_item(output_data_t *output) {
  if (!output)
    return NULL;

  cbor_value_t *content = NULL;
  if (output->key_type == KEY_TYPE_HD) {
    cbor_value_t *m = hd_key_to_data_item(output->crypto_key.hd_key);
    if (!m)
      return NULL;
    content = cbor_value_new_tag(CRYPTO_HDKEY_TAG, m);
    if (!content)
      cbor_value_free(m);
  } else {
    content = multi_key_to_data_item(output->crypto_key.multi_key);
  }
  if (!content)
    return NULL;

  // Wrap with script expression tags (innermost to outermost).
  // cbor_value_new_tag() takes ownership of its content only on success.
  for (size_t i = output->script_expression_count; i > 0; i--) {
    cbor_value_t *tagged =
        cbor_value_new_tag(output->script_expressions[i - 1]->tag, content);
    if (!tagged) {
      cbor_value_free(content);
      return NULL;
    }
    content = tagged;
  }

  return content;
}

uint8_t *output_to_cbor(output_data_t *output, size_t *out_len) {
  if (!output || !out_len)
    return NULL;

  cbor_value_t *item = output_to_data_item(output);
  if (!item)
    return NULL;

  uint8_t *data = cbor_encode(item, out_len);
  cbor_value_free(item);
  return data;
}

// Base58check decode
static const int8_t BASE58_MAP[128] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0,  1,  2,  3,  4,  5,  6,  7,
    8,  -1, -1, -1, -1, -1, -1, -1, 9,  10, 11, 12, 13, 14, 15, 16, -1, 17, 18,
    19, 20, 21, -1, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, -1, -1, -1, -1,
    -1, -1, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, -1, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 56, 57, -1, -1, -1, -1, -1};

static UR_WARN_UNUSED_RESULT uint8_t *base58check_decode(const char *str,
                                                         size_t *out_len) {
  if (!str || !out_len)
    return NULL;
  size_t str_len = strlen(str);
  if (str_len == 0)
    return NULL;

  size_t zeros = 0;
  while (zeros < str_len && str[zeros] == '1')
    zeros++;

  size_t max_size = str_len * 733 / 1000 + 1;
  uint8_t *buf = safe_malloc(max_size);
  if (!buf)
    return NULL;

  size_t buf_len = 0;
  for (size_t i = 0; i < str_len; i++) {
    uint8_t ch = (uint8_t)str[i];
    if (ch >= 128 || BASE58_MAP[ch] < 0) {
      ur_memzero(buf, max_size);
      free(buf);
      return NULL;
    }
    uint32_t carry = (uint32_t)BASE58_MAP[ch];
    for (size_t j = 0; j < buf_len || carry; j++) {
      if (j < buf_len)
        carry += (uint32_t)buf[j] * 58;
      buf[j] = carry & 0xFF;
      carry >>= 8;
      if (j >= buf_len)
        buf_len = j + 1;
    }
  }

  size_t result_len = zeros + buf_len;
  uint8_t *result = safe_malloc_uninit(result_len);
  if (!result) {
    ur_memzero(buf, max_size);
    free(buf);
    return NULL;
  }
  memset(result, 0, zeros);
  for (size_t i = 0; i < buf_len; i++)
    result[zeros + i] = buf[buf_len - 1 - i];
  ur_memzero(buf, max_size);
  free(buf);

  if (result_len < 5) {
    ur_memzero(result, result_len);
    free(result);
    return NULL;
  }

  size_t payload_len = result_len - 4;
  uint8_t hash1[32], hash2[32];
  if (!ur_sha256(result, payload_len, hash1) || !ur_sha256(hash1, 32, hash2) ||
      memcmp(hash2, result + payload_len, 4) != 0) {
    ur_memzero(result, result_len);
    free(result);
    return NULL;
  }

  // Clear the trailing checksum bytes so wiping *out_len wipes the whole block.
  ur_memzero(result + payload_len, 4);
  *out_len = payload_len;
  return result;
}

// Descriptor checksum algorithm (polymod)
static uint64_t polymod(uint64_t c, int val) {
  uint8_t c0 = (c >> 35) & 0xFF;
  c = ((c & 0x7FFFFFFFF) << 5) ^ val;
  if (c0 & 1)
    c ^= 0xF5DEE51989ULL;
  if (c0 & 2)
    c ^= 0xA9FDCA3312ULL;
  if (c0 & 4)
    c ^= 0x1BAB10E32DULL;
  if (c0 & 8)
    c ^= 0x3706B1677AULL;
  if (c0 & 16)
    c ^= 0x644D626FFDULL;
  return c;
}

static const char INPUT_CHARSET[] = "0123456789()[],'/"
                                    "*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?"
                                    "!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
static const char CHECKSUM_CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// BIP-380 checksum of descriptor[0..len), written as 8 characters and a NUL.
// Fails on a character outside the descriptor character set.
static UR_WARN_UNUSED_RESULT bool
descriptor_checksum(const char *descriptor, size_t len, char checksum[9]) {
  if (!descriptor)
    return false;

  uint64_t c = 1;
  int cls = 0;
  int clscount = 0;

  for (size_t i = 0; i < len; i++) {
    // strchr() would match the terminator of INPUT_CHARSET for a NUL.
    const char *pos_ptr =
        descriptor[i] ? strchr(INPUT_CHARSET, descriptor[i]) : NULL;
    if (!pos_ptr)
      return false; // Invalid character

    int pos = pos_ptr - INPUT_CHARSET;
    c = polymod(c, pos & 31);
    cls = cls * 3 + (pos >> 5);
    clscount++;

    if (clscount == 3) {
      c = polymod(c, cls);
      cls = 0;
      clscount = 0;
    }
  }

  if (clscount > 0) {
    c = polymod(c, cls);
  }

  for (int i = 0; i < 8; i++) {
    c = polymod(c, 0);
  }
  c ^= 1;

  for (int i = 0; i < 8; i++) {
    checksum[i] = CHECKSUM_CHARSET[(c >> (5 * (7 - i))) & 31];
  }
  checksum[8] = '\0';

  return true;
}

static const script_expression_t *
get_script_expression_by_name(const char *name, size_t len) {
  for (size_t i = 0; SCRIPT_EXPRESSIONS[i].expression != NULL; i++)
    if (strlen(SCRIPT_EXPRESSIONS[i].expression) == len &&
        strncmp(SCRIPT_EXPRESSIONS[i].expression, name, len) == 0)
      return &SCRIPT_EXPRESSIONS[i];
  return NULL;
}

static int hex_val(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static UR_WARN_UNUSED_RESULT bool append_decimal_digit_u32(uint32_t *value,
                                                           uint32_t digit) {
  if (!value || digit > 9)
    return false;
  if (*value > (UINT32_MAX - digit) / 10)
    return false;
  *value = (*value * 10) + digit;
  return true;
}

// Parse "44'/0h/*" into components. Each one is an index or '*', optionally
// hardened, and is followed by '/' or the end of the path. Anything else,
// an empty component included, is an error: skipping what the parser does not
// understand would encode a different path from the one written.
static UR_WARN_UNUSED_RESULT bool
parse_keypath_components(const char *path, size_t len, bool allow_wildcard,
                         path_component_t **out_components, size_t *out_count) {
  if (!path || len == 0 || !out_components || !out_count)
    return false;

  size_t max_count = 1;
  for (size_t i = 0; i < len; i++)
    if (path[i] == '/')
      max_count++;

  if (max_count > KEYPATH_MAX_COMPONENTS)
    return false;

  path_component_t *comp = safe_malloc(max_count * sizeof(path_component_t));
  if (!comp)
    return false;

  // Every pass but the first has consumed a '/', so idx stays below max_count.
  size_t idx = 0;
  const char *p = path, *end = path + len;
  for (;;) {
    path_component_t *c = &comp[idx++];
    c->hardened = false;
    if (allow_wildcard && p < end && *p == '*') {
      c->wildcard = true;
      c->index = 0;
      p++;
    } else if (p < end && isdigit((unsigned char)*p)) {
      c->wildcard = false;
      c->index = 0;
      while (p < end && isdigit((unsigned char)*p)) {
        uint32_t digit = (uint32_t)(*p - '0');
        if (!append_decimal_digit_u32(&c->index, digit) ||
            c->index > 0x7FFFFFFF) {
          free(comp);
          return false;
        }
        p++;
      }
    } else {
      free(comp);
      return false;
    }
    if (p < end && (*p == '\'' || *p == 'h')) {
      c->hardened = true;
      p++;
    }
    if (p == end)
      break;
    if (*p != '/') {
      free(comp);
      return false;
    }
    p++;
  }

  *out_components = comp;
  *out_count = idx;
  return true;
}

// An xpub is 78 bytes and a 4-byte checksum, at most 112 base58 characters.
// Longer text is not one, and base58 decoding is quadratic in its length.
#define XPUB_MAX_CHARS 112

// Parse "[fingerprint/path]xpub/children" into hd_key_data_t
static UR_WARN_UNUSED_RESULT hd_key_data_t *
parse_hd_key_from_string(const char *str, size_t len) {
  if (!str || len == 0)
    return NULL;

  hd_key_data_t *hd_key = hd_key_new();
  if (!hd_key)
    return NULL;

  const char *p = str, *end = str + len;

  // Parse optional [fingerprint/path] origin (wildcards are invalid in origins)
  if (*p == '[') {
    p++;
    const char *bracket_end = memchr(p, ']', end - p);
    if (!bracket_end || bracket_end - p < 8) {
      hd_key_free(hd_key);
      return NULL;
    }

    uint8_t fp[4];
    for (int i = 0; i < 4; i++) {
      int hi = hex_val(p[i * 2]), lo = hex_val(p[i * 2 + 1]);
      if (hi < 0 || lo < 0) {
        hd_key_free(hd_key);
        return NULL;
      }
      fp[i] = (uint8_t)((hi << 4) | lo);
    }
    p += 8;

    // The fingerprint alone, or a '/' and a path.
    path_component_t *origin_comp = NULL;
    size_t origin_count = 0;
    if (p < bracket_end &&
        (*p != '/' ||
         !parse_keypath_components(p + 1, (size_t)(bracket_end - p - 1), false,
                                   &origin_comp, &origin_count))) {
      hd_key_free(hd_key);
      return NULL;
    }
    hd_key->origin =
        keypath_new(origin_comp, origin_count, fp, (int)origin_count);
    free(origin_comp);
    if (!hd_key->origin) {
      hd_key_free(hd_key);
      return NULL;
    }
    p = bracket_end + 1;
  }

  // Find xpub end (base58 doesn't contain '/')
  const char *xpub_start = p;
  const char *slash = memchr(p, '/', end - p);
  const char *xpub_end = slash ? slash : end;

  // Decode xpub/tpub using a stack buffer (xpub_len <= 112).
  size_t xpub_len = (size_t)(xpub_end - xpub_start);
  if (xpub_len == 0 || xpub_len > XPUB_MAX_CHARS) {
    hd_key_free(hd_key);
    return NULL;
  }
  char xpub_str[XPUB_MAX_CHARS + 1];
  memcpy(xpub_str, xpub_start, xpub_len);
  xpub_str[xpub_len] = '\0';

  size_t dec_len = 0;
  uint8_t *dec = base58check_decode(xpub_str, &dec_len);
  ur_memzero(xpub_str, sizeof xpub_str);
  if (!dec || dec_len != 78) {
    ur_memzero(dec, dec_len);
    free(dec);
    hd_key_free(hd_key);
    return NULL;
  }

  // BIP32: [0-3]version [4]depth [5-8]parent_fp [9-12]child_idx
  //        [13-44]chain_code [45-77]key
  // Only xpub and tpub are accepted. The key-data of an xprv is 00 followed
  // by the private key, and any other version is a key this parser cannot
  // vouch for; either would be copied into the hd-key as a public key.
  // The version is kept as the key's network, which becomes its use_info.
  static const uint8_t XPUB_VERSION[4] = {0x04, 0x88, 0xB2, 0x1E};
  static const uint8_t TPUB_VERSION[4] = {0x04, 0x35, 0x87, 0xCF};
  if (memcmp(dec, XPUB_VERSION, 4) == 0)
    hd_key->network = HD_KEY_NETWORK_MAINNET;
  else if (memcmp(dec, TPUB_VERSION, 4) == 0)
    hd_key->network = HD_KEY_NETWORK_TESTNET;
  if (hd_key->network == HD_KEY_NETWORK_UNSPECIFIED ||
      (dec[45] != 0x02 && dec[45] != 0x03)) {
    ur_memzero(dec, dec_len);
    free(dec);
    hd_key_free(hd_key);
    return NULL;
  }
  if (dec[5] || dec[6] || dec[7] || dec[8]) {
    hd_key->parent_fingerprint = safe_malloc(4);
    if (!hd_key->parent_fingerprint) {
      ur_memzero(dec, dec_len);
      free(dec);
      hd_key_free(hd_key);
      return NULL;
    }
    memcpy(hd_key->parent_fingerprint, dec + 5, 4);
  }
  hd_key->chain_code = safe_malloc(32);
  hd_key->key_len = 33;
  hd_key->key = safe_malloc(33);
  if (!hd_key->chain_code || !hd_key->key) {
    ur_memzero(dec, dec_len);
    free(dec);
    hd_key_free(hd_key);
    return NULL;
  }
  memcpy(hd_key->chain_code, dec + 13, 32);
  memcpy(hd_key->key, dec + 45, 33);
  if (hd_key->origin)
    hd_key->origin->depth = (int)dec[4];
  ur_memzero(dec, dec_len);
  free(dec);

  // Parse optional children path (wildcards permitted here)
  if (xpub_end < end && *xpub_end == '/') {
    size_t ch_len = (size_t)(end - (xpub_end + 1));
    path_component_t *ch_comp = NULL;
    size_t ch_count = 0;
    if (ch_len == 0 || !parse_keypath_components(xpub_end + 1, ch_len, true,
                                                 &ch_comp, &ch_count)) {
      hd_key_free(hd_key);
      return NULL;
    }
    hd_key->children = keypath_new(ch_comp, ch_count, NULL, -1);
    free(ch_comp);
    if (!hd_key->children) {
      hd_key_free(hd_key);
      return NULL;
    }
  }

  return hd_key;
}

output_data_t *output_from_descriptor_string(const char *descriptor) {
  if (!descriptor)
    return NULL;

  // A checksum, when present, must be the right one: it is there to catch a
  // mistyped or damaged descriptor, and that is what a mismatch means.
  size_t desc_len = strlen(descriptor);
  const char *hash = strchr(descriptor, '#');
  if (hash) {
    desc_len = (size_t)(hash - descriptor);
    char checksum[9];
    if (!descriptor_checksum(descriptor, desc_len, checksum) ||
        strcmp(hash + 1, checksum) != 0)
      return NULL;
  }

  output_data_t *output = output_new();
  if (!output)
    return NULL;

  const char *p = descriptor, *end = descriptor + desc_len;

  // Collect script expression prefixes into a fixed 3-slot stack array: valid
  // nesting is at most [sh, wsh, leaf], so rejecting > 3 up front prevents
  // O(n^2) realloc churn on crafted inputs like "sh(sh(sh(...".
  enum { MAX_SCRIPT_EXPRS = 3 };
  script_expression_t *expr_stack[MAX_SCRIPT_EXPRS] = {0};
  size_t expr_count = 0;
  while (p < end) {
    const char *paren = memchr(p, '(', end - p);
    if (!paren || paren == p)
      break;
    const script_expression_t *expr =
        get_script_expression_by_name(p, (size_t)(paren - p));
    if (!expr)
      break;
    if (expr_count >= MAX_SCRIPT_EXPRS) {
      output_free(output);
      return NULL;
    }
    expr_stack[expr_count++] = (script_expression_t *)expr;
    p = paren + 1;
  }

  // One ')' closes each expression and nothing follows the last. A stray
  // parenthesis inside the key text fails where the key is parsed.
  if (!script_expressions_nest(expr_stack, expr_count) ||
      (size_t)(end - p) < expr_count) {
    output_free(output);
    return NULL;
  }

  script_expression_t **expressions = NULL;
  if (expr_count > 0) {
    expressions =
        safe_malloc_uninit(expr_count * sizeof(script_expression_t *));
    if (!expressions) {
      output_free(output);
      return NULL;
    }
    memcpy(expressions, expr_stack, expr_count * sizeof(script_expression_t *));
  }
  output->script_expressions = expressions;
  output->script_expression_count = expr_count;
  const char *content_end = end - expr_count;
  for (size_t i = 0; i < expr_count; i++) {
    if (content_end[i] != ')') {
      output_free(output);
      return NULL;
    }
  }

  bool is_multi =
      expr_count > 0 &&
      (strcmp(expressions[expr_count - 1]->expression, "multi") == 0 ||
       strcmp(expressions[expr_count - 1]->expression, "sortedmulti") == 0);

  if (is_multi) {
    // "threshold,key,key": a comma after the threshold and between keys,
    // none after the last key.
    uint32_t threshold = 0;
    size_t threshold_digits = 0;
    while (p < content_end && isdigit((unsigned char)*p)) {
      uint32_t digit = (uint32_t)(*p - '0');
      if (!append_decimal_digit_u32(&threshold, digit)) {
        output_free(output);
        return NULL;
      }
      threshold_digits++;
      p++;
    }
    if (threshold_digits == 0 || threshold == 0 || p == content_end ||
        *p != ',') {
      output_free(output);
      return NULL;
    }
    p++;

    multi_key_data_t *mk = multi_key_new(threshold);
    if (!mk) {
      output_free(output);
      return NULL;
    }

    for (;;) {
      const char *comma = memchr(p, ',', content_end - p);
      const char *key_end = comma ? comma : content_end;
      hd_key_data_t *hk = parse_hd_key_from_string(p, key_end - p);
      if (!hk || !multi_key_add_hd_key(mk, hk)) {
        hd_key_free(hk);
        multi_key_free(mk);
        output_free(output);
        return NULL;
      }
      if (!comma)
        break;
      p = comma + 1;
    }
    if (threshold > mk->hd_key_count) {
      multi_key_free(mk);
      output_free(output);
      return NULL;
    }
    output->key_type = KEY_TYPE_MULTI;
    output->crypto_key.multi_key = mk;
  } else {
    hd_key_data_t *hk = parse_hd_key_from_string(p, content_end - p);
    if (!hk) {
      output_free(output);
      return NULL;
    }
    output->key_type = KEY_TYPE_HD;
    output->crypto_key.hd_key = hk;
  }

  return output;
}

// Generate output descriptor string
char *output_descriptor(output_data_t *output, bool include_checksum) {
  if (!output)
    return NULL;
  if (output->key_type == KEY_TYPE_MULTI && !output->crypto_key.multi_key)
    return NULL;

  byte_buffer_t *buf = byte_buffer_new();
  if (!buf)
    return NULL;

// Every append can fail, on allocation failure or at byte_buffer's size
// cap. Ignoring that produced a silently truncated descriptor - and if the
// terminating NUL was the append that failed, safe_strdup() below would run
// strlen() off the end of the buffer. A descriptor that is wrong is worse
// than no descriptor at all, so any failure aborts the whole thing.
#define APPEND_STR(s)                                                          \
  do {                                                                         \
    const char *s_ = (s);                                                      \
    if (!byte_buffer_append(buf, (const uint8_t *)s_, strlen(s_)))             \
      goto fail;                                                               \
  } while (0)
#define APPEND_CH(c)                                                           \
  do {                                                                         \
    if (!byte_buffer_append_byte(buf, (c)))                                    \
      goto fail;                                                               \
  } while (0)

  // Write script expressions (opening)
  for (size_t i = 0; i < output->script_expression_count; i++) {
    APPEND_STR(output->script_expressions[i]->expression);
    APPEND_CH('(');
  }

  // Write threshold for multisig
  if (output->key_type == KEY_TYPE_MULTI) {
    char threshold_str[16];
    snprintf(threshold_str, sizeof(threshold_str), "%" PRIu32 ",",
             output->crypto_key.multi_key->threshold);
    APPEND_STR(threshold_str);
  }

  // Write keys. A key that cannot be rendered must abort the descriptor:
  // skipping it would emit a multisig missing a cosigner.
  if (output->key_type == KEY_TYPE_HD) {
    char *key_str = hd_key_descriptor_key(output->crypto_key.hd_key);
    if (!key_str)
      goto fail;
    size_t key_len = strlen(key_str);
    bool ok = byte_buffer_append(buf, (const uint8_t *)key_str, key_len);
    ur_memzero(key_str, key_len);
    free(key_str);
    if (!ok)
      goto fail;
  } else if (output->key_type == KEY_TYPE_MULTI) {
    multi_key_data_t *mk = output->crypto_key.multi_key;

    // Write HD keys
    for (size_t i = 0; i < mk->hd_key_count; i++) {
      char *key_str = hd_key_descriptor_key(mk->hd_keys[i]);
      if (!key_str)
        goto fail;
      size_t key_len = strlen(key_str);
      bool ok = byte_buffer_append(buf, (const uint8_t *)key_str, key_len);
      ur_memzero(key_str, key_len);
      free(key_str);
      if (!ok)
        goto fail;
      if (i < mk->hd_key_count - 1) {
        APPEND_CH(',');
      }
    }
  }

  // Write script expressions (closing)
  for (size_t i = 0; i < output->script_expression_count; i++) {
    APPEND_CH(')');
  }

  // Append "#<checksum>" before the terminator, so the descriptor is complete
  // in buf. A caller that asked for a checksum never receives one without.
  if (include_checksum) {
    char checksum[9];
    if (!descriptor_checksum((const char *)byte_buffer_get_data(buf),
                             byte_buffer_get_len(buf), checksum))
      goto fail;
    APPEND_CH('#');
    APPEND_STR(checksum);
  }

  APPEND_CH('\0');

#undef APPEND_STR
#undef APPEND_CH

  {
    // Only safe now that the terminator is known to have been appended.
    char *descriptor = safe_strdup((const char *)byte_buffer_get_data(buf));
    byte_buffer_free(buf);
    return descriptor;
  }

fail:
  byte_buffer_free(buf);
  return NULL;
}

// Read a crypto-account map {1: master fingerprint, 2: [outputs]}
// (BCR-2020-015) and return its outputs array, or NULL if either field is
// missing or malformed.
static cbor_value_t *account_outputs(cbor_value_t *account, uint8_t mfp[4]) {
  if (!account || cbor_value_get_type(account) != CBOR_TYPE_MAP)
    return NULL;

  cbor_value_t *mfp_val = cbor_map_get_int(account, 1);
  if (!mfp_val || cbor_value_get_type(mfp_val) != CBOR_TYPE_UNSIGNED_INT ||
      cbor_value_get_uint(mfp_val) > UINT32_MAX)
    return NULL;
  uint32_t fp = (uint32_t)cbor_value_get_uint(mfp_val);
  mfp[0] = (fp >> 24) & 0xFF;
  mfp[1] = (fp >> 16) & 0xFF;
  mfp[2] = (fp >> 8) & 0xFF;
  mfp[3] = fp & 0xFF;

  cbor_value_t *outputs = cbor_map_get_int(account, 2);
  if (!outputs || cbor_value_get_type(outputs) != CBOR_TYPE_ARRAY)
    return NULL;
  return outputs;
}

// An account describes one seed, so an origin without a source fingerprint
// takes the master fingerprint and an origin naming another fingerprint is
// refused. A partial path (depth set and not its length) does not start at
// the master and is left as it is.
//
// `multi_seed` is for a multisig whose cosigners come from several seeds.
// Other fingerprints are then kept and none is inherited: an origin without
// one could be any cosigner's, so it is refused rather than attributed to
// this account.
static UR_WARN_UNUSED_RESULT bool
apply_master_fingerprint(hd_key_data_t *hd_key, const uint8_t mfp[4],
                         bool multi_seed) {
  keypath_data_t *origin = hd_key->origin;
  if (!origin)
    return true;
  if (origin->source_fingerprint)
    return multi_seed || memcmp(origin->source_fingerprint, mfp, 4) == 0;
  if (origin->depth >= 0 && (size_t)origin->depth != origin->component_count)
    return true;
  if (multi_seed)
    return false;
  origin->source_fingerprint = safe_malloc_uninit(4);
  if (!origin->source_fingerprint)
    return false;
  memcpy(origin->source_fingerprint, mfp, 4);
  return true;
}

// Decode one account output to descriptor text (with checksum), or NULL.
static UR_WARN_UNUSED_RESULT char *
account_output_descriptor(cbor_value_t *item, const uint8_t mfp[4]) {
  // BCR-2020-015 tags each output #6.308; some encoders leave the tag off, so
  // both forms are accepted.
  if (item && cbor_value_get_type(item) == CBOR_TYPE_TAG &&
      cbor_value_get_tag(item) == CRYPTO_OUTPUT_TAG)
    item = cbor_value_get_tag_content(item);

  registry_item_t *output_item = output_from_data_item(item);
  if (!output_item)
    return NULL;
  output_data_t *output = output_from_registry_item(output_item);
  output_item->data = NULL; // Transfer ownership
  free(output_item);
  if (!output)
    return NULL;

  bool ok = true;
  if (output->key_type == KEY_TYPE_HD) {
    ok = apply_master_fingerprint(output->crypto_key.hd_key, mfp, false);
  } else {
    // A multisig may include cosigners from other seeds. One naming another
    // fingerprint makes the output multi-seed, which is accepted only when a
    // cosigner names the account's own fingerprint as well.
    multi_key_data_t *mk = output->crypto_key.multi_key;
    bool ours = false, foreign = false;
    for (size_t i = 0; i < mk->hd_key_count; i++) {
      const keypath_data_t *origin = mk->hd_keys[i]->origin;
      if (!origin || !origin->source_fingerprint)
        continue;
      if (memcmp(origin->source_fingerprint, mfp, 4) == 0)
        ours = true;
      else
        foreign = true;
    }
    ok = !foreign || ours;
    for (size_t i = 0; ok && i < mk->hd_key_count; i++)
      ok = apply_master_fingerprint(mk->hd_keys[i], mfp, foreign);
  }
  char *descriptor = ok ? output_descriptor(output, true) : NULL;
  output_free(output);
  return descriptor;
}

char **output_descriptors_from_cbor_account(const uint8_t *account_cbor,
                                            size_t len, size_t *count) {
  if (!count)
    return NULL;
  *count = 0;
  if (!account_cbor || len == 0)
    return NULL;

  cbor_value_t *account = cbor_decode(account_cbor, len);
  if (!account)
    return NULL;

  uint8_t mfp[4];
  cbor_value_t *outputs = account_outputs(account, mfp);
  if (!outputs) {
    cbor_value_free(account);
    return NULL;
  }

  // At least one slot, so an account without outputs still returns an array.
  // safe_malloc() zero-fills, so an output that fails stays NULL.
  size_t n = cbor_value_get_array_size(outputs);
  char **descriptors = safe_malloc((n > 0 ? n : 1) * sizeof(char *));
  if (descriptors) {
    for (size_t i = 0; i < n; i++)
      descriptors[i] =
          account_output_descriptor(cbor_value_get_array_item(outputs, i), mfp);
    *count = n;
  }
  cbor_value_free(account);
  return descriptors;
}

void output_descriptors_free(char **descriptors, size_t count) {
  if (!descriptors)
    return;
  for (size_t i = 0; i < count; i++) {
    if (descriptors[i]) {
      ur_memzero(descriptors[i], strlen(descriptors[i]));
      free(descriptors[i]);
    }
  }
  free(descriptors);
}

char *output_descriptor_from_cbor_account(const uint8_t *account_cbor,
                                          size_t len) {
  if (!account_cbor || len == 0)
    return NULL;

  cbor_value_t *account = cbor_decode(account_cbor, len);
  if (!account)
    return NULL;

  uint8_t mfp[4];
  cbor_value_t *outputs = account_outputs(account, mfp);
  char *descriptor = outputs && cbor_value_get_array_size(outputs) > 0
                         ? account_output_descriptor(
                               cbor_value_get_array_item(outputs, 0), mfp)
                         : NULL;
  cbor_value_free(account);
  return descriptor;
}
