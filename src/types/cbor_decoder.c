#include "cbor_decoder.h"
#include "byte_buffer.h"
#include <string.h>

// CBOR major types
#define CBOR_MAJOR_UNSIGNED_INT 0
#define CBOR_MAJOR_BYTES 2
#define CBOR_MAJOR_STRING 3
#define CBOR_MAJOR_ARRAY 4
#define CBOR_MAJOR_MAP 5
#define CBOR_MAJOR_TAG 6
#define CBOR_MAJOR_SIMPLE 7

// Hard caps on attacker-influenced values. UR payloads are constrained by
// QR capacity; these limits are well above any legitimate Bitcoin UR type
// but small enough to keep a malicious fragment from exhausting embedded
// heap or stack.
#define CBOR_MAX_ITEM_LEN (256u * 1024u) // bytes/string length
#define CBOR_MAX_ITEMS 1024u             // array/map element count
#define CBOR_MAX_DEPTH 16                // nesting depth
#define CBOR_MAX_NODES 4096u             // total decoded AST nodes per document

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_value(urtypes_cbor_decoder_t *decoder, unsigned depth);

static UR_WARN_UNUSED_RESULT bool read_byte(urtypes_cbor_decoder_t *decoder,
                                            uint8_t *out) {
  if (decoder->offset >= decoder->len)
    return false;
  *out = decoder->data[decoder->offset++];
  return true;
}

static UR_WARN_UNUSED_RESULT bool read_bytes(urtypes_cbor_decoder_t *decoder,
                                             uint8_t *out, size_t count) {
  // Compare remaining-to-read instead of offset+count so the sum can't wrap.
  if (count > decoder->len - decoder->offset)
    return false;
  memcpy(out, decoder->data + decoder->offset, count);
  decoder->offset += count;
  return true;
}

static UR_WARN_UNUSED_RESULT bool read_argument(urtypes_cbor_decoder_t *decoder,
                                                uint8_t additional,
                                                uint64_t *out) {
  if (additional < 24) {
    *out = additional;
    return true;
  } else if (additional == 24) {
    uint8_t byte;
    if (!read_byte(decoder, &byte))
      return false;
    *out = byte;
    return true;
  } else if (additional == 25) {
    uint8_t bytes[2];
    if (!read_bytes(decoder, bytes, 2))
      return false;
    *out = ((uint64_t)bytes[0] << 8) | bytes[1];
    return true;
  } else if (additional == 26) {
    uint8_t bytes[4];
    if (!read_bytes(decoder, bytes, 4))
      return false;
    *out = ((uint64_t)bytes[0] << 24) | ((uint64_t)bytes[1] << 16) |
           ((uint64_t)bytes[2] << 8) | bytes[3];
    return true;
  } else if (additional == 27) {
    // The 8-byte form, which this library's own encoder emits for integers
    // and tags above UINT32_MAX. Callers that use the argument as a length or
    // element count bound-check it against CBOR_MAX_ITEM_LEN / CBOR_MAX_ITEMS
    // while it is still uint64_t, before any narrowing, so an oversized value
    // cannot turn into a small one.
    uint8_t bytes[8];
    if (!read_bytes(decoder, bytes, 8))
      return false;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
      v = (v << 8) | bytes[i];
    *out = v;
    return true;
  }
  // 28..30 are reserved and 31 is the indefinite-length marker, which this
  // decoder does not support.
  return false;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_unsigned_int(urtypes_cbor_decoder_t *decoder, uint8_t additional) {
  uint64_t value;
  if (!read_argument(decoder, additional, &value))
    return NULL;
  return cbor_value_new_unsigned_int(value);
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_bytes(urtypes_cbor_decoder_t *decoder, uint8_t additional) {
  uint64_t len;
  if (!read_argument(decoder, additional, &len))
    return NULL;
  if (len > CBOR_MAX_ITEM_LEN || len > decoder->len - decoder->offset)
    return NULL;

  size_t slen = (size_t)len;
  cbor_value_t *value =
      cbor_value_new_bytes(decoder->data + decoder->offset, slen);
  if (value)
    decoder->offset += slen;
  return value;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_string(urtypes_cbor_decoder_t *decoder, uint8_t additional) {
  uint64_t len;
  if (!read_argument(decoder, additional, &len))
    return NULL;
  if (len > CBOR_MAX_ITEM_LEN || len > decoder->len - decoder->offset)
    return NULL;

  size_t slen = (size_t)len;
  char *str = safe_malloc_uninit(slen + 1);
  if (!str)
    return NULL;

  // Strings are kept NUL-terminated, so one with a NUL inside it would be
  // cut short there while other decoders read all of it.
  if (!read_bytes(decoder, (uint8_t *)str, slen)) {
    free(str);
    return NULL;
  }
  if (memchr(str, '\0', slen)) {
    ur_memzero(str, slen);
    free(str);
    return NULL;
  }

  str[slen] = '\0';
  cbor_value_t *value = cbor_value_new_string_owned(str);
  if (!value) {
    ur_memzero(str, slen);
    free(str);
  }
  return value;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_array(urtypes_cbor_decoder_t *decoder, uint8_t additional,
             unsigned depth) {
  uint64_t count;
  if (!read_argument(decoder, additional, &count))
    return NULL;
  if (count > CBOR_MAX_ITEMS || count > decoder->len - decoder->offset ||
      count > CBOR_MAX_NODES - decoder->node_count)
    return NULL;

  // Do not preallocate from the attacker-declared count: nested headers could
  // otherwise reserve large pointer tables before decoding any children.
  // cbor_array_append() grows geometrically as elements are actually decoded.
  cbor_value_t *array = cbor_value_new_array();
  if (!array)
    return NULL;

  for (size_t i = 0; i < (size_t)count; i++) {
    cbor_value_t *item = decode_value(decoder, depth + 1);
    if (!item) {
      cbor_value_free(array);
      return NULL;
    }

    if (!cbor_array_append(array, item)) {
      cbor_value_free(item);
      cbor_value_free(array);
      return NULL;
    }
  }

  return array;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_map(urtypes_cbor_decoder_t *decoder, uint8_t additional,
           unsigned depth) {
  uint64_t count;
  if (!read_argument(decoder, additional, &count))
    return NULL;
  // Each map entry takes at least 2 bytes (key + value) and 2 AST nodes.
  if (count > CBOR_MAX_ITEMS || count > (decoder->len - decoder->offset) / 2 ||
      count > (CBOR_MAX_NODES - decoder->node_count) / 2)
    return NULL;

  // Rely on geometric growth in cbor_map_append() rather than preallocating
  // from the declared count (see decode_array()).
  cbor_value_t *map = cbor_value_new_map();
  if (!map)
    return NULL;

  for (size_t i = 0; i < (size_t)count; i++) {
    cbor_value_t *key = decode_value(decoder, depth + 1);
    if (!key) {
      cbor_value_free(map);
      return NULL;
    }

    cbor_value_t *value = decode_value(decoder, depth + 1);
    if (!value) {
      cbor_value_free(key);
      cbor_value_free(map);
      return NULL;
    }

    // A repeated key makes the map ambiguous: another decoder may keep the
    // first value where cbor_map_set() would keep the last. cbor_map_get() is
    // the only walk over the existing keys; cbor_map_append() adds no second.
    if (cbor_map_get(map, key) || !cbor_map_append(map, key, value)) {
      cbor_value_free(value);
      cbor_value_free(key);
      cbor_value_free(map);
      return NULL;
    }
  }

  return map;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_tag(urtypes_cbor_decoder_t *decoder, uint8_t additional,
           unsigned depth) {
  uint64_t tag;
  if (!read_argument(decoder, additional, &tag))
    return NULL;

  cbor_value_t *content = decode_value(decoder, depth + 1);
  if (!content)
    return NULL;

  // cbor_value_new_tag() only takes ownership of content on success, so on
  // allocation failure the decoded subtree must be released here - otherwise
  // everything beneath the tag leaks. Matches decode_map()/decode_array().
  cbor_value_t *tagged = cbor_value_new_tag(tag, content);
  if (!tagged)
    cbor_value_free(content);

  return tagged;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *decode_simple(uint8_t additional) {
  // Only booleans are used in Bitcoin UR types
  if (additional == 20) {
    return cbor_value_new_bool(false);
  } else if (additional == 21) {
    return cbor_value_new_bool(true);
  }
  return NULL;
}

static UR_WARN_UNUSED_RESULT cbor_value_t *
decode_value(urtypes_cbor_decoder_t *decoder, unsigned depth) {
  if (depth > CBOR_MAX_DEPTH || decoder->node_count >= CBOR_MAX_NODES)
    return NULL;
  decoder->node_count++;

  uint8_t initial_byte;
  if (!read_byte(decoder, &initial_byte))
    return NULL;

  uint8_t major_type = (initial_byte >> 5) & 0x07;
  uint8_t additional = initial_byte & 0x1F;

  switch (major_type) {
  case CBOR_MAJOR_UNSIGNED_INT:
    return decode_unsigned_int(decoder, additional);
  case CBOR_MAJOR_BYTES:
    return decode_bytes(decoder, additional);
  case CBOR_MAJOR_STRING:
    return decode_string(decoder, additional);
  case CBOR_MAJOR_ARRAY:
    return decode_array(decoder, additional, depth);
  case CBOR_MAJOR_MAP:
    return decode_map(decoder, additional, depth);
  case CBOR_MAJOR_TAG:
    return decode_tag(decoder, additional, depth);
  case CBOR_MAJOR_SIMPLE:
    return decode_simple(additional);
  default:
    return NULL;
  }
}

// Create and destroy decoder
urtypes_cbor_decoder_t *urtypes_cbor_decoder_new(const uint8_t *data,
                                                 size_t len) {
  if (!data || len == 0)
    return NULL;

  urtypes_cbor_decoder_t *decoder = safe_malloc(sizeof(urtypes_cbor_decoder_t));
  if (!decoder)
    return NULL;

  decoder->data = data;
  decoder->len = len;
  decoder->offset = 0;
  decoder->node_count = 0;

  return decoder;
}

void urtypes_cbor_decoder_free(urtypes_cbor_decoder_t *decoder) {
  if (!decoder)
    return;
  free(decoder);
}

// Decode CBOR value
cbor_value_t *urtypes_cbor_decoder_decode(urtypes_cbor_decoder_t *decoder) {
  if (!decoder)
    return NULL;
  decoder->node_count = 0;
  return decode_value(decoder, 0);
}

// Convenience function to decode bytes to a value
cbor_value_t *cbor_decode(const uint8_t *data, size_t len) {
  if (!data || len == 0)
    return NULL;

  urtypes_cbor_decoder_t *decoder = urtypes_cbor_decoder_new(data, len);
  if (!decoder)
    return NULL;

  cbor_value_t *value = urtypes_cbor_decoder_decode(decoder);
  if (value && decoder->offset != len) {
    // Trailing bytes after the item: not the payload that was declared.
    cbor_value_free(value);
    value = NULL;
  }
  urtypes_cbor_decoder_free(decoder);

  return value;
}
