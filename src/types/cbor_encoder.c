#include "cbor_encoder.h"
#include <string.h>

size_t cbor_write_head(uint8_t out[9], uint8_t major_type, uint64_t value) {
  uint8_t mt = major_type << 5;
  if (value < 24) {
    out[0] = mt | (uint8_t)value;
    return 1;
  } else if (value <= 0xFF) {
    out[0] = mt | 24;
    out[1] = (uint8_t)value;
    return 2;
  } else if (value <= 0xFFFF) {
    out[0] = mt | 25;
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)value;
    return 3;
  } else if (value <= 0xFFFFFFFF) {
    out[0] = mt | 26;
    out[1] = (uint8_t)(value >> 24);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 8);
    out[4] = (uint8_t)value;
    return 5;
  } else {
    out[0] = mt | 27;
    out[1] = (uint8_t)(value >> 56);
    out[2] = (uint8_t)(value >> 48);
    out[3] = (uint8_t)(value >> 40);
    out[4] = (uint8_t)(value >> 32);
    out[5] = (uint8_t)(value >> 24);
    out[6] = (uint8_t)(value >> 16);
    out[7] = (uint8_t)(value >> 8);
    out[8] = (uint8_t)value;
    return 9;
  }
}

// Encode CBOR head (major type + argument value)
static UR_WARN_UNUSED_RESULT bool
encode_head(byte_buffer_t *buf, uint8_t major_type, uint64_t value) {
  uint8_t head[9];
  return byte_buffer_append(buf, head,
                            cbor_write_head(head, major_type, value));
}

#define CBOR_ENCODER_MAX_DEPTH 32

static UR_WARN_UNUSED_RESULT bool
encode_value_depth(byte_buffer_t *buf, cbor_value_t *value, unsigned depth) {
  if (!value || depth > CBOR_ENCODER_MAX_DEPTH)
    return false;

  switch (value->type) {
  case CBOR_TYPE_UNSIGNED_INT:
    return encode_head(buf, 0, value->value.uint_val);

  case CBOR_TYPE_BYTES: {
    size_t len;
    const uint8_t *data = cbor_value_get_bytes(value, &len);
    if (!encode_head(buf, 2, len))
      return false;
    if (len > 0)
      return byte_buffer_append(buf, data, len);
    return true;
  }

  case CBOR_TYPE_STRING: {
    const char *str = cbor_value_get_string(value);
    if (!str)
      return false;
    size_t len = strlen(str);
    if (!encode_head(buf, 3, len))
      return false;
    if (len > 0)
      return byte_buffer_append(buf, (const uint8_t *)str, len);
    return true;
  }

  case CBOR_TYPE_ARRAY: {
    size_t count = cbor_value_get_array_size(value);
    if (!encode_head(buf, 4, count))
      return false;
    for (size_t i = 0; i < count; i++) {
      if (!encode_value_depth(buf, cbor_value_get_array_item(value, i),
                              depth + 1))
        return false;
    }
    return true;
  }

  case CBOR_TYPE_MAP: {
    size_t count = value->value.map_val.count;
    if (!encode_head(buf, 5, count))
      return false;
    for (size_t i = 0; i < count; i++) {
      if (!encode_value_depth(buf, value->value.map_val.keys[i], depth + 1))
        return false;
      if (!encode_value_depth(buf, value->value.map_val.values[i], depth + 1))
        return false;
    }
    return true;
  }

  case CBOR_TYPE_TAG: {
    uint64_t tag = cbor_value_get_tag(value);
    if (!encode_head(buf, 6, tag))
      return false;
    return encode_value_depth(buf, cbor_value_get_tag_content(value),
                              depth + 1);
  }

  case CBOR_TYPE_BOOL:
    return byte_buffer_append_byte(buf,
                                   cbor_value_get_bool(value) ? 0xF5 : 0xF4);

  default:
    return false;
  }
}

static UR_WARN_UNUSED_RESULT bool encode_value(byte_buffer_t *buf,
                                               cbor_value_t *value) {
  return encode_value_depth(buf, value, 0);
}

// Create and destroy encoder
urtypes_cbor_encoder_t *urtypes_cbor_encoder_new(void) {
  urtypes_cbor_encoder_t *encoder = safe_malloc(sizeof(urtypes_cbor_encoder_t));
  if (!encoder)
    return NULL;

  encoder->buffer = byte_buffer_new();
  if (!encoder->buffer) {
    free(encoder);
    return NULL;
  }

  return encoder;
}

void urtypes_cbor_encoder_free(urtypes_cbor_encoder_t *encoder) {
  if (!encoder)
    return;

  byte_buffer_free(encoder->buffer);
  free(encoder);
}

// Encode CBOR value
bool urtypes_cbor_encoder_encode(urtypes_cbor_encoder_t *encoder,
                                 cbor_value_t *value) {
  if (!encoder || !value)
    return false;

  return encode_value(encoder->buffer, value);
}

// Get encoded data
uint8_t *urtypes_cbor_encoder_get_data(urtypes_cbor_encoder_t *encoder,
                                       size_t *out_len) {
  if (!encoder || !out_len)
    return NULL;

  *out_len = byte_buffer_get_len(encoder->buffer);

  // Return a copy of the data
  uint8_t *data = safe_malloc_uninit(*out_len);
  if (!data)
    return NULL;

  memcpy(data, byte_buffer_get_data(encoder->buffer), *out_len);
  return data;
}

// Convenience function to encode a value to bytes
uint8_t *cbor_encode(cbor_value_t *value, size_t *out_len) {
  if (!value || !out_len)
    return NULL;

  urtypes_cbor_encoder_t *encoder = urtypes_cbor_encoder_new();
  if (!encoder)
    return NULL;

  if (!urtypes_cbor_encoder_encode(encoder, value)) {
    urtypes_cbor_encoder_free(encoder);
    return NULL;
  }

  // Steal the buffer's storage instead of copying it; the encoder is
  // freed immediately after, so nothing else can read from it.
  byte_buffer_t *buf = encoder->buffer;
  uint8_t *data = buf->data;
  size_t capacity = buf->capacity;
  *out_len = buf->len;
  buf->data = NULL;
  buf->len = 0;
  buf->capacity = 0;
  urtypes_cbor_encoder_free(encoder);

  if (!data || *out_len == 0) {
    free(data);
    *out_len = 0;
    return NULL;
  }

  // Shrink-to-fit: the buffer doubles on grow, so capacity can be up to
  // 2× the encoded size. Copy into an exact-size block and wipe the old one
  // rather than calling realloc(), which may relocate and free data unwiped.
  if (*out_len < capacity) {
    uint8_t *exact = safe_malloc_uninit(*out_len);
    if (exact) {
      memcpy(exact, data, *out_len);
      ur_memzero(data, *out_len);
      free(data);
      return exact;
    }
  }
  return data;
}
