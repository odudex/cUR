#ifndef UR_H
#define UR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

typedef struct {
  char *type;
  uint8_t *cbor;
  size_t cbor_len;
} ur_t;

// Create a UR copying `type` (must pass is_ur_type()) and non-empty `cbor`.
// Returns NULL on invalid arguments or allocation failure.
UR_WARN_UNUSED_RESULT ur_t *ur_new(const char *type, const uint8_t *cbor,
                                   size_t cbor_len);

void ur_free(ur_t *ur);

// Borrowed accessors (do not free returned pointers).
const char *ur_get_type(const ur_t *ur);
const uint8_t *ur_get_cbor(const ur_t *ur);
size_t ur_get_cbor_len(const ur_t *ur);

// Copy a decoder ur_result_t (defined in ur_decoder.h) into a new ur_t.
struct ur_result;
UR_WARN_UNUSED_RESULT ur_t *ur_from_result(const struct ur_result *result);

#endif // UR_H
