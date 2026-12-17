#ifndef BYTEWORDS_H
#define BYTEWORDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

// Encoded length (excluding NUL) for `data_len` bytes in bytewords minimal
// style (payload + 4-byte CRC32, 2 chars/byte), or 0 if data_len == 0 or
// size_t would overflow.
size_t bytewords_encoded_len(size_t data_len);

// Encode as uppercase into caller-supplied `out` (capacity >=
// bytewords_encoded_len(data_len) + 1) and write the trailing NUL.
UR_WARN_UNUSED_RESULT bool bytewords_encode_into(const uint8_t *data,
                                                 size_t data_len, char *out);

// Encode bytes to a newly allocated uppercase bytewords minimal string (with
// CRC32). Free sensitive outputs with ur_wipe_and_free_str().
UR_WARN_UNUSED_RESULT bool bytewords_encode(const uint8_t *data,
                                            size_t data_len, char **encoded);

// Plain free() wrapper (does NOT wipe). Use ur_wipe_and_free() or
// ur_wipe_and_free_str() for buffers holding payload data.
void bytewords_free(void *ptr);

// Decode a bytewords minimal string (case-insensitive), verifying and
// stripping its 4-byte CRC32. The trailing 4 CRC bytes remain allocated and
// are zeroed so wiping `*decoded_len` bytes before freeing wipes the whole
// block. Returns false on malformed input or CRC32 mismatch.
UR_WARN_UNUSED_RESULT bool bytewords_decode_raw(const char *encoded,
                                                uint8_t **decoded,
                                                size_t *decoded_len);

#endif // BYTEWORDS_H
