#ifndef BYTEWORDS_H
#define BYTEWORDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

/**
 * Encoded character count (excluding NUL terminator) for `data_len` input bytes
 * in bytewords minimal style (payload + 4-byte CRC32, 2 chars per byte), or 0
 * if `data_len == 0` or the result would overflow size_t.
 */
size_t bytewords_encoded_len(size_t data_len);

/**
 * Encode bytes into caller-supplied uppercase buffer `out`, which must hold at
 * least `bytewords_encoded_len(data_len) + 1` bytes. Writes the trailing NUL.
 */
UR_WARN_UNUSED_RESULT bool bytewords_encode_into(const uint8_t *data,
                                                 size_t data_len, char *out);

/**
 * Encode bytes to bytewords minimal string (with CRC32)
 * @param data Data to encode
 * @param data_len Length of data
 * @param encoded Output encoded string (allocated)
 * @return true on success, false on error
 */
UR_WARN_UNUSED_RESULT bool bytewords_encode(const uint8_t *data,
                                            size_t data_len, char **encoded);

/**
 * Free bytewords result
 * @param ptr Pointer to free (can be char* or uint8_t*)
 */
void bytewords_free(void *ptr);

/**
 * Decode a bytewords minimal string, verifying and removing its CRC32
 * @param encoded Encoded bytewords string
 * @param decoded Output decoded bytes, without the CRC32 (allocated). The
 * four bytes the CRC32 took are still allocated behind them, and are zero:
 * wiping decoded_len bytes before freeing the buffer wipes all of it
 * @param decoded_len Output decoded length
 * @return true on success; false on a malformed string or a CRC32 mismatch
 */
UR_WARN_UNUSED_RESULT bool bytewords_decode_raw(const char *encoded,
                                                uint8_t **decoded,
                                                size_t *decoded_len);

#endif // BYTEWORDS_H
