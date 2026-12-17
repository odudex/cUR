#ifndef TEST_UTILS_H
#define TEST_UTILS_H

#include "ur_decoder.h"
#include "ur_encoder.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* File & line reading (no fixed line/count caps; caller frees). */
char **read_lines_from_file(const char *filepath, size_t *count);
void free_lines(char **lines, size_t count);

char **read_fragments_from_file(const char *filepath, int *count);
void free_fragments(char **fragments, int count);

uint8_t *read_binary_file(const char *filepath, size_t *out_len);
char *read_text_file_first_line(const char *filepath);

/* Replace trailing `old_suffix` with `new_suffix` into `out` (bounds-checked).
 */
bool replace_suffix(const char *path, const char *old_suffix,
                    const char *new_suffix, char *out, size_t out_size);

/* Buffer helpers (safe when lengths are 0). */
bool assert_bytes_equal(const uint8_t *expected, size_t expected_len,
                        const uint8_t *actual, size_t actual_len,
                        const char *label);
bool buf_contains(const uint8_t *hay, size_t hay_len, const uint8_t *needle,
                  size_t needle_len);

/* UR encode/decode test helpers. */
ur_decoder_t *ur_decode_file_fragments(const char *filepath,
                                       const char *expected_type);
bool ur_roundtrip_cbor(const char *type, const uint8_t *cbor, size_t cbor_len,
                       size_t max_fragment_len, uint8_t **out, size_t *out_len);
ur_decoder_state_t ur_feed_encoder(ur_decoder_t *dec, ur_encoder_t *enc,
                                   size_t max_parts);
ur_decoder_state_t ur_feed_one(const char *ur);
char **ur_encode_parts(const char *type, const uint8_t *payload,
                       size_t payload_len, size_t max_fragment_len,
                       size_t count, size_t *seq_len_out);

/* Hand-crafted CBOR / multipart frame builders. */
size_t test_cbor_put_uint(uint8_t *out, uint64_t value);
char *test_make_multipart_ur(uint32_t seq_num, size_t seq_len,
                             size_t message_len, uint32_t checksum,
                             const uint8_t *data, size_t fragment_len);

/* Output / crypto-account helpers. */
uint8_t *test_descriptor_to_cbor(const char *descriptor, size_t *out_len);
char *test_decode_and_render_output(const uint8_t *cbor, size_t len,
                                    bool include_checksum);
uint8_t *test_build_account_cbor(const char *const *descriptors, size_t count,
                                 uint32_t mfp, size_t *out_len);

#endif // TEST_UTILS_H
