/*
 * test_ur_envelope.c
 *
 * Envelope-layer validation and state-machine tests: NULL/empty inputs,
 * malformed URs, bad CRC, truncation, terminal states, UR type rules,
 * path/sequence syntax, multipart geometry, policy caps, stray frames, and
 * re-acceptance of dropped mixed parts.
 */

#include "bytewords.h"
#include "test_harness.h"
#include "test_utils.h"
#include "ur.h"
#include "ur_decoder.h"
#include "ur_encoder.h"
#include "utils.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef UR_MAX_MIXED_PARTS
#define UR_MAX_MIXED_PARTS 256
#endif

// Known-good multi-part UR fragment from tests/test_cases/bytes/bytes_2.
static const char VALID_FRAGMENT[] =
    "ur:bytes/26-6/lpcscyamcfadflcyvapeswvthdemjtfzjkimchhtkpinkkhyjocyhfckiol"
    "bheatcldaeedkbgaecmhyflioahkncpaecskpbsdndmetiheefzjofsceatfgcxhdcacfcp"
    "dagwesckwpmomnos";

static char *dup_fragment(void) {
  size_t n = strlen(VALID_FRAGMENT) + 1;
  char *s = malloc(n);
  if (s)
    memcpy(s, VALID_FRAGMENT, n);
  return s;
}

static void test_null_and_empty(void) {
  test_section("null_and_empty");
  ur_decoder_t *d = ur_decoder_new();
  ASSERT(d != NULL, "decoder_new returns non-NULL");

  ASSERT(ur_decoder_get_state(d) == UR_DECODER_PROCESSING,
         "fresh decoder state is PROCESSING");
  ASSERT(ur_decoder_get_state(NULL) == UR_DECODER_ERROR_NULL_POINTER,
         "get_state(NULL) returns NULL_POINTER");

  ASSERT(ur_decoder_receive_part(d, NULL) == UR_DECODER_ERROR_NULL_POINTER,
         "receive_part rejects NULL string");
  ASSERT(ur_decoder_get_state(d) == UR_DECODER_ERROR_NULL_POINTER,
         "  -> state reflects NULL_POINTER");
  ASSERT(ur_decoder_receive_part(NULL, VALID_FRAGMENT) ==
             UR_DECODER_ERROR_NULL_POINTER,
         "receive_part rejects NULL decoder");
  ASSERT(ur_decoder_receive_part(d, "") == UR_DECODER_ERROR_INVALID_SCHEME,
         "receive_part rejects empty string");

  ur_decoder_free(d);
  ur_decoder_free(NULL);
}

static void test_malformed_ur(void) {
  test_section("malformed_ur");
  static const struct {
    const char *ur;
    ur_decoder_state_t expected;
  } cases[] = {
      {"not-a-ur-at-all", UR_DECODER_ERROR_INVALID_SCHEME},
      {"http://bytes/abc", UR_DECODER_ERROR_INVALID_SCHEME},
      {"ur:", UR_DECODER_ERROR_INVALID_SCHEME},
      {"ur:/foo", UR_DECODER_ERROR_INVALID_SCHEME},
      {"ur:bytes/zzzzzzzzzzzz", UR_DECODER_ERROR_INVALID_FRAGMENT},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
    ASSERT(ur_feed_one(cases[i].ur) == cases[i].expected, cases[i].ur);
}

static void test_bad_crc(void) {
  test_section("bad_crc");
  char *mutated = dup_fragment();
  ASSERT(mutated != NULL, "dup_fragment");
  if (!mutated)
    return;

  // Replace the first 2-char minimal byteword pair ("lp") with another valid
  // pair ("ae", byte 0x00) so decoding reaches and fails the CRC32 check.
  size_t body_start = strlen("ur:bytes/26-6/");
  ASSERT(memcmp(mutated + body_start, "lp", 2) == 0,
         "reference body starts with 'lp'");
  mutated[body_start] = 'a';
  mutated[body_start + 1] = 'e';

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(d && ur_decoder_receive_part(d, mutated) ==
                  UR_DECODER_ERROR_INVALID_FRAGMENT,
         "rejects fragment with valid bytewords and bad CRC");
  ASSERT(d && ur_decoder_receive_part(d, VALID_FRAGMENT) ==
                  UR_DECODER_PROCESSING,
         "pristine fragment after transient error returns PROCESSING");
  ur_decoder_free(d);
  free(mutated);
}

static void test_truncated_fragment(void) {
  test_section("truncated_fragment");
  char *truncated = dup_fragment();
  ASSERT(truncated != NULL, "dup_fragment");
  if (!truncated)
    return;

  size_t n = strlen(truncated);
  ASSERT(n > 20, "fragment long enough to truncate");
  truncated[n - 20] = '\0';
  ASSERT(ur_feed_one(truncated) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "rejects truncated fragment");
  free(truncated);
}

static void test_empty_fragment_payload(void) {
  test_section("empty_fragment_payload");
  char *ur = test_make_multipart_ur(1, 1, 1, 0, NULL, 0);
  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur && d &&
             ur_decoder_receive_part(d, ur) ==
                 UR_DECODER_ERROR_INVALID_FRAGMENT,
         "rejects empty-byte-string fragment payload");
  ASSERT(d && ur_decoder_get_state(d) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "  -> state agrees with returned INVALID_FRAGMENT");
  ur_decoder_free(d);
  free(ur);
}

static void test_checksum_terminal(void) {
  test_section("checksum_terminal");
  static const uint8_t data[4] = {0xDE, 0xAD, 0xBE, 0xEF};
  char *ur = test_make_multipart_ur(1, 1, sizeof(data), 0, data, sizeof(data));
  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur && d &&
             ur_decoder_receive_part(d, ur) ==
                 UR_DECODER_ERROR_INVALID_CHECKSUM,
         "bad-checksum completing frame returns INVALID_CHECKSUM");
  ASSERT(d && ur_decoder_get_result(d) == NULL,
         "no result after checksum failure");
  ASSERT(d && ur_decoder_receive_part(d, VALID_FRAGMENT) ==
                  UR_DECODER_ERROR_INVALID_CHECKSUM,
         "terminal state sticks: further parts are not processed");
  ASSERT(d && ur_decoder_receive_part(d, NULL) ==
                  UR_DECODER_ERROR_INVALID_CHECKSUM,
         "terminal state beats NULL input");
  ur_decoder_free(d);
  free(ur);
}

static void test_ok_terminal(void) {
  test_section("ok_terminal");
  static const uint8_t cbor[] = {0x44, 0xDE, 0xAD, 0xBE, 0xEF};
  char *ur = NULL;
  ur_decoder_t *d = ur_decoder_new();
  ASSERT(d && ur_encoder_encode_single("bytes", cbor, sizeof(cbor), &ur),
         "encode single-part UR");
  ASSERT(d && ur && ur_decoder_receive_part(d, ur) == UR_DECODER_OK,
         "valid single-part UR returns OK");
  ASSERT(d && ur_decoder_get_state(d) == UR_DECODER_OK, "state polls as OK");
  ASSERT(d && ur_decoder_get_result(d) != NULL,
         "OK guarantees non-NULL result");
  ASSERT(d && ur_decoder_receive_part(d, VALID_FRAGMENT) == UR_DECODER_OK,
         "terminal OK sticks: further parts are not processed");
  ur_decoder_free(d);
  ur_wipe_and_free_str(ur);
}

static void test_ur_new_type_validation(void) {
  test_section("ur_new_type_validation");
  static const uint8_t cbor[] = {0x41, 0x01};

  ur_t *u = ur_new("crypto-psbt", cbor, sizeof(cbor));
  ASSERT(u != NULL, "ur_new accepts a valid type");
  ur_free(u);

  static const char *const bad[] = {"BYTES", "with space", "", "-bytes",
                                    "bytes-"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    ASSERT(ur_new(bad[i], cbor, sizeof(cbor)) == NULL,
           "ur_new rejects invalid type");

  char *single = NULL;
  ASSERT(!ur_encoder_encode_single("with space", cbor, sizeof(cbor), &single),
         "ur_encoder_encode_single rejects an invalid type");
  ASSERT(single == NULL, "failed single-part encoding leaves output NULL");
  ASSERT(ur_encoder_new("with space", cbor, sizeof(cbor), 10, 0, 1) == NULL,
         "ur_encoder_new rejects an invalid type");
}

static void test_multipart_geometry(void) {
  test_section("multipart_geometry");
  const uint32_t crc = 0x11223344u;

  static const struct {
    size_t seq_len, message_len, frag_len;
    ur_decoder_state_t expected;
    const char *what;
  } cases[] = {
      {1, 262144, 1, UR_DECODER_ERROR_INVALID_FRAGMENT,
       "1-byte fragment claiming 256KiB rejected"},
      {2, 100000, 1, UR_DECODER_ERROR_INVALID_FRAGMENT,
       "fragment far shorter than ceil(message_len/seq_len) rejected"},
      {2, 10, 5, UR_DECODER_PROCESSING,
       "correct geometry (ceil(10/2)==5) accepted"},
      {2, 10, 4, UR_DECODER_ERROR_INVALID_FRAGMENT,
       "fragment one byte short rejected"},
      {2, 10, 6, UR_DECODER_ERROR_INVALID_FRAGMENT,
       "fragment one byte over rejected"},
      {2, 11, 6, UR_DECODER_PROCESSING,
       "correct geometry with rounding (ceil(11/2)==6) accepted"},
      {10, 1, 1, UR_DECODER_ERROR_INVALID_FRAGMENT,
       "phantom fragment geometry (message_len=1, seq_len=10) rejected"},
      {2147483649u, 2147483650u, 2, UR_DECODER_ERROR_INVALID_FRAGMENT,
       "phantom fragment geometry past 2^31 rejected as malformed"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char *ur = test_make_multipart_ur(1, cases[i].seq_len, cases[i].message_len,
                                      crc, NULL, cases[i].frag_len);
    ASSERT(ur && ur_feed_one(ur) == cases[i].expected, cases[i].what);
    free(ur);
  }

  // Trailing byte after [1, 2, 10, 0x11223344, h'0102030405'].
  static const uint8_t trailing[] = {0x85, 0x01, 0x02, 0x0a, 0x1a, 0x11,
                                     0x22, 0x33, 0x44, 0x45, 1,    2,
                                     3,    4,    5,    0x00};
  char *bw = NULL;
  char frame[256];
  bool ok = bytewords_encode(trailing, sizeof(trailing), &bw);
  if (ok)
    snprintf(frame, sizeof(frame), "ur:bytes/1-2/%s", bw);
  ASSERT(ok && ur_feed_one(frame) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "trailing bytes after fountain CBOR array rejected");
  bytewords_free(bw);
}

static void test_unsupported_size_is_terminal(void) {
  test_section("unsupported_size_is_terminal");
  const uint32_t crc = 0x11223344u;

  char *ur = test_make_multipart_ur(1, 2000, 20000, crc, NULL, 10);
  ASSERT(ur != NULL, "built over-cap seq_len fragment");
  if (ur) {
    ur_decoder_t *d = ur_decoder_new();
    ur_decoder_state_t s = ur_decoder_receive_part(d, ur);
    ASSERT(s == UR_DECODER_ERROR_UNSUPPORTED_SIZE,
           "seq_len over cap reports UNSUPPORTED_SIZE");
    ASSERT(ur_decoder_state_is_terminal(s), "UNSUPPORTED_SIZE is terminal");
    ASSERT(ur_decoder_state_is_error(s), "UNSUPPORTED_SIZE is an error");
    ASSERT(ur_decoder_receive_part(d, VALID_FRAGMENT) ==
               UR_DECODER_ERROR_UNSUPPORTED_SIZE,
           "UNSUPPORTED_SIZE survives a subsequent valid part");
    ur_decoder_free(d);
    free(ur);
  }

  ur = test_make_multipart_ur(1, 2, 300000, crc, NULL, 150000);
  ASSERT(ur && ur_feed_one(ur) == UR_DECODER_ERROR_UNSUPPORTED_SIZE,
         "message_len over cap reports UNSUPPORTED_SIZE");
  free(ur);

  ASSERT(ur_feed_one("ur:bytes/1-2/notbytewords") ==
             UR_DECODER_ERROR_INVALID_FRAGMENT,
         "malformed fragment stays transient INVALID_FRAGMENT");
  ASSERT(ur_feed_one("ur:bytes/1-1025/notbytewords") ==
             UR_DECODER_ERROR_INVALID_FRAGMENT,
         "over-cap seq_len with undecodable body stays transient");

  ur = test_make_multipart_ur(1, 2000, 20000, crc, NULL, 9);
  ASSERT(ur && ur_feed_one(ur) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "over-cap seq_len with bad geometry stays transient");
  free(ur);
}

static void test_path_components(void) {
  test_section("path_components");
  uint8_t message[50];
  for (size_t i = 0; i < sizeof(message); i++)
    message[i] = (uint8_t)i;
  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof(message), 20, 0, 10);
  char *part = NULL, *single = NULL;
  if (!enc || !ur_encoder_next_part(enc, &part) ||
      !ur_encoder_encode_single("bytes", message, 20, &single)) {
    ASSERT(false, "built reference parts");
    ur_encoder_free(enc);
    free(part);
    free(single);
    return;
  }
  const char *body = strchr(part + strlen("UR:BYTES/"), '/') + 1;
  const char *single_body = single + strlen("UR:BYTES/");

  static const struct {
    const char *seq;
    ur_decoder_state_t expected;
  } cases[] = {
      {"1-3", UR_DECODER_PROCESSING},
      {"+1-3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1-+3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {" 1-3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1- 3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1-3-99", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1--3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1-", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"-3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"0-3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1-0", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1-3x", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"4294967297-3", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
      {"1-4294967299", UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char frame[1024];
    snprintf(frame, sizeof(frame), "ur:bytes/%s/%s", cases[i].seq, body);
    ASSERT(ur_feed_one(frame) == cases[i].expected, cases[i].seq);
  }

  static const char *const layouts[] = {"ur:bytes//%s", "ur:bytes/%s/"};
  for (size_t i = 0; i < 2; i++) {
    char frame[1024];
    snprintf(frame, sizeof(frame), layouts[i], single_body);
    ASSERT(ur_feed_one(frame) == UR_DECODER_ERROR_INVALID_SEQUENCE_COMPONENT,
           layouts[i]);
  }

  ASSERT(ur_feed_one("ur:bytes/1/2/3/4/5/6/7/8/9/10/11") ==
             UR_DECODER_ERROR_INVALID_PATH_LENGTH,
         "reports INVALID_PATH_LENGTH for >10 path segments");

  ur_wipe_and_free_str(part);
  ur_wipe_and_free_str(single);
  ur_encoder_free(enc);
}

static void test_stray_frames(void) {
  test_section("stray_frames");
  uint8_t message[300];
  for (size_t i = 0; i < sizeof(message); i++)
    message[i] = (uint8_t)(i * 7);

  static const char *const misread[] = {
      "ur:crypto-psbt/1-3/aaaaaaaaaaaa",
      "ur:crypto-psbt/aeadaoaxaeadaoax",
      "ur:crypto-psbt/1-3/aeadaoaxaeadaoax",
  };
  for (size_t i = 0; i < sizeof(misread) / sizeof(misread[0]); i++) {
    ur_encoder_t *enc =
        ur_encoder_new("bytes", message, sizeof(message), 50, 0, 10);
    ur_decoder_t *dec = ur_decoder_new();
    ur_decoder_state_t state = ur_decoder_receive_part(dec, misread[i]);
    ASSERT(state == UR_DECODER_ERROR_INVALID_FRAGMENT &&
               !ur_decoder_state_is_terminal(state),
           misread[i]);
    ASSERT(enc && ur_feed_encoder(dec, enc, 40) == UR_DECODER_OK,
           "  -> stream of another type still decodes");
    ur_decoder_free(dec);
    ur_encoder_free(enc);
  }

  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof(message), 50, 0, 10);
  ur_encoder_t *other =
      ur_encoder_new("crypto-psbt", message, sizeof(message), 50, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  ASSERT(enc && other && ur_feed_encoder(dec, enc, 2) == UR_DECODER_PROCESSING,
         "started a bytes message");
  ASSERT(ur_feed_encoder(dec, other, 1) == UR_DECODER_ERROR_INVALID_TYPE,
         "valid frame of another type is rejected");

  char *foreign_same_seq =
      test_make_multipart_ur(2, 6, sizeof(message), 0xdeadbeefu, NULL, 50);
  ASSERT(foreign_same_seq && ur_decoder_receive_part(dec, foreign_same_seq) ==
                                 UR_DECODER_ERROR_INVALID_PART,
         "foreign frame with matching seq_num is rejected");
  free(foreign_same_seq);

  char *stray_single = NULL;
  ASSERT(ur_encoder_encode_single("bytes", message, 16, &stray_single) &&
             ur_decoder_receive_part(dec, stray_single) ==
                 UR_DECODER_ERROR_INVALID_PART,
         "stray single-part frame mid-message is rejected");
  ur_wipe_and_free_str(stray_single);

  char *oversize =
      test_make_multipart_ur(1, 2000, 20000, 0x11223344u, NULL, 10);
  ASSERT(oversize && ur_decoder_receive_part(dec, oversize) ==
                         UR_DECODER_ERROR_INVALID_PART,
         "over-size frame mid-message is transient INVALID_PART");
  free(oversize);

  ur_result_t *result = NULL;
  ASSERT(ur_feed_encoder(dec, enc, 40) == UR_DECODER_OK &&
             (result = ur_decoder_get_result(dec)) != NULL &&
             assert_bytes_equal(message, sizeof(message), result->cbor_data,
                                result->cbor_len, "stray-frame recovery"),
         "  -> message still completes");
  ur_decoder_free(dec);
  ur_encoder_free(other);
  ur_encoder_free(enc);
}

static void test_encoder_respects_decoder_limits(void) {
  test_section("encoder_respects_decoder_limits");
  size_t big_len = UR_MAX_MESSAGE_LEN + 1000;
  uint8_t *big = malloc(big_len);
  ASSERT(big != NULL, "allocated test message");
  if (!big)
    return;
  for (size_t i = 0; i < big_len; i++)
    big[i] = (uint8_t)(i * 13);

  size_t at_cap = (size_t)UR_MAX_SEQ_LEN * 10;
  if (at_cap <= UR_MAX_MESSAGE_LEN) {
    ur_encoder_t *enc = ur_encoder_new("bytes", big, at_cap, 10, 0, 10);
    ur_decoder_t *dec = ur_decoder_new();
    ASSERT(enc && ur_encoder_seq_len(enc) == UR_MAX_SEQ_LEN &&
               ur_feed_encoder(dec, enc, 1) == UR_DECODER_PROCESSING,
           "message of exactly UR_MAX_SEQ_LEN parts encodes and is accepted");
    ur_decoder_free(dec);
    ur_encoder_free(enc);
  }

  ur_encoder_t *enc = ur_encoder_new("bytes", big, at_cap + 1, 10, 0, 5);
  ASSERT(!enc && !ur_encoder_within_limits(at_cap + 1, 10, 5),
         "one part over UR_MAX_SEQ_LEN is refused");
  ur_encoder_free(enc);

  enc = ur_encoder_new("bytes", big, big_len, 1000, 0, 10);
  ASSERT(!enc, "multi-part message over UR_MAX_MESSAGE_LEN is refused");
  ur_encoder_free(enc);

  enc = ur_encoder_new("bytes", big, big_len, big_len, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  ASSERT(enc && ur_encoder_is_single_part(enc) &&
             ur_feed_encoder(dec, enc, 1) == UR_DECODER_OK,
         "single-part message over UR_MAX_MESSAGE_LEN encodes and decodes");
  ur_decoder_free(dec);
  ur_encoder_free(enc);

  ASSERT(!ur_encoder_within_limits(5, 100, 10),
         "message shorter than min_fragment_len cannot be fragmented");
  free(big);

  char *bw_out = NULL;
  uint8_t dummy = 0;
  ASSERT(!bytewords_encode(&dummy, SIZE_MAX / 2, &bw_out),
         "bytewords_encode rejects overflowing length");
}

static void test_dropped_parts_are_taken_again(void) {
  test_section("dropped_parts_are_taken_again");
  // Size above UR_MAX_MIXED_PARTS so the mixed table fills regardless of any
  // compile-time override (while keeping seq_len <= UR_MAX_SEQ_LEN).
  size_t frames_count = (size_t)UR_MAX_MIXED_PARTS + 200;
  size_t seq_len = (size_t)UR_MAX_MIXED_PARTS * 2 + 88;
  if (seq_len > UR_MAX_SEQ_LEN)
    seq_len = UR_MAX_SEQ_LEN;
  size_t repeated = 100;
  size_t msg_len = seq_len * 10;
  if (msg_len > UR_MAX_MESSAGE_LEN) {
    seq_len = UR_MAX_MESSAGE_LEN / 10;
    msg_len = seq_len * 10;
  }

  uint8_t *message = malloc(msg_len);
  for (size_t i = 0; message && i < msg_len; i++)
    message[i] = (uint8_t)(i * 29 + 3);
  char **frames = calloc(frames_count, sizeof(char *));
  ur_encoder_t *enc = message ? ur_encoder_new("bytes", message, msg_len, 10,
                                               (uint32_t)seq_len, 10)
                              : NULL;
  ur_decoder_t *dec = ur_decoder_new();
  bool built =
      message && frames && enc && dec && ur_encoder_seq_len(enc) == seq_len;

  for (size_t i = 0; built && i < frames_count; i++) {
    built = ur_encoder_next_part(enc, &frames[i]);
    if (built)
      (void)!ur_decoder_receive_part(dec, frames[i]);
  }
  ASSERT(built && ur_decoder_get_state(dec) == UR_DECODER_PROCESSING,
         "fed more mixed parts than UR_MAX_MIXED_PARTS");

  size_t before = ur_decoder_processed_parts_count(dec);
  for (size_t i = frames_count - repeated; built && i < frames_count; i++)
    (void)!ur_decoder_receive_part(dec, frames[i]);
  ASSERT(built && ur_decoder_processed_parts_count(dec) > before,
         "parts dropped for want of room are processed when shown again");

  // Feeding the remaining stream after drops must still complete the message.
  ur_decoder_state_t final_state =
      built ? ur_feed_encoder(dec, enc, seq_len * 8 + 400)
            : UR_DECODER_ERROR_MEMORY;
  ur_result_t *res =
      (final_state == UR_DECODER_OK) ? ur_decoder_get_result(dec) : NULL;
  ASSERT(res && assert_bytes_equal(message, msg_len, res->cbor_data,
                                   res->cbor_len, "post-drop decode"),
         "message completes cleanly after mixed-table overflow");

  free_lines(frames, frames_count);
  ur_decoder_free(dec);
  ur_encoder_free(enc);
  free(message);
}

int main(void) {
  test_null_and_empty();
  test_malformed_ur();
  test_bad_crc();
  test_truncated_fragment();
  test_empty_fragment_payload();
  test_checksum_terminal();
  test_ok_terminal();
  test_ur_new_type_validation();
  test_multipart_geometry();
  test_unsupported_size_is_terminal();
  test_path_components();
  test_stray_frames();
  test_encoder_respects_decoder_limits();
  test_dropped_parts_are_taken_again();
  return test_finish("UR Envelope");
}
