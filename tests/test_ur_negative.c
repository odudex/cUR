/*
 * test_ur_negative.c
 *
 * Negative-path tests: NULL / empty inputs, malformed UR strings,
 * bad CRC, truncated fragment, malformed CBOR. Every assertion
 * verifies that the API rejects cleanly and does not crash. Running
 * this under `make DEBUG=1 test` also checks memory safety on every
 * rejection path via ASan/UBSan.
 */

#include "../src/bytewords.h"
#include "../src/fountain_decoder.h"
#include "../src/fountain_encoder.h"
#include "../src/fountain_types.h"
#include "../src/fountain_utils.h"
#include "../src/types/bip39.h"
#include "../src/types/bytes_type.h"
#include "../src/types/cbor_decoder.h"
#include "../src/types/cbor_encoder.h"
#include "../src/types/output.h"
#include "../src/types/psbt.h"
#include "../src/ur.h"
#include "../src/ur_decoder.h"
#include "../src/ur_encoder.h"
#include "../src/utils.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int asserts = 0;
static int failures = 0;

#define ASSERT(cond, msg)                                                      \
  do {                                                                         \
    asserts++;                                                                 \
    if (!(cond)) {                                                             \
      fprintf(stderr, "  FAIL @%d: %s\n", __LINE__, msg);                      \
      failures++;                                                              \
    } else {                                                                   \
      printf("  PASS %s\n", msg);                                              \
    }                                                                          \
  } while (0)

// A known-good multi-part UR fragment from tests/test_cases/bytes/bytes_2.
// Lowercased so mutations below can flip letters predictably.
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
  printf("\n=== null_and_empty ===\n");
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
  ur_decoder_free(NULL); // no-op, must not crash

  ASSERT(bytes_from_cbor(NULL, 0) == NULL,
         "bytes_from_cbor(NULL, 0) returns NULL");
  ASSERT(bytes_from_cbor(NULL, 100) == NULL,
         "bytes_from_cbor(NULL, 100) returns NULL");
  uint8_t buf[1] = {0};
  ASSERT(bytes_from_cbor(buf, 0) == NULL,
         "bytes_from_cbor(buf, 0) returns NULL");

  // A decode-only registry item has no to_data_item to call: bip39 is one.
  char *words[] = {(char *)"abandon"};
  bip39_data_t *b = bip39_new(words, 1, "en");
  registry_item_t *ri = b ? bip39_to_registry_item(b) : NULL;
  size_t out_len = 0;
  uint8_t *cbor = ri ? registry_item_to_cbor(ri, &out_len) : NULL;
  ASSERT(b && ri && cbor == NULL,
         "registry_item_to_cbor fails safely when to_data_item is NULL");
  free(cbor);
  free(ri);
  bip39_free(b);
}

static void test_malformed_ur(void) {
  printf("\n=== malformed_ur ===\n");
  const char *cases[] = {
      "not-a-ur-at-all",       "http://bytes/abc", "ur:", "ur:/foo",
      "ur:bytes/zzzzzzzzzzzz", // not valid bytewords
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    ur_decoder_t *d = ur_decoder_new();
    ur_decoder_state_t state = ur_decoder_receive_part(d, cases[i]);
    ASSERT(ur_decoder_state_is_error(state), cases[i]);
    ur_decoder_free(d);
  }
}

static void test_bad_crc(void) {
  printf("\n=== bad_crc ===\n");
  char *mutated = dup_fragment();
  ASSERT(mutated != NULL, "dup_fragment");

  // Flip a letter deep in the bytewords body. Bytewords is 4-letter words
  // where only the 1st and 4th letter are used; swapping either changes the
  // decoded byte, so the trailing CRC32 mismatches and the fragment is
  // rejected.
  size_t body_start = strlen("ur:bytes/26-6/");
  size_t mid = body_start + (strlen(mutated) - body_start) / 2;
  mutated[mid] = (mutated[mid] == 'a' ? 'b' : 'a');

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur_decoder_state_is_error(ur_decoder_receive_part(d, mutated)),
         "rejects fragment with flipped letter");

  // Transient errors clear on the next receive_part: feeding a pristine
  // fragment into the same decoder resumes decoding.
  ASSERT(ur_decoder_receive_part(d, VALID_FRAGMENT) == UR_DECODER_PROCESSING,
         "pristine fragment after transient error returns PROCESSING");

  ur_decoder_free(d);
  free(mutated);
}

static void test_truncated_fragment(void) {
  printf("\n=== truncated_fragment ===\n");
  char *truncated = dup_fragment();
  ASSERT(truncated != NULL, "dup_fragment");

  size_t n = strlen(truncated);
  ASSERT(n > 20, "fragment long enough to truncate");
  // Cut the last 20 chars — removes the trailing CRC32 region entirely.
  truncated[n - 20] = '\0';

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur_decoder_state_is_error(ur_decoder_receive_part(d, truncated)),
         "rejects truncated fragment");
  ur_decoder_free(d);
  free(truncated);
}

// Regression for the empty-fragment double-free: a multi-part UR whose
// CBOR body carries a zero-length byte string (head 0x40). The old
// zero-copy path called safe_realloc(cbor_data, 0) which on glibc/musl
// frees the buffer and returns NULL, leaving fragment_data dangling and
// causing a double-free on the create_fountain_part_from_cbor fail
// branch. Must reject cleanly.
static void test_empty_fragment_payload(void) {
  printf("\n=== empty_fragment_payload ===\n");
  // CBOR: [seq_num=1, seq_len=1, message_len=1, checksum=0, h''].
  uint8_t cbor[] = {0x85, 0x01, 0x01, 0x01, 0x00, 0x40};
  char *bytewords = NULL;
  ASSERT(bytewords_encode(cbor, sizeof(cbor), &bytewords),
         "bytewords_encode crafted fragment");

  size_t n = strlen("ur:bytes/1-1/") + strlen(bytewords) + 1;
  char *ur = malloc(n);
  ASSERT(ur != NULL, "alloc ur string");
  snprintf(ur, n, "ur:bytes/1-1/%s", bytewords);

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur_decoder_receive_part(d, ur) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "rejects empty-byte-string fragment payload");
  ASSERT(ur_decoder_get_state(d) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "  -> state agrees with returned INVALID_FRAGMENT");

  ur_decoder_free(d);
  free(bytewords);
  free(ur);
}

// A 1-of-1 multipart fragment whose CBOR checksum field is deliberately
// wrong: the fountain layer completes, verification fails, and the decoder
// must land in the terminal INVALID_CHECKSUM state and stay there.
static void test_checksum_terminal(void) {
  printf("\n=== checksum_terminal ===\n");
  // CBOR: [seq_num=1, seq_len=1, message_len=4, checksum=0, h'DEADBEEF'].
  // CRC32 of DEADBEEF is not 0, so verification fails.
  uint8_t cbor[] = {0x85, 0x01, 0x01, 0x04, 0x00, 0x44, 0xDE, 0xAD, 0xBE, 0xEF};
  char *bytewords = NULL;
  ASSERT(bytewords_encode(cbor, sizeof(cbor), &bytewords),
         "bytewords_encode crafted fragment");

  size_t n = strlen("ur:bytes/1-1/") + strlen(bytewords) + 1;
  char *ur = malloc(n);
  ASSERT(ur != NULL, "alloc ur string");
  snprintf(ur, n, "ur:bytes/1-1/%s", bytewords);

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur_decoder_receive_part(d, ur) == UR_DECODER_ERROR_INVALID_CHECKSUM,
         "bad-checksum completing frame returns INVALID_CHECKSUM");
  ASSERT(ur_decoder_get_result(d) == NULL, "no result after checksum failure");
  ASSERT(ur_decoder_receive_part(d, VALID_FRAGMENT) ==
             UR_DECODER_ERROR_INVALID_CHECKSUM,
         "terminal state sticks: further parts are not processed");
  ASSERT(ur_decoder_receive_part(d, NULL) == UR_DECODER_ERROR_INVALID_CHECKSUM,
         "terminal state beats NULL input");

  ur_decoder_free(d);
  free(bytewords);
  free(ur);
}

// A valid single-part UR reaches the terminal OK state: the result is
// guaranteed non-NULL and further parts are ignored.
static void test_ok_terminal(void) {
  printf("\n=== ok_terminal ===\n");
  // CBOR byte string h'DEADBEEF' as the single-part payload.
  uint8_t cbor[] = {0x44, 0xDE, 0xAD, 0xBE, 0xEF};
  char *bytewords = NULL;
  ASSERT(bytewords_encode(cbor, sizeof(cbor), &bytewords),
         "bytewords_encode single-part payload");

  size_t n = strlen("ur:bytes/") + strlen(bytewords) + 1;
  char *ur = malloc(n);
  ASSERT(ur != NULL, "alloc ur string");
  snprintf(ur, n, "ur:bytes/%s", bytewords);

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(ur_decoder_receive_part(d, ur) == UR_DECODER_OK,
         "valid single-part UR returns OK");
  ASSERT(ur_decoder_get_state(d) == UR_DECODER_OK, "state polls as OK");
  ASSERT(ur_decoder_get_result(d) != NULL, "OK guarantees non-NULL result");
  ASSERT(ur_decoder_receive_part(d, VALID_FRAGMENT) == UR_DECODER_OK,
         "terminal OK sticks: further parts are not processed");

  ur_decoder_free(d);
  free(bytewords);
  free(ur);
}

static void test_malformed_cbor(void) {
  printf("\n=== malformed_cbor ===\n");

  // Major type 2 (byte string), says "1-byte length follows" but buffer ends.
  uint8_t truncated_len[] = {0x58};
  ASSERT(bytes_from_cbor(truncated_len, sizeof(truncated_len)) == NULL,
         "rejects CBOR with missing length byte");

  // Declares 0x20 (32) bytes of body, but buffer has 0 body bytes.
  uint8_t len_overrun[] = {0x58, 0x20};
  ASSERT(bytes_from_cbor(len_overrun, sizeof(len_overrun)) == NULL,
         "rejects CBOR with length exceeding buffer");

  // Major type 4 (array) — valid CBOR, but wrong type for bytes.
  uint8_t wrong_type[] = {0x80};
  ASSERT(bytes_from_cbor(wrong_type, sizeof(wrong_type)) == NULL,
         "rejects CBOR with wrong major type for bytes");

  uint8_t psbt_trailing[] = {0x41, 0x00, 0x00};
  ASSERT(psbt_from_cbor(psbt_trailing, sizeof(psbt_trailing)) == NULL,
         "psbt_from_cbor rejects trailing bytes");
}

// Regression for the fountain-layer heap out-of-bounds read in
// reduce_part_by_part. Every part of a message carries the same padded
// fragment length; a malformed stream that varies it (a short degree-1 part
// {0} establishing the length, then a longer part whose fragment set contains
// 0) used to reach the XOR reduction, where ur_xor read the longer part's
// length out of the shorter stored part's buffer. The decoder must reject any
// length-mismatched part at receive time so the reduction is never reached.
// Under `make DEBUG=1 test` (ASan) this also proves there is no OOB access.
static void test_fountain_fragment_length_mismatch(void) {
  printf("\n=== fountain_fragment_length_mismatch ===\n");
  const size_t short_len = 10, long_len = 4000;
  const uint32_t checksum = 0x11223344u;

  // Sweep second-part sequence numbers: for at least one of them the decoder's
  // fragment selection yields a set that strictly contains the stored {0},
  // which is what drives reduce_part_by_part. The first part fixes the
  // expected fragment length at short_len, so every long_len part must be
  // rejected regardless of its index set.
  int trials = 0, rejected = 0, seeded = 0;
  for (uint32_t seq = 2; seq < 400; seq++) {
    fountain_decoder_t *d = fountain_decoder_new();

    fountain_encoder_part_t simple = {0};
    simple.seq_num = 1;
    simple.seq_len = 2;
    simple.message_len = 2 * short_len;
    simple.checksum = checksum;
    simple.data = calloc(short_len, 1);
    simple.data_len = short_len;
    // degree-1 {0}, establishes the expected fragment length
    if (fountain_decoder_receive_part(d, &simple))
      seeded++;
    fountain_encoder_part_free(&simple);

    fountain_encoder_part_t longer = {0};
    longer.seq_num = seq;
    longer.seq_len = 2;
    longer.message_len = 2 * short_len;
    longer.checksum = checksum;
    longer.data = calloc(long_len, 1);
    longer.data_len = long_len;
    bool accepted = fountain_decoder_receive_part(d, &longer);
    fountain_encoder_part_free(&longer);

    trials++;
    if (!accepted)
      rejected++;

    fountain_decoder_free(d);
  }

  ASSERT(seeded == trials, "every seed part was accepted");
  ASSERT(rejected == trials,
         "length-mismatched fountain parts are all rejected (no OOB reduce)");
}

static void test_ur_new_type_validation(void) {
  printf("\n=== ur_new_type_validation ===\n");
  const uint8_t cbor[] = {0x41, 0x01};

  ur_t *u = ur_new("crypto-psbt", cbor, sizeof(cbor));
  ASSERT(u != NULL, "ur_new accepts a valid type");
  ur_free(u);

  ASSERT(ur_new("BYTES", cbor, sizeof(cbor)) == NULL,
         "ur_new rejects uppercase type");
  ASSERT(ur_new("with space", cbor, sizeof(cbor)) == NULL,
         "ur_new rejects type with space");
  ASSERT(ur_new("", cbor, sizeof(cbor)) == NULL, "ur_new rejects empty type");
  ASSERT(ur_new("-bytes", cbor, sizeof(cbor)) == NULL,
         "ur_new rejects leading dash");
  ASSERT(ur_new("bytes-", cbor, sizeof(cbor)) == NULL,
         "ur_new rejects trailing dash");

  char *single = NULL;
  ASSERT(!ur_encoder_encode_single("with space", cbor, sizeof(cbor), &single),
         "ur_encoder_encode_single rejects an invalid type");
  ASSERT(single == NULL, "failed single-part encoding leaves output NULL");

  ASSERT(ur_encoder_new("with space", cbor, sizeof(cbor), 10, 0, 1) == NULL,
         "ur_encoder_new rejects an invalid type");
}

static void test_fountain_fragment_floor(void) {
  printf("\n=== fountain_fragment_floor ===\n");
  uint8_t msg[64];
  memset(msg, 0xAB, sizeof(msg));

  ASSERT(fountain_encoder_new(msg, sizeof(msg), 9, 0, 1) == NULL,
         "fountain_encoder_new rejects max_fragment_len < 10");
  fountain_encoder_t *e = fountain_encoder_new(msg, sizeof(msg), 10, 0, 1);
  ASSERT(e != NULL, "fountain_encoder_new accepts max_fragment_len == 10");
  fountain_encoder_free(e);
}

static void test_fountain_seq_num_no_wrap(void) {
  printf("\n=== fountain_seq_num_no_wrap ===\n");
  uint8_t msg[64];
  memset(msg, 0xAB, sizeof(msg));

  // Starting one below the ceiling still yields exactly one part; the next
  // call would wrap seq_num to 0 (an invalid part number that also asks
  // choose_fragments for fragment index (uint32_t)-1), so it must fail.
  fountain_encoder_t *e =
      fountain_encoder_new(msg, sizeof(msg), 20, UINT32_MAX - 1, 10);
  ASSERT(e != NULL, "fountain_encoder_new accepts first_seq_num near the top");
  if (e) {
    fountain_encoder_part_t part;
    memset(&part, 0, sizeof(part));
    ASSERT(fountain_encoder_next_part(e, &part),
           "next_part succeeds at seq_num == UINT32_MAX");
    fountain_encoder_part_free(&part);
    ASSERT(!fountain_encoder_next_part(e, &part),
           "next_part refuses to wrap seq_num past UINT32_MAX");
    fountain_encoder_free(e);
  }
}

static void test_empty_bytes_cbor_roundtrip(void) {
  printf("\n=== empty_bytes_cbor_roundtrip ===\n");
  // Regression: 0x40 (empty byte string) must decode. safe_malloc(0) returns
  // NULL, which decode_bytes used to misread as OOM, so bytes_from_cbor
  // rejected the exact CBOR bytes_to_cbor produced for an empty payload.
  bytes_data_t *b = bytes_new(NULL, 0);
  ASSERT(b != NULL, "bytes_new accepts an empty payload");

  size_t cbor_len = 0;
  uint8_t *cbor = b ? bytes_to_cbor(b, &cbor_len) : NULL;
  bytes_free(b);
  ASSERT(cbor != NULL && cbor_len == 1 && cbor[0] == 0x40,
         "empty Bytes encodes to 0x40");

  bytes_data_t *back = cbor ? bytes_from_cbor(cbor, cbor_len) : NULL;
  ASSERT(back != NULL, "empty Bytes CBOR (0x40) decodes");
  if (back) {
    size_t len = 99;
    (void)bytes_get_data(back, &len);
    ASSERT(len == 0, "decoded empty Bytes has length 0");
    bytes_free(back);
  }
  free(cbor);
}

static void test_bytes_raw_limit(void) {
  printf("\n=== bytes_raw_limit ===\n");
  // The largest payload encodes to exactly 1 MiB and one byte more is
  // rejected. The bindings use this boundary to tell an oversize input
  // (ValueError) from a failed allocation (MemoryError).
  size_t len = BYTES_RAW_MAX_LEN + 1;
  uint8_t *data = calloc(len, 1);
  size_t cbor_len = 0;
  uint8_t *cbor = data ? bytes_raw_to_cbor(data, len - 1, &cbor_len) : NULL;
  ASSERT(cbor != NULL && cbor_len == 1024u * 1024u,
         "a payload of BYTES_RAW_MAX_LEN encodes to exactly 1 MiB");
  free(cbor);
  cbor = data ? bytes_raw_to_cbor(data, len, &cbor_len) : NULL;
  ASSERT(cbor == NULL, "a payload over BYTES_RAW_MAX_LEN is rejected");
  free(cbor);
  free(data);
}

// --- helpers for hand-crafting multipart UR strings ---------------------

static void cbor_put_uint(uint8_t *buf, size_t *len, uint64_t v) {
  if (v < 24) {
    buf[(*len)++] = (uint8_t)v;
  } else if (v <= 0xff) {
    buf[(*len)++] = 0x18;
    buf[(*len)++] = (uint8_t)v;
  } else if (v <= 0xffff) {
    buf[(*len)++] = 0x19;
    buf[(*len)++] = (uint8_t)(v >> 8);
    buf[(*len)++] = (uint8_t)v;
  } else {
    buf[(*len)++] = 0x1a;
    buf[(*len)++] = (uint8_t)(v >> 24);
    buf[(*len)++] = (uint8_t)(v >> 16);
    buf[(*len)++] = (uint8_t)(v >> 8);
    buf[(*len)++] = (uint8_t)v;
  }
}

// Build "ur:bytes/<seq_num>-<seq_len>/<bytewords>" carrying the given header
// fields and a zero-filled fragment of fragment_len bytes. Caller frees.
static char *make_multipart_ur(uint32_t seq_num, size_t seq_len,
                               size_t message_len, uint32_t checksum,
                               size_t fragment_len) {
  uint8_t *cbor = malloc(fragment_len + 64);
  if (!cbor)
    return NULL;
  size_t n = 0;
  cbor[n++] = 0x85; // array(5)
  cbor_put_uint(cbor, &n, seq_num);
  cbor_put_uint(cbor, &n, seq_len);
  cbor_put_uint(cbor, &n, message_len);
  cbor_put_uint(cbor, &n, checksum);
  if (fragment_len < 24) {
    cbor[n++] = (uint8_t)(0x40 | fragment_len);
  } else if (fragment_len <= 0xff) {
    cbor[n++] = 0x58;
    cbor[n++] = (uint8_t)fragment_len;
  } else if (fragment_len <= 0xffff) {
    cbor[n++] = 0x59;
    cbor[n++] = (uint8_t)(fragment_len >> 8);
    cbor[n++] = (uint8_t)fragment_len;
  } else {
    // 4-byte length. The 0x59 form above tops out at 65535, and silently
    // truncating past that made the declared length disagree with the bytes
    // actually appended - a malformed vector masquerading as an over-size one.
    cbor[n++] = 0x5a;
    cbor[n++] = (uint8_t)(fragment_len >> 24);
    cbor[n++] = (uint8_t)(fragment_len >> 16);
    cbor[n++] = (uint8_t)(fragment_len >> 8);
    cbor[n++] = (uint8_t)fragment_len;
  }
  memset(cbor + n, 0, fragment_len);
  n += fragment_len;

  char *bw = NULL;
  bool ok = bytewords_encode(cbor, n, &bw);
  free(cbor);
  if (!ok || !bw)
    return NULL;

  size_t out_len = strlen(bw) + 64;
  char *out = malloc(out_len);
  if (out)
    snprintf(out, out_len, "ur:bytes/%u-%zu/%s", seq_num, seq_len, bw);
  free(bw);
  return out;
}

static ur_decoder_state_t feed_one(const char *ur) {
  ur_decoder_t *d = ur_decoder_new();
  ur_decoder_state_t s = ur_decoder_receive_part(d, ur);
  ur_decoder_free(d);
  return s;
}

// Regression for the uninitialised-heap read at fountain reassembly. Nothing
// tied a fragment's length to the declared message_len, so a frame could claim
// a message far larger than its fragments supply; reassembly then allocated
// message_len uninitialised bytes, filled in only what arrived, and CRC'd the
// whole buffer. Under ASan/UBSan this also exercises the rejection paths.
static void test_multipart_geometry(void) {
  printf("\n=== multipart_geometry ===\n");
  const uint32_t crc = 0x11223344u;

  // The reported case: one tiny fragment claiming a 256 KiB message. Rejected
  // outright, and in particular never reaches the 256 KiB alloc + CRC.
  char *ur = make_multipart_ur(1, 1, 262144, crc, 1);
  ASSERT(ur != NULL, "built the oversized-geometry fragment");
  if (ur) {
    ur_decoder_state_t s = feed_one(ur);
    ASSERT(s != UR_DECODER_OK, "1-byte fragment claiming 256KiB is not OK");
    ASSERT(ur_decoder_state_is_error(s),
           "1-byte fragment claiming 256KiB is rejected");
    free(ur);
  }

  // A smaller mismatch that would still under-fill the reassembly buffer.
  ur = make_multipart_ur(1, 2, 100000, crc, 1);
  if (ur) {
    ASSERT(ur_decoder_state_is_error(feed_one(ur)),
           "fragment far shorter than ceil(message_len/seq_len) is rejected");
    free(ur);
  }

  // Correct geometry must still be accepted: ceil(10/2) == 5.
  ur = make_multipart_ur(1, 2, 10, crc, 5);
  if (ur) {
    ASSERT(feed_one(ur) == UR_DECODER_PROCESSING,
           "correct geometry (ceil(10/2)==5) is accepted");
    free(ur);
  }

  // Off by one in either direction is not.
  ur = make_multipart_ur(1, 2, 10, crc, 4);
  if (ur) {
    ASSERT(ur_decoder_state_is_error(feed_one(ur)),
           "fragment one byte short of the padded length is rejected");
    free(ur);
  }
  ur = make_multipart_ur(1, 2, 10, crc, 6);
  if (ur) {
    ASSERT(ur_decoder_state_is_error(feed_one(ur)),
           "fragment one byte over the padded length is rejected");
    free(ur);
  }

  // Rounding up must be honoured: ceil(11/2) == 6, not 5.
  ur = make_multipart_ur(1, 2, 11, crc, 6);
  if (ur) {
    ASSERT(feed_one(ur) == UR_DECODER_PROCESSING,
           "correct geometry with rounding (ceil(11/2)==6) is accepted");
    free(ur);
  }

  // No valid partition ends in fragments that are wholly padding: a 1-byte
  // message cannot have 10 fragments.
  ur = make_multipart_ur(1, 10, 1, crc, 1);
  ASSERT(ur && feed_one(ur) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "phantom fragment geometry (message_len=1, seq_len=10) rejected");
  free(ur);

  // The same holds where (seq_len - 1) * fragment_len would wrap a 32-bit
  // size_t: 2^31 + 1 fragments of 2 bytes cannot carry 2^31 + 2 bytes. That is
  // a malformed frame, not an over-size message that ends the scan.
  ur = make_multipart_ur(1, 2147483649u, 2147483650u, crc, 2);
  ASSERT(ur && feed_one(ur) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "phantom fragment geometry past 2^32 rejected as malformed");
  free(ur);

  // Nor may anything follow the fragment: this is
  // [1, 2, 10, 0x11223344, h'0102030405'] with one extra byte appended.
  const uint8_t trailing[] = {0x85, 0x01, 0x02, 0x0a, 0x1a, 0x11, 0x22, 0x33,
                              0x44, 0x45, 1,    2,    3,    4,    5,    0x00};
  char *bw = NULL;
  char frame[256];
  bool ok = bytewords_encode(trailing, sizeof trailing, &bw);
  if (ok)
    snprintf(frame, sizeof frame, "ur:bytes/1-2/%s", bw);
  ASSERT(ok && feed_one(frame) == UR_DECODER_ERROR_INVALID_FRAGMENT,
         "trailing bytes after fountain CBOR array rejected");
  bytewords_free(bw);
}

// A message beyond the configured caps can never complete, however long the
// caller keeps scanning, so it must be reported as terminal rather than as the
// same transient error a misread frame produces.
static void test_unsupported_size_is_terminal(void) {
  printf("\n=== unsupported_size_is_terminal ===\n");
  const uint32_t crc = 0x11223344u;

  char *ur = make_multipart_ur(1, 2000, 20000, crc, 10);
  ASSERT(ur != NULL, "built the over-cap seq_len fragment");
  if (ur) {
    ur_decoder_t *d = ur_decoder_new();
    ur_decoder_state_t s = ur_decoder_receive_part(d, ur);
    ASSERT(s == UR_DECODER_ERROR_UNSUPPORTED_SIZE,
           "seq_len over the cap reports UNSUPPORTED_SIZE");
    ASSERT(ur_decoder_state_is_terminal(s), "UNSUPPORTED_SIZE is terminal");
    ASSERT(ur_decoder_state_is_error(s), "UNSUPPORTED_SIZE is an error");
    // Sticky: further parts must not clear it.
    ASSERT(ur_decoder_receive_part(d, VALID_FRAGMENT) ==
               UR_DECODER_ERROR_UNSUPPORTED_SIZE,
           "UNSUPPORTED_SIZE survives a subsequent valid part");
    ur_decoder_free(d);
    free(ur);
  }

  // Over-size message_len, with geometry that is otherwise self-consistent.
  ur = make_multipart_ur(1, 2, 300000, crc, 150000);
  if (ur) {
    ASSERT(feed_one(ur) == UR_DECODER_ERROR_UNSUPPORTED_SIZE,
           "message_len over the cap reports UNSUPPORTED_SIZE");
    free(ur);
  }

  // A genuinely malformed frame must stay transient, so callers can keep
  // scanning through misreads.
  ASSERT(!ur_decoder_state_is_terminal(feed_one("ur:bytes/1-2/notbytewords")),
         "a malformed fragment stays transient");

  // ...including when its path happens to declare an over-cap sequence length.
  // The terminal decision must rest on a frame that was actually decoded, not
  // on a path component: a misread of an ordinary frame can corrupt the digits
  // just as easily as the body, and a terminal state is sticky.
  ASSERT(
      !ur_decoder_state_is_terminal(feed_one("ur:bytes/1-1025/notbytewords")),
      "over-cap seq_len with an undecodable body stays transient");

  // Same for a well-formed body whose geometry does not add up: malformed
  // wins over over-size, because only one of the two is a reason to stop.
  char *bad = make_multipart_ur(1, 2000, 20000, crc, 9);
  if (bad) {
    ASSERT(!ur_decoder_state_is_terminal(feed_one(bad)),
           "over-cap seq_len with bad geometry stays transient");
    free(bad);
  }
}

// --- crypto-output hd-key fields ------------------------------------------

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

static const uint8_t PUBKEY[33] = {
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0,
    0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d,
    0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98};
static const uint8_t CHAIN_CODE[32] = {
    1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};

// An hd-key map for [deadbeef/84'/0'/0']xpub/0/*, for tests to alter.
static cbor_value_t *hdkey_map(void) {
  static const uint64_t origin[] = {84, 0, 0};
  static const bool origin_hardened[] = {true, true, true};
  static const uint64_t children[] = {0, UINT64_MAX};
  static const bool children_hardened[] = {false, false};

  cbor_value_t *map = cbor_value_new_map();
  map_put(map, 3, cbor_value_new_bytes(PUBKEY, sizeof PUBKEY));
  map_put(map, 4, cbor_value_new_bytes(CHAIN_CODE, sizeof CHAIN_CODE));
  cbor_value_t *origin_path = keypath_item(origin, origin_hardened, 3);
  map_put(cbor_value_get_tag_content(origin_path), 2,
          cbor_value_new_unsigned_int(0xdeadbeef));
  map_put(map, 6, origin_path);
  map_put(map, 7, keypath_item(children, children_hardened, 2));
  return map;
}

typedef enum { REJECTED, NOT_RENDERED, RENDERED } hdkey_outcome_t;

// Decode wpkh(<map>) as a crypto-output and render it. Takes ownership.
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
  printf("\n=== hdkey_fields_fail_closed ===\n");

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
  map_put(no_chain, 3, cbor_value_new_bytes(PUBKEY, sizeof PUBKEY));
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
  map_put(map, 1, cbor_value_new_unsigned_int(1));
  ASSERT(decode_wpkh(map, NULL) == REJECTED, "non-bool is-master rejected");

  uint8_t private_data[33] = {0};
  memcpy(private_data + 1, CHAIN_CODE, 32);
  map = hdkey_map();
  map_put(map, 3, cbor_value_new_bytes(private_data, sizeof private_data));
  ASSERT(decode_wpkh(map, NULL) == NOT_RENDERED,
         "private key-data is not rendered as an xpub");

  map = hdkey_map();
  map_put(map, 3, cbor_value_new_bytes(PUBKEY + 1, 32));
  ASSERT(decode_wpkh(map, NULL) == NOT_RENDERED,
         "32-byte key-data is not rendered as an xpub");
}

static void test_fountain_part_validation(void) {
  printf("\n=== fountain_part_validation ===\n");

  uint8_t fragment[8] = {0};
  struct {
    uint32_t seq_num;
    size_t seq_len, message_len, data_len;
    bool accepted;
    const char *what;
  } cases[] = {
      {1, 2, 16, 8, true, "consistent geometry accepted"},
      {0, 2, 16, 8, false, "seq_num 0 rejected"},
      {1, 2, 20, 8, false, "fragments shorter than the message rejected"},
      {1, 2, 10, 8, false, "fragments longer than ceil(len/seq) rejected"},
      {1, FOUNTAIN_MAX_SEQ_LEN, FOUNTAIN_MAX_SEQ_LEN, 1, true,
       "FOUNTAIN_MAX_SEQ_LEN fragments accepted"},
      {1, FOUNTAIN_MAX_SEQ_LEN + 1, FOUNTAIN_MAX_SEQ_LEN + 1, 1, false,
       "more fragments than a part index can number rejected"},
  };
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    fountain_decoder_t *d = fountain_decoder_new();
    fountain_encoder_part_t part = {0};
    part.seq_num = cases[i].seq_num;
    part.seq_len = cases[i].seq_len;
    part.message_len = cases[i].message_len;
    part.checksum = 1;
    part.data = malloc(cases[i].data_len);
    part.data_len = cases[i].data_len;
    if (part.data)
      memcpy(part.data, fragment, cases[i].data_len);
    ASSERT(fountain_decoder_receive_part(d, &part) == cases[i].accepted,
           cases[i].what);
    fountain_encoder_part_free(&part);
    fountain_decoder_free(d);
  }

  // Fragment selection refuses seq_num 0 itself, whoever calls it.
  part_indexes_t idx = {0};
  ASSERT(!choose_fragments(0, 5, 1, &idx),
         "choose_fragments rejects seq_num 0");
  free(idx.indexes);

  // The encoder has the same bound: 10-byte fragments, one too many of them.
  size_t message_len = ((size_t)FOUNTAIN_MAX_SEQ_LEN + 1) * 10;
  uint8_t *message = calloc(message_len, 1);
  fountain_encoder_t *enc =
      message ? fountain_encoder_new(message, message_len, 10, 0, 10) : NULL;
  ASSERT(message && !enc, "encoder refuses more fragments than it can number");
  fountain_encoder_free(enc);
  enc = message ? fountain_encoder_new(message, message_len - 10, 10, 0, 10)
                : NULL;
  ASSERT(enc && fountain_encoder_seq_len(enc) == FOUNTAIN_MAX_SEQ_LEN,
         "encoder accepts FOUNTAIN_MAX_SEQ_LEN fragments");
  fountain_encoder_free(enc);
  free(message);
}

static void test_cbor_ambiguity_rejected(void) {
  printf("\n=== cbor_ambiguity_rejected ===\n");

  // {1: ["a"]}
  const uint8_t words[] = {0xa1, 0x01, 0x81, 0x61, 'a'};
  bip39_data_t *bip39 = bip39_from_cbor(words, sizeof words);
  ASSERT(bip39 != NULL, "well-formed map decodes");
  bip39_free(bip39);

  // {1: ["a"], 1: ["b"]}
  const uint8_t repeated[] = {0xa2, 0x01, 0x81, 0x61, 'a',
                              0x01, 0x81, 0x61, 'b'};
  ASSERT(bip39_from_cbor(repeated, sizeof repeated) == NULL,
         "repeated map key rejected");

  const uint8_t trailing[] = {0xa1, 0x01, 0x81, 0x61, 'a', 0x00};
  ASSERT(bip39_from_cbor(trailing, sizeof trailing) == NULL,
         "trailing bytes after the item rejected");

  // {1: ["a\0b"]}
  const uint8_t embedded_nul[] = {0xa1, 0x01, 0x81, 0x63, 'a', 0x00, 'b'};
  ASSERT(bip39_from_cbor(embedded_nul, sizeof embedded_nul) == NULL,
         "text string with an embedded NUL rejected, not truncated");

  // {"a": 1, "a": 2} — duplicate non-integer map keys must also be rejected.
  const uint8_t dup_str_key[] = {0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02};
  cbor_value_t *dup_val = cbor_decode(dup_str_key, sizeof dup_str_key);
  ASSERT(dup_val == NULL, "repeated string map key rejected");
  cbor_value_free(dup_val);

  // {{1: 2, 3: 4}: 0, {3: 4, 1: 2}: 0} — maps are unordered, so a map-valued
  // key written with its entries in another order is still the same key.
  const uint8_t dup_map_key[] = {0xa2, 0xa2, 0x01, 0x02, 0x03, 0x04, 0x00,
                                 0xa2, 0x03, 0x04, 0x01, 0x02, 0x00};
  dup_val = cbor_decode(dup_map_key, sizeof dup_map_key);
  ASSERT(dup_val == NULL, "reordered map-valued key rejected as a repeat");
  cbor_value_free(dup_val);

  // {{1: 2, 3: 4}: 0, {3: 4, 1: 5}: 7} — one differing value makes them two
  // keys, and a lookup finds each whichever way round the key is written.
  const uint8_t two_map_keys[] = {0xa2, 0xa2, 0x01, 0x02, 0x03, 0x04, 0x00,
                                  0xa2, 0x03, 0x04, 0x01, 0x05, 0x07};
  // {1: 5, 3: 4} and {1: 5, 3: 6}
  const uint8_t reordered_key[] = {0xa2, 0x01, 0x05, 0x03, 0x04};
  const uint8_t absent_key[] = {0xa2, 0x01, 0x05, 0x03, 0x06};
  cbor_value_t *map_val = cbor_decode(two_map_keys, sizeof two_map_keys);
  cbor_value_t *key_val = cbor_decode(reordered_key, sizeof reordered_key);
  cbor_value_t *absent_val = cbor_decode(absent_key, sizeof absent_key);
  ASSERT(map_val != NULL, "map-valued keys differing in one value accepted");
  ASSERT(key_val && cbor_value_get_uint(cbor_map_get(map_val, key_val)) == 7,
         "lookup finds a map-valued key written in another order");
  ASSERT(absent_val && cbor_map_get(map_val, absent_val) == NULL,
         "lookup misses a map-valued key with a different entry");
  cbor_value_free(absent_val);
  cbor_value_free(key_val);
  cbor_value_free(map_val);

  // Heap-amplification DoS: 10 arrays of 500 1-byte ints = 5011 nodes > 4096.
  uint8_t bomb[1 + 10 * (3 + 500)];
  size_t pos = 0;
  bomb[pos++] = 0x8a; // array(10)
  for (int i = 0; i < 10; i++) {
    bomb[pos++] = 0x99; // array(uint16)
    bomb[pos++] = 0x01;
    bomb[pos++] = 0xf4; // 500
    memset(bomb + pos, 0x00, 500);
    pos += 500;
  }
  cbor_value_t *bomb_val = cbor_decode(bomb, pos);
  ASSERT(bomb_val == NULL, "CBOR payload exceeding global node cap rejected");
  cbor_value_free(bomb_val);
}

// Path and sequence components split the way the reference decoders do.
static void test_path_components(void) {
  printf("\n=== path_components ===\n");

  uint8_t message[50];
  for (size_t i = 0; i < sizeof message; i++)
    message[i] = (uint8_t)i;
  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof message, 20, 0, 10);
  char *part = NULL;
  char *single = NULL;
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

  // Sequence components must be strictly digits "-" digits (no '+', signs,
  // or whitespace).
  struct {
    const char *seq;
    bool accepted;
  } cases[] = {
      {"1-3", true},   {"+1-3", false},         {"1-+3", false},
      {" 1-3", false}, {"1- 3", false},         {"1-3-99", false},
      {"1--3", false}, {"1-", false},           {"-3", false},
      {"1-3x", false}, {"4294967297-3", false}, {"1-4294967299", false}};
  for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
    char frame[1024];
    snprintf(frame, sizeof frame, "ur:bytes/%s/%s", cases[i].seq, body);
    ur_decoder_t *d = ur_decoder_new();
    ur_decoder_state_t state = ur_decoder_receive_part(d, frame);
    ASSERT(cases[i].accepted ? state == UR_DECODER_PROCESSING
                             : ur_decoder_state_is_error(state),
           cases[i].seq);
    ur_decoder_free(d);
  }

  const char *layouts[] = {"ur:bytes//%s", "ur:bytes/%s/"};
  for (size_t i = 0; i < 2; i++) {
    char frame[1024];
    snprintf(frame, sizeof frame, layouts[i], single_body);
    ur_decoder_t *d = ur_decoder_new();
    ASSERT(ur_decoder_state_is_error(ur_decoder_receive_part(d, frame)),
           layouts[i]);
    ur_decoder_free(d);
  }

  // More segments than a UR can have are rejected rather than truncated, and
  // parse_ur_string() leaves no stale out-pointers behind.
  const char *too_long = "ur:bytes/1/2/3/4/5/6/7/8/9/10/11";
  char *t = (char *)0x1;
  char **comps = (char **)0x1;
  size_t cnt = 99;
  ASSERT(!parse_ur_string(too_long, &t, &comps, &cnt) && t == NULL &&
             comps == NULL && cnt == 0,
         "parse_ur_string rejects >10 path segments and clears out-ptrs");

  ur_decoder_t *d = ur_decoder_new();
  ASSERT(d && ur_decoder_receive_part(d, too_long) ==
                  UR_DECODER_ERROR_INVALID_PATH_LENGTH,
         "ur_decoder reports INVALID_PATH_LENGTH for >10 path segments");
  ur_decoder_free(d);

  free(part);
  free(single);
  ur_encoder_free(enc);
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
  printf("\n=== keypath_components_fail_closed ===\n");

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

  // The descriptor-string parser takes uint31 indexes only, too.
  char *descriptor = NULL;
  if (decode_wpkh(hdkey_map(), &descriptor) == RENDERED && descriptor) {
    const char *at = strstr(descriptor, "/84'/");
    size_t prefix = at ? (size_t)(at - descriptor) + 1 : 0;
    char *hash = strchr(descriptor, '#');
    if (hash)
      *hash = '\0';
    char mutated[512];
    snprintf(mutated, sizeof mutated, "%.*s2147483648%s", (int)prefix,
             descriptor, at ? at + 3 : "");
    output_data_t *parsed = output_from_descriptor_string(mutated);
    ASSERT(at && !parsed, "descriptor index at 2^31 rejected");
    output_free(parsed);
    snprintf(mutated, sizeof mutated, "%.*s2147483647%s", (int)prefix,
             descriptor, at ? at + 3 : "");
    parsed = output_from_descriptor_string(mutated);
    ASSERT(at && parsed, "descriptor index 2^31 - 1 accepted");
    output_free(parsed);
  } else {
    ASSERT(false, "rendered the reference descriptor");
  }
  free(descriptor);
}

// Keys at m/84'/0'/0' and m/84'/1'/0' of the BIP32 test vector 1 seed
// (master fingerprint 3442193e), encoded by embit. The 04- and 00-prefixed
// xpubs are the mainnet key with key-data byte 0 replaced, re-checksummed.
static const char XPUB_84[] =
    "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKbWKCZaPgDrzZh"
    "9nUEunxuiuy6MNdw23du2Ek7GoKYMJVH8eK5E";
static const char TPUB_84[] =
    "tpubDDNRbZGvdA33cgpY5uy2mmphT7sK4uciRjcQScSd64S5KRyZDxHcPuzs24or84Hywugb2J"
    "bEEt2jWH8fduiN9cmZzkSj8sSSx6txXkhXyZs";

static bool descriptor_key_accepted(const char *origin, const char *key) {
  char descriptor[256];
  snprintf(descriptor, sizeof descriptor, "wpkh([3442193e/%s]%s/0/*)", origin,
           key);
  output_data_t *output = output_from_descriptor_string(descriptor);
  bool accepted = output != NULL;
  output_free(output);
  return accepted;
}

static void test_descriptor_key_versions(void) {
  printf("\n=== descriptor_key_versions ===\n");

  ASSERT(descriptor_key_accepted("84'/0'/0'", XPUB_84), "xpub accepted");
  ASSERT(descriptor_key_accepted("84'/1'/0'", TPUB_84), "tpub accepted");

  struct {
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
       "00-prefixed (private) key-data under an xpub version rejected"},
  };
  for (size_t i = 0; i < sizeof rejected / sizeof rejected[0]; i++)
    ASSERT(!descriptor_key_accepted(rejected[i].origin, rejected[i].key),
           rejected[i].what);
}

#define ABSENT UINT64_MAX

// {1: type, 2: network}, leaving out the fields given as ABSENT.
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

static bool contains(const uint8_t *data, size_t len, const uint8_t *needle,
                     size_t needle_len) {
  for (size_t i = 0; i + needle_len <= len; i++)
    if (memcmp(data + i, needle, needle_len) == 0)
      return true;
  return false;
}

// The CBOR encoding of a descriptor, or NULL if it does not parse.
static uint8_t *descriptor_cbor(const char *descriptor, size_t *len) {
  output_data_t *output = output_from_descriptor_string(descriptor);
  uint8_t *cbor = output ? output_to_cbor(output, len) : NULL;
  output_free(output);
  return cbor;
}

static void test_use_info(void) {
  printf("\n=== use_info ===\n");

  // hdkey_map() is on an m/84'/0'/0' path.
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
  for (size_t i = 0; i < sizeof rejected / sizeof rejected[0]; i++) {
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

  // Keys parsed from text carry their network: 5: 305({2: n}).
  static const uint8_t TESTNET[] = {0x05, 0xd9, 0x01, 0x31, 0xa1, 0x02, 0x01};
  static const uint8_t MAINNET[] = {0x05, 0xd9, 0x01, 0x31, 0xa1, 0x02, 0x00};
  static const uint8_t COININFO_TAG[] = {0xd9, 0x01, 0x31};
  struct {
    const char *origin, *key;
    const uint8_t *expected; // NULL: no use_info at all
    size_t expected_len;
    const char *what;
  } encoded[] = {
      {"84'/1'/0'", TPUB_84, TESTNET, sizeof TESTNET,
       "tpub text encodes testnet use_info"},
      {"84'/0'/0'", XPUB_84, NULL, 0,
       "xpub text on a coin 0' path leaves mainnet implicit"},
      {"84'/1'/0'", XPUB_84, MAINNET, sizeof MAINNET,
       "xpub text on a coin 1' path encodes mainnet use_info"},
  };
  for (size_t i = 0; i < sizeof encoded / sizeof encoded[0]; i++) {
    char text[256];
    snprintf(text, sizeof text, "wpkh([3442193e/%s]%s/0/*)", encoded[i].origin,
             encoded[i].key);
    size_t len = 0;
    uint8_t *cbor = descriptor_cbor(text, &len);
    ASSERT(cbor &&
               (encoded[i].expected
                    ? contains(cbor, len, encoded[i].expected,
                               encoded[i].expected_len)
                    : !contains(cbor, len, COININFO_TAG, sizeof COININFO_TAG)),
           encoded[i].what);
    free(cbor);
  }
}

// hdkey_map() with its origin path replaced: no source fingerprint, and a
// depth when `depth` is not ABSENT.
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

// #6.308(<script>(#6.303(hdkey))), an account output. Takes ownership.
static cbor_value_t *account_output(uint64_t script, cbor_value_t *hdkey) {
  return cbor_value_new_tag(
      CRYPTO_OUTPUT_TAG,
      cbor_value_new_tag(script, cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey)));
}

// Encode {1: mfp, 2: outputs}, leaving out key 1 when `mfp` is ABSENT. Takes
// ownership of `outputs`.
static uint8_t *account_cbor(cbor_value_t *outputs, uint64_t mfp, size_t *len) {
  cbor_value_t *account = cbor_value_new_map();
  if (mfp != ABSENT)
    map_put(account, 1, cbor_value_new_unsigned_int(mfp));
  map_put(account, 2, outputs);
  uint8_t *cbor = cbor_encode(account, len);
  cbor_value_free(account);
  return cbor;
}

// Decode {1: mfp, 2: [wpkh(hdkey)]} as a crypto-account. Takes ownership.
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
  printf("\n=== account_master_fingerprint ===\n");

  char *descriptor = decode_account(hdkey_map_unsourced(ABSENT), 0x12345678);
  ASSERT(descriptor &&
             strncmp(descriptor, "wpkh([12345678/84'/0'/0']xpub", 29) == 0,
         "origin without a source fingerprint takes the master fingerprint");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), 0xdeadbeef);
  ASSERT(descriptor &&
             strncmp(descriptor, "wpkh([deadbeef/84'/0'/0']xpub", 29) == 0,
         "origin naming the master fingerprint is kept");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), 0x12345678);
  ASSERT(!descriptor, "origin naming another fingerprint is refused");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), ABSENT);
  ASSERT(!descriptor, "account without a master fingerprint is refused");
  free(descriptor);

  descriptor = decode_account(hdkey_map(), 0x100000000ull);
  ASSERT(!descriptor, "master fingerprint above 32 bits is refused");
  free(descriptor);

  descriptor = decode_account(hdkey_map_unsourced(5), 0x12345678);
  ASSERT(descriptor && strncmp(descriptor, "wpkh(xpub", 9) == 0,
         "partial origin path is not given the master fingerprint");
  free(descriptor);

  descriptor = decode_account(hdkey_map_unsourced(3), 0x12345678);
  ASSERT(descriptor &&
             strncmp(descriptor, "wpkh([12345678/84'/0'/0']xpub", 29) == 0,
         "origin whose depth matches its length takes the master fingerprint");
  free(descriptor);
}

// Decode `outputs` as a crypto-account with every output. Takes ownership.
static char **decode_account_outputs(cbor_value_t *outputs, size_t *count) {
  size_t len = 0;
  uint8_t *cbor = account_cbor(outputs, 0x12345678, &len);
  char **descriptors =
      cbor ? output_descriptors_from_cbor_account(cbor, len, count) : NULL;
  free(cbor);
  return descriptors;
}

static bool starts_with(const char *s, const char *prefix) {
  return s && strncmp(s, prefix, strlen(prefix)) == 0;
}

static void test_account_outputs(void) {
  printf("\n=== account_outputs ===\n");

  size_t count = 99;
  cbor_value_t *outputs = cbor_value_new_array();
  array_push(outputs,
             account_output(SCRIPT_EXPR_PKH, hdkey_map_unsourced(ABSENT)));
  array_push(outputs,
             account_output(SCRIPT_EXPR_WPKH, hdkey_map_unsourced(ABSENT)));
  char **descriptors = decode_account_outputs(outputs, &count);
  ASSERT(descriptors && count == 2 &&
             starts_with(descriptors[0], "pkh([12345678/84'/0'/0']xpub") &&
             starts_with(descriptors[1], "wpkh([12345678/84'/0'/0']xpub"),
         "every output decodes, in order, with the master fingerprint");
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
             starts_with(descriptors[1], "wpkh([12345678/84'/0'/0']xpub"),
         "an undecodable output is NULL and the rest still decode");
  output_descriptors_free(descriptors, count);
  char *first = output_descriptor_from_cbor_account(cbor, len);
  ASSERT(!first, "the first-output call fails when output 0 does");
  free(first);
  free(cbor);

  count = 99;
  descriptors = decode_account_outputs(cbor_value_new_array(), &count);
  ASSERT(descriptors && count == 0,
         "an empty outputs array gives a count of 0");
  output_descriptors_free(descriptors, count);

  // A crypto-output, not an account.
  count = 99;
  cbor_value_t *item = cbor_value_new_tag(
      SCRIPT_EXPR_WPKH, cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey_map()));
  cbor = cbor_encode(item, &len);
  cbor_value_free(item);
  descriptors = output_descriptors_from_cbor_account(cbor, len, &count);
  ASSERT(!descriptors && count == 0, "a non-account input gives NULL");
  free(cbor);

  // An account without its master fingerprint.
  count = 99;
  outputs = cbor_value_new_array();
  array_push(outputs, account_output(SCRIPT_EXPR_WPKH, hdkey_map()));
  cbor = account_cbor(outputs, ABSENT, &len);
  descriptors = output_descriptors_from_cbor_account(cbor, len, &count);
  ASSERT(!descriptors && count == 0,
         "an account without a master fingerprint gives NULL");
  free(cbor);
}

// Descriptor text -> CBOR -> descriptor text, without the checksum. NULL if
// any step fails.
static char *descriptor_roundtrip(const char *descriptor) {
  size_t len = 0;
  uint8_t *cbor = descriptor_cbor(descriptor, &len);
  output_data_t *output = cbor ? output_from_cbor(cbor, len) : NULL;
  free(cbor);
  char *rendered = output ? output_descriptor(output, false) : NULL;
  output_free(output);
  return rendered;
}

// The master key of the BIP32 test vector 1 seed (fingerprint 3442193e).
static const char XPUB_MASTER[] =
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1R"
    "upje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

static void test_keypath_lengths(void) {
  printf("\n=== keypath_lengths ===\n");

  // [fingerprint]xpub: an origin that is only a source fingerprint. Its
  // components array is empty, and must still be encoded.
  char text[512];
  snprintf(text, sizeof text, "wpkh([3442193e]%s/84'/0'/0'/0/*)", XPUB_MASTER);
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
  ASSERT(decode_wpkh(map, &descriptor) == RENDERED && descriptor &&
             strncmp(descriptor, "wpkh([deadbeef]xpub", 19) == 0,
         "empty origin path with a fingerprint renders as [fingerprint]");
  free(descriptor);

  // A path's length is the key's BIP32 depth, which is one byte.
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

  // The same path one component too long, as text: every piece has a fixed
  // length, so the buffer is sized from them.
  static const char HEAD[] = "wpkh([3442193e";
  char long_text[sizeof HEAD + 2 * (KEYPATH_MAX_COMPONENTS + 1) +
                 sizeof XPUB_84 + 2];
  char *end = long_text;
  memcpy(end, HEAD, sizeof HEAD - 1);
  end += sizeof HEAD - 1;
  for (size_t i = 0; i <= KEYPATH_MAX_COMPONENTS; i++) {
    *end++ = '/';
    *end++ = '0';
  }
  *end++ = ']';
  memcpy(end, XPUB_84, sizeof XPUB_84 - 1);
  end += sizeof XPUB_84 - 1;
  *end++ = ')';
  *end = '\0';
  output_data_t *parsed = output_from_descriptor_string(long_text);
  ASSERT(!parsed, "256-component path in descriptor text rejected");
  output_free(parsed);

  // One component fewer parses, so the rejection above is the length's.
  memmove(long_text + sizeof HEAD - 1, long_text + sizeof HEAD + 1,
          strlen(long_text + sizeof HEAD + 1) + 1);
  parsed = output_from_descriptor_string(long_text);
  ASSERT(parsed, "255-component path in descriptor text accepted");
  output_free(parsed);
}

static bool descriptor_parses(const char *descriptor) {
  output_data_t *output = output_from_descriptor_string(descriptor);
  output_free(output);
  return output != NULL;
}

// Descriptor text is parsed strictly: what the parser does not understand is
// an error, because skipping it would encode a different descriptor.
static void test_descriptor_text_strict(void) {
  printf("\n=== descriptor_text_strict ===\n");

  // %1$s-style reuse is not C99, so each case spells the key out with K.
#define K                                                                      \
  "xpub6C1HVMz946r433QEjZGpYYWYcspxXXBPys5PBGkmQboRXE6RLfFiStEkKbWKCZaPgDrzZh" \
  "9nUEunxuiuy6MNdw23du2Ek7GoKYMJVH8eK5E"
  static const char BASE[] = "wpkh([3442193e/84'/0'/0']" K "/0/*)";

  static const char *const accepted[] = {
      BASE,
      "wpkh([3442193e/84h/0h/0h]" K "/0/*)",
      "wpkh([3442193E/84'/0'/0']" K ")",
      "wpkh(" K "/0/*)",
      "sh(wsh(multi(1,[3442193e/84'/0'/0']" K "/0/*," K ")))",
  };
  for (size_t i = 0; i < sizeof accepted / sizeof accepted[0]; i++)
    ASSERT(descriptor_parses(accepted[i]), accepted[i]);

  static const struct {
    const char *text, *what;
  } rejected[] = {
      {"wpkh([3442193e/84'/0'/0'5]" K "/0/*)", "digits after a hardened index"},
      {"wpkh([3442193e/84'/0'/0']" K "/0*)", "wildcard glued to an index"},
      {"wpkh([3442193e/84'/0'/0']" K "/*5)", "index glued to a wildcard"},
      {"wpkh([3442193e/84'//0']" K "/0/*)", "empty path component"},
      {"wpkh([3442193e/84'/0'/0'/]" K "/0/*)", "origin path ending in '/'"},
      {"wpkh([3442193e/]" K "/0/*)", "origin '/' without a path"},
      {"wpkh([3442193e84'/0'/0']" K "/0/*)", "origin path without its '/'"},
      {"wpkh([3442193e/84'/0'/0']" K "/0/*/)", "children path ending in '/'"},
      {"wpkh([3442193e/84'/0'/0']" K "/0/*", "missing ')'"},
      {"wpkh([3442193e/84'/0'/0']" K "/0/*))", "extra ')'"},
      {"sh(wpkh([3442193e/84'/0'/0']" K "/0/*)", "one ')' for two expressions"},
      {"wpkh([3442193e/84'/0'/0']" K "/0/*)x", "text after the last ')'"},
      {"wsh(multi(1" K "," K "))", "no comma after the threshold"},
      {"wsh(multi(1," K "," K ",))", "comma after the last key"},
      {"wsh(multi(1," K ",," K "))", "empty key between commas"},
      {"wsh(multi(1,))", "multi without keys"},
      {"wpkh(pkh(" K "))", "key expression inside a key expression"},
      {"multi(wpkh(" K "))", "multi around another expression"},
      {"wsh(wpkh(" K "))", "wpkh inside wsh"},
      {"sh(tr(" K "))", "tr inside sh"},
      {"wsh(sh(pkh(" K ")))", "sh inside wsh"},
      {"sh(" K ")", "sh around a bare key"},
      {"addr(" K ")", "addr around a key"},
      {"wpkh(" K K ")", "key text longer than an xpub"},
  };
  for (size_t i = 0; i < sizeof rejected / sizeof rejected[0]; i++)
    ASSERT(!descriptor_parses(rejected[i].text), rejected[i].what);
#undef K

  // A checksum is optional, but one that is present is verified.
  output_data_t *output = output_from_descriptor_string(BASE);
  char *checked = output ? output_descriptor(output, true) : NULL;
  output_free(output);
  size_t len = checked ? strlen(checked) : 0;
  ASSERT(len > 9 && checked[len - 9] == '#' && descriptor_parses(checked),
         "correct checksum accepted");
  if (len > 9) {
    // One fingerprint digit changed: still valid text, no longer what the
    // checksum was computed over.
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
}

// #6.<outer>(#6.<inner>(#6.303(hdkey))) as a crypto-output; inner 0 leaves
// that level out. Returns whether it decodes.
static bool nesting_decodes(uint64_t outer, uint64_t inner) {
  cbor_value_t *item = cbor_value_new_tag(CRYPTO_HDKEY_TAG, hdkey_map());
  if (inner)
    item = cbor_value_new_tag(inner, item);
  item = cbor_value_new_tag(outer, item);
  size_t len = 0;
  uint8_t *cbor = cbor_encode(item, &len);
  cbor_value_free(item);
  output_data_t *output = cbor ? output_from_cbor(cbor, len) : NULL;
  free(cbor);
  output_free(output);
  return output != NULL;
}

// The same nesting rules apply to script expression tags read from CBOR.
static void test_script_nesting(void) {
  printf("\n=== script_nesting ===\n");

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

// Feed up to `max_parts` parts of `enc` to `dec`; returns the last state.
static ur_decoder_state_t feed_encoder(ur_decoder_t *dec, ur_encoder_t *enc,
                                       size_t max_parts) {
  ur_decoder_state_t state = ur_decoder_get_state(dec);
  for (size_t i = 0; i < max_parts && !ur_decoder_state_is_terminal(state);
       i++) {
    char *part = NULL;
    if (!ur_encoder_next_part(enc, &part))
      break;
    state = ur_decoder_receive_part(dec, part);
    free(part);
  }
  return state;
}

// An hd-key has no field for a key's depth or child number: they come from
// its origin path. An xpub written without one comes back as other text, and
// what must survive is the key itself.
static void test_bare_xpub_keeps_its_key(void) {
  printf("\n=== bare_xpub_keeps_its_key ===\n");

  char text[256];
  snprintf(text, sizeof text, "wpkh(%s/0/*)", XPUB_84);
  char *rendered = descriptor_roundtrip(text);
  output_data_t *before = output_from_descriptor_string(text);
  output_data_t *after =
      rendered ? output_from_descriptor_string(rendered) : NULL;
  ASSERT(before && after, "an xpub without an origin round-trips");
  if (before && after) {
    const hd_key_data_t *a = before->crypto_key.hd_key;
    const hd_key_data_t *b = after->crypto_key.hd_key;
    ASSERT(a->key_len == 33 && b->key_len == 33 &&
               memcmp(a->key, b->key, 33) == 0 &&
               memcmp(a->chain_code, b->chain_code, 32) == 0 &&
               a->network == b->network,
           "  -> with the same public key, chain code and network");
    ASSERT(strcmp(rendered, text) != 0 && strstr(rendered, "/0/*)"),
           "  -> as different xpub text, the depth and child number gone");
  }
  output_free(after);
  output_free(before);
  free(rendered);
}

// Frames that do not belong to the message must not stop it from decoding.
static void test_stray_frames(void) {
  printf("\n=== stray_frames ===\n");

  uint8_t message[300];
  for (size_t i = 0; i < sizeof message; i++)
    message[i] = (uint8_t)(i * 7);

  // A frame that fails validation says nothing about the message, its type
  // included: these name crypto-psbt, the stream that follows is bytes.
  static const char *const misread[] = {
      "ur:crypto-psbt/1-3/aaaaaaaaaaaa", // not bytewords
      "ur:crypto-psbt/aeadaoaxaeadaoax", // single part, wrong CRC
      "ur:crypto-psbt/1-3/aeadaoaxaeadaoax",
  };
  for (size_t i = 0; i < sizeof misread / sizeof misread[0]; i++) {
    ur_encoder_t *enc =
        ur_encoder_new("bytes", message, sizeof message, 50, 0, 10);
    ur_decoder_t *dec = ur_decoder_new();
    ur_decoder_state_t state = ur_decoder_receive_part(dec, misread[i]);
    ASSERT(ur_decoder_state_is_error(state) &&
               !ur_decoder_state_is_terminal(state),
           misread[i]);
    ASSERT(enc && feed_encoder(dec, enc, 40) == UR_DECODER_OK,
           "  -> and a stream of another type still decodes");
    ur_decoder_free(dec);
    ur_encoder_free(enc);
  }

  // A validated frame does fix the type.
  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof message, 50, 0, 10);
  ur_encoder_t *other =
      ur_encoder_new("crypto-psbt", message, sizeof message, 50, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  ASSERT(enc && other && feed_encoder(dec, enc, 2) == UR_DECODER_PROCESSING,
         "started a bytes message");
  ASSERT(feed_encoder(dec, other, 1) == UR_DECODER_ERROR_INVALID_TYPE,
         "a valid frame of another type is rejected");

  // A foreign frame of the SAME type and SAME seq_num as the last accepted
  // frame (different checksum/length) must be rejected, not treated as a
  // duplicate.
  char *foreign_same_seq =
      make_multipart_ur(2, 6, sizeof message, 0xdeadbeefu, 50);
  ASSERT(foreign_same_seq && ur_decoder_receive_part(dec, foreign_same_seq) ==
                                 UR_DECODER_ERROR_INVALID_PART,
         "foreign frame with matching seq_num is rejected");
  free(foreign_same_seq);

  // A stray single-part UR of the same type must not hijack an in-progress
  // multi-part message.
  char *stray_single = NULL;
  ASSERT(ur_encoder_encode_single("bytes", message, 16, &stray_single) &&
             ur_decoder_receive_part(dec, stray_single) ==
                 UR_DECODER_ERROR_INVALID_PART,
         "stray single-part frame mid-message is rejected");
  free(stray_single);

  // So does an over-size frame once a message is in progress: it cannot be
  // part of that message, and must not end the scan.
  char *oversize = make_multipart_ur(1, 2000, 20000, 0x11223344u, 10);
  ASSERT(oversize && ur_decoder_receive_part(dec, oversize) ==
                         UR_DECODER_ERROR_INVALID_PART,
         "an over-size frame mid-message is a transient INVALID_PART");
  free(oversize);
  ur_result_t *result = NULL;
  ASSERT(feed_encoder(dec, enc, 40) == UR_DECODER_OK &&
             (result = ur_decoder_get_result(dec)) != NULL &&
             result->cbor_len == sizeof message &&
             memcmp(result->cbor_data, message, sizeof message) == 0,
         "  -> and the message still completes");
  ur_decoder_free(dec);
  ur_encoder_free(other);
  ur_encoder_free(enc);
}

// The encoder must not produce a stream this library's decoder refuses.
static void test_encoder_respects_decoder_limits(void) {
  printf("\n=== encoder_respects_decoder_limits ===\n");

  size_t big_len = UR_MAX_MESSAGE_LEN + 1000;
  uint8_t *big = malloc(big_len);
  if (!big) {
    ASSERT(false, "allocated the test message");
    return;
  }
  for (size_t i = 0; i < big_len; i++)
    big[i] = (uint8_t)(i * 13);

  // 10 bytes per part: UR_MAX_SEQ_LEN parts fit, one more does not.
  size_t at_cap = (size_t)UR_MAX_SEQ_LEN * 10;
  ur_encoder_t *enc = ur_encoder_new("bytes", big, at_cap, 10, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  ASSERT(enc && ur_encoder_seq_len(enc) == UR_MAX_SEQ_LEN &&
             feed_encoder(dec, enc, 1) == UR_DECODER_PROCESSING,
         "a message of exactly UR_MAX_SEQ_LEN parts encodes and is accepted");
  ur_decoder_free(dec);
  ur_encoder_free(enc);

  enc = ur_encoder_new("bytes", big, at_cap + 1, 10, 0, 5);
  ASSERT(!enc && !ur_encoder_within_limits(at_cap + 1, 10, 5),
         "one part over UR_MAX_SEQ_LEN is refused");
  ur_encoder_free(enc);

  enc = ur_encoder_new("bytes", big, big_len, 1000, 0, 10);
  ASSERT(!enc, "a multi-part message over UR_MAX_MESSAGE_LEN is refused");
  ur_encoder_free(enc);

  // A single part is never reassembled, and has no such limit.
  enc = ur_encoder_new("bytes", big, big_len, big_len, 0, 10);
  dec = ur_decoder_new();
  ASSERT(enc && ur_encoder_is_single_part(enc) &&
             feed_encoder(dec, enc, 1) == UR_DECODER_OK,
         "a single-part message of the same size encodes and decodes");
  ur_decoder_free(dec);
  ur_encoder_free(enc);

  ASSERT(!ur_encoder_within_limits(5, 100, 10),
         "a message shorter than min_fragment_len cannot be fragmented");
  free(big);

  // fragment_array_init must reject capacities whose byte size would wrap
  // size_t and leave the struct inert.
  fragment_array_t fa;
  fa.fragments = (uint8_t **)(uintptr_t)1;
  fa.fragment_lens = (size_t *)(uintptr_t)1;
  fa.count = 1;
  fa.capacity = 1;
  size_t wrap_cap = SIZE_MAX / sizeof(size_t) + 2;
  ASSERT(!fragment_array_init(&fa, wrap_cap) && fa.fragments == NULL &&
             fa.fragment_lens == NULL && fa.count == 0 && fa.capacity == 0,
         "fragment_array_init rejects overflowing capacity");
  fragment_array_free(&fa);

  // So must bytewords_encode(), for a length whose encoding would wrap size_t.
  char *bw_out = NULL;
  uint8_t dummy = 0;
  ASSERT(!bytewords_encode(&dummy, SIZE_MAX / 2, &bw_out),
         "bytewords_encode rejects overflowing length");
}

// A mixed part dropped because the decoder had no room for it must not be
// remembered as already seen: an animation looping over a fixed set of frames
// shows it again, and by then there may be room.
static void test_dropped_parts_are_taken_again(void) {
  printf("\n=== dropped_parts_are_taken_again ===\n");

  // 600 fragments, joined after the pure ones: every frame is a mixed part,
  // and far more of them arrive than the decoder keeps at once.
  enum { SEQ_LEN = 600, FRAMES = 450, REPEATED = 100 };
  static uint8_t message[SEQ_LEN * 10];
  for (size_t i = 0; i < sizeof message; i++)
    message[i] = (uint8_t)(i * 29 + 3);
  static char *frames[FRAMES];

  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof message, 10, SEQ_LEN, 10);
  ur_decoder_t *dec = ur_decoder_new();
  bool built = enc && dec && ur_encoder_seq_len(enc) == SEQ_LEN;
  for (size_t i = 0; built && i < FRAMES; i++) {
    built = ur_encoder_next_part(enc, &frames[i]);
    if (built)
      (void)!ur_decoder_receive_part(dec, frames[i]);
  }
  ASSERT(built && ur_decoder_get_state(dec) == UR_DECODER_PROCESSING,
         "fed more mixed parts than the decoder keeps");

  size_t before = ur_decoder_processed_parts_count(dec);
  for (size_t i = FRAMES - REPEATED; built && i < FRAMES; i++)
    (void)!ur_decoder_receive_part(dec, frames[i]);
  ASSERT(built && ur_decoder_processed_parts_count(dec) > before,
         "parts dropped for want of room are processed when shown again");

  for (size_t i = 0; i < FRAMES; i++)
    free(frames[i]);
  ur_decoder_free(dec);
  ur_encoder_free(enc);
}

// Decode a crypto-account whose only output is the multisig `desc`, under the
// master fingerprint `mfp`. Cosigners whose bit is set in `unsourced` have the
// fingerprint removed from their origin first, which descriptor text cannot
// express but CBOR can.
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

static void test_review_regressions(void) {
  printf("\n=== review_regressions ===\n");

  // 1. Multisig inside a crypto-account. Cosigners may belong to other seeds,
  //    but only when one of them names the account's own fingerprint, and
  //    then no cosigner inherits it.
  {
    char desc[512];
    snprintf(desc, sizeof desc,
             "wsh(sortedmulti(2,[3442193e/84'/1'/0']%s/0/*,"
             "[08c3586c/84'/1'/0']%s/1/*))",
             TPUB_84, TPUB_84);
    char *rendered = decode_account_multisig(desc, 0, 0x3442193eu);
    ASSERT(rendered && strncmp(rendered, desc, strlen(desc)) == 0,
           "multi-device multisig in crypto-account decodes");
    free(rendered);

    rendered = decode_account_multisig(desc, 0, 0x11111111u);
    ASSERT(!rendered,
           "multisig in crypto-account with no matching cosigner is refused");
    free(rendered);

    // Cosigner 1 is foreign and cosigner 0 names no fingerprint: nothing says
    // any key is the account's, so it must not be assumed.
    rendered = decode_account_multisig(desc, 1u << 0, 0x3442193eu);
    ASSERT(!rendered,
           "a cosigner without a fingerprint does not stand in for the "
           "account's beside a foreign one");
    free(rendered);

    // One cosigner is the account's and one is foreign: the third, naming no
    // fingerprint, could be either, so it is not given the account's.
    char desc3[768];
    snprintf(desc3, sizeof desc3,
             "wsh(sortedmulti(2,[3442193e/84'/1'/0']%s/0/*,"
             "[08c3586c/84'/1'/0']%s/1/*,[aabbccdd/84'/1'/0']%s/2/*))",
             TPUB_84, TPUB_84, TPUB_84);
    rendered = decode_account_multisig(desc3, 1u << 2, 0x3442193eu);
    ASSERT(!rendered,
           "no fingerprint is inherited in a multisig with a foreign cosigner");
    free(rendered);

    // No cosigner is foreign: the account still describes one seed, so
    // origins without a fingerprint take the account's, as before.
    char own[512];
    snprintf(own, sizeof own,
             "wsh(sortedmulti(2,[3442193e/84'/1'/0']%s/0/*,"
             "[3442193e/84'/1'/0']%s/1/*))",
             TPUB_84, TPUB_84);
    rendered = decode_account_multisig(desc, 3u, 0x3442193eu);
    ASSERT(rendered && strncmp(rendered, own, strlen(own)) == 0,
           "single-seed multisig origins inherit the master fingerprint");
    free(rendered);
  }

  // 2. HDKey strictness: reject legacy private-key bytes on key 2, wrong tag
  //    on origin/children, and wildcards in origin (CBOR + descriptor text).
  {
    cbor_value_t *map = hdkey_map();
    map_put(map, 2, cbor_value_new_bytes(CHAIN_CODE, 32));
    ASSERT(decode_wpkh(map, NULL) == REJECTED,
           "legacy bytes field on hdkey key 2 rejected");

    map = hdkey_map();
    cbor_value_t *orig = get_map_value(map, 6);
    cbor_value_t *inner = cbor_value_get_tag_content(orig);
    // Replace key 6 with wrong tag 999 wrapping a valid keypath map.
    cbor_value_t *wrong_kp = cbor_value_new_map();
    map_put(wrong_kp, 1, cbor_value_new_array());
    (void)inner;
    map_put(map, 6, cbor_value_new_tag(999, wrong_kp));
    ASSERT(decode_wpkh(map, NULL) == REJECTED,
           "wrong CBOR tag on hdkey origin rejected");

    // Wildcard inside CBOR origin
    map = hdkey_map();
    cbor_value_t *wc_arr = cbor_value_new_array();
    array_push(wc_arr, cbor_value_new_array()); // wildcard
    array_push(wc_arr, cbor_value_new_bool(false));
    cbor_value_t *wc_kp = cbor_value_new_map();
    map_put(wc_kp, 1, wc_arr);
    map_put(map, 6, cbor_value_new_tag(CRYPTO_KEYPATH_TAG, wc_kp));
    ASSERT(decode_wpkh(map, NULL) == REJECTED,
           "wildcard in CBOR hdkey origin rejected");

    // Wildcard inside descriptor origin text. So is an uppercase 'H': BIP-380
    // has only ' and h as hardened indicators and lists H as invalid.
    char buf[256];
    snprintf(buf, sizeof buf, "wpkh([3442193e/84'/*]%s/0/*)", XPUB_84);
    output_data_t *o = output_from_descriptor_string(buf);
    ASSERT(!o, "wildcard in descriptor origin text rejected");
    output_free(o);

    snprintf(buf, sizeof buf, "wpkh([3442193e/84H/0H/0H]%s/0/*)", XPUB_84);
    o = output_from_descriptor_string(buf);
    ASSERT(!o, "uppercase H hardened marker rejected");
    output_free(o);
  }

  // 3. Deeply nested script-expression prefix DoS rejected promptly.
  {
    char deep[2048];
    size_t n = 0;
    for (int i = 0; i < 400; i++) {
      memcpy(deep + n, "sh(", 3);
      n += 3;
    }
    deep[n] = '\0';
    output_data_t *o = output_from_descriptor_string(deep);
    ASSERT(!o, "deeply nested script prefixes rejected");
    output_free(o);
  }

  // 4. keypath_new(depth > 255) and output_descriptor(NULL multi_key) fail
  //    cleanly.
  {
    ASSERT(keypath_new(NULL, 0, NULL, 256) == NULL &&
               keypath_new(NULL, 0, NULL, -2) == NULL,
           "keypath_new rejects out-of-range depth");

    output_data_t *empty_multi = output_new();
    if (empty_multi) {
      empty_multi->key_type = KEY_TYPE_MULTI;
      empty_multi->crypto_key.multi_key = NULL;
    }
    ASSERT(empty_multi && output_descriptor(empty_multi, true) == NULL,
           "output_descriptor handles NULL multi_key safely");
    output_free(empty_multi);
  }
}

int main(void) {
  printf("=== UR Negative-Path Tests ===\n");
  test_null_and_empty();
  test_malformed_ur();
  test_bad_crc();
  test_truncated_fragment();
  test_empty_fragment_payload();
  test_checksum_terminal();
  test_ok_terminal();
  test_malformed_cbor();
  test_fountain_fragment_length_mismatch();
  test_ur_new_type_validation();
  test_fountain_fragment_floor();
  test_fountain_seq_num_no_wrap();
  test_empty_bytes_cbor_roundtrip();
  test_bytes_raw_limit();
  test_multipart_geometry();
  test_unsupported_size_is_terminal();
  test_fountain_part_validation();
  test_cbor_ambiguity_rejected();
  test_path_components();
  test_hdkey_fields_fail_closed();
  test_keypath_components_fail_closed();
  test_descriptor_key_versions();
  test_use_info();
  test_account_master_fingerprint();
  test_account_outputs();
  test_keypath_lengths();
  test_descriptor_text_strict();
  test_script_nesting();
  test_bare_xpub_keeps_its_key();
  test_stray_frames();
  test_encoder_respects_decoder_limits();
  test_dropped_parts_are_taken_again();
  test_review_regressions();

  printf("\n=== Summary ===\n");
  printf("Tests passed: %d/%d\n", asserts - failures, asserts);
  return failures == 0 ? 0 : 1;
}
