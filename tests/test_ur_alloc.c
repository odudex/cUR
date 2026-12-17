/*
 * test_ur_alloc.c
 *
 * Allocation behaviour, observed by wrapping the allocator at link time
 * (-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free, GNU ld only;
 * the Makefile builds this test on Linux).
 */

#include "bytewords.h"
#include "fountain_decoder.h"
#include "fountain_encoder.h"
#include "fountain_types.h"
#include "fountain_utils.h"
#include "test_harness.h"
#include "test_utils.h"
#include "test_vectors.h"
#include "types/bip39.h"
#include "types/bytes_type.h"
#include "types/cbor_decoder.h"
#include "types/output.h"
#include "types/psbt.h"
#include "ur.h"
#include "ur_decoder.h"
#include "ur_encoder.h"
#include "utils.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);
void __real_free(void *ptr);

static size_t fail_size;      // fail the next malloc/calloc of this size
static bool fail_size_sticky; // keep failing fail_size until cleared
static long fail_size_hits;   // allocations failed for their size
static size_t largest;        // largest allocation since the last reset
static size_t total_bytes;    // cumulative bytes allocated since the last reset
static long fail_at;       // fail the allocation with this number; 0 for none
static long alloc_count;   // allocations attempted since the last reset
static long live_blocks;   // blocks allocated and not yet freed
static size_t watch_size;  // watch the next malloc() of exactly this size
static size_t watch_len;   // bytes of it that must be zero when it is freed
static void *watched;      // the watched block, until it is freed
static bool watched_wiped; // whether those bytes were zero at free()
static bool watched_realloced; // whether it went through realloc() instead

// Whole-operation leak scanner: while active, tracks every live allocation's
// size and checks that none of the forbidden byte sequences appear in any
// block handed to free() or realloc().
#define SCAN_MAX_ALLOCS 2048
#define SCAN_NEEDLE_COUNT 4
static bool scan_active;
static bool scan_leaked;
static bool scan_overflow;
static struct {
  const uint8_t *data;
  size_t len;
} scan_needles[SCAN_NEEDLE_COUNT];
static struct {
  void *ptr;
  size_t size;
} scan_allocs[SCAN_MAX_ALLOCS];
static size_t scan_alloc_count;

static void scan_record(void *ptr, size_t size) {
  if (!scan_active || !ptr)
    return;
  if (scan_alloc_count >= SCAN_MAX_ALLOCS) {
    scan_overflow = true;
    return;
  }
  scan_allocs[scan_alloc_count].ptr = ptr;
  scan_allocs[scan_alloc_count].size = size;
  scan_alloc_count++;
}

// Returns the size of the block, or 0 for one the scanner is not tracking.
static size_t scan_check_and_remove(void *ptr) {
  if (!scan_active || !ptr)
    return 0;
  for (size_t i = 0; i < scan_alloc_count; i++) {
    if (scan_allocs[i].ptr == ptr) {
      size_t sz = scan_allocs[i].size;
      for (size_t n = 0; n < SCAN_NEEDLE_COUNT; n++) {
        if (buf_contains((const uint8_t *)ptr, sz, scan_needles[n].data,
                         scan_needles[n].len))
          scan_leaked = true;
      }
      scan_allocs[i] = scan_allocs[--scan_alloc_count];
      return sz;
    }
  }
  return 0;
}

// Every allocation is numbered, whichever entry point it comes through: the
// compiler is free to turn a malloc() + memset() pair into calloc().
static bool fail_this_allocation(void) {
  alloc_count++;
  return fail_at && alloc_count == fail_at;
}

void *__wrap_malloc(size_t size) {
  if (fail_this_allocation())
    return NULL;
  if (fail_size && size == fail_size) {
    fail_size_hits++;
    if (!fail_size_sticky)
      fail_size = 0;
    return NULL;
  }
  if (size > largest)
    largest = size;
  total_bytes += size;
  void *block = __real_malloc(size);
  if (block) {
    live_blocks++;
    if (scan_active) {
      // Poison fresh blocks so stale bytes left in allocator freelists by
      // earlier tests cannot masquerade as leaks from the operation under test.
      memset(block, 0xaa, size);
      scan_record(block, size);
    }
  }
  if (block && watch_size && size == watch_size) {
    watch_size = 0;
    watched = block;
  }
  return block;
}

void *__wrap_calloc(size_t count, size_t size) {
  if (fail_this_allocation())
    return NULL;
  size_t total = (count != 0 && size > SIZE_MAX / count) ? 0 : count * size;
  // Where the compiler made a calloc() of safe_malloc(), fail_size, largest,
  // and watch_size must still observe it here.
  if (fail_size && total == fail_size) {
    fail_size_hits++;
    if (!fail_size_sticky)
      fail_size = 0;
    return NULL;
  }
  if (total > largest)
    largest = total;
  total_bytes += total;
  void *block = __real_calloc(count, size);
  if (block) {
    live_blocks++;
    scan_record(block, total);
    if (watch_size && total == watch_size) {
      watch_size = 0;
      watched = block;
    }
  }
  return block;
}

// The library never passes a size of 0, so a realloc() only adds a block
// when it is given none.
void *__wrap_realloc(void *ptr, size_t size) {
  if (fail_this_allocation())
    return NULL;
  if (size > largest)
    largest = size;
  total_bytes += size;
  // A realloc() frees the block or the end of it, as it is.
  if (ptr && ptr == watched) {
    watched = NULL;
    watched_realloced = true;
  }
  size_t old_size = scan_check_and_remove(ptr);
  void *block = __real_realloc(ptr, size);
  if (block && !ptr)
    live_blocks++;
  if (block && scan_active) {
    // What a realloc() adds is as stale as a fresh block, so it is poisoned
    // like one. A block from before the scan has no size on record, and keeps
    // what it grew by.
    if ((!ptr || old_size) && size > old_size)
      memset((uint8_t *)block + old_size, 0xaa, size - old_size);
    scan_record(block, size);
  }
  return block;
}

void __wrap_free(void *ptr) {
  if (ptr)
    live_blocks--;
  if (ptr && ptr == watched) {
    watched = NULL;
    watched_wiped = true;
    for (size_t i = 0; i < watch_len; i++) {
      if (((const uint8_t *)ptr)[i] != 0)
        watched_wiped = false;
    }
  }
  scan_check_and_remove(ptr);
  __real_free(ptr);
}

static void test_reassembly_retry(void) {
  test_section("reassembly_retry");

  // No other allocation made while decoding this message has this size, so
  // failing it hits exactly the reassembly buffer.
  enum { MESSAGE_LEN = 1237 };
  uint8_t message[MESSAGE_LEN];
  for (size_t i = 0; i < sizeof message; i++)
    message[i] = (uint8_t)(i * 31 + 7);

  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof message, 100, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  ASSERT(enc && dec, "created encoder and decoder");
  if (!enc || !dec) {
    ur_encoder_free(enc);
    ur_decoder_free(dec);
    return;
  }

  size_t seq_len = ur_encoder_seq_len(enc);
  ur_decoder_state_t state = UR_DECODER_PROCESSING;
  for (size_t i = 0; i <= seq_len; i++) {
    char *part = NULL;
    if (!ur_encoder_next_part(enc, &part))
      break;
    if (i == seq_len - 1)
      fail_size = MESSAGE_LEN;
    state = ur_decoder_receive_part(dec, part);
    free(part);
    if (i == seq_len - 1) {
      ASSERT(fail_size == 0, "the reassembly allocation was failed");
      ASSERT(state == UR_DECODER_ERROR_MEMORY,
             "failed reassembly reports a transient MEMORY error");
    }
  }

  ur_result_t *result = ur_decoder_get_result(dec);
  ASSERT(state == UR_DECODER_OK && result && result->cbor_len == MESSAGE_LEN &&
             memcmp(result->cbor_data, message, MESSAGE_LEN) == 0,
         "the next part completes the message");

  ur_decoder_free(dec);
  ur_encoder_free(enc);

  // Stale alloc_failed check: after an OOM inside fountain_decoder_receive_part
  // (while the message is still incomplete), a subsequent syntactically valid
  // foreign frame of the same UR type reaches fountain_decoder_receive_part()
  // and fails header consistency; it must report INVALID_PART, not inherit
  // the stale MEMORY error.
  uint8_t other_msg[300];
  for (size_t i = 0; i < sizeof other_msg; i++)
    other_msg[i] = (uint8_t)(i * 17 + 5);
  ur_encoder_t *enc1 =
      ur_encoder_new("bytes", message, sizeof message, 100, 0, 10);
  ur_encoder_t *enc2 =
      ur_encoder_new("bytes", other_msg, sizeof other_msg, 100, 0, 10);
  char *part0 = NULL, *part1 = NULL, *foreign = NULL;
  bool setup = enc1 && enc2 && ur_encoder_next_part(enc1, &part0) &&
               ur_encoder_next_part(enc1, &part1) &&
               ur_encoder_next_part(enc2, &foreign);
  bool saw_oom = false;
  bool stale_ok = true;
  for (long n = 1; setup && n <= 16; n++) {
    ur_decoder_t *dec2 = ur_decoder_new();
    if (!dec2 ||
        ur_decoder_receive_part(dec2, part0) != UR_DECODER_PROCESSING) {
      ur_decoder_free(dec2);
      setup = false;
      break;
    }
    alloc_count = 0;
    fail_at = n;
    ur_decoder_state_t st = ur_decoder_receive_part(dec2, part1);
    fail_at = 0;
    bool hit_end = alloc_count < n;
    if (st == UR_DECODER_ERROR_MEMORY) {
      saw_oom = true;
      ur_decoder_state_t bad = ur_decoder_receive_part(dec2, foreign);
      if (bad != UR_DECODER_ERROR_INVALID_PART)
        stale_ok = false;
    }
    ur_decoder_free(dec2);
    if (hit_end)
      break;
  }
  ASSERT(setup && saw_oom && stale_ok,
         "foreign frame after fountain OOM reports INVALID_PART, not MEMORY");
  free(part0);
  free(part1);
  free(foreign);
  ur_encoder_free(enc1);
  ur_encoder_free(enc2);
}

// A string head declaring more bytes than the input holds must be rejected
// before anything that size is allocated.
static void test_cbor_length_checked_before_alloc(void) {
  test_section("cbor_length_checked_before_alloc");

  const uint8_t bytes_head[] = {0x5a, 0x00, 0x04, 0x00, 0x00}; // 256 KiB
  largest = 0;
  bytes_data_t *bytes = bytes_from_cbor(bytes_head, sizeof bytes_head);
  ASSERT(!bytes, "truncated byte string is rejected");
  ASSERT(largest < 1024, "  -> without allocating its declared length");
  bytes_free(bytes);

  // {1: [<text of 256 KiB>]}, the text itself missing
  const uint8_t text_head[] = {0xa1, 0x01, 0x81, 0x7a, 0x00, 0x04, 0x00, 0x00};
  largest = 0;
  bip39_data_t *bip39 = bip39_from_cbor(text_head, sizeof text_head);
  ASSERT(!bip39, "truncated text string is rejected");
  ASSERT(largest < 1024, "  -> without allocating its declared length");
  bip39_free(bip39);

  // 17 nested map(1024) headers + 2048 filler bytes must not preallocate
  // pointer tables for the declared counts before decoding any children.
  uint8_t nested_maps[17 * 3 + 2048];
  for (size_t i = 0; i < 17; i++) {
    nested_maps[i * 3] = 0xb9; // map(uint16)
    nested_maps[i * 3 + 1] = 0x04;
    nested_maps[i * 3 + 2] = 0x00; // 1024
  }
  memset(nested_maps + 17 * 3, 0x00, 2048);
  largest = 0;
  total_bytes = 0;
  cbor_value_t *val = cbor_decode(nested_maps, sizeof nested_maps);
  ASSERT(!val, "deeply nested map(1024) headers are rejected");
  ASSERT(total_bytes < 2048,
         "  -> without preallocating declared container capacities");
  cbor_value_free(val);
}

static const char *const DESCRIPTORS[] = {
    "wpkh([3442193e/84'/1'/0']" TEST_TPUB_84 "/0/*)",
    "wsh(sortedmulti(2,[3442193e/84'/1'/0']" TEST_TPUB_84
    "/0/*,[08c3586c/84'/1'/0']" TEST_TPUB_84 "/1/*))",
};
#define DESCRIPTOR_COUNT (sizeof DESCRIPTORS / sizeof DESCRIPTORS[0])

// Run `step` once to count its allocations, then once more per allocation with
// that one failing. `check` judges each run and frees what it produced; a run
// that leaves a block behind is a leak. Returns the number of runs that were
// rejected or leaked, or -1 if the run without failures was itself rejected.
static long sweep(void (*step)(void), bool (*check)(void)) {
  long before = live_blocks;
  fail_at = 0;
  alloc_count = 0;
  step();
  long total = alloc_count;
  if (!check() || live_blocks != before)
    return -1;

  long rejected = 0;
  for (long k = 1; k <= total; k++) {
    alloc_count = 0;
    fail_at = k;
    step();
    fail_at = 0;
    if (!check() || live_blocks != before)
      rejected++;
  }
  return rejected;
}

static const uint8_t *sweep_cbor;
static size_t sweep_cbor_len;
static const char *sweep_expected;
static char *sweep_descriptor;

static void decode_step(void) {
  sweep_descriptor =
      test_decode_and_render_output(sweep_cbor, sweep_cbor_len, true);
}

static bool decode_check(void) {
  bool ok = !sweep_descriptor || strcmp(sweep_descriptor, sweep_expected) == 0;
  free(sweep_descriptor);
  sweep_descriptor = NULL;
  return ok;
}

// A decode that runs out of memory must fail. Returning a descriptor anyway,
// with an optional field (the origin path, the network) silently missing,
// hands the caller a different wallet under a valid checksum.
static void test_alloc_failure_keeps_meaning(void) {
  test_section("alloc_failure_keeps_meaning");

  for (size_t i = 0; i < DESCRIPTOR_COUNT; i++) {
    size_t len = 0;
    uint8_t *cbor = test_descriptor_to_cbor(DESCRIPTORS[i], &len);
    char *expected =
        cbor ? test_decode_and_render_output(cbor, len, true) : NULL;
    ASSERT(expected &&
               strncmp(expected, DESCRIPTORS[i], strlen(DESCRIPTORS[i])) == 0,
           "descriptor round-trips without allocation failures");
    if (expected) {
      sweep_cbor = cbor;
      sweep_cbor_len = len;
      sweep_expected = expected;
      ASSERT(sweep(decode_step, decode_check) == 0,
             "  -> and fails or decodes identically when any allocation fails");
    }
    free(expected);
    free(cbor);
  }
}

// --- encode: descriptor text -> crypto-output CBOR -------------------------

static const char *encode_text;
static uint8_t *encode_expected, *encode_cbor;
static size_t encode_expected_len, encode_len;

static void encode_step(void) {
  encode_len = 0;
  output_data_t *output = output_from_descriptor_string(encode_text);
  encode_cbor = output ? output_to_cbor(output, &encode_len) : NULL;
  output_free(output);
}

static bool encode_check(void) {
  bool ok =
      !encode_cbor || (encode_len == encode_expected_len &&
                       memcmp(encode_cbor, encode_expected, encode_len) == 0);
  free(encode_cbor);
  encode_cbor = NULL;
  return ok;
}

// --- decode: crypto-account -> descriptors ---------------------------------

static uint8_t *account_cbor;
static size_t account_len;
static char **account_descriptors;
static size_t account_count;

static void account_step(void) {
  account_descriptors = output_descriptors_from_cbor_account(
      account_cbor, account_len, &account_count);
}

// An output that could not be decoded is NULL; one that was must be right.
static bool account_check(void) {
  bool ok = !account_descriptors || account_count == DESCRIPTOR_COUNT;
  for (size_t i = 0; ok && i < account_count; i++)
    ok = !account_descriptors[i] ||
         strncmp(account_descriptors[i], DESCRIPTORS[i],
                 strlen(DESCRIPTORS[i])) == 0;
  output_descriptors_free(account_descriptors, account_count);
  account_descriptors = NULL;
  return ok;
}

static bool build_account(void) {
  free(account_cbor);
  account_cbor = test_build_account_cbor(DESCRIPTORS, DESCRIPTOR_COUNT,
                                         0x3442193eu, &account_len);
  return account_cbor != NULL;
}

// --- decode: the simple types ----------------------------------------------

static bool simple_ok;

static void simple_step(void) {
  // {1: ["abc", "def"], 2: "en"}
  static const uint8_t words[] = {0xa2, 0x01, 0x82, 0x63, 'a',  'b', 'c', 0x63,
                                  'd',  'e',  'f',  0x02, 0x62, 'e', 'n'};
  static const uint8_t bytes[] = {0x45, 1, 2, 3, 4, 5};
  simple_ok = true;

  bip39_data_t *bip39 = bip39_from_cbor(words, sizeof words);
  size_t count = 0;
  char **list = bip39 ? bip39_get_words(bip39, &count) : NULL;
  if (bip39 &&
      (count != 2 || strcmp(list[0], "abc") || strcmp(list[1], "def") ||
       !bip39->lang || strcmp(bip39->lang, "en")))
    simple_ok = false;
  bip39_free(bip39);

  bytes_data_t *data = bytes_from_cbor(bytes, sizeof bytes);
  size_t len = 0;
  uint8_t *cbor = data ? bytes_to_cbor(data, &len) : NULL;
  if (cbor && (len != sizeof bytes || memcmp(cbor, bytes, len)))
    simple_ok = false;
  free(cbor);
  bytes_free(data);

  uint8_t *raw_cbor = bytes_raw_to_cbor(bytes + 1, sizeof bytes - 1, &len);
  if (raw_cbor && (len != sizeof bytes || memcmp(raw_cbor, bytes, len)))
    simple_ok = false;
  free(raw_cbor);

  psbt_data_t *psbt = psbt_from_cbor(bytes, sizeof bytes);
  size_t plen = 0;
  const uint8_t *pdata = psbt ? psbt_get_data(psbt, &plen) : NULL;
  if (psbt &&
      (!pdata || plen != sizeof bytes - 1 || memcmp(pdata, bytes + 1, plen)))
    simple_ok = false;
  uint8_t *pcbor = psbt ? psbt_to_cbor(psbt, &len) : NULL;
  if (pcbor && (len != sizeof bytes || memcmp(pcbor, bytes, len)))
    simple_ok = false;
  free(pcbor);
  psbt_free(psbt);
}

static bool simple_check(void) { return simple_ok; }

// --- fragment selection, without a cached sampler ---------------------------

static part_indexes_t selection, selection_expected;
static bool selection_ok;

static void selection_step(void) {
  selection_ok = choose_fragments(50, 20, 0x12345678u, &selection);
}

// What a part mixes is derived, not transmitted: a selection that differs from
// the sender's decodes to garbage, so there is no acceptable approximation.
static bool selection_check(void) {
  bool ok =
      !selection_ok || part_indexes_equal(&selection, &selection_expected);
  free(selection.indexes);
  selection = (part_indexes_t){0};
  return ok;
}

// --- multi-part: encoder -> lossy channel -> decoder ------------------------

static uint8_t session_message[600];
static bool session_ok;

// A transient allocation failure may cost a frame, never the message: the
// stream keeps coming, so the decode must still finish, with the right bytes.
static void session_step(void) {
  session_ok = true;
  ur_encoder_t *enc = ur_encoder_new("bytes", session_message,
                                     sizeof session_message, 60, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  if (enc && dec) {
    ur_decoder_state_t state = UR_DECODER_PROCESSING;
    for (int i = 0; i < 200 && !ur_decoder_state_is_terminal(state); i++) {
      char *part = NULL;
      if (!ur_encoder_next_part(enc, &part))
        continue;
      // Lose most of the pure fragments, so mixed parts do the work.
      if (i >= 10 || i % 3 == 0)
        state = ur_decoder_receive_part(dec, part);
      free(part);
      (void)ur_decoder_estimated_percent_complete_weighted(dec);
    }
    ur_result_t *result = ur_decoder_get_result(dec);
    session_ok =
        state == UR_DECODER_OK && result &&
        result->cbor_len == sizeof session_message &&
        memcmp(result->cbor_data, session_message, sizeof session_message) == 0;
  }
  ur_decoder_free(dec);
  ur_encoder_free(enc);
}

static bool session_check(void) { return session_ok; }

// Every allocation in each of these paths is failed in turn. Whatever the
// outcome, nothing may leak and nothing wrong may be returned. Under
// `make DEBUG=1`, ASan also checks each failure path for memory errors.
static void test_alloc_failure_sweeps(void) {
  test_section("alloc_failure_sweeps");

  for (size_t i = 0; i < DESCRIPTOR_COUNT; i++) {
    encode_text = DESCRIPTORS[i];
    output_data_t *output = output_from_descriptor_string(encode_text);
    encode_expected =
        output ? output_to_cbor(output, &encode_expected_len) : NULL;
    output_free(output);
    ASSERT(encode_expected && sweep(encode_step, encode_check) == 0,
           "descriptor text to CBOR");
    free(encode_expected);
  }

  ASSERT(build_account() && sweep(account_step, account_check) == 0,
         "crypto-account to descriptors");
  ASSERT(sweep(simple_step, simple_check) == 0, "bip39, bytes and psbt");

  ASSERT(choose_fragments(50, 20, 0x12345678u, &selection_expected) &&
             selection_expected.count > 1 &&
             sweep(selection_step, selection_check) == 0,
         "fragment selection");
  free(selection_expected.indexes);

  for (size_t i = 0; i < sizeof session_message; i++)
    session_message[i] = (uint8_t)(i * 131 + 17);
  ASSERT(sweep(session_step, session_check) == 0,
         "multi-part encode and lossy decode");
}

static bool single_enc_ok;
static void single_enc_step(void) {
  static const uint8_t payload[] = {0x48, 1, 2, 3, 4, 5, 6, 7, 8};
  char *ur = NULL;
  bool ok = ur_encoder_encode_single("bytes", payload, sizeof(payload), &ur);
  single_enc_ok = ok ? (ur != NULL) : (ur == NULL);
  ur_wipe_and_free_str(ur);
}
static bool single_enc_check(void) { return single_enc_ok; }

static bool account_first_ok;
static void account_first_step(void) {
  char *d = output_descriptor_from_cbor_account(account_cbor, account_len);
  account_first_ok =
      !d || strncmp(d, DESCRIPTORS[0], strlen(DESCRIPTORS[0])) == 0;
  ur_wipe_and_free_str(d);
}
static bool account_first_check(void) { return account_first_ok; }

static void test_ur_no_result_and_extra_sweeps(void) {
  test_section("ur_no_result_and_extra_sweeps");
  ASSERT(sweep(single_enc_step, single_enc_check) == 0,
         "ur_encoder_encode_single OOM sweep");
  ASSERT(build_account() && sweep(account_first_step, account_first_check) == 0,
         "output_descriptor_from_cbor_account OOM sweep");

  // Trigger UR_DECODER_NO_RESULT: use a 47-byte UR type (distinct from every
  // internal struct and the 60-byte fragment length), so failing strlen+1 = 48
  // on the second part hits safe_strdup(decoder->expected_type) inside
  // finalize_fountain_result() — after fountain_decoder has completed.
  static const char unique_type[] =
      "bytes-unique-type-for-no-result-finalization-47";
  uint8_t msg[120];
  for (size_t i = 0; i < sizeof(msg); i++)
    msg[i] = (uint8_t)(i + 1);
  ur_encoder_t *enc = ur_encoder_new(unique_type, msg, sizeof(msg), 60, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  char *p0 = NULL, *p1 = NULL;
  bool setup = enc && dec && ur_encoder_seq_len(enc) == 2 &&
               ur_encoder_next_part(enc, &p0) && ur_encoder_next_part(enc, &p1);
  ASSERT(setup && ur_decoder_receive_part(dec, p0) == UR_DECODER_PROCESSING,
         "fed first of two parts");
  if (setup) {
    fail_size = strlen(unique_type) + 1;
    ur_decoder_state_t st = ur_decoder_receive_part(dec, p1);
    fail_size = 0;
    ASSERT(st == UR_DECODER_ERROR_MEMORY,
           "OOM finalizing ur_result_t returns transient MEMORY");
    uint8_t *stolen =
        fountain_decoder_take_result_message(dec->fountain_decoder);
    ASSERT(stolen != NULL, "fountain layer still held completed message");
    ur_wipe_and_free(stolen, sizeof(msg));
    ASSERT(ur_decoder_receive_part(dec, p1) == UR_DECODER_NO_RESULT,
           "retry with empty/taken fountain result returns NO_RESULT");
    ASSERT(ur_decoder_receive_part(dec, p0) == UR_DECODER_NO_RESULT,
           "UR_DECODER_NO_RESULT is sticky");
  }
  ur_wipe_and_free_str(p1);
  ur_wipe_and_free_str(p0);
  ur_decoder_free(dec);
  ur_encoder_free(enc);
}

// Force queue_reserve() to fail while a single pure pivot unlocks more mixed
// equations than the initial queue capacity (8), exercising deferral and
// promote_deferred_parts() without losing fragments or leaking memory.
static void test_promote_deferred_parts(void) {
  test_section("promote_deferred_parts");
  enum { SEQ_LEN = 24, FRAG_LEN = 29, NEED_PAIRS = 11 };
  uint8_t msg[SEQ_LEN * FRAG_LEN];
  for (size_t i = 0; i < sizeof(msg); i++)
    msg[i] = (uint8_t)(i * 43 + 9);

  fountain_encoder_t *probe =
      fountain_encoder_new(msg, sizeof(msg), FRAG_LEN, 0, 10);
  uint32_t checksum = probe ? probe->checksum : 0;
  fountain_encoder_free(probe);

  uint32_t pair_seqs[NEED_PAIRS];
  bool seen_partner[SEQ_LEN] = {false};
  size_t found = 0;
  part_indexes_t idx = {0};
  for (uint32_t seq = SEQ_LEN + 1; seq < 50000 && found < NEED_PAIRS; seq++) {
    if (!choose_fragments(seq, SEQ_LEN, checksum, &idx) || idx.count != 2 ||
        idx.indexes[0] != 0)
      continue;
    part_index_t partner = idx.indexes[1];
    if (seen_partner[partner])
      continue;
    seen_partner[partner] = true;
    pair_seqs[found++] = seq;
  }
  free(idx.indexes);
  ASSERT(found == NEED_PAIRS, "found 11 distinct degree-2 pairs sharing {0}");
  if (found != NEED_PAIRS)
    return;

  long before = live_blocks;
  fountain_decoder_t *dec = fountain_decoder_new();
  ASSERT(dec != NULL, "created fountain decoder");
  if (!dec)
    return;

  // On init, queue_reserve(24) requests 32 * sizeof(decoder_part_t); fail it
  // so the queue stays at its initial capacity of 8.
  fail_size_hits = 0;
  bool fed = true;
  for (size_t i = 0; i < NEED_PAIRS && fed; i++) {
    fountain_encoder_t *e =
        fountain_encoder_new(msg, sizeof(msg), FRAG_LEN, pair_seqs[i] - 1, 10);
    fountain_encoder_part_t p = {0};
    if (!e || !fountain_encoder_next_part(e, &p)) {
      fed = false;
    } else {
      if (i == 0)
        fail_size = 32 * sizeof(decoder_part_t);
      fed = fountain_decoder_receive_part(dec, &p);
      fail_size = 0;
      fountain_encoder_part_free(&p);
    }
    fountain_encoder_free(e);
  }
  ASSERT(fed && fountain_decoder_received_parts_count(dec) == 0,
         "stored 11 mixed pairs with zero pure fragments yet");
  ASSERT(fail_size_hits == 1, "the initial queue reservation was failed");

  // Feeding fragment 0 unlocks all 11 pairs at once; block queue growth from 8
  // to 16 so the last 3 are deferred and then promoted by
  // promote_deferred_parts().
  fountain_encoder_t *e0 =
      fountain_encoder_new(msg, sizeof(msg), FRAG_LEN, 0, 10);
  fountain_encoder_part_t p0 = {0};
  ASSERT(e0 && fountain_encoder_next_part(e0, &p0), "encoded pure fragment 0");
  fail_size = 16 * sizeof(decoder_part_t);
  fail_size_sticky = true;
  fail_size_hits = 0;
  bool pivot_ok = fountain_decoder_receive_part(dec, &p0);
  fail_size_sticky = false;
  fail_size = 0;
  fountain_encoder_part_free(&p0);
  fountain_encoder_free(e0);

  ASSERT(fail_size_hits > 0, "growing the queue was failed");
  ASSERT(pivot_ok &&
             fountain_decoder_received_parts_count(dec) == 1 + NEED_PAIRS,
         "all deferred fragments promoted after queue-growth OOM");
  fountain_decoder_free(dec);
  ASSERT(live_blocks == before, "promote_deferred_parts leaks no blocks");
}

// Whether a failed decode of `encoded` freed its buffer with the first `len`
// bytes zeroed.
static bool failed_decode_wipes(const char *encoded, size_t len) {
  uint8_t *decoded = NULL;
  size_t decoded_len = 0;
  watch_size = strlen(encoded) / 2; // the only allocation the decode makes
  watch_len = len;
  watched_wiped = false;
  bool ok = bytewords_decode_raw(encoded, &decoded, &decoded_len);
  bool passed = !ok && watch_size == 0 && !watched && watched_wiped;
  watch_size = 0;
  watched = NULL;
  free(decoded);
  return passed;
}

// bytewords_decode_raw() keeps its buffer to itself when it fails, so nothing
// else can wipe what it had decoded of a damaged seed by then.
static void test_bytewords_failure_wipes(void) {
  test_section("bytewords_failure_wipes");

  // No zero bytes, so a buffer that was not wiped cannot pass for one that was.
  enum { SECRET_LEN = 60, BAD_AT = 50 };
  uint8_t secret[SECRET_LEN];
  for (size_t i = 0; i < sizeof secret; i++)
    secret[i] = (uint8_t)(i + 1);
  char *encoded = NULL;
  ASSERT(bytewords_encode(secret, sizeof secret, &encoded), "encoded a secret");
  if (!encoded)
    return;
  const char saved[2] = {encoded[BAD_AT * 2], encoded[BAD_AT * 2 + 1]};

  // "aa" is the word for another byte: every pair decodes, the CRC is wrong.
  encoded[BAD_AT * 2] = encoded[BAD_AT * 2 + 1] = 'a';
  ASSERT(failed_decode_wipes(encoded, SECRET_LEN + 4),
         "CRC mismatch wipes the whole decoded buffer");

  // The decode stops at the bad pair, having written the bytes before it.
  encoded[BAD_AT * 2] = encoded[BAD_AT * 2 + 1] = 'z';
  ASSERT(failed_decode_wipes(encoded, BAD_AT),
         "a pair that is no byteword wipes the bytes decoded before it");
  encoded[BAD_AT * 2] = '1';
  ASSERT(failed_decode_wipes(encoded, BAD_AT),
         "a non-letter wipes the bytes decoded before it");

  // Only failures wipe: the intact string still hands back the secret.
  encoded[BAD_AT * 2] = saved[0];
  encoded[BAD_AT * 2 + 1] = saved[1];
  uint8_t *decoded = NULL;
  size_t decoded_len = 0;
  ASSERT(bytewords_decode_raw(encoded, &decoded, &decoded_len) &&
             decoded_len == sizeof secret &&
             memcmp(decoded, secret, sizeof secret) == 0,
         "the undamaged string still decodes to the secret");
  free(decoded);
  bytewords_free(encoded);
}

// Watch the buffer the bytewords of `part` are about to be decoded into: all
// of it, the CRC behind the decoded bytes included.
static void watch_decoded_frame(const char *part) {
  const char *body = strrchr(part, '/');
  watch_size = body ? strlen(body + 1) / 2 : 0;
  watch_len = watch_size;
  watched = NULL;
  watched_wiped = false;
  watched_realloced = false;
}

// A decoded frame is the message, or a fragment of it. The buffer it is
// decoded into must be zero from end to end when it is freed, and must not be
// handed to realloc(), which frees what it releases without wiping it.
static void test_decoded_frames_wiped(void) {
  test_section("decoded_frames_wiped");

  // No zero bytes, so a buffer that was not wiped cannot pass for one that was.
  uint8_t message[300];
  for (size_t i = 0; i < sizeof message; i++)
    message[i] = (uint8_t)(i % 255 + 1);

  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof message, 50, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  ASSERT(enc && dec && ur_encoder_seq_len(enc) > 1,
         "created a multi-part encoder and a decoder");
  if (!enc || !dec) {
    ur_encoder_free(enc);
    ur_decoder_free(dec);
    return;
  }

  // Each part is given twice: the repeat is dropped as a duplicate, and its
  // frame has to be wiped all the same.
  bool wiped = true;
  size_t frames = 0;
  ur_decoder_state_t state = UR_DECODER_PROCESSING;
  while (state != UR_DECODER_OK && frames < 64) {
    char *part = NULL;
    if (!ur_encoder_next_part(enc, &part))
      break;
    for (int repeat = 0; repeat < 2 && state != UR_DECODER_OK; repeat++) {
      watch_decoded_frame(part);
      state = ur_decoder_receive_part(dec, part);
      if (watch_size != 0 || watched || !watched_wiped || watched_realloced)
        wiped = false;
      watch_size = 0;
      watched = NULL;
      frames++;
    }
    free(part);
  }
  ur_result_t *result = ur_decoder_get_result(dec);
  ASSERT(state == UR_DECODER_OK && result &&
             result->cbor_len == sizeof message &&
             memcmp(result->cbor_data, message, sizeof message) == 0,
         "the multi-part message decodes");
  ASSERT(wiped && frames > 2,
         "every multi-part frame is wiped whole before it is freed");
  ur_decoder_free(dec);
  ur_encoder_free(enc);

  // A single-part message is decoded straight into the result, which lives
  // until the decoder is freed. The CRC sits behind it in the same block.
  char *single = NULL;
  dec = ur_decoder_new();
  ASSERT(dec && ur_encoder_encode_single("bytes", message, 60, &single),
         "encoded a single-part message");
  if (!dec || !single) {
    ur_decoder_free(dec);
    free(single);
    return;
  }
  watch_decoded_frame(single);
  state = ur_decoder_receive_part(dec, single);
  ASSERT(state == UR_DECODER_OK && watch_size == 0 && watched &&
             !watched_realloced,
         "a single-part result keeps the buffer it was decoded into");
  ur_decoder_free(dec);
  ASSERT(!watched && watched_wiped,
         "a single-part result is wiped whole, CRC included, when it is freed");
  watched = NULL;
  free(single);
}

// The decoder copies a frame's fragment before it records the message type.
// When the type cannot be recorded the copy is given up, and it is a piece of
// the payload all the same.
static void test_fragment_wiped_on_type_failure(void) {
  test_section("fragment_wiped_on_type_failure");

  // No zero bytes, so a buffer that was not wiped cannot pass for one that was.
  enum { FRAGMENT_LEN = 50, FRAGMENTS = 6 };
  uint8_t message[FRAGMENTS * FRAGMENT_LEN];
  for (size_t i = 0; i < sizeof message; i++)
    message[i] = (uint8_t)(i % 255 + 1);

  ur_encoder_t *enc =
      ur_encoder_new("bytes", message, sizeof message, FRAGMENT_LEN, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  char *part = NULL;
  ASSERT(enc && dec && ur_encoder_seq_len(enc) == FRAGMENTS &&
             ur_encoder_next_part(enc, &part),
         "encoded the first part of a multi-part message");
  if (!enc || !dec || !part) {
    free(part);
    ur_encoder_free(enc);
    ur_decoder_free(dec);
    return;
  }

  // Nothing else the decoder allocates for this part has the size of the
  // fragment, or of the type string.
  watch_size = FRAGMENT_LEN;
  watch_len = FRAGMENT_LEN;
  watched = NULL;
  watched_wiped = false;
  fail_size = strlen("bytes") + 1;
  ur_decoder_state_t state = ur_decoder_receive_part(dec, part);
  ASSERT(state == UR_DECODER_ERROR_MEMORY && fail_size == 0,
         "the type allocation was failed");
  ASSERT(watch_size == 0 && !watched && watched_wiped,
         "the fragment copy is wiped before it is given up");
  fail_size = 0;
  watch_size = 0;
  watched = NULL;

  free(part);
  ur_encoder_free(enc);
  ur_decoder_free(dec);
}

// CBOR strings carry BIP39 words. Error paths that discard a copied string
// buffer (an embedded NUL during decode, or OOM wrapping the copy) must wipe
// it before freeing, just as cbor_value_free() does.
static void test_cbor_string_failure_wipes(void) {
  test_section("cbor_string_failure_wipes");

  // 53-byte text string (slen + 1 = 54, distinct from decoder/value structs)
  // with an embedded NUL in the middle, inside a minimal crypto-bip39 map:
  // {1: ["abandon...<NUL>..."]}
  enum { SLEN = 53 };
  uint8_t cbor[5 + SLEN];
  cbor[0] = 0xa1; // map(1)
  cbor[1] = 0x01; // key 1 (words)
  cbor[2] = 0x81; // array(1)
  cbor[3] = 0x78; // text string, 1-byte length
  cbor[4] = SLEN;
  memset(cbor + 5, 'a', SLEN);
  cbor[5 + 20] = '\0';

  watch_size = SLEN + 1;
  watch_len = SLEN;
  watched = NULL;
  watched_wiped = false;
  bip39_data_t *bip39 = bip39_from_cbor(cbor, sizeof cbor);
  ASSERT(!bip39 && watch_size == 0 && !watched && watched_wiped,
         "CBOR string with embedded NUL is wiped before free");
  bip39_free(bip39);
  watch_size = 0;
  watched = NULL;

  // cbor_value_new_string() OOM after duplicating the string.
  char secret[SLEN + 1];
  memset(secret, 'b', SLEN);
  secret[SLEN] = '\0';
  watch_size = SLEN + 1;
  watch_len = SLEN;
  watched = NULL;
  watched_wiped = false;
  fail_size = sizeof(cbor_value_t);
  cbor_value_t *v = cbor_value_new_string(secret);
  fail_size = 0;
  ASSERT(!v && watch_size == 0 && !watched && watched_wiped,
         "cbor_value_new_string wipes its copy on node allocation failure");
  cbor_value_free(v);
  watch_size = 0;
  watched = NULL;
}

// Runs `op` with the scanner on. False when a block holding a needle was freed
// or reallocated, or when the scanner ran out of room to track blocks.
static bool scan_clean(void (*op)(void)) {
  scan_alloc_count = 0;
  scan_leaked = false;
  scan_overflow = false;
  scan_active = true;
  op();
  scan_active = false;
  return !scan_leaked && !scan_overflow;
}

// scan_clean() once more for every allocation `op` makes, with that one
// failing: an operation that gives up half way frees what it had built by
// then. Returns the number of runs that were not clean, or -1 if `op` makes no
// allocation to fail.
static long scan_failure_sweep(void (*op)(void)) {
  fail_at = 0;
  alloc_count = 0;
  op();
  long total = alloc_count;
  if (total == 0)
    return -1;

  long dirty = 0;
  for (long k = 1; k <= total; k++) {
    alloc_count = 0;
    fail_at = k;
    bool clean = scan_clean(op);
    fail_at = 0;
    if (!clean)
      dirty++;
  }
  return dirty;
}

static const char *wipe_text; // the descriptor the operations below work on
static bool wipe_ok;          // whether the last one ended as it should

// Descriptor text -> output -> CBOR -> output -> descriptor text. What the
// caller is handed is the caller's to wipe.
static void roundtrip_op(void) {
  output_data_t *out = output_from_descriptor_string(wipe_text);
  size_t cbor_len = 0;
  uint8_t *cbor = out ? output_to_cbor(out, &cbor_len) : NULL;
  output_free(out);

  char *rendered =
      cbor ? test_decode_and_render_output(cbor, cbor_len, true) : NULL;
  wipe_ok = rendered && strncmp(rendered, wipe_text, strlen(wipe_text)) == 0;
  ur_wipe_and_free(cbor, cbor_len);
  ur_wipe_and_free_str(rendered);
}

static void account_wipe_op(void) {
  size_t count = 0;
  char **descs =
      output_descriptors_from_cbor_account(account_cbor, account_len, &count);
  wipe_ok = descs && count == DESCRIPTOR_COUNT;
  output_descriptors_free(descs, count);
}

static void refused_op(void) {
  output_data_t *out = output_from_descriptor_string(wipe_text);
  wipe_ok = !out;
  output_free(out);
}

// Descriptor parsing, CBOR encoding, rendering and account extraction must not
// release xpub text, raw public key bytes or chain code unwiped — neither via
// free() nor via realloc() of growing/shrinking intermediate buffers.
static void test_descriptor_paths_wiped(void) {
  test_section("descriptor_paths_wiped");

  // Extract raw key and chain code bytes of TEST_TPUB_84 as needles before
  // activating the scanner.
  output_data_t *ref = output_from_descriptor_string(DESCRIPTORS[0]);
  bool ref_ok = ref && ref->key_type == KEY_TYPE_HD && ref->crypto_key.hd_key &&
                ref->crypto_key.hd_key->key &&
                ref->crypto_key.hd_key->key_len == 33 &&
                ref->crypto_key.hd_key->chain_code;
  ASSERT(ref_ok, "parsed reference descriptor");
  if (!ref_ok) {
    output_free(ref);
    return;
  }

  uint8_t key_needle[16], chain_needle[16];
  memcpy(key_needle, ref->crypto_key.hd_key->key, sizeof key_needle);
  memcpy(chain_needle, ref->crypto_key.hd_key->chain_code, sizeof chain_needle);
  output_free(ref);

  scan_needles[0].data = (const uint8_t *)(&TEST_TPUB_84[10]);
  scan_needles[0].len = 16;
  scan_needles[1].data = key_needle;
  scan_needles[1].len = sizeof key_needle;
  scan_needles[2].data = chain_needle;
  scan_needles[2].len = sizeof chain_needle;

  // Full round-trip (single-sig and multisig): string -> output -> CBOR ->
  // output -> string, checking every freed/realloc'd buffer.
  for (size_t i = 0; i < DESCRIPTOR_COUNT; i++) {
    wipe_text = DESCRIPTORS[i];
    ASSERT(scan_clean(roundtrip_op) && wipe_ok,
           "descriptor round-trip leaves no key or xpub bytes in freed heap");
    ASSERT(scan_failure_sweep(roundtrip_op) == 0,
           "nor does one that runs out of memory, at any allocation");
  }

  // Account decode + output_descriptors_free() must wipe all descriptors too.
  ASSERT(build_account(), "built test crypto-account CBOR");
  ASSERT(scan_clean(account_wipe_op) && wipe_ok,
         "account descriptors and intermediates are wiped before free");
  ASSERT(scan_failure_sweep(account_wipe_op) == 0,
         "also when the account decode runs out of memory, at any allocation");
}

static uint8_t secret_payload[96];
static uint8_t bip39_secret_cbor[64];
static size_t bip39_secret_len;

static void simple_payload_wipe_op(void) {
  wipe_ok = true;

  bip39_data_t *b = bip39_from_cbor(bip39_secret_cbor, bip39_secret_len);
  bip39_free(b);

  size_t cbor_len = 0;
  uint8_t *raw =
      bytes_raw_to_cbor(secret_payload, sizeof(secret_payload), &cbor_len);
  if (raw) {
    bytes_data_t *bd = bytes_from_cbor(raw, cbor_len);
    size_t bl = 0;
    uint8_t *bc = bd ? bytes_to_cbor(bd, &bl) : NULL;
    ur_wipe_and_free(bc, bl);
    bytes_free(bd);

    psbt_data_t *pd = psbt_from_cbor(raw, cbor_len);
    size_t pl = 0;
    uint8_t *pc = pd ? psbt_to_cbor(pd, &pl) : NULL;
    ur_wipe_and_free(pc, pl);
    psbt_free(pd);

    ur_t *u = ur_new("bytes", raw, cbor_len);
    ur_free(u);
    ur_wipe_and_free(raw, cbor_len);
  } else {
    wipe_ok = false;
  }

  char *first = output_descriptor_from_cbor_account(account_cbor, account_len);
  ur_wipe_and_free_str(first);
}

static char secret_text[2 * 16 + 1]; // secret_payload + 52 as bytewords
static char refused_frame[128];      // the same in a path that is too long

static void multipart_wipe_op(void) {
  wipe_ok = false;
  ur_encoder_t *enc = ur_encoder_new("bytes", secret_payload,
                                     sizeof(secret_payload), 24, 0, 10);
  ur_decoder_t *dec = ur_decoder_new();
  if (enc && dec) {
    bool refused = ur_decoder_receive_part(dec, refused_frame) ==
                   UR_DECODER_ERROR_INVALID_PATH_LENGTH;
    ur_decoder_state_t st = UR_DECODER_PROCESSING;
    for (int i = 0; i < 40 && !ur_decoder_state_is_terminal(st); i++) {
      char *part = NULL;
      if (!ur_encoder_next_part(enc, &part))
        continue;
      if (i != 1) // skip one pure fragment so mixed reduction runs
        st = ur_decoder_receive_part(dec, part);
      ur_wipe_and_free_str(part);
    }
    wipe_ok = refused && st == UR_DECODER_OK;
  }
  ur_decoder_free(dec);
  ur_encoder_free(enc);
}

static void test_payload_paths_wiped(void) {
  test_section("payload_paths_wiped");
  for (size_t i = 0; i < sizeof(secret_payload); i++)
    secret_payload[i] = (uint8_t)(0x21 + (i % 90));

  // {1: ["supersecretseed1", "anothersecretwrd"]}
  static const char w0[] = "supersecretseed1";
  static const char w1[] = "anothersecretwrd";
  size_t n = 0;
  bip39_secret_cbor[n++] = 0xa1;
  bip39_secret_cbor[n++] = 0x01;
  bip39_secret_cbor[n++] = 0x82;
  bip39_secret_cbor[n++] = 0x70;
  memcpy(bip39_secret_cbor + n, w0, 16);
  n += 16;
  bip39_secret_cbor[n++] = 0x70;
  memcpy(bip39_secret_cbor + n, w1, 16);
  n += 16;
  bip39_secret_len = n;

  ASSERT(build_account(), "built account CBOR for single-output wipe scan");
  scan_needles[0].data = secret_payload + 4;
  scan_needles[0].len = 16;
  scan_needles[1].data = (const uint8_t *)w0;
  scan_needles[1].len = 16;
  scan_needles[2].data = (const uint8_t *)(&TEST_TPUB_84[10]);
  scan_needles[2].len = 16;

  ASSERT(scan_clean(simple_payload_wipe_op) && wipe_ok,
         "bip39, bytes, psbt, ur_t, and single-output account wipe freed heap");
  ASSERT(scan_failure_sweep(simple_payload_wipe_op) == 0,
         "  -> and under OOM at any allocation");

  // The decoder works on a lowercase copy of each frame, which holds the
  // payload as bytewords.
  char *words = NULL;
  ASSERT(bytewords_encode(secret_payload + 52, 16, &words),
         "encoded payload bytes as bytewords");
  if (!words)
    return;
  snprintf(secret_text, sizeof(secret_text), "%s", words);
  str_to_lower(secret_text);
  bytewords_free(words);
  snprintf(refused_frame, sizeof(refused_frame),
           "ur:bytes/1/2/3/4/5/6/7/8/9/%s", secret_text);

  scan_needles[1].data = secret_payload + 28;
  scan_needles[1].len = 16;
  scan_needles[2].data = secret_payload + 52;
  scan_needles[2].len = 16;
  scan_needles[3].data = (const uint8_t *)secret_text;
  scan_needles[3].len = sizeof(secret_text) - 1;
  ASSERT(scan_clean(multipart_wipe_op) && wipe_ok,
         "multi-part encode and lossy decode wipe freed heap");
  ASSERT(scan_failure_sweep(multipart_wipe_op) == 0,
         "  -> and under OOM at any allocation");
}

// Whether `descriptor` is refused with no needle left in a block it released,
// whichever of its allocations fails.
static bool refused_and_wiped(const char *descriptor) {
  wipe_text = descriptor;
  return scan_clean(refused_op) && wipe_ok &&
         scan_failure_sweep(refused_op) == 0;
}

// A key is base58-decoded before it is judged, so a descriptor refused for its
// key has had that key on the heap. What an xprv decodes to is a private key.
static void test_refused_keys_wiped(void) {
  test_section("refused_keys_wiped");

  // version, depth, parent fingerprint, child number, chain code, key-data. The
  // version is xprv's and the key-data is 00 and a private key. No byte of the
  // chain code or of the key is zero, and the two have none in common.
  uint8_t xprv[78] = {0x04, 0x88, 0xad, 0xe4};
  for (size_t i = 0; i < 32; i++) {
    xprv[13 + i] = (uint8_t)(0x41 + i);
    xprv[46 + i] = (uint8_t)(0x81 + i);
  }
  char *xprv_text = base58check_encode(xprv, sizeof xprv);
  char *short_text = base58check_encode(xprv, sizeof xprv - 1);
  ASSERT(xprv_text && short_text, "encoded the keys to refuse");
  if (!xprv_text || !short_text) {
    free(xprv_text);
    free(short_text);
    return;
  }

  scan_needles[0].data = NULL;
  scan_needles[0].len = 0;
  scan_needles[1].data = xprv + 13;
  scan_needles[1].len = 16;
  scan_needles[2].data = xprv + 46;
  scan_needles[2].len = 16;

  char descriptor[160];
  snprintf(descriptor, sizeof descriptor, "wpkh(%s)", xprv_text);
  ASSERT(refused_and_wiped(descriptor),
         "a refused private key is wiped before it is freed");

  snprintf(descriptor, sizeof descriptor, "wpkh(%s)", short_text);
  ASSERT(refused_and_wiped(descriptor), "so is a key of the wrong length");

  // The last character is the low end of the number, which is the checksum's.
  char *last = xprv_text + strlen(xprv_text) - 1;
  *last = *last == '1' ? '2' : '1';
  snprintf(descriptor, sizeof descriptor, "wpkh(%s)", xprv_text);
  ASSERT(refused_and_wiped(descriptor), "and one whose checksum is wrong");

  free(xprv_text);
  free(short_text);
}

// Every wiped free in the library goes through these two.
static void test_wipe_and_free_helpers(void) {
  test_section("wipe_and_free_helpers");

  enum { BUF_LEN = 61 };
  uint8_t *buf = malloc(BUF_LEN + 3);
  char *str = malloc(BUF_LEN + 1);
  ASSERT(buf && str, "allocated a buffer and a string");
  if (!buf || !str) {
    free(buf);
    free(str);
    return;
  }
  memset(buf, 0x5a, BUF_LEN + 3);
  memset(str, 'k', BUF_LEN);
  str[BUF_LEN] = '\0';

  watch_len = BUF_LEN;
  watched = buf;
  watched_wiped = false;
  ur_wipe_and_free(buf, BUF_LEN);
  ASSERT(!watched && watched_wiped, "ur_wipe_and_free wipes len bytes");

  watched = str;
  watched_wiped = false;
  ur_wipe_and_free_str(str);
  ASSERT(!watched && watched_wiped, "ur_wipe_and_free_str wipes the string");

  long live = live_blocks;
  ur_wipe_and_free(NULL, BUF_LEN);
  ur_wipe_and_free_str(NULL);
  ASSERT(live_blocks == live, "both are no-ops on NULL");
  watched = NULL;
}

int main(void) {
  test_reassembly_retry();
  test_cbor_length_checked_before_alloc();
  test_alloc_failure_keeps_meaning();
  test_alloc_failure_sweeps();
  test_ur_no_result_and_extra_sweeps();
  test_promote_deferred_parts();
  test_bytewords_failure_wipes();
  test_decoded_frames_wiped();
  test_fragment_wiped_on_type_failure();
  test_cbor_string_failure_wipes();
  test_descriptor_paths_wiped();
  test_payload_paths_wiped();
  test_refused_keys_wiped();
  test_wipe_and_free_helpers();
  free(account_cbor);
  return test_finish("UR Alloc");
}
