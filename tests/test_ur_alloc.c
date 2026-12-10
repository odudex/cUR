/*
 * test_ur_alloc.c
 *
 * Allocation behaviour, observed by wrapping the allocator at link time
 * (-Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free, GNU ld only;
 * the Makefile builds this test on Linux).
 */

#include "../src/bytewords.h"
#include "../src/fountain_utils.h"
#include "../src/types/bip39.h"
#include "../src/types/byte_buffer.h"
#include "../src/types/bytes_type.h"
#include "../src/types/cbor_decoder.h"
#include "../src/types/output.h"
#include "../src/types/psbt.h"
#include "../src/ur_decoder.h"
#include "../src/ur_encoder.h"
#include <stdbool.h>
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

void *__real_malloc(size_t size);
void *__real_calloc(size_t count, size_t size);
void *__real_realloc(void *ptr, size_t size);
void __real_free(void *ptr);

static size_t fail_size;   // fail the next malloc() of exactly this size
static size_t largest;     // largest malloc() since the last reset
static size_t total_bytes; // cumulative bytes allocated since the last reset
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
#define SCAN_MAX_ALLOCS 512
#define SCAN_NEEDLE_COUNT 3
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

static bool buf_contains(const uint8_t *hay, size_t hay_len,
                         const uint8_t *needle, size_t needle_len) {
  if (!needle || needle_len == 0 || hay_len < needle_len)
    return false;
  for (size_t i = 0; i <= hay_len - needle_len; i++) {
    if (memcmp(hay + i, needle, needle_len) == 0)
      return true;
  }
  return false;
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
  // Where the compiler made a calloc() of safe_malloc(), fail_size finds it
  // here.
  if (fail_size && count * size == fail_size) {
    fail_size = 0;
    return NULL;
  }
  total_bytes += count * size;
  void *block = __real_calloc(count, size);
  if (block) {
    live_blocks++;
    scan_record(block, count * size);
  }
  return block;
}

// The library never passes a size of 0, so a realloc() only adds a block
// when it is given none.
void *__wrap_realloc(void *ptr, size_t size) {
  if (fail_this_allocation())
    return NULL;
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
  printf("\n=== reassembly_retry ===\n");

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
  printf("\n=== cbor_length_checked_before_alloc ===\n");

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

// The key at m/84'/1'/0' of the BIP32 test vector 1 seed.
#define TPUB                                                                   \
  "tpubDDNRbZGvdA33cgpY5uy2mmphT7sK4uciRjcQScSd64S5KRyZDxHcPuzs24or84Hywugb2J" \
  "bEEt2jWH8fduiN9cmZzkSj8sSSx6txXkhXyZs"

static const char *const DESCRIPTORS[] = {
    "wpkh([3442193e/84'/1'/0']" TPUB "/0/*)",
    "wsh(sortedmulti(2,[3442193e/84'/1'/0']" TPUB
    "/0/*,[08c3586c/84'/1'/0']" TPUB "/1/*))",
};
#define DESCRIPTOR_COUNT (sizeof DESCRIPTORS / sizeof DESCRIPTORS[0])

// Decode a crypto-output and render it; NULL when either step fails.
static char *decode_and_render(const uint8_t *cbor, size_t len) {
  output_data_t *output = output_from_cbor(cbor, len);
  char *descriptor = output ? output_descriptor(output, true) : NULL;
  output_free(output);
  return descriptor;
}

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
  sweep_descriptor = decode_and_render(sweep_cbor, sweep_cbor_len);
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
  printf("\n=== alloc_failure_keeps_meaning ===\n");

  for (size_t i = 0; i < DESCRIPTOR_COUNT; i++) {
    output_data_t *output = output_from_descriptor_string(DESCRIPTORS[i]);
    size_t len = 0;
    uint8_t *cbor = output ? output_to_cbor(output, &len) : NULL;
    output_free(output);
    char *expected = cbor ? decode_and_render(cbor, len) : NULL;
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

static uint8_t account_cbor[1024];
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

// {1: 0x3442193e, 2: [#6.308(output), ...]}
static bool build_account(void) {
  size_t n = 0;
  account_cbor[n++] = 0xa2;
  account_cbor[n++] = 0x01;
  account_cbor[n++] = 0x1a;
  account_cbor[n++] = 0x34;
  account_cbor[n++] = 0x42;
  account_cbor[n++] = 0x19;
  account_cbor[n++] = 0x3e;
  account_cbor[n++] = 0x02;
  account_cbor[n++] = (uint8_t)(0x80 | DESCRIPTOR_COUNT);
  for (size_t i = 0; i < DESCRIPTOR_COUNT; i++) {
    output_data_t *output = output_from_descriptor_string(DESCRIPTORS[i]);
    size_t len = 0;
    uint8_t *cbor = output ? output_to_cbor(output, &len) : NULL;
    output_free(output);
    if (!cbor || n + 3 + len > sizeof account_cbor) {
      free(cbor);
      return false;
    }
    account_cbor[n++] = 0xd9; // tag 308
    account_cbor[n++] = 0x01;
    account_cbor[n++] = 0x34;
    memcpy(account_cbor + n, cbor, len);
    n += len;
    free(cbor);
  }
  account_len = n;
  return true;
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
  if (bip39 && (count != 2 || strcmp(list[0], "abc") || !bip39->lang ||
                strcmp(bip39->lang, "en")))
    simple_ok = false;
  bip39_free(bip39);

  bytes_data_t *data = bytes_from_cbor(bytes, sizeof bytes);
  size_t len = 0;
  uint8_t *cbor = data ? bytes_to_cbor(data, &len) : NULL;
  if (cbor && (len != sizeof bytes || memcmp(cbor, bytes, len)))
    simple_ok = false;
  free(cbor);
  bytes_free(data);

  registry_item_t *item =
      registry_item_from_cbor(bytes, sizeof bytes, psbt_from_data_item);
  if (item)
    psbt_free(psbt_from_registry_item(item));
  free(item);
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
  printf("\n=== alloc_failure_sweeps ===\n");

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

// Whether a failed decode of `encoded` freed its buffer with the first `len`
// bytes zeroed.
static bool failed_decode_wipes(const char *encoded, size_t len) {
  uint8_t *decoded = NULL;
  size_t decoded_len = 0;
  watch_size = strlen(encoded) / 2; // the only allocation the decode makes
  watch_len = len;
  watched_wiped = false;
  bool ok = bytewords_decode_raw(encoded, &decoded, &decoded_len);
  free(decoded);
  return !ok && watch_size == 0 && !watched && watched_wiped;
}

// bytewords_decode_raw() keeps its buffer to itself when it fails, so nothing
// else can wipe what it had decoded of a damaged seed by then.
static void test_bytewords_failure_wipes(void) {
  printf("\n=== bytewords_failure_wipes ===\n");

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
  printf("\n=== decoded_frames_wiped ===\n");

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
  printf("\n=== fragment_wiped_on_type_failure ===\n");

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
  printf("\n=== cbor_string_failure_wipes ===\n");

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

  char *rendered = cbor ? decode_and_render(cbor, cbor_len) : NULL;
  wipe_ok = rendered && strncmp(rendered, wipe_text, strlen(wipe_text)) == 0;
  if (cbor) {
    ur_memzero(cbor, cbor_len);
    free(cbor);
  }
  if (rendered) {
    ur_memzero(rendered, strlen(rendered));
    free(rendered);
  }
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
  printf("\n=== descriptor_paths_wiped ===\n");

  // Extract raw key and chain code bytes of TPUB as needles before activating
  // the scanner.
  output_data_t *ref = output_from_descriptor_string(DESCRIPTORS[0]);
  ASSERT(ref && ref->key_type == KEY_TYPE_HD && ref->crypto_key.hd_key &&
             ref->crypto_key.hd_key->key &&
             ref->crypto_key.hd_key->key_len == 33 &&
             ref->crypto_key.hd_key->chain_code,
         "parsed reference descriptor");
  if (!ref)
    return;

  uint8_t key_needle[16], chain_needle[16];
  memcpy(key_needle, ref->crypto_key.hd_key->key, sizeof key_needle);
  memcpy(chain_needle, ref->crypto_key.hd_key->chain_code, sizeof chain_needle);
  output_free(ref);

  scan_needles[0].data = (const uint8_t *)(TPUB + 10);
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
  printf("\n=== refused_keys_wiped ===\n");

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
  printf("\n=== wipe_and_free_helpers ===\n");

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
  printf("=== UR Allocation Tests ===\n");
  test_reassembly_retry();
  test_cbor_length_checked_before_alloc();
  test_alloc_failure_keeps_meaning();
  test_alloc_failure_sweeps();
  test_bytewords_failure_wipes();
  test_decoded_frames_wiped();
  test_fragment_wiped_on_type_failure();
  test_cbor_string_failure_wipes();
  test_descriptor_paths_wiped();
  test_refused_keys_wiped();
  test_wipe_and_free_helpers();
  printf("\n=== Summary ===\n");
  printf("Tests passed: %d/%d\n", asserts - failures, asserts);
  return failures == 0 ? 0 : 1;
}
