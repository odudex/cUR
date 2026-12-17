/*
 * test_ur_fountain.c
 *
 * Fountain encoder/decoder validation and fragment-selection tests.
 */

#include "fountain_decoder.h"
#include "fountain_encoder.h"
#include "fountain_types.h"
#include "fountain_utils.h"
#include "test_harness.h"
#include "test_utils.h"
#include "utils.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void test_degree_sampler_matches_reference(void) {
  test_section("degree_sampler_matches_reference");
  static const double expected_probs[5] = {
      0x1.cf6a82cd8c255p-1, 0x1.0000000000000p+0, 0x1.75b8fe21a291cp-1,
      0x1.184abe9939ed5p-1, 0x1.c077975b8fe22p-2};
  static const int expected_aliases[5] = {1, 0, 0, 0, 0};

  double weights[5];
  for (int i = 0; i < 5; i++)
    weights[i] = 1.0 / (i + 1);

  random_sampler_t sampler = {0};
  ASSERT(random_sampler_init(&sampler, weights, 5), "sampler builds");

  bool probs_match = true, aliases_match = true;
  for (int i = 0; i < 5 && sampler.probs; i++) {
    probs_match = probs_match && (sampler.probs[i] == expected_probs[i]);
    aliases_match =
        aliases_match && (sampler.aliases[i] == expected_aliases[i]);
  }
  ASSERT(sampler.probs && probs_match, "probabilities match the reference");
  ASSERT(sampler.aliases && aliases_match, "aliases match the reference");
  random_sampler_free(&sampler);
}

static fountain_encoder_part_t make_part(uint32_t seq_num, size_t seq_len,
                                         size_t message_len, uint32_t checksum,
                                         size_t data_len) {
  fountain_encoder_part_t p = {.seq_num = seq_num,
                               .seq_len = seq_len,
                               .message_len = message_len,
                               .checksum = checksum,
                               .data = calloc(data_len, 1),
                               .data_len = data_len};
  return p;
}

static void test_fountain_fragment_length_mismatch(void) {
  test_section("fountain_fragment_length_mismatch");
  enum { SHORT_LEN = 10, LONG_LEN = 4000 };
  const uint32_t checksum = 0x11223344u;

  // Find a sequence number whose fragment set strictly contains {0} so we
  // guarantee the mismatched part would reach reduce_part_by_part() if
  // accepted.
  uint32_t superset_seq = 0;
  part_indexes_t idx = {0};
  for (uint32_t seq = 3; seq < 1000; seq++) {
    if (choose_fragments(seq, 2, checksum, &idx) && idx.count == 2) {
      superset_seq = seq;
      break;
    }
  }
  free(idx.indexes);
  ASSERT(superset_seq != 0, "found a degree-2 sequence number for seq_len=2");

  fountain_decoder_t *d = fountain_decoder_new();
  ASSERT(d != NULL, "allocated decoder");
  if (d) {
    fountain_encoder_part_t simple =
        make_part(1, 2, 2 * SHORT_LEN, checksum, SHORT_LEN);
    ASSERT(simple.data && fountain_decoder_receive_part(d, &simple),
           "degree-1 seed part accepted");
    fountain_encoder_part_free(&simple);

    fountain_encoder_part_t longer =
        make_part(2, 2, 2 * SHORT_LEN, checksum, LONG_LEN);
    ASSERT(longer.data && !fountain_decoder_receive_part(d, &longer),
           "length-mismatched pure part rejected");
    fountain_encoder_part_free(&longer);

    fountain_encoder_part_t mixed =
        make_part(superset_seq, 2, 2 * SHORT_LEN, checksum, LONG_LEN);
    ASSERT(mixed.data && !fountain_decoder_receive_part(d, &mixed),
           "length-mismatched {0,1} mixed part rejected");
    fountain_encoder_part_free(&mixed);
  }
  fountain_decoder_free(d);
}

static void test_fountain_fragment_floor(void) {
  test_section("fountain_fragment_floor");
  uint8_t msg[64];
  memset(msg, 0xAB, sizeof(msg));

  ASSERT(fountain_encoder_new(msg, sizeof(msg), 9, 0, 1) == NULL,
         "fountain_encoder_new rejects max_fragment_len < 10");
  fountain_encoder_t *e = fountain_encoder_new(msg, sizeof(msg), 10, 0, 1);
  ASSERT(e != NULL, "fountain_encoder_new accepts max_fragment_len == 10");
  fountain_encoder_free(e);
}

static void test_fountain_seq_num_no_wrap(void) {
  test_section("fountain_seq_num_no_wrap");
  uint8_t msg[64];
  memset(msg, 0xAB, sizeof(msg));

  fountain_encoder_t *e =
      fountain_encoder_new(msg, sizeof(msg), 20, UINT32_MAX - 1, 10);
  ASSERT(e != NULL, "fountain_encoder_new accepts first_seq_num near top");
  if (e) {
    fountain_encoder_part_t part = {0};
    ASSERT(fountain_encoder_next_part(e, &part),
           "next_part succeeds at seq_num == UINT32_MAX");
    fountain_encoder_part_free(&part);
    ASSERT(!fountain_encoder_next_part(e, &part),
           "next_part refuses to wrap seq_num past UINT32_MAX");
    fountain_encoder_free(e);
  }
}

static void test_fountain_part_validation(void) {
  test_section("fountain_part_validation");
  static const struct {
    uint32_t seq_num;
    size_t seq_len, message_len, data_len;
    bool accepted;
    const char *what;
  } cases[] = {
      {1, 2, 16, 8, true, "consistent geometry accepted"},
      {0, 2, 16, 8, false, "seq_num 0 rejected"},
      {1, 2, 20, 8, false, "fragments shorter than message rejected"},
      {1, 2, 10, 8, false, "fragments longer than ceil(len/seq) rejected"},
      {1, FOUNTAIN_MAX_SEQ_LEN, FOUNTAIN_MAX_SEQ_LEN, 1, true,
       "FOUNTAIN_MAX_SEQ_LEN fragments accepted"},
      {1, FOUNTAIN_MAX_SEQ_LEN + 1, FOUNTAIN_MAX_SEQ_LEN + 1, 1, false,
       "more fragments than part_index_t can number rejected"},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    fountain_decoder_t *d = fountain_decoder_new();
    fountain_encoder_part_t part =
        make_part(cases[i].seq_num, cases[i].seq_len, cases[i].message_len, 1,
                  cases[i].data_len);
    ASSERT(d && part.data &&
               fountain_decoder_receive_part(d, &part) == cases[i].accepted,
           cases[i].what);
    fountain_encoder_part_free(&part);
    fountain_decoder_free(d);
  }

  part_indexes_t idx = {0};
  ASSERT(!choose_fragments(0, 5, 1, &idx),
         "choose_fragments rejects seq_num 0");
  free(idx.indexes);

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

  fragment_array_t fa = {.fragments = (uint8_t **)(uintptr_t)1,
                         .fragment_lens = (size_t *)(uintptr_t)1,
                         .count = 1,
                         .capacity = 1};
  size_t wrap_cap = SIZE_MAX / sizeof(size_t) + 2;
  ASSERT(!fragment_array_init(&fa, wrap_cap) && fa.fragments == NULL &&
             fa.fragment_lens == NULL && fa.count == 0 && fa.capacity == 0,
         "fragment_array_init rejects overflowing capacity");
  fragment_array_free(&fa);
}

static bool indexes_match(const part_indexes_t *idx, const part_index_t *exp,
                          size_t exp_count) {
  if (idx->count != exp_count)
    return false;
  for (size_t i = 0; i < exp_count; i++) {
    if (idx->indexes[i] != exp[i])
      return false;
  }
  return true;
}

static void test_prng_and_choose_fragments_vectors(void) {
  test_section("prng_and_choose_fragments_vectors");
  ASSERT(!prng_init_from_bytes(NULL, (const uint8_t *)"Wolf", 4),
         "prng_init_from_bytes rejects NULL prng");
  prng_state_t rng = {0};
  ASSERT(!prng_init_from_bytes(&rng, NULL, 4),
         "prng_init_from_bytes rejects NULL seed");
  ASSERT(prng_init_from_bytes(&rng, (const uint8_t *)"Wolf", 4),
         "prng_init_from_bytes(\"Wolf\") succeeds");
  static const uint64_t exp_state[4] = {
      0xea858afbf837aae7ull, 0x14617e89a36524acull, 0xed28f7de921f7798ull,
      0xe72810fd8839a462ull};
  ASSERT(memcmp(rng.state, exp_state, sizeof(exp_state)) == 0,
         "SHA-256 seeded Xoshiro256** state matches reference");
  static const double exp_doubles[4] = {
      0x1.233e31b8c7724p-1, 0x1.b94abec569d43p-2, 0x1.8ccfe614208d6p-1,
      0x1.733bf6934b9d4p-2};
  bool d_ok = true;
  for (int i = 0; i < 4; i++)
    d_ok = d_ok && (prng_next_double(&rng) == exp_doubles[i]);
  ASSERT(d_ok, "prng_next_double matches reference bit for bit");

  part_indexes_t idx = {0};
  const part_index_t v_pure[] = {2};
  const part_index_t v1[] = {4};
  const part_index_t v2[] = {1};
  const part_index_t v3[] = {0, 4, 5, 14, 16};
  const part_index_t v4[] = {0};
  ASSERT(choose_fragments(3, 5, 0x12345678u, &idx) &&
             indexes_match(&idx, v_pure, 1),
         "pure seq_num <= seq_len selects {seq_num - 1}");
  ASSERT(choose_fragments(6, 5, 0x12345678u, &idx) &&
             indexes_match(&idx, v1, 1),
         "choose_fragments(6, 5, 0x12345678) matches reference");
  ASSERT(choose_fragments(7, 5, 0x12345678u, &idx) &&
             indexes_match(&idx, v2, 1),
         "choose_fragments(7, 5, 0x12345678) matches reference");
  ASSERT(choose_fragments(50, 20, 0x12345678u, &idx) &&
             indexes_match(&idx, v3, 5),
         "choose_fragments(50, 20, 0x12345678) matches reference");
  ASSERT(choose_fragments(11, 10, 0xdeadbeefu, &idx) &&
             indexes_match(&idx, v4, 1),
         "choose_fragments(11, 10, 0xdeadbeef) matches reference");

  // choose_fragments_cached and choose_fragments_with_scratch match uncached.
  enum { SL = 20 };
  double weights[SL];
  for (size_t i = 0; i < SL; i++)
    weights[i] = 1.0 / (double)(i + 1);
  random_sampler_t sampler = {0};
  part_index_t scratch[SL];
  ASSERT(random_sampler_init(&sampler, weights, SL), "init cached sampler");
  part_indexes_t cached = {0}, with_scratch = {0};
  bool agree = true;
  for (uint32_t seq = 1; seq <= 80 && agree; seq++) {
    agree = choose_fragments(seq, SL, 0x12345678u, &idx) &&
            choose_fragments_cached(seq, SL, 0x12345678u, &cached, &sampler) &&
            choose_fragments_with_scratch(seq, SL, 0x12345678u, &with_scratch,
                                          &sampler, scratch) &&
            part_indexes_equal(&idx, &cached) &&
            part_indexes_equal(&idx, &with_scratch);
  }
  ASSERT(agree, "cached and scratch choose_fragments match uncached");
  free(with_scratch.indexes);
  free(cached.indexes);
  free(idx.indexes);
  random_sampler_free(&sampler);
}

static void test_part_indexes_and_helpers(void) {
  test_section("part_indexes_and_helpers");
  part_indexes_t *a = part_indexes_new();
  part_indexes_t *b = part_indexes_new();
  ASSERT(a && b, "part_indexes_new allocates");
  if (!a || !b) {
    part_indexes_free(a);
    part_indexes_free(b);
    return;
  }

  ASSERT(part_indexes_add(a, 5) && part_indexes_add(a, 1) &&
             part_indexes_add(a, 3) && part_indexes_add(a, 3),
         "part_indexes_add inserts sorted and deduplicates");
  const part_index_t exp_a[] = {1, 3, 5};
  ASSERT(indexes_match(a, exp_a, 3), "a == {1, 3, 5}");
  ASSERT(part_indexes_contains(a, 3) && !part_indexes_contains(a, 2),
         "part_indexes_contains");

  ASSERT(part_indexes_add(b, 3) && part_indexes_add(b, 5), "b == {3, 5}");
  ASSERT(part_indexes_is_strict_subset(b, a) &&
             !part_indexes_is_strict_subset(a, b) &&
             !part_indexes_is_strict_subset(a, a),
         "part_indexes_is_strict_subset");

  part_indexes_t diff = {0};
  const part_index_t exp_diff[] = {1};
  ASSERT(part_indexes_difference(a, b, &diff) &&
             indexes_match(&diff, exp_diff, 1),
         "part_indexes_difference({1,3,5}, {3,5}) == {1}");

  part_indexes_t copy = {0};
  ASSERT(part_indexes_copy(a, &copy) && part_indexes_equal(a, &copy),
         "part_indexes_copy produces equal set");

#ifdef ENABLE_CROSS_REDUCTION
  part_indexes_t c = {0}, sym = {0};
  ASSERT(part_indexes_add(&c, 3) && part_indexes_add(&c, 7), "c == {3, 7}");
  ASSERT(part_indexes_have_intersection(a, &c) &&
             !part_indexes_have_intersection(&diff, &c),
         "part_indexes_have_intersection");
  const part_index_t exp_sym[] = {1, 5, 7};
  ASSERT(part_indexes_symmetric_difference(a, &c, &sym) &&
             indexes_match(&sym, exp_sym, 3),
         "part_indexes_symmetric_difference({1,3,5}, {3,7}) == {1,5,7}");
  ASSERT(part_indexes_symmetric_difference(a, a, &sym) && sym.count == 0,
         "symmetric difference of a set with itself is empty");
  free(sym.indexes);
  free(c.indexes);
#endif

  // decoder_part_copy independence.
  decoder_part_t src = {0}, dst = {0};
  ASSERT(part_indexes_copy(a, &src.indexes), "setup src indexes");
  src.data = malloc(4);
  src.data_len = 4;
  if (src.data)
    memcpy(src.data, "ABCD", 4);
  ASSERT(src.data && decoder_part_copy(&src, &dst) &&
             part_indexes_equal(&src.indexes, &dst.indexes) &&
             dst.data != src.data && memcmp(dst.data, "ABCD", 4) == 0,
         "decoder_part_copy deep-copies indexes and payload");
  ASSERT(!decoder_part_copy(NULL, &dst) && !decoder_part_copy(&src, NULL),
         "decoder_part_copy rejects NULL");
  decoder_part_free(&dst);
  decoder_part_free(&src);

  // join_fragments.
  uint8_t f0[] = {1, 2, 3, 4}, f1[] = {5, 6, 7, 8};
  uint8_t *frags[] = {f0, f1};
  size_t flens[] = {4, 4};
  uint8_t joined[6] = {0};
  const uint8_t exp_joined[] = {1, 2, 3, 4, 5, 6};
  ASSERT(join_fragments(frags, flens, 2, 6, joined) &&
             assert_bytes_equal(exp_joined, 6, joined, 6, "join_fragments"),
         "join_fragments concatenates and truncates to message_len");
  ASSERT(!join_fragments(NULL, flens, 2, 6, joined),
         "join_fragments rejects NULL fragments");

  // fragment_array_add.
  fragment_array_t fa = {0};
  ASSERT(fragment_array_init(&fa, 1), "fragment_array_init(1)");
  ASSERT(fragment_array_add(&fa, f0, 4) && fa.count == 1 &&
             memcmp(fa.fragments[0], f0, 4) == 0,
         "fragment_array_add appends copy");
  ASSERT(!fragment_array_add(&fa, f1, 4),
         "fragment_array_add rejects when full");
  ASSERT(!fragment_array_add(NULL, f0, 4),
         "fragment_array_add rejects NULL array");
  fragment_array_free(&fa);

  // fountain_decoder_result_message vs take_result_message.
  uint8_t msg[30];
  for (size_t i = 0; i < sizeof(msg); i++)
    msg[i] = (uint8_t)(i + 1);
  fountain_encoder_t *enc = fountain_encoder_new(msg, sizeof(msg), 10, 0, 10);
  fountain_decoder_t *dec = fountain_decoder_new();
  ASSERT(fountain_decoder_result_message(NULL) == NULL &&
             fountain_decoder_result_message(dec) == NULL,
         "result_message is NULL before completion");
  while (enc && dec && !fountain_decoder_is_complete(dec)) {
    fountain_encoder_part_t p = {0};
    if (!fountain_encoder_next_part(enc, &p))
      break;
    (void)!fountain_decoder_receive_part(dec, &p);
    fountain_encoder_part_free(&p);
  }
  uint8_t *borrowed = fountain_decoder_result_message(dec);
  size_t blen = fountain_decoder_result_message_len(dec);
  ASSERT(borrowed &&
             assert_bytes_equal(msg, sizeof(msg), borrowed, blen, "borrowed"),
         "fountain_decoder_result_message returns reassembled payload");
  uint8_t *taken = fountain_decoder_take_result_message(dec);
  ASSERT(taken == borrowed && fountain_decoder_result_message(dec) == NULL,
         "take_result_message transfers ownership and clears result");
  ur_wipe_and_free(taken, blen);
  fountain_decoder_free(dec);
  fountain_encoder_free(enc);

  free(copy.indexes);
  free(diff.indexes);
  part_indexes_free(b);
  part_indexes_free(a);
}

int main(void) {
  test_degree_sampler_matches_reference();
  test_fountain_fragment_length_mismatch();
  test_fountain_fragment_floor();
  test_fountain_seq_num_no_wrap();
  test_fountain_part_validation();
  test_prng_and_choose_fragments_vectors();
  test_part_indexes_and_helpers();
  return test_finish("UR Fountain");
}
