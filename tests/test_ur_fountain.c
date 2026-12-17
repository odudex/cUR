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

int main(void) {
  test_degree_sampler_matches_reference();
  test_fountain_fragment_length_mismatch();
  test_fountain_fragment_floor();
  test_fountain_seq_num_no_wrap();
  test_fountain_part_validation();
  return test_finish("UR Fountain");
}
