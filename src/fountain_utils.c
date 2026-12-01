// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Utility functions for fountain code operations.
//
// All floating point in this file MUST remain `double`. The multipart wire
// format carries no fragment-index list: decoders re-derive each part's
// index set by running this exact PRNG/sampler math on the part header, so
// fragment selection must stay bit-identical with the reference UR
// implementations (Python/C++/Swift/JS — all IEEE double). Converting to
// float, or building with -ffast-math, silently breaks cross-wallet
// decoding.

#include "fountain_utils.h"
#include "sha256/sha256_compat.h"
#include "utils.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static UR_WARN_UNUSED_RESULT bool
compute_sha256(const uint8_t *input, size_t len, uint8_t output[32]) {
  return ur_sha256(input, len, output);
}

static uint64_t rotl(const uint64_t x, int k) {
  return (x << k) | (x >> (64 - k));
}

bool prng_init_from_bytes(prng_state_t *prng, const uint8_t *seed,
                          size_t seed_len) {
  if (!prng || !seed)
    return false;

  uint8_t hash[32];
  if (!compute_sha256(seed, seed_len, hash)) {
    memset(prng, 0, sizeof(*prng));
    return false;
  }

  for (int i = 0; i < 4; i++) {
    prng->state[i] = 0;
    for (int j = 0; j < 8; j++) {
      prng->state[i] <<= 8;
      prng->state[i] |= hash[i * 8 + j];
    }
  }
  return true;
}

static uint64_t prng_next_uint64(prng_state_t *prng) {
  const uint64_t result = rotl(prng->state[1] * 5, 7) * 9;
  const uint64_t t = prng->state[1] << 17;

  prng->state[2] ^= prng->state[0];
  prng->state[3] ^= prng->state[1];
  prng->state[1] ^= prng->state[2];
  prng->state[0] ^= prng->state[3];

  prng->state[2] ^= t;
  prng->state[3] = rotl(prng->state[3], 45);

  return result;
}

uint32_t prng_next_int(prng_state_t *prng, uint32_t min, uint32_t max) {
  if (!prng || min > max)
    return min;

  double range = (double)((uint64_t)max - (uint64_t)min + 1ULL);
  double rand_val = prng_next_double(prng);
  uint64_t result = (uint64_t)(rand_val * range + (double)min);

  return (uint32_t)(result & 0xFFFFFFFFULL);
}

double prng_next_double(prng_state_t *prng) {
  if (!prng)
    return 0.0;

  uint64_t val = prng_next_uint64(prng);
  // 2^64: what the reference's float(UINT64_MAX) + 1 rounds to, without the
  // implicit integer-to-double conversion.
  return (double)val / 0x1p64;
}

bool random_sampler_init(random_sampler_t *sampler, double *probs,
                         size_t count) {
  if (!sampler || !probs || count == 0 || count > (size_t)INT_MAX ||
      count > SIZE_MAX / sizeof(double))
    return false;

  double total = 0.0;
  for (size_t i = 0; i < count; i++) {
    if (probs[i] <= 0.0)
      return false;
    total += probs[i];
  }
  if (total <= 0.0)
    return false;

  sampler->probs = safe_malloc(count * sizeof(double));
  sampler->aliases = safe_malloc(count * sizeof(int));
  if (!sampler->probs || !sampler->aliases) {
    random_sampler_free(sampler);
    return false;
  }
  sampler->count = count;

  double *P = safe_malloc(count * sizeof(double));
  if (!P) {
    random_sampler_free(sampler);
    return false;
  }

  for (size_t i = 0; i < count; i++) {
    P[i] = (probs[i] * count) / total;
  }

  int *small = safe_malloc(count * sizeof(int));
  int *large = safe_malloc(count * sizeof(int));
  if (!small || !large) {
    free(P);
    free(small);
    free(large);
    random_sampler_free(sampler);
    return false;
  }

  size_t small_size = 0, large_size = 0;

  for (int i = (int)count - 1; i >= 0; i--) {
    if (P[i] < 1.0) {
      small[small_size++] = i;
    } else {
      large[large_size++] = i;
    }
  }

  while (small_size > 0 && large_size > 0) {
    int a = small[--small_size];
    int g = large[--large_size];

    sampler->probs[a] = P[a];
    sampler->aliases[a] = g;
    P[g] += P[a] - 1.0;

    if (P[g] < 1.0) {
      small[small_size++] = g;
    } else {
      large[large_size++] = g;
    }
  }

  while (large_size > 0) {
    sampler->probs[large[--large_size]] = 1.0;
  }
  while (small_size > 0) {
    sampler->probs[small[--small_size]] = 1.0;
  }

  free(P);
  free(small);
  free(large);
  return true;
}

void random_sampler_free(random_sampler_t *sampler) {
  if (!sampler)
    return;
  safe_free(sampler->probs);
  safe_free(sampler->aliases);
  sampler->count = 0;
}

int random_sampler_next(random_sampler_t *sampler, prng_state_t *rng) {
  if (!sampler || !sampler->probs || !sampler->aliases || sampler->count == 0)
    return 0;

  double r1 = prng_next_double(rng);
  double r2 = prng_next_double(rng);
  int i = (int)((double)sampler->count * r1);

  if (i >= (int)sampler->count)
    i = (int)sampler->count - 1;

  return (r2 < sampler->probs[i]) ? i : sampler->aliases[i];
}

// The number of fragments a part mixes, from 1 to seq_len, or 0 if the
// sampler could not be built. There is no fallback degree: fragment selection
// is derived from it, so a guess would select fragments the sender did not.
static size_t choose_degree(size_t seq_len, prng_state_t *prng,
                            random_sampler_t *cached_sampler) {
  if (seq_len == 0)
    return 0;

  if (cached_sampler && cached_sampler->probs) {
    int degree_index = random_sampler_next(cached_sampler, prng);
    return (size_t)degree_index + 1;
  }

  double *degree_probs = safe_malloc(seq_len * sizeof(double));
  if (!degree_probs)
    return 0;

  for (size_t i = 0; i < seq_len; i++) {
    degree_probs[i] = 1.0 / (i + 1);
  }

  random_sampler_t sampler = {0};
  if (!random_sampler_init(&sampler, degree_probs, seq_len)) {
    free(degree_probs);
    return 0;
  }

  int degree_index = random_sampler_next(&sampler, prng);
  size_t degree = degree_index + 1;

  random_sampler_free(&sampler);
  free(degree_probs);

  return degree;
}

static UR_WARN_UNUSED_RESULT bool choose_fragments_internal(
    uint32_t seq_num, size_t seq_len, uint32_t checksum, part_indexes_t *result,
    random_sampler_t *cached_sampler, part_index_t *scratch) {
  if (!result || seq_num == 0 || seq_len == 0 || seq_len > FOUNTAIN_MAX_SEQ_LEN)
    return false;

  part_indexes_clear(result);

  if (seq_num <= seq_len) {
    return part_indexes_add(result, seq_num - 1);
  }

  uint8_t seed[8];
  seed[0] = (seq_num >> 24) & 0xff;
  seed[1] = (seq_num >> 16) & 0xff;
  seed[2] = (seq_num >> 8) & 0xff;
  seed[3] = seq_num & 0xff;
  seed[4] = (checksum >> 24) & 0xff;
  seed[5] = (checksum >> 16) & 0xff;
  seed[6] = (checksum >> 8) & 0xff;
  seed[7] = checksum & 0xff;

  prng_state_t rng;
  if (!prng_init_from_bytes(&rng, seed, 8))
    return false;

  size_t degree = choose_degree(seq_len, &rng, cached_sampler);
  if (degree == 0)
    return false;
  size_t draws = (degree < seq_len) ? degree : seq_len;

  if (result->capacity < draws) {
    part_index_t *grown =
        safe_realloc(result->indexes, draws * sizeof(part_index_t));
    if (!grown)
      return false;
    result->indexes = grown;
    result->capacity = draws;
  }

  part_index_t *remaining_indexes =
      scratch ? scratch : safe_malloc_uninit(seq_len * sizeof(part_index_t));
  if (!remaining_indexes)
    return false;

  for (size_t i = 0; i < seq_len; i++) {
    remaining_indexes[i] = (part_index_t)i;
  }

  // Only the first `degree` drawn values matter. Stop after `degree`
  // draws instead of shuffling the whole sequence. The shift-based
  // removal is preserved to keep the PRNG call pattern identical to the
  // Python reference implementation.
  size_t remaining_count = seq_len;
  bool ok = true;
  for (size_t i = 0; i < draws && remaining_count > 0; i++) {
    uint32_t idx = prng_next_int(&rng, 0, remaining_count - 1);
    // prng_next_double() rounds the top 1024 outputs up to 1.0, so idx can
    // equal remaining_count; the reference implementations fault or throw.
    if (idx >= remaining_count ||
        !part_indexes_add(result, remaining_indexes[idx])) {
      ok = false;
      break;
    }
    memmove(remaining_indexes + idx, remaining_indexes + idx + 1,
            (remaining_count - 1 - idx) * sizeof(part_index_t));
    remaining_count--;
  }

  if (!scratch)
    free(remaining_indexes);
  return ok;
}

bool choose_fragments(uint32_t seq_num, size_t seq_len, uint32_t checksum,
                      part_indexes_t *result) {
  return choose_fragments_internal(seq_num, seq_len, checksum, result, NULL,
                                   NULL);
}

bool choose_fragments_cached(uint32_t seq_num, size_t seq_len,
                             uint32_t checksum, part_indexes_t *result,
                             random_sampler_t *cached_sampler) {
  return choose_fragments_internal(seq_num, seq_len, checksum, result,
                                   cached_sampler, NULL);
}

bool choose_fragments_with_scratch(uint32_t seq_num, size_t seq_len,
                                   uint32_t checksum, part_indexes_t *result,
                                   random_sampler_t *cached_sampler,
                                   part_index_t *scratch) {
  return choose_fragments_internal(seq_num, seq_len, checksum, result,
                                   cached_sampler, scratch);
}

bool part_indexes_is_strict_subset(const part_indexes_t *a,
                                   const part_indexes_t *b) {
  if (!a || !b)
    return false;

  if (a->count >= b->count)
    return false;

  size_t i = 0, j = 0;
  while (i < a->count && j < b->count) {
    if (a->indexes[i] == b->indexes[j]) {
      i++;
      j++;
    } else if (a->indexes[i] > b->indexes[j]) {
      j++;
    } else {
      return false;
    }
  }

  return i == a->count;
}

static UR_WARN_UNUSED_RESULT bool
part_indexes_append_sorted(part_indexes_t *indexes, part_index_t value) {
  if (indexes->count >= indexes->capacity) {
    size_t new_capacity = indexes->capacity == 0 ? 4 : indexes->capacity * 2;
    part_index_t *new_idx =
        safe_realloc(indexes->indexes, new_capacity * sizeof(part_index_t));
    if (!new_idx)
      return false;
    indexes->indexes = new_idx;
    indexes->capacity = new_capacity;
  }
  indexes->indexes[indexes->count++] = value;
  return true;
}

bool part_indexes_difference(const part_indexes_t *a, const part_indexes_t *b,
                             part_indexes_t *result) {
  if (!a || !b || !result)
    return false;

  part_indexes_clear(result);

  size_t i = 0, j = 0;
  while (i < a->count) {
    if (j >= b->count || a->indexes[i] < b->indexes[j]) {
      if (!part_indexes_append_sorted(result, a->indexes[i])) {
        return false;
      }
      i++;
    } else if (a->indexes[i] == b->indexes[j]) {
      i++;
      j++;
    } else {
      j++;
    }
  }

  return true;
}

bool part_indexes_equal(const part_indexes_t *a, const part_indexes_t *b) {
  if (!a || !b)
    return false;

  if (a->count != b->count)
    return false;

  for (size_t i = 0; i < a->count; i++) {
    if (a->indexes[i] != b->indexes[i]) {
      return false;
    }
  }

  return true;
}

bool part_indexes_copy(const part_indexes_t *src, part_indexes_t *dst) {
  if (!src || !dst)
    return false;

  part_indexes_clear(dst);

  if (src->count == 0)
    return true;

  if (dst->capacity < src->count) {
    part_index_t *new_idx =
        safe_realloc(dst->indexes, src->count * sizeof(part_index_t));
    if (!new_idx)
      return false;
    dst->indexes = new_idx;
    dst->capacity = src->count;
  }

  memcpy(dst->indexes, src->indexes, src->count * sizeof(part_index_t));
  dst->count = src->count;
  return true;
}

bool join_fragments(uint8_t **fragments, size_t *fragment_lens,
                    size_t fragment_count, size_t message_len,
                    uint8_t *result) {
  if (!fragments || !fragment_lens || !result || fragment_count == 0)
    return false;

  size_t offset = 0;
  for (size_t i = 0; i < fragment_count; i++) {
    if (fragments[i] && fragment_lens[i] > 0) {
      size_t copy_len = fragment_lens[i];
      if (offset + copy_len > message_len)
        copy_len = message_len - offset;
      memcpy(result + offset, fragments[i], copy_len);
      offset += copy_len;
      if (offset >= message_len)
        break;
    }
  }

  return true;
}

#ifdef ENABLE_CROSS_REDUCTION
bool part_indexes_have_intersection(const part_indexes_t *a,
                                    const part_indexes_t *b) {
  if (!a || !b || a->count == 0 || b->count == 0)
    return false;

  size_t i = 0, j = 0;
  while (i < a->count && j < b->count) {
    if (a->indexes[i] == b->indexes[j]) {
      return true;
    } else if (a->indexes[i] < b->indexes[j]) {
      i++;
    } else {
      j++;
    }
  }
  return false;
}

bool part_indexes_symmetric_difference(const part_indexes_t *a,
                                       const part_indexes_t *b,
                                       part_indexes_t *result) {
  if (!a || !b || !result)
    return false;

  part_indexes_clear(result);

  size_t i = 0, j = 0;
  while (i < a->count && j < b->count) {
    if (a->indexes[i] < b->indexes[j]) {
      if (!part_indexes_append_sorted(result, a->indexes[i]))
        return false;
      i++;
    } else if (a->indexes[i] > b->indexes[j]) {
      if (!part_indexes_append_sorted(result, b->indexes[j]))
        return false;
      j++;
    } else {
      i++;
      j++;
    }
  }

  while (i < a->count) {
    if (!part_indexes_append_sorted(result, a->indexes[i]))
      return false;
    i++;
  }

  while (j < b->count) {
    if (!part_indexes_append_sorted(result, b->indexes[j]))
      return false;
    j++;
  }

  return true;
}
#endif // ENABLE_CROSS_REDUCTION
