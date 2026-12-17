#ifndef FOUNTAIN_UTILS_H
#define FOUNTAIN_UTILS_H

#include "fountain_types.h"

// Uncomment (or define via -D) to enable mixed-against-mixed cross-reduction.
// #define ENABLE_CROSS_REDUCTION
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ur_attributes.h"

// Xoshiro256** PRNG for deterministic fountain fragment selection.
typedef struct {
  uint64_t state[4];
} prng_state_t;

// Alias-method discrete sampler for fountain degree selection.
typedef struct {
  double *probs;
  int *aliases;
  size_t count;
} random_sampler_t;

// Seed PRNG from SHA-256(seed). Returns false on invalid args or hash failure.
UR_WARN_UNUSED_RESULT bool
prng_init_from_bytes(prng_state_t *prng, const uint8_t *seed, size_t seed_len);

// Random integer in [min, max] and double in [0.0, 1.0). Rounding can
// overshoot: the double can be exactly 1.0 and the integer max + 1 (0 if max is
// UINT32_MAX), so bounds-check the result.
uint32_t prng_next_int(prng_state_t *prng, uint32_t min, uint32_t max);
double prng_next_double(prng_state_t *prng);

UR_WARN_UNUSED_RESULT bool random_sampler_init(random_sampler_t *sampler,
                                               double *probs, size_t count);
void random_sampler_free(random_sampler_t *sampler);
int random_sampler_next(random_sampler_t *sampler, prng_state_t *rng);

// Choose fragment indexes for a fountain part (seq_len <=
// FOUNTAIN_MAX_SEQ_LEN).
UR_WARN_UNUSED_RESULT bool choose_fragments(uint32_t seq_num, size_t seq_len,
                                            uint32_t checksum,
                                            part_indexes_t *result);

// Same as choose_fragments(), reusing a pre-initialized degree sampler (or
// NULL to build one on the fly).
UR_WARN_UNUSED_RESULT bool
choose_fragments_cached(uint32_t seq_num, size_t seq_len, uint32_t checksum,
                        part_indexes_t *result,
                        random_sampler_t *cached_sampler);

// Same as choose_fragments_cached(), using caller-owned `scratch` (at least
// `seq_len` entries) to avoid per-call allocation.
UR_WARN_UNUSED_RESULT bool choose_fragments_with_scratch(
    uint32_t seq_num, size_t seq_len, uint32_t checksum, part_indexes_t *result,
    random_sampler_t *cached_sampler, part_index_t *scratch);

// Set operations on sorted part_indexes_t sets.
UR_WARN_UNUSED_RESULT bool
part_indexes_is_strict_subset(const part_indexes_t *a, const part_indexes_t *b);
UR_WARN_UNUSED_RESULT bool part_indexes_difference(const part_indexes_t *a,
                                                   const part_indexes_t *b,
                                                   part_indexes_t *result);
UR_WARN_UNUSED_RESULT bool part_indexes_equal(const part_indexes_t *a,
                                              const part_indexes_t *b);
UR_WARN_UNUSED_RESULT bool part_indexes_copy(const part_indexes_t *src,
                                             part_indexes_t *dst);

#ifdef ENABLE_CROSS_REDUCTION
UR_WARN_UNUSED_RESULT bool
part_indexes_have_intersection(const part_indexes_t *a,
                               const part_indexes_t *b);
UR_WARN_UNUSED_RESULT bool part_indexes_symmetric_difference(
    const part_indexes_t *a, const part_indexes_t *b, part_indexes_t *result);
#endif // ENABLE_CROSS_REDUCTION

// Concatenate fragments into caller-allocated `result`, truncating to
// `message_len` bytes.
UR_WARN_UNUSED_RESULT bool join_fragments(uint8_t **fragments,
                                          size_t *fragment_lens,
                                          size_t fragment_count,
                                          size_t message_len, uint8_t *result);

#endif // FOUNTAIN_UTILS_H
