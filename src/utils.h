#ifndef UR_UTILS_H
#define UR_UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "ur_attributes.h"

// String manipulation utilities

UR_WARN_UNUSED_RESULT bool str_has_prefix(const char *str, const char *prefix);
void str_to_lower(char *str);

// Valid UR type: [a-z0-9-]+ with no leading or trailing '-'.
UR_WARN_UNUSED_RESULT bool is_ur_type(const char *type);

// Parse a lowercased UR string in place (overwrites separators with NUL;
// returned pointers alias `lowered`).
UR_WARN_UNUSED_RESULT bool parse_ur_string_inplace(char *lowered, char **type,
                                                   char **components,
                                                   size_t max_components,
                                                   size_t *component_count);

// Parse a "seq_num-seq_len" component (both >= 1, <= UINT32_MAX).
UR_WARN_UNUSED_RESULT bool parse_sequence_component(const char *seq_str,
                                                    uint32_t *seq_num,
                                                    size_t *seq_len);

// Memory utilities

// Zero-initialized allocation (returns NULL on size == 0 or OOM).
UR_WARN_UNUSED_RESULT void *safe_malloc(size_t size);

// Uninitialized allocation for buffers immediately overwritten.
UR_WARN_UNUSED_RESULT void *safe_malloc_uninit(size_t size);

/**
 * Platform-allocator realloc wrapper with standard realloc(3) semantics:
 *   - Success: returns new pointer; old block is freed.
 *   - Failure: returns NULL; old pointer remains valid and must still be freed.
 *
 * `size` must be > 0: with 0, realloc() may free `ptr` and return NULL, which
 * looks like a failure and leads the caller to free it twice.
 *
 * Always NULL-check before overwriting a struct field, and commit each
 * successful realloc before attempting the next.
 *
 * Never use on buffers holding payload bytes or key material (realloc releases
 * old memory unwiped): allocate a new block, copy, and wipe-and-free the old
 * one instead.
 */
UR_WARN_UNUSED_RESULT void *safe_realloc(void *ptr, size_t size);

UR_WARN_UNUSED_RESULT char *safe_strdup(const char *str);

// Wipe sensitive memory with a store the compiler cannot elide (no-op if NULL
// or len == 0).
void ur_memzero(void *ptr, size_t len);

// Wipe `len` bytes with ur_memzero(), then free (no-op if NULL).
void ur_wipe_and_free(void *ptr, size_t len);

// Wipe a NUL-terminated string over its length, then free (no-op if NULL).
void ur_wipe_and_free_str(char *str);

// Free a pointer and set it to NULL. Expands `p` twice; pass a plain pointer
// lvalue without side effects.
#define safe_free(p)                                                           \
  do {                                                                         \
    free(p);                                                                   \
    (p) = NULL;                                                                \
  } while (0)

#endif // UR_UTILS_H
