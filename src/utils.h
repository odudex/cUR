#ifndef UR_UTILS_H
#define UR_UTILS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "ur_attributes.h"

// String manipulation utilities

/**
 * Check if string has prefix
 * @param str String to check
 * @param prefix Prefix to look for
 * @return true if str has prefix, false otherwise
 */
UR_WARN_UNUSED_RESULT bool str_has_prefix(const char *str, const char *prefix);

/**
 * Convert string to lowercase (in-place)
 * @param str String to convert
 */
void str_to_lower(char *str);

/**
 * Split string by delimiter
 * @param str String to split
 * @param delimiter Delimiter character
 * @param parts Output array of string parts
 * @param max_parts Maximum number of parts
 * @return Number of parts found
 */
size_t str_split(const char *str, char delimiter, char **parts,
                 size_t max_parts);

/**
 * Check if string is a valid UR type
 * @param type Type string to validate
 * @return true if valid UR type, false otherwise
 */
UR_WARN_UNUSED_RESULT bool is_ur_type(const char *type);

/**
 * Parse UR string into components
 * @param ur_str UR string to parse
 * @param type Output type string (allocated)
 * @param components Output components array (allocated)
 * @param component_count Output component count
 * @return true on success, false on error
 */
UR_WARN_UNUSED_RESULT bool parse_ur_string(const char *ur_str, char **type,
                                           char ***components,
                                           size_t *component_count);

/**
 * Parse a UR string in place, without allocating. `lowered` must already be
 * lowercased and is modified: separators are overwritten with NUL, and the
 * returned pointers point into it.
 * @param lowered Mutable, lowercased UR string
 * @param type Output: the UR type
 * @param components Output: up to max_components path components
 * @param max_components Capacity of components
 * @param component_count Output: number of path components after the type
 * @return true on success, false on error
 */
UR_WARN_UNUSED_RESULT bool parse_ur_string_inplace(char *lowered, char **type,
                                                   char **components,
                                                   size_t max_components,
                                                   size_t *component_count);

/**
 * Parse sequence component (e.g., "1-5" -> seq_num=1, seq_len=5)
 * @param seq_str Sequence string
 * @param seq_num Output sequence number
 * @param seq_len Output sequence length
 * @return true on success, false on error
 */
UR_WARN_UNUSED_RESULT bool parse_sequence_component(const char *seq_str,
                                                    uint32_t *seq_num,
                                                    size_t *seq_len);

/**
 * Free string array
 * @param strings Array of strings
 * @param count Number of strings
 */
void free_string_array(char **strings, size_t count);

// Memory utilities

/**
 * Safe malloc with zero initialization
 * @param size Size to allocate
 * @return Allocated memory or NULL on error
 */
UR_WARN_UNUSED_RESULT void *safe_malloc(size_t size);

/**
 * Safe malloc without zero initialization (for data buffers that will be
 * immediately overwritten)
 * @param size Size to allocate
 * @return Allocated memory or NULL on error
 */
UR_WARN_UNUSED_RESULT void *safe_malloc_uninit(size_t size);

/**
 * Wrapped realloc — a hook point for platform allocators, not a safer
 * realloc. Semantics match standard realloc(3):
 *   - On success: returns a new pointer; the old block has been freed.
 *   - On failure: returns NULL; the OLD pointer is still valid and must
 *     be freed by the caller if no longer needed.
 *
 * Callers that reassign a struct field from the old pointer (e.g.
 * `obj->arr = safe_realloc(obj->arr, ...)`) MUST NULL-check the return
 * before assigning, or the struct field will dangle on failure. When
 * reallocating multiple fields in a row, commit each successful result
 * to the struct before attempting the next — otherwise a later failure
 * leaves the struct pointing at a block the earlier successful realloc
 * has already freed.
 *
 * @param ptr Pointer to reallocate (may be NULL — equivalent to malloc)
 * @param size New size (must be > 0; passing 0 is implementation-defined)
 * @return New pointer on success, NULL on failure (old pointer unchanged)
 */
UR_WARN_UNUSED_RESULT void *safe_realloc(void *ptr, size_t size);

/**
 * Safe string duplication
 * @param str String to duplicate
 * @return Duplicated string or NULL on error
 */
UR_WARN_UNUSED_RESULT char *safe_strdup(const char *str);

/**
 * Wipe sensitive memory so the compiler cannot elide the store.
 * @param ptr Buffer to zero (no-op if NULL or len == 0)
 * @param len Number of bytes to zero
 */
void ur_memzero(void *ptr, size_t len);

/**
 * Free a pointer and null it out. Expands the argument once; pass a
 * pointer lvalue, not an expression with side effects. free(NULL) is a
 * no-op per the C standard, so a NULL guard is not needed.
 */
#define safe_free(p)                                                           \
  do {                                                                         \
    free(p);                                                                   \
    (p) = NULL;                                                                \
  } while (0)

#endif // UR_UTILS_H
