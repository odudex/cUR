#ifndef UR_ATTRIBUTES_H
#define UR_ATTRIBUTES_H

/*
 * UR_WARN_UNUSED_RESULT - the compiler warns at any call site that discards
 * this function's return value.
 *
 * Applied to everything that reports failure through its return: allocators,
 * container inserts, parsers. Several defects found by review were a single
 * ignored bool - a queue insert whose failure silently dropped a recovered
 * fragment, an append whose failure left a buffer unterminated for strlen(),
 * a key add whose failure emitted a multisig short one cosigner. None of
 * those needed a reader to spot; the compiler can point at every one.
 *
 * NOTE: under GCC a `(void)` cast does NOT suppress this - unlike an unused
 * variable. To ignore a result deliberately, consume it:
 *
 *     if (best_effort_call()) {
 *       // nothing to do either way
 *     }
 *
 * and say in a comment why failing is acceptable there.
 */
#if defined(__GNUC__) || defined(__clang__)
#define UR_WARN_UNUSED_RESULT __attribute__((__warn_unused_result__))
#else
#define UR_WARN_UNUSED_RESULT
#endif

/*
 * UR_KEEP - prevent both the compiler and the linker (--gc-sections /
 * -dead_strip) from discarding an unreferenced object.
 *
 * On ELF targets, __attribute__((__used__)) stops only the compiler; GNU ld
 * and LLD with --gc-sections still drop unreferenced sections unless
 * SHF_GNU_RETAIN is set via __attribute__((__retain__)) (GCC 11+ / binutils
 * 2.36+, Clang 13+). Xtensa GCC reports __has_attribute(__retain__) as true
 * but ignores it with -Wattributes (no SHF_GNU_RETAIN), so exclude __xtensa__
 * here and anchor the symbol via `-u` in ESP-IDF CMakeLists.txt instead. On
 * Mach-O, __used__ emits .no_dead_strip and __retain__ is not supported.
 */
#if defined(__ELF__) && !defined(__xtensa__) && defined(__has_attribute)
#if __has_attribute(__retain__) && __has_attribute(__used__)
#define UR_KEEP __attribute__((__used__, __retain__))
#elif __has_attribute(__used__)
#define UR_KEEP __attribute__((__used__))
#else
#define UR_KEEP
#endif
#elif defined(__ELF__) && !defined(__xtensa__) && defined(__GNUC__) &&         \
    !defined(__clang__) && (__GNUC__ >= 11)
#define UR_KEEP __attribute__((__used__, __retain__))
#elif defined(__GNUC__) || defined(__clang__)
#define UR_KEEP __attribute__((__used__))
#else
#define UR_KEEP
#endif

#endif /* UR_ATTRIBUTES_H */
