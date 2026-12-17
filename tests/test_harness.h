#ifndef TEST_HARNESS_H
#define TEST_HARNESS_H

#include <stdbool.h>

/* Whether verbose output is enabled (VERBOSE env var set and not "0"). */
bool test_is_verbose(void);

/* Print a section header when VERBOSE is enabled. */
void test_section(const char *name);

/* Record an assertion result; prints FAIL to stderr on failure, and PASS to
 * stdout when VERBOSE is enabled. */
void test_record_assert(bool cond, int line, const char *msg);

/* Print suite summary and return 0 if all assertions passed, 1 otherwise. */
int test_finish(const char *title);

#define ASSERT(cond, msg) test_record_assert((cond), __LINE__, (msg))

/*
 * Run `test_fn` across every file in `dir` whose name ends with `suffix`
 * (sorted lexicographically), or against a single file when passed as argv[1].
 * Returns 0 on full pass, 1 otherwise.
 */
int run_test_suite(int argc, char *argv[], const char *title, const char *dir,
                   const char *suffix, bool (*test_fn)(const char *filepath));

#endif // TEST_HARNESS_H
