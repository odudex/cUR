#define _POSIX_C_SOURCE 200809L
#include "test_harness.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_asserts = 0;
static int test_failures = 0;
static int verbose_cached = -1;

bool test_is_verbose(void) {
  if (verbose_cached < 0) {
    const char *v = getenv("VERBOSE");
    verbose_cached = (v && v[0] != '\0' && strcmp(v, "0") != 0) ? 1 : 0;
  }
  return verbose_cached != 0;
}

void test_section(const char *name) {
  if (test_is_verbose())
    printf("\n=== %s ===\n", name);
}

void test_record_assert(bool cond, int line, const char *msg) {
  test_asserts++;
  if (!cond) {
    fprintf(stderr, "  FAIL @%d: %s\n", line, msg);
    test_failures++;
  } else if (test_is_verbose()) {
    printf("  PASS %s\n", msg);
  }
}

int test_finish(const char *title) {
  if (test_failures == 0) {
    printf("PASS %s (%d/%d)\n", title, test_asserts, test_asserts);
    return 0;
  }
  fprintf(stderr, "FAIL %s (%d/%d failed)\n", title, test_failures,
          test_asserts);
  return 1;
}

static bool has_suffix(const char *name, const char *suffix) {
  size_t name_len = strlen(name);
  size_t suffix_len = strlen(suffix);
  return name_len >= suffix_len &&
         strcmp(name + name_len - suffix_len, suffix) == 0;
}

static int cmp_str_ptr(const void *a, const void *b) {
  return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int run_single(const char *title, const char *dir, const char *arg,
                      bool (*test_fn)(const char *)) {
  char filepath[1024];
  int n;
  if (arg[0] == '/' || strstr(arg, dir) == arg) {
    n = snprintf(filepath, sizeof(filepath), "%s", arg);
  } else {
    n = snprintf(filepath, sizeof(filepath), "%s/%s", dir, arg);
  }
  if (n < 0 || (size_t)n >= sizeof(filepath)) {
    fprintf(stderr, "FAIL %s: path too long: %s\n", title, arg);
    return 1;
  }
  bool ok = test_fn(filepath);
  if (ok) {
    printf("PASS %s (%s)\n", title, filepath);
    return 0;
  }
  fprintf(stderr, "FAIL %s (%s)\n", title, filepath);
  return 1;
}

int run_test_suite(int argc, char *argv[], const char *title, const char *dir,
                   const char *suffix, bool (*test_fn)(const char *)) {
  if (argc > 1)
    return run_single(title, dir, argv[1], test_fn);

  DIR *d = opendir(dir);
  if (!d) {
    fprintf(stderr, "FAIL %s: cannot open directory: %s\n", title, dir);
    return 1;
  }

  char **files = NULL;
  size_t count = 0;
  size_t capacity = 0;
  bool collect_ok = true;
  struct dirent *entry;

  while ((entry = readdir(d)) != NULL) {
    if (!has_suffix(entry->d_name, suffix))
      continue;
    char filepath[1024];
    int n = snprintf(filepath, sizeof(filepath), "%s/%s", dir, entry->d_name);
    if (n < 0 || (size_t)n >= sizeof(filepath)) {
      fprintf(stderr, "FAIL %s: path too long: %s/%s\n", title, dir,
              entry->d_name);
      collect_ok = false;
      break;
    }
    if (count == capacity) {
      size_t new_cap = capacity ? capacity * 2 : 16;
      char **grown = realloc(files, new_cap * sizeof(char *));
      if (!grown) {
        fprintf(stderr, "FAIL %s: out of memory listing %s\n", title, dir);
        collect_ok = false;
        break;
      }
      files = grown;
      capacity = new_cap;
    }
    files[count] = strdup(filepath);
    if (!files[count]) {
      fprintf(stderr, "FAIL %s: out of memory duplicating path\n", title);
      collect_ok = false;
      break;
    }
    count++;
  }
  closedir(d);

  if (!collect_ok) {
    for (size_t i = 0; i < count; i++)
      free(files[i]);
    free(files);
    return 1;
  }

  if (count == 0) {
    fprintf(stderr, "FAIL %s: no '*%s' files in %s\n", title, suffix, dir);
    free(files);
    return 1;
  }

  qsort(files, count, sizeof(char *), cmp_str_ptr);

  size_t passed = 0;
  for (size_t i = 0; i < count; i++) {
    if (test_is_verbose())
      printf("  [%s]\n", files[i]);
    if (test_fn(files[i]))
      passed++;
    else
      fprintf(stderr, "  FAIL: %s\n", files[i]);
    free(files[i]);
  }
  free(files);

  if (passed == count) {
    printf("PASS %s (%zu/%zu)\n", title, passed, count);
    return 0;
  }
  fprintf(stderr, "FAIL %s (%zu/%zu passed)\n", title, passed, count);
  return 1;
}
