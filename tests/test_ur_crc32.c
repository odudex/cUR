/*
 * test_ur_crc32.c
 *
 * Verifies crc32_calculate() against standard vectors and differentially
 * checks the nibble-table implementation against UR_CRC32_SLICE_BY_8 across
 * lengths 0..128, alignments 0..15, and a larger buffer.
 */

#include "crc32.h"
#include "test_harness.h"
#include <stdint.h>
#include <string.h>

extern uint32_t crc32_calculate_nibble(const uint8_t *data, size_t length);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define TEST_HAVE_SLICE8 1
extern uint32_t crc32_calculate_slice8(const uint8_t *data, size_t length);
#else
#define TEST_HAVE_SLICE8 0
#endif

static void test_standard_vectors(void) {
  test_section("standard_vectors");
  static const uint8_t check[] = "123456789";
  const uint32_t expected = 0xCBF43926u;

  ASSERT(crc32_calculate(NULL, 0) == 0, "crc32(NULL, 0) == 0");
  ASSERT(crc32_calculate(NULL, 16) == 0, "crc32(NULL, 16) == 0");
  ASSERT(crc32_calculate(check, 0) == 0, "crc32(ptr, 0) == 0");
  ASSERT(crc32_calculate(check, 9) == expected,
         "crc32(\"123456789\") == 0xCBF43926");

  ASSERT(crc32_calculate_nibble(NULL, 8) == 0, "nibble(NULL, 8) == 0");
  ASSERT(crc32_calculate_nibble(check, 0) == 0, "nibble(ptr, 0) == 0");
  ASSERT(crc32_calculate_nibble(check, 9) == expected,
         "nibble(\"123456789\") == 0xCBF43926");

#if TEST_HAVE_SLICE8
  ASSERT(crc32_calculate_slice8(NULL, 8) == 0, "slice8(NULL, 8) == 0");
  ASSERT(crc32_calculate_slice8(check, 0) == 0, "slice8(ptr, 0) == 0");
  ASSERT(crc32_calculate_slice8(check, 9) == expected,
         "slice8(\"123456789\") == 0xCBF43926");
#endif
}

static void test_differential(void) {
  test_section("differential");
  uint8_t buf[128 + 16];
  uint32_t x = 0x9E3779B9u;
  for (size_t i = 0; i < sizeof(buf); i++) {
    x = x * 1664525u + 1013904223u;
    buf[i] = (uint8_t)(x >> 24);
  }

  bool all_match = true;
  for (size_t align = 0; align < 16 && all_match; align++) {
    for (size_t len = 0; len <= 128; len++) {
      uint32_t nib = crc32_calculate_nibble(buf + align, len);
      uint32_t lib = crc32_calculate(buf + align, len);
      if (nib != lib) {
        all_match = false;
        break;
      }
#if TEST_HAVE_SLICE8
      if (crc32_calculate_slice8(buf + align, len) != nib) {
        all_match = false;
        break;
      }
#endif
    }
  }
  ASSERT(all_match, "nibble, slice-by-8, and active crc32 agree across "
                    "lengths 0..128 and alignments 0..15");

  static uint8_t big[4099];
  for (size_t i = 0; i < sizeof(big); i++)
    big[i] = (uint8_t)(i * 73 + 19);
  uint32_t nib_big = crc32_calculate_nibble(big, sizeof(big));
  ASSERT(crc32_calculate(big, sizeof(big)) == nib_big,
         "active crc32 matches nibble on 4099-byte buffer");
#if TEST_HAVE_SLICE8
  ASSERT(crc32_calculate_slice8(big, sizeof(big)) == nib_big,
         "slice-by-8 matches nibble on 4099-byte buffer");
#endif
}

int main(void) {
  test_standard_vectors();
  test_differential();
  return test_finish("UR CRC32");
}
