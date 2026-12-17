# Root Makefile for UR C implementation testing

CC = gcc
CFLAGS = -Wall -Wextra -Werror=unused-result -std=c99 -g
# Library objects only: catches accidental float→double promotion in the
# float-typed progress code (test files stay exempt — printf varargs
# promote floats by design).
LIB_WARNFLAGS = -Wdouble-promotion
LDFLAGS =
INCLUDES = -Isrc
SRCDIR = src
OBJDIR = src/obj
UR_CRC32_SLICE_BY_8 ?= 0
UR_EMBED_LICENSE ?= 1

# DEBUG=1 switches to -O0 with AddressSanitizer + UndefinedBehaviorSanitizer.
# Requires a full rebuild when toggling (sanitized and non-sanitized objects
# cannot link together): `make clean && make DEBUG=1 test`.
ifeq ($(DEBUG),1)
  CFLAGS  += -O0 -fno-omit-frame-pointer -fsanitize=address,undefined
  LDFLAGS += -fsanitize=address,undefined
else
  CFLAGS  += -O2
endif

# Defaults to the small CRC table; set UR_CRC32_SLICE_BY_8=1 for slice-by-8.
ifeq ($(UR_CRC32_SLICE_BY_8),1)
  CFLAGS += -DUR_CRC32_SLICE_BY_8
endif

# Embeds LICENSE in .rodata by default; set UR_EMBED_LICENSE=0 to omit.
ifeq ($(UR_EMBED_LICENSE),0)
  CFLAGS += -DUR_NO_EMBED_LICENSE
endif

# Source files (exclude test files)
SOURCES = utils.c bytewords.c fountain_decoder.c fountain_encoder.c fountain_utils.c crc32.c ur_decoder.c ur_encoder.c ur.c sha256/sha256.c \
          types/byte_buffer.c types/cbor_data.c types/cbor_encoder.c types/cbor_decoder.c types/registry.c types/bytes_type.c types/psbt.c types/bip39.c \
          types/keypath.c types/hd_key.c types/multi_key.c types/output.c

# Object files, and the header dependencies the compiler writes for them
OBJECTS = $(SOURCES:%.c=$(OBJDIR)/%.o)
DEPS = $(OBJECTS:.o=.d)

# Target library
TARGET = $(SRCDIR)/libur.a

# Test utilities + harness — linked into every test binary.
TEST_UTILS_OBJECT = tests/test_utils.o
TEST_HARNESS_OBJECT = tests/test_harness.o
TEST_SUPPORT_OBJECTS = $(TEST_UTILS_OBJECT) $(TEST_HARNESS_OBJECT)

# Test program stems — each matches a tests/test_ur_<stem>.c source.
# The user-facing target name is `test-<stem-with-dashes>` (e.g. test-bytes-decoder).
TEST_STEMS = bytes_decoder bytes_encoder output_decoder \
             PSBT_decoder PSBT_encoder bip39_decoder \
             account_descriptor_decoder output_descriptor_roundtrip \
             envelope_api gaussian envelope cbor descriptors fountain crc32 fuzz

# test_ur_alloc wraps the allocator at link time, which needs GNU ld.
ifeq ($(shell uname -s),Linux)
  TEST_STEMS += alloc
endif

TEST_BINS = $(TEST_STEMS:%=tests/test_ur_%)
TEST_TARGETS = $(foreach s,$(TEST_STEMS),test-$(subst _,-,$(s)))

CROSS_REDUCTION_BUILDDIR = build/cross-reduction
CROSS_REDUCTION_OBJDIR = $(CROSS_REDUCTION_BUILDDIR)/obj
CROSS_REDUCTION_OBJECTS = $(SOURCES:%.c=$(CROSS_REDUCTION_OBJDIR)/%.o)
CROSS_REDUCTION_DEPS = $(CROSS_REDUCTION_OBJECTS:.o=.d)
CROSS_REDUCTION_LIBRARY = $(CROSS_REDUCTION_BUILDDIR)/libur.a
CROSS_REDUCTION_TEST = $(CROSS_REDUCTION_BUILDDIR)/test_ur_gaussian

.PHONY: all clean test check check-warn-unused-result \
        check-cross-reduction check-header-deps check-embedded-license \
        coverage $(TEST_TARGETS)

all: $(TARGET)

# Run all tests. `check` is a GNU-convention alias.
test: check-warn-unused-result check-cross-reduction check-header-deps \
      check-embedded-license $(TEST_TARGETS)
	@echo "All tests passed."

check: test

# These calls must fail to compile. They exercise forwarding wrappers and
# allocator declarations separately so one annotation cannot mask the other.
#
# Each probe is compiled twice, because "the compile failed" on its own proves
# nothing: a broken include path, a renamed header or a mistyped -D name (which
# trips the probe's own #error) would make the guard report success while
# testing nothing. So the probe must first build cleanly with the -Werror flag
# dropped, and then fail with a diagnostic that names warn_unused_result.
WUR_PROBE_SRC = tests/warn_unused_result_probe.c
WUR_PROBE_DEFS = UR_WUR_PROBE_APPEND_BYTE UR_WUR_PROBE_CBOR_ALLOCATOR
WUR_PROBE_CFLAGS = $(filter-out -Werror=unused-result,$(CFLAGS)) -Wno-unused-result

check-warn-unused-result:
	@for probe in $(WUR_PROBE_DEFS); do \
		if ! $(CC) $(WUR_PROBE_CFLAGS) -O0 $(INCLUDES) -D$$probe \
			-c $(WUR_PROBE_SRC) -o /dev/null; then \
			echo "$@: $$probe does not compile at all - the guard is testing nothing"; \
			exit 1; \
		fi; \
		out=`$(CC) $(CFLAGS) -O0 $(INCLUDES) -D$$probe \
			-c $(WUR_PROBE_SRC) -o /dev/null 2>&1`; \
		if [ $$? -eq 0 ]; then \
			echo "$@: $$probe compiled - the warn_unused_result annotation is missing"; \
			exit 1; \
		fi; \
		case "$$out" in \
			*warn_unused_result*) ;; \
			*) echo "$@: $$probe failed for an unrelated reason:"; \
			   echo "$$out"; exit 1;; \
		esac; \
	done
	@echo "warn_unused_result annotations enforced."

# A header edit must rebuild every object that includes it. Dry-run make
# with cbor_decoder.h taken as new: hd_key.o and output.o include it and must
# be rebuilt, crc32.o does not and must not, and libur.a must be relinked.
# Once built, a second make must have nothing to do.
check-header-deps: $(TARGET)
	@out=`$(MAKE) -f $(firstword $(MAKEFILE_LIST)) --no-print-directory -n -W $(SRCDIR)/types/cbor_decoder.h $(TARGET)`; \
	for obj in types/hd_key.o types/output.o; do \
		case "$$out" in *"-o $(OBJDIR)/$$obj"*) ;; \
			*) echo "$@: editing cbor_decoder.h does not rebuild $$obj"; exit 1;; \
		esac; \
	done; \
	case "$$out" in *"-o $(OBJDIR)/crc32.o"*) \
		echo "$@: editing cbor_decoder.h rebuilds crc32.o"; exit 1;; \
	esac; \
	case "$$out" in *"ar rcs $(TARGET)"*) ;; \
		*) echo "$@: editing cbor_decoder.h does not relink $(TARGET)"; exit 1;; \
	esac
	@$(MAKE) -f $(firstword $(MAKEFILE_LIST)) --no-print-directory -q $(TARGET) || \
		{ echo "$@: $(TARGET) is out of date right after a build"; exit 1; }
	@echo "Header dependencies tracked."

# Verify that the embedded LICENSE text survives static-archive linking with
# -fdata-sections + linker section GC (matching ESP-IDF), stays in sync with
# LICENSE, and is omitted when UR_NO_EMBED_LICENSE is defined.
ifeq ($(shell uname -s),Darwin)
  GC_LDFLAGS = -Wl,-dead_strip
else
  GC_LDFLAGS = -Wl,--gc-sections
endif
EMBED_LICENSE_CFLAGS = $(filter-out -DUR_NO_EMBED_LICENSE,$(CFLAGS)) \
                       -ffunction-sections -fdata-sections

check-embedded-license: LICENSE $(SRCDIR)/utils.c $(SRCDIR)/ur_attributes.h
	@set -e; \
	tmp=`mktemp -d`; trap 'rm -rf "$$tmp"' EXIT; \
	printf '#include "utils.h"\nint main(void) { return is_ur_type("bytes") ? 0 : 1; }\n' > "$$tmp/main.c"; \
	$(CC) $(EMBED_LICENSE_CFLAGS) $(LIB_WARNFLAGS) $(INCLUDES) -c $(SRCDIR)/utils.c -o "$$tmp/utils.o"; \
	ar rcs "$$tmp/libu.a" "$$tmp/utils.o"; \
	$(CC) $(EMBED_LICENSE_CFLAGS) $(INCLUDES) "$$tmp/main.c" "$$tmp/libu.a" $(LDFLAGS) $(GC_LDFLAGS) -o "$$tmp/with_lic"; \
	$(CC) $(EMBED_LICENSE_CFLAGS) $(LIB_WARNFLAGS) -DUR_NO_EMBED_LICENSE $(INCLUDES) -c $(SRCDIR)/utils.c -o "$$tmp/utils_no.o"; \
	ar rcs "$$tmp/libu_no.a" "$$tmp/utils_no.o"; \
	$(CC) $(EMBED_LICENSE_CFLAGS) $(INCLUDES) "$$tmp/main.c" "$$tmp/libu_no.a" $(LDFLAGS) $(GC_LDFLAGS) -o "$$tmp/without_lic"; \
	python3 -c 'import sys; lic = open("LICENSE", "rb").read().replace(b"\xc2\xa9", b"(c)"); \
		a = open(sys.argv[1], "rb").read(); b = open(sys.argv[2], "rb").read(); \
		assert lic in a, "embedded LICENSE missing or out of sync under --gc-sections"; \
		assert b"cUR Contributors" not in b, "UR_NO_EMBED_LICENSE failed to omit notice"' \
		"$$tmp/with_lic" "$$tmp/without_lic"
	@echo "Embedded license notice verified."

# Build the decoder a second time with the opt-in mixed-against-mixed path.
# Keeping it in a separate object tree avoids stale flag-dependent objects and
# lets the ordinary `make test` exercise both decoder configurations.
check-cross-reduction: $(CROSS_REDUCTION_TEST)
	./$(CROSS_REDUCTION_TEST)

# Rebuilds the library with gcov instrumentation, runs every test, and
# produces coverage_html/. Requires gcov (from gcc) and lcov.
coverage:
	./scripts/coverage.sh

$(TARGET): $(OBJECTS)
	ar rcs $@ $^

$(CROSS_REDUCTION_LIBRARY): $(CROSS_REDUCTION_OBJECTS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^

# Objects also depend on this Makefile, so a flag change rebuilds them and an
# object built before the dependency files existed is rebuilt once.
$(OBJDIR)/%.o: $(SRCDIR)/%.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LIB_WARNFLAGS) -MMD -MP $(INCLUDES) -c $< -o $@

$(CROSS_REDUCTION_OBJDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DENABLE_CROSS_REDUCTION -MMD -MP \
		$(LIB_WARNFLAGS) $(INCLUDES) \
		-c $< -o $@

$(CROSS_REDUCTION_TEST): tests/test_ur_gaussian.c $(TEST_SUPPORT_OBJECTS) \
                         $(CROSS_REDUCTION_LIBRARY)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DENABLE_CROSS_REDUCTION $(INCLUDES) $< \
		$(TEST_SUPPORT_OBJECTS) $(CROSS_REDUCTION_LIBRARY) $(LDFLAGS) -o $@

$(TEST_UTILS_OBJECT): tests/test_utils.c tests/test_utils.h
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

$(TEST_HARNESS_OBJECT): tests/test_harness.c tests/test_harness.h
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

CRC32_DIFF_OBJS = build/test/crc32_nibble.o build/test/crc32_slice8.o

build/test/crc32_nibble.o: $(SRCDIR)/crc32.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -UUR_CRC32_SLICE_BY_8 -Dcrc32_calculate=crc32_calculate_nibble $(LIB_WARNFLAGS) $(INCLUDES) -c $< -o $@

build/test/crc32_slice8.o: $(SRCDIR)/crc32.c $(SRCDIR)/crc32_slice_table.h Makefile
	@mkdir -p $(dir $@)
	printf '#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__\n#include "crc32.c"\n#else\ntypedef int cur_crc32_slice8_unused;\n#endif\n' | \
		$(CC) $(CFLAGS) -DUR_CRC32_SLICE_BY_8 -Dcrc32_calculate=crc32_calculate_slice8 $(LIB_WARNFLAGS) $(INCLUDES) -x c -c - -o $@

tests/test_ur_crc32: tests/test_ur_crc32.c $(CRC32_DIFF_OBJS) $(TEST_SUPPORT_OBJECTS) $(TARGET)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(CRC32_DIFF_OBJS) $(TEST_SUPPORT_OBJECTS) -L$(SRCDIR) -lur $(LDFLAGS) -o $@

# Pattern rule: build each test binary.
tests/test_ur_%: tests/test_ur_%.c $(TEST_SUPPORT_OBJECTS) $(TARGET)
	$(CC) $(CFLAGS) $(INCLUDES) $< $(TEST_SUPPORT_OBJECTS) -L$(SRCDIR) -lur $(LDFLAGS) -o $@

tests/test_ur_alloc: LDFLAGS += -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free

# Generate a `test-<name>` phony target per stem that runs the corresponding binary.
define TEST_RUN_RULE
test-$(subst _,-,$(1)): tests/test_ur_$(1)
	./tests/test_ur_$(1)
endef
$(foreach s,$(TEST_STEMS),$(eval $(call TEST_RUN_RULE,$(s))))

clean:
	rm -rf $(OBJDIR) $(TARGET) $(TEST_SUPPORT_OBJECTS) $(TEST_BINS) \
		$(CROSS_REDUCTION_BUILDDIR)

-include $(DEPS)
-include $(CROSS_REDUCTION_DEPS)
