# Root Makefile for UR C implementation and tests.

CC = gcc
CFLAGS = -Wall -Wextra -Werror=unused-result -std=c99 -g
# Library objects only: catches accidental float->double promotion in the
# float-typed progress code (test files stay exempt - printf varargs
# promote floats by design).
LIB_WARNFLAGS = -Wdouble-promotion
LDFLAGS =
INCLUDES = -Isrc

SRCDIR = src
BUILDDIR ?= build
OBJDIR ?= $(SRCDIR)/obj
TARGET ?= $(SRCDIR)/libur.a
TEST_BINDIR ?= tests
UR_CRC32_SLICE_BY_8 ?= 0
UR_EMBED_LICENSE ?= 1

UNAME_S := $(shell uname -s)

# DEBUG=1 enables -O1 with AddressSanitizer + UndefinedBehaviorSanitizer.
# COVERAGE=1 enables -O0 with gcov instrumentation (used by scripts/coverage.sh
# with separate BUILDDIR/OBJDIR/TARGET/TEST_BINDIR).
# Run `make clean` when toggling DEBUG.
ifeq ($(DEBUG),1)
  CFLAGS  += -O1 -fno-omit-frame-pointer -fsanitize=address,undefined
  LDFLAGS += -fsanitize=address,undefined
else ifeq ($(COVERAGE),1)
  CFLAGS  += -O0 --coverage
  LDFLAGS += --coverage
else
  CFLAGS  += -O2
endif

ifeq ($(UR_CRC32_SLICE_BY_8),1)
  CFLAGS += -DUR_CRC32_SLICE_BY_8
endif

ifeq ($(UR_EMBED_LICENSE),0)
  CFLAGS += -DUR_NO_EMBED_LICENSE
endif

SOURCES = utils.c bytewords.c fountain_decoder.c fountain_encoder.c fountain_utils.c \
          crc32.c ur_decoder.c ur_encoder.c ur.c sha256/sha256.c \
          types/byte_buffer.c types/cbor_data.c types/cbor_encoder.c types/cbor_decoder.c \
          types/registry.c types/bytes_type.c types/psbt.c types/bip39.c \
          types/keypath.c types/hd_key.c types/multi_key.c types/output.c

OBJECTS = $(SOURCES:%.c=$(OBJDIR)/%.o)
DEPS = $(OBJECTS:.o=.d)

# Test support library archived so binaries only link objects they reference.
TEST_OBJDIR = $(BUILDDIR)/test
TEST_LIB = $(BUILDDIR)/libtest.a
TEST_SUPPORT_OBJECTS = $(TEST_OBJDIR)/test_utils.o $(TEST_OBJDIR)/test_harness.o

# Test program stems - each matches tests/test_ur_<stem>.c.
# User-facing target: `test-<stem-with-dashes>` (e.g. test-bytes-decoder).
TEST_STEMS = bytes_decoder bytes_encoder output_decoder \
             PSBT_decoder PSBT_encoder bip39_decoder \
             account_descriptor_decoder output_descriptor_roundtrip \
             envelope_api gaussian envelope cbor descriptors fountain crc32 fuzz

# test_ur_alloc wraps the allocator at link time (requires GNU ld).
ifeq ($(UNAME_S),Linux)
  TEST_STEMS += alloc
endif

TEST_BINS = $(TEST_STEMS:%=$(TEST_BINDIR)/test_ur_%)
TEST_TARGETS = $(foreach s,$(TEST_STEMS),test-$(subst _,-,$(s)))
TEST_DEPS = $(TEST_SUPPORT_OBJECTS:.o=.d) $(TEST_STEMS:%=$(TEST_OBJDIR)/test_ur_%.d)

ALLOC_WRAP_LDFLAGS = -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,--wrap=free

# ENABLE_CROSS_REDUCTION only affects fountain_decoder.c and fountain_utils.c;
# compile just those two into a separate object directory and reuse the rest.
CR_BUILDDIR = $(BUILDDIR)/cross-reduction
CR_SOURCES = fountain_decoder.c fountain_utils.c
CR_OBJECTS = $(CR_SOURCES:%.c=$(CR_BUILDDIR)/obj/%.o)
CR_BASE_OBJECTS = $(filter-out $(CR_SOURCES:%.c=$(OBJDIR)/%.o),$(OBJECTS))
CR_LIB = $(CR_BUILDDIR)/libur.a
CR_STEMS = gaussian fountain
ifeq ($(UNAME_S),Linux)
  CR_STEMS += alloc
endif
CR_BINS = $(CR_STEMS:%=$(CR_BUILDDIR)/test_ur_%)
CR_DEPS = $(CR_OBJECTS:.o=.d)

# Custom compile-time limit override check (affects only 3 translation units).
LIMITS_BUILDDIR = $(BUILDDIR)/custom-limits
LIMITS_CFLAGS = -DUR_MAX_SEQ_LEN=128 -DUR_MAX_MESSAGE_LEN=4096 -DUR_MAX_MIXED_PARTS=16
LIMITS_SOURCES = ur_decoder.c ur_encoder.c fountain_decoder.c
LIMITS_OBJECTS = $(LIMITS_SOURCES:%.c=$(LIMITS_BUILDDIR)/obj/%.o)
LIMITS_BASE_OBJECTS = $(filter-out $(LIMITS_SOURCES:%.c=$(OBJDIR)/%.o),$(OBJECTS))
LIMITS_BIN = $(LIMITS_BUILDDIR)/test_ur_envelope
LIMITS_DEPS = $(LIMITS_OBJECTS:.o=.d)

CHECKS_DIR = $(BUILDDIR)/checks
WUR_STAMP = $(CHECKS_DIR)/warn-unused-result.stamp
LICENSE_STAMP = $(CHECKS_DIR)/embedded-license.stamp

CRC32_DIFF_OBJS = $(TEST_OBJDIR)/crc32_nibble.o $(TEST_OBJDIR)/crc32_slice8.o

.PHONY: all clean test check test-python \
        check-warn-unused-result check-cross-reduction check-header-deps \
        check-embedded-license check-custom-limits \
        coverage $(TEST_TARGETS)

all: $(TARGET)

# Build every test and check in parallel under `make -j`, then run all binaries
# sequentially so output never interleaves and every suite executes before
# reporting failure.
test: $(WUR_STAMP) $(LICENSE_STAMP) check-header-deps $(TEST_BINS) $(CR_BINS)
	@failed=0; total=0; \
	for bin in $(TEST_BINS); do \
		total=$$((total + 1)); \
		if ! "$$bin"; then failed=$$((failed + 1)); fi; \
	done; \
	for bin in $(CR_BINS); do \
		total=$$((total + 1)); \
		if ! "$$bin"; then failed=$$((failed + 1)); fi; \
	done; \
	if [ $$failed -ne 0 ]; then \
		echo "FAILED: $$failed/$$total suite(s) failed."; \
		exit 1; \
	fi; \
	echo "All $$total suite(s) passed."

check: test

# Probe that UR_WARN_UNUSED_RESULT annotations are enforced: each probe must
# compile cleanly with -Wno-unused-result and fail naming warn_unused_result
# under the normal flags. Both drop --coverage, which would leave a .gcno in
# the working directory.
WUR_PROBE_SRC = tests/warn_unused_result_probe.c
WUR_PROBE_DEFS = UR_WUR_PROBE_APPEND_BYTE UR_WUR_PROBE_CBOR_ALLOCATOR
WUR_PROBE_CFLAGS = $(filter-out --coverage,$(CFLAGS))

$(WUR_STAMP): $(WUR_PROBE_SRC) $(SRCDIR)/types/byte_buffer.h \
              $(SRCDIR)/types/cbor_data.h $(SRCDIR)/ur_attributes.h Makefile
	@mkdir -p $(dir $@)
	@for probe in $(WUR_PROBE_DEFS); do \
		if ! $(CC) $(filter-out -Werror=unused-result,$(WUR_PROBE_CFLAGS)) \
			-Wno-unused-result -O0 $(INCLUDES) -D$$probe \
			-c $(WUR_PROBE_SRC) -o /dev/null; then \
			echo "$@: $$probe does not compile at all - the guard is testing nothing"; \
			exit 1; \
		fi; \
		out=`$(CC) $(WUR_PROBE_CFLAGS) -O0 $(INCLUDES) -D$$probe \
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
	@touch $@

check-warn-unused-result: $(WUR_STAMP)

# Verify that editing a header rebuilds dependent objects (and not unrelated
# ones) and that a second make immediately afterwards is a no-op.
check-header-deps: $(TARGET)
	@out=`$(MAKE) -f $(firstword $(MAKEFILE_LIST)) --no-print-directory \
		OBJDIR=$(OBJDIR) TARGET=$(TARGET) -n -W $(SRCDIR)/types/cbor_decoder.h $(TARGET)`; \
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
	@$(MAKE) -f $(firstword $(MAKEFILE_LIST)) --no-print-directory \
		OBJDIR=$(OBJDIR) TARGET=$(TARGET) -q $(TARGET) || \
		{ echo "$@: $(TARGET) is out of date right after a build"; exit 1; }
	@echo "Header dependencies tracked."

# Verify that the embedded LICENSE text survives static-archive linking with
# section GC, stays in sync with LICENSE, and is omitted when
# UR_NO_EMBED_LICENSE is defined.
ifeq ($(UNAME_S),Darwin)
  GC_LDFLAGS = -Wl,-dead_strip
else
  GC_LDFLAGS = -Wl,--gc-sections
endif
EMBED_LICENSE_CFLAGS = $(filter-out -DUR_NO_EMBED_LICENSE,$(CFLAGS)) \
                       -ffunction-sections -fdata-sections

$(LICENSE_STAMP): LICENSE $(SRCDIR)/utils.c $(SRCDIR)/utils.h \
                  $(SRCDIR)/ur_attributes.h Makefile
	@mkdir -p $(dir $@)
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
	@touch $@

check-embedded-license: $(LICENSE_STAMP)

check-cross-reduction: $(CR_BINS)
	@set -e; for bin in $(CR_BINS); do "$$bin"; done

check-custom-limits: $(LIMITS_BIN)
	@./$(LIMITS_BIN)

test-python:
	python3 setup.py -q build_ext --build-lib $(BUILDDIR)/py --build-temp $(BUILDDIR)/py-tmp
	PYTHONPATH=$(BUILDDIR)/py python3 -m unittest discover -s tests -p 'test_python_*.py'

coverage:
	./scripts/coverage.sh

$(TARGET): $(OBJECTS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^

$(OBJDIR)/%.o: $(SRCDIR)/%.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LIB_WARNFLAGS) -MMD -MP $(INCLUDES) -c $< -o $@

$(TEST_OBJDIR)/%.o: tests/%.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP $(INCLUDES) -Itests -c $< -o $@

$(TEST_LIB): $(TEST_SUPPORT_OBJECTS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^

$(TEST_OBJDIR)/crc32_nibble.o: $(SRCDIR)/crc32.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -UUR_CRC32_SLICE_BY_8 -Dcrc32_calculate=crc32_calculate_nibble \
		$(LIB_WARNFLAGS) $(INCLUDES) -c $< -o $@

$(TEST_OBJDIR)/crc32_slice8.o: $(SRCDIR)/crc32.c $(SRCDIR)/crc32_slice_table.h Makefile
	@mkdir -p $(dir $@)
	printf '#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__\n#include "crc32.c"\n#else\ntypedef int cur_crc32_slice8_unused;\n#endif\n' | \
		$(CC) $(CFLAGS) -DUR_CRC32_SLICE_BY_8 -Dcrc32_calculate=crc32_calculate_slice8 \
		$(LIB_WARNFLAGS) $(INCLUDES) -x c -c - -o $@

$(TEST_BINDIR)/test_ur_crc32: tests/test_ur_crc32.c $(CRC32_DIFF_OBJS) $(TEST_LIB) $(TARGET) Makefile
	@mkdir -p $(dir $@) $(TEST_OBJDIR)
	$(CC) $(CFLAGS) -MMD -MP -MF $(TEST_OBJDIR)/test_ur_crc32.d $(INCLUDES) -Itests \
		$< $(CRC32_DIFF_OBJS) $(TEST_LIB) $(TARGET) $(LDFLAGS) -o $@

$(TEST_BINDIR)/test_ur_alloc: LDFLAGS += $(ALLOC_WRAP_LDFLAGS)

$(TEST_BINDIR)/test_ur_%: tests/test_ur_%.c $(TEST_LIB) $(TARGET) Makefile
	@mkdir -p $(dir $@) $(TEST_OBJDIR)
	$(CC) $(CFLAGS) -MMD -MP -MF $(TEST_OBJDIR)/test_ur_$*.d $(INCLUDES) -Itests \
		$< $(TEST_LIB) $(TARGET) $(LDFLAGS) -o $@

$(CR_BUILDDIR)/obj/%.o: $(SRCDIR)/%.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DENABLE_CROSS_REDUCTION -MMD -MP $(LIB_WARNFLAGS) $(INCLUDES) -c $< -o $@

$(CR_LIB): $(CR_OBJECTS) $(CR_BASE_OBJECTS)
	@mkdir -p $(dir $@)
	ar rcs $@ $^

$(CR_BUILDDIR)/test_ur_alloc: LDFLAGS += $(ALLOC_WRAP_LDFLAGS)

$(CR_BUILDDIR)/test_ur_%: tests/test_ur_%.c $(TEST_LIB) $(CR_LIB) Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DENABLE_CROSS_REDUCTION $(INCLUDES) -Itests \
		$< $(TEST_LIB) $(CR_LIB) $(LDFLAGS) -o $@

$(LIMITS_BUILDDIR)/obj/%.o: $(SRCDIR)/%.c Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LIMITS_CFLAGS) -MMD -MP $(LIB_WARNFLAGS) $(INCLUDES) -c $< -o $@

$(LIMITS_BIN): tests/test_ur_envelope.c $(LIMITS_OBJECTS) $(LIMITS_BASE_OBJECTS) $(TEST_LIB) Makefile
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LIMITS_CFLAGS) $(INCLUDES) -Itests \
		$< $(LIMITS_OBJECTS) $(LIMITS_BASE_OBJECTS) $(TEST_LIB) $(LDFLAGS) -o $@

# Generate a `test-<name>` phony target per stem that runs the corresponding binary.
define TEST_RUN_RULE
test-$(subst _,-,$(1)): $(TEST_BINDIR)/test_ur_$(1)
	./$(TEST_BINDIR)/test_ur_$(1)
endef
$(foreach s,$(TEST_STEMS),$(eval $(call TEST_RUN_RULE,$(s))))

clean:
	rm -rf $(OBJDIR) $(TARGET) $(TEST_BINS) $(BUILDDIR) \
		tests/test_utils.o tests/test_harness.o

-include $(DEPS)
-include $(TEST_DEPS)
-include $(CR_DEPS)
-include $(LIMITS_DEPS)
