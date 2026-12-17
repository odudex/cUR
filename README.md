# cUR — C implementation of Blockchain Commons Uniform Resources

A small, reviewable C implementation of the [Blockchain Commons Uniform Resources (UR)](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md)
specification, which encodes binary data for transport in QR codes.
One source tree builds for PC, ESP-IDF, MicroPython and CPython.

## Supported UR types

| UR type          | CBOR tag | Direction       | Source                               |
|------------------|---------:|-----------------|--------------------------------------|
| `bytes`          | —        | encode / decode | `src/types/bytes_type.c`             |
| `crypto-psbt`    | 310      | encode / decode | `src/types/psbt.c`                   |
| `crypto-bip39`   | 301      | decode only     | `src/types/bip39.c`                  |
| `crypto-hdkey`   | 303      | encode / decode | `src/types/hd_key.c`                 |
| `crypto-output`  | 308      | encode / decode | `src/types/output.c`                 |
| `crypto-account` | 311      | decode only     | `src/types/output.c` + `multi_key.c` |

Embedded helper types: `keypath.c` (`crypto-keypath`, tag 304) and `multi_key.c`
(multisig keys); `hd_key.c` also handles `crypto-coininfo` (tag 305).

Not supported: v2 descriptor types (`output-descriptor` 40308, `hdkey` 40303,
`keypath` 40304, `coin-info` 40305, `account-descriptor`), and keypath range or
pair components such as `<0;1>/*`. Multipath, miniscript and `tr()` script-tree
descriptors therefore cannot be carried in a UR — send them as descriptor text.
Inputs with range or pair components are rejected, not truncated.

## Building (PC)

```bash
make clean && make all        # produces src/libur.a
make test                     # runs every test suite (`make check` alias)
make clean && make DEBUG=1 test   # -O1 + ASan + UBSan (full rebuild required)
make coverage                 # writes coverage_html/index.html (needs gcov + lcov)
```

Individual suites are addressable (`make test-bytes-decoder`,
`make test-envelope`, `make test-descriptors`, etc.). `CMakeLists.txt` also supports plain host builds
via `add_subdirectory()`, exposing the static library target `ur`.

Two suites go beyond fixed test vectors:

- `test_ur_alloc` *(Linux only, GNU ld `--wrap`)* fails every allocation in turn
  along encode/decode paths and checks for leaks and unwiped frees.
- `test_ur_fuzz` runs mutated payloads, descriptors and hostile multi-part
  streams from a fixed seed (`tests/test_ur_fuzz <seed> <rounds>` for others).

## Minimal API example

```c
#include "ur_decoder.h"
#include "ur_encoder.h"
#include "utils.h"

// CBOR payload (produced via src/types/*.h or your own encoder).
const uint8_t cbor[] = { /* ... (>= min_fragment_len bytes) */ };
const size_t  cbor_len = sizeof(cbor);

ur_encoder_t *enc = ur_encoder_new("bytes", cbor, cbor_len,
                                   /*max_fragment_len=*/200,
                                   /*first_seq_num=*/0,
                                   /*min_fragment_len=*/10);
ur_decoder_t *dec = ur_decoder_new();

char *part = NULL;
ur_decoder_state_t state = UR_DECODER_PROCESSING;
while (!ur_decoder_state_is_terminal(state)) {
    if (!ur_encoder_next_part(enc, &part)) break;
    state = ur_decoder_receive_part(dec, part);
    ur_wipe_and_free_str(part);
}

if (state == UR_DECODER_OK) {
    ur_result_t *r = ur_decoder_get_result(dec); // guaranteed non-NULL
    // r->type, r->cbor_data, r->cbor_len
}

ur_decoder_free(dec);
ur_encoder_free(enc);
```

### API rules

- **State machine:** `ur_decoder_receive_part()` returns the state after each
  part; `ur_decoder_get_state()` reads it without feeding. `UR_DECODER_OK` is
  `0` (falsy), so never treat the return value as a boolean — compare with
  state constants or use `ur_decoder_state_is_error()` /
  `ur_decoder_state_is_terminal()`.
- **Terminal vs. transient errors:** `UR_DECODER_PROCESSING` means keep feeding
  parts. Terminal states (`UR_DECODER_OK`, `UR_DECODER_NO_RESULT`,
  `UR_DECODER_ERROR_INVALID_CHECKSUM`, `UR_DECODER_ERROR_UNSUPPORTED_SIZE`) are
  permanent; all other errors reject only that frame.
- **Session lock-in:** the first well-formed multi-part frame fixes the expected
  type, length and checksum. Frames are unauthenticated, so a stray first frame
  from another animation causes every real frame to be rejected; recreate the
  decoder after sustained errors.
- **Floating point:** progress estimates
  (`ur_decoder_estimated_percent_complete*()` and `fountain_decoder_*`) return
  `float`. Fragment selection uses `double` for interoperability with reference
  implementations.
- **Validation:** `ur_new()`, `ur_encoder_new()` and
  `ur_encoder_encode_single()` reject invalid UR types (`[a-z0-9-]+`, no
  leading or trailing `-`). `fountain_encoder_new()` rejects
  `max_fragment_len < 10`, and `ur_encoder_new()` refuses payloads outside the
  decoder limits below (`ur_encoder_within_limits()` distinguishes this from
  OOM).
- **Descriptors:** `output_from_descriptor_string()` is strict: unknown text is
  rejected, script expressions must nest as an optional `sh`, an optional `wsh`
  and one key expression (or a bare key), and any `#checksum` must verify.
- **HD-key origins:** a `crypto-hdkey` encodes depth and child number only
  through its origin path. An xpub without an origin, or with one shorter than
  its depth, round-trips to different xpub text for the same public key and
  chain code; include the full origin if xpub text must survive unchanged.
- **Accounts:** `output_descriptor_from_cbor_account()` returns the first output
  of a `crypto-account`; `output_descriptors_from_cbor_account()` returns all of
  them (`NULL` for any output that fails to decode), freed with
  `output_descriptors_free()`. Both require the account's master fingerprint and
  inherit it on single-seed origins that omit one; multi-seed multisig outputs
  inherit nothing and require explicit cosigner fingerprints (including the
  account's own).

Type-specific helpers (`bytes_from_cbor`, `psbt_from_cbor`,
`output_from_descriptor_string`, etc.) live in `src/types/*.h`.

## Build options

Every option defaults to the smallest, simplest implementation; performance
paths are opt-in (or CPU-gated on ESP32-P4 with an opt-out).

| Option | Default | Where | Effect |
|--------|---------|-------|--------|
| `UR_CRC32_SLICE_BY_8` | off | Make, CMake, Kconfig, `#define` | Slice-by-8 CRC32 (~2.7x faster on ESP32-P4, +8 KB flash table). |
| `UR_XOR_ESP32P4_SIMD` | on (P4) | Kconfig, `#define` | ESP32-P4 PIE 128-bit vector XOR with transparent word-wise fallback on unaligned data. |
| `UR_ALLOC_PSRAM` | on (ESP) | Kconfig (opt-out: `-DUR_NO_PSRAM_ALLOC`) | Route buffers to PSRAM with internal-RAM fallback to keep decoder churn off internal heap. No-op off ESP. |
| `UR_EMBED_LICENSE` | on | Make, CMake, Kconfig (opt-out: `-DUR_NO_EMBED_LICENSE`) | Retain the BSD-2-Clause-Patent text in `.rodata` (`UR_KEEP`) under `--gc-sections` (~2.6 KB flash, 0 B RAM). Disable if `LICENSE` ships alongside the binary. |
| `UR_ENVELOPE_ONLY` | off | CMake | Build only the UR transport layer (exclude `src/types/`). |

### Limits

The decoder caps what a scanned frame can make it allocate. Override at compile
time with `-DNAME=value`:

| Definition | Default | Bounds |
|------------|---------|--------|
| `UR_MAX_SEQ_LEN` | 1024 | Fragments in a multi-part message. |
| `UR_MAX_MESSAGE_LEN` | 262144 | Bytes in a multi-part message. |
| `UR_MAX_MIXED_PARTS` | 256 | Unreduced mixed parts retained at once (also an ESP-IDF Kconfig option). |

Exceeding `UR_MAX_SEQ_LEN` or `UR_MAX_MESSAGE_LEN` terminates with
`UR_DECODER_ERROR_UNSUPPORTED_SIZE`. A mixed part arriving while the
`UR_MAX_MIXED_PARTS` table is full is dropped, and the stream has to supply
another; raising the limit trades RAM for faster scans, under heavy frame loss,
of messages with more fragments than the limit.

## Memory wiping

Because the library cannot distinguish seeds, keys and transactions from public
data, it zeroes all sensitive heap memory before releasing it:

- **Wiped before `free()`:** every heap buffer holding payload bytes or key
  material (decoded frames/fragments, CBOR, bytewords, BIP39 words, keys, chain
  codes, xpub text and descriptors).
- **Never `realloc()`'d:** sensitive buffers are copied to a new allocation and
  the old block is wiped instead of calling `realloc()`.
- **Not wiped:** metadata (fingerprints, derivation paths, checksums, UR type
  strings) and stack variables, except the two extended-key stack buffers and
  the bundled SHA-256 context.
- **Caller-owned buffers:** library `*_free()` helpers wipe what they own,
  except `bytewords_free()`, which is a plain `free()`. Plain buffers returned
  to the caller — UR strings from `ur_encoder_*()`, CBOR from `*_to_cbor()` or
  the CBOR encoder, the message from `fountain_decoder_take_result_message()`,
  encoded or decoded bytewords, descriptor and xpub strings — must be wiped
  before freeing. Use `ur_wipe_and_free()` or `ur_wipe_and_free_str()`
  (`ur_memzero()` wipes in place) from `src/utils.h`.

This is defence in depth against reading freed memory, verified by
`tests/test_ur_alloc.c`; copies owned by callers (e.g. Python `str`/`bytes`) are
outside the library's reach.

## Platform integration

SHA-256 is the only platform-sensitive dependency, selected at compile time in
`src/sha256/sha256_compat.h`:

| Target | Flag | Backend |
|--------|------|---------|
| PC (default) | *(none)* | bundled `src/sha256/sha256.c` |
| ESP-IDF | `UR_USE_MBEDTLS_SHA256` | mbedTLS PSA (HW-accelerated) |
| K210 (legacy) | `UR_USE_K210_SHA256` | `sha256_hard_calculate` (HW) |

### ESP-IDF and CMake

Add this repository as an ESP-IDF component (e.g. under `components/cUR/`). The
root `CMakeLists.txt` registers it with `idf_component_register()` and sets
`UR_USE_MBEDTLS_SHA256`:

```cmake
idf_component_register(SRCS "app_main.c" INCLUDE_DIRS "." REQUIRES cUR)
```

Then include headers normally (`#include "ur_encoder.h"`). Outside ESP-IDF,
`add_subdirectory()` builds a host static library target `ur` with the bundled
SHA-256.

### Legacy K210 port

Maintained for compatibility only. The consuming build must pass
`-DUR_USE_K210_SHA256`; omitting it fails at link time with undefined references
to `ur_bundled_sha256_*` instead of crashing at runtime.

### Python bindings (`uUR`)

Both bindings expose the same `uUR` module surface — `UR`, `UREncoder` (with
`.fountain_encoder`), `URDecoder`, `Types` (CBOR codecs and type/tag constants),
and the `DECODER_*` state constants — using the bundled SHA-256:

- **MicroPython (`uUR.c`):** on Make-based ports, point `USER_C_MODULES` at the
  directory containing this repo to build via `micropython.mk`. Legacy ports
  wire `uUR.c` in their own build.
- **CPython (`python/uUR.c`):** build and install with `pip install .`.

## Repository layout

```
src/
  ur_encoder.c, ur_decoder.c, ur.c   # top-level UR API
  fountain_encoder.c, fountain_decoder.c, fountain_utils.c
  bytewords.c, crc32.c, utils.c
  sha256/                            # bundled SHA-256 + backend selector
  types/                             # CBOR + per-type encode/decode
tests/
  test_ur_*.c                        # test suites, one binary each
  test_harness.{c,h}, test_utils.{c,h}
  test_cases/                        # fixtures organized by type
  esp-idf-smoke/                     # ESP-IDF build check (CI)
uUR.c                                # MicroPython binding
python/uUR.c                         # CPython binding
CMakeLists.txt, Kconfig              # ESP-IDF component & host CMake
micropython.mk                       # MicroPython USERMOD
setup.py, pyproject.toml             # CPython package
scripts/coverage.sh                  # wrapped by `make coverage`
format-src.sh                        # clang-format the C sources
```

## License

BSD-2-Clause Plus Patent License. Copyright © 2025 cUR Contributors.
See [LICENSE](LICENSE) for full text.

Independent implementation written using foundation-ur-py as a
reference for validation; does not derive from that codebase.
