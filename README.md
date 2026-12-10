# cUR — C implementation of Blockchain Commons Uniform Resources

A small, reviewable C implementation of the [Blockchain Commons Uniform Resources (UR)](https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-005-ur.md)
specification, which encodes binary data for transport in QR codes.
One source tree builds for PC, ESP-IDF, MicroPython and CPython.

## Supported UR types

| UR type    | CBOR tag | Source                            |
|------------|---------:|-----------------------------------|
| `bytes`    | —        | `src/types/bytes_type.c`          |
| `psbt`     | 310      | `src/types/psbt.c`                |
| `bip39`    | —        | `src/types/bip39.c`               |
| `hd-key`   | 303      | `src/types/hd_key.c`              |
| `output`   | 308      | `src/types/output.c`              |
| `account`  | 311      | `src/types/output.c` + `multi_key.c` |

Helper types live alongside: `keypath.c` (BIP-32 derivation paths) and
`multi_key.c` (multisig keys).

Not supported: the version 2 descriptor types (`output-descriptor`
40308, `hdkey` 40303, `keypath` 40304, `coin-info` 40305 and
`account-descriptor`), and keypath range or pair components such as
`<0;1>/*`. Multipath, miniscript and `tr()` script-tree descriptors
therefore cannot be carried in a UR; send them as descriptor text. Input
that uses a range or pair component is rejected, not truncated.

## Building (PC)

```bash
make clean && make all        # produces src/libur.a
make test                     # runs every test suite
make check                    # alias for `make test`
```

Sanitizer build — swaps `-O2` for `-O0 -fsanitize=address,undefined`:

```bash
make clean && make DEBUG=1 test
```

Two of the suites go beyond fixed cases. `test_ur_alloc` fails every
allocation in turn along the encode and decode paths and checks that
nothing leaks and nothing wrong is returned. `test_ur_fuzz` runs mutated
payloads, descriptors and lossy or hostile multi-part streams from a
fixed seed; `tests/test_ur_fuzz <seed> <rounds>` tries others.

Coverage report (requires `lcov`):

```bash
make coverage                 # writes coverage_html/index.html
```

Individual suites are also addressable (`make test-bytes-decoder`,
`make test-negative`, etc.).

## Minimal API example

Encode → decode roundtrip:

```c
#include "ur_encoder.h"
#include "ur_decoder.h"

// Your CBOR payload (produced via types/*.c or your own encoder).
const uint8_t cbor[] = { /* ... */ };
const size_t  cbor_len = sizeof(cbor);

// Encoder: type name, payload, max/min fragment bytes, starting seq num.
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
    free(part);
}

if (state == UR_DECODER_OK) {
    ur_result_t *r = ur_decoder_get_result(dec); /* guaranteed non-NULL */
    // r->type, r->cbor_data, r->cbor_len
}

ur_decoder_free(dec);
ur_encoder_free(enc);
```

The decoder is a state machine: `ur_decoder_receive_part()` returns the
state after each part, and `ur_decoder_get_state()` reads it without
feeding one. `UR_DECODER_PROCESSING` means keep feeding parts. The
terminal states (`UR_DECODER_OK`, `UR_DECODER_NO_RESULT`,
`UR_DECODER_ERROR_INVALID_CHECKSUM`,
`UR_DECODER_ERROR_UNSUPPORTED_SIZE`) are permanent; any other error only
rejects that frame, and scanning can continue.

The first well-formed multi-part frame fixes the message being decoded:
its type, length and checksum. Frames are not authenticated, so if that
frame came from another animation the decoder waits for a message that
never arrives, rejecting every real frame. A caller that sees nothing
but errors for a while should free the decoder and start a new one.

API rules:

- `UR_DECODER_OK` is 0, so the return value is not a success flag.
  Compare it with the state constants or use
  `ur_decoder_state_is_error()` / `ur_decoder_state_is_terminal()`.
- The progress estimates (`ur_decoder_estimated_percent_complete*()` and
  the `fountain_decoder_*` equivalents) return `float`. Fragment
  selection uses `double`, as the reference implementations do.
- `ur_new()`, `ur_encoder_new()` and `ur_encoder_encode_single()` reject
  a `type` that is not a valid UR type (`[a-z0-9-]+`, no leading or
  trailing `-`). `fountain_encoder_new()` rejects
  `max_fragment_len < 10`.
- `ur_encoder_new()` refuses a message its own decoder would reject as
  over the limits below; `ur_encoder_within_limits()` tells that apart
  from an allocation failure.
- `output_from_descriptor_string()` is strict. Text it does not
  understand is an error, script expressions must nest as an optional
  `sh`, an optional `wsh` and one key expression, and a `#checksum`,
  when present, must be correct.
- An hd-key carries a key's depth and child number only through its
  origin path. An xpub written without an origin, or with one shorter
  than its depth, therefore comes back as different xpub text for the
  same public key and chain code. Give each key its full origin if the
  text has to survive.
- `output_descriptor_from_cbor_account()` returns the first output of a
  `crypto-account`; `output_descriptors_from_cbor_account()` returns all
  of them (NULL for an output that could not be decoded), freed with
  `output_descriptors_free()`. Both require the account's master
  fingerprint and apply it to origins that lack one.

Type-specific helpers (`bytes_from_cbor`, `psbt_from_cbor`,
`output_from_descriptor_string`, etc.) live in `src/types/*.h`.

## Build options

All options default to the smallest, simplest implementation; the
performance variants are opt-in (or, for the P4 vector path, gated by
the CPU with an opt-out). Each option is a single flag with the same
name everywhere it appears — Makefile variable, CMake option, and
ESP-IDF Kconfig.

| Option | Default | Effect |
|--------|---------|--------|
| `UR_CRC32_SLICE_BY_8` | off | Slice-by-8 CRC32: about 2.7x faster on ESP32-P4, +8 KB flash for a const table. |
| `UR_XOR_ESP32P4_SIMD` | on (ESP32-P4 only) | PIE 128-bit vector XOR for fountain-code mixing, with transparent word-wise fallback on unaligned data. Only exists on ESP32-P4; Kconfig opt-out. |
| `UR_ALLOC_PSRAM` | on (ESP targets) | Route the library's buffers to PSRAM with internal-RAM fallback, keeping fountain-decoder churn out of scarce internal heap. Kconfig opt-out; no-op elsewhere. |
| `UR_EMBED_LICENSE` | on | Embed the full BSD-2-Clause-Patent `LICENSE` text in `.rodata` with linker-retention attributes (`UR_KEEP`) so standalone binary releases keep the Clause 2 notice under `--gc-sections` (~2.6 KB flash, 0 B RAM). Opt out with `UR_EMBED_LICENSE=0` / `-DUR_NO_EMBED_LICENSE` when `LICENSE` is shipped alongside the binary. |
| `UR_ENVELOPE_ONLY` | off | CMake: build only the UR transport layer (bytewords, fountain, multi-part assembly), excluding the `src/types/` payload codecs, for integrators that do their own CBOR. |

### Limits

The decoder bounds what a scanned frame can make it allocate. Each limit
is a compile-time definition (`-DNAME=value`):

| Definition | Default | Bounds |
|------------|---------|--------|
| `UR_MAX_SEQ_LEN` | 1024 | Fragments in a multi-part message. |
| `UR_MAX_MESSAGE_LEN` | 262144 | Bytes in a multi-part message. |
| `UR_MAX_MIXED_PARTS` | 256 | Mixed (not yet reduced) parts the fountain decoder keeps at once. |

A message over the first two is refused with
`UR_DECODER_ERROR_UNSUPPORTED_SIZE`. `UR_MAX_MIXED_PARTS` trades memory
for frames: a mixed part that arrives when the table is full is dropped
and the stream has to supply another. That only costs frames for
messages of more than about that many fragments scanned with many frames
missed, where raising it shortens the scan. On ESP-IDF it is also a
Kconfig option of the same name.

## Memory wiping

A UR payload can be a seed, a key or a transaction, and the library cannot tell which, so it treats every payload as a secret: heap memory that held payload bytes or key material is zeroed before it goes back to the allocator.

- **Wiped before `free()`:** every heap copy of payload bytes or key material, in any form that can be turned back into them. That covers decoded frames and fragments, CBOR, bytewords text, BIP39 words, keys, chain codes, xpub text and descriptor strings.
- **Never resized with `realloc()`:** a `realloc()` releases the old block, or the end of it, as it is. A buffer that holds such data is copied to a new block instead, and the old one is wiped.
- **Not wiped:** fingerprints, derivation paths, checksums, UR type strings and other metadata. Stack variables are not wiped either, apart from the two buffers that hold a whole extended key.
- **The caller's part:** the functions that free the library's own objects (`ur_encoder_free()`, `ur_decoder_free()`, `output_free()`, `output_descriptors_free()` and the like) wipe what those hold. A plain buffer the library hands back is the caller's to wipe before freeing it: the UR strings from `ur_encoder_next_part()` and `ur_encoder_encode_single()`, the CBOR from the `*_to_cbor()` functions, and the strings from `output_descriptor()`, `output_descriptor_from_cbor_account()` and `hd_key_bip32_key()`. `ur_wipe_and_free()` and `ur_wipe_and_free_str()` in `src/utils.h` do both in one call; `ur_memzero()` only wipes, with a store the compiler cannot drop.

This is defence in depth against a later read of freed memory, not a guarantee. Copies the caller makes, such as the Python `str` the bindings build from a UR part, are out of the library's reach. `tests/test_ur_alloc.c` checks the rule by wrapping the allocator.

## Platform integration

The SHA-256 dependency is the only platform-sensitive piece. A
compile-time flag picks the backend; see `src/sha256/sha256_compat.h`.

| Target           | Flag                    | Backend                       |
|------------------|-------------------------|-------------------------------|
| PC (default)     | *(none)*                | bundled `src/sha256/sha256.c` |
| ESP-IDF          | `UR_USE_MBEDTLS_SHA256` | mbedTLS PSA (HW-accelerated)  |
| K210 (legacy)    | `UR_USE_K210_SHA256`    | `sha256_hard_calculate` (HW)  |

### ESP-IDF component

Add this repository as a component (e.g. under `components/cUR/` or as
a submodule). The bundled `CMakeLists.txt` registers it with
`idf_component_register()` and sets `UR_USE_MBEDTLS_SHA256`:

```cmake
# components/cUR/CMakeLists.txt is already provided.
# In your app's main/CMakeLists.txt just list the component as a dep:
idf_component_register(SRCS "app_main.c" INCLUDE_DIRS "." REQUIRES cUR)
```

Then include headers normally: `#include "ur_encoder.h"`.

### Legacy K210 port

Maintained for compatibility only. The build wiring lives in the
consuming project, which must pass `-DUR_USE_K210_SHA256`; without it
the link fails with undefined references to `ur_bundled_sha256_*`
(deliberate — a link error instead of a silent runtime hardfault).

### MicroPython wrapper (`uUR.c`)

`uUR.c` at the repo root wraps the C library as a MicroPython module
exposing `URDecoder`, `UREncoder`, `UR`, and `FountainEncoder`. On
Make-based MicroPython ports, `micropython.mk` builds it with the
bundled SHA-256 (point `USER_C_MODULES` at the directory containing this
repo). Legacy ports wire it in their own build instead.

### CPython module (`python/uUR.c`)

`pip install .` builds the same `uUR` module for CPython, with the
bundled SHA-256.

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
python/uUR.c                         # CPython binding
scripts/coverage.sh                  # wrapped by `make coverage`
uUR.c                                # MicroPython binding
CMakeLists.txt, Kconfig              # ESP-IDF component
micropython.mk                       # MicroPython USERMOD
setup.py, pyproject.toml             # CPython package
format-src.sh                        # clang-format the C sources
```

## License

BSD-2-Clause Plus Patent License. Copyright © 2025 cUR Contributors.
See [LICENSE](LICENSE) for full text.

Independent implementation written using foundation-ur-py as a
reference for validation; does not derive from that codebase.
