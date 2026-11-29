# Build only the UR transport layer (bytewords, fountain codes, multi-part
# assembly) and skip the src/types payload codecs, for integrators that do
# their own payload CBOR.
option(UR_ENVELOPE_ONLY "Build only the UR transport (exclude src/types)" OFF)

set(UR_ENVELOPE_SRCS
    "src/ur.c"
    "src/ur_encoder.c"
    "src/ur_decoder.c"
    "src/fountain_encoder.c"
    "src/fountain_decoder.c"
    "src/fountain_utils.c"
    "src/bytewords.c"
    "src/crc32.c"
    "src/utils.c"
)

set(UR_TYPES_SRCS
    "src/types/cbor_data.c"
    "src/types/bytes_type.c"
    "src/types/cbor_encoder.c"
    "src/types/cbor_decoder.c"
    "src/types/hd_key.c"
    "src/types/multi_key.c"
    "src/types/output.c"
    "src/types/psbt.c"
    "src/types/keypath.c"
    "src/types/registry.c"
    "src/types/byte_buffer.c"
    "src/types/bip39.c"
)

set(UR_SRCS ${UR_ENVELOPE_SRCS})
if(NOT UR_ENVELOPE_ONLY)
    list(APPEND UR_SRCS ${UR_TYPES_SRCS})
endif()

if(ESP_PLATFORM)
    idf_component_register(
        SRCS ${UR_SRCS}
        INCLUDE_DIRS "src"
        REQUIRES mbedtls
    )

    # Ignoring a UR_WARN_UNUSED_RESULT return is a build error, not a warning:
    # those functions report failure only through their return value.
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${COMPONENT_LIB} PRIVATE -Werror=unused-result)
    endif()

    # Route sha256_compat.h to the mbedTLS PSA API (hardware-accelerated on
    # ESP32P4). PC builds omit this flag and use the bundled src/sha256/sha256.c.
    target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_USE_MBEDTLS_SHA256)

    if(CONFIG_UR_CRC32_SLICE_BY_8)
        target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_CRC32_SLICE_BY_8)
    endif()
    if(CONFIG_UR_XOR_ESP32P4_SIMD)
        target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_XOR_ESP32P4_SIMD)
    endif()
    if(DEFINED CONFIG_UR_MAX_MIXED_PARTS)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE
            UR_MAX_MIXED_PARTS=${CONFIG_UR_MAX_MIXED_PARTS})
    endif()
    # PSRAM routing is default-on under ESP_PLATFORM so ESP builds that
    # bypass this CMakeLists still get it; the Kconfig opt-out therefore
    # maps to a negative define.
    if(NOT CONFIG_UR_ALLOC_PSRAM)
        target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_NO_PSRAM_ALLOC)
    endif()
    # Embedded license notice is default-on so ESP builds that bypass this
    # CMakeLists still get it; the Kconfig opt-out maps to a negative define.
    # Xtensa GCC ignores __attribute__((retain)), so anchor the symbol as a
    # linker GC root (-u) on ESP-IDF to guarantee --gc-sections preserves it.
    if(CONFIG_UR_EMBED_LICENSE)
        target_link_libraries(${COMPONENT_LIB} INTERFACE "-u ur_license_notice")
    else()
        target_compile_definitions(${COMPONENT_LIB} PRIVATE UR_NO_EMBED_LICENSE)
    endif()
else()
    # Plain host build (e.g. added via add_subdirectory from a simulator or
    # test harness). Uses the bundled SHA-256 so it has no dependencies.
    option(UR_CRC32_SLICE_BY_8 "CRC32: use slice-by-8 (faster, +8 KB flash)" OFF)
    option(UR_EMBED_LICENSE "Embed BSD-2-Clause-Patent license text in binary" ON)
    add_library(ur STATIC ${UR_SRCS} "src/sha256/sha256.c")
    set_target_properties(ur PROPERTIES POSITION_INDEPENDENT_CODE ON)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(ur PRIVATE -Werror=unused-result)
    endif()
    target_include_directories(ur PUBLIC "src")
    if(UR_CRC32_SLICE_BY_8)
        target_compile_definitions(ur PUBLIC UR_CRC32_SLICE_BY_8)
    endif()
    if(NOT UR_EMBED_LICENSE)
        target_compile_definitions(ur PRIVATE UR_NO_EMBED_LICENSE)
    endif()
endif()
