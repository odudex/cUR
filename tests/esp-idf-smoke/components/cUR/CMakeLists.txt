# Forwarding stub: register cUR as an ESP-IDF component named `cUR` while
# keeping the actual source files at the repo root. Globs `src/*.c` and
# `src/types/*.c` so newly added sources are picked up automatically. The
# bundled SHA-256 (`src/sha256/*.c`) is deliberately excluded here because
# UR_USE_MBEDTLS_SHA256 routes SHA-256 to the mbedTLS PSA API.

get_filename_component(CUR_REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)

file(GLOB CUR_SRCS
    "${CUR_REPO_ROOT}/src/*.c"
    "${CUR_REPO_ROOT}/src/types/*.c"
)

idf_component_register(
    SRCS ${CUR_SRCS}
    INCLUDE_DIRS "${CUR_REPO_ROOT}/src"
    REQUIRES mbedtls
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_USE_MBEDTLS_SHA256)
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u ur_license_notice")

# Force-build the optional performance paths so CI catches regressions in
# them. The real Kconfig options (UR_CRC32_SLICE_BY_8, UR_XOR_ESP32P4_SIMD)
# live in the repo-root Kconfig/CMakeLists.txt for integrators; this smoke
# harness just enables them unconditionally for build coverage.
target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_CRC32_SLICE_BY_8)
if(CONFIG_IDF_TARGET_ESP32P4)
    target_compile_definitions(${COMPONENT_LIB} PUBLIC UR_XOR_ESP32P4_SIMD)
endif()
