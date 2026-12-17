# Forward directly to the root CMakeLists.txt so ESP-IDF CI validates the real
# source list, -Werror=unused-result flag, and Kconfig mappings instead of a
# diverging glob stub.
include("${CMAKE_CURRENT_LIST_DIR}/../../../../CMakeLists.txt")
