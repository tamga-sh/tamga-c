# Unit tests: one executable per internal module, named test_unit_<module>.

tamga_add_test(test_unit_buf     buf_test.c)
tamga_add_test(test_unit_base64  base64_test.c)
tamga_add_test(test_unit_hex     hex_test.c)
# Needs setrlimit and open, which glibc hides under a strict -std=c11.
tamga_add_test(test_unit_random  random_test.c)
target_compile_definitions(test_unit_random PRIVATE _XOPEN_SOURCE=700)
if(APPLE)
    target_compile_definitions(test_unit_random PRIVATE _DARWIN_C_SOURCE)
endif()
# Without getrandom() (Linux or Android only) the /dev/urandom fallback is the one path,
# and it does need a descriptor.
if(NOT WIN32 AND (TAMGA_HAVE_GETRANDOM OR NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR CMAKE_SYSTEM_NAME STREQUAL "Android")))
    target_compile_definitions(test_unit_random PRIVATE TAMGA_RANDOM_NEEDS_NO_FD=1)
endif()
# The same tests with random.c compiled in and a switch that makes it skip getrandom(),
# so the /dev/urandom path of a libc or kernel without it runs here too. Linux only:
# elsewhere the source is arc4random_buf or BCryptGenRandom and has no fallback.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    tamga_add_whitebox_test(test_unit_random_fallback random_test.c
        DEPS ${CMAKE_SOURCE_DIR}/src/util/random.c
             ${CMAKE_SOURCE_DIR}/tests/support/random_seam.c)
    tamga_configure_offline(test_unit_random_fallback)
    target_compile_definitions(test_unit_random_fallback PRIVATE TAMGA_RANDOM_TEST_SEAM=1
                                                                _XOPEN_SOURCE=700)
    if(TAMGA_HAVE_GETRANDOM)
        target_compile_definitions(test_unit_random_fallback PRIVATE TAMGA_RANDOM_NEEDS_NO_FD=1)
    endif()
endif()
tamga_add_test(test_unit_uuid    uuid_test.c)
tamga_add_test(test_unit_rfc3339 rfc3339_test.c)
tamga_add_test(test_unit_mem     mem_test.c)
tamga_add_test(test_unit_error   error_test.c)
tamga_add_test(test_unit_json    json_test.c)
tamga_add_test(test_unit_hash    hash_test.c)
tamga_add_test(test_unit_gcm     gcm_test.c)
tamga_add_test(test_unit_ml_dsa  ml_dsa_test.c)
tamga_add_test(test_unit_signing_key signing_key_test.c)
tamga_add_test(test_unit_fingerprint fingerprint_test.c)
tamga_add_test(test_unit_hw_detect hw_detect_test.c)
tamga_add_test(test_unit_hw_metadata hw_metadata_test.c)
tamga_add_test(test_unit_hw_smbios hw_smbios_test.c)
tamga_add_test(test_unit_hw_vectors hw_vectors_test.c)

# Whitebox: the Linux reader against the failing allocator, one allocation at a time. It
# compiles only the reader and the parsers it needs, never libtamga (the allocator double
# would define tamga_malloc twice); hw_linux.c gets its feature macro from the helper.
tamga_add_whitebox_test(test_unit_hw_linux_oom hw_linux_oom_test.c
    DEPS ${CMAKE_SOURCE_DIR}/src/util/hw_linux.c
         ${CMAKE_SOURCE_DIR}/src/util/hw_normalise.c
         ${CMAKE_SOURCE_DIR}/src/util/hw_udev.c
         ${CMAKE_SOURCE_DIR}/src/util/buf.c
         ${CMAKE_SOURCE_DIR}/src/tamga_error.c
         ${CMAKE_SOURCE_DIR}/tests/support/failing_alloc.c)
tamga_configure_hardware(test_unit_hw_linux_oom)
target_compile_definitions(test_unit_hw_linux_oom PRIVATE _XOPEN_SOURCE=700)
if(APPLE)
    target_compile_definitions(test_unit_hw_linux_oom PRIVATE _DARWIN_C_SOURCE)
endif()

# Windows only: boot-disk-serial against the real machine's disk descriptor.
tamga_add_test(test_unit_hw_windows_disk hw_windows_disk_test.c)
if(WIN32 AND TAMGA_HARDWARE_FINGERPRINT)
    target_compile_definitions(test_unit_hw_windows_disk PRIVATE TAMGA_TEST_WINDOWS_DISK=1)
endif()
tamga_add_test(test_unit_hw_redaction hw_redaction_test.c)

# The fake-tree test needs symlink, mkdtemp and lstat, which glibc hides under a
# strict -std=c11 (the same reason hw_linux.c gets this definition).
tamga_add_test(test_unit_hw_linux_tree hw_linux_tree_test.c)
target_compile_definitions(test_unit_hw_linux_tree PRIVATE _XOPEN_SOURCE=700)
if(APPLE)
    # Apple declares mkdtemp only at its full feature level.
    target_compile_definitions(test_unit_hw_linux_tree PRIVATE _DARWIN_C_SOURCE)
endif()

# Whitebox: the component comparator is static, and its two most dangerous
# properties -- unsigned byte order and the prefix tiebreak -- are unreachable
# through the public entry points, because the label rules guarantee the first
# differing byte is always ASCII and no component can be a prefix of another.
# See the file's own preamble for why they are pinned anyway.
tamga_add_whitebox_test(test_unit_fingerprint_sort fingerprint_sort_test.c
    DEPS ${CMAKE_SOURCE_DIR}/src/tamga_mem.c
         ${CMAKE_SOURCE_DIR}/src/tamga_error.c
         ${CMAKE_SOURCE_DIR}/src/util/buf.c)

# Whitebox: the library built against an allocator that can be made to fail,
# so the OUT_OF_MEMORY branches are reachable at all. tamga_mem.c is excluded
# from the list because tests/support/failing_alloc.c includes it.
set(TAMGA_ALLOC_FAILURE_SOURCES ${TAMGA_SOURCES})
list(FILTER TAMGA_ALLOC_FAILURE_SOURCES EXCLUDE REGEX "src/tamga_mem\\.c$")
tamga_add_whitebox_test(test_unit_alloc_failure alloc_failure_test.c
    DEPS ${TAMGA_ALLOC_FAILURE_SOURCES} ${CMAKE_SOURCE_DIR}/tests/support/failing_alloc.c)
tamga_configure_http(test_unit_alloc_failure)
tamga_configure_hardware(test_unit_alloc_failure)
tamga_configure_offline(test_unit_alloc_failure)
tamga_add_test(test_unit_api     api_test.c)
tamga_add_test(test_unit_docs    docs_test.c)

# Whitebox, POSIX only: the state file backend with its system calls (write,
# fsync, rename, read, fstat, flock) and its allocator made to fail. The seam
# header is compiled in only here (TAMGA_FS_FAULT_SEAM); the library never sees it.
if(NOT WIN32)
    tamga_add_whitebox_test(test_unit_offline_fs_faults offline_fs_fault_test.c
        DEPS ${CMAKE_SOURCE_DIR}/src/offline/file_backend_posix.c
             ${CMAKE_SOURCE_DIR}/src/util/hex.c
             ${CMAKE_SOURCE_DIR}/src/util/random.c
             ${CMAKE_SOURCE_DIR}/src/util/buf.c
             ${CMAKE_SOURCE_DIR}/src/tamga_error.c
             ${CMAKE_SOURCE_DIR}/tests/support/failing_alloc.c
             ${CMAKE_SOURCE_DIR}/tests/support/offline_fs_faults.c)
    tamga_configure_offline(test_unit_offline_fs_faults)
    target_compile_definitions(test_unit_offline_fs_faults PRIVATE TAMGA_FS_FAULT_SEAM=1
                                                                  _XOPEN_SOURCE=700)
    if(APPLE)
        target_compile_definitions(test_unit_offline_fs_faults PRIVATE _DARWIN_C_SOURCE)
    endif()
endif()
