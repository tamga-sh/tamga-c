# The pre-1.3 C ABI harness, kept as the compatibility gate.
#
# These test_*.c sources are written against the public header and nothing
# else, and link the shared library, so they see exactly what a consumer sees.
#
# The three test_*.c files were rewritten for 1.8.0, when signing moved to
# ML-DSA-87: their Ed25519 and RSA fixtures can no longer verify. Every
# signature, enum value and ownership rule they exercise is unchanged, and they
# still drive only tamga.h; what changed is what the retired entry points
# answer (TAMGA_ERR_UNSUPPORTED_SCHEME), which each file now asserts. They read
# their fixtures from tests/fixtures/ through abi_fixture.h.
#
# They link the SHARED library on purpose. It is built with hidden visibility,
# so only the exported entry points are reachable through it; a test that
# accidentally reached an internal symbol would not be testing the ABI.

# On Windows a test that links the DLL must be able to FIND it at run time.
# Nothing puts tamga.dll beside these executables and CTest does not adjust
# PATH, so the loader fails -- and on a CI runner that failure does not print
# and exit, it blocks. test_license_file_abi started and never returned; the
# job was cancelled at its 20-minute timeout with no output at all, which
# looks nothing like a missing DLL and cost a full CI round to identify.
function(tamga_abi_test_finds_the_dll NAME)
    if(WIN32 AND TARGET tamga_shared)
        set_tests_properties(${NAME} PROPERTIES ENVIRONMENT_MODIFICATION
            "PATH=path_list_prepend:$<TARGET_FILE_DIR:tamga_shared>")
    endif()
endfunction()

function(tamga_add_abi_test NAME SOURCE)
    add_executable(${NAME} ${SOURCE})
    if(TARGET tamga_shared)
        target_link_libraries(${NAME} PRIVATE tamga_shared)
    else()
        target_link_libraries(${NAME} PRIVATE tamga_static)
    endif()
    target_include_directories(${NAME} PRIVATE ${CMAKE_SOURCE_DIR}/include)
    target_compile_definitions(${NAME} PRIVATE
        TAMGA_FIXTURES_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures")
    tamga_set_warnings(${NAME})
    tamga_apply_sanitizers(${NAME})
    add_test(NAME ${NAME} COMMAND ${NAME})
    tamga_abi_test_finds_the_dll(${NAME})
endfunction()

tamga_add_abi_test(test_license_file_abi  test_license_file.c)
tamga_add_abi_test(test_machine_file_abi  test_machine_file.c)
tamga_add_abi_test(test_offline_proof_abi test_offline_proof.c)

# Written for 1.3: asserts the frozen numeric values and the presence of every
# exported symbol, so a future edit to the header cannot quietly renumber an
# error code the way an appended one may not.
add_executable(test_abi_surface abi_surface_test.c)
if(TARGET tamga_shared)
    target_link_libraries(test_abi_surface PRIVATE tamga_shared)
else()
    target_link_libraries(test_abi_surface PRIVATE tamga_static)
endif()
target_include_directories(test_abi_surface PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/tests)
tamga_set_warnings(test_abi_surface)
tamga_apply_sanitizers(test_abi_surface)
add_test(NAME test_abi_surface COMMAND test_abi_surface)
tamga_abi_test_finds_the_dll(test_abi_surface)
