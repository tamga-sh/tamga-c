# Tests of the test-only signer (tamga_testing). Only configured with
# -DTAMGA_ENABLE_TEST_SIGNER=ON. They link tamga_testing, which carries
# tamga_static with it, and run through the PUBLIC verifiers -- the point of the
# signer is that what it builds is accepted by exactly the code an application
# ships, and refused when it is wrong.
function(tamga_add_testing_test NAME SOURCE)
    add_executable(${NAME} ${SOURCE})
    target_link_libraries(${NAME} PRIVATE tamga_testing)
    target_include_directories(${NAME} PRIVATE
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/tests
    )
    target_compile_definitions(${NAME} PRIVATE
        TAMGA_FIXTURES_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures"
    )
    tamga_set_warnings(${NAME})
    tamga_apply_sanitizers(${NAME})
    add_test(NAME ${NAME} COMMAND ${NAME})
endfunction()

tamga_add_testing_test(testing_key_test        testing_key_test.c)
tamga_add_testing_test(testing_files_test      testing_files_test.c)
tamga_add_testing_test(testing_proof_test      testing_proof_test.c)
tamga_add_testing_test(testing_response_test   testing_response_test.c)
tamga_add_testing_test(testing_offline_context_test testing_offline_context_test.c)
tamga_add_testing_test(testing_offline_activator_test offline_activator_test.c)
tamga_add_testing_test(testing_offline_lifecycle_test offline_lifecycle_test.c)
# The activator tests make scratch directories (mkdtemp, lstat), which glibc hides under a
# strict -std=c11.
foreach(NAME testing_offline_activator_test testing_offline_lifecycle_test)
    target_compile_definitions(${NAME} PRIVATE _XOPEN_SOURCE=700)
    if(APPLE)
        target_compile_definitions(${NAME} PRIVATE _DARWIN_C_SOURCE)
    endif()
endforeach()
