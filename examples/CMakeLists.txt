# Example programs, built against the public target.
#
# Off by default -- see TAMGA_C_BUILD_EXAMPLES in the parent CMakeLists.
#
# verify_*.c are offline only and link a TAMGA_HTTP=none build unchanged; the
# rest use the HTTP client and need a transport.

function(tamga_add_example NAME SOURCE)
    add_executable(${NAME} ${SOURCE})
    target_link_libraries(${NAME} PRIVATE tamga::tamga)
    target_include_directories(${NAME} PRIVATE ${CMAKE_SOURCE_DIR}/include)
endfunction()

# Offline verification.
tamga_add_example(verify_license       verify_license.c)
tamga_add_example(verify_machine       verify_machine.c)
tamga_add_example(verify_offline_proof verify_offline_proof.c)
tamga_add_example(offline_activation   offline_activation.c)

# The HTTP client.
tamga_add_example(validate_license     validate_license.c)
tamga_add_example(activate_machine     activate_machine.c)
tamga_add_example(checkout_and_verify  checkout_and_verify.c)

# The README's "Secure integration checklist", as one program.
tamga_add_example(secure_integration   secure_integration.c)

# Hardware fingerprint detection. Prints only `<hex> <source label>`, so two
# SDKs' output on one machine can be diffed. Needs no transport.
tamga_add_example(hardware_fingerprint hardware_fingerprint.c)
