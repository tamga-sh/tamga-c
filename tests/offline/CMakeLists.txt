# Offline activation (module 21): the request builder, the sealed state record,
# the file backend, the bundle reader and the activator.
tamga_add_test(test_offline_request offline_request_test.c)
tamga_add_test(test_offline_bundle offline_bundle_test.c)
tamga_add_test(test_offline_state offline_state_test.c)
tamga_add_test(test_offline_server_bundles offline_server_bundles_test.c)
tamga_add_test(test_offline_vector_import offline_vector_import_test.c)
tamga_add_test(test_offline_file_backend offline_file_backend_test.c)
# The fixtures need mkdtemp, symlink, mkfifo, utimes and setenv, which glibc hides
# under a strict -std=c11 (the same reason hw_linux.c gets this definition).
target_compile_definitions(test_offline_file_backend PRIVATE _XOPEN_SOURCE=700)
if(APPLE)
    target_compile_definitions(test_offline_file_backend PRIVATE _DARWIN_C_SOURCE)
endif()
