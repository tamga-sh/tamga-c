# Offline activation (module 21): the request builder, the sealed state record,
# the file backend, the bundle reader and the activator.
tamga_add_test(test_offline_request offline_request_test.c)
tamga_add_test(test_offline_bundle offline_bundle_test.c)
tamga_add_test(test_offline_state offline_state_test.c)
