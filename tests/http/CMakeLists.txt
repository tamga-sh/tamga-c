# HTTP client tests, driven entirely through an in-process mock transport.
#
# No network, no live server, and no dependence on the build's HTTP backend --
# these run identically in a TAMGA_HTTP=none build, which is the point: what
# is under test is request construction, the retry policy and response
# handling, none of which involve sockets.

tamga_add_test(test_http_client    client_test.c)
tamga_add_test(test_http_endpoints endpoints_test.c)
tamga_add_test(test_http_hardening hardening_online_test.c)
tamga_add_test(test_http_hardware hardware_endpoints_test.c)
# The server's fingerprint provenance: machine and policy attributes, the list filter.
tamga_add_test(test_http_fingerprint_provenance fingerprint_provenance_test.c)
# Verified artifact downloads; installation identity, heartbeat sequence and environment header.
tamga_add_test(test_http_download download_test.c)
tamga_add_test(test_http_installation installation_test.c)
