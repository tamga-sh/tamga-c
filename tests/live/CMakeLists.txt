# The integration group that needs a running server: skipped unless
# TAMGA_TEST_URL, TAMGA_TEST_ACCOUNT and TAMGA_TEST_LICENSE_KEY are all set.

tamga_add_test(test_live_installation installation_live_test.c)
set_tests_properties(test_live_installation PROPERTIES SKIP_RETURN_CODE 77)
