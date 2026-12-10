# Integration tests: the offline file formats end to end, against fixtures
# signed by an independent ML-DSA-87 implementation (Python `cryptography`) or
# by the server itself.

tamga_add_test(test_license_file license_file_test.c)
tamga_add_test(test_machine_file machine_file_test.c)
# The only machine-file suite driven by files the SERVER produced. Every other
# machine-file fixture in this tree was generated here, and reproduced this
# SDK's own misreading of the format.
tamga_add_test(test_server_machine_files server_machine_files_test.c)
tamga_add_test(test_signing_key_rotation signing_key_rotation_test.c)
tamga_add_test(test_hardening_offline hardening_offline_test.c)
# The server's ML-DSA-87 conformance vectors, every case.
tamga_add_test(test_ml_dsa_vectors ml_dsa_vectors_test.c)
tamga_add_test(test_proof        proof_test.c)
