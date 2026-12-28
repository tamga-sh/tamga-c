# Explicit source list for the tamga library.
#
# Deliberately not a file(GLOB): a glob makes the build depend on directory
# contents rather than on this file, so a newly added source silently does or
# does not get compiled depending on whether the generator happened to re-run.
# Every source is listed here on purpose.

set(TAMGA_SOURCES
    # --- core ---------------------------------------------------------
    src/tamga_error.c
    src/tamga_mem.c
    src/tamga_api.c

    # --- utilities ----------------------------------------------------
    src/util/buf.c
    src/util/base64.c
    src/util/hex.c
    src/util/uuid.c
    src/util/rfc3339.c
    src/util/numeric.c
    src/util/random.c
    src/util/json.c
    src/util/json_parse.c
    src/util/json_write.c
    src/util/fingerprint.c
    src/util/hardware_fingerprint.c
    src/util/hw_metadata.c
    src/util/hw_normalise.c
    src/util/hw_udev.c
    src/util/hw_smbios.c
    src/util/hw_winbuf.c
    src/util/hw_linux.c

    # --- crypto: hashes, MAC, KDF ------------------------------------
    src/crypto/ct.c
    src/crypto/sha256.c
    src/crypto/sha512.c
    src/crypto/hmac_sha256.c
    src/crypto/hkdf.c

    # --- crypto: authenticated encryption -----------------------------
    src/crypto/aes.c
    src/crypto/gcm.c

    # --- crypto: ML-DSA-87 signature verification ---------------------
    # The vendored mldsa-native, compiled verify-only. See
    # third_party/mldsa-native/README.md for its provenance.
    src/crypto/ml_dsa.c
    third_party/mldsa-native/tamga_mldsa.c

    # --- offline verification ------------------------------------------
    src/checkout/pem.c
    src/checkout/cert.c
    src/checkout/claims.c
    src/checkout/verify_options.c
    src/checkout/key_set.c
    src/checkout/license_file.c
    src/checkout/machine_file.c
    src/proof.c

    # --- offline activation (module 21) --------------------------------
    src/offline/request.c
    src/offline/bundle.c
    src/offline/state.c
    src/offline/backend.c
    src/offline/activator.c
    src/offline/activator_results.c
    src/offline/activator_flow.c

    # --- HTTP (transport-agnostic; backends are added by CMake) ----------
    src/http/transport.c
    src/http/client.c
    src/http/response_signature.c
    src/models/validation.c
    src/models/fingerprint_strength.c
    src/http/endpoints.c
    src/http/fingerprint_provenance.c
    src/http/hardware_endpoints.c
    src/http/download.c
    src/http/installation.c
)

# The Windows and macOS readers call native APIs, so they are compiled only on
# their own OS and only when the feature is on. (hw_linux.c is listed above:
# it is plain POSIX file reads and its tests run against a fake tree anywhere.)
if(TAMGA_HARDWARE_FINGERPRINT)
    if(WIN32)
        list(APPEND TAMGA_SOURCES src/util/hw_windows.c)
    elseif(TAMGA_HW_MACOS)
        list(APPEND TAMGA_SOURCES src/util/hw_macos.c)
    endif()
endif()

# The state file's platform half: whole-file implementations selected here, like
# the hardware readers below.
if(WIN32)
    list(APPEND TAMGA_SOURCES src/offline/file_backend_windows.c)
else()
    list(APPEND TAMGA_SOURCES src/offline/file_backend_posix.c)
endif()

list(TRANSFORM TAMGA_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")

# mldsa-native finds its configuration header through the include path from
# two different directories, so every target that compiles TAMGA_SOURCES adds
# this one privately.
set(TAMGA_MLDSA_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mldsa-native/mldsa")
