# mldsa-native (vendored)

ML-DSA-87 signature verification for Tamga, taken from
[pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native).

| | |
|---|---|
| Upstream tag | `v2.1.0` |
| Upstream commit | `c9999d77599a9f0f0281ad745ad59a83f177b22c` |
| Licence | `Apache-2.0 OR ISC OR MIT` (see `LICENSE`, copied unchanged) |
| Standard | FIPS 204, pure ML-DSA with a context string |

## What is here

`mldsa/` is an unmodified subset of upstream's `mldsa/` directory:
`mldsa_native.c`, `mldsa_native.h`, `mldsa_native_config.h`, and `src/` without
`src/native/` and `src/fips202/native/`. The native (assembly and intrinsics)
backends are left out because Tamga builds only the portable C backend; nothing
in the remaining files includes them unless `MLD_CONFIG_USE_NATIVE_BACKEND_*` is
set, and Tamga never sets it.

`tamga_mldsa.c` and `tamga_mldsa.h` are Tamga's own. The `.c` file configures the
upstream single-translation-unit build: parameter set 87, the core API only,
key generation, signing and randomised APIs compiled out, and every upstream
function -- internal and external -- `static`. It then defines
`tamga_mldsa_verify()` (FIPS 204 pure verify with a context string) from the
two upstream functions it is made of, so that one function is the only ML-DSA
symbol in the shared library and the static archive, and no signing code is
present.

`tamga_mldsa_testing.c` and `tamga_mldsa_testing.h` are a second, separate
build of the same unmodified sources for the test-only signer library
(`TAMGA_ENABLE_TEST_SIGNER=ON`, `include/tamga_testing.h`): key generation and
signing compiled in, verification and randomised APIs out, namespace
`tamga_mldsa_testing_impl`, everything `static` but `tamga_mldsa_testing_keypair()`
and `tamga_mldsa_testing_sign()`. It is not part of `libtamga`; with the option
off it is not compiled at all.

It also sets `MLD_CONFIG_CUSTOM_ALLOC_FREE`, so the verifier's large working
buffers (about 70 KiB) come from `tamga_malloc()` instead of the stack.
Upstream zeroises each buffer before freeing it, and an allocation failure is
returned as `TAMGA_MLDSA_ERR_OUT_OF_MEMORY` (upstream's `MLD_ERR_OUT_OF_MEMORY`),
which the library reports as `TAMGA_ERR_OUT_OF_MEMORY`, never as a bad
signature.

## Integrity

`SHA256SUMS` lists the SHA-256 of every file under `mldsa/`, and CI runs
`sha256sum -c SHA256SUMS` from this directory, so an edit to a vendored file
fails the build instead of passing silently.

## Updating

1. Check out the new upstream tag and diff its `mldsa/` against this copy.
2. Copy the same file set over (never `src/native/` or `src/fips202/native/`).
3. Update the tag and commit above, and regenerate `SHA256SUMS`
   (`find mldsa -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS`).
4. Run the full test suite: `tests/unit/ml_dsa_test.c` covers the key, length
   and context checks around the verifier, and
   `tests/integration/ml_dsa_vectors_test.c` verifies the server-generated
   vectors, including the wrong-context rejections.

The vendored files are excluded from clang-format and clang-tidy (they are
outside `src/`, `include/`, `tests/` and `examples/`), but are compiled with the
library's full warning set.
