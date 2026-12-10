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
upstream single-translation-unit build: parameter set 87, the `tamga_mldsa_`
namespace, internal functions `static`, and key generation, signing and
randomised APIs compiled out. The library therefore exports one ML-DSA entry
point family (`tamga_mldsa_verify*`) and holds no signing code.

## Updating

1. Check out the new upstream tag and diff its `mldsa/` against this copy.
2. Copy the same file set over (never `src/native/` or `src/fips202/native/`).
3. Update the tag and commit above.
4. Run the full test suite: `tests/unit/ml_dsa_test.c` covers the key, length
   and context checks around the verifier, and
   `tests/integration/ml_dsa_vectors_test.c` verifies the server-generated
   vectors, including the wrong-context rejections.

The vendored files are excluded from clang-format and clang-tidy (they are
outside `src/`, `include/`, `tests/` and `examples/`), but are compiled with the
library's full warning set.
