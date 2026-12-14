# Offline activation fixtures (module 21)

Source repository: `tamga-api` (the server), branch `feat/offline-activation-contract`.
Commit: `c2fa94720af40891e6ac97e314a0f5057f932f56` (pre-merge sha of PR-A1; the merged sha
replaces it, see "Merge status" below).

| file | SHA-256 |
|---|---|
| `offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `20af33785c956817ba631df41f0096caaff156d09175b275692ed83139eb080f` |

Both are copied byte for byte (`cp`, never regenerated here) from `tests/fixtures/` of that
commit. They are verify-only vectors written by an implementation independent of the server
(Python `cryptography`, `tests/fixtures/generate_ml_dsa_vectors.py`): ML-DSA signing is
randomised, so never compare a fresh signature with a committed one.
`tests/integration/offline_vectors_test.c` checks that this directory still matches the
SHA-256 values above and runs every case.

**The vector key is public.** The private key of `offline-bundle-v1.json` is published next to
it. Never put that public key in a production key set.

## `server-bundles/`

Bundles minted by the server's own encoders, by
`cargo run --example gen_offline_bundle_fixtures -- <dir>` at the commit above. Signing is
randomised and every run mints new `jti` values, so this set is verify-only too; a regeneration
changes every file and that is expected. `manifest.json` lists each bundle, the request it
answers, the device fingerprint and clock it is imported at, and the outcome an SDK must
produce. `tests/integration/offline_server_bundles_test.c` runs it.

## Merge status

PR-A1 is not merged yet when this is written. After it merges, the two vector files must be
byte-equal to the merged commit's (`cmp`), and this file's commit line updated.
