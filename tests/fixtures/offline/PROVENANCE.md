# Offline activation fixtures (module 21)

Source repository: `tamga-api` (the server), branch `feat/offline-activation-contract`.
Commit: `c7fb0aeab97ae33968c0bc517ad54e3746cea048` (pre-merge sha of PR-A1; the merged sha
replaces it, see "Merge status" below).

| file | SHA-256 |
|---|---|
| `offline-request-v1.json` | `1cb9793433e4b3b94ab0297e28e149255a47914adb8817965d8926829d42ec14` |
| `offline-bundle-v1.json` | `081d93ee528b37dbcfef91edf20422d23e9e36b64b640211acc18a6fa2643f6e` |

Both are copied byte for byte (`cp`, never regenerated here) from `tests/fixtures/` of that
commit. They are verify-only vectors written by an implementation independent of the server
(Python `cryptography`, `tests/fixtures/generate_ml_dsa_vectors.py`): ML-DSA signing is
randomised, so never compare a fresh signature with a committed one.
`tests/offline/offline_request_test.c` checks that the request file still matches the SHA-256
above and runs every case; `tests/offline/offline_vector_import_test.c` does the same for the
bundle file, importing each case through the activator.

**The vector key is public.** The private key of `offline-bundle-v1.json` is published next to
it. Never put that public key in a production key set.

## `server-bundles/`

Bundles minted by the server's own encoders (the API-generated set of c2fa947, vendored here as
the coordinator allowed), by
`cargo run --example gen_offline_bundle_fixtures -- <dir>` at the commit above. Signing is
randomised and every run mints new `jti` values, so this set is verify-only too; a regeneration
changes every file and that is expected. `manifest.json` lists each bundle, the request it
answers, the device fingerprint and clock it is imported at, and the outcome an SDK must
produce. `tests/offline/offline_server_bundles_test.c` runs it.

## Merge status

PR-A1 is not merged yet when this is written. After it merges, the two vector files must be
byte-equal to the merged commit's (`cmp`), and this file's commit line updated.
