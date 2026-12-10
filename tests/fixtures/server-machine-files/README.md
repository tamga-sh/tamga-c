# Server-produced machine files

Three machine files emitted by the **Tamga server's own `encode_machine_file`**
(`tamga-api`, `src/shared/crypto/machine_file.rs`), copied here byte-for-byte.
Nothing in this repository produced any of them, and nothing here may
regenerate them.

`tests/integration/server_machine_files_test.c` drives the whole set from
`manifest.json`, so a file added to this directory with a manifest entry is
exercised without editing the test.

## Provenance of this set

Written by tamga-api's `gen_machine_file_fixtures` example at commit
`ac015d9a355a2728644e07bbdc233cb023435b46`:

```sh
cd tamga-api && cargo run -q --example gen_machine_file_fixtures -- <dir>
```

The example builds the payload the way the checkout handler does, hands it to
the real encoder, signs with a freshly generated account key (ML-DSA-87 under
the context string `tamga/machine-file/v1`), and verifies every file it wrote
before exiting. ML-DSA signing is hedged, so a regenerated set has different
signatures and a different key: copy files and manifest together, never mix
two runs. Every file carries the signed `license_id`, `policy_id` and `iat`
that every public machine-file entry point requires, so the whole set goes
through the public `tamga_machine_file_verify_ex()`.

## Why they exist

A fixture this repository produces proves only that the code agrees with
itself. These come from the server, so they are evidence that the C verifier
reads the format the server actually emits: the `alg` strings, the
dot-separated encrypted `enc` of a machine file
(`base64(nonce) "." base64(ct||tag)`), and the signed `meta` claims.

## Parameters

Licence key `TAMGA-FIXTURE-LICENSE-KEY-0001`, machine fingerprint
`fixture-fingerprint-a1b2c3`. Each manifest entry carries its own
`public_key_b64` (standard base64 of the SPKI DER), `kid`, `scheme`, `alg`,
`encrypted`, `enc_is_dot_separated`, `license_key`, `fingerprint` and
`expired`.

| file | `alg` | notes |
|---|---|---|
| `ml_dsa_87_plain_valid` | `base64+ml-dsa-87` | `exp` one hour after `iat` |
| `ml_dsa_87_encrypted_valid` | `aes-256-gcm+ml-dsa-87` | `enc` is dot-separated |
| `ml_dsa_87_plain_expired` | `base64+ml-dsa-87` | `exp` one hour *before* `iat` |
