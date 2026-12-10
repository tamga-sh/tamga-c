# Cross-SDK conformance vectors (ML-DSA-87)

Copied verbatim from `tamga-api/tests/fixtures/` (written by its
`generate_ml_dsa_vectors.py` with Python `cryptography`, an implementation
independent of the server's aws-lc-rs). Every SDK and the server run the same
files, so do not edit them here: regenerate them there and copy.

| file | what it holds |
|---|---|
| `ml_dsa_vectors.json` | the vector key and its `kid`, the four context strings, a plain and an encrypted licence file, a machine file, an offline proof, a signed validation response, and the `wrong_context` set: each entry is signed by the vector key over the right bytes but under the wrong context (or the empty one), and must be rejected |
| `offline-proof-v3.json` | the seven `v3.` offline-proof cases and the expectations they are judged against |
| `response-signature.json` | version 4: the eleven signed-validation cases, each a request and the `{"meta":{"signed":{...}}}` envelope that answered it |

ML-DSA signing is hedged (randomised), so these are **verify-only** vectors: a
regenerated file has new signatures that verify just as well. Never compare
signature bytes.

Copied from tamga-api commit `908f22c3dc3e5488f9db6e072230cf182b757fa1`
(branch `feat/p384-signing-migration`), SHA-256:

```
fd7c5a1e0ff9ea1d7cfc10beb2cd0f889ac24fc47f2c726fb175facce26cbb83  ml_dsa_vectors.json
03d97459cabaa3675f162d70a728503fb27d05a0848d9e51fcda1e1229c3b690  offline-proof-v3.json
25ad8d2570d81a893da4dafe5f101af51febc96fd1a1703fa19c029f10580ca3  response-signature.json
```

`tests/integration/ml_dsa_vectors_test.c` runs every case.
