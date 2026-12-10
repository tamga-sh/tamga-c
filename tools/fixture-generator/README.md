# Fixture generator

A development-only tool. **It is not part of the library, not referenced by
CMake, and not needed to build, test or use this SDK.** Nothing in `src/` or
CI runs it, and the library itself has no dependencies at all.

`hardening_fixtures.py` writes `tests/fixtures/hardening/`: licence files,
machine files and offline proofs signed with ML-DSA-87 under each kind's
context string, carrying the fields the caller-expectation checks read
(product, policy, state, entitlements, fingerprint, pairing) and the negative
cases this SDK must refuse (retired `alg` strings, the wrong or empty context,
a relabelled PEM, a signature over the decoded bytes, a rotated key, and
genuinely signed payloads with a repeated key or a number past the double
range, which only a strict parser refuses).

```sh
python3 -m venv .venv && .venv/bin/pip install 'cryptography>=48'
.venv/bin/python tools/fixture-generator/hardening_fixtures.py tests/fixtures/hardening
```

The keys come from fixed seeds, so public keys and kids are stable; ML-DSA
signing is hedged, so every run writes new (equally valid) signatures.

These files are not evidence of interoperability: the generator and the
verifier could share a misreading. That evidence is
`tests/fixtures/server-machine-files/` (the server's own encoder) and
`tests/fixtures/vectors/` (the server's conformance vectors, produced with a
second ML-DSA implementation).
