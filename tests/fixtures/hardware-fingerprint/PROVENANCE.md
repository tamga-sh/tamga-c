# Provenance

These files are a byte-for-byte copy of the shared hardware-fingerprint vectors
for scheme `tamga-hw-v1`, produced by the independent generator in `generate/`
(standard-library Python, no SDK code) and frozen by the plan owner.

| | |
|---|---|
| Source | `docs/plans/2026-12-02-hardware-fingerprint/vectors/` in the SDK workspace |
| Copied | 2026-12-02 |
| Frozen | 2026-12-02, scheme `tamga-hw-v1` (`FROZEN`, review: M0-2 independent review, round 2) |
| `MANIFEST.sha256` sha256 | `f6796fb15f20ce90a210c60dac6cd85beb766f8637addca58ed27b48859423dd` (the `manifest_sha256` in `FROZEN`) |

Verify the copy:

```sh
cd tests/fixtures/hardware-fingerprint && shasum -a 256 -c MANIFEST.sha256
shasum -a 256 MANIFEST.sha256   # must print the hash above
```

Never edit anything here. A change to the vectors or to the contract rules bumps
the scheme string and needs the plan owner; copy the new folder over this one
instead. The tests iterate the files (`tests/unit/hw_vectors_test.c`,
`tests/unit/hw_linux_tree_test.c`), so a case added upstream is picked up
without a test edit.
