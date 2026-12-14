# Fuzz seed corpora

One directory per target, named after the target's suffix
(`fuzz_license_file` reads `license_file/`).

Every file here is a real artefact from `tests/fixtures/`, signed with
ML-DSA-87 by Python `cryptography` (`hardening/`, `vectors/`) or by the server
(`server-machine-files/`): licence and machine files, the proofs, and the
base64 bodies lifted out of two certificates. Nothing here was minted by a
fuzzer. The one exception is `json/wide_object_with_duplicates.json`, written by
hand: objects of more than 32 members take a different duplicate-key code path
from every real fixture, and without a seed that is wide enough the fuzzer has
to discover that threshold on its own.

The keys the seeds are signed with are compiled into the harnesses
(`../fuzz_keys.h`), so a genuine seed verifies on the first run. The rejected
shapes are there too -- the wrong context, a retired `alg`, a relabelled file,
another key -- because each is a different early exit.

The `*_ex` seeds start with one extra byte, a bitmask the harness reads to
choose which options are on, then the file. The `proof_v3` seeds are the bare
proof strings: the hardening proofs and the cross-SDK vectors'
(`vectors/offline-proof-v3.json`).

**Why seeds matter enough to commit.** Starting from an empty input, a target
has to rediscover the PEM envelope, then base64, then the certificate JSON,
then the algorithm strings, before it reaches anything interesting — and the
odds of stumbling onto `-----BEGIN LICENSE FILE-----` by mutation are nil. A
seed puts the fuzzer inside the format on the first execution, so the run is
spent on the parser's decisions rather than on its front door.

Measured on `fuzz_license_file`, 30 seconds each: from an empty corpus it
reaches `cov: 455`, from these seeds `cov: 1221`. The cold run executes some
250x more inputs to get there, which is what "spent on the front door" looks
like.

This is separate from, and does not substitute for, the harnesses being built
with instrumentation — see the comment in `../CMakeLists.txt` for what
happened when they were not.

## Running with the seeds

```sh
cmake -S . -B build-fuzz -DTAMGA_C_ENABLE_FUZZ=ON \
    -DCMAKE_C_COMPILER=$(brew --prefix llvm)/bin/clang
cmake --build build-fuzz

# Copy the seeds into a working corpus first -- libFuzzer writes new inputs
# into the first directory it is given, and this one is committed.
mkdir -p /tmp/tamga-corpus/license_file
cp tests/fuzz/corpus/license_file/* /tmp/tamga-corpus/license_file/
./build-fuzz/tests/fuzz/fuzz_license_file /tmp/tamga-corpus/license_file -max_total_time=300
```

Add a seed whenever a new format, algorithm or envelope variant appears. A
crash reproducer belongs here too, named for the fix that resolved it.

## smbios

Not a file fixture but the shared vectors, converted to bytes: one seed per case
of `tests/fixtures/hardware-fingerprint/smbios.json` (named `table_<case>.bin`:
the version's major and minor bytes, then the structure table -- the layout
`fuzz_smbios` reads) and one per case of `smbios-raw.json` (`raw_<case>.bin`:
the whole `RawSMBIOSData` buffer, which the same harness feeds to the header
split). They are the truncations, bad indices and unterminated string sets the
walker has to survive, so the fuzzer starts inside the format and at its edges.

## hw_parsers

The same vectors for the other byte parsers, one seed per case, the first byte
choosing the parser (`fuzz_hw_parsers` reads it): `udev_*` from `linux-udev.json`,
`descriptor_*` and `extents_*` from `windows-buffers.json`, `norm_*` from
`normalise.json` (every kind, all five normalisers run on each), `uuidbytes_*`
(two version bytes, then the 16 UUID bytes), and a few registry GUIDs as UTF-16.

**Behind the signature and the tag.** `offline_bundle_payload/` holds the payloads of the
shared bundle vectors (`fixtures/offline/offline-bundle-v1.json`) as bare JSON, and
`offline_state_plain/` holds plaintext state records as the encoder writes them. Their
harnesses (`fuzz_offline_bundle_payload`, `fuzz_offline_state_plain`) read them without the
ML-DSA signature or the AES-GCM tag in front, through an entry point that exists only in the
fuzz library (`TAMGA_FUZZ_ENTRY`), because the sealed and signed harnesses cannot get hostile
JSON past those checks.
