# Security

## Reporting a vulnerability

Report privately through [GitHub Security
Advisories](https://github.com/tamga-sh/tamga-c/security/advisories/new).
Please do not open a public issue for a suspected vulnerability.

Include what you have: the affected version, what an attacker gains, and a
reproduction if you have one. If you are unsure whether something qualifies,
report it anyway — a false positive costs a few minutes, and the alternative
costs more.

---

## The threat model this library is built for

In licence enforcement **the client is the adversary**. The software runs on a
machine the attacker controls, holding data they can read, with a clock they
can set. That shapes several decisions that would be wrong in another context:

- **The system clock is not trusted for expiry.** A licence file's expiry is
  checked with sixty seconds of skew tolerance and no more, because a generous
  allowance is simply a free extension on every expired file. Callers that can
  keep a server-supplied timestamp should verify against that instead.
- **AES-GCM's S-box lookup is not a meaningful side channel here.** The key is
  derived from the licence key, which the caller already holds and is entitled
  to. An adversary who has the key learns nothing by timing its use. This
  reasoning is written into `src/crypto/aes.h`, and it would not hold if that
  key were ever a server-side secret.
- **GHASH is a different case, and is treated differently.** It is
  implemented bit by bit rather than through a precomputed table, because a
  table-driven GHASH indexes memory with data derived from the ciphertext and
  the hash subkey.
- **Signature verification has no secrets at all.** Every input — signature,
  message, public key — is public, so the ML-DSA-87 verifier carries no
  constant-time obligation. Only its verify entry points are compiled in: the
  library holds no key-generation or signing code.
- **The format picks the context, never the input.** Every signature is
  checked under the FIPS 204 context string of the format the caller asked
  for (`tamga/license-file/v1`, `tamga/machine-file/v1`,
  `tamga/offline-proof/v3`, `tamga/validation-response/v1`). The PEM label
  and `alg` are outside the signed bytes, so neither may choose it: a label
  that does not match the call is refused, and `alg` must be one of two exact
  strings.
- **A key set is tried in full, and the `kid` is never read.** The `kid` is
  not signed. When no held key verifies a file or proof, the refusal is
  always `TAMGA_ERR_SIGNATURE_INVALID` naming the kids the set holds; the
  unverified payload is not decoded, decrypted or parsed to label it.
- **Retired keys verify files and proofs, never responses.** A validation
  response is live, so the active key signed it; a key marked `retired` in a
  fetched set is skipped there. A fetched row whose served id is not the kid
  computed from its key is dropped.
- **Strict JSON for everything verified.** Offline payloads, certificates,
  proofs, signed envelopes and key-set documents refuse repeated keys (a
  second spelling would let a relay or a forger pick which value a lenient
  parser keeps), and no document may carry `NaN`, `Infinity` or a number
  outside the double range.

## What a valid signature does not tell you

A signature proves a file came from the account's signing key. It does not say
the file is for this product, this machine or this moment, and an account has
one key set for every product it sells -- so verify with the options the
README's "Secure integration checklist" lists. The key set itself is the trust
anchor: an application installed on a customer's machine must verify only
against keys compiled into its build and must never merge keys it fetched at
runtime, or whoever can answer that request (a rogue host, a TLS-intercepting
proxy, an edited config) can add their own key and sign any licence.

## Why the cryptography is implemented here

Tamga signs only with ML-DSA-87 (FIPS 204), a post-quantum signature. Neither
Windows CNG nor Apple's Security framework offers it on every supported OS
version, so any build needs portable code regardless, and a platform-backed
build would have one code path per operating system instead of one.

The ML-DSA-87 verifier is the one primitive not written here.
[mldsa-native](https://github.com/pq-code-package/mldsa-native) is vendored
unmodified under `third_party/mldsa-native/`, pinned to an upstream tag and
commit, with only the portable C backend and the verify entry points compiled
in. Writing a lattice verifier from scratch would repeat the risk below for no
gain. Everything else — SHA-2, HMAC, HKDF, AES-256-GCM, base64, PEM, JSON — is
implemented in this repository.

The mitigation for reimplementation risk is the discipline this SDK family
adopted after a cross-repo audit found the *same* curve-confusion
vulnerability independently present in three of its from-scratch
implementations:

- **Every primitive is pinned to the published vectors for its
  specification** — FIPS 180-4, RFC 2104, RFC 4231, RFC 5869, NIST
  SP 800-38D, NIST CAVP — including the boundary cases short vectors miss.
- **Every protocol gotcha has a negative test**, not just a positive one. A
  signature over the decoded bytes instead of the base64 string must *fail*;
  a signature under another format's context, an empty context, or with the
  context prepended to the message must *fail*; a key whose SPKI prefix names
  another parameter set must be *rejected*; a signature one byte short or long
  must be *refused* before the verifier reads it.
- **Interoperability is verified against another implementation.** The
  vectors in `tests/fixtures/vectors/` are generated by the server's tooling
  with Python `cryptography`, independent of both the server's own signer and
  this verifier; the hardening fixtures are made the same way, and the
  machine files in `tests/fixtures/server-machine-files/` by the server
  itself. ML-DSA signing is randomised, so these are verify-only: a test never
  compares signature bytes. A test that passes
  only against material this code also generated proves self-consistency, not
  interoperability.
- **Every parser that reads untrusted bytes is fuzzed** under ASan and UBSan:
  PEM, base64, JSON, both offline file formats and the offline proof end to
  end. Three
  things have to be true for that sentence to mean anything, and all three
  are now checked rather than assumed: the harnesses are linked against an
  instrumented build (they were not, once, and sat at a coverage counter of 3
  for 43 million executions), each harness reaches the code it claims to
  (one once passed a key of the wrong length and never reached the verifier at
  all), and the runs start from the committed seed corpus
  in `tests/fuzz/corpus/` rather than from empty input.
- **Allocation failures are exercised, not assumed.** An allocator that can
  be made to fail walks every allocation on the offline path and in the
  request builders, failing them one at a time, and asserts that each run
  either produces the real answer or reports running out of memory — never a
  third thing, and never with memory left outstanding. That distinction is a
  security property here and not only a hygiene one: before this walk existed,
  an allocation failure while decoding a proof's signature was reported as a
  proof that did not verify.

## Guarantees the code keeps

- **TLS verification cannot be disabled.** Neither built-in transport exposes
  an option to relax certificate or hostname checking, and neither follows
  redirects — every request address is built by this library from a configured
  host, so a redirect could only come from someone already controlling the
  response, and following one would replay the `Authorization` header wherever
  they pointed.
- **No secret appears in a diagnostic.** No error message contains a licence
  key, token or password. Callers log these.
- **Key material is erased, not just released.** Derived keys, decrypted
  payloads and response bodies go through an erase that the optimiser is not
  permitted to remove.
- **Authenticated decryption verifies before it returns.** AES-GCM's tag is
  checked in constant time, and the decrypted buffer is erased on failure —
  CTR mode necessarily writes plaintext before the tag can be checked, so
  erasing is what makes the contract true from outside.
- **Every caller-supplied length is bounds- and overflow-checked** before use,
  with a 16 MiB cap on any single input. The banned C string functions
  (`strcpy`, `strcat`, `sprintf`, `atoi`) appear nowhere in `src/`.

## Review policy

Changes to `src/crypto/`, `src/checkout/`, `src/proof.c` or `src/http/`
require an adversarial security review before merge, one area at a time. Do
not batch several crypto areas into one review — each covers materially
different primitives, and a reviewer's attention does not divide.

## Verifying a release

Each release from 1.5.1 on attaches a `SHA256SUMS` file and has a build
provenance attestation (GitHub artifact attestations, recorded for the archives
and for `SHA256SUMS`) created by a job separate from the one that built and
attached the archives. With the downloaded files in one directory:

```sh
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c SHA256SUMS (needs every listed file present)
gh attestation verify <archive> --repo tamga-sh/tamga-c
```

A matching checksum shows the archive is the one the release lists; a verified
attestation shows which workflow run and commit produced it. Neither is a
claim that the build is reproducible: the binaries are not bit-for-bit
reproducible across toolchains, so a local rebuild is compared by behaviour
(the test suite, the exported header), not by hash. If you build from source,
the source is what you review.

## What this library does not do

- **It does not sign anything.** There is no signing primitive and no private
  key handling. `tamga_offline_proof_generate()` is a documented
  non-implementation; proofs are issued by the server.
- **It cannot stop a determined attacker from patching your binary.** No
  client-side licensing library can. What it can do is make forging a
  server-issued artefact require the server's private key, and that property
  is what the tests above defend.

## Supported versions

The latest minor release receives security fixes. Given the ABI compatibility
between 1.2.x and 1.3, upgrading is a rebuild rather than a port.
