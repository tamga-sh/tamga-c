# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with
code in this repository.

## Project

`tamga-c` is the official C/C++ SDK for Tamga — licence activation, offline
verification, and machine management. It is a **native C11 library with no
package dependencies**: every cryptographic primitive, the JSON parser, and
the protocol layer are implemented here, and the offline half links against
libc alone.

Protocol source of truth: the Tamga API protocol specification. Where any
other description of the wire format disagrees with it, the specification
wins. The server (`tamga-api`) publishes conformance vectors for every signed
format, and this repository is checked against them directly — see
"Interoperability is verified, not assumed" below.

**Signatures are ML-DSA-87 (FIPS 204, pure) only**, with a context string per
format. The earlier algorithms were removed in the 1.8 line; their scheme enum
values and entry points stay in the frozen ABI and refuse every call by name.
The README's "Upgrading to ML-DSA-87" is the only place the old algorithms are
described.

**History that matters for reading the code:** through v1.2 this repository
was a Rust crate that wrapped `tamga-rust` and exposed it through a
cbindgen-generated header. v1.3 replaced the implementation entirely while
keeping the ABI. If you find a reference to Cargo, corrosion or cbindgen
anywhere, it is stale.

## Architecture

```
tamga-c/
├── CMakeLists.txt          # pure C project; src/sources.cmake holds the explicit source list
├── cmake/                  # warnings, sanitisers, HTTP backend selection, package config
├── include/tamga.h         # THE public ABI, hand-maintained (not generated)
├── src/
│   ├── tamga_api.c         # the public entry points: marshalling and handle ownership
│   ├── tamga_error.c       # the per-thread last-error slot
│   ├── tamga_mem.c         # overflow-checked allocation, DSE-resistant erase
│   ├── util/               # buf, base64, hex, uuid, rfc3339, fingerprint,
│   │                       #   json (parse + two writers), hardware_fingerprint
│   │                       #   + hw_* (readers, SMBIOS/udev/normalise parsers)
│   ├── crypto/             # sha256/512, hmac, hkdf, aes, gcm, ct, and ml_dsa
│   │                       #   (verify-only wrapper over third_party/mldsa-native)
│   ├── checkout/           # pem, cert, claims, license_file, machine_file
│   ├── proof.c             # machine offline proof
│   ├── testing/            # the TEST-ONLY signer (tamga_testing), built only with
│   │                       #   -DTAMGA_ENABLE_TEST_SIGNER=ON; NOT in src/sources.cmake
│   ├── models/validation.c # the 24 validation codes
│   └── http/               # transport seam, curl and winhttp backends, client, endpoints
├── tests/
│   ├── tamga_test.h        # the entire test framework, ~200 lines
│   ├── unit/               # per-module, incl. RFC/NIST known-answer vectors
│   ├── integration/        # offline formats against real fixtures
│   ├── http/               # endpoints via a mock transport, no sockets
│   ├── testing/            # round trips of the test signer through the public verifiers
│   ├── fuzz/               # libFuzzer targets for every untrusted-input parser
│   ├── fixtures/           # committed key material and offline files (see its README);
│   │                       #   server-machine-files/ is the only set this repo did not produce
│   └── c/                  # THE v1.2.2 ABI harness (see its CMakeLists for the one edit)
├── third_party/mldsa-native/ # vendored ML-DSA-87 verifier, verify-only (see its README);
│                           #   tamga_mldsa_testing.c is a SECOND build with signing, for tamga_testing only
├── tools/fixture-generator/ # dev-only: hardening_fixtures.py (Python cryptography >= 48)
└── examples/
```

## Dev commands

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DTAMGA_WARNINGS_AS_ERRORS=ON
cmake --build build
ctest --test-dir build --output-on-failure

# ASan + UBSan -- run this before claiming anything about memory safety
cmake -S . -B build-asan -DTAMGA_C_ENABLE_ASAN=ON && cmake --build build-asan
ctest --test-dir build-asan --output-on-failure

# The zero-dependency claim
cmake -S . -B build-none -DTAMGA_HTTP=none && cmake --build build-none
ldd build-none/libtamga.so       # or otool -L on macOS

# Coverage (gate: 80% lines)
cmake -S . -B build-cov -DTAMGA_C_ENABLE_COVERAGE=ON && cmake --build build-cov
(cd build-cov && LLVM_PROFILE_FILE="$PWD/%p.profraw" ctest)
sh Scripts/check-coverage.sh 80 build-cov

# Fuzzing -- needs a full LLVM clang; Apple's does not ship libFuzzer
cmake -S . -B build-fuzz -DTAMGA_C_ENABLE_FUZZ=ON -DCMAKE_C_COMPILER=$(brew --prefix llvm)/bin/clang
cmake --build build-fuzz
# Start from the committed seeds; copy them aside, libFuzzer writes into the
# directory it is given. Cold-starting a target wastes the run rediscovering
# the file format.
for d in tests/fuzz/corpus/*/; do
    name=$(basename "$d")
    mkdir -p "/tmp/corpus/$name" && cp "$d"* "/tmp/corpus/$name/"
done
for f in build-fuzz/tests/fuzz/fuzz_*; do
    "$f" "/tmp/corpus/$(basename "$f" | sed 's/^fuzz_//')" -max_total_time=60
done

# Style and static analysis. Install the pinned versions first -- CI uses
# exactly these, and clang-format's output differs between major versions, so
# a system clang-format will disagree with the gate.
python3 -m pip install -r requirements-dev.txt

clang-format --dry-run --Werror $(find src include tests examples -name '*.c' -o -name '*.h')
cmake -S . -B build-tidy -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
clang-tidy -p build-tidy $(find src -name '*.c')
```

## GOTCHAS

These are the mistakes that have actually cost this SDK family time. Each has
a negative test; do not remove one to "simplify" a test file.

### The signature covers the base64 STRING, not the decoded bytes

A `.lic` or machine file's signature is computed over the ASCII bytes of the
`enc` field's base64 *text*, never over what that text decodes to. Verify
before decoding. Getting this backwards produces a verifier that rejects every
real server-issued file while looking like a key problem.

Pinned by `tests/fixtures/hardening/lic_signed_over_decoded_bytes.lic`,
which is signed the wrong way round on purpose and must fail.

### The caller's kind picks the ML-DSA context, never the file

Every signature is made under a FIPS 204 context string:
`tamga/license-file/v1`, `tamga/machine-file/v1`, `tamga/offline-proof/v3`,
`tamga/validation-response/v1` (`TamgaSigningContext`, `crypto/ml_dsa.h`).
The licence entry points always verify under the licence context and the
machine entry points under the machine context. The PEM label and `alg` sit
outside the signed bytes, so neither may choose: a label that does not match
the call is `TAMGA_ERR_INVALID_PEM` before anything is verified, and a file
relabelled to match fails its signature, because it was signed under the
other kind's context. `tests/integration/ml_dsa_vectors_test.c` and the
`*_relabelled_*` hardening fixtures pin both directions, and each refusal is
proven to be the context by verifying the same bytes under the right one.

The verifier is mldsa-native's, vendored verify-only; `tamga_mldsa_verify()` is
its one exported symbol (everything upstream is `static`). It is the one
cryptographic primitive not written here, because a lattice verifier is not
something to write from scratch; signing is not compiled at all. A key is the
2614-byte SPKI DER, accepted only with its fixed 22-byte prefix and standard
base64 padding, and a signature is exactly 4627 bytes. Its ~70 KiB of working
buffers are heap-allocated (`MLD_CONFIG_CUSTOM_ALLOC_FREE`), so
`tamga_ml_dsa_87_verify()` returns TAMGA_OK / SIGNATURE_INVALID /
OUT_OF_MEMORY and every caller must pass an allocation failure through as one.
With a key set, every bad signature -- not base64, wrong length, wrong bytes --
goes through `tamga_key_set_verify()` to the one `tamga_key_set_refuse()`
answer. A key is live for signed responses only with `status` exactly
`"active"` and no `retired` member (NUL-safe comparisons throughout).
`third_party/mldsa-native/SHA256SUMS` pins the vendored files; CI checks it.

**The test-only signer (`include/tamga_testing.h`, `src/testing/`).**
`TAMGA_ENABLE_TEST_SIGNER=ON` (default OFF, deliberately not `BUILD_TESTING`)
adds a separate static library `tamga_testing` over `tamga_static`; with it OFF
no target, source or symbol of `libtamga` changes (the shared library is
byte-identical, and a CI job asserts `libtamga.a` still exports only
`tamga_mldsa_verify`). `third_party/mldsa-native/tamga_mldsa_testing.c` is a
second single-TU build of the unmodified vendored sources with key generation
and signing on, namespace `tamga_mldsa_testing_impl`, everything static but
`tamga_mldsa_testing_keypair/_sign`; the randomness comes from the OS CSPRNG in
`src/testing/random.c` and is zeroised after use. Contexts come from the
library's own `tamga_signing_context_string()`, so the signer cannot drift from
the verifier. Never add these sources to `src/sources.cmake`, never let a
shipped target link `tamga_testing`, and keep the README's "never embed a test
public key in a shipped build" warning. Its tests live in `tests/testing/` and
verify only through the public API.

### Canonical JSON sorts keys by UTF-8 bytes

The offline proof's signature covers a canonical serialisation whose object
keys are sorted at every nesting level. Sorting by UTF-16 code units, locale
collation or Unicode canonical equivalence diverges for astral-plane
characters — `tamga-js` shipped that once. The adversarial pair (U+E000 versus
U+10000) is a regression test.

The writer is verified against `serde_json` itself, not against reasoning
about it. Three things that check turned up and that the tests now pin:
exponential form keeps its explicit `+` (`1e+16`, not `1e16`); the
decimal/exponential threshold is ryu's, not printf's `%g`; and `serde_json`'s
*parser* is one ULP off on at least one input, while its writer agrees with
this one given identical bits.

### A `kid` hashes the SPKI DER with SHA-384, and it is never trusted

`kid` = lowercase hex of the first eight bytes of `SHA-384(<SPKI DER>)` —
sixteen characters. Not over the base64 text, and not over the raw 2592-byte
key inside the SPKI; both mistakes yield a well-formed id that matches
nothing. `tests/unit/ml_dsa_test.c` pins the vectors from
`tests/fixtures/vectors/ml_dsa_vectors.json` and both negative forms.

The `kid` in a file or proof is **not signed**, so it decides nothing:

- **Every held key is tried** against the signature before a byte of the
  payload is decoded. When none verifies, the answer is always
  `TAMGA_ERR_SIGNATURE_INVALID`, whose message names the kids the *set* holds
  (`tamga_key_set_refuse`). The unverified payload is never decoded,
  decrypted or parsed to read its `kid` and label the failure — that would
  trust bytes no key vouches for. `TAMGA_ERR_UNKNOWN_SIGNING_KEY` keeps its
  value in the frozen ABI and is no longer produced. A
  `TAMGA_ERR_DECRYPTION_FAILED` therefore always follows a verified signature
  and means the wrong licence key or fingerprint.
- **A fetched set computes each kid itself.** `tamga_signing_key_set_add_json`
  keeps only `algorithm: "ml_dsa_87"` rows, computes the kid from the row's
  key and drops a row whose served `id` differs, counting it in
  `*out_mismatched`. Nothing is ever indexed under a served id.
- **Retired keys verify files and proofs, never responses.** A row with
  `status: "retired"` stays in the set, because files checked out before a
  rotation are still genuine; `tamga_key_set_lookup_live` skips it for signed
  validation responses, which only the active key signs.
- **A licence key cannot fetch the key set.** `GET /signing-keys` needs
  `account.read`, which `Role::LicenseToken` lacks. Embedded clients build the
  set from pinned keys (`tamga_signing_key_set_add_public_key`); see the trust
  anchor rule below.

### The two key derivations are not interchangeable

Both are HKDF-SHA256 over the licence key, with different parameters:

- licence file: `salt = "tamga:license-file-key-v1"`, `info = "license-file"`
- machine file: `salt = "tamga:machine-file-key-v1"`, `info = <fingerprint>`

Swapping them produces code that compiles, looks right and silently decrypts
nothing. `tests/unit/hash_test.c` asserts directly that they never coincide
and that `("ab","c")` does not collide with `("a","bc")`.

`tamga-rust/CLAUDE.md` still describes the licence-file key as "intentionally
not a KDF" over a `naive_key.rs` that no longer exists — that text predates
format v2. The code, `tamga-rust/src/checkout/license_file.rs`, calls
`crypto::hkdf::derive_license_file_key`.

### `alg` is one of two exact strings

Both offline formats accept exactly `base64+ml-dsa-87` and
`aes-256-gcm+ml-dsa-87`, compared whole and length-aware (a JSON string can
carry an interior NUL, so a prefix match would accept
`base64+ml-dsa-87\u0000junk`). Every other string — a suffix, a retired
algorithm, a change of case — is `TAMGA_ERR_UNSUPPORTED_SCHEME` before
the signature is read. `alg` is outside the signature, so it may only
confirm what the caller expects, never select anything.

### An encrypted machine file's payload is dot-separated; a licence file's is not

Same AES-256-GCM primitive, different framing, and assuming one framing for
both breaks the other:

- licence file: `enc = base64(nonce(12) || ciphertext || tag(16))`, one blob
- machine file: `enc = base64(nonce) "." base64(ciphertext || tag)`, two
  halves encoded **separately**

The server's own doc comment at `tamga-api`
`src/shared/crypto/machine_file.rs:59` still describes the machine file as the
single blob, contradicting the code twenty lines below it that calls
`FieldEncryption::encrypt`. That stale comment is why all eight SDKs
implemented the same wrong thing. The licence file really is the single blob
(`license_file.rs`'s own private `aes256gcm_encrypt`), so `license_file.c` is
correct as written — do not "fix" it to match.

This repository's base64 decoder is strict (`TAMGA_B64_REVERSE['.']` is
`0xFF`), so the old single-blob reading failed outright here rather than
working by accident the way it does under CPython's and Node's lenient
decoders, which silently drop the `.` and happen to reconstruct
`nonce||ciphertext` because both halves are multiples of four characters.

Verify, THEN split, THEN decode, THEN decrypt. Nothing parses `enc` before the
signature over the whole `enc` string has verified.

### The machine file's `exp` is signed, and it is enforced

`check_out_machine.rs` builds the signed payload as
`{ "data": <machine>, "meta": <LicenseFileClaims> }` — the same claims struct
the licence file uses, carrying `iat`, `exp`, `jti` and `kid`. Until this was
enforced, a machine file verified forever.

`exp` is optional by design: `ttl` is an `Option`, `exp` is
`#[serde(skip_serializing_if = "Option::is_none")]`, and a checkout with no
ttl produces a file with no `exp` that genuinely never expires. Absence is not
an error. Both formats run the check through `tamga_claims_are_expired()` in
`src/checkout/claims.c` so the 60-second tolerance cannot drift between them.

### The machine file's scheme comes from the caller, never from the file

The caller passes the licence's `scheme`. `TAMGA_SCHEME_ML_DSA_87_SIGN` (and
`NONE`, which means the same, as a NULL scheme does server-side) is the only
one accepted; every retired scheme value is refused by name. Letting the
file select a primitive is algorithm confusion regardless.

### PEM marker checks need a combined-length guard

Matching a prefix and matching a suffix are independent facts: a short enough
input satisfies both while the markers overlap, and the body span computed
from them then has a negative length — which, as a `size_t`, is an enormous
one. The same bug was found and fixed during the security review of this
family's .NET, Java and Swift implementations, where it produced an unexpected
exception type; here it would be an out-of-bounds read.

### tamga-rust rejects a line-wrapped PEM body

Its parser trims only the ends of the body and hands the rest to a strict
base64 decoder. `tamga-swift` and `tamga-java` strip embedded whitespace and
accept either form. This SDK follows the lenient majority, pinned by
`tests/fixtures/hardening/lic_wrapped.lic`.

### A JSON child belongs to its parent only once it has been set into it

`tamga_json_object_set` takes ownership of its `item` whether it succeeds or
fails -- but only of that item. Building `meta`, filling it, and setting it
into `root` last means a failure part-way leaves `meta` owned by nobody, and
the single `tamga_json_free(root)` that every one of these builders ends with
silently leaks it.

Three real leaks of exactly this shape were found in `proof.c` and
`endpoints.c`. The fix is to attach the child to its parent first and fill it
afterwards -- except where insertion order is the wire order, which
`tests/http/endpoints_test.c` pins byte-for-byte; there the child is freed
explicitly on the failure path instead. Do not reorder those keys to make the
ownership tidier.

### An allocation failure is not a malformed file

`tamga_base64_decode_alloc` and `tamga_json_parse` both return NULL for two
unrelated reasons, and reporting the wrong one turns "this machine is out of
memory" into "your licence file is corrupt" -- or, in `proof.c`, into "this
proof is forged". Use `tamga_base64_decode_alloc_why` and
`tamga_json_error_is_out_of_memory` at any boundary that maps to a
`TamgaErrorCode`.

`tests/unit/alloc_failure_test.c` walks every allocation on the offline path
and in three request builders, failing them one at a time -- 943 injections
across five offline operations, plus the request builders -- and asserts each
run either succeeds or returns `TAMGA_ERR_OUT_OF_MEMORY`, with no blocks left
outstanding. Every misreport above was found by it.

The key-set walk is there for a reason of its own: on that path a failed
copy of a key would leave the set short of the key a genuine file needs, and
the caller would read the resulting `TAMGA_ERR_SIGNATURE_INVALID` as a
forgery. The walk asserts that no allocation failure can produce a verdict --
only `TAMGA_OK` or `TAMGA_ERR_OUT_OF_MEMORY`.

### The same over-limit activation is reported two different ways

Creation *does* enforce the licence's limits, and the server's create-time
check runs through the policy's overage strategy. Under a strict strategy
`POST /machines` is rejected with `422 MACHINE_LIMIT_EXCEEDED` (or the core,
memory, disk variant). Under `ALLOW_ACCESS` or `ALLOW_1_25X_OVERAGE` the same
request succeeds and the limit only appears in the following validation as
`TOO_MANY_MACHINES`. Both are live for the same code path, so
`tamga_client_activate_machine()` carries both branches: the create-time one
returns the limit error and issues **no** rollback DELETE (there is no row to
delete), while the overage one still creates, validates and rolls back.
`tamga_validation_code_from_error()` exists so a caller writes one branch
instead of two.

Pinned by `activate_machine_reports_a_creation_time_limit_without_deleting`
and `activate_machine_still_rolls_back_when_the_overage_strategy_allows_the_create`.
Do not delete either — the pair is the point.

### One listing in the machine domain is offset-paginated, and only one

`GET /machines` goes through the server's shared offset paginator
(`tamga-api/src/shared/list_query.rs`): `page[number]`, `page[size]`, and a
`meta.page{number,size,total,totalPages}` object. Every other listing this SDK
calls — components, entitlements, a machine's processes — keeps its own
hand-written keyset query and returns no `meta` at all.

Neither shape fails loudly when confused for the other, which is why both
accessors exist and why each names its own: `tamga_response_next_cursor()`
against a machine listing derives a cursor the route ignores and re-fetches
page one forever; `tamga_response_page()` against a keyset listing returns
false. `the_machine_collection_is_offset_paginated` asserts both directions on
the same response.

M6 found `page[after]` inert on entitlements. This is the same mistake
available in the opposite direction — do not assume a domain paginates one
way because most of it does.

### The server rates the fingerprint; the SDK only reads the rating

`tamga-api` 0.5.2 gives a machine `fingerprint_scheme`, `fingerprint_source`,
`fingerprint_strength` and `fingerprint_below_minimum`, a policy
`fingerprint_min_strength`, and `GET /machines` a `filter[fingerprint_strength]`
(one comma-separated value). `TamgaFingerprintStrength` is the **server's**
spelling (`HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM`, `UNREPORTED`, plus
`UNKNOWN`), not `tamga_hw_strength`, the lower-case label this SDK *claims* in
`metadata.fingerprint` (the server ignores that claim and rates from the source).
Do not merge the two.

- There is no machine struct: the accessors read the response
  (`tamga_response_machine_*_at`) or a verified file handle
  (`tamga_machine_file_fingerprint_*`), both through
  `src/models/fingerprint_strength.c`, so they decode by the same rules.
- All four attributes may be absent -- an older server, and a `.mach` issued
  before it -- and must keep reading as `UNREPORTED` / `NULL` / `false`. An
  unknown level reads as `UNKNOWN` and keeps its string in the raw accessor.
  Never turn an unrecognised or missing value into a failure.
- No ordering on the enum, on purpose: `fingerprint_below_minimum` is the
  server's verdict against the policy's *current* minimum, and flags only.
- The ABI grew additively (a minor, not 2.0): new functions, a new enum, and
  `TamgaListMachinesOptions` versioned by `struct_size` behind
  `tamga_client_list_machines_ex()`. `tamga_client_list_machines()` keeps its
  signature and now calls the `_ex` form. Never add a parameter to the old call.
- The proof and machine-file signatures cover the raw payload bytes, so these
  attributes cannot change what verifies. The signed fixtures for them are
  `tests/fixtures/hardening/mach_fingerprint_*.mach` (this repo's generator);
  nothing self-made goes into `server-machine-files/`.

### `FINGERPRINT_TAKEN` means "already activated", and only sometimes "not yours"

`machines/service.rs` checks fingerprint uniqueness *before* the seat limits,
and its comment says why: checked the other way round, a licence at its limit
answered a routine re-activation with `MACHINE_LIMIT_EXCEEDED`, so an SDK told
the customer to buy seats for a machine they had already licensed. The
conflict is the accurate answer and it means "carry on".

`tamga_client_activate_machine_idempotent()` is that carrying on, and the part
that is easy to get wrong is when it must NOT. The conflict is raised under the
policy's `machine_uniqueness_strategy`, which has three scopes:
`UNIQUE_PER_LICENSE` (the default), `UNIQUE_PER_POLICY` and
`UNIQUE_PER_ACCOUNT`. Under the wider two the machine holding the fingerprint
can belong to a **different licence**, and returning it as "yours" shares one
seat across licences — the exact thing those strategies exist to prevent. So
the lookup is scoped to the licence server-side with `filter[license]`, and a
miss re-raises `FINGERPRINT_TAKEN` unchanged.

Server-side scoping is not a stylistic choice here: `MachineResource` carries
no `relationships` and no licence id, so a machine handed back by the listing
cannot be checked against a licence locally.

Widening the lookup to the account was proposed and is wrong, and the reason
is that all three uniqueness scopes are supersets of "a machine on this
licence with this fingerprint". Every `EXISTS` check in `service.rs` includes
the caller's own licence rows: `UNIQUE_PER_LICENSE` matches `license_id = $2`
directly, `UNIQUE_PER_POLICY` joins licences on the policy this licence
already has, `UNIQUE_PER_ACCOUNT` covers the whole account. So a genuine
re-activation raises the conflict under all three *and* a licence-scoped
lookup finds it under all three.

What an account-wide lookup adds is precisely the cross-licence case — the one
the server refuses on purpose. Returning that machine leaves the caller
heartbeating and checking out a machine its licence does not own, with its own
`machines_count` still zero and no way to notice, because the resource carries
no licence id. An account-wide search is still available as an explicit
diagnostic, `tamga_client_list_machines(client, NULL, fingerprint, ...)`, and
it is deliberately a separate call.

And there is no exact-fingerprint filter to scope with. `filter[q]` is
`ILIKE '%term%'` across `name`, `hostname` and `fingerprint`
(`shared/list_filter.rs`), truncated at 200 characters — a substring search,
not an equality filter. Every candidate it returns is compared in full by
`tamga_machine_page_exact_match`, which reports a failed copy as
`TAMGA_ERR_OUT_OF_MEMORY` rather than as "no match": the caller reads "no
match" as "the fingerprint belongs to another licence", which is a wrong and
unactionable answer to an out-of-memory.

### The heartbeat window is a policy read, never a machine field

`Policy::effective_heartbeat_duration_secs()` is the policy's
`heartbeat_duration` or 600. `tamga_response_heartbeat_window_secs()` mirrors
it, and `heartbeat_duration: null` is the fallback rather than an error — the
field has no `skip_serializing_if`, so it is always on the wire.

`next_heartbeat_at` is not a substitute. It is derived from
`Machine::effective_window_secs()`, which reads a column populated only when
the query joined `policies` — so create, ping-heartbeat and reset-heartbeat
compute it against 600 while check-out, generate-offline-proof and the machine
reads compute it against the policy. Two responses for one machine, seconds
apart, disagree, and a scheduler naturally calls the wrong one. Reported
upstream.

Two further things that are not the window: `require_heartbeat` defaults to
false and the cull job early-returns when it is, so a default policy culls
nothing; and a licence key cannot read `/policies/{id}` at all
(`Role::LicenseToken` has no `policy.read` — see below), so the window comes
from `GET /licenses/{id}/policy`.

### `PATCH /machines/{id}` is a write whose response can still say `DEAD`

The contract's write-vs-read rule — a response the server builds off a write
it just performed can never report `DEAD`, because the status is derived from
the timestamp that write set — has a counterexample, and it is the update
route. `queries::update`'s `UPDATE … RETURNING` never touches
`last_heartbeat_at`, so the status is judged against a timestamp this write
did not set and `DEAD` is reachable; and the statement does not join
`policies`, so `next_heartbeat_at` falls back to 600 seconds the way the ping
routes do.

The durable form of the rule is narrower than "write": a response is only
guaranteed not to say `DEAD` when the write it was built from set
`last_heartbeat_at` itself. Ping, reset and create qualify. PATCH does not.

### An artifact download must never be allowed to follow its redirect

`GET /artifacts/{id}/actions/download` answers `303 See Other` to a short-lived
presigned URL on the object store. A client that follows that redirect with the
request's `Authorization` header still attached hands the licence key to the
storage host.

⚠️ **Measured, not assumed**, and measured per auth kind -- a rule about one
credential is not a rule about another. Driving this repo's own curl transport
at a local 303 server with `CURLOPT_FOLLOWLOCATION` forced to `1`
(libcurl 8.7.1):

| credential | same-origin hop | cross-origin hop |
|---|---|---|
| `TAMGA_AUTH_LICENSE` | **sent intact** | stripped |
| `TAMGA_AUTH_BEARER` | **sent intact** | stripped |
| `TAMGA_AUTH_BASIC_*` | **sent intact** | stripped |
| `TAMGA_AUTH_QUERY_TOKEN` | not sent | not sent |
| **`Tamga-OTP` header** | **sent intact** | **SENT INTACT** |

⚠️ **Read the last row first.** On this libcurl, `Tamga-OTP` -- which carries a
one-time password -- was forwarded **to a different host**, while
`Authorization` was stripped there. The most exposed credential is the one not
called `Authorization`, which is the opposite of where attention naturally
goes.

⚠️ **Do not turn that into a rule.** "Platforms protect the header *named*
`Authorization`, not credentials by nature" is the obvious generalisation, it
was proposed across this SDK family on four measurements, and the fifth broke
it: one runtime strips a directly-set `Cookie` cross-origin. Five runtimes,
five distinct behaviours, no surviving rule. The table above is data about one
libcurl build, not a prediction about any other stack.

The only claim that survived every measurement is the negative one: **you
cannot know what a redirect forwards without watching it.** Which is the whole
reason the design here does not depend on the answer. When adding any header
that carries a secret, assume it is forwarded until you have measured
otherwise -- not because a rule says so, but because no rule does.

The query-token form leaks by neither route -- the `Location` replaces the URL
and the `?token=` goes with it. There is no cookie credential here. The
`Authorization` leak needs a same-origin redirect (what `s3_endpoint` +
`s3_force_path_style` produce when storage is on the API's own origin); the OTP
leak needs no such thing.

Also measured: non-GET requests go out through `CURLOPT_CUSTOMREQUEST`, so a
followed `303` was re-sent as **POST** rather than converted to GET as 303
requires -- a POST carrying an OTP would be *replayed* against the redirect
target.

`CURLOPT_UNRESTRICTED_AUTH`'s default has also varied across libcurl versions.
Re-measure before relying on any of this.

At the shipped `FOLLOWLOCATION` of `0` no redirect is followed at all, so the
question does not arise; `transport_winhttp.c` sets
`WINHTTP_OPTION_REDIRECT_POLICY_NEVER` for the same reason (WinHTTP follows by
default, so that one is a correction). But a transport registered through
`tamga_client_set_transport()` is the caller's own stack and most follow out of
the box, so `tamga_client_get_artifact_download_url()` sends `?redirect=false`
unconditionally and exposes no parameter for asking otherwise. Pinned by
`the_artifact_download_never_asks_for_the_redirect`.

A second reason holds whatever a transport does about headers: following
streams the artifact's **bytes** into the capped response buffer
(`TAMGA_TRANSPORT_FAIL_OVERSIZED`) before anything can reject them, and a real
artifact routinely exceeds any sane cap.

The bytes themselves are fetched by `src/http/download.c` through a separate
streaming callback (`TamgaHttpTransport.download`, or the caller's
`tamga_client_set_download_transport()`), which sends no header of this library,
follows nothing and never puts the URL into an error message. Nothing is
reported as success before size and checksum match.

The installation identity and heartbeat sequence (`src/http/installation.c`)
share one caller-stored record; the sequence is only sent for the machine it was
issued to, and the boot nonce is never persisted.

Three more things about that surface:

- **`created`/`updated`, not `createdAt`/`updatedAt`.** `ArtifactAttributes` is
  `rename_all = "camelCase"` -- which really does make the neighbouring field
  `redirectUrl` -- but carries explicit `#[serde(rename)]` attributes overriding
  the container rule for exactly those two (`artifacts/serializer.rs:20,34-37`).
  Applying one rule to the whole resource compiles, runs and reads nothing.
- **A `403` on the download is not necessarily an auth problem.** The handler
  runs the owning release through `releases::service::enforce_release_access`
  on top of the permission, so a caller holding `artifact.download` is still
  refused a release its licence is not entitled to. That gate is on the
  download action **alone** -- `list_artifacts` and `get_artifact` check the
  permission only, so metadata that reads perfectly well can still refuse its
  bytes.
- **Read and download are the whole surface.** `Role::LicenseToken`
  (`shared/authz/mod.rs:241-268`) carries `artifact.read` and
  `artifact.download` and none of create, update or delete. An SDK offering
  publication would only be offering a 403. Note that only `artifact.download`
  (`:265`) was granted by `e6d317b` -- `artifact.read` (`:264`) predates it, so
  the listing and metadata read were always reachable and merely had no SDK
  method. Only the bytes were ever a 403.

### The curl handle is confined to http and https

`tamga_curl_restrict_protocols()` sets `CURLOPT_PROTOCOLS_STR` to `http,https`
(falling back to `CURLOPT_PROTOCOLS` below libcurl 7.85), checked rather than
discarded like the TLS-verification options beside it.

⚠️ **This was measured to matter.** With the option removed, driving the
transport at `file:///tmp/<a file>` on libcurl 8.7.1 **succeeded** and returned
the file's contents as `response->body`; with it set the same call fails, while
an `http://` control still succeeds. libcurl speaks `file:`, `scp:`, `ftp:` and
`gopher:` and will attempt whatever scheme the URL names.

Nothing builds a curl URL from a server-supplied value today --
`tamga_client_compose_origin()` prepends `https://` to anything not already
beginning `http://` or `https://`, and `CURLOPT_FOLLOWLOCATION` is `0` so no
`Location` can introduce one. Both are one edit away from being untrue, and the
failure is a local-file read driven by a remote value, handed back as a
response body. A sibling SDK found its own "is this an absolute URI" check
accepting `/relative/path` and `C:\x\y` as `file:` URIs.

⚠️ **Both branches of the version guard were proved, not assumed.**
`CURLOPT_PROTOCOLS_STR` arrived in 7.85.0, so the `#else` uses the deprecated
`CURLOPT_PROTOCOLS` bitmask -- and a guard that silently does nothing on an
older build reads as protection in review and is absent at runtime. The
fallback branch was forced on (`#if 0`) and re-measured: it also refuses
`file:` and still allows `http:`. The setopt result is checked rather than
discarded, so an unsupported option fails the request instead of quietly
widening it.

There is deliberately **no unit test** for any of this: `transport_curl.c`
needs a live handle, and this repo's rule is that a fake test for it would
measure nothing. It was verified with throwaway probes instead, both branches
and both directions.

### A fingerprint is canonicalised, never generated

`tamga_fingerprint_compute()` takes caller-chosen labelled components and
returns `lowercase_hex(SHA-256(canonical))`. It deliberately does **not** read
hardware identifiers, and must not grow the ability to: what identifies a
machine is a product decision -- a cloned VM template shares them, a container
has none, a replaced motherboard changes them -- and no default is right for
both a desktop application and a Kubernetes sidecar. Reading the machine is a
separate, opt-in call (`tamga_hw_fingerprint_detect`, see "Hardware
fingerprints" below) that uses this function for the hashing and nothing else.

What it does fix is measured: all eight SDKs sent the caller's string byte for
byte, and the server stores `fingerprint TEXT NOT NULL` with no length limit,
no `CHECK` and no normalisation, unique per `(license_id, fingerprint)`. So
`"ABC-123"`, `"abc-123"` and `" ABC-123 "` were three seats.

⚠️ **Values are NOT Unicode-normalised, and that is a constraint rather than an
oversight.** NFC here would mean ICU or hand-rolled Unicode tables inside a
library whose defining property is having none, and a rule the eight ports
cannot implement identically is worse than no rule: one machine would get two
fingerprints depending on which SDK the application used. Every rule is
ASCII-only for that reason. Do not "improve" it with a normalisation step.

⚠️ **The sort is over unsigned bytes.** `memcmp`, `strcmp` and `strncmp` are
all specified to compare as `unsigned char` (C11 7.24.4p1), so the library
functions are safe -- the trap is a hand-rolled `a[i] - b[i]` over plain
`char`, which on a signed-char target orders every byte above `0x7F` before
every ASCII one and fingerprints the same machine differently on ARM than on
x86. `src/util/fingerprint.c` uses `memcmp`, and
`the_sort_compares_bytes_as_unsigned` pins the ordering that the published
single-component `non_ascii_value` vector cannot reach.

⚠️ **Rejections are never repairs.** Stripping a control character or
deduplicating a repeated label maps two different inputs onto one canonical
string -- two machines, one seat, the mirror image of the defect above. All
eight `rejected` cases in `tests/fixtures/fingerprint/fingerprint.json` return
`TAMGA_ERR_INVALID_FINGERPRINT_COMPONENT`.

The vectors were produced outside this SDK family. In the file the separator is
written as the literal text `<US>` for diffability; the byte hashed is `0x1f`.

### Hardware fingerprints: one source, opt-in OS ids, never a raw value

`tamga_hw_fingerprint_detect()` (contract: `docs/plans/2026-12-02-hardware-fingerprint/`
in the SDK workspace, scheme `tamga-hw-v1`) reads ONE hardware identifier and
hashes it as `tamga_fingerprint_compute([scheme, ns, source, value])`. The rules
that are easy to break:

- **Three layers.** Readers (`hw_linux.c`, `hw_windows.c`, `hw_macos.c`) turn a
  source into a normalised value or a reason; the pure parsers (`hw_smbios.c`,
  `hw_udev.c`, `hw_normalise.c`) take bytes and are compiled -- and fuzzed -- on
  every platform; the orchestrator (`hardware_fingerprint.c`) applies the order,
  the pin and the opt-in. `hw_linux.c` is plain POSIX and compiles on macOS too,
  because its tests run it against a fake tree; only the dispatch decides
  whether it is used for real.
- **Native calls live in exactly one file per platform**, each block with a
  `SAFETY:` comment. The Windows and macOS files are compiled only on their OS
  and only with `TAMGA_HARDWARE_FINGERPRINT=ON`.
- **No subprocess, no `PATH`, no raw value outside the reader.** A raw value
  lives in a `TamgaHwValue` or a local buffer and is wiped with
  `tamga_secure_zero()` before the function returns. Nothing a reader read may
  appear in an error message, a report or a log -- `hw_detect_test.c` has a
  reader that leaves a secret in its output buffer to prove it.
- **The default Linux order never uses SMBIOS** (root-only), so a root run and a
  user run agree. SMBIOS on Linux is reachable only by pinning.
- **An OS-install id is opt-in**, and pinning it without the opt-in is an
  error, not a quiet skip.
- **A plain string fingerprint is stamped custom.** `tamga_client_activate_machine()`
  and `_idempotent()` keep their signatures but add
  `metadata.fingerprint = {"scheme":"custom"}` and refuse a caller's own
  `fingerprint` key before any request (owner decision, a behaviour change that
  the release notes must say). `tamga_client_create_machine()` stays raw.
  `tamga_client_activate_machine_hw()` stamps the detected claim through the same
  `tamga_activate_machine_with_options()` core, which stamps nothing itself.
- **No suppression for the Linux reader's feature macro.** `hw_linux.c` needs
  `_XOPEN_SOURCE=700` under glibc's strict `-std=c11` (`realpath` is XSI); it is
  given to that one file by `tamga_configure_hardware()` per target directory.
  Any target that compiles the file must call that function. Do not put the
  `#define` back in the source: its reserved spelling is a clang-tidy finding.
- **A result's claim is bound to its value.** `tamga_hw_fingerprint.binding`
  covers value, source and strength; `tamga_hw_activation_options()` refuses a
  struct that detect did not produce or that was edited afterwards, so the
  `metadata.fingerprint` claim cannot go stale. Tests that build one by hand call
  `tamga_hw_fingerprint_bind()`.
- **The result structs are versioned.** `tamga_hw_fingerprint` and
  `tamga_hw_report` start with `struct_size` (set by their `_init`) and end with
  reserved bytes; the library builds full-size locals and copies at most the
  caller's `struct_size`. `tamga_hw_attempt.os_error` carries the errno /
  `GetLastError` behind an io-error or permission-denied (a number, never a path);
  readers hand it back in `TamgaHwValue.os_error`. `abi_surface_test.c` pins the
  layouts.
- **The activation calls check their arguments in `create_machine`'s order BEFORE
  the options are parsed** (`tamga_activate_precheck`), so stamping can never change
  which error a bad call gets; a blank `options_json` is still INVALID_JSON. A
  non-object `metadata` is refused up front and `metadata: null` counts as none.
- **Values are heap-allocated to their exact length and wiped when freed**
  (`TamgaHwValue`); a single sysfs file is capped at 64 KiB (io-error beyond), the
  mountinfo and the udev record are uncapped, and nothing caps a value.
- **No size limit on what the disk walk reads** (mountinfo, the udev record):
  a cap silently drops a busy host to a weaker source. Fields are split on the
  ASCII space byte only. Every maj:min is validated before it becomes a path.
- **Firmware and kernel bytes are untrusted.** Every offset and length in the
  SMBIOS walker, the `RSMB` header, the storage descriptor and the sysfs walk is
  checked against the buffer actually received; `tests/fuzz/smbios_fuzz.c`
  drives the walker and the header split.

The shared vectors live in `tests/fixtures/hardware-fingerprint/`, a byte-for-byte
copy (see its `PROVENANCE.md`; verify with `shasum -a 256 -c MANIFEST.sha256`).
**Never edit them**: a change bumps the scheme string and needs the plan owner.
`tests/unit/hw_vectors_test.c` and `hw_linux_tree_test.c` iterate the files, so a
new case needs no test edit; the Linux trees are skipped on Windows (symlinks, `:`
in names). The Windows SMBIOS walker and buffer parsers (`hw_smbios.c`,
`hw_winbuf.c`) are portable on purpose, so they run on every OS and under the
fuzzer; `tests/fuzz/corpus/smbios/` is those vectors as bytes.

### The permission a licence key has decides which read route works

`Role::LicenseToken::default_permissions()` (`shared/authz/mod.rs`) is the
whole list a licence-key credential gets. It carries `license.read`,
`machine.read`, `machine.update`, `process.read`, `process.delete` and
`component.*` — so the reads and the disposal added in 1.3.x work — and it
does **not** carry `policy.read`. `GET /policies/{id}` is therefore a `403`
for every licence key, and `GET /licenses/{id}/policy` returns the identical
resource through a permission it does have.

Separately, `require_license_scope` — the check that confines a licence key to
its own licence — is applied to validate, quick-validate, validate-key and
check-out, and **not** to `get_license` or `get_license_policy`. One licence
key can read every licence in the account by id, and `attributes.key` is the
plaintext key. Reported upstream; the SDK's obligation is to not describe that
surface as scoped. Do not "simplify" the warnings on those two entry points.

The same is true of every machine route: `require_license_scope` is applied to
none of them, and a licence key carries `machine.read`, `machine.update` and
`machine.delete`. So a licence key can read, PATCH and DELETE any machine in
the account by id. Also reported upstream, and also not something the docs may
imply is scoped.

### Licence-key authentication is off unless the policy opts in

`authentication_strategy` defaults to `TOKEN`, and `NONE` refuses licence keys
too, so `TAMGA_AUTH_LICENSE` answers `401 LICENSE_NOT_ALLOWED` on a default
policy. It is a provisioning precondition, not a bad key and not a transient
error, which is why it has its own code rather than collapsing into
`TAMGA_ERR_UNAUTHORIZED` and inviting a re-prompt. `LICENSE_SUSPENDED` and
`LICENSE_EXPIRED` arrive the same way, also as 401.

Separately, `reset-heartbeat` and `generate-offline-proof` are role-gated
above a licence key and always answer `403` to one, whatever its permissions.

### The error enum grows, and error-code JSON `status` is a string

New `TamgaErrorCode` values are appended as the server widens its error
vocabulary. Consumers must carry a `default:` case; `tests/c/
abi_surface_test.c` pins the first and last value of each appended block so an
insertion into the middle fails the build rather than silently renumbering.

When writing a test fixture for a JSON:API error document, `status` is the
**string** `"422"`, not the number. The mapping reads `code` and never
`status`, which is exactly why the real shape has to be in the test — nothing
would fail if it drifted.

### The clock is a security input

`tamga_time_now_unix` returns `bool`. The licence-file expiry check is
`now - skew > exp`, so any substituted value on a clock-read failure -- 0
especially -- makes every expiry check pass and returns `TAMGA_OK`. An earlier
version returned 0 while its own comment claimed to fail closed.

### A valid signature is not a verdict about THIS product, machine or moment

An account has one signing-key set for every product it sells, so a `.lic` of
product A verifies in product B unless the caller says which product it is.
The 2026-11 hardening added the way to say so, and the checks below are
**always on** in the older entry points too, because defaults that leave them
off are how the gap shipped:

- a plain `.lic`'s signed `key` is compared (constant time) with the licence
  key the caller passes -- `TAMGA_ERR_LICENSE_KEY_MISMATCH`;
- a machine file's signed `fingerprint` is compared with the caller's for
  plain AND encrypted files -- `TAMGA_ERR_FINGERPRINT_MISMATCH`. A signed
  payload with none fails the same way;
- `meta.iat` more than 60 s ahead of the clock is `TAMGA_ERR_FILE_NOT_YET_VALID`.
  It is why test clocks must sit at or after a fixture's `iat - 60`: the old
  "a clock before every expiry" (0) now fails, by design;
- the `_ex` checks run in a fixed order -- signature, encryption, decode,
  shape, key, **product / policy**, then iat/exp, licence state, entitlements --
  and only the later ones hand the licence back, so an expired file of another
  product is `PRODUCT_MISMATCH`, never a grace-period candidate;
- a licence's signed `suspended` / `expiry` are enforced (`..._LICENSE_SUSPENDED`,
  `..._LICENSE_EXPIRED`). Those two and `TAMGA_ERR_EXPIRED` return the verified
  file ONLY from the `_ex` entry points; the older ones promise a NULL handle on
  every failure and `tests/c/` pins that.

`policy_id` / `product_id` (licence) are required by the licence `_ex` entry
point only. `license_id` / `policy_id` (machine) are required by EVERY public
machine-file entry point, old and new -- the server has signed them since
2026-09-06, and an older cached `.mach` must be checked out again. There is no
internal path that skips the requirement: the real server fixtures in
`tests/fixtures/server-machine-files/` carry the ids and go
through the public `tamga_machine_file_verify_ex()` (tests use
`tests/machine_verify.h`). The id-less and otherwise malformed machine files
are `tests/fixtures/hardening/mach_*`. The older licence entry points do not
require `policy_id` / `product_id`.

**The trust anchor rule.** A key set fetched at runtime is only trustworthy in
a backend the vendor controls; an installed application verifies against keys
compiled into its build and never merges fetched keys into them. The README
and the doc comments of `tamga_signing_key_set_add_json()` and
`tamga_client_list_signing_keys()` say so and `tests/unit/docs_test.c` fails if
they stop. Do not write "fetch the set again" as advice for a client.

**Signed validation responses** (`response_signature.c`) are checked against
`tests/fixtures/vectors/response-signature.json` (version 4, 11 cases), copied
from the contract's generator; so is `offline-proof-v3.json`. Never edit those
files here. The signed reply travels in the body,
`{"meta":{"signed":{"body","content_digest","signature_input","signature"}}}`,
parsed strictly (no repeated keys), and only the decoded `body` is ever handed
back -- never the unsigned envelope. The reply is bound to the REQUEST body: a request with a body gets
the five-component `Signature-Input` and a sixth base line, recomputed from the
exact bytes this client sent (never read from the reply); one without gets the
four-component form; the other form either way is `RESPONSE_SIGNATURE_INVALID`.

**`activate_machine` does not fail open.** Any verdict that is not VALID (except
`HEARTBEAT_NOT_STARTED`, which keeps the fresh machine) deletes
the machine it just created and returns a typed error; a failed delete is
`TAMGA_ERR_ACTIVATION_ROLLBACK_FAILED`. The five over-limit verdicts keep their
documented older shape (`TAMGA_OK` with the verdict, deleted only on
`auto_delete_on_overage`).

## Conventions

**The ABI is frozen.** Every signature in `include/tamga.h` that shipped in a
release stays byte-identical, including the `uintptr_t` length parameters that
are the wrong type for a length. Enum values are appended, never renumbered.
`tests/c/` holds the v1.2.2 harness as the proof; `tests/c/
abi_surface_test.c` asserts every frozen number at compile time.

The one edit ever made to that harness is in `test_machine_file.c`, and it did
not touch the ABI: the machine file it shipped with is offline format v1,
which is now refused, so the assertion changed from "this verifies" to "this
is refused". The original bytes are still in the file as the negative case.
Internal headers under `src/` are not part of this promise.

**Errors.** Every public entry point clears the thread's error slot on entry,
so `TAMGA_OK` always means `tamga_last_error_message()` returns `NULL`. The
free functions are the exception — they cannot fail, and clearing there would
erase a message the caller is about to print. No message ever contains a
licence key, token or password.

**Ownership.** One `_free` per handle; one `tamga_string_free` for every owned
`char *`. Double-free is documented undefined behaviour and intentionally
unguarded — a guard hides the caller's bug rather than fixing it.

**No `strcpy`, `strcat`, `sprintf` or `atoi` in `src/`.** Every growable byte
sequence goes through `util/buf.c`; every length computation goes through the
checked arithmetic in `tamga_mem.h`.

**Sticky-failure buffers are safe because detaching checks.** `TamgaBuf`
absorbs an allocation failure into a flag rather than returning at every
append, and both detach functions refuse a failed buffer. A caller cannot
receive truncated output without having ignored a NULL.

## Testing

**Coverage gate: 80% lines**, enforced in CI. `src/http/transport_curl.c` sits
far below that on purpose — it needs a live server, and a fake test for it
would measure nothing. Do not write one.

**Every crypto primitive is pinned to published vectors**, and every gotcha
above has a *negative* test. A positive test proves the happy path works; only
the negative one proves the check is there.

**Fuzzing needs three things to mean anything**: the harnesses must be built
against an instrumented library (`tests/fuzz/CMakeLists.txt` records what
happened when they were not -- 43M executions at a coverage counter of 3),
each harness must actually reach the code it names (`machine_file_fuzz.c`
once passed one key length for four schemes and so never reached three of
them), and the
seed corpus in `tests/fuzz/corpus/` must be used (measured: `cov: 455` cold
versus `cov: 1221` seeded, same 30 seconds).

**Whitebox tests compile the module under test instead of linking it**, via
`tamga_add_whitebox_test`. That is how `fingerprint_sort_test.c` reaches
static helpers and how `alloc_failure_test.c` substitutes an allocator,
without either putting a test-only symbol in the library.

**Interoperability is verified, not assumed.** `tests/fixtures/vectors/` is
copied byte for byte from `tamga-api`'s conformance vectors (generated with
Python `cryptography`, an ML-DSA implementation independent of the one
vendored here); its README records the commit and SHA-256 of each file.
`tests/fixtures/server-machine-files/` came from the server's own encoder.
ML-DSA signing is hedged, so a regenerated signature never equals a committed
one: verify, never compare bytes. The hardening fixtures are this
repository's (`tools/fixture-generator/hardening_fixtures.py`, fixed seeds)
and exist for the caller-expectation checks the server does not produce on
demand; they are not a format oracle.

**And self-consistency is not enough — it once hid a two-year bug**: every
machine file this repository generated was a format the server never
emitted, because the generator shared the verifier's misreading. **Do not
generate a machine-file fixture here as proof of the format.** Ask for one
from the server's encoder.

Note that those server fixtures were issued with a one-hour ttl, so a test
that verifies one against the wall clock starts failing an hour later. Use
`tamga_machine_file_verify_ex()` with `now_unix` set to the file's own signed
`iat` (or `exp`), as `tests/machine_verify.h` does.

**`src/crypto/`, `src/checkout/`, `src/proof.c` and `src/http/` require a
`security-reviewer` pass before merge**, one area per review.

## Branch and commit convention

Branches: `feat/*`, `fix/*`, `chore/*`, `refactor/*`, `docs/*`
Commits: [Conventional Commits](https://www.conventionalcommits.org/).
release-please reads this history to compute the next version and to rewrite
the four places the version appears (`CMakeLists.txt`, `include/tamga.h`, and
both `vcpkg.json` files) — an inaccurate commit type skips a release entirely,
and a `!` where none belongs forces a major.
