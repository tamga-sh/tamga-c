# tamga-c

The official C/C++ SDK for [Tamga](https://tamga.sh) — licence activation,
offline verification, and machine management.

**No dependencies.** The offline-verification half of this library links
against the C standard library and nothing else: no OpenSSL, no libsodium, no
JSON library, no build-time toolchain beyond a C11 compiler and CMake. The
HTTP half needs a transport, which is either an operating-system component
(WinHTTP on Windows, libcurl elsewhere) or one you supply.

---

## What it does

**Offline, with no network access at all:**

- verify and decode a `.lic` licence file (Ed25519, optionally AES-256-GCM encrypted)
- verify and decode a machine file across all four signing schemes
- verify a machine offline proof
- derive the two AES keys those formats use
- survive a signing-key rotation: verify a file against the key its own `kid`
  claim names, from a set of keys you already trust

**Over HTTP:**

- validate a licence by key or by id, with or without a scope
- check in, and check out `.lic` and machine files
- register, activate, heartbeat, read, update and delete machines
- re-activate a machine that already holds a seat, without an error
- detect a hardware fingerprint for this machine, with no process spawned
- read a licence, and the policy behind it
- generate an offline proof
- register, list and dispose of components and processes
- list and query entitlements, including a `meter` entitlement's own cap and
  running count, and increment/decrement/reset that count
- ask whether a newer release is available
- read the account's signing keys, retired ones included
- probe the server's health, for when nothing else works

Everything the [Rust reference SDK](https://github.com/tamga-sh/tamga-rust)
exposes is here.

---

## Install

### CMake FetchContent

<!-- x-release-please-start-version -->
```cmake
include(FetchContent)
FetchContent_Declare(tamga
    GIT_REPOSITORY https://github.com/tamga-sh/tamga-c
    GIT_TAG        v1.6.0)
FetchContent_MakeAvailable(tamga)

target_link_libraries(your_app PRIVATE tamga::tamga)
```
<!-- x-release-please-end -->

### find_package

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix /usr/local
```

```cmake
find_package(tamga 1.3 REQUIRED)
target_link_libraries(your_app PRIVATE tamga::tamga)
```

### Release archives

Each release attaches a per-platform archive containing the built library, the
header, and the CMake package files. Linux x86_64 and aarch64, macOS
universal, Windows x86_64.

Releases from 1.5.1 on also carry a `SHA256SUMS` file and a signed build
provenance attestation for every archive and for `SHA256SUMS` itself. To check
a download, with the files in one directory:

```sh
sha256sum -c --ignore-missing SHA256SUMS     # macOS: shasum -a 256 -c SHA256SUMS (needs every listed file present)
gh attestation verify tamga-c-linux-x86_64.tar.gz --repo tamga-sh/tamga-c
```

The first proves the archive is the one the release lists; the second proves
it was built by this repository's release workflow from the tagged commit. The
attestation says where an archive came from, not that it is free of defects.
The binaries are **not** bit-for-bit reproducible across toolchains, so
rebuilding from source with a different compiler or linker will not reproduce
an archive's checksum; verify the download, do not expect to rebuild it.
Releases before 1.5.1 have no `SHA256SUMS` or attestation.

### vcpkg

`vcpkg-port/` holds a portfile for registry submission.

---

## Quick start

Validate a licence at startup:

```c
#include <tamga.h>

TamgaClient *client = NULL;
TamgaResponse *response = NULL;

tamga_client_new("<account-id>", "api.tamga.sh", &client);
/* Licence-key auth needs the policy's authentication_strategy set to LICENSE
   or MIXED -- the default TOKEN answers 401 LICENSE_NOT_ALLOWED. */
tamga_client_set_auth(client, TAMGA_AUTH_LICENSE, "<licence-key>", NULL);
/* Say which product this build is. Without it, a licence key of ANY product
   the account sells validates here. */
tamga_client_set_product_id(client, "<product-id>");

if (tamga_client_validate_by_key(client, "<licence-key>", NULL, &response) == TAMGA_OK) {
    if (tamga_response_validation_is_valid(response)) {
        /* Valid FOR THIS PRODUCT: the call above sent scope.product, and the
           client refuses an answer naming another one on its own. Valid is
           still only the start -- read the checklist below before you trust
           it with anything that matters. */
    } else {
        printf("not valid: %s\n", tamga_response_validation_code(response));
    }
} else {
    /* The check could not be made -- a network failure, not a verdict.
       Treating this as "invalid" is how a licensing system locks out a
       paying customer on an aeroplane. */
}

tamga_response_free(response);
tamga_client_free(client);
```

Verify a licence file with no network access:

```c
TamgaLicenseFile *file = NULL;
TamgaVerifyOptions options;

tamga_verify_options_init(&options);
options.expected_product_id = "<product-id>";   /* the file must be for THIS product */
options.require_encrypted = true;
options.require_expiry = true;

/* pubkey is your account's 32-byte Ed25519 public key, embedded in your
   binary. licence_key decrypts the file. */
TamgaErrorCode code =
    tamga_license_file_verify_ex(pem, pem_len, pubkey, NULL, licence_key, &options, &file);

if (code == TAMGA_OK) {
    const char *product = tamga_license_file_product_id(file);
    (void)product; /* the typed accessors and the raw payload are on the handle */
} else if (code == TAMGA_ERR_EXPIRED || code == TAMGA_ERR_LICENSE_EXPIRED ||
           code == TAMGA_ERR_LICENSE_SUSPENDED) {
    /* Authentic, but not usable as-is -- distinct from a forgery on purpose.
       `file` still holds the verified licence, for an application that keeps
       a grace period; free it either way. */
}

tamga_license_file_free(file);
```

The older `tamga_license_file_verify()` and `tamga_machine_file_verify()` keep
their signatures and still work, but they cannot pin a product, a policy or a
licence; see the checklist.

More in [`examples/`](examples/), including the full activation flow.

---

## Secure integration checklist

A signature proves a file came from your account's signing key. It does not
prove the file is for *this product*, *this machine* or *this moment*, and an
account has **one** signing-key set and one credential namespace for every
product it sells. Work through these in order; `examples/secure_integration.c`
is the whole list as one program that compiles with the library.

1. **Embed the public keys. Never fetch them at runtime.** Compile your
   account's Ed25519 public keys into the build and add them with
   `tamga_signing_key_set_add_public_key()`. A licence key cannot call
   `GET /signing-keys` anyway (it needs `account.read`).

   **Trust anchor rule.** A key set fetched at runtime is only trustworthy in a
   backend the vendor controls. An application installed on a customer's
   machine or site must verify only against keys compiled into its build and
   must never merge fetched keys into that set: doing so lets a rogue host, a
   TLS-intercepting proxy or an edited config inject the attacker's own key and
   sign any licence. Handle rotation by shipping the new public key in a
   release *before* the account rotates, and keep retired keys in the set. Do
   not treat "pinned in the binary" and "fetched from `/signing-keys`" as two
   equivalent options, and do not answer `TAMGA_ERR_UNKNOWN_SIGNING_KEY` by
   fetching the set again -- that advice is for vendor backends only. (The
   fetch functions themselves are unchanged; vendor tooling uses them.)

2. **Verify the licence and its machine file together**, pinned to your
   product, refusing plain files and files that never expire, against a clock
   you trust:

   ```c
   TamgaVerifyOptions options;
   tamga_verify_options_init(&options);
   options.expected_product_id = "<product-id>";
   options.require_encrypted = true;
   options.require_expiry = true;
   options.now_unix = trusted_unix_time(); /* zero is the user's system clock */

   TamgaLicenseFile *licence = NULL;
   TamgaMachineFile *machine = NULL;
   TamgaErrorCode code = tamga_verify_license_and_machine(
       lic_pem, lic_len, mach_pem, mach_len, licence_key, fingerprint, keys,
       &options, &licence, &machine);
   ```

   This also requires the machine file to belong to that licence and policy and
   to be issued for *this* fingerprint. A plain machine file used to ignore the
   fingerprint, so one file worked on every machine it was copied to; that
   comparison is now always on.

3. **Pin the online client to the product** with
   `tamga_client_set_product_id()` (or pass `scope.product` yourself). The
   client then sends it, and also refuses any answer that names another
   product or policy, or none at all -- which is what makes `validate_by_key`
   product-safe against a server that silently drops a scope it does not know.
   A pinned or scoped client validates with `validate_by_key` /
   `validate_by_id`, **never `quick_validate`**: its flat reply names no
   product, so nothing can be asserted on it.

4. **Require signed responses.** `tamga_client_set_response_signing(client,
   keys, true)` asks the server to sign every validation answer and verifies
   it against the same pinned keys: digest, nonce, request path, the digest of
   the request body this client sent (so a relay cannot strip
   `scope.fingerprint` and forward the signed answer to the unscoped call) and
   a `created` time within sixty seconds of the signed `ts`. Without it,
   whatever answers the request can say `valid: true`.

5. **Gate features only on signed data.** Use `required_entitlements` (the
   signed `entitlements` list in the file) or the signed `metadata`. Never the
   `included` entitlement resources of an online response: they are not
   signed.

6. **Offline proofs: use v2, with a nonce and a maximum age.** Put a fresh
   verifier nonce in the `dataset` when you request the proof and require it
   back, and pass an explicit age:

   ```c
   TamgaProofV2Options proof;
   tamga_proof_v2_options_init(&proof);
   proof.expected_account_id = account_id;
   proof.expected_machine_id = machine_id;
   proof.expected_fingerprint = fingerprint;
   proof.expected_dataset_json = "{\"nonce\":\"<the nonce you asked for>\"}";
   proof.max_age_seconds = 24 * 60 * 60; /* or TAMGA_PROOF_MAX_AGE_UNLIMITED, said out loud */
   TamgaErrorCode code = tamga_offline_proof_v2_verify(proof_v2, keys, &proof, NULL);
   ```

   The `v1x0.` proof has no time or licence binding and is deprecated.

### What a file's expiry means

`meta.exp` is capped at the licence's own expiry. There is no server default
ttl: a checkout with a `ttl` expires at `min(now + ttl, licence expiry)`, one
without a `ttl` expires with the licence, and only a licence that has no expiry
checked out without a `ttl` yields a file that never expires. That last case is
deliberate -- an on-premises site that cannot reach Tamga keeps its licence for
the whole term. If you want a bounded offline period, pass a `ttl` to
`tamga_client_check_out_license()` and set `require_expiry`.

### Things this library cannot do for you

- **`http://` hosts.** `tamga_client_new()` keeps an explicit `http://` rather
  than upgrading it, so a client pointed at one sends the licence key in the
  clear. It is there for a local mock server. Production is always `https://`.
- **The clock.** Every expiry check uses `now_unix`, and zero means the system
  clock, which is the user's. The `iat` check refuses a file issued more than
  sixty seconds ahead of it, which catches the clock being rolled back behind
  a file's issue date -- not a clock rolled back inside its validity window.
  For a real grace policy, keep a server-supplied timestamp and pass it.
- **Key retirement.** A key in your set is trusted forever. When an account
  retires a key, ship a release without it once no supported file is signed
  with it; until then it stays, because dropping it locks out every file it
  signed.

---

## Build options

| Option | Default | What it does |
|---|---|---|
| `TAMGA_HTTP` | `auto` | Transport backend: `auto`, `winhttp`, `curl`, `none` |
| `TAMGA_BUILD_SHARED` | `ON` | Build the shared library alongside the static one |
| `TAMGA_C_BUILD_TESTS` | `ON` | Build the test suites |
| `TAMGA_C_BUILD_EXAMPLES` | `OFF` | Build `examples/` |
| `TAMGA_HARDWARE_FINGERPRINT` | `ON` | Compile the platform readers behind `tamga_hw_fingerprint_detect()`; `OFF` drops the Windows and macOS system-library links |
| `TAMGA_WARNINGS_AS_ERRORS` | `OFF` | Promote compiler warnings to errors |
| `TAMGA_C_ENABLE_ASAN` | `OFF` | AddressSanitizer + UndefinedBehaviorSanitizer |
| `TAMGA_C_ENABLE_COVERAGE` | `OFF` | Source-based coverage instrumentation |
| `TAMGA_C_ENABLE_FUZZ` | `OFF` | Build the libFuzzer targets (clang) |

`auto` picks WinHTTP on Windows and libcurl elsewhere when it is found, and
falls back to no backend with a message rather than failing the build.

`TAMGA_HARDWARE_FINGERPRINT` links `iphlpapi` and `advapi32` on Windows and the
IOKit and CoreFoundation frameworks on macOS (all of them part of the OS); with
it `OFF` the functions are still there and every source reports
`not-on-this-platform`. None of these options add a dependency to the library. The one thing a
*contributor* needs beyond a C compiler and CMake is the pinned style and
static-analysis tooling, which CI uses at exactly these versions:

```sh
python3 -m pip install -r requirements-dev.txt
```

clang-format's output changes between major versions, so a system-installed
one will disagree with the gate.

### Opening a pull request

```sh
sh Scripts/mr.sh              # target: main, or the pull request's own base
sh Scripts/mr.sh some-branch  # another target
```

The directory is capitalised. It is the only top-level one that is, and a
lowercase `scripts/` works on macOS only because the filesystem is
case-insensitive — on Linux it fails outright.

This runs the checks CI runs — formatting, build, the full suite, and the
`TAMGA_HTTP=none` build whenever the library itself changed — and only then
pushes. Use it rather than `gh pr create` or `git push` directly: the push is
its last step, not its purpose.

It handles a branch that **already has an open pull request**, which is most
of a branch's life: it runs the same checks and pushes to that pull request
instead of trying to open a second one. It also takes the base branch from the
pull request itself, so a stacked branch does not need the target spelled out
— pass one only to override, and it will refuse if it disagrees with the pull
request rather than guess.

It also **derives the pull-request title** from the branch's commits, taking
the highest semver-relevant conventional type actually present. That is not
cosmetic. This repository squashes, and GitHub writes the PR title as the
squashed commit message — so a branch full of `feat:` work opened under a
`chore:` title lands on `main` as a `chore:` commit, and release-please skips
the release. `MR_TITLE=...` overrides the wording but is refused if its type
would weaken the release; `MR_BODY_FILE=...` supplies a written description.

### An offline-only build

```sh
cmake -S . -B build -DTAMGA_HTTP=none
```

The whole offline surface works; the client entry points return
`TAMGA_ERR_NO_TRANSPORT` until you register a transport. The resulting library
links against libc alone — CI asserts it.

### Your own transport

For an application that already has an HTTP stack, or one that must route
requests through its own proxy or audit layer:

```c
static bool perform(void *user_data, const char *method, const char *url,
                    const char *const *names, const char *const *values,
                    uintptr_t header_count, const char *body, uintptr_t body_len,
                    unsigned int timeout_ms, TamgaHttpResult *result) {
    /* Make the request however you like, then: */
    tamga_http_result_set_status(result, status);
    tamga_http_result_set_body(result, response_body, response_len);
    tamga_http_result_add_header(result, "Retry-After", "5");
    return true;   /* false only if the request could not be made at all */
}

tamga_client_set_transport(client, perform, my_state, NULL);
```

Whatever you build on must verify TLS certificates and hostnames. This library
offers no way to disable that in its own backends and assumes the same of
yours.

---

## Things worth knowing

**Ownership.** Every function returning an owned `char *` pairs with
`tamga_string_free`; every handle pairs with its own `_free`. Never call
`free()` on something this library returned. `tamga_last_error_message()`
returns a *borrowed* pointer valid until the next `tamga_*` call on that
thread — copy it if you need it longer.

**Errors.** `TAMGA_OK` always means `tamga_last_error_message()` returns
`NULL` on that thread. A failing call always sets one. No error message ever
contains a licence key, token or password.

**Offline files expire.** Both a `.lic` file and a machine file carry a signed
expiry, enforced with sixty seconds of clock skew and reported as
`TAMGA_ERR_EXPIRED` rather than as a signature failure — a caller that cannot
tell "expired" from "forged" either accuses the user of tampering when their
trial ends, or treats a forgery as a renewal prompt. A file's `exp` is
capped at the licence's own expiry (see "What a file's expiry means" above);
only a perpetual licence checked out without a `ttl` has no `exp`, and its
absence is not an error unless you set `require_expiry`. Licence files also
enforce the licence's own signed `suspended` and `expiry`, as
`TAMGA_ERR_LICENSE_SUSPENDED` and `TAMGA_ERR_LICENSE_EXPIRED`; the verified
file still comes back with those, and with `TAMGA_ERR_EXPIRED`, from the
`_ex` entry points.

**Offline files are format v2 only.** Both formats' `alg` must end in `+v2`,
and a v1 file is rejected with `TAMGA_ERR_UNSUPPORTED_SCHEME` and no fallback.
In v1 the expiry lived outside the signature, and the encryption key came from
zero-padding the licence key rather than from HKDF.

**The client's clock is the user's clock.** For a stricter offline grace
period, keep a server-supplied timestamp and check the file's expiry against
that instead of the system clock.

**A rotated signing key does not have to lock anyone out.** When an account
rotates its Ed25519 key, a file checked out *before* the rotation is still
authentic — but against the one key an application has embedded it fails with
exactly the error a forged file produces. Verify through a key set instead and
the two become different answers:

```c
TamgaSigningKeySet *keys = NULL;
tamga_signing_key_set_new(&keys);

/* Keys you pin in your own binary. Their kid is computed locally, so this
   needs no network -- which matters, because a licence-key credential is
   refused GET /signing-keys outright. */
tamga_signing_key_set_add_public_key(keys, current_key_b64);
tamga_signing_key_set_add_public_key(keys, previous_key_b64);

TamgaLicenseFile *file = NULL;
switch (tamga_license_file_verify_with_key_set(pem, pem_len, keys, NULL, &file)) {
case TAMGA_OK:
    break;
case TAMGA_ERR_UNKNOWN_SIGNING_KEY:
    /* Not a forgery. This build predates a rotation: tell the user to
       update. Do not fetch a key set to "fix" it -- see the trust anchor
       rule in the checklist above. */
    break;
case TAMGA_ERR_SIGNING_KEY_NOT_PUBLISHED:
    /* This account never published an Ed25519 public key, so no key set can
       ever match. */
    break;
case TAMGA_ERR_SIGNATURE_INVALID:
    /* The kid resolved and the signature still failed. Refuse the file. */
    break;
default:
    break;
}
```

A `kid` is `SHA-256` of the public key's **base64 string** — not of the 32
bytes it decodes to — truncated to eight bytes and hex-encoded.
`tamga_signing_key_id()` computes it, and `tamga_signing_key_set_add_public_key()`
does so for you. (A vendor backend's key set fetched with
`tamga_client_list_signing_keys()` is indexed by the served `kid` instead; that
is for backends the vendor controls, not for an installed application.)

⚠️ Two limits, both the server's. `GET /signing-keys` needs `account.read`,
which a licence key does not carry, and there is no second route to the same
resource — so an embedded client cannot fetch the key set at all, and should
not want to (see the trust anchor rule). And a machine file signed under an RSA or ECDSA scheme cannot be matched by
`kid` at all: the server computes that claim from the account's Ed25519 key
whatever scheme signed the file. Those get
`TAMGA_ERR_KEY_ID_NOT_APPLICABLE`; verify them with
`tamga_machine_file_verify()`. Nothing is lost, because only the Ed25519 key is
ever rotated.

**An empty key set was a healthy account — on a pre-patch server.**
`GET /signing-keys` used to answer `{"data": []}` until the first rotation;
since the API patch every account publishes a key from creation and the
startup sweep backfills older ones, so an empty set now means the fetch or the
pinned list is wrong.

**Machine files must carry their ids.** The server has signed `license_id` and
`policy_id` into every machine file since 2026-09-06, and every machine-file
entry point requires them (`TAMGA_ERR_INVALID_JSON` otherwise, never a pass). A
machine file checked out before that date, or cached from before it, is refused
and has to be checked out again.

**Machine files are bound to a machine.** When you pass a fingerprint it is
compared with the signed one for plain and encrypted files alike
(`TAMGA_ERR_FINGERPRINT_MISMATCH`). An encrypted machine file's key is
derived from the licence key *and* the machine's fingerprint, so a file issued
for one machine cannot be decrypted on another even by someone holding the
licence key. Its payload is framed differently from a licence file's, too:
`"<nonce_b64>.<ciphertext_b64>"`, two halves encoded separately, where the
licence file uses a single `base64(nonce||ciphertext||tag)` blob. Both are
handled internally; the distinction only matters if you are reading the bytes
yourself.

**Licence-key authentication is off by default.** `TAMGA_AUTH_LICENSE` only
works when the licence's policy sets `authentication_strategy` to `LICENSE` or
`MIXED`. The column defaults to `TOKEN`, and `NONE` refuses licence keys too —
either one answers `401 LICENSE_NOT_ALLOWED`
(`TAMGA_ERR_LICENSE_NOT_ALLOWED`) on *every* call. That is a provisioning
precondition, not a transient failure and not a bad key, so retrying or
re-prompting for the key never helps. Two calls stay closed to a licence key
whatever the strategy: `tamga_client_reset_heartbeat()` and
`tamga_client_generate_offline_proof()` are role-gated to admin, developer,
product and environment tokens and always answer `403`.

**An over-limit activation is reported two different ways.** Registering a
machine *does* check the licence's limits, and what happens next is the
policy's overage strategy. Under a strict strategy the creation itself is
rejected with `422` and one of the `TAMGA_ERR_*_LIMIT_EXCEEDED` codes. Under
`ALLOW_ACCESS` or `ALLOW_1_25X_OVERAGE` it succeeds and the same limit only
appears on the next validation. Use `tamga_client_activate_machine()`, which
handles both: it returns the limit code directly on a rejected creation, and
undoes an accepted-then-over-limit one. `tamga_validation_code_from_error()`
folds the first vocabulary onto the second so one branch covers both.

**`memory` and `disk` are megabytes.** Not bytes. The server sums them into
the licence's running memory and disk totals, which the limits are checked
against — reporting 16 GiB as `17179869184` instead of `16384` inflates that
total by a factor of a million and trips `MEMORY_LIMIT_EXCEEDED` on somebody
else's activation.

**Re-activating an already-activated machine is normal, and there are two
calls for it.** `tamga_client_activate_machine()` reports the server's `409
FINGERPRINT_TAKEN` as an error, which is right for a first activation and
wrong for the restart of an installed application.
`tamga_client_activate_machine_idempotent()` treats it the way the server
intends: it looks the existing machine up on the same licence and validates
it. The server checks fingerprint uniqueness *before* the seat limits
precisely so that a re-activation is reported as a conflict rather than as
"buy more seats" — its own comment on that branch says the conflict means
"already activated, carry on".

The conflict still stands when it is real. A policy set to
`UNIQUE_PER_POLICY` or `UNIQUE_PER_ACCOUNT` refuses a fingerprint already
registered anywhere in that scope, so the machine holding it can belong to a
*different* licence. The lookup is therefore scoped to the licence being
activated, server-side — a machine resource carries no licence id, so there is
no way to check it locally — and that scope is the point rather than a
limitation: returning the other licence's machine would leave you holding a
machine id whose seat belongs to that licence, with this one's machine count
never incremented, which is the arrangement those strategies exist to forbid.

To find out *which* licence holds a fingerprint, search account-wide with
`tamga_client_list_machines(client, NULL, fingerprint, ...)`. That is a
diagnostic, and deliberately a separate call.

**No machine route is scoped to your licence.** The server applies its
`require_license_scope` check to the licence validate and check-out routes and
to no machine route at all, while a licence-key credential carries
`machine.read`, `machine.update` and `machine.delete` by default. So a licence
key can read, update and delete *any* machine in the account by id. Reported
upstream; noted here so nothing in this SDK reads as a scoped surface.

**The machine collection is the one listing that is not keyset-paginated.**
`tamga_client_list_machines()` goes through the server's offset paginator:
`page[number]`, `page[size]`, and `meta.page{number,size,total,totalPages}`,
read with `tamga_response_page()`. Every other listing here is keyset-based
and uses `tamga_response_next_cursor()`. Using the wrong one does not fail
loudly — a cursor derived from a machine listing addresses the first page
forever.

There is also no exact-fingerprint filter: `filter[q]` is a case-insensitive
*substring* match across `name`, `hostname` and `fingerprint`, so anything
looking for one exact value has to re-check what comes back.
`tamga_client_find_machine_by_fingerprint()` is that check, written once.

**The heartbeat window comes from the policy, not from
`next_heartbeat_at`.** Read it with `tamga_client_get_license_policy()` and
`tamga_response_heartbeat_window_secs()`; it is the policy's
`heartbeat_duration`, or 600 seconds when the policy sets none. Ping at about
a third of it.

Do not derive it from a machine's `next_heartbeat_at`. That field is computed
against the 600-second fallback on the create, ping-heartbeat and
reset-heartbeat responses, and against the real `policy.heartbeat_duration` on
check-out, generate-offline-proof and the machine reads — only the read
queries join `policies`. Two responses for the same machine, seconds apart,
can disagree about when the next heartbeat is due, and the endpoint a
heartbeat loop naturally calls is the one that is wrong. Reported upstream.

A window is not the same thing as culling: `policies.require_heartbeat`
defaults to false and the cull job early-returns when it is, so on a default
policy no machine is ever removed for missing a heartbeat.

**A licence key cannot read `/policies/{id}`, and can read every other
licence.** Two separate asymmetries, both server-side:

`tamga_client_get_policy()` gates on the `policy.read` permission, which a
licence-key credential does not carry — it answers `403` whatever the
policy's authentication strategy says. `tamga_client_get_license_policy()`
reaches the identical resource through `license.read`, which a licence key
does carry, and is the call to use.

Neither `tamga_client_get_license()` nor `tamga_client_get_license_policy()`
is confined to the credential's own licence. The server applies its
`require_license_scope` check to validate, quick-validate, validate-key and
check-out, and not to these two — so one licence key can read every other
licence in the same account by id, including `attributes.key`, the plaintext
licence key. That is the server's behaviour, it has been reported upstream,
and an SDK cannot fix it. Do not treat these two calls as a scoped surface.

**Processes have to be disposed of; nothing else removes them.** The server
has a process reaper, but nothing calls it, so no process row is ever deleted
automatically. Every row keeps counting towards the licence's process total,
and that total is what `TOO_MANY_PROCESSES` is checked against — so an
application that registers a process per run and never deletes one works
until it does not, and the failure lands on a later, innocent run. Pair every
`tamga_client_create_process()` with `tamga_client_delete_process()` on the
way out, including on the error paths. It answers `204` whether or not the row
was there.

**`204` from the update check means two things.**
`tamga_client_check_upgrade()` gets `204 No Content` both when there is no
newer release *and* when there is one this licence is not entitled to,
because refusing the second explicitly would leak "a newer version exists but
you cannot have it". There is no client-side way to tell them apart and there
is not meant to be — so do not report a `204` as "you are up to date". The
accurate wording is *there is no update available to you*.

**Canonicalise the fingerprint before you send it.** The server stores
`fingerprint TEXT NOT NULL` with no length limit, no `CHECK` and no
normalisation, unique per `(license_id, fingerprint)` — so `"ABC-123"`,
`"abc-123"` and `" ABC-123 "` are three machines on three seats.
`tamga_fingerprint_compute()` takes labelled components you choose and returns
one stable 64-character string: order-independent, whitespace-trimmed,
case-preserving, and rejecting rather than repairing anything it cannot
canonicalise.

```c
const char *labels[] = {"machine-id", "disk"};
const char *values[] = {"abc123", "SN-9"};
char *fp = NULL;
if (tamga_fingerprint_compute(labels, values, 2, &fp) == TAMGA_OK) {
    tamga_client_activate_machine(client, license_id, fp, NULL, NULL, true, &response);
    tamga_string_free(fp);
}
```

`tamga_fingerprint_compute()` itself deliberately does **not** read hardware
identifiers: it hashes the components you chose, and stays the way to send a
custom fingerprint (a Kubernetes deployment id, a per-user id). Reading the
machine is a separate call, [Machine fingerprints](#machine-fingerprints) below.
Values are also **not** Unicode-normalised: NFC would mean a
dependency, and a rule the eight SDKs cannot implement identically would give
one machine two fingerprints depending on which SDK the app was written in.
Normalise before calling if your values can arrive in more than one form. And
note that changing the component set changes the fingerprint, which the server
reads as a new machine against the seat limit — choose it once, at the point
you ship.

**Never let an artifact download follow its redirect.**
`GET /artifacts/{id}/actions/download` answers `303 See Other` with a
short-lived presigned URL on the object store. An HTTP client that follows
that redirect while still attaching the request's `Authorization` header hands
your licence key to the storage host. `tamga_client_get_artifact_download_url()`
therefore always asks for `?redirect=false` and offers no way to ask otherwise:
the URL comes back in the body, in `redirectUrl`, and you fetch it yourself
**with no credentials attached** — it carries its own signature and needs none.

Measured against libcurl 8.7.1 with following forced on, per credential: a
**same-origin** redirect carries `Authorization` intact for the licence-key,
bearer and basic forms, while a **cross-origin** one arrives with it stripped,
and `TAMGA_AUTH_QUERY_TOKEN` is carried by neither. Same-origin is exactly what
the server's `s3_endpoint` + `s3_force_path_style` settings produce when
storage is served from the API's own origin.

But the header worth watching is not that one: `Tamga-OTP`, which carries a
one-time password, was forwarded **to a different host** on the same build that
stripped `Authorization` there. Do not read a rule into that — across this SDK
family five runtimes produced five distinct behaviours, and every attempt to
generalise them has failed. The only claim that has held is the negative one:
you cannot know what a redirect forwards without watching it, which is why this
SDK does not follow one. Both built-in
transports refuse to follow at all (`CURLOPT_FOLLOWLOCATION` is left at `0`;
WinHTTP follows by default and is set to
`WINHTTP_OPTION_REDIRECT_POLICY_NEVER`), so the question does not arise for
them — but a transport you register through `tamga_client_set_transport()` is
your own HTTP stack, and most follow redirects out of the box.

A second reason holds regardless of headers: following the redirect streams the
artifact's **bytes** into the response buffer, which is capped, before anything
can reject them. A real artifact routinely exceeds any sane cap.

**An artifact's timestamps are `created` and `updated`, not `createdAt`.**
`ArtifactAttributes` is `rename_all = "camelCase"` — which is why the
neighbouring field really is `redirectUrl` — but carries explicit
`#[serde(rename)]` attributes overriding it for exactly those two. Applying one
rule to the whole resource compiles, runs, and reads nothing.

**A `403` on an artifact download is not necessarily an auth problem.** The
download runs the owning release through the same four gates `GET /releases/{id}`
applies — distribution strategy, suspension, expiry, entitlement — on top of
the `artifact.download` permission. So a caller holding the permission is still
refused the binary of a release its licence is not entitled to. That gate is on
the download action *alone*: `tamga_client_get_artifact()` and
`tamga_client_list_release_artifacts()` check the permission only, so an
artifact whose metadata reads perfectly well can still refuse to hand over its
bytes. Publishing is out of reach in any case — `Role::LicenseToken` carries
`artifact.read` and `artifact.download` and none of create, update or delete.

**`tamga_client_health()` is the only call that skips the account prefix.**
`/v1/health` is public, sits outside the account router, and bypasses the
host-header middleware. If every ordinary call is failing with `403` and "The
Host header does not match any configured host" while this one succeeds, the
fault is the deployment's `TAMGA_ALLOWED_HOSTS`, not your credential. Its body
is a flat `{status, version, uptime_secs}`, not a JSON:API document.

**Entitlements cannot be paginated.** `GET /licenses/{id}/entitlements` accepts
`page[after]` and ignores it: the listing is a union of direct and
policy-inherited rows, which no single cursor describes. `limit` bounds it
instead, defaulting to 25 and capped at 100 — so a licence with more than 100
effective entitlements cannot be read out in full, and a `false` from
`tamga_client_has_entitlement()` is only authoritative below that ceiling.
Never loop on `tamga_response_next_cursor()` for this route; it would return
the same first page forever. It works correctly for
`tamga_client_list_components()`, where the server really does apply the
cursor.

**A `meter` entitlement tracks its own per-licence counter.** Replacing the
retired global `uses`/`max_uses` counter, any entitlement can now be a named
meter instead of a plain boolean flag. `kind` (`"flag"` or `"meter"`) is on
every entitlement this SDK reads; `max_value` (the effective cap, `NULL` =
unlimited) and `current_value` (the running count) are on the licence-scoped
listing only. This SDK has no typed `Entitlement` struct, so all three are
read with accessors the same way an artifact's fields are:

```c
TamgaResponse *response = NULL;

if (tamga_client_get_entitlement(client, license_id, entitlement_id, &response) == TAMGA_OK) {
    const char *kind = tamga_response_entitlement_kind_at(response, 0u);
    int64_t max_value = 0;
    int64_t current_value = 0;
    bool has_cap = tamga_response_entitlement_max_value_at(response, 0u, &max_value);

    tamga_response_entitlement_current_value_at(response, 0u, &current_value);
    printf("%s: %lld / %s\n", kind, (long long)current_value,
           has_cap ? "capped" : "unlimited");
}
tamga_response_free(response);

/* Requires the entitlement to be directly attached to this licence -- one
   reached only through the licence's policy has no counter row and answers
   404. amount 0 lets the server's own default of 1 apply. */
tamga_client_increment_entitlement_usage(client, license_id, entitlement_id, 1u, &response);
if (tamga_client_increment_entitlement_usage(client, license_id, entitlement_id, 50u,
                                             &response) == TAMGA_ERR_METER_LIMIT_EXCEEDED) {
    /* current_value + 50 would exceed max_value. *response still carries the
       server's error document, so errors[0].meta.entitlement_id is readable
       from tamga_response_json() -- the same mechanism FINGERPRINT_TAKEN uses
       for meta.machineId. */
}
tamga_client_reset_entitlement_usage(client, license_id, entitlement_id, &response);
```

**`scope.version` and `scope.checksum` fail the whole call.** They are not
ignored: the server rejects either with `422 SCOPE_NOT_SUPPORTED` before any
validation runs, so no verdict comes back at all. The other six scope
members — `product`, `policy`, `user`, `environment`, `entitlements` and
`fingerprint` — are enforced, and a mismatch is a normal validation outcome
rather than an error.

**Quick-validate silently skips its write when the request carries `Origin`.**
`tamga_client_quick_validate()` normally stamps `last_validated_at`, but the
server skips that whenever an `Origin` header is present — and the two
responses are identical, so there is no way to tell. This SDK's own transports
never send `Origin`; one registered through `tamga_client_set_transport()`, or
a proxy in front of it, can. When the write matters, use
`tamga_client_validate_by_id()`.

**Threading.** Every function is safe to call concurrently on distinct
handles, and the last-error slot is per-thread. A single `TamgaClient` or
handle must not be used from two threads at once without your own
synchronisation.

---

## Machine fingerprints

A fingerprint is the string that tells the server which machine is activating.
Most vendors pick it themselves, and the common pick is an OS-install id
(`/etc/machine-id`, Windows `MachineGuid`) -- which a plain disk image copies.
A cloned machine then has the same fingerprint as the original: one seat, and a
cached machine file that keeps working offline until its `exp`.

`tamga_hw_fingerprint_detect()` reads **one hardware identifier** instead and
returns its namespaced SHA-256, together with where it came from.

```c
tamga_hw_fingerprint fp;
tamga_hw_report report;
tamga_hw_fingerprint_init(&fp);   /* sets struct_size: the library writes at most that much */
tamga_hw_report_init(&report);

/* `account_uuid` is the account UUID, lowercase and hyphenated. */
TamgaErrorCode status = tamga_hw_fingerprint_detect(account_uuid, NULL, &fp, &report);
if (status == TAMGA_OK) {
    /* fp.value: 64 hex characters.  fp.source / fp.strength: where it came from. */
    status = tamga_client_activate_machine_hw(client, license_id, &fp, NULL, NULL, true,
                                              &response);
} else if (status == TAMGA_ERR_HW_NO_USABLE_SOURCE) {
    char why[320];
    tamga_hw_report_describe(&report, why, sizeof(why)); /* "boot-disk-serial: missing; ..." */
}
```

`tamga_client_detect_fingerprint(client, ...)` does the same with the client's
account id, and `tamga_client_activate_machine_hw()` sends the value and
records how it was made in the machine's `metadata.fingerprint`
(`{"scheme":"tamga-hw-v1","source":"boot-disk-serial","strength":"hardware"}`).
The server only *flags* a fingerprint below the policy's minimum strength; it
never refuses one.

**Behaviour change in 1.6.0 for the existing activation calls.** The signature
of `tamga_client_activate_machine()` (and of
`tamga_client_activate_machine_idempotent()`) is unchanged, but a plain string
fingerprint is now recorded as a custom one: the creation request carries
`metadata.fingerprint = {"scheme":"custom"}`. `metadata.fingerprint` is
reserved, so a caller whose own `options_json` already holds that key (any
value, `null` included) is refused with `TAMGA_ERR_HW_RESERVED_METADATA_KEY`,
before any request is made, instead of being overwritten or dropped. Other
metadata keys pass through unchanged, a `metadata` that is neither an object nor
`null` is refused up front (`TAMGA_ERR_INVALID_JSON`) and `"metadata": null` counts
as no metadata. `tamga_client_create_machine()` is the raw
call and sends exactly what it is given. `tamga_hw_activation_options()` builds
the same options for callers who assemble the request themselves.

**Hardware or custom?** Use detection for an application installed on a
machine a person or a company owns. Use `tamga_fingerprint_compute()` with a
deployment id for containers, Kubernetes, auto-scaling groups, CI runners and
per-user licensing: a container sees no disk serial, and a pod that moves to
another node must keep its identity. Detection does not fall back to an
OS-install id for you.

**Sources.** One source per fingerprint, never a hash of several, so replacing
a network card does not cost a seat.

| Label | Strength | Where | Needs root (research, see below) |
|---|---|---|---|
| `smbios-system-uuid` | `hardware` | Windows (default), Linux (pinned only) | Linux: yes |
| `smbios-serial` | `hardware` | Windows, macOS, Linux (pinned only) | Linux: yes |
| `platform-uuid` | `hardware` | macOS | no |
| `boot-disk-serial` | `hardware` | Linux, Windows | no |
| `permanent-mac` | `hardware-weak` | Linux, Windows | no |
| `os-machine-id` | `os-install` | Linux, Windows | no |

*Research, not a guarantee.* The "needs root" column and every statement here
about what is readable without administrator rights come from the plan's research
(2026-12-02: one VMware Ubuntu 24.04 host as an unprivileged user and in a
container, plus Microsoft's and Apple's documentation for Windows and macOS). A
particular kernel, hypervisor or hardening profile can differ, so treat them as
what to expect and read `report` for what a given machine did. On the first real
CI runs, macos-15 read both its sources, a hosted Windows VM read the SMBIOS
UUID and serial, the MAC and the machine id (and the disk serial on the VMs whose
disk descriptor carries one: some have none, and the source is then `missing`),
and an unprivileged Linux runner read the disk serial, the MAC and the machine id,
with the SMBIOS serial refused as root-only.

The default order is: Windows `smbios-system-uuid`, `smbios-serial`,
`boot-disk-serial`, `permanent-mac`; macOS `platform-uuid`, `smbios-serial`;
Linux `boot-disk-serial`, `permanent-mac`. Every source reports why it was
skipped (`not-on-this-platform`, `permission-denied`, `missing`, `placeholder`,
`io-error`), and `permanent-mac` is `hardware-weak` because it changes with the
card. On Windows a virtual Ethernet adapter (Hyper-V, VMware, TAP) reports the
same adapter type as a real one and **may be the one selected**, which is one
more reason `permanent-mac` is `hardware-weak`. An unprivileged process in a VM
often has only a MAC: the disk has no serial and `product_uuid` is root-only.
That shows up as `permanent-mac`, or as `TAMGA_ERR_HW_NO_USABLE_SOURCE` -- never
as a silent fallback. A platform with no hardware source at all (anything but
Windows, macOS and Linux) gives `TAMGA_ERR_HW_NO_USABLE_SOURCE` with an empty
report and the reason `not-on-this-platform`.

**Root Linux services** can pin the SMBIOS UUID. The default order never uses
it, because a default that depended on privilege would give a root run and a
user run different fingerprints:

```c
tamga_hw_source pin[] = {TAMGA_HW_SOURCE_SMBIOS_SYSTEM_UUID};
tamga_hw_options options;
tamga_hw_options_init(&options);
options.sources = pin;
options.source_count = 1;
```

**Pin what you activated with.** Store `tamga_hw_source_label(fp.source)` in
your configuration on first activation and detect with that source pinned from
then on (`tamga_hw_source_from_label()` turns it back into a value). That stops a
later source switch -- a disk that gains a serial -- from changing the
fingerprint, and it does not weaken clone resistance: the value is re-read from
the hardware every time.

**OS-install ids are refused by default**, because a disk image copies them.
Set `options.allow_os_install_ids = true` to accept one; the result then says
`os-machine-id` / `os-install`. A pin is checked before anything is read, and
`TAMGA_ERR_HW_INVALID_OPTIONS` is the answer for an empty pin list, a repeated
or unknown source, and `os-machine-id` pinned without the opt-in -- an error,
not a quiet skip, so a saved `os-machine-id` label needs the opt-in again. A
namespace that is not a lowercase hyphenated UUID is
`TAMGA_ERR_HW_INVALID_NAMESPACE` (an uppercase UUID included; it is refused, not
lowercased for you), and is checked first.

**Adopting detection on an installed base.** Nothing in 1.6.0 changes a
fingerprint that is already registered: the server stores the string exactly as
before, and `tamga_fingerprint_compute()` is unchanged. The one way to break an
existing activation is to start sending a *different value* for a machine that
is already activated -- the server then sees a new machine and takes a second
seat, and `MACHINE_LIMIT_EXCEEDED` follows on a full licence.

1. **Existing installs keep their stored fingerprint.** Do not replace it with
   `tamga_hw_fingerprint_detect()` output on upgrade. Persist the fingerprint you
   activated with, and reuse it.
2. **Use detection for new activations only.** Existing activations are
   unaffected by definition.
3. **If you must migrate an installed base** (for example to close the cloning
   hole for machines already in the field), activate the new fingerprint first
   and delete the old machine after it succeeds, so the licence never drops to
   zero seats. This briefly needs one free seat: raise the overage allowance or
   release a seat beforehand.
4. **This library never rewrites or upgrades a fingerprint for you**, and
   `tamga_hw_fingerprint_detect()` never reads a stored one. The fingerprint is
   always your explicit input.

### Reading how the server rated a fingerprint

The server records what the activation reported and rates the fingerprint
**itself**, from the source label alone, so a patched client cannot talk its way
up. Read the rating back off any machine response:

```c
TamgaResponse *machine = NULL;
if (tamga_client_get_machine(client, machine_id, &machine) == TAMGA_OK) {
    /* "tamga-hw-v1" / "custom" / NULL, the source label, then the server's rating. */
    const char *scheme   = tamga_response_machine_fingerprint_scheme_at(machine, 0);
    const char *source   = tamga_response_machine_fingerprint_source_at(machine, 0);
    const char *strength = tamga_response_machine_fingerprint_strength_at(machine, 0);
    if (tamga_response_machine_fingerprint_below_minimum_at(machine, 0)) {
        /* The policy asked for a stronger fingerprint than this machine has.
         * Warn-only: the machine is still activated and validates. */
    }
}
tamga_response_free(machine);

/* The weak machines of one licence, whatever their policy says. */
const TamgaFingerprintStrength weak[] = {
    TAMGA_FINGERPRINT_STRENGTH_HARDWARE_WEAK, TAMGA_FINGERPRINT_STRENGTH_OS_INSTALL,
    TAMGA_FINGERPRINT_STRENGTH_CUSTOM,        TAMGA_FINGERPRINT_STRENGTH_UNREPORTED,
};
TamgaListMachinesOptions options;
tamga_list_machines_options_init(&options);   /* sets struct_size */
options.license_id = license_id;
options.fingerprint_strengths = weak;
options.fingerprint_strength_count = 4;
TamgaResponse *page = NULL;
tamga_client_list_machines_ex(client, &options, &page);  /* one comma-separated filter */
```

The levels are `HARDWARE`, `HARDWARE_WEAK`, `OS_INSTALL`, `CUSTOM` and
`UNREPORTED` (`TamgaFingerprintStrength`), plus `TAMGA_FINGERPRINT_STRENGTH_UNKNOWN`
for a level a newer server adds. An unknown level never makes a machine or a
policy unreadable, and the `..._strength_at()` accessor still returns its wire
string. There is no ordering between levels on purpose: `fingerprint_below_minimum`
is the server's verdict. This is the server's rating, not `tamga_hw_strength`, the
lower-case label this library *claims* in `metadata.fingerprint`, which the server
ignores.

A policy's weakest accepted level is
`tamga_response_policy_fingerprint_min_strength()` on a policy response (NULL, or
`false` from the `_enum` form, means no minimum). A machine created before the
server tracked this, and every response from an older server, reads as `UNREPORTED`
with no scheme and no source. A verified `.mach` file carries the same four
attributes when the server that issued it knew them (`tamga_machine_file_fingerprint_strength()`
and friends); adding them changes nothing about what verifies, because the
signature covers the payload's raw bytes.

**Offline caveat.** A cloned machine can keep running on a cached machine file
until its `exp`, whatever the fingerprint was. Ask for a bounded `ttl` when you
check a file out (seven to thirty days is typical).

**The call blocks** for a few milliseconds (file reads, or Win32 and IOKit
calls) and has no shared state, so it is safe from any thread. Do not call it on
a UI thread or an event loop.

**Privacy.** Only a namespaced hash leaves the machine. The namespace is the
account UUID, so one machine has the same fingerprint across one vendor's
products and a different one across vendors. Raw serials, UUIDs and MACs are
never logged, never part of a message or a report, wiped from memory after
hashing, and never written to disk. Nothing is executed: no `wmic`, `ioreg`,
`dmidecode` or shell, and no `PATH` lookup.

A patched binary can still send any string; detection protects against casual
imaging and cloning and against integration mistakes. `examples/hardware_fingerprint.c`
prints `<fingerprint hex> <source label>` for the machine it runs on.

## Compatibility

Version 1.3 replaced the implementation entirely — through 1.2 this was a Rust
crate exposed through a generated C header — while keeping the ABI. **A binary
built against 1.2.x links and runs against 1.3 unchanged.** All twelve entry
points keep byte-identical signatures and no enum value was renumbered; the
v1.2.2 test harness runs against the new library untouched, which is how that
is verified rather than asserted.

What changed for you: building no longer needs a Rust toolchain, corrosion or
cbindgen, and there is now an HTTP client.

`tamga_offline_proof_generate()` remains a deliberate non-implementation.
Proofs are issued by the server; this SDK holds no signing keys. Use
`tamga_client_generate_offline_proof()`.

---

## Security

Every cryptographic primitive is implemented in this repository and pinned to
the published test vectors for its specification. The reasoning behind that,
the threat model, and how to report a vulnerability are in
[SECURITY.md](SECURITY.md).

---

## Licence

MIT. See [LICENSE](LICENSE).
