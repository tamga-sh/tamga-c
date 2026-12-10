"""Generates tests/fixtures/hardening/: offline files carrying the fields the
2026-11 hardening work reads (product_id, policy_id, entitlements, license_id),
plus the ML-DSA-87 negative cases this SDK must refuse (retired `alg` strings,
the wrong context string, a relabelled PEM, a signature over the decoded
bytes, a rotated key).

Every file is signed with ML-DSA-87 (FIPS 204, pure) under the context string
of its kind, exactly as the server signs: `tamga/license-file/v1`,
`tamga/machine-file/v1`, `tamga/offline-proof/v3`. The keys come from fixed
seeds, so the public keys, the kids and every signed byte are reproducible;
the signatures are not, because ML-DSA signing is hedged (randomised). A
re-run therefore rewrites every file with a new, equally valid signature.

These are NOT a format oracle: they exist to exercise the caller-expectation
checks (product, policy, state, entitlements, fingerprint, pairing), whose
inputs the server does not produce on demand. The wire FORMAT is proven by
tests/fixtures/server-machine-files/, which the server's own encoder wrote,
and by tests/fixtures/vectors/ml_dsa_vectors.json, the server's conformance
vectors.

Needs Python `cryptography` >= 48 (ML-DSA support).

    python3 tools/fixture-generator/hardening_fixtures.py tests/fixtures/hardening
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)

LICENSE_CONTEXT = b"tamga/license-file/v1"
MACHINE_CONTEXT = b"tamga/machine-file/v1"
PROOF_CONTEXT = b"tamga/offline-proof/v3"
CONTEXTS = {"LICENSE FILE": LICENSE_CONTEXT, "MACHINE FILE": MACHINE_CONTEXT}

PLAIN_ALG = "base64+ml-dsa-87"
ENCRYPTED_ALG = "aes-256-gcm+ml-dsa-87"


def key_from(label: bytes):
    return mldsa.MLDSA87PrivateKey.from_seed_bytes(hashlib.sha256(label).digest())


def spki(sk) -> bytes:
    return sk.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def kid_of(sk) -> str:
    return hashlib.sha384(spki(sk)).digest()[:8].hex()


# The account's signing key, and the key it rotated away from (or that some
# other account holds): a file signed by OTHER_SK is not one SK vouches for.
SK = key_from(b"tamga-c hardening fixture key A")
OTHER_SK = key_from(b"tamga-c hardening fixture key B")
PK_B64 = base64.b64encode(spki(SK)).decode()
OTHER_PK_B64 = base64.b64encode(spki(OTHER_SK)).decode()
KID = kid_of(SK)
OTHER_KID = kid_of(OTHER_SK)

LICENCE_KEY = "HARDENING-LICENSE-KEY-0001"
OTHER_LICENCE_KEY = "HARDENING-LICENSE-KEY-9999"
FINGERPRINT = "fp-hardening-0001"
LICENCE = "01936f3e-0000-7000-8000-00000000b001"
OTHER_LICENCE = "01936f3e-0000-7000-8000-00000000b999"
POLICY = "01936f3e-0000-7000-8000-00000000c001"
OTHER_POLICY = "01936f3e-0000-7000-8000-00000000c999"
PRODUCT = "01936f3e-0000-7000-8000-00000000d001"
OTHER_PRODUCT = "01936f3e-0000-7000-8000-00000000d999"
MACHINE = "01936f3e-0000-7000-8000-00000000e001"

IAT = 1764460800  # 2025-11-30T00:00:00Z; every test clock is IAT + 3600
EXP = IAT + 30 * 86400


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def derive(salt: str, ikm: str, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt.encode(), info=info).derive(
        ikm.encode()
    )


def envelope(marker: str, enc: str, alg: str, *, sk=None, context=None, signed=None,
             label=None, wrap=0) -> str:
    """`marker` picks the context; `context`, `signed` and `label` override it,
    the signed bytes and the PEM label for the negative cases."""
    sk = sk or SK
    context = CONTEXTS[marker] if context is None else context
    message = enc.encode() if signed is None else signed
    sig = b64(sk.sign(message, context))
    cert = json.dumps({"enc": enc, "sig": sig, "alg": alg}, separators=(",", ":"))
    body = b64(cert.encode())
    if wrap:
        body = "\n".join(body[i : i + wrap] for i in range(0, len(body), wrap))
    label = label or marker
    return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n"


def licence_payload(**over):
    attrs = {
        "name": "Hardening licence",
        "key": LICENCE_KEY,
        "status": "ACTIVE",
        "expiry": "2099-01-01T00:00:00Z",
        "suspended": False,
        "policy_id": POLICY,
        "product_id": PRODUCT,
        "owner_id": None,
        "group_id": None,
        "environment_id": None,
        "scheme": "ML_DSA_87_SIGN",
        "encrypted": True,
        "max_machines": 3,
        "max_cores": 8,
        "max_memory": 17179869184,
        "max_disk": None,
        "max_processes": 4,
        "entitlements": ["alpha", "beta"],
        "metadata": {"tier": "pro"},
        "created": "2025-01-01T00:00:00Z",
        "updated": "2025-06-01T00:00:00Z",
    }
    meta = {"iat": IAT, "exp": EXP, "jti": "01936f3e-0000-7000-8000-00000000f001", "kid": KID}
    for k, v in over.pop("attrs", {}).items():
        if v is ...:
            attrs.pop(k, None)
        else:
            attrs[k] = v
    for k, v in over.pop("meta", {}).items():
        if v is ...:
            meta.pop(k, None)
        else:
            meta[k] = v
    return {"data": {"id": LICENCE, "type": "licenses", "attributes": attrs}, "meta": meta}


def machine_payload(**over):
    attrs = {
        "license_id": LICENCE,
        "policy_id": POLICY,
        "owner_id": None,
        "group_id": None,
        "environment_id": None,
        "fingerprint": FINGERPRINT,
        "cores": 8,
        "memory": 17179869184,
        "disk": 512000000000,
        "hostname": "hardening-host",
        "platform": "linux",
        "name": "Hardening machine",
        "metadata": {},
    }
    meta = {"iat": IAT, "exp": EXP, "jti": "01936f3e-0000-7000-8000-00000000f002", "kid": KID}
    for k, v in over.pop("attrs", {}).items():
        if v is ...:
            attrs.pop(k, None)
        else:
            attrs[k] = v
    for k, v in over.pop("meta", {}).items():
        if v is ...:
            meta.pop(k, None)
        else:
            meta[k] = v
    return {"data": {"id": MACHINE, "type": "machines", "attributes": attrs}, "meta": meta}


def dump(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def licence_plain(name, payload, alg=PLAIN_ALG, **kw):
    (OUT / name).write_text(envelope("LICENSE FILE", b64(dump(payload)), alg, **kw))


def licence_encrypted(name, payload, key=LICENCE_KEY):
    nonce = bytes([0x31]) * 12
    ct = AESGCM(derive("tamga:license-file-key-v1", key, b"license-file")).encrypt(
        nonce, dump(payload), None
    )
    (OUT / name).write_text(envelope("LICENSE FILE", b64(nonce + ct), ENCRYPTED_ALG))


def machine_plain(name, payload, alg=PLAIN_ALG, **kw):
    (OUT / name).write_text(envelope("MACHINE FILE", b64(dump(payload)), alg, **kw))


def machine_encrypted(name, payload):
    nonce = bytes([0x32]) * 12
    ct = AESGCM(derive("tamga:machine-file-key-v1", LICENCE_KEY, FINGERPRINT.encode())).encrypt(
        nonce, dump(payload), None
    )
    (OUT / name).write_text(envelope("MACHINE FILE", b64(nonce) + "." + b64(ct), ENCRYPTED_ALG))


licence_plain("lic_plain.lic", licence_payload())
licence_encrypted("lic_encrypted.lic", licence_payload())
licence_plain("lic_other_product.lic", licence_payload(attrs={"product_id": OTHER_PRODUCT}))
licence_plain("lic_other_policy.lic", licence_payload(attrs={"policy_id": OTHER_POLICY}))
licence_plain("lic_other_key.lic", licence_payload(attrs={"key": OTHER_LICENCE_KEY}))
licence_plain("lic_suspended.lic", licence_payload(attrs={"suspended": True}))
licence_plain(
    "lic_licence_expired.lic", licence_payload(attrs={"expiry": "2025-11-29T00:00:00Z"})
)
licence_plain(
    "lic_suspended_no_exp.lic", licence_payload(attrs={"suspended": True}, meta={"exp": ...})
)
licence_plain(
    "lic_other_product_suspended.lic",
    licence_payload(attrs={"product_id": OTHER_PRODUCT, "suspended": True}),
)
licence_plain(
    "lic_other_product_licence_expired.lic",
    licence_payload(attrs={"product_id": OTHER_PRODUCT, "expiry": "2025-11-29T00:00:00Z"}),
)
licence_plain(
    "lic_other_product_file_expired.lic",
    licence_payload(attrs={"product_id": OTHER_PRODUCT}, meta={"exp": IAT + 1000}),
)
licence_plain(
    "lic_other_policy_suspended.lic",
    licence_payload(attrs={"policy_id": OTHER_POLICY, "suspended": True}),
)
licence_plain("lic_entitlement_pro.lic", licence_payload(attrs={"entitlements": ["pro"]}))
licence_plain("lic_no_iat.lic", licence_payload(meta={"iat": ...}))
licence_plain(
    "lic_nul_in_product.lic", licence_payload(attrs={"product_id": PRODUCT + "\u0000junk"})
)
licence_plain("lic_no_exp.lic", licence_payload(meta={"exp": ...}))
licence_plain("lic_future_iat.lic", licence_payload(meta={"iat": IAT + 7200}))
licence_plain("lic_file_expired.lic", licence_payload(meta={"exp": IAT + 1000}))
licence_plain("lic_no_entitlements.lic", licence_payload(attrs={"entitlements": ...}))
licence_plain("lic_no_product_id.lic", licence_payload(attrs={"product_id": ...}))
licence_plain("lic_no_policy_id.lic", licence_payload(attrs={"policy_id": ...}))
licence_plain("lic_wrapped.lic", licence_payload(), wrap=64)

# Signed by the other key: a key set holding only SK must not accept it, and
# one holding both must (a rotation).
licence_plain(
    "lic_signed_by_other_key.lic", licence_payload(meta={"kid": OTHER_KID}), sk=OTHER_SK
)
# Names SK's kid but was signed by OTHER_SK: a held kid with a bad signature.
licence_plain("lic_kid_held_signature_bad.lic", licence_payload(), sk=OTHER_SK)

# Correctly signed, but `alg` is not one of the two pinned strings. `alg` is
# not signed, so a verifier that read the scheme from it could be steered.
licence_plain("lic_alg_ed25519_v2.lic", licence_payload(), alg="base64+ed25519+v2")
licence_plain("lic_alg_ecdsa_p384.lic", licence_payload(), alg="base64+ecdsa-p384+v2")
licence_plain("lic_alg_ml_dsa_v2_suffix.lic", licence_payload(), alg="base64+ml-dsa-87+v2")
licence_plain("lic_alg_upper_case.lic", licence_payload(), alg="BASE64+ML-DSA-87")

# The signature is over the decoded payload, not over enc's base64 text.
licence_plain(
    "lic_signed_over_decoded_bytes.lic", licence_payload(), signed=dump(licence_payload())
)
# The wrong context: empty, the machine file's, and the right context
# prepended to the message by hand instead of passed to ML-DSA (FIPS 204
# encodes it as 0x00 || len || ctx in front of the message itself).
licence_plain("lic_empty_context.lic", licence_payload(), context=b"")
licence_plain("lic_machine_context.lic", licence_payload(), context=MACHINE_CONTEXT)
_lic_enc = b64(dump(licence_payload()))
licence_plain(
    "lic_context_prepended.lic",
    licence_payload(),
    context=b"",
    signed=LICENSE_CONTEXT + _lic_enc.encode(),
)

machine_plain("mach_plain.mach", machine_payload())
machine_encrypted("mach_encrypted.mach", machine_payload())
machine_plain("mach_other_license.mach", machine_payload(attrs={"license_id": OTHER_LICENCE}))
machine_plain("mach_other_policy.mach", machine_payload(attrs={"policy_id": OTHER_POLICY}))
machine_plain("mach_other_fingerprint.mach", machine_payload(attrs={"fingerprint": "fp-elsewhere"}))
machine_plain("mach_no_license_id.mach", machine_payload(attrs={"license_id": ...}, meta={"exp": ...}))
machine_plain("mach_no_policy_id.mach", machine_payload(attrs={"policy_id": ...}, meta={"exp": ...}))
machine_plain(
    "mach_no_ids_file_expired.mach", machine_payload(attrs={"license_id": ..., "policy_id": ...}, meta={"exp": IAT + 1000})
)
# tamga-api 0.5.2 provenance attributes: present, and a strength level a newer
# server might add. mach_plain.mach above is the file WITHOUT them.
PROVENANCE = {
    "fingerprint_scheme": "tamga-hw-v1",
    "fingerprint_source": "permanent-mac",
    "fingerprint_strength": "HARDWARE_WEAK",
    "fingerprint_below_minimum": True,
}
machine_plain("mach_fingerprint_provenance.mach", machine_payload(attrs=PROVENANCE))
machine_plain(
    "mach_fingerprint_unknown_strength.mach",
    machine_payload(attrs={**PROVENANCE, "fingerprint_strength": "TPM_ATTESTED"}),
)
machine_plain("mach_no_iat.mach", machine_payload(meta={"iat": ...}))
machine_plain("mach_no_exp.mach", machine_payload(meta={"exp": ...}))
machine_plain("mach_future_iat.mach", machine_payload(meta={"iat": IAT + 7200}))
machine_plain(
    "mach_no_ids.mach",
    machine_payload(attrs={"license_id": ..., "policy_id": ...}, meta={"exp": ...}),
)
machine_plain("mach_alg_ed25519_v2.mach", machine_payload(), alg="base64+ed25519+v2")
machine_plain("mach_licence_context.mach", machine_payload(), context=LICENSE_CONTEXT)
machine_plain(
    "mach_signed_by_other_key.mach", machine_payload(meta={"kid": OTHER_KID}), sk=OTHER_SK
)

# Cross-kind relabelling. The BEGIN label is outside the signed bytes: a
# machine file relabelled as a licence file is still signed under the machine
# context, so the licence verifier (which uses ITS context) refuses it, and the
# reverse holds too.
licence_plain("mach_relabelled_as_licence.lic", machine_payload(), context=MACHINE_CONTEXT)
machine_plain("lic_relabelled_as_machine.mach", licence_payload(), context=LICENSE_CONTEXT)



def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def proof(name, payload, *, sk=None, context=PROOF_CONTEXT, prefix="v3"):
    p64 = b64url(dump(payload))
    sig = b64url((sk or SK).sign(p64.encode(), context))
    (OUT / name).write_text(f"{prefix}.{p64}.{sig}")


def proof_payload(**over):
    payload = {
        "v": 3,
        "iat": IAT,
        "kid": KID,
        "account": {"id": "01936f3e-0000-7000-8000-00000000a001"},
        "license": {
            "id": LICENCE,
            "policy_id": POLICY,
            "product_id": PRODUCT,
            "status": "ACTIVE",
            "expiry": None,
            "suspended": False,
        },
        "machine": {"id": MACHINE, "fingerprint": "f" * 64},
        "dataset": {"nonce": "verifier-nonce-123"},
    }
    for key, value in over.items():
        if value is ...:
            payload.pop(key, None)
        else:
            payload[key] = value
    return payload


# Proofs the server would never mint, so a verifier has to treat the payload's
# fields as untrusted shape even after the signature has passed.
proof("proof_negative_iat.txt", proof_payload(iat=-9223372036854775808 + 30))
proof("proof_suspended_is_a_string.txt", proof_payload(license={"id": LICENCE, "product_id": PRODUCT, "suspended": "true"}))
proof("proof_no_license.txt", proof_payload(license=...))
proof(
    "proof_nul_in_account.txt",
    proof_payload(account={"id": "01936f3e-0000-7000-8000-00000000a001\u0000junk"}),
)
proof("proof_valid.txt", proof_payload())
proof("proof_version_2_payload.txt", proof_payload(v=2))
proof("proof_v2_prefix.txt", proof_payload(), prefix="v2")
proof("proof_signed_by_other_key.txt", proof_payload(kid=OTHER_KID), sk=OTHER_SK)
proof("proof_licence_context.txt", proof_payload(), context=LICENSE_CONTEXT)

# Strict JSON. Each payload below is SIGNED, so the signature passes and the
# refusal has to come from the parser: a repeated key (two spellings of one
# field, of which a lenient parser keeps either) or a number past the double
# range (which strtod turns into infinity). json.dumps cannot write either, so
# the bytes are edited after serialising.
def with_duplicate(raw: bytes, member: str, first: str, second: str) -> bytes:
    old = f'"{member}":"{second}"'.encode()
    assert raw.count(old) == 1, member
    return raw.replace(old, f'"{member}":"{first}","{member}":"{second}"'.encode())


def with_huge_iat(raw: bytes) -> bytes:
    old = f'"iat":{IAT}'.encode()
    assert raw.count(old) == 1
    return raw.replace(old, b'"iat":1e400')


def write_licence_raw(name, raw: bytes):
    (OUT / name).write_text(envelope("LICENSE FILE", b64(raw), PLAIN_ALG))


def write_machine_raw(name, raw: bytes):
    (OUT / name).write_text(envelope("MACHINE FILE", b64(raw), PLAIN_ALG))


def write_proof_raw(name, raw: bytes):
    p64 = b64url(raw)
    (OUT / name).write_text(f"v3.{p64}.{b64url(SK.sign(p64.encode(), PROOF_CONTEXT))}")


write_licence_raw(
    "lic_duplicate_product.lic",
    with_duplicate(dump(licence_payload()), "product_id", OTHER_PRODUCT, PRODUCT),
)
write_licence_raw("lic_huge_iat.lic", with_huge_iat(dump(licence_payload())))
write_machine_raw(
    "mach_duplicate_fingerprint.mach",
    with_duplicate(dump(machine_payload()), "fingerprint", "fp-other", FINGERPRINT),
)
write_proof_raw(
    "proof_duplicate_machine.txt",
    with_duplicate(dump(proof_payload()), "id", "01936f3e-0000-7000-8000-00000000e999", MACHINE),
)
write_proof_raw("proof_huge_iat.txt", with_huge_iat(dump(proof_payload())))

# The certificate itself (outside the signature) with a repeated `alg`, and
# with an out-of-range number beside the three members.
_enc = b64(dump(licence_payload()))
_sig = b64(SK.sign(_enc.encode(), LICENSE_CONTEXT))
for _name, _cert in (
    ("lic_cert_duplicate_alg.lic",
     f'{{"enc":"{_enc}","sig":"{_sig}","alg":"base64+ed25519+v2","alg":"{PLAIN_ALG}"}}'),
    ("lic_cert_huge_number.lic",
     f'{{"enc":"{_enc}","sig":"{_sig}","alg":"{PLAIN_ALG}","n":-1e400}}'),
):
    (OUT / _name).write_text(
        f"-----BEGIN LICENSE FILE-----\n{b64(_cert.encode())}\n-----END LICENSE FILE-----\n"
    )

(OUT / "constants.txt").write_text(
    "\n".join(
        f"{k}={v}"
        for k, v in {
            "public_key_b64": PK_B64,
            "kid": KID,
            "other_public_key_b64": OTHER_PK_B64,
            "other_kid": OTHER_KID,
            "license_key": LICENCE_KEY,
            "fingerprint": FINGERPRINT,
            "license_id": LICENCE,
            "policy_id": POLICY,
            "product_id": PRODUCT,
            "machine_id": MACHINE,
            "iat": IAT,
            "exp": EXP,
        }.items()
    )
    + "\n"
)
print(f"kid={KID}")
