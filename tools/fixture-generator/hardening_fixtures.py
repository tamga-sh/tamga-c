"""Generates tests/fixtures/hardening/: offline files carrying the fields the
2026-11 hardening work reads (product_id, policy_id, entitlements, license_id).

Deterministic: the Ed25519 key is the one the cross-SDK golden vectors use
(seed 01 02 ... 20), nonces are fixed and Ed25519 signatures are deterministic,
so re-running writes byte-identical files.

Unlike the files in tests/fixtures/offline/ these are NOT cross-checked against
tamga-rust: they exist to exercise the caller-expectation checks (product,
policy, state, entitlements, fingerprint, pairing), whose inputs the server
does not produce on demand. The wire FORMAT is proven by
tests/fixtures/server-machine-files/, which the server's own encoder wrote.

    python3 tools/fixture-generator/hardening_fixtures.py tests/fixtures/hardening
"""

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

OUT = Path(sys.argv[1])
OUT.mkdir(parents=True, exist_ok=True)

SK = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
PK_B64 = base64.b64encode(SK.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
KID = hashlib.sha256(PK_B64.encode()).digest()[:8].hex()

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


def envelope(marker: str, enc: str, alg: str) -> str:
    sig = b64(SK.sign(enc.encode()))
    cert = json.dumps({"enc": enc, "sig": sig, "alg": alg}, separators=(",", ":"))
    return f"-----BEGIN {marker}-----\n{b64(cert.encode())}\n-----END {marker}-----\n"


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
        "scheme": "ED25519_SIGN",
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


def licence_plain(name, payload):
    (OUT / name).write_text(envelope("LICENSE FILE", b64(dump(payload)), "base64+ed25519+v2"))


def licence_encrypted(name, payload, key=LICENCE_KEY):
    nonce = bytes([0x31]) * 12
    ct = AESGCM(derive("tamga:license-file-key-v1", key, b"license-file")).encrypt(
        nonce, dump(payload), None
    )
    (OUT / name).write_text(
        envelope("LICENSE FILE", b64(nonce + ct), "aes-256-gcm+ed25519+v2")
    )


def machine_plain(name, payload):
    (OUT / name).write_text(envelope("MACHINE FILE", b64(dump(payload)), "base64+ed25519+v2"))


def machine_encrypted(name, payload):
    nonce = bytes([0x32]) * 12
    ct = AESGCM(derive("tamga:machine-file-key-v1", LICENCE_KEY, FINGERPRINT.encode())).encrypt(
        nonce, dump(payload), None
    )
    (OUT / name).write_text(
        envelope("MACHINE FILE", b64(nonce) + "." + b64(ct), "aes-256-gcm+ed25519+v2")
    )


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



def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def proof(name, payload):
    p64 = b64url(dump(payload))
    sig = b64url(SK.sign(p64.encode()))
    (OUT / name).write_text(f"v2.{p64}.{sig}")


def proof_payload(**over):
    payload = {
        "v": 2,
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

(OUT / "constants.txt").write_text(
    "\n".join(
        f"{k}={v}"
        for k, v in {
            "public_key_b64": PK_B64,
            "kid": KID,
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
