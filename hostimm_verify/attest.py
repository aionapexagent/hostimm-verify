"""attest: bind a decision to bytes, then make the record tamper-evident.

Two formats are understood, on purpose.

The native `hv` envelope is what this package issues: a canonical payload (component
digest, checks digest, policy digest, issuer, time, nonce) and a signature over it.
It exists so a decision made on Tuesday can be checked on Friday without trusting a
database that nobody can audit.

The second format is DSSE with an in-toto statement, which is what OpenSSF model
signing and Sigstore emit. Reading it matters more than issuing it: every large
artifact ecosystem is converging on that shape, and the useful question is rarely
"is there a signature" but "does the signature name the bytes in front of me". A
signed manifest for a different artifact is the failure this code exists to catch.

Signing backends are pluggable because key management is a deployment decision, not
a library decision. Ed25519 is the default when `cryptography` is installed; HMAC is
the dependency-free fallback for a single machine; `none` records an unsigned
attestation that a strict policy will refuse.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone

SPEC = "hostimm-verify/attestation-v1"
PAYLOAD_TYPE = "application/vnd.hostimm.attest+json"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def pae(payload_type: str, payload_b64: str) -> bytes:
    """DSSE pre-authentication encoding: the bytes a signature actually covers."""
    t = payload_type.encode()
    p = payload_b64.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(p), p)


def digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- keys
def generate_keypair(out_dir: str) -> dict:
    """Write an Ed25519 keypair when cryptography is available, else a shared HMAC key."""
    os.makedirs(out_dir, exist_ok=True)
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
    except ImportError:
        key = secrets.token_bytes(32)
        path = os.path.join(out_dir, "hv-signing.key")
        with open(path, "wb") as fh:
            fh.write(key)
        os.chmod(path, 0o600)
        return {"backend": "hmac", "private": path,
                "note": "cryptography is not installed, so this is a shared HMAC key"}
    priv = Ed25519PrivateKey.generate()
    priv_path = os.path.join(out_dir, "hv-signing.key")
    pub_path = priv_path + ".pub"
    with open(priv_path, "wb") as fh:
        fh.write(priv.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    os.chmod(priv_path, 0o600)
    with open(pub_path, "wb") as fh:
        fh.write(priv.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo))
    return {"backend": "ed25519", "private": priv_path, "public": pub_path}


# ---------------------------------------------------------------- native envelope
def issue(component: dict, findings: list[dict], policy: dict, key: dict | None,
          issued_at: str | None = None) -> dict:
    payload = {
        "spec": SPEC,
        "subject": {
            "id": component["id"],
            "type": component["type"],
            "digest": component["digest"],
            "files": component.get("files", []),
        },
        "checks": {
            "count": len(findings),
            "highest": _highest(findings),
            "findings_digest": digest_bytes(json.dumps(findings, sort_keys=True).encode()),
            "checks": sorted({f["check"] for f in findings}),
        },
        "policy": {"name": policy.get("name", ""), "digest": digest_bytes(
            json.dumps(policy, sort_keys=True).encode())},
        "issued_at": issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nonce": secrets.token_hex(8),
    }
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    payload_b64 = b64e(body.encode())
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": [_sign(pae(PAYLOAD_TYPE, payload_b64), key)] if key else [],
    }


def _highest(findings):
    order = {"none": 0, "low": 1, "medium": 2, "high": 3}
    best = "none"
    for f in findings:
        if order[f["severity"]] > order[best]:
            best = f["severity"]
    return best


def _sign(message: bytes, key: dict | None) -> dict:
    if not key:
        return {"keyid": "none", "sig": ""}
    backend = key.get("backend", "ed25519")
    if backend == "ed25519":
        from cryptography.hazmat.primitives import serialization
        with open(key["private"], "rb") as fh:
            priv = serialization.load_pem_private_key(fh.read(), password=None)
        sig = priv.sign(message)
        return {"keyid": "ed25519:" + hashlib.sha256(
            priv.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw)).hexdigest()[:16],
            "sig": b64e(sig), "backend": "ed25519"}
    if backend == "hmac":
        with open(key["private"], "rb") as fh:
            secret = fh.read()
        return {"keyid": "hmac:" + hashlib.sha256(secret).hexdigest()[:16],
                "sig": b64e(hmac.new(secret, message, hashlib.sha256).digest()), "backend": "hmac"}
    return {"keyid": "none", "sig": ""}


def verify_envelope(env: dict, key: dict | None) -> tuple[bool, str, dict | None]:
    """Return (signature_ok, reason, payload). A valid signature is not a valid claim:
    the caller still has to compare the payload subject with the component on disk."""
    try:
        payload = json.loads(b64d(env["payload"]))
    except (KeyError, ValueError, binascii.Error):
        return False, "payload is not base64 JSON", None
    ptype = env.get("payloadType", "")
    sigs = env.get("signatures") or []
    if not sigs or not sigs[0].get("sig"):
        return False, "unsigned", payload
    sig = sigs[0]
    backend = sig.get("backend", "ed25519")
    message = pae(ptype, env["payload"])
    try:
        if backend == "ed25519":
            from cryptography.hazmat.primitives import serialization
            with open(key["public"], "rb") as fh:
                pub = serialization.load_pem_public_key(fh.read())
            pub.verify(b64d(sig["sig"]), message)
            return True, "ed25519 signature verified", payload
        if backend == "hmac":
            with open(key["private"], "rb") as fh:
                secret = fh.read()
            expect = hmac.new(secret, message, hashlib.sha256).digest()
            if hmac.compare_digest(expect, b64d(sig["sig"])):
                return True, "hmac verified", payload
            return False, "hmac mismatch", payload
    except ImportError:
        return False, "signature present but cryptography is not installed to check ed25519", payload
    except Exception as exc:                      # breakage in a hostile file is a finding
        return False, f"signature check failed: {type(exc).__name__}", payload
    return False, f"unknown backend '{backend}'", payload


# ---------------------------------------------------------------- DSSE / in-toto
def read_dsse(path: str) -> dict | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    if "payload" in data and "payloadType" in data:
        return data
    return None


def intoto_subjects(env: dict) -> list[dict]:
    """Subject digests from an in-toto statement carried in a DSSE payload."""
    try:
        payload = json.loads(b64d(env["payload"]))
    except (KeyError, ValueError, binascii.Error):
        return []
    if not isinstance(payload, dict) or "subject" not in payload:
        return []
    out = []
    for subj in payload.get("subject") or []:
        digests = subj.get("digest") or {}
        sha = digests.get("sha256")
        if sha:
            out.append({"name": subj.get("name", ""), "digest": "sha256:" + sha.lower()})
    return out


def subject_binding(env: dict, component_digest: str) -> tuple[bool, str]:
    """Does this signed statement name the bytes we have, or some other artifact?"""
    subjects = intoto_subjects(env)
    if not subjects:
        return False, "no in-toto subject digests in the payload"
    for s in subjects:
        if s["digest"] == component_digest:
            return True, f"subject matches: {s['name']}"
    return False, ("statement signs " + ", ".join(s["digest"][:19] + "..." for s in subjects))


# ---------------------------------------------------------------- audit chain
def append_record(path: str, record: dict) -> dict:
    """One line per decision, chained: record.hash = sha256(prev_hash + payload).

    Reserved keys (n, prev, hash) are added by this function and never part of the
    hashed payload, so a caller cannot accidentally make the chain unverifiable by
    passing a field with one of those names.
    """
    prev = "genesis"
    n = 0
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                n += 1
                try:
                    prev = json.loads(line).get("hash", prev)
                except json.JSONDecodeError:
                    prev = "corrupt"
    payload = {k: v for k, v in record.items() if k not in ("n", "prev", "hash")}
    body = dict(payload)
    body["n"] = n + 1
    body["prev"] = prev
    body["hash"] = digest_bytes((prev + json.dumps(payload, sort_keys=True)).encode())
    os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(body, sort_keys=True) + "\n")
    return body


def verify_chain(path: str) -> tuple[bool, int, str]:
    prev = "genesis"
    n = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return False, n, f"line {n + 1} is not JSON"
            n += 1
            body = {k: v for k, v in rec.items() if k not in ("hash", "prev", "n")}
            if rec.get("prev") != prev:
                return False, n, f"record {n} does not chain to the previous hash"
            expect = digest_bytes((prev + json.dumps(body, sort_keys=True)).encode())
            if rec.get("hash") != expect:
                return False, n, f"record {n} was edited after it was written"
            prev = rec["hash"]
    return True, n, "chain intact"
