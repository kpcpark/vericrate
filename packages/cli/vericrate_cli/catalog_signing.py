"""Pure-Python RFC 8032 Ed25519 offline signing and SHA-256 pinning for catalog.json.

Zero external dependencies (Python 3.11+ stdlib only). Interoperable with standard
Ed25519 implementations (OpenSSL, Node.js `node:crypto`, libsodium).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .hashing import _is_link_or_junction

# ---------------------------------------------------------------------------
# Strict RFC 8032 Ed25519 Primitives (Pure Python stdlib)
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)

_IDENTITY = (0, 1, 1, 0)

_SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
_PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_PKCS8_V2_RFC8410_PREFIX = bytes.fromhex("3051020101300506032b657004220420")
_PKCS8_V2_RFC8410_PUB_TAG = bytes.fromhex("812100")
_PKCS8_V2_EXPLICIT_PREFIX = bytes.fromhex("3053020101300506032b657004220420")
_PKCS8_V2_EXPLICIT_PUB_TAG = bytes.fromhex("a123032100")

CATALOG_SIG_DOMAIN = b"vericrate-catalog-sig/v1\n"
CATALOG_SIG_TYPE = "vericrate-catalog-ed25519-v1"
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
PUBKEY_PREFIX = "ed25519-pub:"
SEED_PREFIX = "ed25519-seed:"


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = _IDENTITY
    addend = pt
    k = s
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return acc


def _point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % _P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _P != 0:
        return False
    return True


def _point_is_identity(pt: tuple[int, int, int, int]) -> bool:
    return _point_equal(pt, _IDENTITY)


def _point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zinv = pow(z, _P - 2, _P)
    ax = (x * zinv) % _P
    ay = (y * zinv) % _P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    if v == 0:
        return None
    x2 = (u * pow(v, _P - 2, _P)) % _P
    if x2 == 0:
        if sign == 1:
            return None
        return 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    s = int.from_bytes(data, "little")
    sign = (s >> 255) & 1
    y = s & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE_POINT = (_BX, _BY, 1, (_BX * _BY) % _P)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 127
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    return scalar, digest[32:]


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte private seed."""
    scalar, _ = _expand_seed(seed)
    return _point_compress(_point_mul(scalar, _BASE_POINT))


def ed25519_generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh cryptographically random Ed25519 (seed_32, public_key_32) pair."""
    seed = secrets.token_bytes(32)
    return seed, ed25519_public_key_from_seed(seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Produce a deterministic 64-byte RFC 8032 Ed25519 signature."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("Ed25519 message must be bytes")
    scalar, prefix = _expand_seed(seed)
    pub = _point_compress(_point_mul(scalar, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _point_compress(_point_mul(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s = (r + k * scalar) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strictly verify a 64-byte RFC 8032 Ed25519 signature (rejects malleable S and small-order keys/R)."""
    if (
        not isinstance(public_key, (bytes, bytearray))
        or not isinstance(message, (bytes, bytearray))
        or not isinstance(signature, (bytes, bytearray))
    ):
        return False
    if len(public_key) != 32 or len(signature) != 64:
        return False

    a_pt = _point_decompress(bytes(public_key))
    if a_pt is None or _point_is_identity(a_pt) or _point_is_identity(_point_mul(8, a_pt)):
        return False

    r_bytes = bytes(signature[:32])
    s_int = int.from_bytes(signature[32:], "little")
    if s_int >= _L:
        return False

    r_pt = _point_decompress(r_bytes)
    if r_pt is None or _point_is_identity(_point_mul(8, r_pt)):
        return False

    k = int.from_bytes(hashlib.sha512(r_bytes + bytes(public_key) + bytes(message)).digest(), "little") % _L
    lhs = _point_mul(s_int, _BASE_POINT)
    rhs = _point_add(r_pt, _point_mul(k, a_pt))
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Key Encoding / Parsing & SHA-256 Pin Helpers
# ---------------------------------------------------------------------------

def normalize_sha256_pin(pin: str) -> str:
    """Validate and normalize a 64-hex SHA-256 pin string (fail-closed)."""
    if not isinstance(pin, str):
        raise ValueError("SHA-256 pin must be a string")
    cleaned = pin.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :].strip()
    if not SHA256_HEX_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid --catalog-sha256 pin {pin!r}: expected 64 hexadecimal characters"
        )
    return cleaned


def compute_key_id(public_key: bytes) -> str:
    """Compute deterministic 16-hex key fingerprint from a 32-byte Ed25519 public key."""
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(public_key).hexdigest()[:16]


def encode_public_key(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return PUBKEY_PREFIX + base64.b64encode(public_key).decode("ascii")


def encode_private_seed(seed: bytes) -> str:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    return SEED_PREFIX + base64.b64encode(seed).decode("ascii")


def _strip_armor_lines(text: str) -> bytes | None:
    lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
    if len(lines) >= 3 and lines[0].startswith("-----BEGIN ") and lines[-1].startswith("-----END "):
        body = "".join(lines[1:-1])
        try:
            return base64.b64decode(body, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid armored key encoding: {exc}") from exc
    return None


def _decode_public_key_text(text: str) -> bytes:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty Ed25519 public key")

    if cleaned.startswith("{"):
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("JSON public key file must contain an object")
        for field in ("public_key", "public_key_b64", "public_key_hex"):
            val = parsed.get(field)
            if isinstance(val, str) and val.strip():
                return _decode_public_key_text(val)
        raise ValueError("JSON key file does not contain a 'public_key' field")

    armored = _strip_armor_lines(cleaned)
    if armored is not None:
        if len(armored) == len(_SPKI_ED25519_PREFIX) + 32 and armored.startswith(_SPKI_ED25519_PREFIX):
            raw = armored[len(_SPKI_ED25519_PREFIX) :]
        else:
            raise ValueError("Armored public key is not a valid Ed25519 SubjectPublicKeyInfo (OID 1.3.101.112)")
    elif cleaned.startswith(PUBKEY_PREFIX):
        try:
            raw = base64.b64decode(cleaned[len(PUBKEY_PREFIX) :].strip(), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in {PUBKEY_PREFIX} key: {exc}") from exc
    elif SHA256_HEX_RE.fullmatch(cleaned.lower()):
        raw = bytes.fromhex(cleaned)
    else:
        try:
            raw = base64.b64decode(cleaned, validate=True)
        except Exception as exc:
            raise ValueError(f"Unsupported Ed25519 public key format: {exc}") from exc
        if len(raw) == len(_SPKI_ED25519_PREFIX) + 32 and raw.startswith(_SPKI_ED25519_PREFIX):
            raw = raw[len(_SPKI_ED25519_PREFIX) :]

    if len(raw) != 32:
        raise ValueError(f"Ed25519 public key must decode to 32 bytes, got {len(raw)}")
    pt = _point_decompress(raw)
    if pt is None or _point_is_identity(pt) or _point_is_identity(_point_mul(8, pt)):
        raise ValueError("Invalid or small-order Ed25519 public key rejected (fail-closed)")
    return raw


def _extract_pkcs8_ed25519_seed(der: bytes) -> bytes | None:
    """Strictly parse Ed25519 PKCS#8 v1 or v2 DER (rejecting trailing junk or mismatched embedded pubkey)."""
    if len(der) == len(_PKCS8_ED25519_PREFIX) + 32 and der.startswith(_PKCS8_ED25519_PREFIX):
        return der[len(_PKCS8_ED25519_PREFIX) :]
    for prefix, pub_tag in (
        (_PKCS8_V2_RFC8410_PREFIX, _PKCS8_V2_RFC8410_PUB_TAG),
        (_PKCS8_V2_EXPLICIT_PREFIX, _PKCS8_V2_EXPLICIT_PUB_TAG),
    ):
        expected_len = len(prefix) + 32 + len(pub_tag) + 32
        if len(der) == expected_len and der.startswith(prefix):
            seed = der[len(prefix) : len(prefix) + 32]
            tag_offset = len(prefix) + 32
            if der[tag_offset : tag_offset + len(pub_tag)] != pub_tag:
                raise ValueError("Malformed Ed25519 PKCS#8 v2 public key tag")
            embedded_pub = der[tag_offset + len(pub_tag) :]
            derived_pub = ed25519_public_key_from_seed(seed)
            if not hmac.compare_digest(embedded_pub, derived_pub):
                raise ValueError("Ed25519 PKCS#8 v2 embedded public key does not match private seed")
            return seed
    return None


def _decode_private_seed_text(text: str) -> bytes:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Empty Ed25519 private key")

    if cleaned.startswith("{"):
        parsed = json.loads(cleaned)
        if not isinstance(parsed, dict):
            raise ValueError("JSON private key file must contain an object")
        alg = parsed.get("algorithm")
        if alg is not None and alg != "ed25519":
            raise ValueError(f"Unsupported key algorithm {alg!r}; expected 'ed25519'")
        for field in ("private_key", "seed_b64", "seed_hex"):
            val = parsed.get(field)
            if isinstance(val, str) and val.strip():
                return _decode_private_seed_text(val)
        raise ValueError("JSON key file does not contain a 'private_key' or 'seed_b64' field")

    armored = _strip_armor_lines(cleaned)
    if armored is not None:
        extracted = _extract_pkcs8_ed25519_seed(armored)
        if extracted is None:
            raise ValueError("Armored private key is not a valid Ed25519 PKCS#8 key (OID 1.3.101.112)")
        raw = extracted
    elif cleaned.startswith(SEED_PREFIX):
        try:
            raw = base64.b64decode(cleaned[len(SEED_PREFIX) :].strip(), validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 in {SEED_PREFIX} key: {exc}") from exc
    elif SHA256_HEX_RE.fullmatch(cleaned.lower()):
        raw = bytes.fromhex(cleaned)
    else:
        try:
            raw = base64.b64decode(cleaned, validate=True)
        except Exception as exc:
            raise ValueError(f"Unsupported Ed25519 private key format: {exc}") from exc
        extracted = _extract_pkcs8_ed25519_seed(raw)
        if extracted is not None:
            raw = extracted

    if len(raw) != 32:
        raise ValueError(f"Ed25519 private seed must decode to 32 bytes, got {len(raw)}")
    return raw


def _looks_like_path(raw: str) -> bool:
    if "\n" in raw or "\r" in raw:
        return False
    if raw.startswith((PUBKEY_PREFIX, SEED_PREFIX, "{")):
        return False
    try:
        return Path(raw).is_file()
    except OSError:
        return False


def _looks_like_nonexistent_key_path(raw: str) -> bool:
    if "\n" in raw or "\r" in raw:
        return False
    if raw.startswith((PUBKEY_PREFIX, SEED_PREFIX, "{", "-----BEGIN ")):
        return False
    lower = raw.lower()
    if lower.endswith((".json", ".pem", ".key", ".pub", ".txt", ".der")):
        return True
    return ("/" in raw or "\\" in raw) and not raw.endswith("=")


def load_ed25519_public_key(key_or_path: str | Path) -> bytes:
    """Load and validate a 32-byte Ed25519 public key from a file path or inline string."""
    if isinstance(key_or_path, Path):
        if not key_or_path.is_file():
            raise FileNotFoundError(f"Ed25519 public key file not found: {key_or_path}")
        return _decode_public_key_text(key_or_path.read_text(encoding="utf-8-sig"))
    raw_str = str(key_or_path).strip()
    if _looks_like_path(raw_str):
        return _decode_public_key_text(Path(raw_str).read_text(encoding="utf-8-sig"))
    try:
        return _decode_public_key_text(raw_str)
    except ValueError as exc:
        if _looks_like_nonexistent_key_path(raw_str):
            raise FileNotFoundError(
                f"Ed25519 public key file not found (and value is not a valid inline key): {raw_str}"
            ) from exc
        raise


def load_ed25519_private_seed(key_or_path: str | Path) -> bytes:
    """Load and validate a 32-byte Ed25519 private seed from a file path or inline string."""
    if isinstance(key_or_path, Path):
        if not key_or_path.is_file():
            raise FileNotFoundError(f"Ed25519 private key file not found: {key_or_path}")
        return _decode_private_seed_text(key_or_path.read_text(encoding="utf-8-sig"))
    raw_str = str(key_or_path).strip()
    if _looks_like_path(raw_str):
        return _decode_private_seed_text(Path(raw_str).read_text(encoding="utf-8-sig"))
    try:
        return _decode_private_seed_text(raw_str)
    except ValueError as exc:
        if _looks_like_nonexistent_key_path(raw_str):
            raise FileNotFoundError(
                f"Ed25519 private key file not found (and value is not a valid inline key): {raw_str}"
            ) from exc
        raise


# ---------------------------------------------------------------------------
# Catalog Offline Signing & Verification Envelope (`catalog.json.sig`)
# ---------------------------------------------------------------------------

def _canonical_statement_bytes(statement: dict[str, Any]) -> bytes:
    return json.dumps(statement, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _build_signed_statement(
    *,
    catalog_sha256: str,
    catalog_size: int,
    item_count: int,
    generated_at: str,
    key_id: str,
    signed_at: str,
    engine_version: str,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "signature_type": CATALOG_SIG_TYPE,
        "algorithm": "ed25519",
        "key_id": key_id,
        "catalog_sha256": catalog_sha256,
        "catalog_size": catalog_size,
        "item_count": item_count,
        "generated_at": generated_at,
        "signed_at": signed_at,
        "engine_version": engine_version,
    }


def sign_catalog_bytes(
    catalog_bytes: bytes,
    private_seed: bytes,
    *,
    signed_at: str | None = None,
) -> dict[str, Any]:
    """Produce a domain-separated detached Ed25519 signature envelope over exact catalog.json bytes."""
    if not isinstance(catalog_bytes, (bytes, bytearray)):
        raise TypeError("catalog_bytes must be bytes")
    raw_bytes = bytes(catalog_bytes)
    try:
        doc = json.loads(raw_bytes.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Cannot sign malformed catalog JSON: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        raise ValueError("Cannot sign malformed catalog JSON: missing 'items' list")

    pub = ed25519_public_key_from_seed(private_seed)
    key_id = compute_key_id(pub)
    cat_sha = hashlib.sha256(raw_bytes).hexdigest()
    now_iso = signed_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    generated_at = str(doc.get("generated_at") or "")
    item_count = len(doc["items"])

    statement = _build_signed_statement(
        catalog_sha256=cat_sha,
        catalog_size=len(raw_bytes),
        item_count=item_count,
        generated_at=generated_at,
        key_id=key_id,
        signed_at=now_iso,
        engine_version=ENGINE_VERSION,
    )
    msg = CATALOG_SIG_DOMAIN + _canonical_statement_bytes(statement)
    sig_bytes = ed25519_sign(private_seed, msg)

    envelope = dict(statement)
    envelope["public_key"] = encode_public_key(pub)
    envelope["signature"] = base64.b64encode(sig_bytes).decode("ascii")
    return envelope


def verify_catalog_signature(
    catalog_bytes: bytes,
    signature_doc: dict[str, Any],
    *,
    trusted_pubkey: bytes | str | Path,
) -> dict[str, Any]:
    """Fail-closed verification of catalog.json bytes against a detached Ed25519 signature.

    CRITICAL: The caller-supplied `trusted_pubkey` is the SOLE trust anchor; any `public_key`
    field embedded in `signature_doc` is cross-checked against `trusted_pubkey` and never
    trusted on its own.
    """
    if isinstance(trusted_pubkey, (bytes, bytearray)):
        if len(trusted_pubkey) != 32:
            raise ValueError("Trusted Ed25519 public key must be exactly 32 bytes")
        trusted_pub_bytes = bytes(trusted_pubkey)
        pt = _point_decompress(trusted_pub_bytes)
        if pt is None or _point_is_identity(pt) or _point_is_identity(_point_mul(8, pt)):
            raise ValueError("Invalid or small-order trusted Ed25519 public key")
    else:
        trusted_pub_bytes = load_ed25519_public_key(trusted_pubkey)

    if not isinstance(signature_doc, dict):
        raise ValueError("Catalog signature envelope must be a JSON object")

    if signature_doc.get("schema_version") != "1.0":
        raise ValueError(f"Unsupported catalog signature schema_version: {signature_doc.get('schema_version')!r}")
    if signature_doc.get("signature_type") != CATALOG_SIG_TYPE:
        raise ValueError(f"Unsupported catalog signature_type: {signature_doc.get('signature_type')!r}")
    if signature_doc.get("algorithm") != "ed25519":
        raise ValueError(f"Unsupported catalog signature algorithm: {signature_doc.get('algorithm')!r}")

    expected_key_id = compute_key_id(trusted_pub_bytes)
    declared_key_id = signature_doc.get("key_id")
    if not isinstance(declared_key_id, str) or not hmac.compare_digest(
        declared_key_id.encode("utf-8"), expected_key_id.encode("utf-8")
    ):
        raise ValueError(
            f"Catalog signature key_id mismatch: signature declares {declared_key_id!r}, "
            f"trusted public key has key_id {expected_key_id!r}"
        )

    embedded_pub = signature_doc.get("public_key")
    if embedded_pub is not None:
        if not isinstance(embedded_pub, str):
            raise ValueError("Catalog signature embedded public_key must be a string")
        embedded_pub_bytes = _decode_public_key_text(embedded_pub)
        if not hmac.compare_digest(embedded_pub_bytes, trusted_pub_bytes):
            raise ValueError("Catalog signature embedded public_key does not match trusted public key")

    raw_bytes = bytes(catalog_bytes)
    try:
        catalog_doc = json.loads(raw_bytes.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Malformed catalog JSON during signature verification: {exc}") from exc
    if not isinstance(catalog_doc, dict) or not isinstance(catalog_doc.get("items"), list):
        raise ValueError("Malformed catalog JSON: missing 'items' list")

    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    declared_sha = signature_doc.get("catalog_sha256")
    if not isinstance(declared_sha, str) or not SHA256_HEX_RE.fullmatch(declared_sha):
        raise ValueError("Catalog signature missing valid 64-hex catalog_sha256")
    if not hmac.compare_digest(actual_sha, declared_sha):
        raise ValueError(
            f"Catalog SHA-256 digest mismatch against signature: expected {declared_sha}, got {actual_sha}"
        )

    declared_size = signature_doc.get("catalog_size")
    if isinstance(declared_size, bool) or not isinstance(declared_size, int) or declared_size != len(raw_bytes):
        raise ValueError(
            f"Catalog byte size mismatch against signature: expected {declared_size!r}, got {len(raw_bytes)}"
        )

    declared_count = signature_doc.get("item_count")
    actual_count = len(catalog_doc["items"])
    if isinstance(declared_count, bool) or not isinstance(declared_count, int) or declared_count != actual_count:
        raise ValueError(
            f"Catalog item_count mismatch against signature: expected {declared_count!r}, got {actual_count}"
        )

    declared_gen = signature_doc.get("generated_at")
    actual_gen = str(catalog_doc.get("generated_at") or "")
    if not isinstance(declared_gen, str) or not hmac.compare_digest(
        declared_gen.encode("utf-8"), actual_gen.encode("utf-8")
    ):
        raise ValueError(
            f"Catalog generated_at mismatch against signature: expected {declared_gen!r}, got {actual_gen!r}"
        )

    signed_at = signature_doc.get("signed_at")
    engine_ver = signature_doc.get("engine_version")
    if not isinstance(signed_at, str) or not signed_at or not isinstance(engine_ver, str) or not engine_ver:
        raise ValueError("Catalog signature missing required signed_at or engine_version metadata")

    sig_b64 = signature_doc.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise ValueError("Catalog signature missing base64 'signature' field")
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 in catalog signature: {exc}") from exc
    if len(sig_bytes) != 64:
        raise ValueError(f"Ed25519 signature must be 64 bytes, got {len(sig_bytes)}")

    statement = _build_signed_statement(
        catalog_sha256=declared_sha,
        catalog_size=declared_size,
        item_count=declared_count,
        generated_at=declared_gen,
        key_id=declared_key_id,
        signed_at=signed_at,
        engine_version=engine_ver,
    )
    msg = CATALOG_SIG_DOMAIN + _canonical_statement_bytes(statement)
    if not ed25519_verify(trusted_pub_bytes, msg, sig_bytes):
        raise ValueError("Ed25519 cryptographic signature verification FAILED for catalog.json")

    return {
        "ok": True,
        "algorithm": "ed25519",
        "key_id": expected_key_id,
        "public_key": encode_public_key(trusted_pub_bytes),
        "catalog_sha256": actual_sha,
        "catalog_size": len(raw_bytes),
        "item_count": actual_count,
        "generated_at": actual_gen,
        "signed_at": signed_at,
    }


def verify_catalog_sha256_pin(catalog_bytes: bytes, expected_sha256: str, *, origin: str = "catalog.json") -> str:
    """Verify exact raw bytes of catalog.json against a caller-supplied 64-hex SHA-256 pin."""
    normalized = normalize_sha256_pin(expected_sha256)
    actual = hashlib.sha256(catalog_bytes).hexdigest()
    if not hmac.compare_digest(actual, normalized):
        raise ValueError(
            f"Catalog SHA-256 pin mismatch for {origin}: expected {normalized}, computed {actual}"
        )
    return actual


def _atomic_write_text(target: Path, text: str, *, private: bool = False) -> None:
    """Atomically write UTF-8 LF text rejecting symlinks/junctions and enforcing 0o600 at creation time for private keys."""
    if _is_link_or_junction(target):
        raise ValueError(f"Refusing to write through symlink or junction: {target}")
    if _is_link_or_junction(target.parent):
        raise ValueError(f"Refusing to write inside symlink or junction directory: {target.parent}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if _is_link_or_junction(target.parent) or _is_link_or_junction(target):
        raise ValueError(f"Refusing to write through symlink or junction: {target}")

    payload = text.replace("\r\n", "\n").encode("utf-8")
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    file_mode = 0o600 if private else 0o666
    fd: int | None = None
    try:
        fd = os.open(str(tmp_path), flags, file_mode)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
        if private and os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        if _is_link_or_junction(target):
            raise ValueError(f"Refusing to overwrite symlink or junction: {target}")
        os.replace(tmp_path, target)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def generate_catalog_keypair_files(
    *,
    out_private: Path | None = None,
    out_public: Path | None = None,
) -> dict[str, Any]:
    """Generate an offline Ed25519 keypair and optionally write private/public key files."""
    if out_private is not None and _is_link_or_junction(out_private):
        raise ValueError(f"Refusing to write private key through symlink or junction: {out_private}")
    if out_public is not None and _is_link_or_junction(out_public):
        raise ValueError(f"Refusing to write public key through symlink or junction: {out_public}")

    seed, pub = ed25519_generate_keypair()
    key_id = compute_key_id(pub)
    pub_str = encode_public_key(pub)
    seed_str = encode_private_seed(seed)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    private_doc = {
        "schema_version": "1.0",
        "algorithm": "ed25519",
        "key_id": key_id,
        "created_at": now_iso,
        "private_key": seed_str,
        "public_key": pub_str,
    }
    public_doc = {
        "schema_version": "1.0",
        "algorithm": "ed25519",
        "key_id": key_id,
        "created_at": now_iso,
        "public_key": pub_str,
    }

    written: list[str] = []
    if out_private is not None:
        _atomic_write_text(out_private, json.dumps(private_doc, indent=2) + "\n", private=True)
        written.append(str(out_private))

    if out_public is not None:
        _atomic_write_text(out_public, json.dumps(public_doc, indent=2) + "\n", private=False)
        written.append(str(out_public))

    result: dict[str, Any] = {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "algorithm": "ed25519",
        "key_id": key_id,
        "public_key": pub_str,
        "written_files": written,
    }
    if out_private is None:
        result["private_key"] = seed_str
    return result


def sign_catalog_file(
    catalog_path: Path,
    key_or_path: str | Path,
    *,
    out_sig_path: Path | None = None,
) -> dict[str, Any]:
    """Sign a local catalog.json file offline and write detached `<catalog>.sig`."""
    raw_cat_path = Path(catalog_path)
    if _is_link_or_junction(raw_cat_path):
        raise ValueError(f"Symlink or junction rejected for catalog file: {raw_cat_path}")
    cat_path = raw_cat_path.resolve()
    if not cat_path.is_file():
        raise FileNotFoundError(f"Catalog file not found: {cat_path}")
    raw_sig_path = (
        Path(out_sig_path) if out_sig_path is not None else raw_cat_path.with_name(raw_cat_path.name + ".sig")
    )
    if _is_link_or_junction(raw_sig_path) or _is_link_or_junction(raw_sig_path.parent):
        raise ValueError(f"Refusing to write signature through symlink or junction: {raw_sig_path}")
    seed = load_ed25519_private_seed(key_or_path)
    raw = cat_path.read_bytes()
    envelope = sign_catalog_bytes(raw, seed)
    _atomic_write_text(raw_sig_path, json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", private=False)
    sig_path = raw_sig_path.resolve()
    return {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "catalog_path": str(cat_path),
        "sig_path": str(sig_path),
        "key_id": envelope["key_id"],
        "public_key": envelope["public_key"],
        "catalog_sha256": envelope["catalog_sha256"],
        "item_count": envelope["item_count"],
        "signed_at": envelope["signed_at"],
    }


def verify_catalog_file(
    catalog_path: Path,
    *,
    sig_path: Path | None = None,
    pubkey: str | Path | None = None,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a local catalog.json offline via SHA-256 pin and/or detached Ed25519 signature."""
    if sig_path is not None and not pubkey:
        raise ValueError("--sig requires --pubkey (or env VERICRATE_CATALOG_PUBKEY)")
    if not pubkey and not expected_sha256:
        raise ValueError("Specify at least one trust anchor: --catalog-sha256 and/or --pubkey")
    raw_cat_path = Path(catalog_path)
    if _is_link_or_junction(raw_cat_path):
        raise ValueError(f"Symlink or junction rejected for catalog file: {raw_cat_path}")
    cat_path = raw_cat_path.resolve()
    if not cat_path.is_file():
        raise FileNotFoundError(f"Catalog file not found: {cat_path}")
    raw = cat_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()

    sha_pinned = False
    if expected_sha256:
        verify_catalog_sha256_pin(raw, expected_sha256, origin=str(cat_path))
        sha_pinned = True

    sig_info: dict[str, Any] | None = None
    if pubkey:
        raw_sig_path = (
            Path(sig_path) if sig_path is not None else raw_cat_path.with_name(raw_cat_path.name + ".sig")
        )
        if _is_link_or_junction(raw_sig_path) or _is_link_or_junction(raw_sig_path.parent):
            raise ValueError(f"Symlink or junction rejected for catalog signature file: {raw_sig_path}")
        resolved_sig = raw_sig_path.resolve()
        if not resolved_sig.is_file():
            raise FileNotFoundError(f"Catalog signature file not found: {resolved_sig}")
        try:
            sig_doc = json.loads(resolved_sig.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            raise ValueError(f"Invalid catalog signature JSON ({resolved_sig}): {exc}") from exc
        sig_info = verify_catalog_signature(raw, sig_doc, trusted_pubkey=pubkey)

    return {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "catalog_path": str(cat_path),
        "catalog_sha256": actual_sha,
        "sha256_pinned": sha_pinned,
        "signature_verified": sig_info is not None,
        "key_id": sig_info["key_id"] if sig_info else None,
        "signed_at": sig_info["signed_at"] if sig_info else None,
    }
