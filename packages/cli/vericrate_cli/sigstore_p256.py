"""Pure-Python stdlib ASN.1 DER Fulcio certificate parser and NIST P-256 ECDSA DSSE verifier."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _der_read_tl(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos + 2 > len(buf):
        raise ValueError("Truncated DER TLV")
    tag, length, pos = buf[pos], buf[pos + 1], pos + 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf) or buf[pos] == 0:
            raise ValueError("Invalid or non-canonical DER length")
        length = int.from_bytes(buf[pos : pos + n], "big")
        if length < 0x80:
            raise ValueError("Non-minimal DER long-form length")
        pos += n
    if pos + length > len(buf):
        raise ValueError("DER value exceeds buffer")
    return tag, buf[pos : pos + length], pos + length


def _der_oid(raw: bytes) -> str:
    if not raw:
        raise ValueError("Empty OID")
    out, val, in_sub = [raw[0] // 40, raw[0] % 40], 0, False
    for b in raw[1:]:
        if not in_sub and b == 0x80:
            raise ValueError("Non-minimal DER OID subidentifier")
        val = (val << 7) | (b & 0x7F)
        in_sub = bool(b & 0x80)
        if not in_sub:
            out.append(val)
            val = 0
    if in_sub:
        raise ValueError("Truncated DER OID")
    return ".".join(str(x) for x in out)


def parse_fulcio_cert_der(cert_der: bytes) -> dict[str, Any]:
    """Parse Fulcio X.509 DER certificate to extract P-256 pubkey and 1.3.6.1.4.1.57264.1.* OIDs."""
    t_cert, cert_body, cert_end = _der_read_tl(cert_der, 0)
    t_tbs, tbs, cpos = _der_read_tl(cert_body, 0)
    t_csig, _, cpos = _der_read_tl(cert_body, cpos)
    t_cval, _, cend = _der_read_tl(cert_body, cpos)
    if t_cert != 0x30 or cert_end != len(cert_der) or t_tbs != 0x30 or t_csig != 0x30 or t_cval != 0x03 or cend != len(cert_body):
        raise ValueError("Invalid X.509 DER structure")
    fields: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(tbs):
        tag, val, pos = _der_read_tl(tbs, pos)
        fields.append((tag, val))
    off = 1 if (fields and fields[0][0] == 0xA0) else 0
    if len(fields) <= off + 5 or fields[off + 5][0] != 0x30:
        raise ValueError("TBSCertificate missing SubjectPublicKeyInfo")

    spki_body = fields[off + 5][1]
    t_alg, alg_seq, sp = _der_read_tl(spki_body, 0)
    t_bit, bitstr, sp_end = _der_read_tl(spki_body, sp)
    if (
        t_alg != 0x30
        or t_bit != 0x03
        or sp_end != len(spki_body)
        or len(bitstr) != 66
        or bitstr[0] != 0
        or bitstr[1] != 0x04
    ):
        raise ValueError("Unsupported SPKI (expected uncompressed EC P-256 key)")

    t_o1, o1, ap = _der_read_tl(alg_seq, 0)
    t_o2, o2, alg_end = _der_read_tl(alg_seq, ap)
    if (
        t_o1 != 0x06
        or t_o2 != 0x06
        or alg_end != len(alg_seq)
        or _der_oid(o1) != "1.2.840.10045.2.1"
        or _der_oid(o2) != "1.2.840.10045.3.1.7"
    ):
        raise ValueError("Unsupported Fulcio key curve (expected NIST P-256)")

    qx = int.from_bytes(bitstr[2:34], "big")
    qy = int.from_bytes(bitstr[34:66], "big")
    if (
        not (0 <= qx < _P256_P and 0 <= qy < _P256_P)
        or (qy * qy - (qx * qx * qx + _P256_A * qx + _P256_B)) % _P256_P != 0
    ):
        raise ValueError("Fulcio EC public key not on NIST P-256 curve")

    oids: dict[str, str] = {}
    for tag, val in fields:
        if tag != 0xA3:
            continue
        t_seq, ext_seq, ext_end = _der_read_tl(val, 0)
        if t_seq != 0x30 or ext_end != len(val):
            raise ValueError("Malformed X.509 Extensions sequence")
        epos = 0
        while epos < len(ext_seq):
            t_ext, ext, epos = _der_read_tl(ext_seq, epos)
            if t_ext != 0x30:
                raise ValueError("Malformed X.509 Extension element")
            t_oid, ob, p1 = _der_read_tl(ext, 0)
            if t_oid != 0x06:
                raise ValueError("Malformed X.509 Extension OID")
            oid = _der_oid(ob)
            t_v, vb, p2 = _der_read_tl(ext, p1)
            if t_v == 0x01:
                t_v, vb, p2 = _der_read_tl(ext, p2)
            if p2 != len(ext):
                raise ValueError(f"Trailing bytes in X.509 Extension {oid}")
            if oid.startswith("1.3.6.1.4.1.57264.1."):
                if t_v != 0x04:
                    raise ValueError(f"Fulcio extension {oid} must be OCTET STRING")
                if oid in oids:
                    raise ValueError(f"Duplicate Fulcio certificate extension OID {oid}")
                sub_id = oid.rsplit(".", 1)[-1]
                is_v2_oid = sub_id.isdigit() and int(sub_id) >= 8
                if is_v2_oid or (vb and vb[0] in (0x0C, 0x16, 0x13)):
                    t_in, inner, end_i = _der_read_tl(vb, 0)
                    if t_in not in (0x0C, 0x16, 0x13) or end_i != len(vb):
                        raise ValueError(f"Malformed ASN.1 string in Fulcio extension {oid}")
                    oids[oid] = inner.decode("utf-8")
                else:
                    oids[oid] = vb.decode("utf-8")

    iss_v2, iss_v1 = oids.get("1.3.6.1.4.1.57264.1.8"), oids.get("1.3.6.1.4.1.57264.1.1")
    if iss_v2 is not None and iss_v1 is not None and iss_v2 != iss_v1:
        raise ValueError("Conflicting Fulcio issuer OIDs (1.3.6.1.4.1.57264.1.8 vs .1.1)")
    dig_v2, dig_v1 = oids.get("1.3.6.1.4.1.57264.1.13"), oids.get("1.3.6.1.4.1.57264.1.3")
    if dig_v2 is not None and dig_v1 is not None and dig_v2.lower() != dig_v1.lower():
        raise ValueError("Conflicting Fulcio source_repository_digest OIDs (1.3.6.1.4.1.57264.1.13 vs .1.3)")

    return {
        "pubkey_xy": (qx, qy),
        "issuer_v2": iss_v2 if iss_v2 is not None else iss_v1,
        "build_signer_uri": oids.get("1.3.6.1.4.1.57264.1.9"),
        "runner_environment": oids.get("1.3.6.1.4.1.57264.1.11"),
        "source_repository_uri": oids.get("1.3.6.1.4.1.57264.1.12"),
        "source_repository_digest": dig_v2 if dig_v2 is not None else dig_v1,
    }


def _p256_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None or p2 is None:
        return p2 if p1 is None else p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P256_P == 0:
            return None
        lam = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P256_P) % _P256_P
    x3 = (lam * lam - x1 - x2) % _P256_P
    return (x3, (lam * (x1 - x3) - y1) % _P256_P)


def _p256_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    cur: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _p256_add(res, cur)
        cur = _p256_add(cur, cur)
        k >>= 1
    return res


def verify_dsse_ecdsa_p256(dsse: dict[str, Any], pubkey_xy: tuple[int, int]) -> bool:
    """Verify ECDSA P-256 signature over DSSE PAE(payloadType, payload) against Fulcio pubkey."""
    try:
        raw_pt, raw_pl = dsse.get("payloadType"), dsse.get("payload")
        if not isinstance(raw_pt, str) or not isinstance(raw_pl, str):
            return False
        pt = raw_pt.encode("utf-8")
        pl = base64.b64decode(raw_pl, validate=True)
        sigs = dsse.get("signatures")
        if not isinstance(sigs, list) or not sigs or not isinstance(sigs[0], dict) or not isinstance(sigs[0].get("sig"), str):
            return False
        sig_der = base64.b64decode(sigs[0]["sig"], validate=True)
        t_seq, seq, end_s = _der_read_tl(sig_der, 0)
        t_r, rb, p1 = _der_read_tl(seq, 0)
        t_s, sb, p2 = _der_read_tl(seq, p1)
        if t_seq != 0x30 or end_s != len(sig_der) or t_r != 0x02 or t_s != 0x02 or p2 != len(seq):
            return False
        if not rb or not sb or (rb[0] & 0x80) or (sb[0] & 0x80):
            return False
        if (len(rb) > 1 and rb[0] == 0 and not (rb[1] & 0x80)) or (len(sb) > 1 and sb[0] == 0 and not (sb[1] & 0x80)):
            return False
        r, s = int.from_bytes(rb, "big"), int.from_bytes(sb, "big")
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False
        pae = f"DSSEv1 {len(pt)} ".encode("ascii") + pt + f" {len(pl)} ".encode("ascii") + pl
        z = int.from_bytes(hashlib.sha256(pae).digest(), "big")
        w = pow(s, -1, _P256_N)
        out = _p256_add(_p256_mul((z * w) % _P256_N, _P256_G), _p256_mul((r * w) % _P256_N, pubkey_xy))
        return out is not None and (out[0] % _P256_N) == r
    except Exception:
        return False


def extract_bundle_leaf_cert_b64(vm: Any) -> str | None:
    if not isinstance(vm, dict):
        return None
    cert = vm.get("certificate")
    if isinstance(cert, dict) and isinstance(cert.get("rawBytes"), str):
        return cert["rawBytes"]
    chain = vm.get("x509CertificateChain")
    certs = chain.get("certificates") if isinstance(chain, dict) else None
    if isinstance(certs, list) and certs and isinstance(certs[0], dict) and isinstance(certs[0].get("rawBytes"), str):
        return certs[0]["rawBytes"]
    return None


def has_valid_sigstore_proof(vm: Any) -> bool:
    if not isinstance(vm, dict):
        return False
    tlog = vm.get("tlogEntries")
    if isinstance(tlog, list) and any(isinstance(e, dict) and bool(e) for e in tlog):
        return True
    ts_data = vm.get("timestampVerificationData")
    ts_list = ts_data.get("rfc3161Timestamps") if isinstance(ts_data, dict) else None
    return isinstance(ts_list, list) and any(isinstance(t, dict) and bool(t) for t in ts_list)


def workflow_uri_matches(uri: str | None, expected_sw: str) -> bool:
    if not isinstance(uri, str) or not uri.startswith("https://github.com/"):
        return False
    a = uri.split("@", 1)[0].removeprefix("https://github.com/").split("/.github/workflows/", 1)
    b = expected_sw.split("/.github/workflows/", 1)
    return len(a) == 2 and len(b) == 2 and a[0].lower() == b[0].lower() and a[1] == b[1]
