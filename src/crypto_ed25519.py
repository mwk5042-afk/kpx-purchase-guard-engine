"""Pure-Python RFC 8032 Ed25519 signing/verification and strict JSON helpers.

Zero third-party dependencies. Uses disposable synthetic test keys only.
"""
import base64
import hashlib
import json
import secrets
from typing import Any, Tuple

# --- Strict JSON & Hashing ---


def _reject_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def strict_json_loads(raw_text: str) -> Any:
    """Parse strict UTF-8 JSON, rejecting duplicate object keys at any nesting depth."""
    if not isinstance(raw_text, str):
        raise ValueError("JSON input must be string")
    return json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding for hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


# --- Pure-Python RFC 8032 Ed25519 ---
# Standard curve25519 / edwards25519 constants (RFC 8032 Section 5.1)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, p):
    q = _NEUTRAL
    cur = p
    while s > 0:
        if s & 1:
            q = _point_add(q, cur)
        cur = _point_add(cur, cur)
        s >>= 1
    return q


def _point_compress(p) -> bytes:
    x, y, z, _ = p
    zi = _inv(z)
    x = (x * zi) % _P
    y = (y * zi) % _P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def _point_decompress(s: bytes):
    if len(s) != 32:
        raise ValueError("invalid Ed25519 point length")
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _P:
        raise ValueError("invalid Ed25519 y coordinate")
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = pow(v, 3, _P)
    v7 = pow(v, 7, _P)
    x = (u * v3 * pow(u * v7, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        raise ValueError("invalid Ed25519 point (not on curve)")
    if x == 0 and sign:
        raise ValueError("invalid Ed25519 zero sign")
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _point_equal(p, q) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _clamp_scalar(h_prefix: bytes) -> int:
    b = bytearray(h_prefix[:32])
    b[0] &= 248
    b[31] &= 63
    b[31] |= 64
    return int.from_bytes(b, "little")


def ed25519_generate_keypair(seed: bytes = None) -> Tuple[bytes, bytes]:
    """Return (private_seed_32b, public_key_32b)."""
    if seed is None:
        seed = secrets.token_bytes(32)
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = _clamp_scalar(h)
    pub = _point_compress(_point_mul(a, _B))
    return seed, pub


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign message bytes with 32-byte Ed25519 private seed, returning 64-byte signature."""
    h = _sha512(seed)
    a = _clamp_scalar(h)
    prefix = h[32:]
    pub = _point_compress(_point_mul(a, _B))
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    r_point = _point_compress(_point_mul(r, _B))
    k = int.from_bytes(_sha512(r_point + pub + message), "little") % _L
    s = (r + k * a) % _L
    return r_point + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature against 32-byte public key and message bytes."""
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        a_point = _point_decompress(public_key)
        r_bytes = signature[:32]
        r_point = _point_decompress(r_bytes)
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(_sha512(r_bytes + public_key + message), "little") % _L
        lhs = _point_mul(s, _B)
        rhs = _point_add(r_point, _point_mul(k, a_point))
        return _point_equal(lhs, rhs)
    except Exception:
        return False


def sign_envelope(envelope: dict, seed: bytes, key_id: str, sig_field: str = "mac_signature") -> dict:
    """Return copy of envelope with detached Ed25519 signature over canonical payload."""
    body = {k: v for k, v in envelope.items() if k != sig_field}
    canonical = canonical_json_bytes(body)
    sig = ed25519_sign(seed, canonical)
    out = dict(body)
    out[sig_field] = {
        "alg": "ed25519",
        "key_id": key_id,
        "sig_b64": base64.b64encode(sig).decode("ascii"),
    }
    return out


def verify_envelope_signature(envelope: dict, public_key: bytes, expected_key_id: str, sig_field: str = "mac_signature") -> Tuple[bool, str]:
    sig_obj = envelope.get(sig_field)
    if not isinstance(sig_obj, dict):
        return False, "MISSING_SIGNATURE"
    if sig_obj.get("alg") != "ed25519":
        return False, "UNSUPPORTED_SIG_ALG"
    if sig_obj.get("key_id") != expected_key_id:
        return False, "KEY_ID_MISMATCH"
    try:
        sig_bytes = base64.b64decode(sig_obj["sig_b64"], validate=True)
    except Exception:
        return False, "MALFORMED_SIG_B64"
    body = {k: v for k, v in envelope.items() if k != sig_field}
    canonical = canonical_json_bytes(body)
    if not ed25519_verify(public_key, canonical, sig_bytes):
        return False, "SIGNATURE_INVALID"
    return True, "OK"


def ed25519_selftest() -> bool:
    """Verify RFC 8032 Section 7.1 Test Vector 1 (empty message)."""
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected_pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    expected_sig = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    _, pub = ed25519_generate_keypair(seed)
    sig = ed25519_sign(seed, b"")
    return pub == expected_pub and sig == expected_sig and ed25519_verify(pub, b"", sig)
