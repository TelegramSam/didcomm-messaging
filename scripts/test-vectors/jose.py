"""Minimal JOSE primitives for generating DIDComm v3 test vectors.

Implements exactly what the spec needs: ECDH-ES+A256KW (X25519, P-256/384/521),
A256CBC-HS512 and A256GCM content encryption, and EdDSA/ES256/ES256K JWS.
"""
import base64
import hashlib
import hmac
import json
import os
import struct

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def cjson(o) -> bytes:
    """Compact JSON, insertion order preserved."""
    return json.dumps(o, separators=(",", ":"), ensure_ascii=False).encode()


CURVES = {"P-256": (ec.SECP256R1, 32), "P-384": (ec.SECP384R1, 48),
          "P-521": (ec.SECP521R1, 66), "secp256k1": (ec.SECP256K1, 32)}


# ---------------------------------------------------------------- keys

def priv_from_jwk(j):
    if j["kty"] == "OKP":
        d = b64d(j["d"])
        return {"X25519": x25519.X25519PrivateKey,
                "Ed25519": ed25519.Ed25519PrivateKey}[j["crv"]].from_private_bytes(d)
    curve, _ = CURVES[j["crv"]]
    return ec.derive_private_key(int.from_bytes(b64d(j["d"]), "big"), curve())


def pub_from_jwk(j):
    if j["kty"] == "OKP":
        x = b64d(j["x"])
        return {"X25519": x25519.X25519PublicKey,
                "Ed25519": ed25519.Ed25519PublicKey}[j["crv"]].from_public_bytes(x)
    curve, _ = CURVES[j["crv"]]
    nums = ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(j["x"]), "big"),
                                         int.from_bytes(b64d(j["y"]), "big"), curve())
    return nums.public_key()  # raises if the point is not on the curve


def pub_jwk(pub, crv):
    if crv == "X25519":
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        return {"kty": "OKP", "crv": crv,
                "x": b64e(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))}
    _, size = CURVES[crv]
    n = pub.public_numbers()
    return {"kty": "EC", "crv": crv, "x": b64e(n.x.to_bytes(size, "big")),
            "y": b64e(n.y.to_bytes(size, "big"))}


def gen_ephemeral(crv):
    if crv == "X25519":
        return x25519.X25519PrivateKey.generate()
    return ec.generate_private_key(CURVES[crv][0]())


def ecdh(priv, pub) -> bytes:
    if isinstance(priv, x25519.X25519PrivateKey):
        return priv.exchange(pub)
    return priv.exchange(ec.ECDH(), pub)


# ---------------------------------------------------------------- KDF / KW

def concat_kdf(z: bytes, alg: str, apu: bytes, apv: bytes, bits: int) -> bytes:
    def lp(b):
        return struct.pack(">I", len(b)) + b
    other = lp(alg.encode()) + lp(apu) + lp(apv) + struct.pack(">I", bits)
    out, counter = b"", 1
    while len(out) * 8 < bits:
        out += hashlib.sha256(struct.pack(">I", counter) + z + other).digest()
        counter += 1
    return out[: bits // 8]


def apv_for(kids):
    """DIDComm rule: SHA-256 of the sorted recipient kids joined with '.'."""
    return hashlib.sha256(".".join(sorted(kids)).encode()).digest()


# ---------------------------------------------------------------- content enc

def enc_content(enc, cek, aad: bytes, pt: bytes):
    if enc == "A256CBC-HS512":
        mac_key, enc_key = cek[:32], cek[32:]
        iv = os.urandom(16)
        p = padding.PKCS7(128).padder()
        padded = p.update(pt) + p.finalize()
        e = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
        ct = e.update(padded) + e.finalize()
        al = struct.pack(">Q", len(aad) * 8)
        tag = hmac.new(mac_key, aad + iv + ct + al, hashlib.sha512).digest()[:32]
        return iv, ct, tag
    if enc == "A256GCM":
        iv = os.urandom(12)
        out = AESGCM(cek).encrypt(iv, pt, aad)
        return iv, out[:-16], out[-16:]
    raise ValueError(enc)


def dec_content(enc, cek, aad, iv, ct, tag):
    if enc == "A256CBC-HS512":
        mac_key, enc_key = cek[:32], cek[32:]
        al = struct.pack(">Q", len(aad) * 8)
        exp = hmac.new(mac_key, aad + iv + ct + al, hashlib.sha512).digest()[:32]
        if not hmac.compare_digest(exp, tag):
            raise ValueError("bad tag")
        d = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
        padded = d.update(ct) + d.finalize()
        u = padding.PKCS7(128).unpadder()
        return u.update(padded) + u.finalize()
    if enc == "A256GCM":
        return AESGCM(cek).decrypt(iv, ct + tag, aad)
    raise ValueError(enc)


CEK_LEN = {"A256CBC-HS512": 64, "A256GCM": 32}


# ---------------------------------------------------------------- JWE

def anoncrypt(plaintext: bytes, recipients, enc, typ, cty=None):
    """ECDH-ES+A256KW JWE (General JSON). recipients = [(kid, pub_jwk)]."""
    crv = recipients[0][1]["crv"]
    assert all(r[1]["crv"] == crv for r in recipients), "one curve per JWE"
    epk_priv = gen_ephemeral(crv)
    apv = apv_for([k for k, _ in recipients])
    prot = {"typ": typ}
    if cty:
        prot["cty"] = cty
    prot.update({"alg": "ECDH-ES+A256KW", "enc": enc,
                 "epk": pub_jwk(epk_priv.public_key(), crv), "apv": b64e(apv)})
    prot_b64 = b64e(cjson(prot))
    cek = os.urandom(CEK_LEN[enc])
    iv, ct, tag = enc_content(enc, cek, prot_b64.encode(), plaintext)
    recs = []
    for kid, jwk in recipients:
        z = ecdh(epk_priv, pub_from_jwk(jwk))
        kek = concat_kdf(z, "ECDH-ES+A256KW", b"", apv, 256)
        recs.append({"header": {"kid": kid}, "encrypted_key": b64e(aes_key_wrap(kek, cek))})
    return {"protected": prot_b64, "recipients": recs, "iv": b64e(iv),
            "ciphertext": b64e(ct), "tag": b64e(tag)}


def anondecrypt(jwe, kid, priv_jwk):
    prot = json.loads(b64d(jwe["protected"]))
    assert prot["alg"] == "ECDH-ES+A256KW"
    rec = next(r for r in jwe["recipients"] if r["header"]["kid"] == kid)
    apv = b64d(prot["apv"])
    kids = [r["header"]["kid"] for r in jwe["recipients"]]
    assert apv == apv_for(kids), "apv does not match recipient kids"
    z = ecdh(priv_from_jwk(priv_jwk), pub_from_jwk(prot["epk"]))
    kek = concat_kdf(z, "ECDH-ES+A256KW", b64d(prot.get("apu", "")), apv, 256)
    cek = aes_key_unwrap(kek, b64d(rec["encrypted_key"]))
    pt = dec_content(prot["enc"], cek, jwe["protected"].encode(), b64d(jwe["iv"]),
                     b64d(jwe["ciphertext"]), b64d(jwe["tag"]))
    return prot, pt


# ---------------------------------------------------------------- JWS

ALG_FOR = {"Ed25519": "EdDSA", "P-256": "ES256", "secp256k1": "ES256K"}


def jws_sign(payload: bytes, signer_jwk, protected: dict, unprotected=None):
    p_b64 = b64e(cjson(protected))
    pl_b64 = b64e(payload)
    msg = f"{p_b64}.{pl_b64}".encode()
    key = priv_from_jwk(signer_jwk)
    if signer_jwk["crv"] == "Ed25519":
        sig = key.sign(msg)
    else:
        size = CURVES[signer_jwk["crv"]][1]
        r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    entry = {"protected": p_b64, "signature": b64e(sig)}
    if unprotected:
        entry["header"] = unprotected
    return {"payload": pl_b64, "signatures": [entry]}


def jws_verify(jws, pub_jwk_):
    assert len(jws["signatures"]) == 1
    s = jws["signatures"][0]
    msg = f"{s['protected']}.{jws['payload']}".encode()
    sig = b64d(s["signature"])
    pub = pub_from_jwk(pub_jwk_)
    if pub_jwk_["crv"] == "Ed25519":
        pub.verify(sig, msg)
    else:
        half = len(sig) // 2
        der = encode_dss_signature(int.from_bytes(sig[:half], "big"),
                                   int.from_bytes(sig[half:], "big"))
        pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
    return json.loads(b64d(s["protected"])), b64d(jws["payload"])
