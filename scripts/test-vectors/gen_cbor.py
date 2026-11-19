"""Generate DIDComm v3 (dCBOR + COSE) test vectors.

Usage: python gen_cbor.py <appendix.md> <out.json>
Keys come from Appendix A (JWK form) of the spec.
Then: python splice_cbor.py <appendix.md> <out.json> rewrites Appendix C.
Random values (CEK, IV, ephemeral keys, ECDSA nonces) differ on every run.
"""
import hashlib
import json
import os
import re
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from dcbor import Tag, enc
from jose import CURVES, b64d, ecdh, gen_ephemeral, priv_from_jwk, pub_from_jwk

# ---- COSE / DIDComm constants
ALG, CTY, KID, IV, TYP, EPK, COUNTERSIG = 1, 3, 4, 5, 16, -1, 11
A256GCM, A256KW, ECDH_ES_A256KW = 3, -5, -31
SIG_ALG = {"Ed25519": -8, "P-256": -7, "P-384": -35, "secp256k1": -47}
SIG_HASH = {"P-256": hashes.SHA256, "P-384": hashes.SHA384, "secp256k1": hashes.SHA256}
COSE_CRV = {"X25519": 4, "P-256": 1, "P-384": 2, "P-521": 3}
T_SIGN1, T_ENCRYPT = 18, 96
MT_SIGNED = "application/didcomm-signed+cbor"
MT_ENC = "application/didcomm-encrypted+cbor"
MT_AUTH = "application/didcomm-authcrypt+cbor"
CEKC_DST = b"DIDComm CEK commitment"


def cose_pub_key(pub, crv):
    if crv == "X25519":
        return {1: 1, -1: 4, -2: pub.public_bytes(Encoding.Raw, PublicFormat.Raw)}
    size = CURVES[crv][1]
    n = pub.public_numbers()
    return {1: 2, -1: COSE_CRV[crv], -2: n.x.to_bytes(size, "big"), -3: n.y.to_bytes(size, "big")}


def rcpt_hash(kids):
    return hashlib.sha256(b".".join(sorted(k.encode() for k in kids))).digest()


def sign(jwk, msg: bytes) -> bytes:
    key = priv_from_jwk(jwk)
    if jwk["crv"] == "Ed25519":
        return key.sign(msg)
    size = CURVES[jwk["crv"]][1]
    r, s = decode_dss_signature(key.sign(msg, ec.ECDSA(SIG_HASH[jwk["crv"]]())))
    return r.to_bytes(size, "big") + s.to_bytes(size, "big")


def sign1(payload: bytes, kid, jwk, typ=None, extra=None):
    prot = {ALG: SIG_ALG[jwk["crv"]], KID: kid.encode()}
    if typ:
        prot[TYP] = typ
    prot.update(extra or {})
    p = enc(prot)
    sig = sign(jwk, enc(["Signature1", p, b"", payload]))
    return enc(Tag(T_SIGN1, [p, {}, payload, sig]))


def encrypt(plaintext: bytes, recipients, typ, cty=None, signer=None):
    """COSE_Encrypt, A256GCM content, ECDH-ES+A256KW per recipient.
    signer=(kid, jwk) makes it authcrypt (ESSR): CEK commitment in the body
    protected header and an RFC 9338 countersignature over the ciphertext."""
    cek, iv = os.urandom(32), os.urandom(12)
    prot = {ALG: A256GCM, IV: iv, TYP: typ, "rcpt": rcpt_hash([k for k, _ in recipients])}
    if cty:
        prot[CTY] = cty
    if signer:
        prot["cekc"] = hashlib.sha256(CEKC_DST + cek).digest()
    p = enc(prot)
    ct = AESGCM(cek).encrypt(iv, plaintext, enc(["Encrypt", p, b""]))
    recs = []
    for kid, jwk in recipients:
        rp = enc({ALG: ECDH_ES_A256KW})
        eph = gen_ephemeral(jwk["crv"])         # fresh ephemeral key per recipient
        z = ecdh(eph, pub_from_jwk(jwk))
        ctx = enc([A256KW, [None, None, None], [None, None, None], [256, rp]])
        kek = HKDF(hashes.SHA256(), 32, salt=None, info=ctx).derive(z)
        recs.append([rp, {EPK: cose_pub_key(eph.public_key(), jwk["crv"]), KID: kid.encode()},
                     aes_key_wrap(kek, cek)])
    unprot = {}
    if signer:
        skid, sjwk = signer
        sp = enc({ALG: SIG_ALG[sjwk["crv"]], KID: skid.encode()})
        sig = sign(sjwk, enc(["CounterSignature", p, sp, b"", ct]))
        unprot[COUNTERSIG] = [sp, {}, sig]
    return enc(Tag(T_ENCRYPT, [p, unprot, ct, recs]))


# ------------------------------------------------------------------ vectors
md = open(sys.argv[1], encoding="utf-8").read()
blocks = re.findall(r"```json\n(.*?)```", md, re.S)
alice = {k["kid"]: k for k in json.loads(blocks[0])}
bob = {k["kid"]: k for k in json.loads(blocks[1])}


def bob_keys(prefix):
    return [(kid, j) for kid, j in bob.items() if kid.startswith(prefix)]


def plaintext(skid=None):
    m = {"id": "1234567890", "type": "https://example.com/protocols/lets_do_lunch/1.0/proposal",
         "from": "did:example:alice", "to": ["did:example:bob"],
         "created_time": 1516269022, "expires_time": 4102444800,  # 2100-01-01: vectors must not expire
         "body": {"messagespecificattribute": "and its value"}}
    if skid:
        m["skid"] = skid
    return m


A1, A2, A3, A4 = (f"did:example:alice#key-{i}" for i in range(1, 5))
out = {"plaintext": enc(plaintext()), "plaintext_skid1": enc(plaintext(A1)),
       "plaintext_skid2": enc(plaintext(A2))}
out["signed_eddsa"] = sign1(out["plaintext"], A1, alice[A1], MT_SIGNED)
out["signed_es256"] = sign1(out["plaintext"], A2, alice[A2], MT_SIGNED)
out["signed_es256k"] = sign1(out["plaintext"], A3, alice[A3], MT_SIGNED)
out["signed_es384"] = sign1(out["plaintext"], A4, alice[A4], MT_SIGNED)
out["anoncrypt_x25519"] = encrypt(out["plaintext"], bob_keys("did:example:bob#key-x25519-"), MT_ENC)
out["anoncrypt_p384"] = encrypt(out["plaintext"], bob_keys("did:example:bob#key-p384-"), MT_ENC)
out["anoncrypt_mixed"] = encrypt(out["plaintext"], bob_keys("did:example:bob#key-"), MT_ENC)
out["anoncrypt_sign_p256"] = encrypt(out["signed_eddsa"], bob_keys("did:example:bob#key-p256-"),
                                     MT_ENC, cty=MT_SIGNED)
out["authcrypt_eddsa_x25519"] = encrypt(out["plaintext_skid1"], bob_keys("did:example:bob#key-x25519-"),
                                        MT_AUTH, signer=(A1, alice[A1]))
out["authcrypt_es256_p384"] = encrypt(out["plaintext_skid2"], bob_keys("did:example:bob#key-p384-"),
                                      MT_AUTH, signer=(A2, alice[A2]))
out["anoncrypt_authcrypt_p521"] = encrypt(out["authcrypt_eddsa_x25519"], bob_keys("did:example:bob#key-p521-"),
                                          MT_ENC, cty=MT_AUTH)
json.dump({k: v.hex() for k, v in out.items()}, open(sys.argv[2], "w"), indent=1)
for k, v in out.items():
    print(f"{k:28s} {len(v):5d} bytes")
