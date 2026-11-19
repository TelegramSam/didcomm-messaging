"""Rewrite Appendix C of appendix.md with the CBOR vectors (diag + hex)."""
import json, sys, textwrap
from dcbor import decode, diag
app_path, vec_path = sys.argv[1], sys.argv[2]
v = {k: bytes.fromhex(h) for k, h in json.load(open(vec_path)).items()}

def hexblock(b): return "```text\n" + "\n".join(textwrap.wrap(b.hex(), 64)) + "\n```\n"
def dblock(b): return "```text\n" + diag(decode(b)) + "\n```\n"
def jview(b):
    def conv(x):
        if isinstance(x, tuple): return {k: conv(val) for k, val in x[1]}
        if isinstance(x, list): return [conv(i) for i in x]
        return x
    return "```json\n" + json.dumps(conv(decode(b)), indent=3, separators=(",", ":")) + "\n```\n"
def example(title, key, note=""):
    return (f"{title}{(' ' + note) if note else ''} ({len(v[key])} bytes).\n\n" + dblock(v[key]) +
            "\nEncoded:\n\n" + hexblock(v[key]) + "\n")

C = f"""### Appendix C. Test Vectors 

This section provides the test vectors. The following the test vectors might be used to validate implementations of DIDComm Messaging. The test vectors use private keys defined in the [Appendix A](#appendix-a-secrets-for-test-vectors) and public keys defined in the [Appendix B](#appendix-b-diddocs-for-test-vectors). In COSE structures, key identifiers (`kid`) are byte strings containing the UTF-8 encoding of the key's DID URL.

Each example is shown in [CBOR diagnostic notation](https://www.rfc-editor.org/rfc/rfc8949#section-8), followed by its exact encoding in hexadecimal. In diagnostic notation, `<< ... >>` denotes a byte string containing the encoding of the enclosed CBOR data item, and `'...'` denotes a byte string containing the enclosed ASCII text. Every encoding, including those inside byte strings, conforms to [Encoding](#encoding). Signatures using ECDSA (ES256, ES384, ES256K) and all encryptions use random values, so implementations will not reproduce these encodings exactly, but MUST be able to verify and decrypt them.

#### C.1. DIDComm Plaintext Messages

The following example defines a DIDComm plaintext message, shown in its [JSON View](#json-view). The message is used for DIDComm Signed Messages and anoncrypt DIDComm Encrypted Messages.

{jview(v["plaintext"])}
Encoded ({len(v["plaintext"])} bytes):

{hexblock(v["plaintext"])}
Authcrypt requires the plaintext to carry the sender's signing key identifier in the `skid` header. The following plaintext is encrypted in the first and third authcrypt examples in [C.4](#c4-didcomm-authcrypt-messages).

{jview(v["plaintext_skid1"])}
Encoded ({len(v["plaintext_skid1"])} bytes):

{hexblock(v["plaintext_skid1"])}
The second authcrypt example in [C.4](#c4-didcomm-authcrypt-messages) encrypts the following plaintext, whose `skid` is `did:example:alice#key-2`.

{jview(v["plaintext_skid2"])}
Encoded ({len(v["plaintext_skid2"])} bytes):

{hexblock(v["plaintext_skid2"])}
#### C.2. DIDComm Signed Messages

This section provides examples for DIDComm Signed Messages. Examples sign the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

{example("This example uses EdDSA (key `did:example:alice#key-1`), and is deterministic", "signed_eddsa")}{example("This example uses ES256 (key `did:example:alice#key-2`)", "signed_es256")}{example("This example uses ES256K (key `did:example:alice#key-3`)", "signed_es256k")}{example("This example uses ES384 (key `did:example:alice#key-4`)", "signed_es384")}#### C.3. DIDComm Encrypted Messages

This section provides examples of anoncrypt messages. Examples encrypt the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

{example("This example uses ECDH-ES + A256KW to Bob's three X25519 keys, and A256GCM for content encryption", "anoncrypt_x25519")}{example("This example uses ECDH-ES + A256KW to Bob's two P-384 keys, and A256GCM for content encryption", "anoncrypt_p384")}{example("This example uses ECDH-ES + A256KW to all nine of Bob's keys, on four different curves (X25519, P-256, P-384, and P-521), in a single COSE_Encrypt, and A256GCM for content encryption. Each recipient entry has an ephemeral key on its own curve", "anoncrypt_mixed")}{example("This example anoncrypts the first [signed message](#c2-didcomm-signed-messages) (anoncrypt(sign(plaintext))) using ECDH-ES + A256KW to Bob's two P-256 keys, and A256GCM for content encryption. The `content type` (label `3`) identifies the signed message inside", "anoncrypt_sign_p256")}#### C.4. DIDComm Authcrypt Messages

This section provides examples of authcrypt messages, built with the [ESSR](#sender-authenticated-encryption) construction as described in [Authcrypt Construction](#authcrypt-construction). The plaintexts are shown in [C.1](#c1-didcomm-plaintext-messages).

{example("This example is signed with EdDSA (key `did:example:alice#key-1`), and encrypted with ECDH-ES + A256KW to Bob's three X25519 keys and A256GCM", "authcrypt_eddsa_x25519")}{example("This example is signed with ES256 (key `did:example:alice#key-2`), and encrypted with ECDH-ES + A256KW to Bob's two P-384 keys and A256GCM. The signing key and the recipient keys use different curves", "authcrypt_es256_p384")}{example("In this example, the first authcrypt example above is encrypted a second time (anoncrypt(authcrypt(plaintext))) with ECDH-ES + A256KW to Bob's two P-521 keys and A256GCM. The outer anoncrypt hides the sender's identity and signature from everyone except the recipient. The `content type` (label `3`) identifies the authcrypt message inside", "anoncrypt_authcrypt_p521")}"""
md = open(app_path, encoding="utf-8").read()
i = md.index("### Appendix C. Test Vectors")
open(app_path, "w", encoding="utf-8", newline="\n").write(md[:i] + C.rstrip() + "\n")
print("appendix C rewritten")
