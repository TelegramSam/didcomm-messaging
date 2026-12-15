## Security

### Message Encryption

DIDComm Messages are encrypted with the keys of a single DID. A message being sent to multiple DIDs MUST be encrypted for each DID independently. <span class="req" id="req-enc-mixed-curves"></span>The recipient keys of one encrypted message MAY be on different curves: each COSE_recipient carries its own ephemeral key on the curve of its recipient key (see [COSE_Encrypt Construction](#cose_encrypt-construction)), so a single encryption can reach every key of a DID. A sender encrypting to a DID SHOULD include every `keyAgreement` key of that DID whose curve it supports, and MAY omit keys on curves it does not support.

DIDComm supports two types of message encryption: Authenticated Sender Encryption ("authcrypt") and Anonymous Sender Encryption ("anoncrypt"). Both forms are encrypted to the recipient DID. Only authcrypt provides direct assurances of who the sender is. Each encrypted message MUST use either authcrypt or anoncrypt.

* **Anoncrypt** encrypts a message to the recipient's keys using ephemeral sender keys. The recipient learns nothing about who sent the message.
* **Authcrypt** uses the ESSR construction: the message is anoncrypted, and the sender signs the result together with the identity of the intended recipients. The recipient learns, and can prove, who sent the message.

Both forms are [COSE_Encrypt](https://www.rfc-editor.org/rfc/rfc9052#section-5.1) structures, encoded according to [Encoding](#encoding). For the purposes of interoperability, DIDComm messaging does not support all COSE algorithms; rather, it takes a subset of the algorithms registered in the [IANA COSE Algorithms registry](https://www.iana.org/assignments/cose/cose.xhtml#algorithms) that are applicable for secure messaging. These supported algorithms are listed in tables later in the spec.

> Note: DIDComm Messaging v2 implemented authcrypt with the [ECDH-1PU](https://tools.ietf.org/html/draft-madden-jose-ecdh-1pu-04) key agreement algorithm, using JOSE. This version replaces ECDH-1PU with ESSR, and JOSE with COSE.

#### Anonymous Encryption

When a sender would like to encrypt a message for a recipient DID or multiple recipient DIDs but not be authenticated by the recipients, the sender MUST construct a COSE_Encrypt structure as described in [COSE_Encrypt Construction](#cose_encrypt-construction), using the key agreement algorithm `ECDH-ES + A256KW` defined in [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053#section-6.4).

Anonymous encryption removes authentication of the sender, which is a significant benefit of DIDComm Messaging; it may make sense, but should only be done thoughtfully, when the context of the use case justifies it. An anoncrypted message is repudiable: since anyone holding the recipient's public key could have produced it, it proves nothing about its sender. Further discussion of message authentication can be found in the [DIDComm Guidebook](https://didcomm.org/book/v2).

Anoncrypt is also the building block of authcrypt, and is used to wrap authcrypt messages when the identity of the sender must be hidden. See [Protecting the Sender Identity](#protecting-the-sender-identity).

#### Sender Authenticated Encryption

Authcrypt uses **ESSR** ("Encrypt Sender-key, then Sign Receiver-key"), a composition of public key encryption and digital signatures described in [On the Security of Joint Signature and Encryption](https://eprint.iacr.org/2001/079) (An, Dodis, and Rabin) and recommended in [Public key authenticated encryption and why you want it](https://neilmadden.blog/2018/11/26/public-key-authenticated-encryption-and-why-you-want-it-part-ii/) by the author of ECDH-1PU. ESSR has two steps:

1. **Encrypt Sender-key.** The sender's key identifier is placed *inside* the plaintext, and the plaintext is encrypted to the recipient keys.
2. **Sign Receiver-key.** The sender signs the resulting ciphertext *together with* the identity of the recipient keys.

Binding the sender key inside the ciphertext prevents an attacker from stripping the sender's signature and replacing it with their own: the replacement signer would not match the sender key found after decryption. Binding the recipient keys into the signature prevents a recipient from re-targeting a signed ciphertext at a different party.

Authcrypt provides the following properties:

* **Confidentiality and integrity** of the message, to the recipient keys.
* **Sender authentication.** Only the holder of the sender's signing key can produce a valid authcrypt message.
* **Resistance to key-compromise impersonation.** An attacker who compromises a recipient's key can read messages sent to that key, but cannot forge messages from other senders to that recipient.
* **Insider security.** No recipient can use a message it received to forge a message from the sender to any other recipient.
* **Recipient binding.** A signed message cannot be redirected to recipients the sender did not choose.
* **Signature verification before decryption.** A recipient can reject forged messages without performing any decryption.
* **Independent sender and recipient key types.** The sender signs with a key from the `authentication` section of its DID document; it does not need a `keyAgreement` key on the same curve as the recipient.

Authcrypt messages are **non-repudiable**. The signature can be verified by anyone who holds the authcrypt message, and proves that the sender produced the ciphertext for the identified recipient keys. A recipient that discloses the content encryption key can additionally prove the content of the message to third parties. Senders that require authenticated but repudiable communication cannot obtain it from authcrypt.

> Note: Parties that need authenticated messages that are repudiable can set up a [session](#sessions). Session messages are authenticated with keys that both members hold, so neither can prove to a third party what the other wrote.

#### COSE_Encrypt Construction

Anoncrypt and authcrypt messages are tagged COSE_Encrypt structures (CBOR tag 96). The sender constructs one as follows.

The **body protected header** MUST contain:

| Label | Name | Value |
|-------|------|-------|
| `1` | alg | The content encryption algorithm (see [Curves and Content Encryption Algorithms](#curves-and-content-encryption-algorithms)). |
| `5` | IV | The nonce for the content encryption algorithm. |
| `16` | typ | `application/didcomm-encrypted+cbor` for anoncrypt; `application/didcomm-authcrypt+cbor` for authcrypt. |
| `"rcpt"` | recipient binding | The recipient binding hash, computed as described below. |

<span class="req" id="req-enc-rcpt"></span>The value of `rcpt` MUST be the SHA-256 hash of the recipient key identifiers: the `kid` values of all recipients, as UTF-8 byte strings, sorted in bytewise lexicographic order and joined with a `.` (`0x2E`) byte.

<span class="req" id="req-enc-cty"></span>When the plaintext is itself an envelope (anoncrypt(sign(plaintext)) or anoncrypt(authcrypt(plaintext))), the body protected header MUST also contain the `content type` parameter (label `3`), set to the media type of the inner envelope. When the plaintext is a plaintext message, the `content type` parameter MUST NOT be present.

Authcrypt messages MUST also contain, in the body protected header, the CEK commitment described in [Authcrypt Construction](#authcrypt-construction).

The IV is carried in the protected header, rather than the unprotected header, so that it is covered by the authcrypt signature. The body unprotected header MUST be empty for anoncrypt, and MUST contain only the countersignature for authcrypt.

<span class="req" id="req-enc-ciphertext"></span>The **ciphertext** MUST be produced by encrypting the plaintext with a randomly generated content encryption key (CEK) and the IV, using the `Enc_structure` of [RFC 9052, Section 5.3](https://www.rfc-editor.org/rfc/rfc9052#section-5.3) with context `"Encrypt"` and an empty external AAD.

The **recipients** array MUST contain one COSE_recipient for each recipient key. Each COSE_recipient:

* <span class="req" id="req-enc-recipient-protected"></span>MUST have a protected header containing only the algorithm (label `1`), `-31` (`ECDH-ES + A256KW`);
* <span class="req" id="req-enc-recipient-unprotected"></span>MUST have an unprotected header containing only the ephemeral key (label `-1`, a COSE_Key) and the recipient key identifier (label `4`, `kid`). The `kid` MUST be a byte string containing the UTF-8 encoding of a DID URL that identifies a verification method in the `keyAgreement` section of the recipient's DID document;
* <span class="req" id="req-enc-kek"></span>MUST contain the CEK wrapped with A256KW, using a key encryption key derived with HKDF-SHA-256 from the ECDH shared secret, as specified in [RFC 9053, Section 6.4](https://www.rfc-editor.org/rfc/rfc9053#section-6.4). The `COSE_KDF_Context` MUST have `AlgorithmID` `-5` (A256KW), `nil` PartyU and PartyV information, and `SuppPubInfo` containing a `keyDataLength` of `256` and the COSE_recipient protected header. No salt is used.

A fresh ephemeral key MUST be generated for each recipient. It MUST be on the same curve as the recipient key. Recipients in one COSE_Encrypt MAY use different curves.

Recipients MUST verify that `rcpt` matches the `kid` values in `recipients`, and that one of those `kid` values identifies a key held by the recipient.

#### Authcrypt Construction

An authcrypt message is a COSE_Encrypt structure, constructed as described above, with two additions: a commitment to the content encryption key, and a countersignature by the sender. The sender constructs it as follows:

1. Prepare the plaintext message. It MUST contain a `from` header and a [`skid` header](#message-headers). The `skid` value MUST be a DID URL that identifies a verification method in the `authentication` section of the DID document of the DID in `from`.
2. <span class="req" id="req-auth-cekc"></span>Generate the CEK. The body protected header MUST contain the CEK commitment, label `"cekc"`, whose value MUST be SHA-256(`"DIDComm CEK commitment"` &#124;&#124; CEK): the SHA-256 hash of the ASCII string `DIDComm CEK commitment` followed by the CEK.
3. Encrypt the plaintext, and wrap the CEK for each recipient, as described in [COSE_Encrypt Construction](#cose_encrypt-construction), with `typ` set to `application/didcomm-authcrypt+cbor`.
4. <span class="req" id="req-auth-countersign"></span>Sign the ciphertext with the key identified by `skid`, producing a COSE_Countersignature as defined in [RFC 9338](https://www.rfc-editor.org/rfc/rfc9338), and place it in the body unprotected header under the label `11` ("Countersignature version 2"). The value under label `11` MUST be a single COSE_Countersignature, not an array of countersignatures. The COSE_Countersignature protected header MUST contain the signature algorithm (label `1`, see [Message Signing](#algorithms)) and the signer key identifier (label `4`, the UTF-8 encoding of the `skid` value). The signature MUST be computed over the `Countersign_structure` with context `"CounterSignature"`, the body protected header, the countersignature protected header, an empty external AAD, and the ciphertext as payload.

The countersignature covers the body protected header, which contains `rcpt`; this is the "Sign Receiver-key" step of ESSR. It also covers the IV, the ciphertext, and the CEK commitment.

AES-GCM and ChaCha20/Poly1305 are not *committing*: a malicious sender could construct one ciphertext that decrypts to different plaintexts under different keys, and wrap a different key for each recipient, or later claim that a signed ciphertext contained a different message. The CEK commitment, covered by the signature, binds the signed ciphertext to a single CEK.

An authcrypt message has the following structure, shown in [CBOR diagnostic notation](https://www.rfc-editor.org/rfc/rfc8949#section-8):

```text
96([
  / protected / << {
    1: 3,                                          / alg: A256GCM /
    5: h'...',                                     / IV /
    16: "application/didcomm-authcrypt+cbor",      / typ /
    "cekc": h'...',                                / CEK commitment /
    "rcpt": h'...'                                 / recipient binding /
  } >>,
  / unprotected / {
    11: [                                          / countersignature /
      << { 1: -8, 4: 'did:example:alice#key-1' } >>,
      {},
      h'...'                                       / signature /
    ]
  },
  / ciphertext / h'...',
  / recipients / [
    [
      << { 1: -31 } >>,                            / ECDH-ES + A256KW /
      { 4: 'did:example:bob#key-x25519-1',         / kid /
        -1: { 1: 1, -1: 4, -2: h'...' } },         / ephemeral key /
      h'...'                                       / wrapped CEK /
    ]
  ]
])
```

#### Authcrypt Verification

The recipient of an authcrypt message MUST perform the following steps, and MUST reject the message if any step fails:

1. Verify that the body protected header `typ` is `application/didcomm-authcrypt+cbor`, and that the body unprotected header contains only label `11`, whose value is a single COSE_Countersignature. An array of countersignatures, even one holding a single countersignature, MUST be rejected. Read the signer `kid` from the countersignature protected header.
2. Resolve the DID in `kid`, and verify that `kid` identifies a verification method in the `authentication` section of the resolved DID document.
3. Verify the countersignature using that verification method. This step requires no decryption, and SHOULD be performed before any decryption.
4. Verify that `rcpt` matches the `kid` values of the `recipients`, and that one of those `kid` values identifies a key held by the recipient.
5. Unwrap the CEK, and verify that `cekc` is the commitment to that CEK.
6. Decrypt the ciphertext.
7. Verify that the `skid` header of the decrypted plaintext is identical to the countersignature `kid`, and that the `from` header of the plaintext is the DID of that `kid`.

A plaintext message that contains a `skid` header but was not received inside an authcrypt envelope that passes these checks (for example, a message whose countersignature has been removed, received as anoncrypt) MUST be rejected.

#### Unpacking

<span class="req" id="req-unpack-algorithm"></span>A recipient MUST process a received message as follows, and MUST reject the message if any step fails. Steps marked *ordered* MUST be performed in the position given, because security depends on it; the other checks may be performed in any order that produces the same result.

1. Decode the received bytes, validating every data item against [Encoding](#encoding). If the transport reported a media type, it MUST equal the media type of the outermost layer (`application/didcomm-plain+cbor` for a plaintext message).
2. Identify the outermost layer: a CBOR map is a plaintext message; tag 96 with `typ` `application/didcomm-encrypted+cbor` is anoncrypt; tag 96 with `typ` `application/didcomm-authcrypt+cbor` is authcrypt; tag 18 with `typ` `application/didcomm-signed+cbor` is a signed message; tag 16 with `typ` `application/didcomm-session+cbor` is a [session message](#session-messages), which is processed as described in [Receiving a Session Message](#receiving-a-session-message) instead of the steps below (a recipient that does not implement sessions rejects it). Anything else MUST be rejected.
3. *Ordered.* Before opening an envelope, determine its inner layer: the media type in its `content type` header, or a plaintext message when that header is absent (a signed message always contains a plaintext message). A `content type` of `application/didcomm-plain+cbor` MUST be rejected, since the header is only present when the content is an envelope (see [COSE_Encrypt Construction](#cose_encrypt-construction)). <span class="req" id="req-unpack-combination"></span>The layers received so far together with the inner layer MUST form the beginning of one of the envelope combinations allowed in [IANA Media Types](#iana-media-types); a recipient MUST reject any other combination without decrypting the inner layer.
4. Open the envelope:
   * anoncrypt: verify that the unprotected header is empty and that `rcpt` matches the recipient `kid` values, then unwrap the CEK with a key the recipient holds and decrypt;
   * authcrypt: perform steps 1&ndash;6 of [Authcrypt Verification](#authcrypt-verification), in that order (*ordered*: the countersignature is verified before any decryption);
   * signed: decode the payload as in step 5, then perform [Message Signing &gt; Verification](#verification), which uses the `from` header of the payload. The signature is verified before the payload is used for anything else.
5. Decode the contents with the rules of [Encoding](#encoding). Their layer MUST be the one determined in step 3. <span class="req" id="req-unpack-cty-typ"></span>When the contents are an envelope, its `typ` header MUST equal the outer envelope's `content type` header (compared as in [IANA Media Types](#iana-media-types)); both are authoritative, and a recipient MUST reject a message in which they differ. Repeat from step 3 until a plaintext message is reached.
6. *Ordered, after all layers are opened.* Validate the plaintext message against [Plaintext Message Structure](#plaintext-message-structure) and the [Plaintext Data Model](#plaintext-data-model); then perform step 7 of [Authcrypt Verification](#authcrypt-verification) and the checks of [Message Layer Addressing Consistency](#message-layer-addressing-consistency); then verify `from_prior`, if present (see [DID Rotation](#did-rotation)).
7. Apply the recipient rule for `expires_time` (see [Message Headers](#message-headers)).

This specification does not standardize the reason reported for a rejection; when several checks fail, implementations may report different ones.

#### Curves and Content Encryption Algorithms

For the keys involved in key agreement (the recipient keys and the ephemeral sender keys), the first three elliptic curves in this table MUST be supported, and P-521 is optional. P-521 is used only for key agreement; no signature algorithm is defined for it (see [Algorithms](#algorithms)).

| Curve  | COSE `crv` | Description                                                  |
| ------ | ---------- | ------------------------------------------------------------ |
| X25519 | 4 | The underlying curve is actually `Curve25519`, however when used in the context of Diffie-Hellman the identifier of `X25519` is used. Key type OKP (`kty` 1). |
| P-384  | 2 | NIST defined P-384 elliptic curve. Key type EC2 (`kty` 2). |
| P-256  | 1 | NIST defined P-256 elliptic curve - deprecated in favor of P-384. Key type EC2 (`kty` 2). |
| P-521  | 3 | NIST defined P-521 elliptic curve. Optional. Key type EC2 (`kty` 2). |

Ephemeral EC2 keys MUST include the y-coordinate as a byte string (point compression is not used). <span class="req" id="req-enc-epk"></span>An ephemeral key MUST contain only the key type (label `1`), the curve (label `-1`), the x-coordinate (label `-2`) and, for EC2 keys, the y-coordinate (label `-3`); each coordinate MUST be a byte string of exactly the length of the curve's field elements (32 bytes for X25519 and P-256, 48 for P-384, 66 for P-521). A recipient MUST reject an ephemeral key that has other labels or coordinates of another length.

The keys used to sign authcrypt messages are listed in [Message Signing](#algorithms).

To prevent invalid curve and weak point attacks, implementations that decrypt messages from a NIST curve MUST verify that the received ephemeral public key is on the curve in question. This check may already be done by some COSE libraries, but developers should not assume this is the case. See [this explanation](http://blog.intothesymmetry.com/2017/03/critical-vulnerability-in-json-web.html) of the risk, and [this practical guide](https://neilmadden.blog/2017/05/17/so-how-do-you-validate-nist-ecdh-public-keys/) for how to perform the verification correctly. <span class="req" id="req-enc-x25519-zero"></span>Implementations that decrypt messages using X25519 MUST reject a message whose shared secret is all zeros, which results from a low-order ephemeral public key ([RFC 7748, Section 6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1)).

| Algorithm | COSE `alg` | Description | Requirements |
| --------- | ---------- | ----------- | ------------ |
| A256GCM   | 3  | AES-GCM with a 256 bit key and a 96 bit nonce | Required |
| ChaCha20/Poly1305 | 24 | ChaCha20/Poly1305 with a 256 bit key and a 96 bit nonce | Optional |

Both algorithms may be used for anoncrypt and authcrypt.

Implementations MUST choose nonces securely. Since every message uses a fresh randomly generated CEK, a randomly generated nonce is sufficient.

#### Key Wrapping Algorithms

| KW Algorithm      | COSE `alg` | Description |
| ----------------- | ---------- | ----------- |
| ECDH-ES + A256KW  | -31 | ECDH ephemeral-static key agreement with HKDF-SHA-256, and AES Key Wrap with a 256 bit key, as defined in [RFC 9053, Section 6.4](https://www.rfc-editor.org/rfc/rfc9053#section-6.4), using any of the curves above. |

#### Perfect Forward Secrecy

The mapping of the Perfect Forward Secrecy concepts to stateless DIDComm messages requires some discussion. Please refer to the [DIDComm Guidebook](https://didcomm.org/book/v2/pfs) for details. Parties that need forward secrecy and post-compromise security for a conversation can use a [session](#sessions), whose baseline suite is a double ratchet.

Both anoncrypt and authcrypt encrypt each message using fresh ephemeral keys. Compromise of a sender's long-term signing key does not allow previously sent messages to be decrypted. Compromise of a recipient's `keyAgreement` key does allow messages previously sent to that key to be decrypted.

#### Man in the Middle

DIDComm Messaging's guarantees with respect to man-in-the-middle attacks are easily misunderstood, since DIDs rather than human identity are the concern of the algorithm. Please refer to the [DIDComm Guidebook](https://didcomm.org/book/v2/mitm) for details.

#### Key IDs

Keys used by DIDComm envelopes will probably be sourced from the DIDs exchanged between two agents. Recipient encryption keys are retrieved from the recipient DID document's `keyAgreement` verification relationship, and sender signing keys used by authcrypt are retrieved from the sender DID document's `authentication` verification relationship, as per the [DID Document Keys](https://identity.foundation/didcomm-messaging/spec/#did-document-keys) definition. In COSE structures, key identifiers (`kid`, label `4`) are byte strings containing the UTF-8 encoding of the DID URL of the verification method.

When Alice is preparing an authcrypt envelope intended for Bob, the packing process uses a key from the `authentication` section of Alice's DID document and the keys from the `keyAgreement` section of Bob's DID document.

Assuming Alice has a DID document with the following `authentication` definition:

```jsonc
{
  "@context": "https://www.w3.org/ns/did/v1",
  "id": "did:example:123456789abcdefghi",
  ...
  "authentication": [
    {
      "id": "did:example:123456789abcdefghi#keys-1",
      "type": "JsonWebKey2020",
      "controller": "did:example:123456789abcdefghi",
      "publicKeyJwk": {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "G-boxFB6vOZBu-wXkm-9Lh79I8nf9Z50cILaOgKKGww"
      }
    }
  ],
  ...
}
```

The envelope packing process would set the `skid` header of the plaintext, and the `kid` of the countersignature protected header, to `did:example:123456789abcdefghi#keys-1`, and sign the envelope with the corresponding private key.

Assuming she also has Bob's DID document which happens to include the following `keyAgreement` section:

```jsonc
{
  "@context": "https://www.w3.org/ns/did/v1",
  "id": "did:example:jklmnopqrstuvwxyz1",
  ...
  "keyAgreement": [
    {
      "id": "did:example:jklmnopqrstuvwxyz1#key-1",
      "type": "X25519KeyAgreementKey2019", // external (property value)
      "controller": "did:example:jklmnopqrstuvwxyz1",
      "publicKeyBase58": "9hFgmPVfmBZwRvFEyniQDBkz9LmV7gDEqytWyGZLmDXE"
    }
  ],
  ...
}
```

Unless previously coordinated in a layer above DIDComm, the default recipients of the envelope SHOULD include all the `keyAgreement` entries representing Bob. This allows Bob to decrypt his messages on any device he controls, without sharing keys across his devices. The corresponding `kid` header for this recipient MUST be a DID URL pointing to a corresponding verification method in the DID document. This verification method MUST be associated with the `keyAgreement` verification relationship and the verification material MUST be retrieved from the DID document to execute the ECDH-ES key agreement for content key wrapping.

When Bob receives an authcrypt envelope, the unpacking process on his end resolves the countersignature `kid` using the `authentication` section of Alice's DID document in order to obtain her public key, and verifies the countersignature. It then decrypts the COSE_Encrypt structure using the private key matching one of the `recipients` entries, and checks that the `skid` header of the plaintext matches the countersignature `kid`. See [Authcrypt Verification](#authcrypt-verification).

#### Protecting the Sender Identity

An authcrypt envelope necessarily reveals the key identifier of its sender (the countersignature `kid`), and carries a signature that anyone holding the envelope can verify. Any party that observes an authcrypt envelope, including a mediator that receives it as the payload of a `forward` message, can therefore learn the identity of the sender and prove that the sender sent a message to the identified recipients. In the case of communication between public DIDs, this allows outside parties to directly correlate the sender of an encrypted message to a known identity.

If two communicating parties establish single-purpose DIDs (e.g., peer DIDs) for secure communication, then the correlation to any publicly known identities may be limited, although multiple messages referencing the same DIDs will still provide an opportunity for correlation.

A layer of anonymous encryption may be applied around an authcrypt envelope, encrypted to the same recipient, obscuring the sender's identity and signature from all but that recipient. This anoncrypt(authcrypt(plaintext)) combination SHOULD be used whenever the authcrypt envelope will pass through any party, including a mediator, that should not learn the identity of the sender. The anonymous encryption applied to `forward` messages for mediators protects the envelope from network observers, but not from the mediator that unwraps it.

#### Examples

See [Appendix C.3](#c3-didcomm-encrypted-messages) for anoncrypt examples and [Appendix C.4](#c4-didcomm-authcrypt-messages) for authcrypt examples.
