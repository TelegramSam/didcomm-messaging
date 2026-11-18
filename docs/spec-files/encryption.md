## Security

### Message Encryption

DIDComm Messages are encrypted with the keys of a single DID. A message being sent to multiple DIDs MUST be encrypted for each DID independently. If a single DID has multiple key types, the keys of each type must be used in a separate encryption of the message. 

DIDComm supports two types of message encryption: Authenticated Sender Encryption ("authcrypt") and Anonymous Sender Encryption ("anoncrypt"). Both forms are encrypted to the recipient DID. Only authcrypt provides direct assurances of who the sender is. Each encrypted message MUST use either authcrypt or anoncrypt.

* **Anoncrypt** encrypts a message to the recipient's keys using an ephemeral sender key. The recipient learns nothing about who sent the message.
* **Authcrypt** uses the ESSR construction: the message is first anoncrypted, then the sender signs the result together with the identity of the intended recipients. The recipient learns, and can prove, who sent the message.

The encrypted form of a JWM is a JWE in General JSON Format. The JOSE family defines [JSON Web Algorithms](https://tools.ietf.org/html/rfc7518) (JWAs) which standardize certain cryptographic operations that are related to preparing JOSE structures. For the purposes of interoperability, DIDComm messaging does not support all JWAs; rather, it takes a subset of the supported algorithms that are applicable for the following cases around secure messaging. These supported algorithms are listed in tables later in the spec.

> Note: DIDComm Messaging v2 implemented authcrypt with the [ECDH-1PU](https://tools.ietf.org/html/draft-madden-jose-ecdh-1pu-04) key agreement algorithm. This version replaces ECDH-1PU with ESSR. ECDH-1PU is not used in this version of the specification.

#### Anonymous Encryption

When a sender would like to encrypt a message for a recipient DID or multiple recipient DIDs but not be authenticated by the recipients, the JWA of `ECDH-ES` defined by [RFC 7518](https://tools.ietf.org/html/rfc7518#section-4.6) MUST be used within the structure of a JWE, as described in [ECDH-ES key wrapping and common protected headers](#ecdh-es-key-wrapping-and-common-protected-headers).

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

> Note: Repudiable authenticated messaging is planned to be provided by a future DIDComm session mechanism, in which parties establish a shared key with an interactive handshake and then authenticate messages under that shared key. Sessions are not yet defined by this specification.

##### Authcrypt Construction

An authcrypt message is a JWS in General JSON Serialization whose payload is an anoncrypt JWE. The sender constructs it as follows:

1. Prepare the plaintext message. It MUST contain a `from` header and a [`skid` header](#message-headers). The `skid` value MUST be a DID URL that identifies a verification method in the `authentication` section of the DID document of the DID in `from`.
2. Encrypt the plaintext as an anoncrypt JWE, as described in [ECDH-ES key wrapping and common protected headers](#ecdh-es-key-wrapping-and-common-protected-headers), to the recipient keys. The content encryption algorithm (`enc`) MUST be `A256CBC-HS512` (see [Curves and Content Encryption Algorithms](#curves-and-content-encryption-algorithms)).
3. Serialize the JWE in General JSON Serialization. Use these bytes as the JWS payload.
4. Sign the payload with the key identified by `skid`, using an algorithm listed in [Message Signing](#algorithms). The JWS MUST contain exactly one signature, and the following parameters MUST be present in the JWS protected header:
    * `typ`: `application/didcomm-authcrypt+json`
    * `cty`: `application/didcomm-encrypted+json`
    * `alg`: the signature algorithm.
    * `kid`: the value of `skid` from the plaintext.

The JWE protected header contains `apv`, which is derived from the sorted list of recipient key identifiers. Because the signature covers the entire JWE, including its protected header, the signature binds the set of recipient keys. This is the "Sign Receiver-key" step of ESSR; no additional header is required.

An authcrypt message has the following structure:

```jsonc
{
  "payload": "<base64url(JWE in General JSON Serialization)>",
  "signatures": [
    {
      "protected": "<base64url({\"typ\":\"application/didcomm-authcrypt+json\",\"cty\":\"application/didcomm-encrypted+json\",\"alg\":\"EdDSA\",\"kid\":\"did:example:alice#key-1\"})>",
      "signature": "<signature>"
    }
  ]
}
```

##### Authcrypt Verification

The recipient of an authcrypt message MUST perform the following steps, and MUST reject the message if any step fails:

1. Verify that the JWS contains exactly one signature, and read `kid` from its protected header.
2. Resolve the DID in `kid`, and verify that `kid` identifies a verification method in the `authentication` section of the resolved DID document.
3. Verify the signature using that verification method. This step requires no decryption, and SHOULD be performed before any decryption.
4. Parse the payload as a JWE. Verify that the `apv` value in its protected header matches the `kid` values of its `recipients`, as described in [ECDH-ES key wrapping and common protected headers](#ecdh-es-key-wrapping-and-common-protected-headers), and that one of those `kid` values identifies a key held by the recipient.
5. Verify that `enc` is `A256CBC-HS512`, then decrypt the JWE.
6. Verify that the `skid` header of the decrypted plaintext is identical to the JWS `kid`, and that the `from` header of the plaintext is the DID of that `kid`.

A plaintext message that contains a `skid` header but was not received inside an authcrypt envelope that passes these checks (for example, a message whose authcrypt signature has been removed and that arrives as anoncrypt) MUST be rejected.

> TODO (CBOR): When DIDComm moves to CBOR encoding, the authcrypt envelope will be redefined in COSE. The intended approach is a COSE_Encrypt structure carrying a countersignature as defined in [RFC 9338](https://www.rfc-editor.org/rfc/rfc9338), which provides the ESSR signature over the ciphertext without a nested envelope. The JSON envelope defined above is expected to be revisited at that time.

#### Curves and Content Encryption Algorithms

For the keys involved in key agreement (the recipient keys and the ephemeral sender key), the first three elliptic curves in this table MUST be supported, and P-521 is optional.

| Curve  | Description                                                  |
| ------ | ------------------------------------------------------------ |
| X25519 | The underlying curve is actually `Curve25519`, however when used in the context of Diffie-Hellman the identifier of `X25519` is used |
| P-384  | NIST defined P-384 elliptic curve                            |
| P-256  | NIST defined P-256 elliptic curve - deprecated in favor of P-384 |
| P-521  | NIST defined P-521 elliptic curve. Optional. |

The keys used to sign authcrypt messages are listed in [Message Signing](#algorithms).

For content encryption of the message, DIDComm inherits the implementation definitions from [JSON Web Algorithms](https://datatracker.ietf.org/doc/html/rfc7518#section-5.1) for AES 256-bit keys.
In addition, DIDComm defines optional implementation usage of the draft [XC20P](https://tools.ietf.org/id/draft-amringer-jose-chacha-02.html) algorithm.

To prevent invalid curve and weak point attacks, implementations that decrypt messages from a NIST curve MUST verify that the received public key (contained in the JWE protected header) is on the curve in question. This check may already be done by some JOSE libraries, but developers should not assume this is the case. See [this explanation](http://blog.intothesymmetry.com/2017/03/critical-vulnerability-in-json-web.html) of the risk, and [this practical guide](https://neilmadden.blog/2017/05/17/so-how-do-you-validate-nist-ecdh-public-keys/) for how to perform the verification correctly. 

| Algorithm(JWA) | Description                | Authcrypt/Anoncrypt            | Requirements                   |
| -------------- | -------------------------- |------------------------------- |------------------------------- |
| A256CBC-HS512  | AES256-CBC + HMAC-SHA512 with a 512 bit key | Authcrypt/Anoncrypt | Required |
| A256GCM        | AES256-GCM with a 256 bit key | Anoncrypt | Recommended |
| XC20P          | XChaCha20Poly1305 with a 256 bit key | Anoncrypt | Optional |

Authcrypt requires `A256CBC-HS512` because its HMAC authentication tag commits the ciphertext to a single content encryption key. With a non-committing algorithm such as AES-GCM or XChaCha20-Poly1305, a malicious sender could construct one signed ciphertext that decrypts to different plaintexts under different content encryption keys, and wrap a different key for each recipient.

Implementations MUST choose nonces securely.

#### Key Wrapping Algorithms

| KW Algorithm    | Curve (epk crv) | key type (epk kty) | Description                                                  |
| --------------- | --------------- | ------------------ | ------------------------------------------------------------ |
| ECDH-ES+A256KW  | P-256           | EC                 | ECDH-ES key wrapping using key with NIST defined P-256 elliptic curve to create a 256 bits key as defined in [RFC 7518](https://tools.ietf.org/html/rfc7518#section-4.6.2)                                                                                  |
| ECDH-ES+A256KW  | P-384           | EC                 | ECDH-ES key wrapping using key with NIST defined P-384 elliptic curve to create a 256 bits key as defined in [RFC 7518](https://tools.ietf.org/html/rfc7518#section-4.6.2)                                                                                  |
| ECDH-ES+A256KW  | P-521           | EC                 | ECDH-ES key wrapping using key with NIST defined P-521 elliptic curve to create a 512 bits key as defined in [RFC 7518](https://tools.ietf.org/html/rfc7518#section-4.6.2)                                                                                  |
| ECDH-ES+A256KW  | X25519          | OKP                | ECDH-ES with X25519 ([RFC 7748 section 5](https://tools.ietf.org/html/rfc7748#section-5)) to create a 256 bits key. The underlying curve is actually `Curve25519`, however when used in the context of Diffie-Hellman the identifier of `X25519` is used |

#### Perfect Forward Secrecy

The mapping of the Perfect Forward Secrecy concepts to DIDComm requires some discussion, due to the lack of a session construct. Please refer to the [DIDComm Guidebook](https://didcomm.org/book/v2/pfs) for details.

Both anoncrypt and authcrypt encrypt each message using a fresh ephemeral key. Compromise of a sender's long-term signing key does not allow previously sent messages to be decrypted. Compromise of a recipient's `keyAgreement` key does allow messages previously sent to that key to be decrypted.

#### Man in the Middle

DIDComm Messaging's guarantees with respect to man-in-the-middle attacks are easily misunderstood, since DIDs rather than human identity are the concern of the algorithm. Please refer to the [DIDComm Guidebook](https://didcomm.org/book/v2/mitm) for details.

#### Key IDs

Keys used by DIDComm envelopes will probably be sourced from the DIDs exchanged between two agents. Recipient encryption keys are retrieved from the recipient DID document's `keyAgreement` verification relationship, and sender signing keys used by authcrypt are retrieved from the sender DID document's `authentication` verification relationship, as per the [DID Document Keys](https://identity.foundation/didcomm-messaging/spec/#did-document-keys) definition.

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

The envelope packing process would set the `skid` header of the plaintext and the `kid` of the JWS protected header to `did:example:123456789abcdefghi#keys-1`, and sign the envelope with the corresponding private key.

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

Unless previously coordinated in a layer above DIDComm, the default recipients of the envelope SHOULD include all the `keyAgreement` entries representing Bob. This allows Bob to decrypt his messages on any device he controls, without sharing keys across his devices. The corresponding `kid` header for this recipient MUST have a DID URL pointing to a corresponding verification method in the DID document. This verification method MUST be associated with the `keyAgreement` verification relationship and the verification material MUST be retrieved from the DID document to execute the ECDH-ES key derivation for content key wrapping.

When Bob receives an authcrypt envelope, the unpacking process on his end resolves the JWS `kid` value using the `authentication` section of Alice's DID document in order to obtain her public key, and verifies the signature. It then decrypts the JWE using the private key matching one of the `recipients` entries, and checks that the `skid` header of the plaintext matches the JWS `kid`. See [Authcrypt Verification](#authcrypt-verification).

#### Protecting the Sender Identity

An authcrypt envelope necessarily reveals the key identifier of its sender (the JWS `kid`), and carries a signature that anyone holding the envelope can verify. Any party that observes an authcrypt envelope, including a mediator that receives it as the payload of a `forward` message, can therefore learn the identity of the sender and prove that the sender sent a message to the identified recipients. In the case of communication between public DIDs, this allows outside parties to directly correlate the sender of an encrypted message to a known identity.

If two communicating parties establish single-purpose DIDs (e.g., peer DIDs) for secure communication, then the correlation to any publicly known identities may be limited, although multiple messages referencing the same DIDs will still provide an opportunity for correlation.

A layer of anonymous encryption may be applied around an authcrypt envelope, encrypted to the same recipient, obscuring the sender's identity and signature from all but that recipient. This anoncrypt(authcrypt(plaintext)) combination SHOULD be used whenever the authcrypt envelope will pass through any party, including a mediator, that should not learn the identity of the sender. The anonymous encryption applied to `forward` messages for mediators protects the envelope from network observers, but not from the mediator that unwraps it.

#### ECDH-ES key wrapping and common protected headers

Anoncrypt JWEs, including the JWE inside an authcrypt envelope, MUST use common `epk`, `apv` and `alg` headers for all recipient keys. They MUST be set in the `protected` JWE section. These headers are defined as follows:

* `epk`: generated once for all recipient keys. It MUST be of the same type and curve as all recipient keys, since key agreement requires both keys to be on the same curve.
  - Example: `"epk": {"kty": "EC","crv": "P-256","x": "BVDo69QfyXAdl6fbK6-QBYIsxv0CsNMtuDDVpMKgDYs","y": "G6bdoO2xblPHrKsAhef1dumrc0sChwyg7yTtTcfygHA"}`
* `apv`: this represents the recipients' `kid` list. The list must be alphanumerically sorted, `kid` values will then be concatenated with a `.` and the final result MUST be base64 URL (no padding) encoding of the SHA256 hash of concatenated list. 
* `alg`: this is the key wrapping algorithm, ie: `ECDH-ES+A256KW`.

Recipients MUST verify that `apv` matches the `kid` values in `recipients`.

The `apu` and `skid` headers MUST NOT be present. The sender of an authcrypt message is identified by the signature, not by the JWE.

#### Examples

While the details of encrypting a JWM into a JWE are included in the [JWM spec](https://tools.ietf.org/html/draft-looker-jwm-01), a few examples are included here for clarity. See [Appendix C.3](#c3-didcomm-encrypted-messages) for anoncrypt examples and [Appendix C.4](#c4-didcomm-authcrypt-messages) for authcrypt examples.
