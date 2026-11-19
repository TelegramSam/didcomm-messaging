### Message Signing

A DIDComm message can be signed, either in conjunction with encryption, or independently (e.g., if the message will remain unencrypted).

If a plaintext message is signed and encrypted, it MUST be signed prior to encryption, and the encryption MUST be anoncrypt. The signed message is then the plaintext of the anoncrypt COSE_Encrypt structure, whose `content type` header parameter is `application/didcomm-signed+cbor`.

Authcrypt also uses a signature, applied *after* encryption as part of the [ESSR](#sender-authenticated-encryption) construction. That signature is defined in [Authcrypt Construction](#authcrypt-construction), and uses the algorithms below.

#### Algorithms

When a sender would like for a message to feature a non-repudiable digital signature, the COSE algorithms defined below can be used.

Implementations MUST be able to verify all of the following algorithms and MUST support signing with at least one.

| Algorithm | COSE `alg` | Description                                                  |
| --------- | ---------- | ------------------------------------------------------------ |
| EdDSA (with crv=Ed25519) | -8 | Elliptic curve digital signature with Edwards curves and SHA-512 |
| ES384     | -35 | Elliptic curve digital signature with NIST P-384 curve and SHA-384 |
| ES256     | -7 | Elliptic curve digital signature with NIST p-256 curve and SHA-256 (deprecated in favor of ES384) |
| ES256K    | -47 | Elliptic curve digital signature with Secp256k1 keys and SHA-256, as defined in [RFC 8812](https://www.rfc-editor.org/rfc/rfc8812) |

<span class="req" id="req-sig-alg-curve"></span>The algorithm MUST match the curve of the signing key: EdDSA with Ed25519, ES384 with P-384, ES256 with P-256, and ES256K with secp256k1. <span class="req" id="req-sig-curves"></span>No signature algorithm is defined for P-521, which is used only for key agreement: a key in the `authentication` section that is used with DIDComm MUST be on one of the curves above, and a recipient MUST reject a signature by a key on any other curve. ECDSA signatures are encoded as the fixed-length concatenation of `r` and `s`, as defined in [RFC 9053, Section 2.1](https://www.rfc-editor.org/rfc/rfc9053#section-2.1).

#### Construction

A signed message is a tagged [COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052#section-4.2) structure (CBOR tag 18), encoded according to [Encoding](#encoding):

* The protected header MUST contain the algorithm (label `1`), the signer key identifier (label `4`, `kid`), and the media type (label `16`, `typ`) `application/didcomm-signed+cbor`.
* The `kid` is a byte string containing the UTF-8 encoding of a DID URL that refers to a key in the [`authentication` section of the signer's DID document](https://www.w3.org/TR/did-core/#authentication).
* The unprotected header MUST be empty.
* The payload MUST be a byte string containing a plaintext message, which MUST contain a `from` header naming the DID of the signer's `kid`. A signed message MUST NOT contain another envelope.
* <span class="req" id="req-sig-structure"></span>The signature MUST be computed over the `Sig_structure` with context `"Signature1"` and an empty external AAD, as defined in [RFC 9052, Section 4.4](https://www.rfc-editor.org/rfc/rfc9052#section-4.4).

```text
18([
  / protected / << {
    1: -8,                                     / alg: EdDSA /
    4: 'did:example:alice#key-1',              / kid /
    16: "application/didcomm-signed+cbor"      / typ /
  } >>,
  / unprotected / {},
  / payload / << { "id": "1234567890", "type": "...", "from": "did:example:alice", ... } >>,
  / signature / h'...'
])
```

Only the message sender's signature is valid, so a single signature is sufficient; COSE_Sign (with multiple signatures) is not used.

#### Verification

When verifying the signature, an additional check must be performed (ideally, before verifying the signature). <span class="req" id="req-sig-authorized"></span>The plaintext message MUST contain a `from` header, the signer's `kid` MUST be a DID URL of that DID, and the key MUST appear in the `authentication` section of the document resolved from that DID. If this check fails, the signature is inappropriate and MUST be rejected, regardless of its cryptographic correctness.

#### Uses of Signatures

* Non-Repudiation: Authcrypt messages are non-repudiable, since they are signed by the sender; anoncrypt messages are repudiable, but do not authenticate the sender. If the plaintext itself must be provable to third parties, or if non-repudiation is required while hiding the sender from parties other than the recipient, the message MUST be signed before (anonymous) encryption. Repudiable authenticated messaging is planned to be provided by a future DIDComm session mechanism.

* Tamper Resistance: Messages that are shared without encrypting (e.g., [Out of Band Invitations](#invitation)) may be signed to provide tamper resistance.

* DID Anchoring: Some types of cryptographic keys support signing but not encrypting. Signed DIDComm messages allow the use of DIDs that are controlled with such keys.

See section [Appendix C.2.](#c2-didcomm-signed-messages) for examples.

### DID Rotation

DIDComm Messaging is based on [DIDs](https://www.w3.org/TR/did-core/) and their associated [DID Documents](https://www.w3.org/TR/did-core/#dfn-did-documents). Changes to keys and endpoints are the concern of each DID method and are utilized but not managed by DIDComm Messaging. DID Rotation serves a very specific and narrow need to switch from one DID method to another. This is very common at the beginning of a new DIDComm Messaging relationship when a public DID or a temporary DID passed unencrypted is rotated out for a DID chosen for the relationship. As rotation between one DID and another is outside the scope of any DID method, the details of DID Rotation are handled within DIDComm Messaging itself.

A DID is rotated by sending a message of any type to the recipient to be notified of the rotation. The message MUST be encrypted, MUST use the new DID, and MUST include one additional attribute as a message header:

- **from_prior**: REQUIRED. A byte string containing a [CBOR Web Token](https://www.rfc-editor.org/rfc/rfc8392) (CWT): a tagged COSE_Sign1 structure whose payload is a CWT claims set with `sub`: new DID and `iss`: prior DID, with a signature from a key authorized by prior DID. See [CWT Details](#cwt-details).

Care should be taken when choosing when to rotate from one DID to another. The timing of the rotation may cause some lost messages if messages are arriving rapidly. Coordination must also be made with other agents representing the same DID. Rotating at the very beginning of a relationship or during a quiet period in communication is optimal.

When a message is received from an unknown DID, the recipient SHOULD check for existence of the `from_prior` header. The CWT in the `from_prior` attribute is used to extract the prior DID (`iss`) and is checked to verify the validity of the rotation. The recipient then associates the message with context related to the known sender. The new DID and associated DID Document information MUST be used for further communication. The asynchronous and best-effort nature of DIDComm Messaging MAY result in a message sent prior to the rotation being received after the rotation. The message recipient MUST ignore those messages to lower security risk in the case of rotation from a potentially compromised key.

The validity of the DID Rotation is verified by checking the CWT signature against the key indicated in the `kid` header parameter. <span class="req" id="req-rot-authorized"></span>The `kid` MUST be a DID URL of the prior DID (`iss`), and the indicated key MUST appear in the `authentication` section of the prior DID's document. <span class="req" id="req-rot-sub"></span>The `sub` claim MUST equal the `from` header of the message carrying the `from_prior`; when a relationship is ended (see [Ending a Relationship](#ending-a-relationship)), both MUST be absent. A recipient MUST reject a message whose `from_prior` fails any of these checks.

The `from_prior` attribute MUST be included in messages sent until the party rotating receives a message sent to the new DID. After the first rotation header is processed, the `from` header no longer contains an unknown DID on subsequent messages. As such, no further processing of the `from_prior` header is necessary; the header may then be ignored.

#### CWT Details

The CWT used in the `from_prior` header is a tagged COSE_Sign1 structure, encoded according to [Encoding](#encoding):

* The protected header MUST contain the algorithm (label `1`), the key identifier (label `4`, the UTF-8 encoding of a DID URL of a key in the `authentication` section of the prior DID's document), and the media type (label `16`, `typ`) `application/cwt`.
* The payload is a CWT claims set, a map with integer keys as defined in [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392#section-3), containing `iss` (label `1`, the prior DID), `sub` (label `2`, the new DID), and `iat` (label `6`). The Issued At (`iat`) claim MUST be the time of the DID rotation, not of the message being sent. <span class="req" id="req-cwt-iat"></span>`iat` is REQUIRED and MUST be an integer (UTC Epoch Seconds). A recipient does not compare it with its clock, since a rotation may have happened long before the message is received. Other claims MAY be present and are ignored.

```text
18([
  / protected / << {
    1: -8,                                     / alg: EdDSA /
    4: 'did:example:alice#key-1',              / kid, authorized in prior DID /
    16: "application/cwt"                      / typ /
  } >>,
  / unprotected / {},
  / payload / << {
    1: "did:example:alice",                    / iss: prior DID /
    2: "did:example:alice2",                   / sub: new DID /
    6: 1516239022                              / iat /
  } >>,
  / signature / h'...'
])
```

#### Example Message Rotating DID

Shown in its [JSON View](#json-view); `from_prior` is a byte string, shown base64url encoded.

```json
{
  "id": "1234567890",
  "type": "<message-type-uri>",
  "from": "did:example:alice2",
  "from_prior": "<CWT with sub:did:example:alice2 and iss:did:example:alice>",
  "to": ["did:example:bob"],
  "created_time": 1516269022,
  "expires_time": 1516385931,
  "body": {
    "messagespecificattribute": "and its value"
  }
}
```

#### Rotation Limitations

- This rotation method does not cover cases where a multi-sig is required. Rotations with such requirements should use a more expressive protocol.

- This rotation method only supports the case where a new [DID](https://www.w3.org/TR/did-core/) is used, replacing an old DID which is no longer used within the relationship. Adjustments to DIDs used between different parties that does not fit this narrow use are expected to define a separate protocol to do so. Updates to the already known DID SHOULD use an update to the associated DID Document to convey that information.

#### Ending a Relationship

A relationship may be ended by rotating the DID used in the relationship to nothing. This works the same way as described above, with the following differences:

- Omit `sub` in the `from_prior` CWT.
- Send the message without a `from` attribute of the message.
