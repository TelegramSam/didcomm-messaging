## Message Formats

This specification discusses messages in three different formats. The casual phrase "DIDComm message" is ambiguous, but usually refers to [DIDComm Encrypted Messages](#didcomm-encrypted-messages) (the outermost box in the diagram below). These will constitute the vast majority of network traffic in most DIDComm Messaging deployments, and are responsible for security guarantees in the system. However, the role of encrypted messages cannot be understood without reference to the simpler formats they contain, so all three formats are explored below.

![DIDComm envelopes](../collateral/didcomm-envelopes.png)

All DIDComm messages, at every layer, are encoded in [CBOR](https://www.rfc-editor.org/rfc/rfc8949) using the deterministic rules in [Encoding](#encoding). Signed and encrypted messages use [COSE](https://www.rfc-editor.org/rfc/rfc9052) structures. Binary values, such as ciphertexts, signatures, and attachment content, are carried as CBOR byte strings and are never base64 encoded on the wire.

> Note: DIDComm Messaging v2 used JSON, JWM, and JOSE. This version uses CBOR and COSE exclusively. Plaintext messages can still be viewed and constructed as JSON using the [JSON View](#json-view).

### Encoding

Every DIDComm message MUST be encoded as deterministic CBOR according to the following rules. These rules apply recursively to every CBOR data item in a message: the plaintext message, every COSE structure, every COSE header map (including the contents of protected header byte strings), every COSE_Key, and the CBOR data items carried inside byte strings that are listed below.

1. **Definite lengths.** Byte strings, text strings, arrays, and maps MUST be encoded with definite lengths.
2. **Preferred serialization.** Every integer, length, and tag number MUST be encoded in its shortest form, as described in [RFC 8949, Section 4.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.1).
3. **Map key order.** The keys of every map MUST be sorted in the bytewise lexicographic order of their encodings, as described in [RFC 8949, Section 4.2.1](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1).
4. **No duplicate keys.** A map MUST NOT contain two keys with the same encoding.
5. **Numeric reduction.** A floating point value with no fractional part, within the range -2<sup>63</sup> to 2<sup>64</sup>-1, MUST be encoded as an integer. Negative zero MUST be encoded as the integer `0`. Every NaN MUST be encoded as the half-precision quiet NaN (`0xf97e00`). Other floating point values MUST be encoded in the shortest of half, single, or double precision that represents the value exactly.
6. **Simple values.** The only simple values permitted are `false`, `true`, and `null`. In particular, `undefined` MUST NOT be used.
7. **Unicode normalization.** Every text string MUST be in [Unicode Normalization Form C](https://www.unicode.org/reports/tr15/) (NFC).
8. <span class="req" id="req-enc-int-range"></span>**Integer range.** Integers MUST be within the range -2<sup>63</sup> to 2<sup>64</sup>-1. CBOR can also encode integers from -2<sup>64</sup> to -2<sup>63</sup>-1; these MUST NOT be used.

The byte strings whose contents are CBOR data items subject to these rules are: the protected header of every COSE structure (including recipient and countersignature protected headers), the payload of a COSE_Sign1, the decrypted plaintext of a COSE_Encrypt, and the `from_prior` CWT together with its protected header and payload. Other byte strings, such as attachment data and byte values in a message `body`, are opaque: they are not decoded as part of the message, even when they contain a DIDComm message. In particular, a mediator does not decode the message attached to a `forward`; the next party validates it when it unpacks it.

<span class="req" id="req-enc-nested"></span>A recipient MUST validate every CBOR data item it decodes against these rules, including the contents of the byte strings listed above, and MUST reject a message containing any data item that does not conform.

These rules produce exactly one valid encoding of each data model value. This prevents ambiguous messages that different implementations could interpret differently (for example, a plaintext message containing two `from` keys), and allows any party to reproduce the exact bytes of a value, as required for [attachment](#attachments) hashes and signatures.

> Note: These rules are the same as those of [dCBOR](https://datatracker.ietf.org/doc/draft-mcnally-deterministic-cbor/), a deterministic CBOR application profile. Existing dCBOR libraries, such as [bc-dcbor-rust](https://github.com/BlockchainCommons/bc-dcbor-rust) (Rust), [BCSwiftDCBOR](https://github.com/BlockchainCommons/BCSwiftDCBOR) (Swift), [bc-dcbor-ts](https://github.com/BlockchainCommons/bc-dcbor-ts) (TypeScript), and [cbor-dcbor](https://github.com/cabo/cbor-dcbor) (Ruby), implement both the encoding and the validation required here. Implementers in other languages can start from a CBOR library that supports the core deterministic encoding of RFC 8949, and add numeric reduction, NFC validation, and strict decoding. The [dcbor-cli](https://github.com/BlockchainCommons/dcbor-cli) tool can be used to validate messages during development.

COSE structures (COSE_Sign1 and COSE_Encrypt) MUST be tagged with their CBOR tags (18 and 96 respectively), as defined in [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052#section-2).

#### Plaintext Data Model

So that every plaintext message has a [JSON View](#json-view), plaintext messages, including `body`, all headers, and the `value` of attachments, are further restricted:

* Map keys MUST be text strings.
* Tags MUST NOT be used.
* Integers MUST be within the range -2<sup>63</sup> to 2<sup>64</sup>-1, the range of [numeric reduction](#encoding). (CBOR can also encode integers from -2<sup>64</sup> to -2<sup>63</sup>-1; plaintext messages MUST NOT contain them, since their JSON view would not convert back to the same encoding.)
* Floating point values MUST be finite (NaN and infinities MUST NOT be used).
* A map MUST NOT consist solely of the key `$bytes`.

Byte strings are permitted anywhere in a plaintext message.

#### JSON View

The **JSON view** of a plaintext message is a JSON representation that maps one to one to its CBOR encoding. It allows plaintext messages to be inspected, documented, and constructed as JSON. Examples of plaintext messages in this specification are shown in their JSON view. The JSON view is not a wire format: DIDComm messages are always transmitted as CBOR.

The JSON view of a plaintext message is produced as follows:

* Maps become JSON objects; arrays become JSON arrays; text strings become JSON strings; integers and floating point values become JSON numbers; `true`, `false`, and `null` are unchanged.
* A byte string in a field that this specification defines as a byte field becomes a JSON string containing its [base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5) encoding, without padding. The byte fields are exactly: the `from_prior` header of the message, and the `bytes`, `hash`, and `sig` members of the `data` of each entry in the message's own `attachments` header. Byte strings anywhere else, including inside a plaintext message carried as an attachment `value`, are not byte fields.
* Any other byte string, such as one inside `body`, becomes a JSON object with the single member `$bytes`, whose value is the base64url encoding of the byte string, without padding. For example, the byte string `h'0102'` becomes `{"$bytes": "AQI"}`.

A plaintext message is constructed from its JSON view by reversing these rules:

* A JSON number whose value is an integer, within the range -2<sup>63</sup> to 2<sup>64</sup>-1, becomes an integer, however it is written (`1`, `1.0`, and `1e0` all become the integer `1`). Such numbers MUST be converted exactly; in particular, an integer above 2<sup>53</sup> MUST NOT pass through a double precision floating point value. A JSON number whose value is an integer outside that range MUST be rejected, since the [Plaintext Data Model](#plaintext-data-model) does not allow it. Any other JSON number becomes a floating point value.
* JSON strings MUST be converted to NFC.
* A JSON object with duplicate member names MUST be rejected.
* A JSON object whose only member is `$bytes` becomes a byte string, as does the value of a byte field.
* The result is then encoded according to [Encoding](#encoding).

Converting a plaintext message to its JSON view and back produces the original CBOR encoding exactly. Implementations of the JSON view MUST preserve integer values exactly, including values that exceed the precision of a double precision floating point number.

### IANA Media Types

Circumstances sometimes require communication about the format of DIDComm messages. The canonical way to do this is with IANA media types, based on the conventions of [RFC6838](https://tools.ietf.org/html/rfc6838).

The media type of a signed or encrypted message is carried in the `typ` header parameter ([RFC 9596](https://www.rfc-editor.org/rfc/rfc9596), label `16`) of its COSE protected header, making each envelope self-describing before unwrapping begins. When an envelope contains another envelope, the media type of the inner envelope is carried in the `content type` header parameter (label `3`) of the outer envelope's protected header.

When a sender prepares a message for [routing](#routing-protocol-20), it wraps the message once for each hop that has cryptographic consequences in the path. Each wrapping operation applies one or more layers of envelope, and potentially transforms the associated media type of the output. The relevant possibilities are: 

| Envelopes | IANA type (`typ` header) | Notes
|-----------------|-------|----|
| plaintext (no envelope) | `application/didcomm-plain+cbor`| Used as the building block of [higher-level protocols](#protocols), but rarely transmitted directly, since it lacks security guarantees.
| signed(plaintext) | `application/didcomm-signed+cbor` | Adds non-repudiation to a plaintext message; whoever receives a message wrapped in this way can prove its origin to any external party.
| anoncrypt(plaintext) | `application/didcomm-encrypted+cbor` | Guarantees confidentiality and integrity without revealing the identity of the sender. Repudiable, because it proves nothing about the sender.
| authcrypt(plaintext)  | `application/didcomm-authcrypt+cbor` | Guarantees confidentiality and integrity, and proves the identity of the sender using [ESSR](#sender-authenticated-encryption). Non-repudiable: the sender's signature, and the identity of the sender, are visible to and verifiable by anyone who holds the envelope. This is the default wrapping choice, and SHOULD be used unless a different goal is clearly identified. When the envelope will pass through parties that should not learn the sender's identity, it SHOULD be wrapped as anoncrypt(authcrypt(plaintext)).
| anoncrypt(sign(plaintext)) | `application/didcomm-encrypted+cbor`| Guarantees confidentiality, integrity, and non-repudiation, and prevents an observer of the outer envelope from accessing the signature. Unlike authcrypt, the recipient must decrypt before verifying the signature, and receives a signed plaintext that can be shown to third parties without disclosing any key.
| anoncrypt(authcrypt(plaintext)) | `application/didcomm-encrypted+cbor` | Hides the sender's identity and signature in the authcrypt envelope from everyone except the recipient, including a mediator that unwraps a `forward` message. See [Protecting the Sender Identity](#protecting-the-sender-identity). 
| session(plaintext) | `application/didcomm-session+cbor` | A message inside a [session](#sessions), protected by the session's suite. Only for agents that have set up a session; it is never nested with the envelopes above.

In the aggregate, complex combinations of envelopes may occur across a route. However, in the set of envelopes that targets a single hop, envelope combinations other than the ones above MUST NOT be used. In particular, authcrypt(sign(plaintext)) adds no guarantees over authcrypt(plaintext), since authcrypt is already signed by the sender; and it makes no sense to use anoncrypt(authcrypt(sign(plaintext))); use anoncrypt(sign(plaintext)) instead.

By design, anoncrypt and all combinations that use anoncrypt in their outermost layer share an identical IANA media type, because only the recipient should care about the difference. Authcrypt has its own media type, because its sender is visible to observers regardless of the media type.

IANA types for DIDComm messages MAY omit the `application/` prefix; the recipient MUST treat media types not containing `/` as having the `application/` prefix present. <span class="req" id="req-mt-compare"></span>This applies wherever a DIDComm media type appears: the transport's media type, the `typ` header, and the `content type` header. Media types MUST be compared case-insensitively, after adding an omitted `application/` prefix. <span class="req" id="req-mt-canonical"></span>A sender MUST write the `typ` and `content type` headers in their full, lowercase form (for example, `application/didcomm-encrypted+cbor`), so that each envelope has a single encoding; the tolerance above is for recipients.

### DIDComm Plaintext Messages

A DIDComm message in its plaintext form, not packaged into any protective envelope, is known as a **DIDComm plaintext message**.

When higher-level protocols are built atop DIDComm Messaging, applications remove protective envelopes and process the plaintext that's inside. They think about protective envelopes the way webapps think about TLS: as required background context, not as a focus. Thus, application-level constructs are embodied in features of plaintext messages, and specifications for higher-level protocols typically document message structure and provide examples in this format, using the [JSON View](#json-view).

In isolation, plaintext messages lack confidentiality and integrity guarantees, and are repudiable. They are therefore not normally transported across security boundaries. However, this may be a helpful format to inspect in debuggers, since it exposes underlying semantics, and it is the format used in this specification to give examples of headers and other internals. Depending on ambient security, plaintext may or may not be an appropriate format for DIDComm Messaging data at rest.

The media type for a generic DIDComm plaintext message MUST be reported as `application/didcomm-plain+cbor` by conformant implementations. A plaintext message does not carry its own media type.

When persisted as a file or attached as a payload in other contexts, the file extension for DIDComm plaintext messages SHOULD be `dcpm`, giving a globbing pattern of `*.dcpm`; this SHOULD be read as "Star Dot D C P M" or as "D C P M" files. We imagine people will reference this media type by saying, "I am looking at a DIDComm Plaintext Message file", or "This database record is in DIDComm Plaintext format", or "Does my editor have a DIDComm Plaintext Message plugin?" A possible icon for this file format depicts green text in a message bubble ([svg](../collateral/dcpm.svg) | [256x256](../collateral/dcpm-256.png) | [128x128](../collateral/dcpm-128.png) | [64x64](../collateral/dcpm-64.png)):

![DIDComm Plaintext Message Icon](../collateral/dcpm-128.png)

### DIDComm Signed Messages

A **DIDComm signed message** is a [COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052#section-4.2) structure whose payload is a plaintext message, associating a non-repudiable signature with the plaintext message inside it. See [Message Signing](#message-signing).

Signed messages are not necessary to provide message integrity (tamper evidence), or to prove the sender to the recipient. Both of these guarantees automatically occur with authcrypt, which signs the encrypted message. Signed messages are only necessary when the plaintext itself has to be provable to third parties, when the sender must be authenticated to the recipient while remaining hidden from all other parties (anoncrypt(sign(plaintext))), or when the message is not encrypted to a known recipient (e.g., in a broadcast scenario). We therefore expect signed messages to be used in a few cases, but not as a matter of course.

When a message is *both* signed and encrypted, sign the plaintext first, and then encrypt. (The opposite order would imply that the signer committed to opaque data. This would be less safe, and would undermine non-repudiation.) This rule applies to signed messages. It does not apply to the signature inside authcrypt, which is deliberately applied to the ciphertext: the [ESSR](#sender-authenticated-encryption) construction binds the sender key inside the ciphertext and the recipient keys into the signature, which addresses the weaknesses of a generic encrypt-then-sign.

The [media type](https://tools.ietf.org/html/rfc6838) of a DIDComm signed message MUST be `application/didcomm-signed+cbor`, and MUST be set in the `typ` header parameter of the COSE_Sign1 protected header.

The plaintext message inside a signed message MUST contain a `from` header, and the signer's `kid` MUST identify a key of that DID; see [Message Signing &gt; Verification](#verification).

In order to avoid [surreptitious forwarding or malicious usage](https://theworld.com/~dtd/sign_encrypt/sign_encrypt7.html) of a signed message, a signed message SHOULD contain a properly defined `to` header. In the case where a message is *both* signed and encrypted, the inner (signed) plaintext message MUST contain a `to` header.

When persisted as a file or attached as a payload in other contexts, the file extension for DIDComm signed messages SHOULD be `dcsm`, giving a globbing pattern of `*.dcsm`; this SHOULD be be read as "Star Dot D C S M" or as "D C S M" files. A possible icon for this media type depicts a signed envelope ([svg](../collateral/dcsm.svg) | [256x256](../collateral/dcsm-256.png) | [128x128](../collateral/dcsm-128.png) | [64x64](../collateral/dcsm-64.png)):

![DIDComm Signed Message Icon](../collateral/dcsm-128.png)

### DIDComm Encrypted Messages

A **DIDComm encrypted message** is a [COSE_Encrypt](https://www.rfc-editor.org/rfc/rfc9052#section-5.1) structure. It hides its content from all but authorized recipients and provides integrity guarantees. When authcrypt is used, it also proves the sender. It is important in privacy-preserving routing. It is what normally moves over network transports in DIDComm Messaging applications, and is the safest format for storing DIDComm Messaging data at rest. See [Message Encryption](#message-encryption).

The [media type](https://tools.ietf.org/html/rfc6838) of a DIDComm encrypted message whose outermost layer is anoncrypt MUST be `application/didcomm-encrypted+cbor`.

The [media type](https://tools.ietf.org/html/rfc6838) of a DIDComm encrypted message whose outermost layer is authcrypt MUST be `application/didcomm-authcrypt+cbor`. When persisted as a file or attached as a payload in other contexts, the file extension for DIDComm authcrypt messages SHOULD be `dcam`, giving a globbing pattern of `*.dcam`.

The media type of the envelope MUST be set in the `typ` header parameter of the COSE_Encrypt protected header.

> Note: In the future, specifications that encompass communications patterns other than messaging &mdash; DIDComm Multicast or DIDComm Streaming, for example &mdash; might use a suffix: `application/didcomm-encrypted-multicast+cbor` or similar.

When persisted as a file or attached as a payload in other contexts, the file extension for DIDComm encrypted messages SHOULD be `dcem`, giving a globbing pattern of `*.dcem`; this SHOULD be read as "Star Dot D C E M" or as "D C E M" files. A possible icon for this file format depicts an envelope with binary overlay, protected by a lock ([svg](../collateral/dcem.svg) | [256x256](../collateral/dcem-256.png) | [128x128](../collateral/dcem-128.png) | [64x64](../collateral/dcem-64.png)):

![DIDComm Encrypted Message Icon](../collateral/dcem-128.png)

## Plaintext Message Structure

A **DIDComm plaintext message** is a CBOR map, encoded according to [Encoding](#encoding) and restricted to the [Plaintext Data Model](#plaintext-data-model).

A plaintext message has an outermost attribute, `type`, that identifies the *application-level* message category to which it belongs. This value of `type` is a [specialized URI](#message-type-uri); it allows messages to be mapped to specific handler code. Other outermost attributes include a message's `id`. In addition, plaintext messages may have other attributes that have meaning across many message types. Such attributes at the top level of a message are called *[headers](#message-headers)*.

A plaintext message also includes attributes and data specific to its message type. These are contained within its `body` attribute.

Prior to being sent, plaintext is usually encrypted into a COSE_Encrypt structure, as described in [Message Encryption](#message-encryption).

The following example shows common elements of a DIDComm plaintext message, in its [JSON View](#json-view).

```json
{
  "id": "1234567890",
  "type": "<message-type-uri>",
  "from": "did:example:alice",
  "to": ["did:example:bob"],
  "created_time": 1516269022,
  "expires_time": 1516385931,
  "body": {
    "message_type_specific_attribute": "and its value",
    "another_attribute": "and its value"
  }
}
```

### Message Headers

A DIDComm plaintext message conveys most of its application-level data inside a `body` map that is a direct child of the message root. The structure inside `body` is predicted by the value of the message's `type` attribute, and varies according to the definition of the protocol-specific message in question. Each `type` of message has its own schema for `body`. 

However, some attributes are common to many different message types. When metadata about a message means the same thing regardless of context, and when it is susceptible to generic rather than message-specific handling, that metadata can be placed in **headers**. Headers are siblings of `body` and may be added to any message type. They are encrypted and decrypted (and/or signed and verified) along with `body` and therefore have an identical audience.

If headers need to be sent and there is no message to attach them to, an [empty message](#the-empty-message) may be sent.

Headers in DIDComm Messaging are intended to be extensible in much the same way that headers in HTTP or SMTP are extensible. A few headers are predefined:

- `id` - REQUIRED. Message ID. The `id` attribute value MUST be unique to the sender, across all messages they send. See [Threading &gt; Message IDs](#message-ids) for constraints on this value.

- `type` - REQUIRED. A URI that associates the `body` of a plaintext message with a published and versioned schema. Useful for message handling in application-level protocols. The `type` attribute value MUST be a valid [message type URI](#message-type-uri), that when resolved gives human readable information about the message category.

- `to` - OPTIONAL. Identifier(s) for recipients. MUST be an array of strings where each element is a valid [DID](https://www.w3.org/TR/did-core/) or [DID URL](https://w3c.github.io/did-core/#did-url-syntax) (without the [fragment component](https://w3c.github.io/did-core/#fragment)) that identifies a member of the message's intended audience. These values are useful for recipients to know which of their keys can be used for decryption. It is not possible for one recipient to verify that the message was sent to a different recipient.

    When Alice sends the same plaintext message to Bob and Carol, it is by inspecting this header that the recipients learn the message was sent to both of them. If the header is omitted, each recipient SHOULD assume they are the only recipient (much like an email sent only to `BCC:` addresses).

    For signed messages, there are specific requirements around properly defining the `to` header outlined in the **DIDComm Signed Message** definition above. This prevents certain kind of [forwarding attacks](https://theworld.com/~dtd/sign_encrypt/sign_encrypt7.html), where a message that was not meant for a given recipient is forwarded along with its signature to a recipient which then might blindly trust it because of the signature.

    Upon reception of a message with a defined `to` header, the recipient checks that their own identifier appears in the list:

    * If the message was received inside an encrypted envelope (anoncrypt or authcrypt), the recipient MUST reject a message whose `to` header does not contain the recipient's DID, as required by [Message Layer Addressing Consistency](#message-layer-addressing-consistency). The recipient key identifies the intended recipient, so a mismatch shows that the message was redirected or packaged inconsistently.
    * If the message was not encrypted (for example, a signed message that is broadcast or published as an out-of-band invitation), there is no recipient key to compare against. The recipient SHOULD verify that their own identifier appears in the list and, when it does not, SHOULD give a warning to their user, as it could indicate malicious intent from the sender. Such a recipient MAY reject the message.

    The `to` header cannot be used for routing, since it is encrypted at every intermediate point in a route. Instead, the [`forward` message](#messages) contains a `next` attribute in its body that specifies the target for the next routing operation.

- `from` - OPTIONAL when the message is to be encrypted via anoncrypt; REQUIRED when the message is encrypted via authcrypt, signed, or sent in a [session](#session-messages) (where it is the sender's session DID). Sender identifier. The `from` attribute MUST be a string that is a valid [DID](https://w3c.github.io/did-core/) or [DID URL](https://w3c.github.io/did-core/#did-url-syntax) (without the [fragment component](https://w3c.github.io/did-core/#fragment)) which identifies the sender of the message. When a message is encrypted via authcrypt, the signing key identified by `skid` MUST appear in the `authentication` section of the DID document of this DID. This authorization MUST be verified by the message recipient. When the sender wishes to limit correlation while using authcrypt, it is recommended to use a new DID created for the purpose to avoid correlation with any other behavior or identity. Peer DIDs are lightweight and require no ledger writes, and therefore a good method to use for this purpose.

- `skid` - REQUIRED when the message is encrypted via authcrypt; MUST NOT be present otherwise. Sender key identifier. A DID URL identifying the verification method, in the `authentication` section of the DID document of the DID in `from`, whose key signs the authcrypt envelope. Carrying the sender key identifier inside the encrypted plaintext is the "Encrypt Sender-key" step of [ESSR](#sender-authenticated-encryption): it allows the recipient to detect a signature that has been stripped and replaced. See [Authcrypt Verification](#authcrypt-verification).

- `thid` - OPTIONAL. Thread identifier. Uniquely identifies the thread that the message belongs to. If not included, the `id` property of the message MUST be treated as the value of the `thid`. See [Threads](#threads) for details.

- `pthid` - OPTIONAL. Parent thread identifier. If the message is a child of a thread the `pthid` will uniquely identify which thread is the parent. See [Parent Threads](#parent-threads) for details.

- `created_time` - OPTIONAL but recommended. Message Created Time. This attribute is used for the sender to express when they created the message, expressed in UTC Epoch Seconds (seconds since 1970-01-01T00:00:00Z) as an integer. This allows the recipient to guess about transport latency and clock divergence. The difference between when a message is created and when it is sent is assumed to be negligible; this lets timeout logic start from this value.

- `expires_time` - OPTIONAL. Message Expires Time. This attribute is used for the sender to express when they will consider the message to be expired, expressed in UTC Epoch Seconds (seconds since 1970-01-01T00:00:00Z) as an integer. By default, the meaning of "expired" is that the sender will abort the protocol if it doesn't get a response by this time. However, protocols can nuance this in their formal spec. For example, an online auction protocol might specify that timed out bids must be ignored instead of triggering a cancellation of the whole auction. When omitted from any given message, the message is considered to have no expiration by the sender.

    <span class="req" id="req-expiry"></span>A recipient SHOULD reject a message that has expired: one where the current time is later than `expires_time` plus a tolerance for clock skew between sender and recipient. The tolerance is chosen by the recipient; 300 seconds is a reasonable value. When it rejects an expired message and the message has a `from` header, the recipient SHOULD send a [problem report](#problem-reports) to that DID with the code `e.m.req.time`. A [mediator](#routing-protocol-20) SHOULD drop an expired `forward` message and MUST NOT send a problem report about it, since mediators only send messages toward the recipient. Expiry is not a security mechanism: it does not protect against replay, and a recipient that accepts an expired message does not weaken any guarantee of this specification.

- `body` - OPTIONAL. The body attribute contains all the data and structure that are uniquely defined for the schema associated with the type attribute. If present, it MUST be a map.

  _(Note: It's recommended to always have this attribute when sending a message but allowed the attribute to not exist when receiving.)_

- `attachments` - OPTIONAL. See [Attachments](#attachments) for detail. 

- `from_prior` - OPTIONAL. See [DID Rotation](#did-rotation) for detail.

With respect to headers, DIDComm Messaging follows a common extensibility pattern. A modest inventory of predefined "header" fields is specified, as shown above. Additional fields with unreserved names can be added at the discretion of producers and consumers of messages; any software that doesn't understand such fields SHOULD ignore them and MUST NOT fail because of their inclusion in a message.

Aligning with [RFC 6648](https://tools.ietf.org/html/rfc6648.html), DIDComm Messaging explicitly rejects the `X-*` headers convention that creates divergent pseudo-standards; if a new header needs broad support, proper standardization is required. Since we expect header fields to be small in number and modest in complexity, we expect this sort of powerful extensibility to be unnecessary in most cases.

#### Simple vs. Structured

Headers can be simple (mapping a header name to an integer, a string, or a byte string) or structured (mapping a header name to substructure -- an array or a map). When defining a new header type, the following guidelines apply:

* Headers SHOULD NOT use more structure than necessary; simple headers are preferred.
* However, a header value SHOULD NOT require interpretation over and above ordinary CBOR decoding. Prefer CBOR structure to specialized string DSLs like the one that encodes media type preferences in an HTTP `Accept` header. ([HTTP Structured Headers](https://tools.ietf.org/html/draft-ietf-httpbis-header-structure-15) provide similar functionality but are unnecessary here, since plaintext messages already have an easily parseable syntax.)
* Headers that are only meaningful together SHOULD be grouped into a map.
* Binary values SHOULD be carried as byte strings, not as base64 encoded text.

### Message Layer Addressing Consistency

When messages are combined into layers as shown above in the Media Types table, various attributes must be checked for consistency by the message recipient.

- The `skid` attribute in the plaintext message MUST be identical to the signer's `kid` in the authcrypt layer, and the `from` attribute MUST be the DID of that `kid`.
- A plaintext message containing a `skid` attribute MUST have been received inside an authcrypt layer.
- <span class="req" id="req-to-recipient"></span>When a plaintext message received inside an encrypted layer has a `to` attribute, it MUST contain the DID of the recipient: the DID part of the recipient `kid` used to decrypt that layer (the `kid` without its fragment). When comparing, only the DID part of each `to` entry is used; a path or query in an entry is ignored.
- The `from` attribute in the plaintext message MUST be present in a signed message, and MUST be the DID of the signer's `kid`.
- In a [session message](#session-messages), `from` MUST be the session DID of the member the suite authenticated, and `to` MUST contain the recipient's session DID (`sid`). See [Receiving a Session Message](#receiving-a-session-message).

When one of these checks fails, the result MUST be an error so clients know that the trust choices in the message packaging are inconsistent.

### Attachments

It is common for DIDComm messages to supplement formalized structure with arbitrary data &mdash; images, documents, or types of media not yet invented. Such content is "attached" to DIDComm messages in much the same way that attachments work in email.

Attachments are contained within a list in the `attachments` header.

Each attachment is described with a map that has the following structure.

- `id` - OPTIONAL but recommended. Identifies attached content within the scope of a given message, so it can be referenced. For example, in a message documenting items for sale on an auction website, there might be a field named `front_view` that contains the value `#attachment1`; this would reference an attachment to the message with `id` equal to `attachment1`. If omitted, then there is no way to refer to the attachment later in the thread, in error messages, and so forth. Because the `id` of an attachment is used to compose URIs, this value should be brief and MUST consist entirely of [unreserved URI characters](https://datatracker.ietf.org/doc/html/rfc3986/#section-2.3) – meaning that it is not necessary to [percent encode](https://en.wikipedia.org/wiki/Percent-encoding) the value to incorporate it in a URI.
- `description` - OPTIONAL. A human-readable description of the content.
- `filename` - OPTIONAL. A hint about the name that might be used if this attachment is persisted as a file. It need not be unique. If this field is present and `media_type` is not, the extension on the filename may be used to infer a MIME type.
- `media_type` - OPTIONAL. Describes the media type of the attached content.
- `format` - OPTIONAL. Further describes the format of the attachment if the `media_type` is not sufficient.
- `lastmod_time` - OPTIONAL. A hint about when the content in this attachment was last modified.
- `data`: A map that gives access to the actual content of the attachment. This MUST contain at least one of the following subfields, and enough of them to allow access to the data:
    * `bytes` - OPTIONAL. A byte string containing the content inline, when representing arbitrary content inline instead of via `links`.
    * `value` - OPTIONAL. Directly embedded structured data, when representing content inline instead of via `links`, and when the content is natively conveyable as a plaintext data item (see [Plaintext Data Model](#plaintext-data-model)).
    * `links` - OPTIONAL. A list of zero or more locations at which the content may be fetched. This allows content to be attached by reference instead of by value.
    * `hash` - OPTIONAL. A byte string containing the hash of the content in [multihash](https://github.com/multiformats/multihash) format. Used as an integrity check for the attachment, and MUST be used if the data is referenced via the `links` data attribute.
    * `sig` - OPTIONAL. A byte string containing a tagged [COSE_Sign1](https://www.rfc-editor.org/rfc/rfc9052#section-4.2) structure with a detached payload (the payload field is `null`), signing the content. This allows attachments to be signed. The signature need not come from the author of the message.
- `byte_count` - OPTIONAL. mostly relevant when content is included by reference instead of by value. Lets the receiver guess how expensive it will be, in time, bandwidth, and storage, to fully fetch the attachment.

The **content** of an attachment, which is hashed by `hash` and signed by `sig`, is the value of `bytes`; or the [deterministic encoding](#encoding) of `value`; or the bytes fetched from `links`. Because the encoding of `value` is deterministic, any party can reproduce the content of a `value` attachment exactly.

A DIDComm message carried as an attachment (for example, in a [`forward` message](#messages)) MUST be carried in `bytes`, with `media_type` set to the media type of the attached message.

#### Attachment Example

The following example is shown in its [JSON View](#json-view); the `bytes` and `hash` members are byte strings, shown base64url encoded.

```json
{
  "type": "<sometype>",
  "id": "4e4b3a3c-3f7e-4f34-9c2e-8d1e6b7f2a10",
  "to": [
    "did:example:mediator"
  ],
  "body": {
    "attachment_id": "1",
    "encrypted_details": {
      "id": "x",
      "encrypted_to": "",
      "other_details": "about attachment"
    }
  },
  "attachments": [
    {
      "id": "1",
      "description": "example inline binary attachment",
      "data": {
        "bytes": "WW91ciBob3ZlcmNyYWZ0IGlzIGZ1bGwgb2YgZWVscw"
      }
    },
    {
      "id": "2",
      "description": "example linked attachment",
      "data": {
        "hash": "<multihash>",
        "links": [
          "https://path/to/resource"
        ]
      }
    },
    {
      "id": "x",
      "description": "example encrypted DIDComm message as attachment",
      "media_type": "application/didcomm-encrypted+cbor",
      "data": {
        "bytes": "<COSE_Encrypt>"
      }
    }
  ]
}
```

### Goal Codes

Goal codes are used to coordinate the purpose of an interaction. Some protocols are generic enough to be used for different purposes; goal codes communicate the purpose of the interaction unambiguously. [Out of Band messages](#out-of-band-messages) provide an example: A proposes to B that they connect, and supplies a goal code to clarify why the connection is desired. Goal codes may also be used to signal intent to engage in a sequence of protocols as a unit. This is useful for interoperability profiles.

Goal codes are a structured string datatype that is used in plaintext message content. This spec defines their meaning but not their location or name in a message's structure; the latter questions are for specific protocols to decide.

Reading left to right, goal codes strings convey meaning that gets more specific as the string progresses. In order to avoid collision between different efforts and goal codes, goal codes defined outside of this spec MUST use [Reverse Domain Name Notation](https://en.wikipedia.org/wiki/Reverse_domain_name_notation) with the associated effort's domain as a prefix: `com.example.category.specific`. Any structure after the domain name portion is acceptable; [DIDComm v1 proposed some conventions](https://github.com/hyperledger/aries-rfcs/blob/main/concepts/0519-goal-codes/README.md) that may be useful.
