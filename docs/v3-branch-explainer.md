# DIDComm Messaging v3: What Changed and Why

This explainer covers two stacked branches of the DIDComm Messaging spec:

| Branch | Commit | Builds on | Scope |
|---|---|---|---|
| `essr_authcrypt` | `f2e1c548` | `main` (`c78bcc42`) | Replaces ECDH-1PU authcrypt with ESSR. Stays in JSON/JOSE. |
| `v3_cbor` | `f7abbfee` | `essr_authcrypt` | Moves every layer to deterministic CBOR and COSE. |

`v3_cbor` contains both commits, so its diff against `main` is the full v3 proposal so far.

---

## Summary

DIDComm v3 makes two breaking changes to v2, each on its own branch.

**1. Authcrypt uses ESSR in place of ECDH-1PU (`essr_authcrypt`).**
In v2, authcrypt used the ECDH-1PU key agreement draft, which never became an RFC. v3 uses ESSR ("Encrypt Sender-key, then Sign Receiver-key"). The sender's key ID goes inside the encrypted plaintext (`skid`), and the sender then signs the ciphertext together with the list of recipient keys. ESSR was recommended by Neil Madden, who also wrote ECDH-1PU. Compared with 1PU it gives:

- resistance to key-compromise impersonation and insider forgery;
- signature verification before any decryption;
- signing keys that are independent of recipient key types (Ed25519 can sign for P-384 recipients);
- reliance on standard algorithms only.

The trade-off is that **authcrypt is now non-repudiable**: anyone who holds the envelope can verify who sent it. Because the sender is visible, authcrypt gets its own media type. The spec recommends wrapping it in anoncrypt whenever it passes through a mediator. Repudiable authenticated messaging is deferred to a future **sessions** mechanism.

**2. Everything is CBOR + COSE (`v3_cbor`).**
JSON, JWM, and JOSE are removed from the wire format. Every layer is CBOR with strict, dCBOR-equivalent deterministic encoding rules:

- plaintext messages are CBOR maps;
- signed messages are COSE_Sign1;
- encrypted messages are COSE_Encrypt;
- authcrypt is COSE_Encrypt with an RFC 9338 countersignature;
- `from_prior` is a CWT instead of a JWT.

Binary data such as ciphertexts, attachments, and signatures is never base64 encoded on the wire. A defined **JSON View** keeps plaintext messages readable and writable as JSON for docs, debugging, and protocol specs, so higher-level protocol authors see almost no change. Media types change from `+json` to `+cbor`, and all test vectors in Appendix C were regenerated.

Both changes are announced through a single new profile, `didcomm/v3`. It is not interoperable with `didcomm/v2`.

---

## Part 1: ESSR Authcrypt (`essr_authcrypt`)

### Why replace ECDH-1PU?

- **It was never standardized.** ECDH-1PU is an expired IETF draft (`draft-madden-jose-ecdh-1pu-04`). Library support is thin and is unlikely to grow.
- **Its own author recommends something else.** In [Public key authenticated encryption and why you want it (Part II)](https://neilmadden.blog/2018/11/26/public-key-authenticated-encryption-and-why-you-want-it-part-ii/), Neil Madden points to ESSR from [An, Dodis, and Rabin](https://eprint.iacr.org/2001/079) as the construction to reach for.
- **It has weaker properties in the multi-recipient setting.** 1PU authenticates the sender using a Diffie-Hellman exchange between the sender's static key and each recipient's key. Any recipient therefore holds enough to forge a message "from" the sender to themselves. This is the trade that gave 1PU its repudiability.
- **It couples key types.** With 1PU the sender needed a `keyAgreement` key on the same curve as every recipient.

### How ESSR works in this spec

1. **Encrypt Sender-key.** The plaintext must carry `from` and a new `skid` header. `skid` is a DID URL for a key in the sender's `authentication` section. The plaintext is anoncrypted (ECDH-ES+A256KW) to the recipient keys.
2. **Sign Receiver-key.** The sender signs the whole anoncrypt JWE. The JWE protected header already carries `apv`, a hash of the sorted recipient `kid`s, so the signature binds the set of recipients without any new header.

In this JSON branch, the result is a **JWS (General JSON Serialization) whose payload is the anoncrypt JWE**. The JWS protected header contains:

- `typ: application/didcomm-authcrypt+json`
- `cty: application/didcomm-encrypted+json`
- `alg`
- `kid` (equal to `skid`)

**Verification order:**

1. Check that there is exactly one signature.
2. Resolve `kid` and confirm that it is in the sender's `authentication` section.
3. Verify the signature. No decryption is needed for this step.
4. Check that `apv` matches the recipient `kid`s.
5. Decrypt.
6. Confirm that the plaintext `skid` equals the JWS `kid` and that `from` is that DID.

A plaintext that contains `skid` but did not arrive inside a valid authcrypt envelope must be rejected. This catches an attacker who strips the signature and re-sends the inner JWE as anoncrypt.

**Committing encryption.** The branch requires `A256CBC-HS512` for authcrypt, because its HMAC tag commits the ciphertext to one key. Without that, a malicious sender could sign a single ciphertext that decrypts to different plaintexts for different recipients. `v3_cbor` later replaces this requirement with an explicit commitment (see Part 2).

### Security properties now stated in the spec

The spec now lists these properties:

- confidentiality and integrity;
- sender authentication;
- KCI resistance;
- insider security;
- recipient binding;
- verify-before-decrypt;
- independent sender and recipient key types.

It also states the cost plainly: **authcrypt is non-repudiable**. A note says that repudiable authenticated messaging will come from a future session mechanism, which uses an interactive handshake to establish a shared key.

### Consequences across the spec

- **Media types** (`message_structure.md`):
  - Authcrypt gets its own media type, `application/didcomm-authcrypt+json`, and the `.dcam` file extension.
  - Anoncrypt and every anoncrypt-outermost combination keep sharing `application/didcomm-encrypted+json`.
  - The rationale: authcrypt's sender is visible to observers whatever the media type says, so hiding the type gains nothing.
- **Envelope combinations:**
  - `authcrypt(sign(plaintext))` is dropped from the allowed list, because authcrypt is already signed.
  - `anoncrypt(sign(plaintext))` is redescribed. It is now the way to get non-repudiation while hiding the sender from everyone but the recipient, and it gives the recipient a signed plaintext they can show to others.
- **Protecting the sender identity** (`encryption.md`):
  - A mediator that unwraps a `forward` can now see the sender's `kid` and a verifiable signature.
  - `anoncrypt(authcrypt(plaintext))` is now a **SHOULD** whenever an authcrypt envelope passes through a party that should not learn the sender.
- **Signing rules** (`signature.md`, `message_structure.md`):
  - "Sign then encrypt" still applies to signed messages, and the encryption must now be anoncrypt.
  - The spec explains why authcrypt's encrypt-then-sign is not the generic anti-pattern: ESSR's two bindings close the gaps.
- **Key IDs:**
  - Sender keys now come from `authentication`, not `keyAgreement`.
  - The Alice/Bob DID document example was rewritten around an Ed25519 `authentication` key.
- **Headers:**
  - New `skid` plaintext header.
  - `from` now requires `skid`'s key to be in `from`'s `authentication` section.
  - New layer-consistency rules tie `skid` to the authcrypt signer.
- **Anoncrypt:**
  - ECDH-ES is now **MUST** (was SHOULD).
  - Recipients must verify `apv`.
  - `apu` and `skid` must not appear in the JWE.
  - The ECDH-1PU section and the four `ECDH-1PU+A256KW` key-wrap rows are removed.
- **Requirements** (`requirements.md`): the repudiation goal is restated as "authenticated non-repudiable" plus "anonymous repudiable" now, with "authenticated repudiable" planned via sessions.
- **Versioning:**
  - The title becomes *DIDComm Messaging v3 Editor's Draft*, and the status becomes *Editor's Draft (work in progress)*.
  - A new `didcomm/v3` profile is added.
  - `didcomm/v2` is redefined as "v2.1, with ECDH-1PU authcrypt".
  - Examples in routing and out-of-band now advertise `accept: ["didcomm/v3", "didcomm/v2"]`.
- **Test vectors** (Appendix C):
  - The 1PU examples are replaced with an `anoncrypt(sign)` example and a new section **C.4 Authcrypt**.
  - C.4 has three examples:
    - EdDSA signer with X25519 recipients;
    - ES256 signer with P-384 recipients, showing independent curves;
    - `anoncrypt(authcrypt)` with P-521 recipients.

---

## Part 2: CBOR and COSE (`v3_cbor`)

### Why CBOR now?

The spec itself records that CBOR was considered for v2 and deferred for two reasons: COSE was less mature than JOSE, and the switch came late. v3 is already a breaking change because of authcrypt, so it is the right moment. The benefits:

- **No base64 tax.** Ciphertexts, signatures, wrapped keys, and attachments are byte strings. JSON's base64-within-base64 nesting goes away; ESSR's JWS-over-JWE would otherwise have been doubly encoded.
- **COSE is mature.** COSE (RFC 9052/9053), countersignatures (RFC 9338), the `typ` header (RFC 9596), and CWT (RFC 8392) are all published RFCs.
- **Constrained environments.** CBOR suits BLE, NFC, and QR codes, all of which DIDComm targets.

The branch is **CBOR-only**. There is no dual JSON/CBOR wire format, so implementations have only one path to secure. It supersedes the earlier `cbor_encoding` branch, which allowed both.

### Deterministic encoding (`message_structure.md` → *Encoding*)

Seven rules apply **recursively at every layer**: plaintext, COSE structures, protected-header byte strings, COSE_Keys, and CBOR nested inside byte strings.

1. Definite lengths only.
2. Shortest-form integers, lengths, and tags.
3. Map keys sorted bytewise by their encoding.
4. No duplicate keys.
5. Numeric reduction: integral floats become integers, `-0` becomes `0`, there is one canonical NaN, and every float uses its shortest exact width.
6. The only simple values allowed are `false`, `true`, and `null`.
7. All text is in Unicode NFC.

Decoders **must reject** anything that does not conform. This gives exactly one encoding per value, which:

- removes parser-differential attacks (for example, two `from` keys);
- lets anyone reproduce the exact bytes that attachment hashes and signatures cover.

The rules match dCBOR. The spec writes them out inline rather than citing the dCBOR draft normatively, and adds a non-normative pointer to existing dCBOR libraries and the `dcbor-cli` validator.

### Plaintext data model and the JSON View

**Plaintext restrictions.** Plaintext messages are limited so that they always round-trip to JSON:

- map keys must be text;
- tags are not allowed;
- floats must be finite;
- no map may consist only of the key `$bytes`.

**The JSON View.** This is a defined, lossless mapping between plaintext CBOR and JSON:

- **Spec-defined byte fields** (`from_prior`, and attachment `data.bytes` / `hash` / `sig`) appear as plain base64url strings.
- **Any other byte string** appears as `{"$bytes": "<base64url>"}`.
- **Going from JSON back to CBOR:**
  - integral numbers become integers;
  - strings are NFC-normalized;
  - duplicate JSON members are rejected;
  - the result is encoded deterministically.
- **Round-trip guarantee:** converting to the JSON View and back yields the original bytes. Implementations must preserve large integers exactly.

The JSON View is explicitly **not a wire format**. All plaintext examples in the spec are shown in it, so protocol specs built on DIDComm keep reading the same way.

Plaintext `typ` is removed. Media type now lives only in envelope headers.

### Envelopes in COSE

**Signed messages** (`signature.md`):

- A tagged COSE_Sign1 (tag 18) with protected `alg`, `kid`, and `typ: application/didcomm-signed+cbor`, and an empty unprotected header.
- The JWS general/flattened choice disappears; COSE_Sign (multi-signer) is not used.
- Algorithms: EdDSA (−8), ES256 (−7), and ES256K (−47, per RFC 8812).

**Anoncrypt** (`encryption.md` → *COSE_Encrypt Construction*):

- A tagged COSE_Encrypt (tag 96).
- The body protected header holds:
  - `alg`;
  - **the IV** (moved into the protected header so that the authcrypt signature covers it);
  - `typ`;
  - `rcpt`, which replaces JOSE's `apv`: SHA-256 of the sorted recipient `kid`s joined with `.`.
- If the plaintext is itself an envelope, `content type` (label 3) names the inner media type.
- Each recipient is a COSE_recipient using `ECDH-ES + A256KW` (−31) with HKDF-SHA-256.
- **Each recipient gets a fresh ephemeral key.** JOSE used one shared `epk`; COSE's structure puts the ephemeral key in each recipient's header.
- `kid`s are byte strings holding the UTF-8 DID URL.

**Authcrypt** is a COSE_Encrypt built as above with two additions:

- **A countersignature (RFC 9338, label 11)** in the body unprotected header. It is the sender's signature over the body protected header (which includes `rcpt`, the IV, and `cekc`) plus the ciphertext. This is ESSR's "Sign Receiver-key" step without a nested envelope, so the JSON branch's JWS-wrapping-a-JWE goes away.
- **A CEK commitment, `cekc`**, in the body protected header: `SHA-256("DIDComm CEK commitment" || CEK)`. COSE does not register `A256CBC-HS512`, so commitment comes from this signed hash instead of the cipher. Verification adds "unwrap the CEK and check `cekc`" before decryption.

`typ` is `application/didcomm-authcrypt+cbor`.

**Algorithm table changes:**

| | `essr_authcrypt` (JOSE) | `v3_cbor` (COSE) |
|---|---|---|
| A256CBC-HS512 | Required; the only option for authcrypt | **Removed** (no COSE registration) |
| A256GCM | Recommended (anoncrypt only) | **Required** (anoncrypt and authcrypt) |
| XC20P | Optional (anoncrypt only) | **Removed** |
| ChaCha20/Poly1305 (24) | — | Optional |
| Key wrap | ECDH-ES+A256KW, one shared `epk` | ECDH-ES + A256KW (−31), one ephemeral key per recipient |

The curve table gains COSE `crv`/`kty` values. EC2 ephemeral keys must include the y-coordinate (no point compression).

**DID rotation:** `from_prior` becomes a byte string holding a **CWT** (COSE_Sign1, `typ: application/cwt`, integer claim keys `iss`=1, `sub`=2, `iat`=6).

### Attachments

The `data` member changes as follows:

| v2 (JSON) | v3 (CBOR) | Notes |
|---|---|---|
| `base64` | `bytes` | A raw byte string. |
| `json` | `value` | Any plaintext data item. |
| `jws` (detached) | `sig` | A tagged COSE_Sign1 with a detached (`null`) payload. |
| `hash` | `hash` | Now a multihash byte string. |

- Attachment **content** is defined precisely: the `bytes` value, or the deterministic encoding of `value`, or the bytes fetched from `links`. Hashes and signatures over `value` attachments are therefore reproducible.
- DIDComm messages carried as attachments (for example in `forward`) **must** use `bytes` with the correct `media_type`.

### Ripple changes

- **Media types:** every `+json` becomes `+cbor`. HTTPS POST and STOMP examples now use `application/didcomm-encrypted+cbor`.
- **WebSockets:** each message is sent as one *binary* WebSocket frame.
- **Out-of-band:**
  - `_oob` is now base64url of the plaintext CBOR bytes. base64 survives here only because URLs are text.
  - The example invitation is re-encoded at 242 bytes.
  - The QR image was regenerated.
  - The "strip JSON whitespace" advice is removed.
  - Invitation attachments use `media_type: application/didcomm-plain+cbor` with `value`.
- **Headers:**
  - `from_prior` is now listed as a header.
  - Headers may be byte strings, and binary values SHOULD be byte strings rather than base64 text.
  - The layer-consistency checks now compare DIDs of `kid`s; previously they compared the raw `kid` to `to`.
- **Prose cleanup:** "JWM" and "JSON" wording is removed from threading, i18n, feature discovery, scope, and routing.
- **Future-proofing:**
  - Rewritten to describe v3 as "CBOR + COSE + ESSR".
  - Explains why the CBOR deferral from v2 no longer applies.
  - Adds a **Sessions** subsection for future repudiable authenticated messaging.
- **Test vectors (Appendix C):**
  - Every example is shown as CBOR diagnostic notation plus exact hex, with byte counts. Plaintext is 203 bytes. Authcrypt with three X25519 recipients is 851 bytes. `anoncrypt(authcrypt)` with P-521 recipients is 1,451 bytes.
  - Appendix C keeps the same plaintext as before, plus an `skid` variant for authcrypt.
  - It covers three signed examples (EdDSA, ES256, ES256K), three anoncrypt examples (including `anoncrypt(sign)`), and three authcrypt examples (including `anoncrypt(authcrypt)`).

---

## Review Notes

I found these while reviewing the two branches. None of them blocks the design.

1. **The `essr_authcrypt` commit message has no description.** It consists only of the `Signed-off-by:` line. It should say what the commit does before it goes up as a PR.
2. **`essr_authcrypt` on its own defines a JSON format that `v3_cbor` throws away.** It specifies a JWS-over-JWE authcrypt and an `application/didcomm-authcrypt+json` media type under the `didcomm/v3` profile. If it merged to `main` before `v3_cbor`, `didcomm/v3` would briefly mean something incompatible with its final meaning. Two options: merge the two together, or treat `essr_authcrypt` as a review step only.
3. **The commitment mechanism changes between branches.** It moves from cipher-based (A256CBC-HS512) to the explicit `cekc` hash, and A256CBC-HS512 and XC20P are dropped entirely. Reviewers comparing the two branches should know this is intentional. `cekc` is a DIDComm-specific construction rather than a registered COSE mechanism, so it deserves careful crypto review.
4. **Per-recipient ephemeral keys** make messages larger as recipients are added, compared with JOSE's single shared `epk`. This follows from using COSE's standard recipient structure. It is worth one sentence in the spec saying it is deliberate.
5. **One stale passage remains.** `future_proofing.md` line 7 still says minor versions will be "2.1, 2.2, and so forth".
6. **Possible leftover JSON wording.** `problems.md` (trace reports) still says that reports "can be parsed by any consumer of generic JSON". That may be intentional, since trace reports are sent outside DIDComm, but it should be confirmed.
7. **The test-vector generator is not in the repo.** Appendix C vectors are generated by a script, not written by hand, but no generator is committed (only `spec-edit.js` and `spec-render.js` are in `scripts/`). Without it, nobody can reproduce or update the vectors from the repo.
8. **`docs/spec-files/jwm.md`** is still full of JOSE content. It is not in `specs.json`'s `markdown_paths`, so it does not render, but it could be deleted or marked historical to avoid confusion.
