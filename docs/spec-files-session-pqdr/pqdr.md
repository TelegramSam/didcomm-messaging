## Abstract

This document specifies the baseline [DIDComm session](../#sessions) suite: a post-quantum hybrid double ratchet. The setup combines an X25519 key agreement with ML-KEM-768 key encapsulation, so that recorded traffic stays confidential even against an adversary who later has a quantum computer. The session then uses the [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) over X25519, which gives forward secrecy and post-compromise security, with AES-256-GCM message encryption and encrypted headers. Session messages are authenticated with keys that both members hold, so they are repudiable.

Every agent that implements the DIDComm Session Protocol implements this suite.

## Status

Editor's draft, part of the DIDComm v3 sessions work. Companion to the [DIDComm Messaging specification](../).

## Identifier

    https://didcomm.org/session-suites/pqdr/1.0

## Notation and Primitives

- `||` is byte concatenation. `encode` is the deterministic CBOR encoding of the DIDComm specification's [Encoding](../#encoding) rules. Text in quotes is its UTF-8 bytes when used as a byte string.
- `X25519(k, u)` is the function of [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748#section-5). A private key is 32 random bytes; its public key is `X25519(k, 9)`. <span class="req" id="req-pqdr-x25519-zero"></span>If any X25519 output is all zero bytes, the party MUST reject the setup message or session message being processed (and, during setup, abandon the session).
- `ML-KEM.KeyGen`, `ML-KEM.Encaps`, `ML-KEM.Decaps` are ML-KEM-768 of [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). Encapsulation keys are 1184 bytes, ciphertexts 1088 bytes, shared secrets 32 bytes. <span class="req" id="req-pqdr-ek-check"></span>A responder MUST perform the encapsulation key check of FIPS 203 (Section 7.2) before encapsulating, and reject the proposal if it fails.
- `HKDF(salt, ikm, info, L)` is HKDF-SHA-256 of [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) (extract, then expand), producing `L` bytes.
- `HMAC(key, data)` is HMAC-SHA-256.
- `AEAD-Enc(key, nonce, plaintext, aad)` and `AEAD-Dec` are AES-256-GCM with a 12-byte nonce and a 16-byte tag appended to the ciphertext.

## Setup Parameters

The offer's `params` in `propose`:

| Key | Value |
|---|---|
| `dh` | byte string, 32 bytes: the initiator's ephemeral X25519 public key `EI` |
| `kem` | byte string, 1184 bytes: the initiator's ephemeral ML-KEM-768 encapsulation key `EK` |

The `params` in `accept`:

| Key | Value |
|---|---|
| `dh` | byte string, 32 bytes: the responder's ephemeral X25519 public key `ER` |
| `ct` | byte string, 1088 bytes: `ML-KEM.Encaps(EK)` ciphertext `CT` |

<span class="req" id="req-pqdr-params"></span>Each party MUST reject parameters that are missing, have other keys, or have byte strings of the wrong length. The initiator generates `EI`, its private key `ei`, and the ML-KEM key pair `(EK, dk)` freshly for each `propose`. The responder generates `ER` and its private key `er` freshly for each `accept`, and computes `(SS, CT) = ML-KEM.Encaps(EK)`.

## Key Schedule

<span class="req" id="req-pqdr-key-schedule"></span>Both parties MUST compute:

    DH0 = X25519(er, EI) = X25519(ei, ER)
    SS  = the ML-KEM shared secret (the responder from Encaps, the initiator from ML-KEM.Decaps(dk, CT))
    OKM = HKDF(salt = TH, ikm = DH0 || SS, info = "DIDComm pqdr 1.0 setup", L = 128)
    SK   = OKM[0:32]     root key
    CK0  = OKM[32:64]    responder's first sending chain
    HKIR = OKM[64:96]    header key, initiator to responder
    HKRI = OKM[96:128]   header key, responder to initiator

`TH` is the session transcript hash of the Session Protocol. <span class="req" id="req-pqdr-erase"></span>After computing these values, each party MUST erase `ei`, `dk`, `DH0` and `SS`.

## Session State

Each member holds:

| Field | Meaning |
|---|---|
| `RK` | 32-byte root key |
| `DHs` | own current ratchet key pair (X25519) |
| `DHr` | other member's current ratchet public key, or none |
| `CKs`, `CKr` | 32-byte sending and receiving chain keys, or none |
| `Ns`, `Nr` | number of messages sent and received in the current chains |
| `PN` | number of messages sent in the previous sending chain |
| `HKs`, `HKr` | 32-byte header keys for sending and receiving |
| `SKIPPED` | message keys of skipped messages, indexed by (ratchet public key, message number) |
| `own`, `peer` | the two session DIDs |

<span class="req" id="req-pqdr-init"></span>Each member MUST initialize its state as follows. The responder initializes its state when it sends `accept`:

    RK = SK;  DHs = (er, ER);  DHr = none;  CKs = CK0;  CKr = none
    Ns = Nr = PN = 0;  HKs = HKRI;  HKr = HKIR

The initiator initializes its state when it receives `accept`:

    DHs = new X25519 key pair;  DHr = ER
    (RK, CKs) = KDF_RK(SK, X25519(DHs.private, ER))
    CKr = CK0;  Ns = Nr = PN = 0;  HKs = HKIR;  HKr = HKRI

The responder's ephemeral key `er` stays in use as its first ratchet key; it is erased when the ratchet replaces it. Both members can send immediately: the responder on its first chain `CK0`, the initiator on the chain derived from its new ratchet key.

## Key Derivation Functions

    KDF_RK(rk, dh_out):  OKM = HKDF(salt = rk, ikm = dh_out, info = "DIDComm pqdr 1.0 ratchet", L = 64)
                         return (OKM[0:32], OKM[32:64])          (new root key, new chain key)

    KDF_CK(ck):          return (HMAC(ck, 0x02), HMAC(ck, 0x01)) (new chain key, message key)

    KDF_MK(mk):          OKM = HKDF(salt = 32 zero bytes, ikm = mk, info = "DIDComm pqdr 1.0 message", L = 44)
                         return (OKM[0:32], OKM[32:44])          (AES key, nonce)

`0x01` and `0x02` are single bytes.

## Message Format

A session message of this suite is:

    16([ protected, {}, ciphertext ])

<span class="req" id="req-pqdr-header"></span>The protected header MUST be a map with exactly these entries:

| Label | Value |
|---|---|
| `1` (alg) | `3` (A256GCM) |
| `5` (IV) | the 12-byte nonce from `KDF_MK` |
| `16` (typ) | `"application/didcomm-session+cbor"` |
| `"hdr"` | byte string: the encrypted ratchet header |
| `"sid"` | the recipient's session DID |

The unprotected header is empty. The **ratchet header** is the map `{"dh": <sender's current ratchet public key, 32 bytes>, "n": Ns, "pn": PN}`, and `hdr` is:

    hdr = nonce_h || AEAD-Enc(HKs, nonce_h, encode(header), aad = sid)

where `nonce_h` is 12 fresh random bytes and `aad` is the UTF-8 bytes of the recipient's session DID.

`ciphertext` is `AEAD-Enc(key, nonce, encode(plaintext), aad = Enc_structure)`, where `Enc_structure` is the COSE structure `["Encrypt0", protected, h'']` of [RFC 9052, Section 5.3](https://www.rfc-editor.org/rfc/rfc9052#section-5.3), encoded deterministically. It covers the encrypted header and the recipient's session DID.

## Sending

<span class="req" id="req-pqdr-send"></span>To encrypt plaintext message `P` for the other member, the sender MUST perform:

    (CKs, mk) = KDF_CK(CKs)
    header = {"dh": DHs.public, "n": Ns, "pn": PN}
    Ns = Ns + 1
    (key, nonce) = KDF_MK(mk)
    build the session message from header, nonce and P as above, with sid = peer

## Receiving

<span class="req" id="req-pqdr-receive"></span>The recipient finds the session by `sid` (the DIDComm specification's [Receiving a Session Message](../#receiving-a-session-message)), and then MUST perform these steps:

1. Verifies that the protected header has exactly the entries listed in [Message Format](#message-format), with values of the right types (`typ` having been checked by the DIDComm specification's receiving step 1), and that the unprotected header is empty. Splits `hdr` into `nonce_h` (12 bytes) and the rest, and decrypts the header with `HKr`, `aad = sid`. It decodes the header and checks that it is a map with exactly the keys `dh` (32-byte byte string), `n` and `pn` (unsigned integers less than 2^32).
2. If (`dh`, `n`) is in `SKIPPED`, takes that message key out of `SKIPPED` and continues at step 6.
3. If `dh` differs from `DHr`: performs `SkipMessageKeys(pn)`, then `DHRatchet(dh)`.
4. Performs `SkipMessageKeys(n)`. If `n < Nr` (an earlier message of the current chain that is not in `SKIPPED`), rejects the message: it is a replay, or its key was discarded.
5. `(CKr, mk) = KDF_CK(CKr)`; `Nr = Nr + 1`.
6. `(key, nonce) = KDF_MK(mk)`; verifies that the IV in the protected header equals `nonce`; decrypts the ciphertext.

<span class="req" id="req-pqdr-atomic"></span>If any step fails, the recipient MUST reject the message and MUST leave its session state exactly as it was before step 1 (and, as the DIDComm specification requires, the state is also restored if a later step of [Receiving a Session Message](../#receiving-a-session-message) fails). A message key is used once: after a successful decryption it is not kept. A replay of a message from the current receiving chain is therefore rejected in step 4. A replay of a message from an earlier chain is rejected in step 6 (or earlier, if the recipient remembers earlier ratchet keys and rejects messages that name one): its header names an earlier ratchet key, so step 3 performs a ratchet step that yields a different message key, decryption fails, and the state is restored.

    SkipMessageKeys(until):
        if CKr is none: return
        if until > Nr + MAX_SKIP: reject the message
        while Nr < until:
            (CKr, mk) = KDF_CK(CKr)
            SKIPPED[(DHr, Nr)] = mk
            Nr = Nr + 1

    DHRatchet(dh):
        PN = Ns;  Ns = 0;  Nr = 0;  DHr = dh
        (RK, CKr) = KDF_RK(RK, X25519(DHs.private, DHr))
        DHs = new X25519 key pair
        (RK, CKs) = KDF_RK(RK, X25519(DHs.private, DHr))

<span class="req" id="req-pqdr-max-skip"></span>`MAX_SKIP` is 1000. Each call of `SkipMessageKeys` MUST reject a message that would skip more than `MAX_SKIP` keys of one chain. Separately, a member MAY delete skipped message keys after a time, or when `SKIPPED` holds more than `MAX_SKIP` keys in total, oldest first; a message whose key was deleted is rejected.

The member that authenticated the message is the other member of the session: only the two members hold the chain keys. The [Session Messages](../#session-messages) rules then require the plaintext `from` to be that member's session DID.

## Suite Properties

1. **Identifier**: `https://didcomm.org/session-suites/pqdr/1.0`.
2. **Setup parameters**: see [Setup Parameters](#setup-parameters).
3. **Key schedule**: see [Key Schedule](#key-schedule) and [Session State](#session-state).
4. **Message format**: see [Message Format](#message-format).
5. **Sending and receiving**: see [Sending](#sending) and [Receiving](#receiving). The sender is the other member.
6. **Replay and ordering**: each message key is used once; out-of-order messages are decrypted with skipped message keys, up to `MAX_SKIP` per chain.
7. **Members**: exactly two.
8. **Early messages**: the initiator cannot send before it receives `accept`. The responder can send as soon as it has sent `accept`.
9. **Security properties**:
   - Confidentiality against an adversary that records traffic and later breaks X25519 (for example with a quantum computer), as long as ML-KEM-768 holds and the session state is not compromised: every key descends from `SK`, which depends on the ML-KEM shared secret.
   - Forward secrecy: message keys and old chain keys are erased.
   - Post-compromise security against a classical adversary, through the X25519 ratchet. Recovery from a state compromise does not hold against a quantum adversary, because the ratchet steps use X25519 only.
   - Repudiation: message keys are known to both members, so either could have produced any session message.
   - The encrypted header hides the ratchet keys and message counters from observers; only the recipient's session DID is visible. The header keys are fixed for the session, so a party that compromises a member's state can decrypt headers it recorded, though not the messages.

## Test Vectors

Test vectors will be added once two independent implementations agree on them.
