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

These vectors were produced by two independent implementations (TypeScript and C#), which agree byte for byte, and checked by a third (Python) that recomputes every value below. Byte strings are hex. Randomness is taken from the stream `SHA-256(seed || 0x00000000) || SHA-256(seed || 0x00000001) || ...` of each member, in the order the values are listed. Long values are shown in full.

### Setup

```
initiator parent DID did:example:alice
responder parent DID did:example:bob
propose.id     session-vector-1
seed (initiator) f8fe58ffad612e0916cff39fdbfd9ed60e423f90f4513067d235635d24ba7074
seed (responder) b51d31dd52132ef5319058bfbdcef85842e4b1b1c799ad1bdc3a372dc7a881e2
```

Initiator draws `ei`, then ML-KEM `d` and `z` (`KeyGen_internal(d, z)`):

```
ei             9d671945084c2a38b782bcbcdea227441c030ac4a6c37904c49e653925e3584a
EI             50b8c194b17cd0ff423d933033fa58c1bd73ace414fb954d22a470863c3df367
d              8b83caff8117817b97dfa9472626fd35208648dcca85f6667bb68a84004d0a99
z              c94449472b0d5eb70f030d6e54ef2973a13546ee546991a38f5683b491166549
```

```
EK  a1b1c5d24a7c262c48bbc0aa35cb2c7c4a104c822028713869e852c392c19c681cfa790a1afc97fdb63ca6111b87630c78392bd541aeee11199d6a50c79b911db3b0c58129290542df2a92192440c0f20dc819c6999143da344435480076a8b738a1012780ba28d1225eb73b21bcbe7988b892dc7fa4eb0160690d18698bf907160a2410fcebc2a574505a8c8334e91323e5a41bd2cf9f00ce7a347e69988126b0338817b9e0c10eed2338223a15f3fb5e7bc6766c91bc9d2515162169f0198b3547999d2c062b701c0d90a9cfa6a7cccc72df4a68b373b9419861063207082c1660479417c297b4929b90001e69949530a5b5a5c36c254b2891b74767aa8078e49a3ad398d24903a0d83c8341622f0b4b7cd42f941b9f4bc85690dccb1a9a0542813c1f9bc56deac0a40482d3360ebe8183fc0a3a26c012cb29b390633567dac831373cb2551e806756aa38817d6a0c34f09bc98450e8286e91a547052092884552a285383eb95f438b4ef4f715d06b883c9ba1adb1404bcc68e781244a32112b180a5ff7af9a4a25cbd0c0a3c159ed560413431146db0b66baaf08e366e7319d6fc183cda45705b51250459c707b4f0049440ec6170cbb07b2a91455b95973820567905240741d2f14b5d832acba242ce660bfc35bb7ec35c585bc693c6aacd5d5572a50910d79c981fb5159600ff69443672571a9fa3345d29849b0cb197b67e8e7bbe24c27317a47a04a4815f45a83021ede515a3c63918cba2382a6c5c618c853e111af879586d65279c774ae463dc321cdc52b6a524015877515165b9e2b350a11d24093349c5dd0904c3cbba6e7719f4c667ba03132db7cb109a82fe832efe7a9a2769ce69532cb6ca67b01d07a62cce1a64087631717751e0b3b28a33532365811a28a82abb868ec177d8821839410098abc6e89466473c882a8d3927c193588654810b017be6833a7a755fbd63999c7c89c7433b775c3ea9bb34843a7e4baadb343c26b5b3c26705318140c17ec0b7960ac0257149da02086a249ad363df0a1949fc66e9a518f634b69a2a7057a3073324c4baac28856accb37220767666b3f9c3fce2469521393d3246ad49ba2e6a55f49c0a7fd3775755a977ff9414b84c5bbe7893cb355db3b1bd31949e6c6251ea52cb92123aa260fb92566ab4895911b5fc2693dc0a509f04370d2e44a603ca073f199d6c65418f5c7e55438aa056a3049371b54af05529dc59234e19a72912921de72c47af851b165565e6558771c32e8e4b034cbb4961b47b1ca06be660770d715e698c9dca7a2303659471912d82794936605a5ba9f06448b1e514c700304c8699797453d932416de381a11606ce1755fda531ad4e50269f34d76711eeeab9c34c037e357bac7a785a69810fca71c28f5973b03cbde81ac57786874aab0704c0830b39e3149b5f94c9102c426f9cc30465c0191979cc6b8b9e0fc03aef61d5dd94d2a2a1432919dc2e21dc0c79036e688bdb7c0c0d4950809b7f11a3b9af57981008c31cb7a3899cc21cc8b0a48065372617d0395091b1056b5af84b1978d680671d873f556cdbe2b9011747735e861a73543905129bad630670b3b2a56930ea94c6e3034a220832ef45b58367869968ea910fc0ff100d12ebad435aaba0bec0ea3bf2dfecad2e321af36
```

Responder draws `er`, then the encapsulation randomness `m` (`Encaps_internal(EK, m)`):

```
er             a434f586fc42ead26e351f906f5a523f1ecff3cc2d2e97705a4a2d649af3b749
ER             df857cb3b4c5cea4db089e375372d4b551f46eb4bf602f4fb880f613b4d1f70f
m              939fafecba29b1c71a77ce7ed6911b9fb1038fb7bac24af9585b2d5ec706e409
```

```
CT  5ca2e529027a80d98a5a9f011983e97e6934e9ba8042ecd60a21fdf5c44dc94c5cfa40e9b09182afeb9a2e37230b06e4e75656a042963f62476f2989ed6b2947e31fdd3e8d46fd4416fa69bdaf72d0a2486e8a3dbd0a78a83364970f1bcfada902d4422d2250a8cbb1b12b01d1c16151394cee98481a98d232ff10f7f48f943f83f5086aea86b750548b86a8470949d29df66b7016a3eb6c9dbccbcb1ee3f3827e4d13f152dcf9d11d19abbcec593dd88646a4c42d20870cde594fdc8d9edea1f5211a0976ff66d5841aca810d71b03c7c252a44f9dcfafba6db4c9b4ae53a41b3a24b8ec41078c647bd7f1101a0c53f8e9fd47ba3d662bbbe0a1848030d376c427bc6e844235fcc752c1b111d127c62cdadeb7d0f451db70b2f07a47591c4c59ca00bddc887af1e1775b86287571037413515b7ae81ac65706835731a568cbc172ef3b0064e24a6451d213e3df15d553a41220103e6921ad7d4ec19fdf0ac955cfcde3ff5edb59b7e0387772acd8dcf2a6e5d26cb321901e932cf215a458aa6648597544429648bd20abcaef2f76f56f465f213df94e8c3d3c3bd8440daac3a2db14d940d3318098cbde7410c8a271736f1ecee758bf7999f1afbb04ca5edcea44d50dd29f5809d8f036e7d74a6869b0fcf1b5628c1ed1f32ef1c55d5e7aad7652c3c064b8e8ea33da088fedd5c452546da72b00b13c1b83c2fbbeed647bccb5609b3120b39bada75d576ceac685ac4f1d7e21e238d87f7344d54ca1f8dae0b48330e0e9e8e951763725448da1a96d89ebfe77ae851c0b1ab4990c6ec2f94d00a1095bb2fd6e57420d9f925b3dcb35c4e955492fb149a286888ae90b94b0589fd30f059d7f79d445e6ce09f75c5765b0ce4ecdc8b5ad3411ab0005f25896308a5a2366cde2b486106e57821b9e8ede88dac09ca4bc491e3d4c9f2620206db53cf0563d03abfe926b9b939058602f8c9e568270990879d9d1a6284cdb6124d95141c3496c6edf77e3d52466ab31aca0c4cde6fe4ed148ebfa1c7bec6b235b0acc82dad4f294d12cebd0b7e11b2572f606feb99bfbe4bb1728adce99020ee8f774e6c6941af428885dada9a9f0a4e10ff19e53e5b70cc22a406a94072e121ae00ddc67e3ba26c4e2db81670f88feea3cdc8bd54e5c62fa6987aaaf0686cf83b999566ada26f82b0cc90d9b85155255612d8ff9a1cc41cbdb3ce275edb019de894983581f699f2cbb1b5ba62e826a39950ef143b427c21556a88fa859d3aeb8c9f1887af1757f8db9a7dd8ee264558f9f9bfe9fd5a86767b47ecf756866d624f84b3fe5241a06f0f705efff8c9eedde73fe55ea5296b2e65cb4b7bed126c119302a390d97f1c7e8872e56aa3822d00bd41e74e1f71a56ea3b22423dbc59132f1560735a07bd7d025bfd3d8195ee76ba3f28a098bd4646f32e2372d7f46749b077fd0a68efda0e4f926f428686b452eabd5c1fc3a657d5590f7c9db3bdd3283fd38ed69638e2c0f1bdb1a9bc928b0d8a5c06d6bab62fd658e0bb0a63b8a6815330e
```

`encode(propose.body)` and `encode(accept.body)`:

```
a26673756974657381a2657375697465782b68747470733a2f2f646964636f6d6d2e6f72672f73657373696f6e2d7375697465732f707164722f312e3066706172616d73a2626468582050b8c194b17cd0ff423d933033fa58c1bd73ace414fb954d22a470863c3df367636b656d5904a0a1b1c5d24a7c262c48bbc0aa35cb2c7c4a104c822028713869e852c392c19c681cfa790a1afc97fdb63ca6111b87630c78392bd541aeee11199d6a50c79b911db3b0c58129290542df2a92192440c0f20dc819c6999143da344435480076a8b738a1012780ba28d1225eb73b21bcbe7988b892dc7fa4eb0160690d18698bf907160a2410fcebc2a574505a8c8334e91323e5a41bd2cf9f00ce7a347e69988126b0338817b9e0c10eed2338223a15f3fb5e7bc6766c91bc9d2515162169f0198b3547999d2c062b701c0d90a9cfa6a7cccc72df4a68b373b9419861063207082c1660479417c297b4929b90001e69949530a5b5a5c36c254b2891b74767aa8078e49a3ad398d24903a0d83c8341622f0b4b7cd42f941b9f4bc85690dccb1a9a0542813c1f9bc56deac0a40482d3360ebe8183fc0a3a26c012cb29b390633567dac831373cb2551e806756aa38817d6a0c34f09bc98450e8286e91a547052092884552a285383eb95f438b4ef4f715d06b883c9ba1adb1404bcc68e781244a32112b180a5ff7af9a4a25cbd0c0a3c159ed560413431146db0b66baaf08e366e7319d6fc183cda45705b51250459c707b4f0049440ec6170cbb07b2a91455b95973820567905240741d2f14b5d832acba242ce660bfc35bb7ec35c585bc693c6aacd5d5572a50910d79c981fb5159600ff69443672571a9fa3345d29849b0cb197b67e8e7bbe24c27317a47a04a4815f45a83021ede515a3c63918cba2382a6c5c618c853e111af879586d65279c774ae463dc321cdc52b6a524015877515165b9e2b350a11d24093349c5dd0904c3cbba6e7719f4c667ba03132db7cb109a82fe832efe7a9a2769ce69532cb6ca67b01d07a62cce1a64087631717751e0b3b28a33532365811a28a82abb868ec177d8821839410098abc6e89466473c882a8d3927c193588654810b017be6833a7a755fbd63999c7c89c7433b775c3ea9bb34843a7e4baadb343c26b5b3c26705318140c17ec0b7960ac0257149da02086a249ad363df0a1949fc66e9a518f634b69a2a7057a3073324c4baac28856accb37220767666b3f9c3fce2469521393d3246ad49ba2e6a55f49c0a7fd3775755a977ff9414b84c5bbe7893cb355db3b1bd31949e6c6251ea52cb92123aa260fb92566ab4895911b5fc2693dc0a509f04370d2e44a603ca073f199d6c65418f5c7e55438aa056a3049371b54af05529dc59234e19a72912921de72c47af851b165565e6558771c32e8e4b034cbb4961b47b1ca06be660770d715e698c9dca7a2303659471912d82794936605a5ba9f06448b1e514c700304c8699797453d932416de381a11606ce1755fda531ad4e50269f34d76711eeeab9c34c037e357bac7a785a69810fca71c28f5973b03cbde81ac57786874aab0704c0830b39e3149b5f94c9102c426f9cc30465c0191979cc6b8b9e0fc03aef61d5dd94d2a2a1432919dc2e21dc0c79036e688bdb7c0c0d4950809b7f11a3b9af57981008c31cb7a3899cc21cc8b0a48065372617d0395091b1056b5af84b1978d680671d873f556cdbe2b9011747735e861a73543905129bad630670b3b2a56930ea94c6e3034a220832ef45b58367869968ea910fc0ff100d12ebad435aaba0bec0ea3bf2dfecad2e321af366773657276696365a2637572697825687474703a2f2f3132372e302e302e313a36323735342f746f2f732d696e69746961746f7266616363657074816a646964636f6d6d2f7633
```

```
a3657375697465782b68747470733a2f2f646964636f6d6d2e6f72672f73657373696f6e2d7375697465732f707164722f312e3066706172616d73a26263745904405ca2e529027a80d98a5a9f011983e97e6934e9ba8042ecd60a21fdf5c44dc94c5cfa40e9b09182afeb9a2e37230b06e4e75656a042963f62476f2989ed6b2947e31fdd3e8d46fd4416fa69bdaf72d0a2486e8a3dbd0a78a83364970f1bcfada902d4422d2250a8cbb1b12b01d1c16151394cee98481a98d232ff10f7f48f943f83f5086aea86b750548b86a8470949d29df66b7016a3eb6c9dbccbcb1ee3f3827e4d13f152dcf9d11d19abbcec593dd88646a4c42d20870cde594fdc8d9edea1f5211a0976ff66d5841aca810d71b03c7c252a44f9dcfafba6db4c9b4ae53a41b3a24b8ec41078c647bd7f1101a0c53f8e9fd47ba3d662bbbe0a1848030d376c427bc6e844235fcc752c1b111d127c62cdadeb7d0f451db70b2f07a47591c4c59ca00bddc887af1e1775b86287571037413515b7ae81ac65706835731a568cbc172ef3b0064e24a6451d213e3df15d553a41220103e6921ad7d4ec19fdf0ac955cfcde3ff5edb59b7e0387772acd8dcf2a6e5d26cb321901e932cf215a458aa6648597544429648bd20abcaef2f76f56f465f213df94e8c3d3c3bd8440daac3a2db14d940d3318098cbde7410c8a271736f1ecee758bf7999f1afbb04ca5edcea44d50dd29f5809d8f036e7d74a6869b0fcf1b5628c1ed1f32ef1c55d5e7aad7652c3c064b8e8ea33da088fedd5c452546da72b00b13c1b83c2fbbeed647bccb5609b3120b39bada75d576ceac685ac4f1d7e21e238d87f7344d54ca1f8dae0b48330e0e9e8e951763725448da1a96d89ebfe77ae851c0b1ab4990c6ec2f94d00a1095bb2fd6e57420d9f925b3dcb35c4e955492fb149a286888ae90b94b0589fd30f059d7f79d445e6ce09f75c5765b0ce4ecdc8b5ad3411ab0005f25896308a5a2366cde2b486106e57821b9e8ede88dac09ca4bc491e3d4c9f2620206db53cf0563d03abfe926b9b939058602f8c9e568270990879d9d1a6284cdb6124d95141c3496c6edf77e3d52466ab31aca0c4cde6fe4ed148ebfa1c7bec6b235b0acc82dad4f294d12cebd0b7e11b2572f606feb99bfbe4bb1728adce99020ee8f774e6c6941af428885dada9a9f0a4e10ff19e53e5b70cc22a406a94072e121ae00ddc67e3ba26c4e2db81670f88feea3cdc8bd54e5c62fa6987aaaf0686cf83b999566ada26f82b0cc90d9b85155255612d8ff9a1cc41cbdb3ce275edb019de894983581f699f2cbb1b5ba62e826a39950ef143b427c21556a88fa859d3aeb8c9f1887af1757f8db9a7dd8ee264558f9f9bfe9fd5a86767b47ecf756866d624f84b3fe5241a06f0f705efff8c9eedde73fe55ea5296b2e65cb4b7bed126c119302a390d97f1c7e8872e56aa3822d00bd41e74e1f71a56ea3b22423dbc59132f1560735a07bd7d025bfd3d8195ee76ba3f28a098bd4646f32e2372d7f46749b077fd0a68efda0e4f926f428686b452eabd5c1fc3a657d5590f7c9db3bdd3283fd38ed69638e2c0f1bdb1a9bc928b0d8a5c06d6bab62fd658e0bb0a63b8a6815330e6264685820df857cb3b4c5cea4db089e375372d4b551f46eb4bf602f4fb880f613b4d1f70f6773657276696365a2637572697825687474703a2f2f3132372e302e302e313a36323735342f746f2f732d726573706f6e64657266616363657074816a646964636f6d6d2f7633
```

Session DIDs, transcript hash and key schedule:

```
initiator DID  did:session:aobAXUQww4gQYHxU4B_U9CDXlRiD167s7GdA71gR46E
responder DID  did:session:-khfQ-jAL-IYr9Y8ZbO5TEJwJbx_E2WDviECqB_2xd4
TH             145400f4e511a0f0041cccd32375a1b907ca4fa7a171626e347e656c661a9a66
DH0            73b0b6e2e089d5b546c35a88dd23cc90e32722e960c6d144b71307c46c78907c
SS             7e8ff4055001c516a492070ef87ad8567a4d781155fc258e703ebb255ae15bc9
SK             f11fafd0e49540ed840e796c5a7455f9f15e4733f1bb61ad1853d50029516f4b
CK0            81779e7633ca3687857bb106f5b6046db8783ad6e5dbfb8d2dcdb19acc38369c
HKIR           079b542af7ef81f4d9a7b59376d6ef079a18ecbdd00aa13ea167a97695f1c117
HKRI           a189e6fa37fa2a066493dd858886e8815076593891f8098b6dd0902bf50ea764
```

The initiator, on receiving `accept`, draws its first ratchet key:

```
private        909d0f69bb3b11d6144406b60c36ef9c648095c03a437aad9e2b6b35b7be223a
public         7d84acbe1dcdd376c1a38b2c0bbd6549cf828cf3e0d9325de1472a8632eafb7a
RK             e43926c263fbfde846377276b4870f84f2de8f6031e2c0d5a0baf37ad767bfc7
CKs            748d59590100222620c603d2f39fa10521e0f41d85c3a90cae8b398f98ef2526
```

### Messages

The messages are sent in this order. Each plaintext is `{"id", "type": "https://didcomm.org/basicmessage/2.0/message", "from", "to", "body": {"content": "vector message <id>"}}`.

#### v1 (responder → initiator)

```
header         dh=df857cb3b4c5cea4db089e375372d4b551f46eb4bf602f4fb880f613b4d1f70f n=0 pn=0
mk             9f545b8e5e61dcc6316c5544cbe4fa87cf8ffebb84f8f560fdd6fbded34bf3d6
key            63c35cc0e359fe81237598f57cc1e82c786ebcb46f2a56984df2c33fa91d450e
nonce          088b3a0df6e24d8e8a68567c
nonce_h        9a65e2123821dff655d9311f
```

Plaintext and session message:

```
a562696462763162746f8178376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c52694431363773374764413731675234364564626f6479a167636f6e74656e7471766563746f72206d6573736167652076316466726f6d78376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f327864346474797065782c68747470733a2f2f646964636f6d6d2e6f72672f62617369636d6573736167652f322e302f6d657373616765
```

```
d08358c0a50103054c088b3a0df6e24d8e8a68567c1078206170706c69636174696f6e2f646964636f6d6d2d73657373696f6e2b63626f726368647258499a65e2123821dff655d9311f5213390a382a00f96ad395153ece5f2601219d1916801c3301563439e26b17425b8e30d526b52bdd486018ae44beb81dbbbf6d8c9f251adcf8821a85a16373696478376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c526944313637733747644137316752343645a058e5e7cdc4c0ba6cba18087ec5a9a0296f8a577cedcbf7bdba076f3dd72c9177e8a651730a184ee87d0a512793c174234971a2ecce63d5b9515ac5e0c8b1efd85b163e5d1f3af1db15b5aa729772a53e3e14ee7ee736ca30e71a3757e40eee4550deccf67075789527b02ec1cc0404701fee064a5d8ba589f6a1f81bf291074756f8d3ca148467c209e6a722e4e9a5f38b0df16daf04d78fef253864b698c33b3e95ea771956d7801f94cab94980d050ebd57558483e986df45ad4a52da5be0bc186c14bfde56c5722ca36b39c372087edae41124fab6f4fc1b7d957a10e4e4ecf376d57ee3316
```

#### v2 (responder → initiator)

```
header         dh=df857cb3b4c5cea4db089e375372d4b551f46eb4bf602f4fb880f613b4d1f70f n=1 pn=0
mk             1624e2e9bf18cbcfe0f3ac5ad96761c5f71d0cf5b5a97c4732623714e33a9e45
key            753c6a47d6b3695104e805e49568a04ed3df959687d5718e2791df0ac24d517f
nonce          52af1873d48dc50c70f8d2dc
nonce_h        0d2c2a58f48ef294094ada22
```

Plaintext and session message:

```
a562696462763262746f8178376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c52694431363773374764413731675234364564626f6479a167636f6e74656e7471766563746f72206d6573736167652076326466726f6d78376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f327864346474797065782c68747470733a2f2f646964636f6d6d2e6f72672f62617369636d6573736167652f322e302f6d657373616765
```

```
d08358c0a50103054c52af1873d48dc50c70f8d2dc1078206170706c69636174696f6e2f646964636f6d6d2d73657373696f6e2b63626f726368647258490d2c2a58f48ef294094ada223370bbbd1b1f8ee35020432eb7f9dd403c2833d97327d2b1a12421adad9df1db994402f7eb5c8871c8dbd26c07c4aa17f620fd040cd762ca37c40e690f6373696478376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c526944313637733747644137316752343645a058e5a250cb88ac9c6d0afefe4b4830f90549b4e803b3230ee0a91b84132d70654a008d40461738206b2770fc712072999fac58438369b0b1ee2a193c0960a761b84b3da061964a74a79b2a70cc9d8b739410ce4dd3d1103c03ed8f9da28e00fee1d4ee3cdcd392aeb34522735fa16c74a51de7fd40d06d826de06711b512c8e4bc73b5e9a57ad6359baa02fa0321aad1759af88fdafa49c31b755b4b886f1dd416986a5d748e10a1bc3065540dfe125ae73be245c49dce44867ff0e104625dd0ebc8bc3d6208b1985c939cfe3cf675608215f7d8fd72c09a9e5e158336067ea8c07d666b6938a1
```

#### v3 (initiator → responder)

The recipient performs a ratchet step and draws a new ratchet key `455b57905f03e26b18201421f99fa8fa79e5d38989551b2ebc3449b4563566e7`.

```
header         dh=7d84acbe1dcdd376c1a38b2c0bbd6549cf828cf3e0d9325de1472a8632eafb7a n=0 pn=0
mk             ff3fe899e69d4e9b7b9fca179fb0973180629b9a46cecf12284a650cabd8354c
key            d1edea1996f2478f3210a4eebd8f343cb607cb531dd3247f2cb16a5bd4a0e87e
nonce          d04b121301f302b348bc41f1
nonce_h        78d68f45c3e3ef3de00c190e
```

Plaintext and session message:

```
a562696462763362746f8178376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f3278643464626f6479a167636f6e74656e7471766563746f72206d6573736167652076336466726f6d78376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c5269443136377337476441373167523436456474797065782c68747470733a2f2f646964636f6d6d2e6f72672f62617369636d6573736167652f322e302f6d657373616765
```

```
d08358c0a50103054cd04b121301f302b348bc41f11078206170706c69636174696f6e2f646964636f6d6d2d73657373696f6e2b63626f7263686472584978d68f45c3e3ef3de00c190e1ea05f9f2e54bcb924646f79687bf506f3f4490eb3c5dabf46d29bdb794006ab41e63325a2a84089bbaceb28b7a7e2145647345f7251fbc6596b2821e86373696478376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f32786434a058e5d71a52cbd6d436202718743467c70f583bb53bdccd85f426d4f5e4a283a21a93adec0b23ed38326dc179acfd9daca10f56f63077a9bf453d82b1414289f3390caf269eb566d711dd32f9001f24ffe078206a8fb803714991e9d8e5cb5d4c837c52743294c40919de8bb4af7408d3ce670c6d2e2d8a024e17834d471e95558fa83bbc979118a8da84770c28b10f9793a9f285710767c9d1eba3c248261fd9a7f4f0e29a29506b447f0cd3ecf69c53ae2d26352a7f7170887062ecb20b9c5465a62d21b7d50f4f207a76465542adc8c9385a7ef55fed48dc49fdcf427883375b27c50b226ad2
```

#### v4 (responder → initiator)

The recipient performs a ratchet step and draws a new ratchet key `24cc4fe1a5329420fcb007741e0f067144cc5645df1894e8cd8c9938b4990673`.

```
header         dh=b58553cf6eef38cffea06982ca37213c39de6921083780b3560f5f840cfddf74 n=0 pn=2
mk             5d18b50b8cf5d7d74e17ca7efebeaecc05f13b46e15d2ef72e272f28cdbe9d89
key            b192dc14b68f4a11fc8050bd054f60ea761e3c3f1d260df9f9ea19f0b1e56941
nonce          07e590235bb0a6af27c64534
nonce_h        8a65b11a9f771cdbf68ae403
```

Plaintext and session message:

```
a562696462763462746f8178376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c52694431363773374764413731675234364564626f6479a167636f6e74656e7471766563746f72206d6573736167652076346466726f6d78376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f327864346474797065782c68747470733a2f2f646964636f6d6d2e6f72672f62617369636d6573736167652f322e302f6d657373616765
```

```
d08358c0a50103054c07e590235bb0a6af27c645341078206170706c69636174696f6e2f646964636f6d6d2d73657373696f6e2b63626f726368647258498a65b11a9f771cdbf68ae403c3166b2befe3a93905d1e05665c404fc9f47b7c69f4bc10c1d8f4b62e15a1a72df588d19b6a6bd2ca91cd455ac132bdea88c9b55e1e679d362a8e99ff86373696478376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c526944313637733747644137316752343645a058e53de7fedf6d5d829658da55cf68e5aa4da5b6567142732722a38303980f51a31fb4176b341a31a95b0d0ee0338554725d42d684490207b2bcf6cbd6ead279c932ec4fdb485cda8057e15c68bec9f0633733023ed96746675fa4869a4c4e0fb9beaa271465eaa2d2f640d5ffefb89b6eec345d679ced1b75dd4153f1d05ac002b645c7135de1fd48680c30ae7072476df22da0825e9c7a0e2318e7f2f0d01df4316c2417bf22f466818d33de4deb8350a8130c26e3b6eed867b6f154d53c0780712721d2ad91cc0a48a4668968ae98f8a40d223c293296fe70d912a38ce13ee1ddc24b852402
```

#### v5 (initiator → responder)

The recipient performs a ratchet step and draws a new ratchet key `f39e655fbfb4484506fefb77d0f81a11472dec79ee71009b2f967b8ae650ab43`.

```
header         dh=7015f9a68101110a46817b2cf4042e0f673c931b264af8548f8f25ad3f6f7c53 n=0 pn=1
mk             904146fdc4c365f7c2dd1fba56b5ced2727df5470416b535c90d7818baa3f1a7
key            824fe46f3015a039c8e34f9aa79b5688a71e6cc751810955bb9d9774762c2e6d
nonce          d74faedd9177fd5e10339523
nonce_h        b7aa6a579817449b693a9d76
```

Plaintext and session message:

```
a562696462763562746f8178376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f3278643464626f6479a167636f6e74656e7471766563746f72206d6573736167652076356466726f6d78376469643a73657373696f6e3a616f624158555177773467515948785534425f55394344586c5269443136377337476441373167523436456474797065782c68747470733a2f2f646964636f6d6d2e6f72672f62617369636d6573736167652f322e302f6d657373616765
```

```
d08358c0a50103054cd74faedd9177fd5e103395231078206170706c69636174696f6e2f646964636f6d6d2d73657373696f6e2b63626f72636864725849b7aa6a579817449b693a9d76213f9bcc613fe6b3a34dfc4c5a0e14bf7bf5661395200b339a579ccfd8a8922c516a3ecd386378e6ed438230a509a22e228e4800bbc9df6ce983061c516373696478376469643a73657373696f6e3a2d6b6866512d6a414c2d4959723959385a624f3554454a774a62785f453257447669454371425f32786434a058e533bbe95d6a14b7ddfea4b18289029a46b2bb69c267e1027fd877fff5214ac8537c3a50109c297b9259bbc6da0dd87b077b305413a68bb3bc1d2d0017e51d01993e64f4157bb242ca185a5a2f814ff91a9209a05d8b33161c41da3a570bc0c75fd862eb378be72b14e03420fab9825d3da4b747d1c20c0406c6694c850c70a971680f94b4c4bb2ade5b016dfb6da376873dc0f804694a60406fee965093a8ee9c2e4f3d774d64f24d5e614fbe9f335e5a49379d44d229e1638790e5a3cdcc6ae99c79e8cac537d02e0abbb53c2ca4d2425490db0ec3ead749ccd9ff84e545cc726ea7418a2b
```
