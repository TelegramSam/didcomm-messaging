## Appendix
This section provides test vectors of DIDComm messages. The test vectors defined in the [Appendix C](#appendix-c-test-vectors) might be used to validate implementations of DIDComm Messaging. The test vectors use the sender and recipient private keys defined in the [Appendix A](#appendix-a-secrets-for-test-vectors) to decrypt and sign DIDComm messages. The test vectors use the sender and recipient public keys defined in the [Appendix B](#appendix-b-diddocs-for-test-vectors) to encrypt DIDComm Encrypted Messages and verify signature of DIDComm Signed Messages.

### Appendix A. Secrets for Test Vectors 

This section provides the sender and recipient private keys. These keys might be used for decryption and signing DIDComm messages.

#### A.1. Sender Secrets

This section defines the sender private keys in JWK format. 

```json
[
  {
    "kid":"did:example:alice#key-1",
    "kty":"OKP",
    "d":"pFRUKkyzx4kHdJtFSnlPA9WzqkDT1HWV0xZ5OYZd2SY",
    "crv":"Ed25519",
    "x":"G-boxFB6vOZBu-wXkm-9Lh79I8nf9Z50cILaOgKKGww"
  },
  {
    "kid":"did:example:alice#key-2",
    "kty":"EC",
    "d":"7TCIdt1rhThFtWcEiLnk_COEjh1ZfQhM4bW2wz-dp4A",
    "crv":"P-256",
    "x":"2syLh57B-dGpa0F8p1JrO6JU7UUSF6j7qL-vfk1eOoY",
    "y":"BgsGtI7UPsObMRjdElxLOrgAO9JggNMjOcfzEPox18w"
  },
  {
    "kid":"did:example:alice#key-3",
    "kty":"EC",
    "d":"N3Hm1LXA210YVGGsXw_GklMwcLu_bMgnzDese6YQIyA",
    "crv":"secp256k1",
    "x":"aToW5EaTq5mlAf8C5ECYDSkqsJycrW-e1SQ6_GJcAOk",
    "y":"JAGX94caA21WKreXwYUaOCYTBMrqaX4KWIlsQZTHWCk"
  },
  {
    "kid":"did:example:alice#key-x25519-1",
    "kty":"OKP",
    "d":"r-jK2cO3taR8LQnJB1_ikLBTAnOtShJOsHXRUWT-aZA",
    "crv":"X25519",
    "x":"avH0O2Y4tqLAq8y9zpianr8ajii5m4F_mICrzNlatXs"
  },
  {
    "kid":"did:example:alice#key-p256-1",
    "kty":"EC",
    "d":"sB0bYtpaXyp-h17dDpMx91N3Du1AdN4z1FUq02GbmLw",
    "crv":"P-256",
    "x":"L0crjMN1g0Ih4sYAJ_nGoHUck2cloltUpUVQDhF2nHE",
    "y":"SxYgE7CmEJYi7IDhgK5jI4ZiajO8jPRZDldVhqFpYoo"
  },
  {
    "kid":"did:example:alice#key-p521-1",
    "kty":"EC",
    "d":"AQCQKE7rZpxPnX9RgjXxeywrAMp1fJsyFe4cir1gWj-8t8xWaM_E2qBkTTzyjbRBu-JPXHe_auT850iYmE34SkWi",
    "crv":"P-521",
    "x":"AHBEVPRhAv-WHDEvxVM9S0px9WxxwHL641Pemgk9sDdxvli9VpKCBdra5gg_4kupBDhz__AlaBgKOC_15J2Byptz",
    "y":"AciGcHJCD_yMikQvlmqpkBbVqqbg93mMVcgvXBYAQPP-u9AF7adybwZrNfHWCKAQwGF9ugd0Zhg7mLMEszIONFRk"
  }
]
```

#### A.2. Recipient Secrets

This section defines the recipient private keys in JWK format.

```json
[
  {
    "kid ":"did:example:bob#key-x25519-1",
    "kty":"OKP",
    "d":"b9NnuOCB0hm7YGNvaE9DMhwH_wjZA1-gWD6dA0JWdL0",
    "crv":"X25519",
    "x":"GDTrI66K0pFfO54tlCSvfjjNapIs44dzpneBgyx0S3E"
  },
  {
    "kid ":"did:example:bob#key-x25519-2",
    "kty":"OKP",
    "d":"p-vteoF1gopny1HXywt76xz_uC83UUmrgszsI-ThBKk",
    "crv":"X25519",
    "x":"UT9S3F5ep16KSNBBShU2wh3qSfqYjlasZimn0mB8_VM"
  },
  {
    "kid ":"did:example:bob#key-x25519-3",
    "kty":"OKP",
    "d":"f9WJeuQXEItkGM8shN4dqFr5fLQLBasHnWZ-8dPaSo0",
    "crv":"X25519",
    "x":"82k2BTUiywKv49fKLZa-WwDi8RBf0tB0M8bvSAUQ3yY"
  },
  {
    "kid ":"did:example:bob#key-p256-1",
    "kty":"EC",
    "d":"PgwHnlXxt8pwR6OCTUwwWx-P51BiLkFZyqHzquKddXQ",
    "crv":"P-256",
    "x":"FQVaTOksf-XsCUrt4J1L2UGvtWaDwpboVlqbKBY2AIo",
    "y":"6XFB9PYo7dyC5ViJSO9uXNYkxTJWn0d_mqJ__ZYhcNY"
  },
  {
    "kid ":"did:example:bob#key-p256-2",
    "kty":"EC",
    "d":"agKz7HS8mIwqO40Q2dwm_Zi70IdYFtonN5sZecQoxYU",
    "crv":"P-256",
    "x":"n0yBsGrwGZup9ywKhzD4KoORGicilzIUyfcXb1CSwe0",
    "y":"ov0buZJ8GHzV128jmCw1CaFbajZoFFmiJDbMrceCXIw"
  },
  {
    "kid ":"did:example:bob#key-p384-1",
    "kty":"EC",
    "d":"ajqcWbYA0UDBKfAhkSkeiVjMMt8l-5rcknvEv9t_Os6M8s-HisdywvNCX4CGd_xY",
    "crv":"P-384",
    "x":"MvnE_OwKoTcJVfHyTX-DLSRhhNwlu5LNoQ5UWD9Jmgtdxp_kpjsMuTTBnxg5RF_Y",
    "y":"X_3HJBcKFQEG35PZbEOBn8u9_z8V1F9V1Kv-Vh0aSzmH-y9aOuDJUE3D4Hvmi5l7"
  },
  {
    "kid ":"did:example:bob#key-p384-2",
    "kty":"EC",
    "d":"OiwhRotK188BtbQy0XBO8PljSKYI6CCD-nE_ZUzK7o81tk3imDOuQ-jrSWaIkI-T",
    "crv":"P-384",
    "x":"2x3HOTvR8e-Tu6U4UqMd1wUWsNXMD0RgIunZTMcZsS-zWOwDgsrhYVHmv3k_DjV3",
    "y":"W9LLaBjlWYcXUxOf6ECSfcXKaC3-K9z4hCoP0PS87Q_4ExMgIwxVCXUEB6nf0GDd"
  },
  {
    "kid ":"did:example:bob#key-p521-1",
    "kty":"EC",
    "d":"AV5ocjvy7PkPgNrSuvCxtG70NMj6iTabvvjSLbsdd8OdI9HlXYlFR7RdBbgLUTruvaIRhjEAE9gNTH6rWUIdfuj6",
    "crv":"P-521",
    "x":"Af9O5THFENlqQbh2Ehipt1Yf4gAd9RCa3QzPktfcgUIFADMc4kAaYVViTaDOuvVS2vMS1KZe0D5kXedSXPQ3QbHi",
    "y":"ATZVigRQ7UdGsQ9j-omyff6JIeeUv3CBWYsZ0l6x3C_SYqhqVV7dEG-TafCCNiIxs8qeUiXQ8cHWVclqkH4Lo1qH"
  },
  {
    "kid ":"did:example:bob#key-p521-2",
    "kty":"EC",
    "d":"ABixMEZHsyT7SRw-lY5HxdNOofTZLlwBHwPEJ3spEMC2sWN1RZQylZuvoyOBGJnPxg4-H_iVhNWf_OtgYODrYhCk",
    "crv":"P-521",
    "x":"ATp_WxCfIK_SriBoStmA0QrJc2pUR1djpen0VdpmogtnKxJbitiPq-HJXYXDKriXfVnkrl2i952MsIOMfD2j0Ots",
    "y":"AEJipR0Dc-aBZYDqN51SKHYSWs9hM58SmRY1MxgXANgZrPaq1EeGMGOjkbLMEJtBThdjXhkS5VlXMkF0cYhZELiH"
  }
]
```

### Appendix B. DIDDocs for Test Vectors

This section provides DIDDocs for the sender and recipient. The following DIDDocs might be used to validate implementations of DIDComm Messaging. They are also intended to test vectors defined in the [Appendix C](#appendix-c-test-vectors).

#### B.1. Sender DIDDocs 

This section defines the sender DIDDoc.

```json
{
   "@context":[
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/suites/jws-2020/v1"
   ],
   "id":"did:example:alice",
   "authentication":[
      {
         "id":"did:example:alice#key-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"OKP",
            "crv":"Ed25519",
            "x":"G-boxFB6vOZBu-wXkm-9Lh79I8nf9Z50cILaOgKKGww"
         }
      },
      {
         "id":"did:example:alice#key-2",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-256",
            "x":"2syLh57B-dGpa0F8p1JrO6JU7UUSF6j7qL-vfk1eOoY",
            "y":"BgsGtI7UPsObMRjdElxLOrgAO9JggNMjOcfzEPox18w"
         }
      },
      {
         "id":"did:example:alice#key-3",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"secp256k1",
            "x":"aToW5EaTq5mlAf8C5ECYDSkqsJycrW-e1SQ6_GJcAOk",
            "y":"JAGX94caA21WKreXwYUaOCYTBMrqaX4KWIlsQZTHWCk"
         }
      }
   ],
   "keyAgreement":[
      {
         "id":"did:example:alice#key-x25519-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"OKP",
            "crv":"X25519",
            "x":"avH0O2Y4tqLAq8y9zpianr8ajii5m4F_mICrzNlatXs"
         }
      },
      {
         "id":"did:example:alice#key-p256-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-256",
            "x":"L0crjMN1g0Ih4sYAJ_nGoHUck2cloltUpUVQDhF2nHE",
            "y":"SxYgE7CmEJYi7IDhgK5jI4ZiajO8jPRZDldVhqFpYoo"
         }
      },
      {
         "id":"did:example:alice#key-p521-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-521",
            "x":"AHBEVPRhAv-WHDEvxVM9S0px9WxxwHL641Pemgk9sDdxvli9VpKCBdra5gg_4kupBDhz__AlaBgKOC_15J2Byptz",
            "y":"AciGcHJCD_yMikQvlmqpkBbVqqbg93mMVcgvXBYAQPP-u9AF7adybwZrNfHWCKAQwGF9ugd0Zhg7mLMEszIONFRk"
         }
      }
   ]
}
```

#### B.2. Recipient DIDDocs

This section defines the recipient DIDDoc.

```json
{
   "@context":[
      "https://www.w3.org/ns/did/v2"
   ],
   "id":"did:example:bob",
   "keyAgreement":[
      {
         "id":"did:example:bob#key-x25519-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"OKP",
            "crv":"X25519",
            "x":"GDTrI66K0pFfO54tlCSvfjjNapIs44dzpneBgyx0S3E"
         }
      },
      {
         "id":"did:example:bob#key-x25519-2",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"OKP",
            "crv":"X25519",
            "x":"UT9S3F5ep16KSNBBShU2wh3qSfqYjlasZimn0mB8_VM"
         }
      },
      {
         "id":"did:example:bob#key-x25519-3",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"OKP",
            "crv":"X25519",
            "x":"82k2BTUiywKv49fKLZa-WwDi8RBf0tB0M8bvSAUQ3yY"
         }
      },
      {
         "id":"did:example:bob#key-p256-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-256",
            "x":"FQVaTOksf-XsCUrt4J1L2UGvtWaDwpboVlqbKBY2AIo",
            "y":"6XFB9PYo7dyC5ViJSO9uXNYkxTJWn0d_mqJ__ZYhcNY"
         }
      },
      {
         "id":"did:example:bob#key-p256-2",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-256",
            "x":"n0yBsGrwGZup9ywKhzD4KoORGicilzIUyfcXb1CSwe0",
            "y":"ov0buZJ8GHzV128jmCw1CaFbajZoFFmiJDbMrceCXIw"
         }
      },
      {
         "id":"did:example:bob#key-p384-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-384",
            "x":"MvnE_OwKoTcJVfHyTX-DLSRhhNwlu5LNoQ5UWD9Jmgtdxp_kpjsMuTTBnxg5RF_Y",
            "y":"X_3HJBcKFQEG35PZbEOBn8u9_z8V1F9V1Kv-Vh0aSzmH-y9aOuDJUE3D4Hvmi5l7"
         }
      },
      {
         "id":"did:example:bob#key-p384-2",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-384",
            "x":"2x3HOTvR8e-Tu6U4UqMd1wUWsNXMD0RgIunZTMcZsS-zWOwDgsrhYVHmv3k_DjV3",
            "y":"W9LLaBjlWYcXUxOf6ECSfcXKaC3-K9z4hCoP0PS87Q_4ExMgIwxVCXUEB6nf0GDd"
         }
      },
      {
         "id":"did:example:bob#key-p521-1",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-521",
            "x":"Af9O5THFENlqQbh2Ehipt1Yf4gAd9RCa3QzPktfcgUIFADMc4kAaYVViTaDOuvVS2vMS1KZe0D5kXedSXPQ3QbHi",
            "y":"ATZVigRQ7UdGsQ9j-omyff6JIeeUv3CBWYsZ0l6x3C_SYqhqVV7dEG-TafCCNiIxs8qeUiXQ8cHWVclqkH4Lo1qH"
         }
      },
      {
         "id":"did:example:bob#key-p521-2",
         "type":"JsonWebKey2020",
         "controller":"did:example:bob",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-521",
            "x":"ATp_WxCfIK_SriBoStmA0QrJc2pUR1djpen0VdpmogtnKxJbitiPq-HJXYXDKriXfVnkrl2i952MsIOMfD2j0Ots",
            "y":"AEJipR0Dc-aBZYDqN51SKHYSWs9hM58SmRY1MxgXANgZrPaq1EeGMGOjkbLMEJtBThdjXhkS5VlXMkF0cYhZELiH"
         }
      }
   ]
}
```

### Appendix C. Test Vectors 

This section provides the test vectors. The following the test vectors might be used to validate implementations of DIDComm Messaging. The test vectors use private keys defined in the [Appendix A](#appendix-a-secrets-for-test-vectors) and public keys defined in the [Appendix B](#appendix-b-diddocs-for-test-vectors). In COSE structures, key identifiers (`kid`) are byte strings containing the UTF-8 encoding of the key's DID URL.

Each example is shown in [CBOR diagnostic notation](https://www.rfc-editor.org/rfc/rfc8949#section-8), followed by its exact encoding in hexadecimal. In diagnostic notation, `<< ... >>` denotes a byte string containing the encoding of the enclosed CBOR data item, and `'...'` denotes a byte string containing the enclosed ASCII text. Every encoding, including those inside byte strings, conforms to [Encoding](#encoding). Signatures using ECDSA (ES256, ES256K) and all encryptions use random values, so implementations will not reproduce these encodings exactly, but MUST be able to verify and decrypt them.

#### C.1. DIDComm Plaintext Messages

The following example defines a DIDComm plaintext message, shown in its [JSON View](#json-view). The message is used for DIDComm Signed Messages and anoncrypt DIDComm Encrypted Messages.

```json
{
   "id":"1234567890",
   "to":[
      "did:example:bob"
   ],
   "body":{
      "messagespecificattribute":"and its value"
   },
   "from":"did:example:alice",
   "type":"https://example.com/protocols/lets_do_lunch/1.0/proposal",
   "created_time":1516269022,
   "expires_time":1516385931
}
```

Encoded (203 bytes):

```text
a76269646a3132333435363738393062746f816f6469643a6578616d706c653a
626f6264626f6479a178186d6573736167657370656369666963617474726962
7574656d616e64206974732076616c75656466726f6d716469643a6578616d70
6c653a616c6963656474797065783868747470733a2f2f6578616d706c652e63
6f6d2f70726f746f636f6c732f6c6574735f646f5f6c756e63682f312e302f70
726f706f73616c6c637265617465645f74696d651a5a606dde6c657870697265
735f74696d651a5a62368b
```

Authcrypt requires the plaintext to carry the sender's signing key identifier in the `skid` header. The following plaintext is encrypted in the first and third authcrypt examples in [C.4](#c4-didcomm-authcrypt-messages). The second authcrypt example uses the same plaintext, with `skid` set to `did:example:alice#key-2`.

```json
{
   "id":"1234567890",
   "to":[
      "did:example:bob"
   ],
   "body":{
      "messagespecificattribute":"and its value"
   },
   "from":"did:example:alice",
   "skid":"did:example:alice#key-1",
   "type":"https://example.com/protocols/lets_do_lunch/1.0/proposal",
   "created_time":1516269022,
   "expires_time":1516385931
}
```

Encoded (232 bytes):

```text
a86269646a3132333435363738393062746f816f6469643a6578616d706c653a
626f6264626f6479a178186d6573736167657370656369666963617474726962
7574656d616e64206974732076616c75656466726f6d716469643a6578616d70
6c653a616c69636564736b6964776469643a6578616d706c653a616c69636523
6b65792d316474797065783868747470733a2f2f6578616d706c652e636f6d2f
70726f746f636f6c732f6c6574735f646f5f6c756e63682f312e302f70726f70
6f73616c6c637265617465645f74696d651a5a606dde6c657870697265735f74
696d651a5a62368b
```

#### C.2. DIDComm Signed Messages

This section provides examples for DIDComm Signed Messages. Examples sign the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

This example uses EdDSA (key `did:example:alice#key-1`), and is deterministic (338 bytes).

```text
18([
  << {
    1: -8,
    4: 'did:example:alice#key-1',
    16: "application/didcomm-signed+cbor"
  } >>,
  {},
  << {
    "id": "1234567890",
    "to": [
      "did:example:bob"
    ],
    "body": {
      "messagespecificattribute": "and its value"
    },
    "from": "did:example:alice",
    "type": "https://example.com/protocols/lets_do_lunch/1.0/proposal",
    "created_time": 1516269022,
    "expires_time": 1516385931
  } >>,
  h'40dad8d9f452bcc1e444db277bacfc631562a2669bfcca256b454d513c6bfb1d78597a99e9f80a7822eb82e6b00f28223c2f152e2524c58255f71b7f87fb0806'
])
```

Encoded:

```text
d284583ea3012704576469643a6578616d706c653a616c696365236b65792d31
10781f6170706c69636174696f6e2f646964636f6d6d2d7369676e65642b6362
6f72a058cba76269646a3132333435363738393062746f816f6469643a657861
6d706c653a626f6264626f6479a178186d657373616765737065636966696361
74747269627574656d616e64206974732076616c75656466726f6d716469643a
6578616d706c653a616c6963656474797065783868747470733a2f2f6578616d
706c652e636f6d2f70726f746f636f6c732f6c6574735f646f5f6c756e63682f
312e302f70726f706f73616c6c637265617465645f74696d651a5a606dde6c65
7870697265735f74696d651a5a62368b584040dad8d9f452bcc1e444db277bac
fc631562a2669bfcca256b454d513c6bfb1d78597a99e9f80a7822eb82e6b00f
28223c2f152e2524c58255f71b7f87fb0806
```

This example uses ES256 (key `did:example:alice#key-2`) (338 bytes).

```text
18([
  << {
    1: -7,
    4: 'did:example:alice#key-2',
    16: "application/didcomm-signed+cbor"
  } >>,
  {},
  << {
    "id": "1234567890",
    "to": [
      "did:example:bob"
    ],
    "body": {
      "messagespecificattribute": "and its value"
    },
    "from": "did:example:alice",
    "type": "https://example.com/protocols/lets_do_lunch/1.0/proposal",
    "created_time": 1516269022,
    "expires_time": 1516385931
  } >>,
  h'8127ec9fbfa663f8307e3692499dffd88d68a1de526bc651f898537f46b9509a5f99db16811b834989a83b1d1273bb36fcc9554984417509291236594c65ed32'
])
```

Encoded:

```text
d284583ea3012604576469643a6578616d706c653a616c696365236b65792d32
10781f6170706c69636174696f6e2f646964636f6d6d2d7369676e65642b6362
6f72a058cba76269646a3132333435363738393062746f816f6469643a657861
6d706c653a626f6264626f6479a178186d657373616765737065636966696361
74747269627574656d616e64206974732076616c75656466726f6d716469643a
6578616d706c653a616c6963656474797065783868747470733a2f2f6578616d
706c652e636f6d2f70726f746f636f6c732f6c6574735f646f5f6c756e63682f
312e302f70726f706f73616c6c637265617465645f74696d651a5a606dde6c65
7870697265735f74696d651a5a62368b58408127ec9fbfa663f8307e3692499d
ffd88d68a1de526bc651f898537f46b9509a5f99db16811b834989a83b1d1273
bb36fcc9554984417509291236594c65ed32
```

This example uses ES256K (key `did:example:alice#key-3`) (339 bytes).

```text
18([
  << {
    1: -47,
    4: 'did:example:alice#key-3',
    16: "application/didcomm-signed+cbor"
  } >>,
  {},
  << {
    "id": "1234567890",
    "to": [
      "did:example:bob"
    ],
    "body": {
      "messagespecificattribute": "and its value"
    },
    "from": "did:example:alice",
    "type": "https://example.com/protocols/lets_do_lunch/1.0/proposal",
    "created_time": 1516269022,
    "expires_time": 1516385931
  } >>,
  h'6ef088c69e4a07e8807887f4ef6f0a1f19a41ace0446ad2140083068e10b96d44eff0d77f7d0e1fe41ca3b3317ede6af316fd8bb5e9144820515df458a60910d'
])
```

Encoded:

```text
d284583fa301382e04576469643a6578616d706c653a616c696365236b65792d
3310781f6170706c69636174696f6e2f646964636f6d6d2d7369676e65642b63
626f72a058cba76269646a3132333435363738393062746f816f6469643a6578
616d706c653a626f6264626f6479a178186d6573736167657370656369666963
6174747269627574656d616e64206974732076616c75656466726f6d71646964
3a6578616d706c653a616c6963656474797065783868747470733a2f2f657861
6d706c652e636f6d2f70726f746f636f6c732f6c6574735f646f5f6c756e6368
2f312e302f70726f706f73616c6c637265617465645f74696d651a5a606dde6c
657870697265735f74696d651a5a62368b58406ef088c69e4a07e8807887f4ef
6f0a1f19a41ace0446ad2140083068e10b96d44eff0d77f7d0e1fe41ca3b3317
ede6af316fd8bb5e9144820515df458a60910d
```

#### C.3. DIDComm Encrypted Messages

This section provides examples of anoncrypt messages. Examples encrypt the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

This example uses ECDH-ES + A256KW to Bob's three X25519 keys, and A256GCM for content encryption (684 bytes).

```text
96([
  << {
    1: 3,
    5: h'ba19d78160d9750eceaf06e9',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'35cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0b7660ef804fcf9dcf0'
  } >>,
  {},
  h'e8b79ac3a65c6f89916e395d61d6cfabdbedafa06d161b34f5887728fdd89e6849d3e9f3464c6c7b1614b08ed1a6ea052b866528976dfcead234a87582f980fd34b781ed33d867440b36705bcd6bbceba3efef262f6b61cc73f98139ec31c6a54e9093a7f13edc0674f92db76702ee0fb697d6726135ab74e2661501cfaebb89c57d7f9a852efdd64c7e03b478b5b490e2b7a6fa5c586a7f770abcc582ce11298237e72a08bf5d0e6cd2cd40557b293595c249bbd2068078a27c28f0d7e1bdd42d8bb7261e76ec8a1268202d08563e77b69fcb0ee6064d74452e3d',
  [
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-x25519-1',
        -1: {
          1: 1,
          -1: 4,
          -2: h'48572d514e1daa40ce2fb7ef2b33f5f49e8944a32a03cfe10f48297fd639911a'
        }
      },
      h'42d91cbd31da49df86087bea44e24e26dd9ebe6c843540b66a8f2d49d99d0964887f706a9e534ab6'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-x25519-2',
        -1: {
          1: 1,
          -1: 4,
          -2: h'2f6954073b7b306785da9a73f0e4d17a318d92de761727533f895083fccef672'
        }
      },
      h'7b2d3d28eba787bcf84689a2091b07b1b404c42776ce9634c9bc84ffb707b96d4c44d4d61963f222'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-x25519-3',
        -1: {
          1: 1,
          -1: 4,
          -2: h'0a5be24a3ffaa9fd2983b92888fefabdb10954b342e46828445dd496e41d712c'
        }
      },
      h'd7829be44c00be3fa3a18b21273dedb598a1d2cc835ce693d8dc58b3f9925e09c22842b2675f7aac'
    ]
  ]
])
```

Encoded:

```text
d86084585da40103054cba19d78160d9750eceaf06e91078226170706c696361
74696f6e2f646964636f6d6d2d656e637279707465642b63626f726472637074
582035cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0b7660ef804fcf9
dcf0a058dbe8b79ac3a65c6f89916e395d61d6cfabdbedafa06d161b34f58877
28fdd89e6849d3e9f3464c6c7b1614b08ed1a6ea052b866528976dfcead234a8
7582f980fd34b781ed33d867440b36705bcd6bbceba3efef262f6b61cc73f981
39ec31c6a54e9093a7f13edc0674f92db76702ee0fb697d6726135ab74e26615
01cfaebb89c57d7f9a852efdd64c7e03b478b5b490e2b7a6fa5c586a7f770abc
c582ce11298237e72a08bf5d0e6cd2cd40557b293595c249bbd2068078a27c28
f0d7e1bdd42d8bb7261e76ec8a1268202d08563e77b69fcb0ee6064d74452e3d
838344a101381ea204581c6469643a6578616d706c653a626f62236b65792d78
32353531392d3120a30101200421582048572d514e1daa40ce2fb7ef2b33f5f4
9e8944a32a03cfe10f48297fd639911a582842d91cbd31da49df86087bea44e2
4e26dd9ebe6c843540b66a8f2d49d99d0964887f706a9e534ab68344a101381e
a204581c6469643a6578616d706c653a626f62236b65792d7832353531392d32
20a3010120042158202f6954073b7b306785da9a73f0e4d17a318d92de761727
533f895083fccef67258287b2d3d28eba787bcf84689a2091b07b1b404c42776
ce9634c9bc84ffb707b96d4c44d4d61963f2228344a101381ea204581c646964
3a6578616d706c653a626f62236b65792d7832353531392d3320a30101200421
58200a5be24a3ffaa9fd2983b92888fefabdb10954b342e46828445dd496e41d
712c5828d7829be44c00be3fa3a18b21273dedb598a1d2cc835ce693d8dc58b3
f9925e09c22842b2675f7aac
```

This example uses ECDH-ES + A256KW to Bob's two P-384 keys, and A256GCM for content encryption (693 bytes).

```text
96([
  << {
    1: 3,
    5: h'5e0a7a4619c7180c69faabd6',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'2c903d12892ce6d6a65055416a533006127a0e40dc27c1cae12957656a83aa7a'
  } >>,
  {},
  h'cd4fc1fd6e16876b975aaa149a46d7612dfe96a8a93d29bdd1cfffee4afc7d1f49fa61b74aadd315d9e97cfa0ef9c115cb1e2638f8cf0e90c8eec9b694173c37f5bb60aee8cff38a9e5a0685518f0c43acc1e1077323554b26b87a8dd8ae514ecbc3f08007a871aeed43c304ee0e2ed8e38daf52178f043a2c5b987ebf9ccd36c8a4e686e3afa901cf8ce0e135f1c98e685eb3d1d09543d2cd56f9084909ed20de2f6e945d0123bf2595305148a29ae2fcd5e718682406ab55bf29d48c4ca652a2be0e9e7ee2ce73f91a65afdd79c4e58e62edc23f2c2ff73b359b',
  [
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p384-1',
        -1: {
          1: 2,
          -1: 2,
          -2: h'dc9335148b3e219a5e600f089ffeb7ab41ccf8940e70bcb86bb7d548156217a13d47ee2573d021f6735016b09c2e1b21',
          -3: h'4867ab12074109897a8b06d6d5157ebe01add5832d27300b60e9d2943a9e9308bac10e32d4762e5243e7ead8e0cc6833'
        }
      },
      h'7244b8d7c802e534aa796e653c0daf78920236450b436e88c912a4d9a9882d4bff45171b01541598'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p384-2',
        -1: {
          1: 2,
          -1: 2,
          -2: h'65399c6018130d157428fee6d3de904d74d597c934b1f209a73cb71c4a574289970dcc905b07fa9fcc32abc4490cd9dc',
          -3: h'3509875fe4eebedf6b86100d6d2e3b7d0a1dfb2691ad65a8d67625051e3abb627793db2808a912535e3f7192053f74fe'
        }
      },
      h'bf30b98148d22ba01b0714b2705756d914ec3ecbdb73663fc4f5107afd6d4860e50ef58dceb73e6d'
    ]
  ]
])
```

Encoded:

```text
d86084585da40103054c5e0a7a4619c7180c69faabd61078226170706c696361
74696f6e2f646964636f6d6d2d656e637279707465642b63626f726472637074
58202c903d12892ce6d6a65055416a533006127a0e40dc27c1cae12957656a83
aa7aa058dbcd4fc1fd6e16876b975aaa149a46d7612dfe96a8a93d29bdd1cfff
ee4afc7d1f49fa61b74aadd315d9e97cfa0ef9c115cb1e2638f8cf0e90c8eec9
b694173c37f5bb60aee8cff38a9e5a0685518f0c43acc1e1077323554b26b87a
8dd8ae514ecbc3f08007a871aeed43c304ee0e2ed8e38daf52178f043a2c5b98
7ebf9ccd36c8a4e686e3afa901cf8ce0e135f1c98e685eb3d1d09543d2cd56f9
084909ed20de2f6e945d0123bf2595305148a29ae2fcd5e718682406ab55bf29
d48c4ca652a2be0e9e7ee2ce73f91a65afdd79c4e58e62edc23f2c2ff73b359b
828344a101381ea204581a6469643a6578616d706c653a626f62236b65792d70
3338342d3120a401022002215830dc9335148b3e219a5e600f089ffeb7ab41cc
f8940e70bcb86bb7d548156217a13d47ee2573d021f6735016b09c2e1b212258
304867ab12074109897a8b06d6d5157ebe01add5832d27300b60e9d2943a9e93
08bac10e32d4762e5243e7ead8e0cc683358287244b8d7c802e534aa796e653c
0daf78920236450b436e88c912a4d9a9882d4bff45171b015415988344a10138
1ea204581a6469643a6578616d706c653a626f62236b65792d703338342d3220
a40102200221583065399c6018130d157428fee6d3de904d74d597c934b1f209
a73cb71c4a574289970dcc905b07fa9fcc32abc4490cd9dc2258303509875fe4
eebedf6b86100d6d2e3b7d0a1dfb2691ad65a8d67625051e3abb627793db2808
a912535e3f7192053f74fe5828bf30b98148d22ba01b0714b2705756d914ec3e
cbdb73663fc4f5107afd6d4860e50ef58dceb73e6d
```

This example anoncrypts the first [signed message](#c2-didcomm-signed-messages) (anoncrypt(sign(plaintext))) using ECDH-ES + A256KW to Bob's two P-256 keys, and A256GCM for content encryption. The `content type` (label `3`) identifies the signed message inside (799 bytes).

```text
96([
  << {
    1: 3,
    3: "application/didcomm-signed+cbor",
    5: h'af42aea3cd2a3722740fb286',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'cfe2eaa6f5570dbfec1989f79a340ba6ebb60902dec18b99a1358e2173c7dc53'
  } >>,
  {},
  h'7a89593aeab5709348fc523c69e85166d915400a263ac7586acdc9d74bf5bb518a1465247796dcdecf189faa2c73a83ed0612540bea1abe21268ae39019d0ba1470b7e79f9be8200b9dc827f9d7da13216bad8388a593b5cac429fab8a1c40f79d13533608165063f1ae39cd63da02f9b7b71059175a51b2970a129a849d59a74359e83f74c26a94a98964bc0d96a2b01dc59f0fb4742bd759653810633ff190d0e1fa895d70c4e728db5c688b11fe7df42eaa78951193d2b92a37a58db2e2497d534b408652099b845d35898784a5281966cd56c76df858021c0d8eb7b495789d2527220a7563f758f9eab1e879cbbffaee25e8b8a36aceb775ad8508a40778eeb8ddfc60b2c5955caa6410d2ba8f2c5e6c3deeb660a3c39308fad2fa433d6970c197752d78b4e3633038fda2bd7956317fe2e8f71b451c582d26b687cc74f118a841fd4cf33defe6a55e6128a0102b2a958e76a3b8aaaa0ebf3fa0e267454e75c4',
  [
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p256-1',
        -1: {
          1: 2,
          -1: 1,
          -2: h'b315f1e7dc59dad2f031c848af26003d93b1492ebf21f228ff1695b95c073657',
          -3: h'8c77e5342d5af26d8a9f9508cdf59ca245d389fc0d80c8be5d856e8fca2ac971'
        }
      },
      h'9675425e5a09472218ccc5235fce8ecbafa7909d863ddf72cad06e21392669472fcf843092f2ab97'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p256-2',
        -1: {
          1: 2,
          -1: 1,
          -2: h'9ea95de76ecdbca33529076c0fba1b58042d799f017f6849e0faf877c9ab5531',
          -3: h'ec3abbb2354e9a3434f4415df19f0e8b9fa03b2ef1f1286fd75e7ed1935e2764'
        }
      },
      h'd4c884ec4d7749233b021a4f89654fe8daf96989e154c59d71c5bd8cbdd3339b35c7c5a69f348a6c'
    ]
  ]
])
```

Encoded:

```text
d86084587fa5010303781f6170706c69636174696f6e2f646964636f6d6d2d73
69676e65642b63626f72054caf42aea3cd2a3722740fb2861078226170706c69
636174696f6e2f646964636f6d6d2d656e637279707465642b63626f72647263
70745820cfe2eaa6f5570dbfec1989f79a340ba6ebb60902dec18b99a1358e21
73c7dc53a05901627a89593aeab5709348fc523c69e85166d915400a263ac758
6acdc9d74bf5bb518a1465247796dcdecf189faa2c73a83ed0612540bea1abe2
1268ae39019d0ba1470b7e79f9be8200b9dc827f9d7da13216bad8388a593b5c
ac429fab8a1c40f79d13533608165063f1ae39cd63da02f9b7b71059175a51b2
970a129a849d59a74359e83f74c26a94a98964bc0d96a2b01dc59f0fb4742bd7
59653810633ff190d0e1fa895d70c4e728db5c688b11fe7df42eaa78951193d2
b92a37a58db2e2497d534b408652099b845d35898784a5281966cd56c76df858
021c0d8eb7b495789d2527220a7563f758f9eab1e879cbbffaee25e8b8a36ace
b775ad8508a40778eeb8ddfc60b2c5955caa6410d2ba8f2c5e6c3deeb660a3c3
9308fad2fa433d6970c197752d78b4e3633038fda2bd7956317fe2e8f71b451c
582d26b687cc74f118a841fd4cf33defe6a55e6128a0102b2a958e76a3b8aaaa
0ebf3fa0e267454e75c4828344a101381ea204581a6469643a6578616d706c65
3a626f62236b65792d703235362d3120a401022001215820b315f1e7dc59dad2
f031c848af26003d93b1492ebf21f228ff1695b95c0736572258208c77e5342d
5af26d8a9f9508cdf59ca245d389fc0d80c8be5d856e8fca2ac9715828967542
5e5a09472218ccc5235fce8ecbafa7909d863ddf72cad06e21392669472fcf84
3092f2ab978344a101381ea204581a6469643a6578616d706c653a626f62236b
65792d703235362d3220a4010220012158209ea95de76ecdbca33529076c0fba
1b58042d799f017f6849e0faf877c9ab5531225820ec3abbb2354e9a3434f441
5df19f0e8b9fa03b2ef1f1286fd75e7ed1935e27645828d4c884ec4d7749233b
021a4f89654fe8daf96989e154c59d71c5bd8cbdd3339b35c7c5a69f348a6c
```

#### C.4. DIDComm Authcrypt Messages

This section provides examples of authcrypt messages, built with the [ESSR](#sender-authenticated-encryption) construction as described in [Authcrypt Construction](#authcrypt-construction). The plaintexts are shown in [C.1](#c1-didcomm-plaintext-messages).

This example is signed with EdDSA (key `did:example:alice#key-1`), and encrypted with ECDH-ES + A256KW to Bob's three X25519 keys and A256GCM (851 bytes).

```text
96([
  << {
    1: 3,
    5: h'02171af2e98676ae07257ac5',
    16: "application/didcomm-authcrypt+cbor",
    "cekc": h'8859c6c1230c04433812944893d659a6b942ee695b202b81da856c38ab36243e',
    "rcpt": h'35cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0b7660ef804fcf9dcf0'
  } >>,
  {
    11: [
      << {
        1: -8,
        4: 'did:example:alice#key-1'
      } >>,
      {},
      h'3dbed6d2caa7ca2a43baea9f273071b2a2a3398d7f0a723685c917bcca49e5b0a96854adbe610100a37ac1c235d6f724bc4a7424787ff7e2ebaf42b496d50406'
    ]
  },
  h'67585da1cd18a8d99148fdfe1e3e29b08c540853d672614d07d7347ad2e4b1287378b84db0327653f7ac769392c97c630898f0a7ef1dd793ded44d23b75b2b4eb3271a8149901e28200545bd1edd222e820e4c03a71a636d2258ea5628771220f6e55883d7ac429bb794c934fda0b5c36a3df18a6f6985098fac3009746023868739bc593e2feb32326fd5e28a1e58f88003ddb65207beb1476f46ebf62fc9d1de2fb9dc91c03e34135631e4dc8a50ef2d9c7da8ef6d9a3f6ba8a80c9c5286c68a0cd4e84e57fa5024175dd161cb230f4931b6185e1516027aba2fe01cd9a4a0199120aaf14d621e6fbce361bd4618d2c6ae68ee9b6fb4e6',
  [
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-x25519-1',
        -1: {
          1: 1,
          -1: 4,
          -2: h'4a7f062761216468be8c9ba680509c5dc748bdfc3f86865a3667323e75a9ea5c'
        }
      },
      h'fe52ed4a87d2ba15be3a46a6f2801f6b21f7cd618d2c936068d57c5c5b7dd8abada39fee3d4c47d8'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-x25519-2',
        -1: {
          1: 1,
          -1: 4,
          -2: h'7c1681f4836e69f4477370c33dfe41d0d56f19242870ae69e453f5d8ffb49271'
        }
      },
      h'9d2d3f169f5b2da00d03f6319cbea881df773bf01546f738a5b5e036c35c685a149da794e020a381'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-x25519-3',
        -1: {
          1: 1,
          -1: 4,
          -2: h'91582311e5f86f7ec2c76b200a398f6af0d3b11bb489b5337ba7c7ecfab4132a'
        }
      },
      h'6383321d50338f012b5f5b9272e413430221fbb4d4552a9c524ae6282a91f4e30237724e2fe45d92'
    ]
  ]
])
```

Encoded:

```text
d860845884a50103054c02171af2e98676ae07257ac51078226170706c696361
74696f6e2f646964636f6d6d2d6175746863727970742b63626f726463656b63
58208859c6c1230c04433812944893d659a6b942ee695b202b81da856c38ab36
243e6472637074582035cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0
b7660ef804fcf9dcf0a10b83581ca2012704576469643a6578616d706c653a61
6c696365236b65792d31a058403dbed6d2caa7ca2a43baea9f273071b2a2a339
8d7f0a723685c917bcca49e5b0a96854adbe610100a37ac1c235d6f724bc4a74
24787ff7e2ebaf42b496d5040658f867585da1cd18a8d99148fdfe1e3e29b08c
540853d672614d07d7347ad2e4b1287378b84db0327653f7ac769392c97c6308
98f0a7ef1dd793ded44d23b75b2b4eb3271a8149901e28200545bd1edd222e82
0e4c03a71a636d2258ea5628771220f6e55883d7ac429bb794c934fda0b5c36a
3df18a6f6985098fac3009746023868739bc593e2feb32326fd5e28a1e58f880
03ddb65207beb1476f46ebf62fc9d1de2fb9dc91c03e34135631e4dc8a50ef2d
9c7da8ef6d9a3f6ba8a80c9c5286c68a0cd4e84e57fa5024175dd161cb230f49
31b6185e1516027aba2fe01cd9a4a0199120aaf14d621e6fbce361bd4618d2c6
ae68ee9b6fb4e6838344a101381ea204581c6469643a6578616d706c653a626f
62236b65792d7832353531392d3120a3010120042158204a7f062761216468be
8c9ba680509c5dc748bdfc3f86865a3667323e75a9ea5c5828fe52ed4a87d2ba
15be3a46a6f2801f6b21f7cd618d2c936068d57c5c5b7dd8abada39fee3d4c47
d88344a101381ea204581c6469643a6578616d706c653a626f62236b65792d78
32353531392d3220a3010120042158207c1681f4836e69f4477370c33dfe41d0
d56f19242870ae69e453f5d8ffb4927158289d2d3f169f5b2da00d03f6319cbe
a881df773bf01546f738a5b5e036c35c685a149da794e020a3818344a101381e
a204581c6469643a6578616d706c653a626f62236b65792d7832353531392d33
20a30101200421582091582311e5f86f7ec2c76b200a398f6af0d3b11bb489b5
337ba7c7ecfab4132a58286383321d50338f012b5f5b9272e413430221fbb4d4
552a9c524ae6282a91f4e30237724e2fe45d92
```

This example is signed with ES256 (key `did:example:alice#key-2`), and encrypted with ECDH-ES + A256KW to Bob's two P-384 keys and A256GCM. The signing key and the recipient keys use different curves (860 bytes).

```text
96([
  << {
    1: 3,
    5: h'597efe34ece8dd2dcb1acebb',
    16: "application/didcomm-authcrypt+cbor",
    "cekc": h'53d9d3cdd4ede9f8f43e490d3d17e5c160a900791f8356c0a15f707cd79f55bd',
    "rcpt": h'2c903d12892ce6d6a65055416a533006127a0e40dc27c1cae12957656a83aa7a'
  } >>,
  {
    11: [
      << {
        1: -7,
        4: 'did:example:alice#key-2'
      } >>,
      {},
      h'9d743b2aac6f99a5c688bffea07a5d8c0f82f267ee6252b0fd1859bfa10bee6a5074ea652217142be95485f9663cbc1cfe8fbc4ceb19392b12ab6702f7f9c647'
    ]
  },
  h'1d6b1ce4d845c5f5daae6a6c35648fb3f76aec59d43c9dc92f178cd8a84bf1ce93284263178b4f2e09c19543c54767555ab08d49f8669e745b9c7694687b5b108b4af772257baa8b778e731f0f412e4b255b57e817f0eedc3b7efa5de6b2eaa1182c7faccd7c31a7ba4c546792d79a204aee9dbc1e92e431f92ecea27696d618825174453f98c2865b16be1355568f1cef09582bd8446eb878855237de8f10039530622b8336d6726c4a8911b27635bb80a1844557880615507e49b3e98562dddade8f7bb00dc530d4d6438d3eb7f99afcf9e63596a0d0e17b6c93becd8f308b12ee86c156d19e00b1a55e7ae5d31d095c64f3c1d5a757c7',
  [
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p384-1',
        -1: {
          1: 2,
          -1: 2,
          -2: h'c1569b1e45a33653821a1ebb77b755d8f494a01e8c3c42c8595914532cfa9f8fc182979b6054a2b599afefc09c42f8a7',
          -3: h'32548e25c9d05bfd2c5f4b0f7501cbced0f19959c357cd481c42b20054616d98eeca7b797368b935c821b189e7400c5c'
        }
      },
      h'8da6eccf1d46d430c9994a57873e5196d66166e2f7dabc3bda62752eb69bd64b3614a004586afca0'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p384-2',
        -1: {
          1: 2,
          -1: 2,
          -2: h'882010a7e9fd1a3336d746bffd9729d6d98ea9953ddff662a5d6aaa817458d853276766426ec364595e945ec08b1d8d8',
          -3: h'287f5095576523c0656b4ef49ebba00490b21a3702dbb6b26c8b58bc006f0682b01374277f1923cdf7ba0eeccd9427ad'
        }
      },
      h'7347817af915a31be4086420f32b2329780958937ae5da6b8588bb3c9eb6efdeafb297411f3dc650'
    ]
  ]
])
```

Encoded:

```text
d860845884a50103054c597efe34ece8dd2dcb1acebb1078226170706c696361
74696f6e2f646964636f6d6d2d6175746863727970742b63626f726463656b63
582053d9d3cdd4ede9f8f43e490d3d17e5c160a900791f8356c0a15f707cd79f
55bd647263707458202c903d12892ce6d6a65055416a533006127a0e40dc27c1
cae12957656a83aa7aa10b83581ca2012604576469643a6578616d706c653a61
6c696365236b65792d32a058409d743b2aac6f99a5c688bffea07a5d8c0f82f2
67ee6252b0fd1859bfa10bee6a5074ea652217142be95485f9663cbc1cfe8fbc
4ceb19392b12ab6702f7f9c64758f81d6b1ce4d845c5f5daae6a6c35648fb3f7
6aec59d43c9dc92f178cd8a84bf1ce93284263178b4f2e09c19543c54767555a
b08d49f8669e745b9c7694687b5b108b4af772257baa8b778e731f0f412e4b25
5b57e817f0eedc3b7efa5de6b2eaa1182c7faccd7c31a7ba4c546792d79a204a
ee9dbc1e92e431f92ecea27696d618825174453f98c2865b16be1355568f1cef
09582bd8446eb878855237de8f10039530622b8336d6726c4a8911b27635bb80
a1844557880615507e49b3e98562dddade8f7bb00dc530d4d6438d3eb7f99afc
f9e63596a0d0e17b6c93becd8f308b12ee86c156d19e00b1a55e7ae5d31d095c
64f3c1d5a757c7828344a101381ea204581a6469643a6578616d706c653a626f
62236b65792d703338342d3120a401022002215830c1569b1e45a33653821a1e
bb77b755d8f494a01e8c3c42c8595914532cfa9f8fc182979b6054a2b599afef
c09c42f8a722583032548e25c9d05bfd2c5f4b0f7501cbced0f19959c357cd48
1c42b20054616d98eeca7b797368b935c821b189e7400c5c58288da6eccf1d46
d430c9994a57873e5196d66166e2f7dabc3bda62752eb69bd64b3614a004586a
fca08344a101381ea204581a6469643a6578616d706c653a626f62236b65792d
703338342d3220a401022002215830882010a7e9fd1a3336d746bffd9729d6d9
8ea9953ddff662a5d6aaa817458d853276766426ec364595e945ec08b1d8d822
5830287f5095576523c0656b4ef49ebba00490b21a3702dbb6b26c8b58bc006f
0682b01374277f1923cdf7ba0eeccd9427ad58287347817af915a31be4086420
f32b2329780958937ae5da6b8588bb3c9eb6efdeafb297411f3dc650
```

In this example, the first authcrypt example above is encrypted a second time (anoncrypt(authcrypt(plaintext))) with ECDH-ES + A256KW to Bob's two P-521 keys and A256GCM. The outer anoncrypt hides the sender's identity and signature from everyone except the recipient. The `content type` (label `3`) identifies the authcrypt message inside (1451 bytes).

```text
96([
  << {
    1: 3,
    3: "application/didcomm-authcrypt+cbor",
    5: h'f249d8576e3d899fa777ccc8',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'18e7a8efaca6e8d0a0f5658c1187d6d1e5434f9ebaf33121976b80216f84f871'
  } >>,
  {},
  h'21f49614f6f044b91aadfbe8a7ef8a9697339cae8bcdaaaac253bc382712c3d08d0f3c36204e8f3cc54894082012569b9c845daed1ea04ec65c03e05b9246f5b09cb12142fe007a407179fff70bf2fbf8419370c3cf6ee649be2e8fe70e6f055a690d068829811da31354d5c75304c5df1f6bcad9d05912495dd5e3b90e7604b450e986624e21613e3adc0c1398c9d5a5c3c1f2d6ab99b0c47e35bf88602c3984042a261298521313d7c2928288cd0535f64c49bbe6a594bec7e7b5b5f7074b71f61ae0b9698d108140a6b05cd20d3a695ff51f31eddbcee3f0efb2de7defafbc1789da4386b14947b829e9d7c8f50839c9aec82e44f84b20d30adc7f95f8c6f98ad9d087697aaedd23f75f6fcb423ed93bab931fc3e446170824827f4272f162340d73f2201483b722866d24d4b1552f6c239d78cc82999e367fbb02774dfafbd546a110fd44b609af1409d8f5f51dff88377e23adafe63a63df8cfb58e776eeaa6c661a7eac3054b4b88caf8d30283da63420361d82c5d81d085b74189e95fc293345038eda7f776dcf8e25d68e69f19ca29d13a7228d922c9d214582520d22e8abb7146f8740767a3157a4357bbc614e91fc3b7f9491abc356aee8effabcf8abdbd438c895eb006ce1b80f2dea9493fedc0ff5657fe4ed3701652f875269e2a650c207efcc8d9e522eaee75e6a9b4209275a94112a492f34ec8439fa24a1c75ca6a9fa60254f371ef519ae203364631373e60b7a58f7819e50a60f749d04bdad890a4886aba3600f2d0d9b141a826762615eba1792a1175297a4aa9347763d146e3c093d1b660678877bfc7e21c46985a45b6bfe255a6b8913ce206a4ea1a0cb4dc46e55c79126023c4007a0dfa278c6a5b5d55294b16c91a69d8d7637da9794cbfde3b939121c5610116b661642bf69624ef5770320a830099307f12cfd5dfb1f23c74bcb955ecd5db4b7249ef520a043717458741f852c13e599767c9daeeda035ac4fe43970b4f1f78ce7c744e9f3495865f90962246ef698236922af672f789bd3c0c8ec6eda8312eb7d3fe3d637861510b3766b6468e9fa5b75aef9ab744f58ddfd27267aa5a6388e72cda4f03892de897154e41dc7c13fe68e1a90fe6c23ac1bc83ac22872c44e39faee1af0bbacea1bf612167e6ba576169ece1d3fc30581f68d8633fe192917d6c5dfc1d3dd17f394849016a94a62c1b3eca4e8a3235b6',
  [
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p521-1',
        -1: {
          1: 2,
          -1: 3,
          -2: h'00b7e05fdeb26497b5d9cbd4326d4799fd95698b4a3243f25f5f9311943992207b340fb5fc4f216565a5a828eab2e087e555c94d0a08bb21d3a9b8238c908843246e',
          -3: h'0179f954a3bafb4393fa57382f8b59955daf6d01fed2e05e5fbdb433beb4073d4ee9c8d2cedbca777e91a2c7fa7a1b87229d72fe6fa3e10accc422b2ae0634587dc8'
        }
      },
      h'e8127dd90d6444fc50d9a0b1030e1d63ee1d02bd94634b0eaba8841c73bb7d46ede26e5bad1650c5'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p521-2',
        -1: {
          1: 2,
          -1: 3,
          -2: h'003e11d3b030129d966c4f87f97d6404818a4109a49efcd8787f56dc7dd3fd5fc6ba9f4fd8fbb4d3b8ad776c9a8e6759b6c593307696bfd86aa5b1544ad0ccb54a7c',
          -3: h'00c7482d2332b274c1c1d3e1b834c2952dedc262e297011c2df8e603d24c6604cb63f2186707480ec9fbe177b392a451895236ae1caa2588e1adff994523fe51a3dd'
        }
      },
      h'0ac5da1cec6fa75952c31862814a3b33a007e86f6e77df13242d08abe77899e721046fff1265e3f3'
    ]
  ]
])
```

Encoded:

```text
d860845882a501030378226170706c69636174696f6e2f646964636f6d6d2d61
75746863727970742b63626f72054cf249d8576e3d899fa777ccc81078226170
706c69636174696f6e2f646964636f6d6d2d656e637279707465642b63626f72
6472637074582018e7a8efaca6e8d0a0f5658c1187d6d1e5434f9ebaf3312197
6b80216f84f871a059036321f49614f6f044b91aadfbe8a7ef8a9697339cae8b
cdaaaac253bc382712c3d08d0f3c36204e8f3cc54894082012569b9c845daed1
ea04ec65c03e05b9246f5b09cb12142fe007a407179fff70bf2fbf8419370c3c
f6ee649be2e8fe70e6f055a690d068829811da31354d5c75304c5df1f6bcad9d
05912495dd5e3b90e7604b450e986624e21613e3adc0c1398c9d5a5c3c1f2d6a
b99b0c47e35bf88602c3984042a261298521313d7c2928288cd0535f64c49bbe
6a594bec7e7b5b5f7074b71f61ae0b9698d108140a6b05cd20d3a695ff51f31e
ddbcee3f0efb2de7defafbc1789da4386b14947b829e9d7c8f50839c9aec82e4
4f84b20d30adc7f95f8c6f98ad9d087697aaedd23f75f6fcb423ed93bab931fc
3e446170824827f4272f162340d73f2201483b722866d24d4b1552f6c239d78c
c82999e367fbb02774dfafbd546a110fd44b609af1409d8f5f51dff88377e23a
dafe63a63df8cfb58e776eeaa6c661a7eac3054b4b88caf8d30283da63420361
d82c5d81d085b74189e95fc293345038eda7f776dcf8e25d68e69f19ca29d13a
7228d922c9d214582520d22e8abb7146f8740767a3157a4357bbc614e91fc3b7
f9491abc356aee8effabcf8abdbd438c895eb006ce1b80f2dea9493fedc0ff56
57fe4ed3701652f875269e2a650c207efcc8d9e522eaee75e6a9b4209275a941
12a492f34ec8439fa24a1c75ca6a9fa60254f371ef519ae203364631373e60b7
a58f7819e50a60f749d04bdad890a4886aba3600f2d0d9b141a826762615eba1
792a1175297a4aa9347763d146e3c093d1b660678877bfc7e21c46985a45b6bf
e255a6b8913ce206a4ea1a0cb4dc46e55c79126023c4007a0dfa278c6a5b5d55
294b16c91a69d8d7637da9794cbfde3b939121c5610116b661642bf69624ef57
70320a830099307f12cfd5dfb1f23c74bcb955ecd5db4b7249ef520a04371745
8741f852c13e599767c9daeeda035ac4fe43970b4f1f78ce7c744e9f3495865f
90962246ef698236922af672f789bd3c0c8ec6eda8312eb7d3fe3d637861510b
3766b6468e9fa5b75aef9ab744f58ddfd27267aa5a6388e72cda4f03892de897
154e41dc7c13fe68e1a90fe6c23ac1bc83ac22872c44e39faee1af0bbacea1bf
612167e6ba576169ece1d3fc30581f68d8633fe192917d6c5dfc1d3dd17f3948
49016a94a62c1b3eca4e8a3235b6828344a101381ea204581a6469643a657861
6d706c653a626f62236b65792d703532312d3120a40102200321584200b7e05f
deb26497b5d9cbd4326d4799fd95698b4a3243f25f5f9311943992207b340fb5
fc4f216565a5a828eab2e087e555c94d0a08bb21d3a9b8238c908843246e2258
420179f954a3bafb4393fa57382f8b59955daf6d01fed2e05e5fbdb433beb407
3d4ee9c8d2cedbca777e91a2c7fa7a1b87229d72fe6fa3e10accc422b2ae0634
587dc85828e8127dd90d6444fc50d9a0b1030e1d63ee1d02bd94634b0eaba884
1c73bb7d46ede26e5bad1650c58344a101381ea204581a6469643a6578616d70
6c653a626f62236b65792d703532312d3220a401022003215842003e11d3b030
129d966c4f87f97d6404818a4109a49efcd8787f56dc7dd3fd5fc6ba9f4fd8fb
b4d3b8ad776c9a8e6759b6c593307696bfd86aa5b1544ad0ccb54a7c22584200
c7482d2332b274c1c1d3e1b834c2952dedc262e297011c2df8e603d24c6604cb
63f2186707480ec9fbe177b392a451895236ae1caa2588e1adff994523fe51a3
dd58280ac5da1cec6fa75952c31862814a3b33a007e86f6e77df13242d08abe7
7899e721046fff1265e3f3
```
