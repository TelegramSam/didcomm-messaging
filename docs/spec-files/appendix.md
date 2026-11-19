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
    "kid":"did:example:alice#key-4",
    "kty":"EC",
    "d":"dPhTHPOWquvBnhO6_Bgeuv7g_TDPuaxwz78YSRfJijENHpM4xJFrkYScbV_vg7An",
    "crv":"P-384",
    "x":"GvO09t2HrnPVsy8E23jp7B-Oz4cIzeYIzD1oxn6WiTmL3UamvQs4p03jx4XfaoRR",
    "y":"Y_nManD959reDNrflOKjhsHh_Ok-VNois2GdoAMNYrM1mxXN59dP9bNienvmU8oa"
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
    "kid":"did:example:bob#key-x25519-1",
    "kty":"OKP",
    "d":"b9NnuOCB0hm7YGNvaE9DMhwH_wjZA1-gWD6dA0JWdL0",
    "crv":"X25519",
    "x":"GDTrI66K0pFfO54tlCSvfjjNapIs44dzpneBgyx0S3E"
  },
  {
    "kid":"did:example:bob#key-x25519-2",
    "kty":"OKP",
    "d":"p-vteoF1gopny1HXywt76xz_uC83UUmrgszsI-ThBKk",
    "crv":"X25519",
    "x":"UT9S3F5ep16KSNBBShU2wh3qSfqYjlasZimn0mB8_VM"
  },
  {
    "kid":"did:example:bob#key-x25519-3",
    "kty":"OKP",
    "d":"f9WJeuQXEItkGM8shN4dqFr5fLQLBasHnWZ-8dPaSo0",
    "crv":"X25519",
    "x":"82k2BTUiywKv49fKLZa-WwDi8RBf0tB0M8bvSAUQ3yY"
  },
  {
    "kid":"did:example:bob#key-p256-1",
    "kty":"EC",
    "d":"PgwHnlXxt8pwR6OCTUwwWx-P51BiLkFZyqHzquKddXQ",
    "crv":"P-256",
    "x":"FQVaTOksf-XsCUrt4J1L2UGvtWaDwpboVlqbKBY2AIo",
    "y":"6XFB9PYo7dyC5ViJSO9uXNYkxTJWn0d_mqJ__ZYhcNY"
  },
  {
    "kid":"did:example:bob#key-p256-2",
    "kty":"EC",
    "d":"agKz7HS8mIwqO40Q2dwm_Zi70IdYFtonN5sZecQoxYU",
    "crv":"P-256",
    "x":"n0yBsGrwGZup9ywKhzD4KoORGicilzIUyfcXb1CSwe0",
    "y":"ov0buZJ8GHzV128jmCw1CaFbajZoFFmiJDbMrceCXIw"
  },
  {
    "kid":"did:example:bob#key-p384-1",
    "kty":"EC",
    "d":"ajqcWbYA0UDBKfAhkSkeiVjMMt8l-5rcknvEv9t_Os6M8s-HisdywvNCX4CGd_xY",
    "crv":"P-384",
    "x":"MvnE_OwKoTcJVfHyTX-DLSRhhNwlu5LNoQ5UWD9Jmgtdxp_kpjsMuTTBnxg5RF_Y",
    "y":"X_3HJBcKFQEG35PZbEOBn8u9_z8V1F9V1Kv-Vh0aSzmH-y9aOuDJUE3D4Hvmi5l7"
  },
  {
    "kid":"did:example:bob#key-p384-2",
    "kty":"EC",
    "d":"OiwhRotK188BtbQy0XBO8PljSKYI6CCD-nE_ZUzK7o81tk3imDOuQ-jrSWaIkI-T",
    "crv":"P-384",
    "x":"2x3HOTvR8e-Tu6U4UqMd1wUWsNXMD0RgIunZTMcZsS-zWOwDgsrhYVHmv3k_DjV3",
    "y":"W9LLaBjlWYcXUxOf6ECSfcXKaC3-K9z4hCoP0PS87Q_4ExMgIwxVCXUEB6nf0GDd"
  },
  {
    "kid":"did:example:bob#key-p521-1",
    "kty":"EC",
    "d":"AV5ocjvy7PkPgNrSuvCxtG70NMj6iTabvvjSLbsdd8OdI9HlXYlFR7RdBbgLUTruvaIRhjEAE9gNTH6rWUIdfuj6",
    "crv":"P-521",
    "x":"Af9O5THFENlqQbh2Ehipt1Yf4gAd9RCa3QzPktfcgUIFADMc4kAaYVViTaDOuvVS2vMS1KZe0D5kXedSXPQ3QbHi",
    "y":"ATZVigRQ7UdGsQ9j-omyff6JIeeUv3CBWYsZ0l6x3C_SYqhqVV7dEG-TafCCNiIxs8qeUiXQ8cHWVclqkH4Lo1qH"
  },
  {
    "kid":"did:example:bob#key-p521-2",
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
      },
      {
         "id":"did:example:alice#key-4",
         "type":"JsonWebKey2020",
         "controller":"did:example:alice",
         "publicKeyJwk":{
            "kty":"EC",
            "crv":"P-384",
            "x":"GvO09t2HrnPVsy8E23jp7B-Oz4cIzeYIzD1oxn6WiTmL3UamvQs4p03jx4XfaoRR",
            "y":"Y_nManD959reDNrflOKjhsHh_Ok-VNois2GdoAMNYrM1mxXN59dP9bNienvmU8oa"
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

Each example is shown in [CBOR diagnostic notation](https://www.rfc-editor.org/rfc/rfc8949#section-8), followed by its exact encoding in hexadecimal. In diagnostic notation, `<< ... >>` denotes a byte string containing the encoding of the enclosed CBOR data item, and `'...'` denotes a byte string containing the enclosed ASCII text. Every encoding, including those inside byte strings, conforms to [Encoding](#encoding). Signatures using ECDSA (ES256, ES384, ES256K) and all encryptions use random values, so implementations will not reproduce these encodings exactly, but MUST be able to verify and decrypt them.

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
   "expires_time":4102444800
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
735f74696d651af4865700
```

Authcrypt requires the plaintext to carry the sender's signing key identifier in the `skid` header. The following plaintext is encrypted in the first and third authcrypt examples in [C.4](#c4-didcomm-authcrypt-messages).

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
   "expires_time":4102444800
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
696d651af4865700
```

The second authcrypt example in [C.4](#c4-didcomm-authcrypt-messages) encrypts the following plaintext, whose `skid` is `did:example:alice#key-2`.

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
   "skid":"did:example:alice#key-2",
   "type":"https://example.com/protocols/lets_do_lunch/1.0/proposal",
   "created_time":1516269022,
   "expires_time":4102444800
}
```

Encoded (232 bytes):

```text
a86269646a3132333435363738393062746f816f6469643a6578616d706c653a
626f6264626f6479a178186d6573736167657370656369666963617474726962
7574656d616e64206974732076616c75656466726f6d716469643a6578616d70
6c653a616c69636564736b6964776469643a6578616d706c653a616c69636523
6b65792d326474797065783868747470733a2f2f6578616d706c652e636f6d2f
70726f746f636f6c732f6c6574735f646f5f6c756e63682f312e302f70726f70
6f73616c6c637265617465645f74696d651a5a606dde6c657870697265735f74
696d651af4865700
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
    "expires_time": 4102444800
  } >>,
  h'6413b962edad8017f95c94a26e4dca7a7b83e3faeeb669861682cb8989c6905d78c39f8e77d99fb5ca353010ce1585673c68c49bfe0763d333199214b0fed606'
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
7870697265735f74696d651af486570058406413b962edad8017f95c94a26e4d
ca7a7b83e3faeeb669861682cb8989c6905d78c39f8e77d99fb5ca353010ce15
85673c68c49bfe0763d333199214b0fed606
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
    "expires_time": 4102444800
  } >>,
  h'b56a920bce84d4e4e8d25a7ef5908b33ec39671d1edb77de830d63c0fe94e876740d7e3801e2e81c9363bbcba77d60bbc8a8bda30c626ae2946a7c75b28fb38b'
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
7870697265735f74696d651af48657005840b56a920bce84d4e4e8d25a7ef590
8b33ec39671d1edb77de830d63c0fe94e876740d7e3801e2e81c9363bbcba77d
60bbc8a8bda30c626ae2946a7c75b28fb38b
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
    "expires_time": 4102444800
  } >>,
  h'15f4a0e45d3146697e9fa5253b204fa88ea7ef29c8de0469acfe6ac06badd1c7107823cacea42a29d99121469e30c359785addd4c83e7af767a1c25c3d113122'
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
657870697265735f74696d651af4865700584015f4a0e45d3146697e9fa5253b
204fa88ea7ef29c8de0469acfe6ac06badd1c7107823cacea42a29d99121469e
30c359785addd4c83e7af767a1c25c3d113122
```

This example uses ES384 (key `did:example:alice#key-4`) (371 bytes).

```text
18([
  << {
    1: -35,
    4: 'did:example:alice#key-4',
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
    "expires_time": 4102444800
  } >>,
  h'05c04eb395aefa751a214f8b217bc83f0a077da03605a6a6faff538c29c9853d0f3aa9ab2d18ea57b2b6e392f67925bc969322335f3de45c28f5ef9a300d0b708ddf9d091aac8c24525d11f6ec037ad8190eb01dbe760b952a58ac3475fe8ff5'
])
```

Encoded:

```text
d284583fa301382204576469643a6578616d706c653a616c696365236b65792d
3410781f6170706c69636174696f6e2f646964636f6d6d2d7369676e65642b63
626f72a058cba76269646a3132333435363738393062746f816f6469643a6578
616d706c653a626f6264626f6479a178186d6573736167657370656369666963
6174747269627574656d616e64206974732076616c75656466726f6d71646964
3a6578616d706c653a616c6963656474797065783868747470733a2f2f657861
6d706c652e636f6d2f70726f746f636f6c732f6c6574735f646f5f6c756e6368
2f312e302f70726f706f73616c6c637265617465645f74696d651a5a606dde6c
657870697265735f74696d651af4865700586005c04eb395aefa751a214f8b21
7bc83f0a077da03605a6a6faff538c29c9853d0f3aa9ab2d18ea57b2b6e392f6
7925bc969322335f3de45c28f5ef9a300d0b708ddf9d091aac8c24525d11f6ec
037ad8190eb01dbe760b952a58ac3475fe8ff5
```

#### C.3. DIDComm Encrypted Messages

This section provides examples of anoncrypt messages. Examples encrypt the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

This example uses ECDH-ES + A256KW to Bob's three X25519 keys, and A256GCM for content encryption (684 bytes).

```text
96([
  << {
    1: 3,
    5: h'dfdb847e1e8d121b94bd3b87',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'35cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0b7660ef804fcf9dcf0'
  } >>,
  {},
  h'13b2340e8d1d1f484860abd5ff4688b272f99e81115e53bf00409b0d1fcc8ccf3625ee4a57ec5d7e27b7a7cfef204b2d2bbb7d7e1efb33aa0b135873801702aebf2872672345fc1b16cfc44d2dea18daa5e2db62fce7b35396a3fbd975de13c50ee6cbd38759b029b84b548a903b7afd8bd81deae5260d50d341f1e52c769169d8ad30b6ddb8bc6ade19fc1fdfb234b6b45bf0c70545bae2c33dad401933b0fe55c13c0414c98cbd2e0a7260afcea8ebcebc5b0873b1f562e4c5d0aa6b6878d1362ab4adcf74668e683ae58f54399aff0f4e12272ecf4d2e213e8a',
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
          -2: h'7a0d6bc8317120ef06dffa3d1b860a90b602d5132be01bb2745242fe54cea45c'
        }
      },
      h'ddf7fbbc471cef4cf8681684a080a48f5a71f46d75d1ee9a4e192f1acfc69eed2c77afc3a99d4354'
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
          -2: h'436bfdefa2ddc6b34537da583a43096dbb22c4dde20f4fcac9d3ec7948c80772'
        }
      },
      h'7a7eb2fc8d9f583506806e0c61c35222bcd9852119f0355db5b8f7614efc04aaa6c538c9f1fa6976'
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
          -2: h'a9544ae18303d6a156a0d184be6ef7aafdef9519baf1531f47cc597f0d1c3171'
        }
      },
      h'd2f60dbe85faef644f9511f9f33c1250ec49586028857b38914205c1d3990b30fe167b25d2864afe'
    ]
  ]
])
```

Encoded:

```text
d86084585da40103054cdfdb847e1e8d121b94bd3b871078226170706c696361
74696f6e2f646964636f6d6d2d656e637279707465642b63626f726472637074
582035cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0b7660ef804fcf9
dcf0a058db13b2340e8d1d1f484860abd5ff4688b272f99e81115e53bf00409b
0d1fcc8ccf3625ee4a57ec5d7e27b7a7cfef204b2d2bbb7d7e1efb33aa0b1358
73801702aebf2872672345fc1b16cfc44d2dea18daa5e2db62fce7b35396a3fb
d975de13c50ee6cbd38759b029b84b548a903b7afd8bd81deae5260d50d341f1
e52c769169d8ad30b6ddb8bc6ade19fc1fdfb234b6b45bf0c70545bae2c33dad
401933b0fe55c13c0414c98cbd2e0a7260afcea8ebcebc5b0873b1f562e4c5d0
aa6b6878d1362ab4adcf74668e683ae58f54399aff0f4e12272ecf4d2e213e8a
838344a101381ea204581c6469643a6578616d706c653a626f62236b65792d78
32353531392d3120a3010120042158207a0d6bc8317120ef06dffa3d1b860a90
b602d5132be01bb2745242fe54cea45c5828ddf7fbbc471cef4cf8681684a080
a48f5a71f46d75d1ee9a4e192f1acfc69eed2c77afc3a99d43548344a101381e
a204581c6469643a6578616d706c653a626f62236b65792d7832353531392d32
20a301012004215820436bfdefa2ddc6b34537da583a43096dbb22c4dde20f4f
cac9d3ec7948c8077258287a7eb2fc8d9f583506806e0c61c35222bcd9852119
f0355db5b8f7614efc04aaa6c538c9f1fa69768344a101381ea204581c646964
3a6578616d706c653a626f62236b65792d7832353531392d3320a30101200421
5820a9544ae18303d6a156a0d184be6ef7aafdef9519baf1531f47cc597f0d1c
31715828d2f60dbe85faef644f9511f9f33c1250ec49586028857b38914205c1
d3990b30fe167b25d2864afe
```

This example uses ECDH-ES + A256KW to Bob's two P-384 keys, and A256GCM for content encryption (693 bytes).

```text
96([
  << {
    1: 3,
    5: h'ad3f60046d6fd081738168fa',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'2c903d12892ce6d6a65055416a533006127a0e40dc27c1cae12957656a83aa7a'
  } >>,
  {},
  h'2bc6c2f1bcc1f725457bce99f57cb46135800d6cdafec91e5c5df86c38366ba91cfbeb908ae7ab149a0123b1609b9bcad39f126755afd70aa5190896d12644444e0fbc4aa0fb040e5d2462ca976c010ed1a843c6200ce29cacde73bfbbab2eec166f5dee532a0cfe310b2ad2d880c4dc52c3ab47e982660a3805bd9335a6580a863fdd061275bce03dc8bb58aefb961b099048dac992b55dce8cd36e51d301152fa79144152c80aabce7769089854a1e2cd5c66bc7933a3164d48541bb7b3e20fb1888b8ed7ab2e1ad7c7a697e3a972bbc805aa85874848e300e20',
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
          -2: h'46745c369702a260517074c6e2b1bf0f27f46dbc593f6acddd9b08c2e66a870ed2488e74ff9e278292b8591aa6dacede',
          -3: h'2e28e3fa58e597476deff81bf8cd7cb407732e37528cbd0be7852284809d780bd1986f9520e5be14c92aa7b8ca79846d'
        }
      },
      h'7ab938144b3d4c3311a582f7e03464f02a2c62aba08ea4d3338bce6c6c67d5e11fc81ffb73aaac7f'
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
          -2: h'81cc286a090d23c00c8ab400d71881451fb0a49e523c04b6f0f5beef35f753edb6df652affd3b156d683abbb37bcdd92',
          -3: h'699d05e962ac102c4a6ee94e7d70e16490167a437fefd114132e547656a97bd6f06a8823d16a314eb47f88572dbb6ca9'
        }
      },
      h'c89cac9c6dc431a8b7e96bffe2e61c68ac327ba61008129108808035b12aeb76383758723ea30bf5'
    ]
  ]
])
```

Encoded:

```text
d86084585da40103054cad3f60046d6fd081738168fa1078226170706c696361
74696f6e2f646964636f6d6d2d656e637279707465642b63626f726472637074
58202c903d12892ce6d6a65055416a533006127a0e40dc27c1cae12957656a83
aa7aa058db2bc6c2f1bcc1f725457bce99f57cb46135800d6cdafec91e5c5df8
6c38366ba91cfbeb908ae7ab149a0123b1609b9bcad39f126755afd70aa51908
96d12644444e0fbc4aa0fb040e5d2462ca976c010ed1a843c6200ce29cacde73
bfbbab2eec166f5dee532a0cfe310b2ad2d880c4dc52c3ab47e982660a3805bd
9335a6580a863fdd061275bce03dc8bb58aefb961b099048dac992b55dce8cd3
6e51d301152fa79144152c80aabce7769089854a1e2cd5c66bc7933a3164d485
41bb7b3e20fb1888b8ed7ab2e1ad7c7a697e3a972bbc805aa85874848e300e20
828344a101381ea204581a6469643a6578616d706c653a626f62236b65792d70
3338342d3120a40102200221583046745c369702a260517074c6e2b1bf0f27f4
6dbc593f6acddd9b08c2e66a870ed2488e74ff9e278292b8591aa6dacede2258
302e28e3fa58e597476deff81bf8cd7cb407732e37528cbd0be7852284809d78
0bd1986f9520e5be14c92aa7b8ca79846d58287ab938144b3d4c3311a582f7e0
3464f02a2c62aba08ea4d3338bce6c6c67d5e11fc81ffb73aaac7f8344a10138
1ea204581a6469643a6578616d706c653a626f62236b65792d703338342d3220
a40102200221583081cc286a090d23c00c8ab400d71881451fb0a49e523c04b6
f0f5beef35f753edb6df652affd3b156d683abbb37bcdd92225830699d05e962
ac102c4a6ee94e7d70e16490167a437fefd114132e547656a97bd6f06a8823d1
6a314eb47f88572dbb6ca95828c89cac9c6dc431a8b7e96bffe2e61c68ac327b
a61008129108808035b12aeb76383758723ea30bf5
```

This example uses ECDH-ES + A256KW to all nine of Bob's keys, on four different curves (X25519, P-256, P-384, and P-521), in a single COSE_Encrypt, and A256GCM for content encryption. Each recipient entry has an ephemeral key on its own curve (1808 bytes).

```text
96([
  << {
    1: 3,
    5: h'df3ff5857c8b77c448b22f41',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'6bf7c0cf34f4ed3347e553592ca50047862e0197a6fb3710834066264f7e10c0'
  } >>,
  {},
  h'33e94582f5d3bbd23dedb93a14e663ca9e4faeaf8bb972c91b17ff0f4041e587f39e1281b9bdcdd081b9d63bf57c3a1e93306b472ef1753be8338bcd51d65407311edd521141d6bc23a72a020392a7797645b98cba13643c9e8818c4389303669e339c5dd49b062340e822e24d8e8e028a0d6b374a8fa72414d554b8b6ef6e98ad53f102faf325c836431068816a7c9db814f5dbb7e0fae3248b0cf674d7bb85aef69733359981dab3950fc65d62143c10b773e82741eff5dcb7cc46f0c44a29381c1ca01faecc497966438999d9b616dfb3ef95cbcc1464b94b52',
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
          -2: h'814d2f9c1ce66823476e691de172e926066c197f04b2b1220e0289fe4083fe14'
        }
      },
      h'f5690c5b20418d5d445667b674e7aaafbbcc59cf345d267f95ca0a026688911303f228180739922b'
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
          -2: h'3dbcaaebf5b80fe32acc40a8a219ca796d7950f4c367485a1f8f2776e7cc6f54'
        }
      },
      h'4e826d772a2c8e0a48a8cb85320b8f9c03a3673c4bbf8d2077857bffd096b916d356bff69229b4d3'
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
          -2: h'7f79dd05f78efde75c4cfa9642ed5d3ce3d8443135d35953097671aed1869e7f'
        }
      },
      h'970ef03406b8707d915e46f1f61ad6fac9c57d5501a1746edde5af83b386076190930e6f6912d614'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p256-1',
        -1: {
          1: 2,
          -1: 1,
          -2: h'cc17f77552de4e8b0955152706382360f5f9ac8e46412c060582efb2ce8f6b8c',
          -3: h'3eccb81ad4c7368a375e42aab4f178718d857cbacfd72fa8f1a36a02f980bb3a'
        }
      },
      h'67f1846d0795140cb553abc417edb89f76301e9a50c70ccb33215ec4092ade7da50c8d20ee815d05'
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
          -2: h'88f6f99a2df601c86bbf8f52302e2d9d6522a564eef4c4df3ab984e34b85a7d0',
          -3: h'a3eee359a0e3bd503e9615e4b79bd4d0a00e96a9d8ec46785cb57a3d46a23cab'
        }
      },
      h'2660c251ca18619a35cf734f6bf5078a609f4525ec4e838108ba530e947600a578d26b2709a20717'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p384-1',
        -1: {
          1: 2,
          -1: 2,
          -2: h'e60dafe49e354a12afd49313746f2d7fd280b5e5aa50e01fc3683c36d2971d4b6a3fbb723ba9b99e27f8b68ed6921be9',
          -3: h'8c2306053fccd8ab487a7ce324222adf82eebd439537088251512b76531887b024619963507aaa1f136efe0d716d9b76'
        }
      },
      h'142656447bed581f4ac65f45c19f77e4b09421822af1c00c94d825b167b58c71935dfbbf864e2e75'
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
          -2: h'f836722b2ccb10c9ab964bf7f53f0e4fe2bd7fd624d06d32f96200d49e71af0e7090a992b1b2706ed6d5ced130d5e9dd',
          -3: h'e85f16b772c45e5bae39b50c817ed97d9cc743cfcdbcadae2549c91f06d2cb38086dad19db5877bd53eac7410e9aaf01'
        }
      },
      h'0aec639256a0ec054492b97f09d6cf1c73911d1646271fbb09491eaabcd33c5b98fee8b4741864dd'
    ],
    [
      << {
        1: -31
      } >>,
      {
        4: 'did:example:bob#key-p521-1',
        -1: {
          1: 2,
          -1: 3,
          -2: h'01fe7b5f9830f01ea613083dd4ef61ccde7d96184ef7bf821c1eb186613c21067dfea94a232862318d656e79af7c072585c59e8a276bc58ff21a164a1e164ede09e8',
          -3: h'0144a4e15db3c590a631f843a3bece2d3d6c3b5a110da90842c957f53bbaec19164d276a98c269963a68a49bc06ac9607946060718d7722f7c795e38a9796b8be65d'
        }
      },
      h'a30637f9bdfb0fea94962db711d74746d0f55d74f702376fba7a6de92e959bc6588892b43ff20080'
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
          -2: h'001e1016b9f5ac30fc5198e7dfe218790fddfcc9971188cf9a0ee487f0105146fb58c2856839930116249beb41315ff30b7de76af1abfb7ddb7ba0f6261b7fb56f4a',
          -3: h'00d8d5cfa8d98d0ec3ca915eb0bf15abbea88a8e3c381e38a61c0b7ece5e0edaab1c86ba3963a9f7b151b477a7b0704ccb5c9f1b854a0835fd38c16c7757fc6d89f0'
        }
      },
      h'5d2cf367f00df0a6889104829acb03c1d0827aa12a83a2628a79454b32ca0a5f5d0ee3d52a349c2d'
    ]
  ]
])
```

Encoded:

```text
d86084585da40103054cdf3ff5857c8b77c448b22f411078226170706c696361
74696f6e2f646964636f6d6d2d656e637279707465642b63626f726472637074
58206bf7c0cf34f4ed3347e553592ca50047862e0197a6fb3710834066264f7e
10c0a058db33e94582f5d3bbd23dedb93a14e663ca9e4faeaf8bb972c91b17ff
0f4041e587f39e1281b9bdcdd081b9d63bf57c3a1e93306b472ef1753be8338b
cd51d65407311edd521141d6bc23a72a020392a7797645b98cba13643c9e8818
c4389303669e339c5dd49b062340e822e24d8e8e028a0d6b374a8fa72414d554
b8b6ef6e98ad53f102faf325c836431068816a7c9db814f5dbb7e0fae3248b0c
f674d7bb85aef69733359981dab3950fc65d62143c10b773e82741eff5dcb7cc
46f0c44a29381c1ca01faecc497966438999d9b616dfb3ef95cbcc1464b94b52
898344a101381ea204581c6469643a6578616d706c653a626f62236b65792d78
32353531392d3120a301012004215820814d2f9c1ce66823476e691de172e926
066c197f04b2b1220e0289fe4083fe145828f5690c5b20418d5d445667b674e7
aaafbbcc59cf345d267f95ca0a026688911303f228180739922b8344a101381e
a204581c6469643a6578616d706c653a626f62236b65792d7832353531392d32
20a3010120042158203dbcaaebf5b80fe32acc40a8a219ca796d7950f4c36748
5a1f8f2776e7cc6f5458284e826d772a2c8e0a48a8cb85320b8f9c03a3673c4b
bf8d2077857bffd096b916d356bff69229b4d38344a101381ea204581c646964
3a6578616d706c653a626f62236b65792d7832353531392d3320a30101200421
58207f79dd05f78efde75c4cfa9642ed5d3ce3d8443135d35953097671aed186
9e7f5828970ef03406b8707d915e46f1f61ad6fac9c57d5501a1746edde5af83
b386076190930e6f6912d6148344a101381ea204581a6469643a6578616d706c
653a626f62236b65792d703235362d3120a401022001215820cc17f77552de4e
8b0955152706382360f5f9ac8e46412c060582efb2ce8f6b8c2258203eccb81a
d4c7368a375e42aab4f178718d857cbacfd72fa8f1a36a02f980bb3a582867f1
846d0795140cb553abc417edb89f76301e9a50c70ccb33215ec4092ade7da50c
8d20ee815d058344a101381ea204581a6469643a6578616d706c653a626f6223
6b65792d703235362d3220a40102200121582088f6f99a2df601c86bbf8f5230
2e2d9d6522a564eef4c4df3ab984e34b85a7d0225820a3eee359a0e3bd503e96
15e4b79bd4d0a00e96a9d8ec46785cb57a3d46a23cab58282660c251ca18619a
35cf734f6bf5078a609f4525ec4e838108ba530e947600a578d26b2709a20717
8344a101381ea204581a6469643a6578616d706c653a626f62236b65792d7033
38342d3120a401022002215830e60dafe49e354a12afd49313746f2d7fd280b5
e5aa50e01fc3683c36d2971d4b6a3fbb723ba9b99e27f8b68ed6921be9225830
8c2306053fccd8ab487a7ce324222adf82eebd439537088251512b76531887b0
24619963507aaa1f136efe0d716d9b765828142656447bed581f4ac65f45c19f
77e4b09421822af1c00c94d825b167b58c71935dfbbf864e2e758344a101381e
a204581a6469643a6578616d706c653a626f62236b65792d703338342d3220a4
01022002215830f836722b2ccb10c9ab964bf7f53f0e4fe2bd7fd624d06d32f9
6200d49e71af0e7090a992b1b2706ed6d5ced130d5e9dd225830e85f16b772c4
5e5bae39b50c817ed97d9cc743cfcdbcadae2549c91f06d2cb38086dad19db58
77bd53eac7410e9aaf0158280aec639256a0ec054492b97f09d6cf1c73911d16
46271fbb09491eaabcd33c5b98fee8b4741864dd8344a101381ea204581a6469
643a6578616d706c653a626f62236b65792d703532312d3120a4010220032158
4201fe7b5f9830f01ea613083dd4ef61ccde7d96184ef7bf821c1eb186613c21
067dfea94a232862318d656e79af7c072585c59e8a276bc58ff21a164a1e164e
de09e82258420144a4e15db3c590a631f843a3bece2d3d6c3b5a110da90842c9
57f53bbaec19164d276a98c269963a68a49bc06ac9607946060718d7722f7c79
5e38a9796b8be65d5828a30637f9bdfb0fea94962db711d74746d0f55d74f702
376fba7a6de92e959bc6588892b43ff200808344a101381ea204581a6469643a
6578616d706c653a626f62236b65792d703532312d3220a40102200321584200
1e1016b9f5ac30fc5198e7dfe218790fddfcc9971188cf9a0ee487f0105146fb
58c2856839930116249beb41315ff30b7de76af1abfb7ddb7ba0f6261b7fb56f
4a22584200d8d5cfa8d98d0ec3ca915eb0bf15abbea88a8e3c381e38a61c0b7e
ce5e0edaab1c86ba3963a9f7b151b477a7b0704ccb5c9f1b854a0835fd38c16c
7757fc6d89f058285d2cf367f00df0a6889104829acb03c1d0827aa12a83a262
8a79454b32ca0a5f5d0ee3d52a349c2d
```

This example anoncrypts the first [signed message](#c2-didcomm-signed-messages) (anoncrypt(sign(plaintext))) using ECDH-ES + A256KW to Bob's two P-256 keys, and A256GCM for content encryption. The `content type` (label `3`) identifies the signed message inside (799 bytes).

```text
96([
  << {
    1: 3,
    3: "application/didcomm-signed+cbor",
    5: h'df9cc63803037886efb897d0',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'cfe2eaa6f5570dbfec1989f79a340ba6ebb60902dec18b99a1358e2173c7dc53'
  } >>,
  {},
  h'69a1daa25c98e30ab27337e892a7606ea4052074e33b0b63a1ab942146d6cf48837786ecaf8e7a139db983d57beb3ce0baef210a2d030db39b87060957ffc59aa55a9b6282de6ea41d12487d405724a61bbcebff6a61f6bac3e0024a548e5b2ae2abb601017784eecbff9bd639c675dc6e9e420aa31a063da33b61a11aadf5bc8fec15217fef5f0188e9cfdbc14b9e71659c532f3d1312f778bb6bd0212d2d2e732baa32ff6b2c7af27e3ebfcabc79893d8540e496595029f664b6908f4b2bf06d6df8a729713c01dceae0a6a1c307ae35625c2b512931ab4b3c3da9c97fa65d9434952a0a0e8fe1bb4d5bacb47f1da22d21aa997de144afe7890f651f046c74f159f93fd51a3a2e8f837deb8b7cc6b40b88ef9e21d841adc1105b1a22e0a8eb27b7ddfb15f6278c133b5bc7177ed641d7a8a72b610787293577ed542bd1aa6ca3475d575ab16b78b85921194f695578ca5ebecb02e96d99aaea93cdabab631ca68f',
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
          -2: h'83e9ace604dc2b1b175c675124f33f5a0b10e7232449a6bc8c2218b62398e048',
          -3: h'11bcc1a903c7a29b0fc970e01e1ba0f8d5df89edd724d7f6c9d1fbccaaf54a17'
        }
      },
      h'9c1c39b24dc8558bfcc845fb52ad8b34eab8c4ffe48fe5b69a5c2da3ec62de94a6d982460b95f468'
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
          -2: h'f65596b46a06d5b609c3fa84ca3563128b649be2c5371bab89b29847d98f9b86',
          -3: h'344581be66db16e28f9f4ff52b29c534a4dcbcf76e73b8a357a35698c1e163b6'
        }
      },
      h'a4faa06064679ad1a80bd17b6de89e8dc0cf72c60afd1d3fcbfe5306fed7a3af6ebd9ec31524a710'
    ]
  ]
])
```

Encoded:

```text
d86084587fa5010303781f6170706c69636174696f6e2f646964636f6d6d2d73
69676e65642b63626f72054cdf9cc63803037886efb897d01078226170706c69
636174696f6e2f646964636f6d6d2d656e637279707465642b63626f72647263
70745820cfe2eaa6f5570dbfec1989f79a340ba6ebb60902dec18b99a1358e21
73c7dc53a059016269a1daa25c98e30ab27337e892a7606ea4052074e33b0b63
a1ab942146d6cf48837786ecaf8e7a139db983d57beb3ce0baef210a2d030db3
9b87060957ffc59aa55a9b6282de6ea41d12487d405724a61bbcebff6a61f6ba
c3e0024a548e5b2ae2abb601017784eecbff9bd639c675dc6e9e420aa31a063d
a33b61a11aadf5bc8fec15217fef5f0188e9cfdbc14b9e71659c532f3d1312f7
78bb6bd0212d2d2e732baa32ff6b2c7af27e3ebfcabc79893d8540e496595029
f664b6908f4b2bf06d6df8a729713c01dceae0a6a1c307ae35625c2b512931ab
4b3c3da9c97fa65d9434952a0a0e8fe1bb4d5bacb47f1da22d21aa997de144af
e7890f651f046c74f159f93fd51a3a2e8f837deb8b7cc6b40b88ef9e21d841ad
c1105b1a22e0a8eb27b7ddfb15f6278c133b5bc7177ed641d7a8a72b61078729
3577ed542bd1aa6ca3475d575ab16b78b85921194f695578ca5ebecb02e96d99
aaea93cdabab631ca68f828344a101381ea204581a6469643a6578616d706c65
3a626f62236b65792d703235362d3120a40102200121582083e9ace604dc2b1b
175c675124f33f5a0b10e7232449a6bc8c2218b62398e04822582011bcc1a903
c7a29b0fc970e01e1ba0f8d5df89edd724d7f6c9d1fbccaaf54a1758289c1c39
b24dc8558bfcc845fb52ad8b34eab8c4ffe48fe5b69a5c2da3ec62de94a6d982
460b95f4688344a101381ea204581a6469643a6578616d706c653a626f62236b
65792d703235362d3220a401022001215820f65596b46a06d5b609c3fa84ca35
63128b649be2c5371bab89b29847d98f9b86225820344581be66db16e28f9f4f
f52b29c534a4dcbcf76e73b8a357a35698c1e163b65828a4faa06064679ad1a8
0bd17b6de89e8dc0cf72c60afd1d3fcbfe5306fed7a3af6ebd9ec31524a710
```

#### C.4. DIDComm Authcrypt Messages

This section provides examples of authcrypt messages, built with the [ESSR](#sender-authenticated-encryption) construction as described in [Authcrypt Construction](#authcrypt-construction). The plaintexts are shown in [C.1](#c1-didcomm-plaintext-messages).

This example is signed with EdDSA (key `did:example:alice#key-1`), and encrypted with ECDH-ES + A256KW to Bob's three X25519 keys and A256GCM (851 bytes).

```text
96([
  << {
    1: 3,
    5: h'cd8ec59cea033507003258df',
    16: "application/didcomm-authcrypt+cbor",
    "cekc": h'2a2af3361c9251fb43731a549d36298706099f2cf61cf8066eb2a9ee625071a0',
    "rcpt": h'35cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0b7660ef804fcf9dcf0'
  } >>,
  {
    11: [
      << {
        1: -8,
        4: 'did:example:alice#key-1'
      } >>,
      {},
      h'53efa099af4ed8c3a00b3251cb7056cbe06e6b7a39bbb284f5aee476325b6adbf88a5e651a991f51d7966a33778f7bdcebbe5190c885b4250774ab7ed872b907'
    ]
  },
  h'388180296ba6d77794a0d46e268484adb6b5ec90cf32b26da4f1846850d95652ea534b96dc8142e3fe4d2aae5ef70bb300f2caaf32c28a1ec20bb91821c660cb7013c99be20e24cf296eb416a8b273fe11fa0d969a793d4e3d9c698634b28dcff985420090070893d67c509183ff14f878184a4df892d355715db70a8d1aea478347acb84168074c428add13e7a77034b25df8b1150f8373af74e32b3d1420264966473c7ff84379aa3ba0a6eec788fc8e339519f64fca56a9183520ccbf94f2c647da58a4d4be153c21a2c94be9e0cf803eb8dab81c935657256c2c5d318a76daaabecbb8330e4199a006a9cb1ddf5cd1abc2b7d8562c11',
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
          -2: h'5978d44e226826cdf3beb54406e25cdfd2a99a9e1415c97d1a20a48e1e430179'
        }
      },
      h'4eb8e388c08ab5b56ac76a547be8a9e4ca67cc01f2acdafa09b9672df1edb4fab86c2bae931200ec'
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
          -2: h'7ecf8d555418dc6a2f894333590162cfdb8acddc32d37a51fda1422425a7bd3e'
        }
      },
      h'bc4d8938b592a3a92dc386b937df503c419b84a41b504f3adf74e807aac7f34968942929d4012bf0'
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
          -2: h'6890185babe921ac3d57a5becf74e29acd8cf014bf6e6d2274b6d0da5a82112d'
        }
      },
      h'72e68d8e5cab2bf3ea24ba5398ed694a3411dd76614d4717c1a1d754b04ac6d263118865eca14a23'
    ]
  ]
])
```

Encoded:

```text
d860845884a50103054ccd8ec59cea033507003258df1078226170706c696361
74696f6e2f646964636f6d6d2d6175746863727970742b63626f726463656b63
58202a2af3361c9251fb43731a549d36298706099f2cf61cf8066eb2a9ee6250
71a06472637074582035cb2e027ad17cf2baf40fab919d0bf575941b88ccbcd0
b7660ef804fcf9dcf0a10b83581ca2012704576469643a6578616d706c653a61
6c696365236b65792d31a0584053efa099af4ed8c3a00b3251cb7056cbe06e6b
7a39bbb284f5aee476325b6adbf88a5e651a991f51d7966a33778f7bdcebbe51
90c885b4250774ab7ed872b90758f8388180296ba6d77794a0d46e268484adb6
b5ec90cf32b26da4f1846850d95652ea534b96dc8142e3fe4d2aae5ef70bb300
f2caaf32c28a1ec20bb91821c660cb7013c99be20e24cf296eb416a8b273fe11
fa0d969a793d4e3d9c698634b28dcff985420090070893d67c509183ff14f878
184a4df892d355715db70a8d1aea478347acb84168074c428add13e7a77034b2
5df8b1150f8373af74e32b3d1420264966473c7ff84379aa3ba0a6eec788fc8e
339519f64fca56a9183520ccbf94f2c647da58a4d4be153c21a2c94be9e0cf80
3eb8dab81c935657256c2c5d318a76daaabecbb8330e4199a006a9cb1ddf5cd1
abc2b7d8562c11838344a101381ea204581c6469643a6578616d706c653a626f
62236b65792d7832353531392d3120a3010120042158205978d44e226826cdf3
beb54406e25cdfd2a99a9e1415c97d1a20a48e1e43017958284eb8e388c08ab5
b56ac76a547be8a9e4ca67cc01f2acdafa09b9672df1edb4fab86c2bae931200
ec8344a101381ea204581c6469643a6578616d706c653a626f62236b65792d78
32353531392d3220a3010120042158207ecf8d555418dc6a2f894333590162cf
db8acddc32d37a51fda1422425a7bd3e5828bc4d8938b592a3a92dc386b937df
503c419b84a41b504f3adf74e807aac7f34968942929d4012bf08344a101381e
a204581c6469643a6578616d706c653a626f62236b65792d7832353531392d33
20a3010120042158206890185babe921ac3d57a5becf74e29acd8cf014bf6e6d
2274b6d0da5a82112d582872e68d8e5cab2bf3ea24ba5398ed694a3411dd7661
4d4717c1a1d754b04ac6d263118865eca14a23
```

This example is signed with ES256 (key `did:example:alice#key-2`), and encrypted with ECDH-ES + A256KW to Bob's two P-384 keys and A256GCM. The signing key and the recipient keys use different curves (860 bytes).

```text
96([
  << {
    1: 3,
    5: h'6e6fa471b23e952c9a11adff',
    16: "application/didcomm-authcrypt+cbor",
    "cekc": h'6f611e7b8d054dd5baa6d3fb3629099a0d563c54b580a005a5dccf11588f415d',
    "rcpt": h'2c903d12892ce6d6a65055416a533006127a0e40dc27c1cae12957656a83aa7a'
  } >>,
  {
    11: [
      << {
        1: -7,
        4: 'did:example:alice#key-2'
      } >>,
      {},
      h'87f34c846a63ca178e8943c72f55fd67e4974ac2b12b58d8e2c63f443f101feb59476d3b4b7e546c2ba6319bd69d6801fc48ec787b933852749424731a36a11e'
    ]
  },
  h'3f1766df5155eb41f93ea21ef99c71f9044c20e3930c0f30137786fdef0cdadb70e3eb44721ccbdeecff513a643c23895a718b3f60c86cfa7588441c25c41a77423e3c2276bc1e1994b6aef28735a774d933066e86ea1e7061dd2eb2fc078dbdab5fe1a7dff0d8380460e6891e2247014b6b2b70ab63a411f70f96a7e41aeb666ff57b78ec474497f1d3695097553a0063301c6186cdd462fc6fa3acaf4037be1d3c48704713682f332431679db56bd28352dd5c0ed8310ce178b1875113c80801245f82bb5fd68a8c5ea6f920f262a3604df44d6c632b4102aac6c9f95ea87de1d1329ee453032ab38c14885c3f96bbe7c3a3dda1d961ee',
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
          -2: h'42d1386facfe0d5bfdfd55b1385cecdfcd7bfa3fccf0a9490c1a25f70919abc33655a5de10cf0ae56a8c05812351bc4f',
          -3: h'920856d5051554d46f7ffa55e4de72e17e81240cf5cbd4bb42bc7f4b7b9837b5177946f78efd76891c80a7fedab6d7ce'
        }
      },
      h'7bb0a2acb43cc684c24c37e01df8c21b51f9e72095a4c5fc1cd372d1e7e9b8efa38d892d41825e5d'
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
          -2: h'464d358df5e25a52ef1c61eac77074a3c011a4bbbaa047e893eca74ac74f40adfb525ffff02915ec79a2b7a901e7d732',
          -3: h'f7d46e3f081f786e2b3a17bdeaa47f7dc6e393285462c58af1689f32eb3b061810bfb86a8b7af12c8c8ef44c4a304dc4'
        }
      },
      h'914bfc3b93c6930973c7498802c99586416828ff9aeb3e22e815abbff05b23a865b209a4117b324a'
    ]
  ]
])
```

Encoded:

```text
d860845884a50103054c6e6fa471b23e952c9a11adff1078226170706c696361
74696f6e2f646964636f6d6d2d6175746863727970742b63626f726463656b63
58206f611e7b8d054dd5baa6d3fb3629099a0d563c54b580a005a5dccf11588f
415d647263707458202c903d12892ce6d6a65055416a533006127a0e40dc27c1
cae12957656a83aa7aa10b83581ca2012604576469643a6578616d706c653a61
6c696365236b65792d32a0584087f34c846a63ca178e8943c72f55fd67e4974a
c2b12b58d8e2c63f443f101feb59476d3b4b7e546c2ba6319bd69d6801fc48ec
787b933852749424731a36a11e58f83f1766df5155eb41f93ea21ef99c71f904
4c20e3930c0f30137786fdef0cdadb70e3eb44721ccbdeecff513a643c23895a
718b3f60c86cfa7588441c25c41a77423e3c2276bc1e1994b6aef28735a774d9
33066e86ea1e7061dd2eb2fc078dbdab5fe1a7dff0d8380460e6891e2247014b
6b2b70ab63a411f70f96a7e41aeb666ff57b78ec474497f1d3695097553a0063
301c6186cdd462fc6fa3acaf4037be1d3c48704713682f332431679db56bd283
52dd5c0ed8310ce178b1875113c80801245f82bb5fd68a8c5ea6f920f262a360
4df44d6c632b4102aac6c9f95ea87de1d1329ee453032ab38c14885c3f96bbe7
c3a3dda1d961ee828344a101381ea204581a6469643a6578616d706c653a626f
62236b65792d703338342d3120a40102200221583042d1386facfe0d5bfdfd55
b1385cecdfcd7bfa3fccf0a9490c1a25f70919abc33655a5de10cf0ae56a8c05
812351bc4f225830920856d5051554d46f7ffa55e4de72e17e81240cf5cbd4bb
42bc7f4b7b9837b5177946f78efd76891c80a7fedab6d7ce58287bb0a2acb43c
c684c24c37e01df8c21b51f9e72095a4c5fc1cd372d1e7e9b8efa38d892d4182
5e5d8344a101381ea204581a6469643a6578616d706c653a626f62236b65792d
703338342d3220a401022002215830464d358df5e25a52ef1c61eac77074a3c0
11a4bbbaa047e893eca74ac74f40adfb525ffff02915ec79a2b7a901e7d73222
5830f7d46e3f081f786e2b3a17bdeaa47f7dc6e393285462c58af1689f32eb3b
061810bfb86a8b7af12c8c8ef44c4a304dc45828914bfc3b93c6930973c74988
02c99586416828ff9aeb3e22e815abbff05b23a865b209a4117b324a
```

In this example, the first authcrypt example above is encrypted a second time (anoncrypt(authcrypt(plaintext))) with ECDH-ES + A256KW to Bob's two P-521 keys and A256GCM. The outer anoncrypt hides the sender's identity and signature from everyone except the recipient. The `content type` (label `3`) identifies the authcrypt message inside (1451 bytes).

```text
96([
  << {
    1: 3,
    3: "application/didcomm-authcrypt+cbor",
    5: h'c52e459aaf50e27f1252a5cd',
    16: "application/didcomm-encrypted+cbor",
    "rcpt": h'18e7a8efaca6e8d0a0f5658c1187d6d1e5434f9ebaf33121976b80216f84f871'
  } >>,
  {},
  h'f81183d81e668e0307f030a7a36745e1c9329e3b45ed0e6db56610247983d60547080e9b47bdf643488739dd8422d8f35dc9b0457e40bd53691d154591b8aa0c8dac214d4ffbf955775d456f8fc084cae7be869100b76b83fd446ec696244c67dbd31e62a35d214f4e36d724c4e7efe9ccb6e1aa411ed9188f17f658356b74cb72b2f182e789f254e8d0142c7b7c408958ccf018fddea16766e967ad31c97ba415132fc500faa390b254438bf3cb63ef42c7c6518ecdc82cf2793211fba092b064911acdbdba104954880a1cef8aa43098a379482bc804eb5e2b9048d4c844cbf70ef9b3f2e4d81658b245d532db829602dc9642d2c27568a66b858157448a4e9dd55e70baae5b03cefba0793680797bdd1ceadb9957a86f2563f144582047874a0149df6d274b80c5c098f63afd3e1a1451add8c2532c70e5cb3971b17bdf357e3b8c6a80769731abecd259e345516921af9b68a0d7f209414f77172abe325c61b9293e9c4aac26613d141ea8556e187e7569f7ed4b8fe4f06feddd3d167fa631c947023c8af309fb2170cea6aec2509b002ad3d8b3ddaff1394fa57c8d1936c23e075526ee5edb4463159214978e6ca10581ea083e783c0894a6dd30f61b586a12eaa3b29df96b63b529daa323499ee01866a98bc922b1c38b9ba6e87366c49f74be07e0445f7b89f084e052f0f1131a615432a4f29073ea1ed6cf9b7485242acca4fadd63c5064a0e647968652535fd68508051961cb934e4db3312adfb08d24f8bf4ec8c535bca30d0b4636b8ea3a22a68556d1d8f0a06910a47c52c4621e6018dadaea069dbcec124d8919b6f7e12c57ed0d4682d32c524c0651422d6f8b8f75566be3bc404e39e72660ec28b8b7ce97e32d9e86c48135b0a026e68a137a02c46414b824590d5e0cbc68c847b3a0a891a1d9523641d0f85a04f3b2c236ab1d938ff5c39f80d67c7da76a76db0ee4bc2278478963a7ac41e2dc313416fc9f6274fd64f6d52ce341ac42ea1bc6f4a97a9024c54a710f72833d72c6b8264c1fd577c1e8843e7d98e880294be355f5aa7acfb92938cc0b222399a27c755fad9b0602db4b8fc8213857199b7fbba4f1b96f0d9aa853d92508c735f00d9b91839684d4c01be7d9924ecdb15def2c18fa0a0a382baa06bf50d67e296406b7230a5c3e484d110e0572595f3d349fde014511aba6a9cd4e08d7f51f6a0a0ef687b3af03b3d',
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
          -2: h'00789fba4eb7692fe47a46356cd53f885135c65efd2f5f8f5ea1c6e89705754ebb1f4b83a5e649636075407143ada63e9165e2b41b5090614169937ec22453961634',
          -3: h'01e813f34d65e5766700160acd5de3f38be3b39bd5a0511d2e16b11d93e08749d52c371a6f51dc578d491e1ae59e360d5d1424060c83c30fab803c781111f6ef2b4d'
        }
      },
      h'ec0a644681bd5ea65f4ec5b97476e57b1c08c2d4974be9c179faa165cf53661fb82c89bdea4c62f0'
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
          -2: h'01c3dc2e97c16e973c6e8289a0f78216e58ebba99f8545c6eab432070162252fadc743cd046d4ee716435590fab810ed44214fef061a6cc748dca9560dca605d8b84',
          -3: h'018100213adbff772b0c74e83f804eda68de05310f481c3b218186ec2b953cf0ddda8db0a706bbe9ad42b4361e03c4839cd14b1ef1bde69cd15630bbc9fa6ffc2120'
        }
      },
      h'ec360ca8a04c23542ce651dc37206d868379f7b6c0dc71750e0b21e06e1520f5e30b6cb45d6208d6'
    ]
  ]
])
```

Encoded:

```text
d860845882a501030378226170706c69636174696f6e2f646964636f6d6d2d61
75746863727970742b63626f72054cc52e459aaf50e27f1252a5cd1078226170
706c69636174696f6e2f646964636f6d6d2d656e637279707465642b63626f72
6472637074582018e7a8efaca6e8d0a0f5658c1187d6d1e5434f9ebaf3312197
6b80216f84f871a0590363f81183d81e668e0307f030a7a36745e1c9329e3b45
ed0e6db56610247983d60547080e9b47bdf643488739dd8422d8f35dc9b0457e
40bd53691d154591b8aa0c8dac214d4ffbf955775d456f8fc084cae7be869100
b76b83fd446ec696244c67dbd31e62a35d214f4e36d724c4e7efe9ccb6e1aa41
1ed9188f17f658356b74cb72b2f182e789f254e8d0142c7b7c408958ccf018fd
dea16766e967ad31c97ba415132fc500faa390b254438bf3cb63ef42c7c6518e
cdc82cf2793211fba092b064911acdbdba104954880a1cef8aa43098a379482b
c804eb5e2b9048d4c844cbf70ef9b3f2e4d81658b245d532db829602dc9642d2
c27568a66b858157448a4e9dd55e70baae5b03cefba0793680797bdd1ceadb99
57a86f2563f144582047874a0149df6d274b80c5c098f63afd3e1a1451add8c2
532c70e5cb3971b17bdf357e3b8c6a80769731abecd259e345516921af9b68a0
d7f209414f77172abe325c61b9293e9c4aac26613d141ea8556e187e7569f7ed
4b8fe4f06feddd3d167fa631c947023c8af309fb2170cea6aec2509b002ad3d8
b3ddaff1394fa57c8d1936c23e075526ee5edb4463159214978e6ca10581ea08
3e783c0894a6dd30f61b586a12eaa3b29df96b63b529daa323499ee01866a98b
c922b1c38b9ba6e87366c49f74be07e0445f7b89f084e052f0f1131a615432a4
f29073ea1ed6cf9b7485242acca4fadd63c5064a0e647968652535fd68508051
961cb934e4db3312adfb08d24f8bf4ec8c535bca30d0b4636b8ea3a22a68556d
1d8f0a06910a47c52c4621e6018dadaea069dbcec124d8919b6f7e12c57ed0d4
682d32c524c0651422d6f8b8f75566be3bc404e39e72660ec28b8b7ce97e32d9
e86c48135b0a026e68a137a02c46414b824590d5e0cbc68c847b3a0a891a1d95
23641d0f85a04f3b2c236ab1d938ff5c39f80d67c7da76a76db0ee4bc2278478
963a7ac41e2dc313416fc9f6274fd64f6d52ce341ac42ea1bc6f4a97a9024c54
a710f72833d72c6b8264c1fd577c1e8843e7d98e880294be355f5aa7acfb9293
8cc0b222399a27c755fad9b0602db4b8fc8213857199b7fbba4f1b96f0d9aa85
3d92508c735f00d9b91839684d4c01be7d9924ecdb15def2c18fa0a0a382baa0
6bf50d67e296406b7230a5c3e484d110e0572595f3d349fde014511aba6a9cd4
e08d7f51f6a0a0ef687b3af03b3d828344a101381ea204581a6469643a657861
6d706c653a626f62236b65792d703532312d3120a40102200321584200789fba
4eb7692fe47a46356cd53f885135c65efd2f5f8f5ea1c6e89705754ebb1f4b83
a5e649636075407143ada63e9165e2b41b5090614169937ec224539616342258
4201e813f34d65e5766700160acd5de3f38be3b39bd5a0511d2e16b11d93e087
49d52c371a6f51dc578d491e1ae59e360d5d1424060c83c30fab803c781111f6
ef2b4d5828ec0a644681bd5ea65f4ec5b97476e57b1c08c2d4974be9c179faa1
65cf53661fb82c89bdea4c62f08344a101381ea204581a6469643a6578616d70
6c653a626f62236b65792d703532312d3220a40102200321584201c3dc2e97c1
6e973c6e8289a0f78216e58ebba99f8545c6eab432070162252fadc743cd046d
4ee716435590fab810ed44214fef061a6cc748dca9560dca605d8b8422584201
8100213adbff772b0c74e83f804eda68de05310f481c3b218186ec2b953cf0dd
da8db0a706bbe9ad42b4361e03c4839cd14b1ef1bde69cd15630bbc9fa6ffc21
205828ec360ca8a04c23542ce651dc37206d868379f7b6c0dc71750e0b21e06e
1520f5e30b6cb45d6208d6
```
