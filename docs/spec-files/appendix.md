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

This section provides the test vectors. The following the test vectors might be used to validate implementations of DIDComm Messaging. The test vectors use private keys defined in the [Appendix A](#appendix-a-secrets-for-test-vectors) and public keys defined in the [Appendix B](#appendix-b-diddocs-for-test-vectors). 

#### C.1. DIDComm Plaintext Messages

The following example defines DIDComm Plaintext message. The message is used for DIDComm Signed Messages and DIDComm Encrypted Messages. 

```json
{
   "id":"1234567890",
   "type":"https://example.com/protocols/lets_do_lunch/1.0/proposal",
   "from":"did:example:alice",
   "to":[
      "did:example:bob"
   ],
   "created_time":1516269022,
   "expires_time":1516385931,
   "body":{
      "messagespecificattribute":"and its value"
   }
}
```

#### C.2 DIDComm Signed Messages

This section provides examples for DIDComm Signed Messages. Examples sign [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

This example uses EdDSA digital signature with a curve Ed25519.

```json
{
   "payload":"eyJpZCI6IjEyMzQ1Njc4OTAiLCJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLXBsYWluK2pzb24iLCJ0eXBlIjoiaHR0cDovL2V4YW1wbGUuY29tL3Byb3RvY29scy9sZXRzX2RvX2x1bmNoLzEuMC9wcm9wb3NhbCIsImZyb20iOiJkaWQ6ZXhhbXBsZTphbGljZSIsInRvIjpbImRpZDpleGFtcGxlOmJvYiJdLCJjcmVhdGVkX3RpbWUiOjE1MTYyNjkwMjIsImV4cGlyZXNfdGltZSI6MTUxNjM4NTkzMSwiYm9keSI6eyJtZXNzYWdlc3BlY2lmaWNhdHRyaWJ1dGUiOiJhbmQgaXRzIHZhbHVlIn19",
   "signatures":[
      {
         "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLXNpZ25lZCtqc29uIiwiYWxnIjoiRWREU0EifQ",
         "signature":"FW33NnvOHV0Ted9-F7GZbkia-vYAfBKtH4oBxbrttWAhBZ6UFJMxcGjL3lwOl4YohI3kyyd08LHPWNMgP2EVCQ",
         "header":{
            "kid":"did:example:alice#key-1"
         }
      }
   ]
}
```

This example uses ES256 digital signature.

```json
{
   "payload":"eyJpZCI6IjEyMzQ1Njc4OTAiLCJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLXBsYWluK2pzb24iLCJ0eXBlIjoiaHR0cDovL2V4YW1wbGUuY29tL3Byb3RvY29scy9sZXRzX2RvX2x1bmNoLzEuMC9wcm9wb3NhbCIsImZyb20iOiJkaWQ6ZXhhbXBsZTphbGljZSIsInRvIjpbImRpZDpleGFtcGxlOmJvYiJdLCJjcmVhdGVkX3RpbWUiOjE1MTYyNjkwMjIsImV4cGlyZXNfdGltZSI6MTUxNjM4NTkzMSwiYm9keSI6eyJtZXNzYWdlc3BlY2lmaWNhdHRyaWJ1dGUiOiJhbmQgaXRzIHZhbHVlIn19",
   "signatures":[
      {
         "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLXNpZ25lZCtqc29uIiwiYWxnIjoiRVMyNTYifQ",
         "signature":"gcW3lVifhyR48mLHbbpnGZQuziskR5-wXf6IoBlpa9SzERfSG9I7oQ9pssmHZwbvJvyMvxskpH5oudw1W3X5Qg",
         "header":{
            "kid":"did:example:alice#key-2"
         }
      }
   ]
}
```

This example uses ES256K digital signature.

```json
{
   "payload":"eyJpZCI6IjEyMzQ1Njc4OTAiLCJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLXBsYWluK2pzb24iLCJ0eXBlIjoiaHR0cDovL2V4YW1wbGUuY29tL3Byb3RvY29scy9sZXRzX2RvX2x1bmNoLzEuMC9wcm9wb3NhbCIsImZyb20iOiJkaWQ6ZXhhbXBsZTphbGljZSIsInRvIjpbImRpZDpleGFtcGxlOmJvYiJdLCJjcmVhdGVkX3RpbWUiOjE1MTYyNjkwMjIsImV4cGlyZXNfdGltZSI6MTUxNjM4NTkzMSwiYm9keSI6eyJtZXNzYWdlc3BlY2lmaWNhdHRyaWJ1dGUiOiJhbmQgaXRzIHZhbHVlIn19",
   "signatures":[
      {
         "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLXNpZ25lZCtqc29uIiwiYWxnIjoiRVMyNTZLIn0",
         "signature":"EGjhIcts6tqiJgqtxaTiTY3EUvL-_rLjn9lxaZ4eRUwa1-CS1nknZoyJWbyY5NQnUafWh5nvCtQpdpMyzH3blw",
         "header":{
            "kid":"did:example:alice#key-3"
         }
      }
   ]
}
```

#### C.3. DIDComm Encrypted Messages

This section provides examples for DIDComm Encrypted Messages. Examples encrypt the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages).

This example uses ECDH-ES key wrapping algorithm using key with X25519 elliptic curve and XC20P for content encryption of the message.

```json
{
   "ciphertext":"KWS7gJU7TbyJlcT9dPkCw-ohNigGaHSukR9MUqFM0THbCTCNkY-g5tahBFyszlKIKXs7qOtqzYyWbPou2q77XlAeYs93IhF6NvaIjyNqYklvj-OtJt9W2Pj5CLOMdsR0C30wchGoXd6wEQZY4ttbzpxYznqPmJ0b9KW6ZP-l4_DSRYe9B-1oSWMNmqMPwluKbtguC-riy356Xbu2C9ShfWmpmjz1HyJWQhZfczuwkWWlE63g26FMskIZZd_jGpEhPFHKUXCFwbuiw_Iy3R0BIzmXXdK_w7PZMMPbaxssl2UeJmLQgCAP8j8TukxV96EKa6rGgULvlo7qibjJqsS5j03bnbxkuxwbfyu3OxwgVzFWlyHbUH6p",
   "protected":"eyJlcGsiOnsia3R5IjoiT0tQIiwiY3J2IjoiWDI1NTE5IiwieCI6IkpIanNtSVJaQWFCMHpSR193TlhMVjJyUGdnRjAwaGRIYlc1cmo4ZzBJMjQifSwiYXB2IjoiTmNzdUFuclJmUEs2OUEtcmtaMEw5WFdVRzRqTXZOQzNaZzc0QlB6NTNQQSIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24iLCJlbmMiOiJYQzIwUCIsImFsZyI6IkVDREgtRVMrQTI1NktXIn0",
   "recipients":[
      {
         "encrypted_key":"3n1olyBR3nY7ZGAprOx-b7wYAKza6cvOYjNwVg3miTnbLwPP_FmE1A",
         "header":{
            "kid":"did:example:bob#key-x25519-1"
         }
      },
      {
         "encrypted_key":"j5eSzn3kCrIkhQAWPnEwrFPMW6hG0zF_y37gUvvc5gvlzsuNX4hXrQ",
         "header":{
            "kid":"did:example:bob#key-x25519-2"
         }
      },
      {
         "encrypted_key":"TEWlqlq-ao7Lbynf0oZYhxs7ZB39SUWBCK4qjqQqfeItfwmNyDm73A",
         "header":{
            "kid":"did:example:bob#key-x25519-3"
         }
      }
   ],
   "tag":"6ylC_iAs4JvDQzXeY6MuYQ",
   "iv":"ESpmcyGiZpRjc5urDela21TOOTW8Wqd1"
}
```

This example uses ECDH-ES key wrapping algorithm using key with NIST defined P-384 elliptic curve and A256CBC-HS512 for content encryption of the message.

```json
{
   "ciphertext":"HPnc9w7jK0T73Spifq_dcVJnONbT9MZ9oorDJFEBJAfmwYRqvs1rKue-udrNLTTH0qjjbeuji01xPRF5JiWyy-gSMX4LHdLhPxHxjjQCTkThY0kapofU85EjLPlI4ytbHiGcrPIezqCun4iDkmb50pwiLvL7XY1Ht6zPUUdhiV6qWoPP4qeY_8pfH74Q5u7K4TQ0uU3KP8CVZQuafrkOBbqbqpJV-lWpWIKxil44f1IT_GeIpkWvmkYxTa1MxpYBgOYa5_AUxYBumcIFP-b6g7GQUbN-1SOoP76EzxZU_louspzQ2HdEH1TzXw2LKclN8GdxD7kB0H6lZbZLT3ScDzSVSbvO1w1fXHXOeOzywuAcismmoEXQGbWZm7wJJJ2r",
   "protected":"eyJlcGsiOnsia3R5IjoiRUMiLCJjcnYiOiJQLTM4NCIsIngiOiIxNjFhZ0dlYWhHZW1IZ25qSG1RX0JfU09OeUJWZzhWTGRoVGdWNVc1NFZiYWJ5bGxpc3NuWjZXNzc5SW9VcUtyIiwieSI6ImNDZXFlRmdvYm9fY1ItWTRUc1pCWlg4dTNCa2l5TnMyYi12ZHFPcU9MeUNuVmdPMmpvN25zQV9JQzNhbnQ5T1gifSwiYXB2IjoiTEpBOUVva3M1dGFtVUZWQmFsTXdCaEo2RGtEY0o4SEs0U2xYWldxRHFubyIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24iLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwiYWxnIjoiRUNESC1FUytBMjU2S1cifQ",
   "recipients":[
      {
         "encrypted_key":"SlyWCiOaHMMH9CqSs2CHpRd2XwbueZ1-MfYgKVepXWpgmTgtsgNOAaYwV5pxK3D67HV51F-vLBFlAHke7RYp_GeGDFYhAf5s",
         "header":{
            "kid":"did:example:bob#key-p384-1"
         }
      },
      {
         "encrypted_key":"5e7ChtaRgIlV4yS4NSD7kEo0iJfFmL_BFgRh3clDKBG_QoPd1eOtFlTxFJh-spE0khoaw8vEEYTcQIg4ReeFT3uQ8aayz1oY",
         "header":{
            "kid":"did:example:bob#key-p384-2"
         }
      }
   ],
   "tag":"bkodXkuuwRbqksnQNsCM2YLy9f0v0xNgnhSUAoFGtmE",
   "iv":"aE1XaH767m7LY0JTN7RsAA"
}
```

This example uses ECDH-ES key wrapping algorithm using key with NIST defined P-521 elliptic curve and A256GCM for content encryption of the message.

```json
{
   "ciphertext":"mxnFl4s8FRsIJIBVcRLv4gj4ru5R0H3BdvyBWwXV3ILhtl_moqzx9COINGomP4ueuApuY5xdMDvRHm2mLo6N-763wjNSjAibNrqVZC-EG24jjYk7RPZ26fEW4z87LHuLTicYCD4yHqilRbRgbOCT0Db5221Kec0HDZTXLzBqVwC2UMyDF4QT6Uz3fE4f_6BXTwjD-sEgM67wWTiWbDJ3Q6WyaOL3W4ukYANDuAR05-SXVehnd3WR0FOg1hVcNRao5ekyWZw4Z2ekEB1JRof3Lh6uq46K0KXpe9Pc64UzAxEID93SoJ0EaV_Sei8CXw2aJFmZUuCf8YISWKUz6QZxRvFKUfYeflldUm9U2tY96RicWgUhuXgv",
   "protected":"eyJlcGsiOnsia3R5IjoiRUMiLCJjcnYiOiJQLTUyMSIsIngiOiJBRWtrc09abW1oZkZYdU90MHMybVdFYlVybVQ3OXc1SFRwUm9TLTZZNXpkYlk5T0I5b2RHb2hDYm1PeGpqY2VhWUU5ZnNaX3RaNmdpTGFBNUFEUnBrWE5VIiwieSI6IkFDaWJnLXZEMmFHVEpHbzlmRUl6Q1dXT2hSVUlObFg3Q1hGSTJqeDlKVDZmTzJfMGZ3SzM2WTctNHNUZTRpRVVSaHlnU1hQOW9TVFczTkdZTXVDMWlPQ3AifSwiYXB2IjoiR09lbzc2eW02TkNnOVdXTUVZZlcwZVZEVDU2Njh6RWhsMnVBSVctRS1IRSIsInR5cCI6ImFwcGxpY2F0aW9uL2RpZGNvbW0tZW5jcnlwdGVkK2pzb24iLCJlbmMiOiJBMjU2R0NNIiwiYWxnIjoiRUNESC1FUytBMjU2S1cifQ",
   "recipients":[
      {
         "encrypted_key":"W4KOy5W88iPPsDEdhkJN2krZ2QAeDxOIxW-4B21H9q89SHWexocCrw",
         "header":{
            "kid":"did:example:bob#key-p521-1"
         }
      },
      {
         "encrypted_key":"uxKPkF6-sIiEkdeJcUPJY4lvsRg_bvtLPIn7eIycxLJML2KM6-Llag",
         "header":{
            "kid":"did:example:bob#key-p521-2"
         }
      }
   ],
   "tag":"aPZeYfwht2Nx9mfURv3j3g",
   "iv":"lGKCvg2xrvi8Qa_D"
}
```

This example signs the [DIDComm Plaintext Message](#c1-didcomm-plaintext-messages) with EdDSA, producing the first [DIDComm Signed Message](#c2-didcomm-signed-messages) example, and then anoncrypts it (anoncrypt(sign(plaintext))) with ECDH-ES key wrapping algorithm using key with NIST defined P-256 elliptic curve and A256CBC-HS512 for content encryption of the message. The `cty` header of the JWE identifies the signed message inside.

```json
{
   "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLWVuY3J5cHRlZCtqc29uIiwiY3R5IjoiYXBwbGljYXRpb24vZGlkY29tbS1zaWduZWQranNvbiIsImFsZyI6IkVDREgtRVMrQTI1NktXIiwiZW5jIjoiQTI1NkNCQy1IUzUxMiIsImVwayI6eyJrdHkiOiJFQyIsImNydiI6IlAtMjU2IiwieCI6Im1Dd1ZLcldXOWNUekphTVVsWVJVZzVGRW1TT09FRWRnamZwRTlPaVJGSXciLCJ5IjoiTDI1WUpGQWtBTmtZaTZVUVIzR25GclRUell0NzQwYnZxUUpTeDI1UmY3byJ9LCJhcHYiOiJ6LUxxcHZWWERiX3NHWW4zbWpRTHB1dTJDUUxld1l1Wm9UV09JWFBIM0ZNIn0",
   "recipients":[
      {
         "header":{
            "kid":"did:example:bob#key-p256-1"
         },
         "encrypted_key":"avwUM4dzAY9TzxwjUOSEyVJiclFKrjMbiulYhsu468RRHF7Qwht2cJojoj8LCpEjzqAJ_lM4ApD2gdX1PrS7L7M2-SOEqxEY"
      },
      {
         "header":{
            "kid":"did:example:bob#key-p256-2"
         },
         "encrypted_key":"GlzvxoIWNWuDsi8ISznFeEQnfUaZTqDIaB5B9LGU52oXecH-JV7Jdjrg6Q00xpJqArv0H7rK3CF_SwkGwpGAmVb9ciBRJgRO"
      }
   ],
   "iv":"k57cSXbjPnWP6MuDr5gGTw",
   "ciphertext":"lc7pxBdEKl1CgruqlmdQipxsqeLxjOGXQLWVH4uJzmVxSDVy1QDcUO1v-qRLO7oHoRO1GljtgYUHL8nN4UJYbT7o6Kf32SYPq1QSBkR24kSP9mibtHvnhvhljVBUzrxZ0fRpS5Jh-y0wCRPYcCAvsCMafzZmiWvzmXVr9Xy2owgMLupZhm6LkeY_3A34toDSiCMrrIO4Kuc4y839J9DwLwVxibIQURDkbTTkZm9XdZzd7oO6GJYNSImCZgbqJNNx-IDzufWY2FzEGekHlxwpd8RjFTl92nA_hoLUPkeTN3EuKJWj6XszxT2KvgKNMl1LrygubC0eGh2CVEn2jVX_npRDClD7TnRIO_E_wtZacRPtNGA8_10SjIROqBiRGJB1-VSwFyCQspTF1VdHXdhgM7MkynrVNu2LL-HMjCXHpm2UHprIRXdlAGxmVuZNDkqd_QlcxqVs1d-FRbSmuFE_0EnvIsWikxCC35aBdXoFAauJrYAMF4EcOzECqERimPh0wxhCqzGRlqYLCE0Mg31yc7Nh4qNUi6LSrEtU_onzgmDP5OH9jVNO9NrU-sg6cTT9JrTKNuu7HJRJgH-X4qjheSaaaivjCDKjH6XWWF9Ucj_s2WLrRhAeZ_BttGuTriq6182U-UKDbeaezCypGSaZjVgZx5mifQCscfXvy8FUnoS9huiYpDlTDn2K-Gg8J7_YhVm8SwQOb6EYu-v4GfIRUcmQgTy8lJZk9-wKbVPX9JSe8GKgazmUnJfOOILg4Ezlge-eE4gm3sOSLq5E6ITaRQpBivVw0rD6uOPlLizZBgJ3dZ_76eZrXNBShm7RSXGGKb7mCWdUSzBvMY5G8ZzxBw",
   "tag":"1TmYLW2BDlEiPoM3D6rFBueoUmKoj-n554jB-hlmgb8"
}
```

#### C.4. DIDComm Authcrypt Messages

This section provides examples of authcrypt messages, built with the [ESSR](#sender-authenticated-encryption) construction. Each authcrypt message is a JWS whose payload is an anoncrypt JWE, as described in [Authcrypt Construction](#authcrypt-construction).

Authcrypt requires the plaintext to carry the sender's signing key identifier in the `skid` header. The following plaintext is encrypted in the first and third examples below. The second example uses the same plaintext, with `skid` set to `did:example:alice#key-2`.

```json
{
   "id":"1234567890",
   "typ":"application/didcomm-plain+json",
   "type":"https://example.com/protocols/lets_do_lunch/1.0/proposal",
   "from":"did:example:alice",
   "skid":"did:example:alice#key-1",
   "to":[
      "did:example:bob"
   ],
   "created_time":1516269022,
   "expires_time":1516385931,
   "body":{
      "messagespecificattribute":"and its value"
   }
}
```

This example signs with EdDSA (key `did:example:alice#key-1`), and encrypts with ECDH-ES key wrapping algorithm using key with X25519 elliptic curve and A256CBC-HS512 for content encryption of the message.

```json
{
   "payload":"eyJwcm90ZWN0ZWQiOiJleUowZVhBaU9pSmhjSEJzYVdOaGRHbHZiaTlrYVdSamIyMXRMV1Z1WTNKNWNIUmxaQ3RxYzI5dUlpd2lZV3huSWpvaVJVTkVTQzFGVXl0Qk1qVTJTMWNpTENKbGJtTWlPaUpCTWpVMlEwSkRMVWhUTlRFeUlpd2laWEJySWpwN0ltdDBlU0k2SWs5TFVDSXNJbU55ZGlJNklsZ3lOVFV4T1NJc0luZ2lPaUp5TFdaSlYwMVpMWEZuTkVWc1kwVlROVzFsTVdkUmRYUk5hbFpFZDBGMVVuQnVZVTlxWTI4M2RGRmpJbjBzSW1Gd2RpSTZJazVqYzNWQmJuSlNabEJMTmpsQkxYSnJXakJNT1ZoWFZVYzBhazEyVGtNeldtYzNORUpRZWpVelVFRWlmUSIsInJlY2lwaWVudHMiOlt7ImhlYWRlciI6eyJraWQiOiJkaWQ6ZXhhbXBsZTpib2Ija2V5LXgyNTUxOS0xIn0sImVuY3J5cHRlZF9rZXkiOiI2cXdNT2UtWGE2eXJrc1dPRS1mNHBOWkVwVzkzeUstODNiRHFLemxxRDFNUjJDakppaGhRTnFkWVpETjlHQk0xSHFRZ0lGMmR3T09GQjc5ekk4dWJuWkh1a2ZJTVliZDEifSx7ImhlYWRlciI6eyJraWQiOiJkaWQ6ZXhhbXBsZTpib2Ija2V5LXgyNTUxOS0yIn0sImVuY3J5cHRlZF9rZXkiOiIyTUU2Z0MweC1lYjVDQkRRTzVYZWdGcV9CYkp6bnJ6RFVxckRma0UxNGVhQzR3WlJnM0hWcXVwWmdSS0pwOGx2NlBTbUNWY2VfbXRxck9MbDFDY1Q3Wm5IcDN2VV9ZS2QifSx7ImhlYWRlciI6eyJraWQiOiJkaWQ6ZXhhbXBsZTpib2Ija2V5LXgyNTUxOS0zIn0sImVuY3J5cHRlZF9rZXkiOiJSalJ3VkpBQUpIZE5DaFVocmZTRWdUZlQzN3QyeTBGTG1TXzVFbXo1VWx2dXNYUnNxRVoyZXVIM21XaVdLeld3OVNMQ19ENEtTM3d6VWhhVnlmN25kckZFQjhEbFpqNmEifV0sIml2IjoiMElXbGZNTDczLVd2dFNBYmlCbF9RdyIsImNpcGhlcnRleHQiOiJkNG0zbDBBd1NlWmZNWkNTWnZ3ejcwalZMb2FNdExGd1ptOFBDRG5Lb21FZUp6bm9mcUNoM2s1TV82dGdsek1EUXhYRHdJQlYyZzFreGpaa3BOVno1MjhPMlZ2RnppcENOVkppOENrLW03b2J0eU1wMUo4SzJNTUtWQjdoTjQ2d0hvUnlrdzBNRTd0YV96cWMxYXgwOGpuYW9HaXBBb1dmd1Byd3ZKU1dMcllxNnJ3M1RMQV9pZm1hMFhuZDlyXy1sRjIwYmpQVUFvelFQVXZzVERpeXRZRzYwbExyOGtaWkpHYnU3MVNYXzZ0TG5jWndlME9RQkVMTDhvMTJhWTZERHZ0aU0yWGJQbWUyZmpiY0hZbFRqMjl4cjJ1Sm9LX3VZMXFiSVl1UG92ZUM1elF6U2wzTHV4Tl84UU1TRUw5RGoxZzBiQ0RxMzhRM204ZmF6ZmFSbjV1VjBiSFVySUpPZDN3Ml83S2lIOGNqVkRtblVndnhvZ3JBRmlWOUpTZDY3ZEtBaU5BZE5rZmNLT0xZdi1jbTNjLUNZem5jOVIwZUJkMG5OQ2NoUk1jIiwidGFnIjoicFNBV09jYi1oNWVVOXgxaVc1MW9NMlVkSDJkOEFpZGU4OXVTLU93N2pKNCJ9",
   "signatures":[
      {
         "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLWF1dGhjcnlwdCtqc29uIiwiY3R5IjoiYXBwbGljYXRpb24vZGlkY29tbS1lbmNyeXB0ZWQranNvbiIsImFsZyI6IkVkRFNBIiwia2lkIjoiZGlkOmV4YW1wbGU6YWxpY2Uja2V5LTEifQ",
         "signature":"KM1N3q02l9obcCSvIbfiIOmdJBmKIulnBwKqW0LPhiYsmkXN6FiurnLIS2vUpBxWNFoTot4WB2eSIw7-EJ8oDA"
      }
   ]
}
```

This example signs with ES256 (key `did:example:alice#key-2`), and encrypts with ECDH-ES key wrapping algorithm using key with NIST defined P-384 elliptic curve and A256CBC-HS512 for content encryption of the message. The signing key and the recipient keys use different curves.

```json
{
   "payload":"eyJwcm90ZWN0ZWQiOiJleUowZVhBaU9pSmhjSEJzYVdOaGRHbHZiaTlrYVdSamIyMXRMV1Z1WTNKNWNIUmxaQ3RxYzI5dUlpd2lZV3huSWpvaVJVTkVTQzFGVXl0Qk1qVTJTMWNpTENKbGJtTWlPaUpCTWpVMlEwSkRMVWhUTlRFeUlpd2laWEJySWpwN0ltdDBlU0k2SWtWRElpd2lZM0oySWpvaVVDMHpPRFFpTENKNElqb2lSakZmVXpGUWVHSk1SMHBTY21wMFpHNW1la1l0WmpadlpuZGlSMkl6Tm5Oc1ZWbE9WbXgwTWtGMGJHMU9SbVZFTURSc1RtVldaMDFrWVhkV2JHeHdNaUlzSW5raU9pSnlVVzVOZDJrM2RscGtTSGx3UzBwM09UaGtXVlpXWnpWdGVWUTJXVkZtT1RodVJrMUROREpEWkdkblJFTndRWFJEUTNOeVExQlVjVlExV2xrMFNsa3dJbjBzSW1Gd2RpSTZJa3hLUVRsRmIydHpOWFJoYlZWR1ZrSmhiRTEzUW1oS05rUnJSR05LT0VoTE5GTnNXRnBYY1VSeGJtOGlmUSIsInJlY2lwaWVudHMiOlt7ImhlYWRlciI6eyJraWQiOiJkaWQ6ZXhhbXBsZTpib2Ija2V5LXAzODQtMSJ9LCJlbmNyeXB0ZWRfa2V5IjoiMmtoaWRnQTF3ZEs1OEE5RlM1UUZJYlNtcWV1dXBpbjVvUEd1aTNTR1FRdGh3NlhvTTVIdkxsNlNOX05LQ01vTThHR21vZUpQbkhRNEE0WXJuSDhWVExjYVdXQVdwV2o3In0seyJoZWFkZXIiOnsia2lkIjoiZGlkOmV4YW1wbGU6Ym9iI2tleS1wMzg0LTIifSwiZW5jcnlwdGVkX2tleSI6Ikk5aHdJS2x6bXJ2a2VQbkNUU1EyRTF1N0pwZTRoeHJsVzYwZkRzcTlTc1pzdnR6Rk9MV3FMYUhZU3NaSFdZX21jUDNGZVNNRmR2Nk9OemZBY0lyYzdpbzVqbHJ3UlNBZiJ9XSwiaXYiOiJqd3Nqb3MzcnIxRFVVeW1aUE5wWjlBIiwiY2lwaGVydGV4dCI6IkNpZEVUV054OWVPbldUcWxJdldlenR3RzY5aENGRHRMOHE5WFVjeWRHSVpwa0xNVWpUYmRkeGtUbjg2cTY1NVNuTVJ3cFFtdXR2bUJ3dnBIczhNZE12UFhUOHBadHZjQTJQeGEyZVBDSzB4VDF1ZktmMUFYMkI3Y2g2REhON1JMMThfTkd0VC14dG02WVZaV2ZhWFJHcUxWeVdGb2NzR2tDZXJ0di13b1o4WGhLaklBcFVzUEZhYVpYUEt5WUVrTU1EVHUyT095aktxXzJURG8yVmpIUHNJRGI2alB1d2pyajRYWTVQQ3NlT3UzTlJEeERKM2xWUEpFWm83SkZtOFJFM1FOLWVHY3Nxd0hZcjh0TjZqVG5xdmFjVUdUZ2t5Qm5ucXl6QlFSNWxpRVl1eU9oVER0c0Y1VlRETm14SGtQLVVoTml5THZJZWprZGVIUnRKMDJpY0lYMUxPTlJjdERVLTE3bXZXVWVteHdZQnptQ3IzdDdiNjZMaG0zdmZseUJQeFJDc0lmMG5tV3pCYmVpYS04cFFFSjdDUVpXLW5JWGs1cWFPUnZQcnciLCJ0YWciOiJ3YzZneU1Kc0oyRXBZUWgxbS1TM0lyOGxMUkZ0dzNuVEdtZ3VxVEZOVGNFIn0",
   "signatures":[
      {
         "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLWF1dGhjcnlwdCtqc29uIiwiY3R5IjoiYXBwbGljYXRpb24vZGlkY29tbS1lbmNyeXB0ZWQranNvbiIsImFsZyI6IkVTMjU2Iiwia2lkIjoiZGlkOmV4YW1wbGU6YWxpY2Uja2V5LTIifQ",
         "signature":"snLSlg7AVyNEhjy9-60G0BqVZmC6KbGlKi52sQnDYDCJMYa4OFcd19enZpqkgBqRryHAFXUTQHVzKC4yImWBYQ"
      }
   ]
}
```

In this example, the first authcrypt example above is encrypted a second time (anoncrypt(authcrypt(plaintext))) with ECDH-ES key wrapping algorithm using key with NIST defined P-521 elliptic curve and A256GCM for content encryption of the message. The outer anoncrypt hides the sender's identity and signature from everyone except the recipient. The `cty` header of the outer JWE identifies the authcrypt message inside.

```json
{
   "protected":"eyJ0eXAiOiJhcHBsaWNhdGlvbi9kaWRjb21tLWVuY3J5cHRlZCtqc29uIiwiY3R5IjoiYXBwbGljYXRpb24vZGlkY29tbS1hdXRoY3J5cHQranNvbiIsImFsZyI6IkVDREgtRVMrQTI1NktXIiwiZW5jIjoiQTI1NkdDTSIsImVwayI6eyJrdHkiOiJFQyIsImNydiI6IlAtNTIxIiwieCI6IkFZelowbTV3ZEIyek1NbEd4SkhjYjFPdHVMcW1EcEVMNW9fX1Zwb0xPNjNRQ3BYRVFzNHBMODZjOXBReUJrdXkxV3ZYaW91MWp3MnlGb0VIckVRaWdpMUUiLCJ5IjoiQVU4Z2FZVEpBYm1kRlRvR2F0MG5POGFRMGlXNkRLNWZPMXl2T3FWVFVWOGJPVU0tdnJ2cjBBZW5IT1puNTYzZW5aVWF2ZVNXRXJsVUhra0dtYWJ4bm5NMCJ9LCJhcHYiOiJHT2VvNzZ5bTZOQ2c5V1dNRVlmVzBlVkRUNTY2OHpFaGwydUFJVy1FLUhFIn0",
   "recipients":[
      {
         "header":{
            "kid":"did:example:bob#key-p521-1"
         },
         "encrypted_key":"MIfnlijfpl1OI-Vu-RSnVAFAL4--iS8Ri1i8ha-DwU_VVuA-0xDD1g"
      },
      {
         "header":{
            "kid":"did:example:bob#key-p521-2"
         },
         "encrypted_key":"0IwKhQLHl3MIR8LWuCdO7jucaWb9b8jknV5OZQsyMxqYz7a5CRdkQA"
      }
   ],
   "iv":"A09Ylhk5t-1k6PIB",
   "ciphertext":"nyHQ4FDbZXEKU1u2LwcPtCNOkKIhquax0GZe0X989-JG81bsUis5UQeIWJ_jWL0oYPaPtnK_AVLYYX11_dDlc4F2Ao-B36xm_PpDKdW6Q7PuncplrKJ8YI-QqNuX_sJNEfyGuUHp-pNEAgAuFlJd7qTg3sZRXZ1Q5-WdZhVjOwbbe2yZyyW7Xo4cgKRx_iK0vesfFuyCNOdY-iylReOGBJBiHdBPwn8blW7VgG2X1DgBqDUU4tvA0WJ1Vtr0vhUuU5dlLot7A-PmWqHssqHe-EXhmDAUxkpR9ksC8cU8zEm3GemLVJ6WWY3cSHXWtQRHKzmkwlwHLiWUudk1dK7BsOPH1ILdkk9lInpaPYHVcYZ209glRBxjEZNTE0V1TyXg5NrpK_KVT_pInYd8BaFmU2381MKLCAUTtA0Ep-s_jermJQSD6PZvsWaJ7EnMcXQf-qggVyV1mVmbuwvpBAOm4PRz9qI41FKGrcZuP7lqs_80JS8xuOtTfgL4czTHghb1ID1xYaGP-wl4JjNQVW-Pth8IekLQ5VKipdVjrmcgzDwmhscMbHXD4QiWKNrhFvEOFdqwH47ck02jVSgp_g60Ex__2OXa6LE9H91ludH985D5NppCAiir0-dvgs23BGFnLBtl8Nd5PHEfhoTXecq71LyBW745-JUzN4oQ8mSJgCfzSTwUnkOMOUx81khO7Pp9_W11NyYkIfqmefikmrm95ygtviL5Vocax6idl5F58VOA2Dg2qRghXCleEPDyy5FcJyzbhBTMGqridtO-dCWQX7a5Q67qOLtQSB2Glf1i0q1vWJWD8mLDln-cvcnSe3PZLd6cyk-I2MIG3jov_q-DcRw-Ctw4gepYb6HeciZDoZkJgxz76EjCjnrQbcy-KJH7PDtnm7biHNBcJbpHk_KVomB6kHeum7MdPFgW74UMsUKTwKWqVs1s53r6RfyQ0hY9s0kCe9VxfAVIRdRcyQE80N3o8eRnmFov2Ellsv-XBDzWGZnXYvGLNWUrRjDZt0fo0mLL-TaPfY2DNqqvk-8E1lwbKivKPNBC-EcJgOQl7K__eVFtM9DYnEZMBGjksHrNDwkrIfBVeVJmfFJbDjYDpN_Q8CTjgKuhCdFM4luesrbPjVTj-Q99D_w8UrBjUVgNLs7MijP6nFh6b0tUS5t6oStjh7yidWwOrFyc13aMKY3QqU3M1d0TEwOdXG6fBs4EDnOxctvFGx62euIofTjJ5MlA958vig1v6u4wzWs8MX7BNPk0D9fODafRx4z4Eo5VjVMzi6gt3Ksk___tAkFkXwc5fBEGtn2bGXcLKj5gvDahRoMa525Kdo5lgWVLryI_rq645acMzHv4QrR7TMhLzA-CoxlmgwrgVsaqai1vO_tjAaIhHm29kMAdfCSWM27pHKr4Q2hie6tzusALh7gTqEcfaj-UgeLgy6A_IOdnkyBIWW2Uk5b-m3JsO3otwkDMxdSRCID-71o_rxTwpjXDsHtmYQEh1FEJX-tt9BGYJNzt1cEg5lttR-A1jnqt9YGvIjCJgrWSMVnJmUTMiTsA10FgVYMKtnhQHY241jmVf6HDtQZ8bNHE1GYquYRPwV2cyQraqVZhZuDU_z5_P8jo1lhrEfrtBUPXcWshRbmBU91GF3m9d2RN2bLBycBBS8Vdp_A01Gj5ccRjGrOStGTvvKl1B6cmMSCGqMA0hV3fjWQOJg1v7qk2FPbctkrlSfbFQEoPCA8ruOG6gSJ-e6ZmNtImgp9E0sAc1iLZP4_3BZ81QH_PBggvVtHBObMjci34PKeX8nqZkuSKSl3gUreSzwvbys_6lKz8nu3RLXm_IXZa1laN7IdJZdo9IxYtUFuSAoBOz5OHoGPgo1n1WTjnFr7lY3L8iJBSwZZlIjyWgE0hja9FWSsUyEXOetO2m8GZXuR_oL5-2NG8P6E6udIpq6o08p11VsM4czyU7RWpKGYpj3K5GSELQyoA8w9eMNe9k5VAvLU-nvx8JQ9ZboJ8iS-tenoU4p6VUnL-S-nw2LSyq6mrr4n-Q1CdqmHRQGPPglHVIIHY5RVNIR0XMfZrlKdaFTXhXJ1frpxukxwnJAk5Oug1pjTD6kS8v-3dOkmHVB7nYsp87Txezq8pJJ1-XlgP59cmeg38b5prrFvAt8hWjUqJL8sh2bhmQyInDVcmlHoUrlDUxZ8FUUp83vGCm44lEj747XtzaK823kBMog9yMp2q6Ps5Eni8Fpuck3WZJjeIXJH3NusONVrLFaU_TIClLimuIykHbGZfGsJgtRHvqvDXbFzfAC2UhBqJ-Vs0MAPiBbH9Q1sKywc9_iz7ZGHJ5N_54VahJdIyZ6AAl7ySoBHtR-heg02Q_Rszm0zOMrCbw_79uGQ6ngHeA7C8HJWZerxQAFaxHKz9tdd-QIklC1maXpCKZLJe_WKxUfbl5H9KRfzIm-mtCBJHITiWLzZCIvQn6yaa1xiGdjQo6E0R1tbA8hY-iu3wCW8kBEViKQZ981mFeKmfA35voetsiAhySbcNA-mErheX8k4XKROM6Vo2GF9sdrhtv_f0cwBB5oxaNpTfYfmTDson1HV9B2yUPn2YG79iap4wwLCsD86RlvoliNqG4snJOixOL23ukxETSLx2t-wLel37FRKwlCt5M0jYgb97NJmPQzhDTxZq2GuWVwrxizH_Xcm6-meK3Ibpnii4dHxqbdmIdzqNk3byhE2PSvnUEAz64Ua-mpz6b1F9msZI5YSgrI0OeenUG0OGt0ZFjGdJEV9gTvgtdN98MP2yRhFSJgOghjiAyZIF__V4vrpUG26fEUGuhRYK4Tbz_Yj3yNOfHM-EFxx4CAQ",
   "tag":"t0DH47gDrrecdoAFT8T-Bw"
}
```
