## Abstract

The `did:session` DID method identifies a member of a [DIDComm session](../#sessions). A session DID is created during the [Session Protocol](../#session-protocol-10) setup, is derived from the setup messages, and can be resolved only by the members of the session, from the setup messages they hold. Its DID document contains no keys and does not name the member's other DIDs: it holds only the service through which the member receives session messages.

## Status

Editor's draft, part of the DIDComm v3 sessions work. Companion to the [DIDComm Messaging specification](../).

## DID Syntax

    did-session = "did:session:" session-id
    session-id  = 43 base64url-char
    base64url-char = ALPHA / DIGIT / "-" / "_"

The `session-id` is the [base64url](https://www.rfc-editor.org/rfc/rfc4648#section-5) encoding, without padding, of a 32-byte SHA-256 digest.

## Creating Session DIDs

<span class="req" id="req-did-session-derive"></span>Session DIDs are created by the Session Protocol, and members MUST compute them exactly as follows. Let `propose` and `accept` be the setup messages of a session, and `encode` the deterministic CBOR encoding of the DIDComm specification's [Encoding](../#encoding) rules. `propose.id` is a text string, and `propose.body` and `accept.body` are the decoded `body` maps of the messages.

<span class="req" id="req-did-session-initiator"></span>The initiator's session DID is:

    "did:session:" || base64url( SHA-256( encode( ["did:session", propose.id, propose.body] ) ) )

<span class="req" id="req-did-session-responder"></span>The responder's session DID is:

    "did:session:" || base64url( SHA-256( encode( ["did:session", propose.id, propose.body, accept.body] ) ) )

Each DID depends only on the messages that exist when its member creates it, so the initiator knows its session DID before it sends `propose`, and the responder knows its own before it sends `accept`. Each member can register its session DID with its mediator before any message is sent to it.

Because `propose.body` contains fresh handshake data, two sessions never share a session DID.

## DID Document

<span class="req" id="req-did-session-document"></span>The DID document of a session DID is constructed from the setup message that created it (`propose` for the initiator, `accept` for the responder):

```json
{
  "id": "did:session:Yq3d8VZb1mJ0kq7oLh4lX0gG1HcQyq8x0r1T2wE3n4M",
  "service": [
    {
      "id": "did:session:Yq3d8VZb1mJ0kq7oLh4lX0gG1HcQyq8x0r1T2wE3n4M#didcomm",
      "type": "DIDCommMessaging",
      "serviceEndpoint": "<the body's service value, unchanged>"
    }
  ]
}
```

The `serviceEndpoint` is the `service` value of the setup message body. The Session Protocol requires it to contain only text strings, maps and arrays, so its [JSON View](../#json-view) is the same value; a resolver that returns a JSON document uses that view. The document contains no verification methods. Messages addressed to a session DID are protected by the session's suite, not by keys in a DID document, so a sender never encrypts to a session DID with anoncrypt or authcrypt.

## Operations

- **Create**: by the Session Protocol, as above. There is no registry.
- **Read (resolve)**: <span class="req" id="req-did-session-resolve"></span>a member of the session resolves a session DID of that session to the document above, from the setup messages it holds. Anyone else cannot resolve it, and a resolver that does not hold the session MUST return a `notFound` error.
- **Update**: not supported. A party that needs a different service sets up a new session.
- **Deactivate**: by the Session Protocol `close` message, or when a member deletes the session state. A deactivated session DID cannot be resolved.

## Security and Privacy Considerations

- A session DID is self-certifying: a member that holds the setup messages can recompute it and check that it matches.
- A session DID reveals nothing about the member's parent DID. The setup messages, which are authcrypt between the parent DIDs, are what link the two; members hold them, outsiders do not.
- The service in the document is chosen by the member. A member that wants its session traffic to be unlinkable from its other traffic at the mediator uses a mediation relationship that is not also used by its parent DID.
