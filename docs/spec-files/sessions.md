## Sessions

DIDComm messaging is stateless: any message can be processed with nothing but the recipient's keys and the DID documents it resolves. A **session** is an optional layer on top of that. Two parties set up shared state once, with the [Session Protocol](#session-protocol-10), and then exchange messages protected by that state. Sessions make it possible to use cryptography that the base protocol does not have, such as post-quantum key exchange with a ratchet, as long as both parties support it, and to exchange authenticated messages that are repudiable.

<span class="req" id="req-session-optional"></span>Support for sessions is OPTIONAL. An agent that does not implement sessions is fully conformant, and it never receives session messages, because a session only exists after both parties agree to it. <span class="req" id="req-session-baseline"></span>An agent that implements the Session Protocol MUST implement the [baseline session suite](./session-pqdr/), so that any two agents that support sessions can set one up.

### Concepts

- A **session suite** is a specification of the cryptography used inside a session: how the parties derive keys from the setup messages, how session messages are encrypted and decrypted, and the properties the result has. A suite is identified by a URI. See [Session Suites](#session-suites).
- A **member** is a party in a session. Each member takes part through its **parent DID**: the DID that sends and receives the setup messages.
- Each member has a **session DID**, a [`did:session`](./did-session/) DID that identifies it within one session. Session DIDs are created during setup and are resolvable only by the members of the session. A session DID document names no keys and does not name the parent DID. It contains the `DIDCommMessaging` service through which the member receives session messages.
- A **session message** is a DIDComm message protected by the session's suite. Its media type is `application/didcomm-session+cbor`. Inside it is an ordinary [plaintext message](#plaintext-message-structure) whose `from` is the sender's session DID and whose `to` contains the recipient's session DID.

The parent DIDs never appear in session messages. A party that loses its session state, or that does not want to use the session, can always fall back to ordinary DIDComm messages between the parent DIDs.

### Session Protocol 1.0

The [PIURI](#protocol-identifier-uri) of this protocol is:

    https://didcomm.org/session/1.0

The protocol has two roles: the **initiator**, which proposes a session, and the **responder**, which accepts or declines it. <span class="req" id="req-session-setup-authcrypt"></span>The `propose` and `accept` messages MUST be sent inside an authcrypt layer (authcrypt or anoncrypt(authcrypt)) from the sender's parent DID to the other party's parent DID, and a recipient MUST reject a `propose` or `accept` that did not arrive inside an authcrypt layer, and MUST NOT send any reply to it. Authcrypt authenticates each party's handshake data to the other, so suites do not need to authenticate the parties again. It also means that anyone who holds these two messages can prove that the two parent DIDs set up a session, though not what the session carried.

An agent advertises support for sessions with [Discover Features](#discover-features-protocol-20), by disclosing the protocol `https://didcomm.org/session/1.0`. Support for that protocol implies support for the baseline suite. An initiator learns whether the responder supports any other suite by offering it.

#### propose

The examples in this section are shown in the [JSON View](#json-view); suite parameters are byte strings, shown as `$bytes` objects.

```json
{
  "type": "https://didcomm.org/session/1.0/propose",
  "id": "5f0b4a2c-8b6e-4a0e-9f3a-1c2d3e4f5a6b",
  "from": "did:example:alice",
  "to": ["did:example:bob"],
  "skid": "did:example:alice#key-1",
  "created_time": 1797312000,
  "body": {
    "suites": [
      {
        "suite": "https://didcomm.org/session-suites/pqdr/1.0",
        "params": {"dh": {"$bytes": "<32 bytes>"}, "kem": {"$bytes": "<1184 bytes>"}}
      }
    ],
    "service": {
      "uri": "https://mediator.example/inbound",
      "accept": ["didcomm/v3"],
      "routingKeys": ["did:example:mediator"]
    }
  }
}
```

The `to` of a `propose` MUST contain exactly one DID: the responder's parent DID. The `from` of the `accept` is that DID.

- `suites` - REQUIRED. A non-empty array of suite offers, in the initiator's order of preference. Each offer is a map with `suite`, the suite URI, and `params`, a map whose contents the suite defines. A suite URI MUST NOT appear in more than one offer.
- `service` - REQUIRED. The `serviceEndpoint` value (a map, or an array of maps, as in [Service Endpoint](#service-endpoint)) through which the initiator will receive session messages. It becomes the service of the initiator's session DID document. It MUST contain only text strings, maps and arrays.

<span class="req" id="req-session-register-initiator"></span>The `propose` determines the initiator's session DID (see [did:session](./did-session/)). Before sending `propose`, the initiator MUST be ready to receive messages addressed to that DID at `service`; when `service` names a mediator, the initiator registers the session DID with the mediator first. If the proposal is declined or never accepted, the initiator deletes the session DID and its registration.

#### accept

```json
{
  "type": "https://didcomm.org/session/1.0/accept",
  "id": "b7e1c9d4-0a51-4c3e-8d2f-6e7a8b9c0d1e",
  "thid": "5f0b4a2c-8b6e-4a0e-9f3a-1c2d3e4f5a6b",
  "from": "did:example:bob",
  "to": ["did:example:alice"],
  "skid": "did:example:bob#key-1",
  "created_time": 1797312005,
  "body": {
    "suite": "https://didcomm.org/session-suites/pqdr/1.0",
    "params": {"dh": {"$bytes": "<32 bytes>"}, "ct": {"$bytes": "<1088 bytes>"}},
    "service": {
      "uri": "https://mediator.example/inbound",
      "accept": ["didcomm/v3"],
      "routingKeys": ["did:example:mediator"]
    }
  }
}
```

- `thid` - REQUIRED. The `id` of the `propose`.
- `suite` - REQUIRED. The URI of the accepted suite. <span class="req" id="req-session-accept-offered"></span>It MUST be the `suite` of one of the offers in the `propose`, and the initiator MUST reject an `accept` that names a suite it did not offer.
- `params` - REQUIRED. A map whose contents the accepted suite defines.
- `service` - REQUIRED. As in `propose`, for the responder's session DID.

<span class="req" id="req-session-register-responder"></span>The `propose` and the `accept` together determine the responder's session DID. Before sending `accept`, the responder MUST be ready to receive messages addressed to that DID at its `service`.

<span class="req" id="req-session-choose"></span>The responder chooses one offer whose suite it supports and whose `params` are valid for that suite; an offer whose `params` the suite rejects is treated as an offer of an unsupported suite. A responder that does not accept the proposal, because no offer is usable or for any other reason, replies with a [problem report](#problem-reports) whose `pthid` is the `id` of the `propose` and whose `code` is `e.p.session.declined`. It does not send `accept`.

<span class="req" id="req-session-accept-check"></span>The initiator MUST ignore an `accept` whose `thid` is not the `id` of a `propose` it sent and is waiting on, or whose `from` is not the parent DID it sent that `propose` to (or another form of the same DID); ignoring it leaves the proposal unchanged. If such an `accept` is otherwise invalid (it names a suite that was not offered, or the suite rejects its `params` or the key schedule fails), the initiator MUST abandon the proposal: it deletes the proposal and its session DID, as for a declined proposal, and MAY send an `e.p.session.failed` problem report (see [Session Problem Codes](#session-problem-codes)).

#### Establishing the session

<span class="req" id="req-session-transcript"></span>Both parties MUST compute the **session transcript hash** as follows, and suites MUST derive their keys from it:

    TH = SHA-256( encode( ["DIDComm session", propose.from, accept.from, propose.id, propose.body, accept.body] ) )

where `encode` is the deterministic CBOR encoding of [Encoding](#encoding), `propose.from` and `accept.from` are the parent DIDs of the initiator and the responder, as the exact text strings that appear in those messages (each authenticated by authcrypt; a DID with several forms, such as the long and short forms of `did:peer:4`, is hashed in the form that was sent), `propose.id` is a text string, and `propose.body` and `accept.body` are the decoded `body` maps of the two messages (re-encoding a received body produces the bytes that were sent, because the encoding is deterministic). The suite derives its keys from `TH` and the suite parameters, so that the keys depend on everything the two parties agreed. Including both parent DIDs binds the session to the two parties that authenticated the setup: a party that relays another party's setup messages under its own DID (an unknown key-share attack) causes the two victims to derive different keys.

The responder computes `TH` and its session state when it sends `accept`; the initiator, when it receives `accept`. From then on each member knows both session DIDs, the service of each, and the session state of the suite.

<span class="req" id="req-session-early"></span>The responder may send session messages as soon as it has sent `accept`, so the initiator can receive session messages for its session DID before the `accept` arrives. The initiator MAY retain such messages until it has processed the `accept`, and otherwise rejects them as described in [Receiving a Session Message](#receiving-a-session-message). Because an initiator need not retain them, a responder SHOULD NOT send session messages until the `accept` has been delivered to the initiator's endpoint, or until it receives a session message from the initiator.

#### close

```json
{
  "type": "https://didcomm.org/session/1.0/close",
  "id": "e3a1f0b2-7c4d-4e5f-8a9b-0c1d2e3f4a5b",
  "from": "did:session:Yq3d8VZb1mJ0kq7oLh4lX0gG1HcQyq8x0r1T2wE3n4M",
  "to": ["did:session:oK2c7UYa0lI9jp6nKg3kW9fF0GbPxp7w9q0S1vD2m3L"],
  "created_time": 1797315600,
  "body": {}
}
```

<span class="req" id="req-session-close"></span>A member ends a session by sending `close` as a session message. After sending or receiving `close`, a member MUST delete the session state and MUST NOT send further messages in the session; it SHOULD also remove the registration of its session DID from its mediator. A member MAY also end a session without telling the other member, by deleting its state.

### Session Messages

A session message is a [COSE_Encrypt0](https://www.rfc-editor.org/rfc/rfc9052#section-5.2) structure, tagged with CBOR tag 16, encoded according to [Encoding](#encoding). The tag distinguishes it from the other envelopes (tags 96 and 18), so a recipient can recognize a session message even on a transport that carries no media type. Its media type is `application/didcomm-session+cbor`.

<span class="req" id="req-session-envelope"></span>The protected header of a session message MUST contain:

- `typ` (label `16`): `application/didcomm-session+cbor`.
- `sid` (text label `"sid"`): the session DID of the recipient, as a text string.

The suite defines every other header parameter and the ciphertext. Only the recipient's session DID is visible to parties outside the session; suites MUST NOT put the sender's session DID, the parent DIDs, or unencrypted key material that identifies the sender in the clear.

The plaintext message inside a session message is an ordinary DIDComm plaintext message. <span class="req" id="req-session-plaintext"></span>It MUST contain a `from` header whose value is the sender's session DID, and a `to` header whose value is an array containing only the recipient's session DID. It MUST NOT contain `skid` or `from_prior`. Session DIDs are never rotated; a party that wants different DIDs sets up a new session.

A session message always contains a plaintext message; it does not contain other envelopes, and it is not placed inside other envelopes for the recipient. It is carried to the recipient by [routing](#routing-protocol-20) like any other message: the sender resolves the recipient's session DID, using the service from the setup messages, and wraps the session message in `forward` messages for the `routingKeys` of that service. <span class="req" id="req-session-next"></span>The `next` of the innermost `forward` MUST be the recipient's session DID.

#### Sending a Session Message

To send a plaintext message in a session, the sender sets `from` to its own session DID and `to` to the recipient's session DID, encrypts it with the suite, and routes the resulting session message as described above.

#### Receiving a Session Message

<span class="req" id="req-session-receive"></span>The recipient of a session message MUST process it as follows, and MUST reject it if any step fails:

1. Decode it according to [Encoding](#encoding), and verify that it is a COSE_Encrypt0 (tag 16) whose protected header contains `typ` `application/didcomm-session+cbor` and a `sid` that is a text string.
2. Find the established session in which `sid` is the recipient's own session DID. If there is none, reject the message (an initiator MAY instead retain it, as described in [Establishing the session](#establishing-the-session)). A message for a session that has been closed is rejected here.
3. Decrypt the message as the session's suite specifies. The suite authenticates the message as coming from another member of the session.
4. Decode the plaintext according to [Encoding](#encoding), and validate it against [Plaintext Message Structure](#plaintext-message-structure) and the [Plaintext Data Model](#plaintext-data-model).
5. Verify that `from` is the session DID of the member that the suite authenticated in step 3, that `to` is an array whose only element is `sid`, and that the message contains neither `skid` nor `from_prior`.
6. Apply the recipient rule for `expires_time` (see [Message Headers](#message-headers)). An expired session message is rejected without a problem report.

<span class="req" id="req-session-atomic"></span>When any step fails, the recipient MUST leave the session state as it was before step 1, including any change the suite made in step 3.

<span class="req" id="req-session-replies"></span>A session DID has no keys, so a message to a session DID can only be sent in its session. A reply to a session message (for example a trust ping response) MUST be sent in the same session, from the replying member's session DID.

The recipient of a message for an unknown session DID cannot tell who sent it, and so cannot report the problem. <span class="req" id="req-session-failed"></span>When a message for a session that the recipient holds is decrypted in step 3 but fails in step 4 or 5, the recipient MAY send a problem report with code `e.p.session.failed` and with `pthid` set to the `id` of the session's `propose`, as authcrypt from its parent DID to the other member's parent DID. The recipient MUST NOT send it when decryption fails in step 3: anyone who sees a session DID can send undecryptable messages to it, and must not be able to end the session that way. A member that receives this problem report SHOULD delete the session state, and can then set up a new session or send ordinary DIDComm messages.

<span class="req" id="req-session-reports"></span>The `e.p.session.declined` and `e.p.session.failed` problem reports MUST be sent inside an authcrypt layer (authcrypt or anoncrypt(authcrypt)) from the sender's parent DID to the other party's parent DID, with `pthid` set to the `id` of the session's `propose`. A recipient MUST act on one only if it arrived inside an authcrypt layer from the parent DID of the other party of the session or proposal identified by its `pthid`; it ignores any other. Problem reports about session messages are never sent inside the session, because a member that reports a failure cannot assume that the session still works. A member that sends `e.p.session.failed` deletes its own session state too.

Two parties MAY hold more than one session at a time, and a party MAY propose a new session while one is pending or active; each session is independent, identified by its session DIDs. A party that rotates its parent DID (see [DID Rotation](#did-rotation)) keeps its sessions: session messages never name parent DIDs, and session problem reports are sent to and accepted from the parent DID as rotated.

### Session Suites

<span class="req" id="req-session-suite-interface"></span>A session suite specification MUST define:

1. **Identifier**: the suite URI.
2. **Setup parameters**: the contents of `params` in an offer and in `accept`, and how each party validates the other's parameters.
3. **Key schedule**: how the session state of each member is derived from the parameters and the transcript hash `TH`.
4. **Message format**: the protected header parameters other than `typ` and `sid`, and the ciphertext of a session message.
5. **Sending and receiving**: how a member encrypts a plaintext message and decrypts a session message, including how the recipient determines which member sent it.
6. **Replay and ordering**: how a recipient detects a replayed message, and how it handles messages that arrive out of order or are lost.
7. **Members**: the number of members the suite supports. A suite that supports more than two members also defines how membership changes; this version of the Session Protocol defines only two-party setup.
8. **Early messages**: whether the initiator can send session messages before it receives `accept`, and how.
9. **Security properties**: confidentiality, sender authentication within the session, forward secrecy, post-compromise security, post-quantum properties, and repudiation.

The baseline suite is the [post-quantum hybrid double ratchet](./session-pqdr/), `https://didcomm.org/session-suites/pqdr/1.0`.

### Session Problem Codes

| Code | Meaning |
|---|---|
| `e.p.session.declined` | The responder does not accept the proposed session, for example because it supports none of the offered suites. |
| `e.p.session.failed` | An `accept`, or an authenticated message in the session, could not be processed. The session cannot continue. |

### Security and Privacy Considerations

- **Repudiation.** The baseline suite authenticates session messages with keys that both members hold, so a member cannot prove to a third party that the other member wrote a message. The setup messages are authcrypt, so the fact that two parent DIDs set up a session is provable.
- **Unlinkability.** Session DIDs are derived from random handshake data and do not name the parent DIDs. A mediator that delivers session messages learns the session DID, not the parent DID. However, a mediator that registers a session DID and a parent DID for the same client can link them; a party that wants to prevent this uses a separate mediation relationship for the session.
- **State.** Session state is secret key material. Losing it ends the session; copying it to another device breaks the guarantees of a ratcheting suite, since both copies would use the same keys.
