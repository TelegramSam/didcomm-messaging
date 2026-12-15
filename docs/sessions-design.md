# DIDComm v3 Sessions: Design Record

Branch `v3_sessions` (from `v3`). This file records the decisions made for DIDComm sessions, the alternatives that were considered, and open questions with the answer currently assumed. Revisit the open questions before the design is final.

## Goals

- **Keep base DIDComm stateless.** Every message outside a session is processed as it is today, with no stored state. Sessions are an opt-in layer.
- **Allow cryptography that the base protocol does not have**: post-quantum key exchange with ratcheting, MLS, or any construction two parties both support.
- **Restore repudiation.** Authcrypt is non-repudiable; messages inside a session are authenticated with shared keys, so either member could have produced them.

## Decisions

| # | Decision | Alternatives considered |
|---|---|---|
| D1 | **Sessions are optional.** An agent that only does stateless DIDComm is fully conformant. An agent that supports sessions MUST implement the baseline suite. | Sessions mandatory for all agents (rejected: excludes simple and constrained devices). |
| D2 | **A protocol sets sessions up**: Session Protocol 1.0, `https://didcomm.org/session/1.0`, with messages `propose`, `accept` and `close`. A decline is a problem report. | A new envelope type negotiated in DID documents; a header on ordinary messages. |
| D3 | **Each member gets its own `did:session` DID** in each session. `from` and `to` inside a session name these DIDs. | One DID per session with members as fragments (rejected: plaintext `from` cannot carry a fragment); opaque session id in the envelope with parent DIDs in `from`/`to`; a fresh `did:peer` per session. |
| D4 | **`did:session` is derived from a hash of the setup messages** available when the member creates it: the initiator's from the proposal, the responder's from the proposal and its acceptance. It is self-certifying and needs no registry. Only members can resolve it. | Document carried in setup, DID = hash of document (did:peer:4 style); random id plus local state. |
| D5 | **Session DIDs are registered at mediators** (the existing mediator coordination, e.g. recipient-update). Forwards name the session DID as `next`. The mediator never sees the parent DID in session traffic. | Route via the parent DID (rejected: mediator links session traffic to the parent); suite-defined delivery. |
| D6 | **Normal DIDComm plaintext inside a session**, so every existing protocol works unchanged. | Trimmed plaintext without `from`/`to`. |
| D7 | **The spec defines the envelope, the protocol and a suite interface, plus one mandatory baseline suite.** Other suites are specified elsewhere. | Interface only; a closed list of suites. |
| D8 | **Baseline suite: a post-quantum hybrid double ratchet.** X25519 + ML-KEM-768 in the handshake, then the Signal Double Ratchet over X25519 with AES-256-GCM. Messages are authenticated with symmetric keys, so they are deniable. | MLS (RFC 9420): native groups, but needs an ordering service for commits. Hybrid KEM + symmetric ratchet only: simplest, but no post-compromise healing. |
| D9 | **Setup messages are authcrypt between the parent DIDs.** Anyone holding them can prove the two DIDs set up a session; the session's contents stay deniable. Authcrypt already authenticates the handshake, so the suite needs no separate authentication step. | Deniable setup (anoncrypt + X3DH-style authentication with DID keyAgreement keys); suite decides. |
| D10 | **Only the recipient's session DID is visible** in a session envelope. The sender's identity is implied by the session and the ratchet header is encrypted. | Session DIDs and ratchet header in the clear; suite decides. |
| D11 | **Bound, parent private.** Setup authenticates each member against its parent DID, but the `did:session` document does not name the parent DID. | Always bound and named; optional binding (anonymous members). |
| D12 | **Lifecycle: explicit `close`; on failure, a problem report to the peer's parent DID, then fall back** to base DIDComm or a new session. | Expiry fixed at setup; rekeying in place. |
| D13 | **Sending before a reply is allowed when the suite supports it.** The baseline suite does not (setup is propose then accept). | Always interactive; always asynchronous via prekeys. |
| D14 | **Groups are deferred.** The baseline suite is two-party; the envelope, the DID scheme (one DID per member) and the suite interface do not assume two members. | Groups from the start; pairwise only forever. |
| D15 | **Written as a Sessions section of the DIDComm spec plus two companion documents**: the `did:session` method and the baseline suite. | Everything in the main spec; one separate sessions spec. |
| D16 | **A session envelope is a DIDComm message with its own media type**, `application/didcomm-session+cbor`, carried inside `forward` like any other. It is not nested inside anoncrypt or authcrypt. | An extra anoncrypt layer to the recipient (rejected: adds size and hides nothing the header encryption does not). |

## How the pieces fit

```
Alice (did:A)                                         Bob (did:B)
  | -- propose (authcrypt did:A -> did:B) --------------> |   suites + handshake data + Alice's session service
  | <------------- accept (authcrypt did:B -> did:A) ---- |   chosen suite + handshake data + Bob's session service
  |                                                       |
  |   both now hold: did:session:a (Alice), did:session:b (Bob), ratchet state
  |                                                       |
  | -- session envelope (to did:session:b) -------------> |   inside forward, via Bob's mediator
  | <------------- session envelope (to did:session:a) -- |
  | -- close (inside the session) ----------------------> |
```

## Open questions (best guesses in use)

Each question lists the options and the one chosen for now.

1. **Post-quantum protection of the ratchet.** The baseline mixes ML-KEM into the handshake only (as Signal's PQXDH does). Recorded traffic stays safe from a future quantum computer, but healing after a state compromise relies on X25519.
   - Options: (a) handshake only; (b) a KEM step in every DH ratchet step (+2.3 KB on each turn of the conversation); (c) a sparse PQ ratchet like Signal's SPQR.
   - **Best guess: (a)**, with (b) or (c) as a later suite version.
2. **Header encryption keys.** The ratchet header is encrypted under a fixed key per direction, derived at setup.
   - Options: (a) fixed per-direction header keys; (b) ratcheting header keys as in the Signal header-encryption variant (trial decryption, next-header keys).
   - **Best guess: (a)**. It hides the header from mediators and other observers, which is the goal; (b) also protects headers after a state compromise, at the cost of much more complexity.
3. **Suite discovery.** Supporting `https://didcomm.org/session/1.0` (discoverable with discover-features) implies support for the baseline suite. Other suites are found by offering them in `propose`.
   - Options: (a) as described; (b) a new discover-features feature type for suites.
   - **Best guess: (a)**.
4. **Message nesting inside a session.** A session envelope always contains a plaintext message.
   - Options: (a) plaintext only; (b) also allow a signed message inside, for non-repudiable messages within a session.
   - **Best guess: (a)**. A party that needs a non-repudiable message can send it outside the session.
5. **Unknown session DIDs.** A recipient that receives an envelope for a session DID it does not hold cannot tell who sent it.
   - Options: (a) drop silently; (b) reply through the mediator.
   - **Best guess: (a)**. Senders learn about a lost session only if the peer sends a problem report or a new proposal.
6. **Messages that arrive before the accept.** The responder can send as soon as it has sent `accept`, so its first session messages can overtake the accept.
   - Options: (a) the initiator MAY hold them until the accept arrives; (b) the responder MUST wait for an initiator message first.
   - **Best guess: (a)**.
7. **`did:session` identifier encoding.**
   - Options: (a) base64url of SHA-256 (43 characters); (b) multibase/multihash like did:peer:4.
   - **Best guess: (a)**: shortest, and implementations already have base64url.
8. **Problem codes.**
   - Options: new codes under `e.p.session.*`; reuse existing codes.
   - **Best guess:** `e.p.session.declined` (no acceptable suite, or the responder declines) and `e.p.session.failed` (a session message could not be processed).
9. **Linking at the mediator.** A member that registers its session DID with the same mediator connection it uses for its parent DID lets that mediator link the two.
   - Options: (a) note it as a privacy consideration; (b) require a separate mediation relationship per session.
   - **Best guess: (a)**.
10. **Session lifetime.** No expiry and no rekeying in this version (D12).
    - Options: (a) none; (b) an optional `expires_time` in `propose`.
    - **Best guess: (a)**.
