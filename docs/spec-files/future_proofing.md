## Future-Proofing

### Versioning

This version of the standard is known as "DIDComm v3". It follows [DIDComm v2](https://identity.foundation/didcomm-messaging/spec/v2.1), which used JSON and JOSE, and a [v1 generation of DIDComm specs](https://github.com/hyperledger/aries-rfcs/blob/master/concepts/0005-didcomm/README.md) incubated under the Hyperledger Aries project umbrella. DIDComm v3 keeps the plaintext message model, routing, and protocols of v2, but encodes all messages in deterministic CBOR, uses COSE envelopes, and replaces ECDH-1PU authenticated encryption with ESSR.

Future evolutions of the spec will follow [semver](https://semver.org) conventions. Minor updates that add features without breaking compatibility will carry a minor version number update: 2.1, 2.2, and so forth. Breaking changes will prompt a major version change.

### Extensions

The general mechanism for DIDComm extensibility is the development of DIDComm protocols. In the case where extensibility requires a modification to the base DIDComm spec itself, a DIDComm extension is to be used. An extension adds a self-contained set of conventions or features. Support for DIDComm extensions is optional.

Each DIDComm extension is described in a specification of its own. Software that implements a DIDComm Extension in addition to the DIDComm spec will indicate so via link to the extension spec.

### Future Work

#### Additional Encodings

DIDComm messages are CBOR encoded (based on the COSE family of specs) at the encryption, signature, and content level. Future encodings MUST specify a deterministic and reliable method for indicating the alternative encoding used, such as a distinct media type and profile.

During the development of DIDComm v2, the community discussed switching to CBOR as a primary encoding format, but deferred it because of the relative maturity of JSON related standards and the cost of switching late in spec development. DIDComm v3 makes that switch: COSE is now a mature standard, CBOR carries binary data without base64 overhead, and the [JSON View](#json-view) preserves the convenience of reading and writing plaintext messages as JSON.

#### Sessions

[Sessions](#sessions) are defined in this version, with a two-party baseline suite. Future work includes suites for groups (for example based on MLS), and a baseline suite version whose ratchet also uses post-quantum key encapsulation, for post-compromise security against a quantum adversary.

### Beyond Messaging

This is a DIDComm _messaging_ spec. Security, privacy, routing, and metadata concepts from this spec could be adapted to other communication styles, including multicast/broadcast and streaming. This will create sister specs to DIDComm Messaging, rather than evolving DIDComm Messaging itself. 

### Post-Quantum Crypto

The designers of DIDComm are aware that DIDComm's cryptographic methods will need to be upgraded when quantum computing matures. This is because DIDComm makes heavy use of asymmetric elliptic curve mechanisms that depend on the discrete logarithm problem; this computational hardness is known to be vulnerable to a quantum computer that can run Shor’s algorithm. Similar risks will drive upgrades to TLS, Ethereum, Bitcoin, and many other systems that are considered highly secure today.

Some modest preparations for quantum-resistant DIDComm have already begun. DIDComm is able to use arbitrary DID methods, which should allow approaches that are quantum-secure without changing the general pattern of DIDComm's interaction with key management technology.

Libraries that provide quantum-resistant algorithms for signing and encryption are now available, but research is needed to determine which approaches are worthy of broad adoption. This is the subject of [an ongoing project sponsored by NIST](https://csrc.nist.gov/projects/post-quantum-cryptography), and of [a similar project in the EU](https://www.tno.nl/en/about-tno/news/2021/2/quantum-flagship-silicon-spin-qubits-platform/).

We expect to update the DIDComm Messaging spec as these projects release mature recommendations and the cryptographic libraries they vet achieve adoption.