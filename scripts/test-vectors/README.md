# Appendix C test vector generator

Appendix C of the spec is generated, never hand-edited.

```
pip install cryptography
python gen_cbor.py ../../docs/spec-files/appendix.md vectors.json     # keys from Appendix A
python splice_cbor.py ../../docs/spec-files/appendix.md vectors.json  # rewrites Appendix C
```

- `dcbor.py`: deterministic CBOR encoder/decoder and diagnostic notation.
- `jose.py`: key helpers (JWK parsing, ECDH, ephemeral keys).
- `gen_cbor.py`: builds every example; random values differ on each run.
- `splice_cbor.py`: writes diagnostic notation, JSON views and hex into Appendix C.

Run the conformance suite's oracle `check_appendix.py` afterwards to confirm the
new vectors verify independently.
