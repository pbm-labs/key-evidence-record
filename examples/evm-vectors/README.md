# evm-receipt-proof test vector

**TEST KEYS ONLY.** The witness keys, the block and the transaction were generated for this vector. This is not a public chain.

The bundle holds one Observation, one checkpoint, and one `evm-receipt-proof`. The proof is the canonical CBOR map in the spec: chain id, block hash, block header, transaction, receipt, receipt proof, receipts root. The transaction data is the ASCII `checkpointHash`. `trust/evm-block-hash` is the block hash a verifier must already trust.

```sh
python3 verifier/verify.py examples/evm-vectors
```

A pass means those bytes check out against that trusted block hash. It does not mean a public chain anchored a real checkpoint.
