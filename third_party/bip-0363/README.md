`vector_inputs.json` holds the inputs of the test vectors of the SHRINCS draft (BIP 363) and the
SHA-256 fingerprints of the two CSV files they produce, copied from `tools/gen_test_vectors.py`
and `vectors/*.fp` of https://github.com/SHRINCS/shrincs-bip at
`996038b9`. License: CC0-1.0 OR MIT.

The CSV files themselves are not published there. `tests/test_shrincs.py` builds them with this
repository's own signer and compares the fingerprints.
