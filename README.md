# QR-Verify

Independent validation of Bitcoin's post-quantum proposals: executable specifications written
from the BIP texts, spend vectors, and the checks that compare them with other code.
Developed at UTN-FRVM, Argentina. Pure Python, no dependencies. MIT licensed.

| Proposal | What is here | Checked against |
|---|---|---|
| **Waystone and Wayscript** (drafts, 30 December 2026) | P2MR and Wayscript validator, [317 spend vectors](vectors/waystone_p2mr_spending.json) | Two other implementations ran the first 102 vectors ([details](docs/waystone.md)) |
| **BIP 363, SHRINCS** (draft) | Verifier and test signer | The published fingerprints of the draft's own vectors |
| **Schnorr on secp521r1** (draft) | Verifier | The draft's own vectors |
| **BIP 360, P2MR** | Spend validator and conformance run | The BIP's vectors and reference code ([details](docs/bip360.md)) |

The repository also has [QR-Audit](docs/qraudit.md), a local tool that lists which coins of a
wallet have an exposed public key.

## Use the Waystone vectors

The vectors are one JSON file with complete transactions, so any language can read them.
[docs/waystone.md](docs/waystone.md) describes the format, what is covered and what is not.
To check them with this validator, from a clone:

```bash
python -m qrverify.waystone_vectors
```

They are unofficial. If your implementation disagrees with one, please open an issue.

## Run the checks

```bash
pip install pytest
python -m pytest tests            # about a minute
python -m qrverify.conformance    # BIP-360, about 20 s
```

`pip install .` installs the `qrverify` and `qraudit` packages without the vendored vectors, so
the commands above need a clone.

## Why an independent validator

Each validator is written from the specification text and not from the reference code. When the
two agree, that is evidence that the text is clear and that the code follows it. When they do
not, one of the three has a problem. That is how the empty-leaf case of BIP 360 came up
([bitcoin/bips #2420](https://github.com/bitcoin/bips/pull/2420)).

The code was developed with AI assistance. The tests, the comparisons above and the mutation
runs (each rule is broken on purpose to see that a vector notices) are there so that nobody has
to take it on trust.

## Limits

- Consensus rules only: no policy, no networking, no wallet.
- An opcode that is not modelled raises `Unsupported`. A verdict is never a guess.
- Not constant time. `qrverify/shrincs_signer.py` signs with public test keys only and keeps no
  state: never use it for funds.

Vendored material in `third_party/` keeps its own license: BSD-3-Clause for BIP-360, CC0-1.0 or
MIT for the secp521r1 vectors and the SHRINCS vector inputs.
