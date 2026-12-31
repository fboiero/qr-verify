# QR-Verify and QR-Audit

Open tooling for Bitcoin's post-quantum transition, developed at UTN-FRVM. MIT licensed.
Vendored material in `third_party/` keeps its own license: BSD-3-Clause for BIP-360, CC0-1.0 or
MIT for the secp521r1 vectors and the SHRINCS vector inputs.

| Tool | What it does | Status |
|---|---|---|
| `qrverify` | Independent executable specification of BIP-360 (P2MR) spend validation, plus a conformance run against the official vectors and the BIP's reference implementation | Prototype, all checks passing |
| `qrverify.waystone` | The same for the P2MR and Wayscript rules of the Waystone drafts, with 130 unofficial spend vectors in `vectors/` | Draft: unofficial; two other implementations have run the first 102 vectors (see below) |
| `qraudit` | Local quantum-exposure audit of a wallet's or custodian's UTXOs, with a migration order | Prototype |

## Why an independent validator

BIP-360's Python reference implementation builds P2MR outputs and control blocks but does
not validate spends. The spending vectors (signed transactions and 11 invalid spends) had no
independent Python checker. `qrverify` is written from the specification text (BIP-360
"Script Validation", BIP-341/342 signature message, BIP-340 Schnorr), not from the
reference code, so agreement between the two is evidence, not an echo.

## Conformance results (BIP-360 v0.13.0, bitcoin/bips `c1adae92`)

`python -m qrverify.conformance --trees 300` (full output in `results/2026-12-14_conformance.json`):

| Check | Result |
|---|---|
| Valid spending vectors: input validates and leaf hash, Merkle root, control block, signature message and sighash all match | 12/12 |
| Invalid spending vectors rejected with the vector's own error | 11/11 |
| Construction vectors: each control block commits to the expected root | 16/16 |
| Differential vs reference implementation on 300 random script trees (depth up to 16, leaf versions 0xC0 and future ones) | 566/566 leaves agree |
| Single-bit flips of every witness element of every valid vector input | 44,232/44,232 rejected |
| Control-block size boundaries (m = 0..129, off-by-one lengths) | 133/133 |

### Finding: empty leaf scripts

The reference implementation refused 171 of the 300 random trees with
`tapleaf_hash: script is required`: it will not build a leaf whose script is empty. The
specification's validation rules set no minimum script size, and an empty tapscript leaf is
spendable with any single truthy stack element (`tests/test_p2mr.py::
test_finding_empty_leaf_script_valid_under_spec_but_refused_by_reference` builds and validates
such a spend). Construction and validation therefore disagree on which trees exist. This is
not a consensus bug, but the BIP should either allow empty leaves in its reference code or
state that wallets must never create them, since such a leaf is anyone-can-spend once the
tree is known.

Status: the reference code accepts empty leaf scripts since bitcoin/bips #2387 (merged
16 December 2026). bitcoin/bips #2420 proposes specification text, spend vectors and
detection for them. The table above is for `c1adae92`, before that change.

## Waystone and Wayscript drafts (30 December 2026)

`qrverify/waystone.py` follows BitcoinWaystone/bips #2 (`e656aaba`) and #1 (`4e627caf`).
Both drafts say their test vectors are still to come.
`vectors/waystone_p2mr_spending.json` holds 130 spends (57 valid, 73 invalid) that cover leaf
versions, control blocks, the annex, element limits, key types, hash types, the signature
message and the signature operation budget.

- **Unofficial.** The generator and the validator compute the signature message separately,
  but one author wrote both.
- **Run by others.** On 31 December 2026 jakob-btc reported running the vectors of `818f226`
  against an experimental Waystone C++ verifier and DFX's TypeScript implementation
  ([comment](https://github.com/BitcoinWaystone/bips/pull/1#issuecomment-8257364121)). Both
  agreed on 101 of 102. The other one, `p2mr_empty_witness`, used the witness format with
  every witness empty, which BIP 144 does not allow; it was fixed in `98e47ca`, and the report
  says both then match all 102. We have not reproduced those runs. The 28 SHRINCS vectors came
  later, and no other implementation has run them yet.
- `tests/test_waystone.py` breaks 66 rules of the validator, one at a time, and requires at
  least one vector to change its verdict each time.
- secp256k1, secp521r1 and SHRINCS signatures are verified, and so are their hybrids. The
  secp521r1 code passes the vectors of its draft (BitcoinWaystone/bips #3, `32ad5511`).
- The SHRINCS verifier and the signer that makes the vectors are written from the text of BIP 363
  (SHRINCS/shrincs-bip at `996038b9`). That repository publishes only the SHA-256 of its two
  vector files. `tests/test_shrincs.py` builds both files with our signer and gets the same
  hashes, so key generation and signing match it byte for byte. Those files hold valid
  signatures only; the invalid cases here are our own reading of the text.
- All eight cases that the Wayscript draft asks for are covered. The hybrid ones use `0x03`.
- BIP-360 and Waystone share the output type but not the leaf versions. The ten BIP-360 spend
  vectors with control byte `0xc1` are invalid under Waystone, and the outputs they spend need
  no signature there, because leaf version `0xc0` is undefined.

```bash
python -m qrverify.waystone_vectors vectors/waystone_p2mr_spending.json
```

## Scope and limits

`qrverify` models the P2MR commitment layer completely and a tapscript subset: data pushes,
`OP_0`..`OP_16`, `OP_CHECKSIG` and `OP_CHECKSIGADD` with 32-byte BIP-340 keys, `OP_NUMEQUAL`,
`OP_RETURN`, `OP_SUCCESSx` and future leaf versions, under the BIP-342 limits on element size,
stack size and signature opcodes. Any other opcode raises `Unsupported` instead of guessing. The BIP-340
code is verification-only and not constant time. `qrverify/shrincs_signer.py` signs with public test
keys only: it keeps no state and must never be used for funds.

## QR-Audit

```bash
python -m qraudit examples/utxos.csv --revealed examples/revealed.txt --json report.json
```

Input is a CSV of `outpoint,value_sats,address_or_script[,label]` and, optionally, a list of
addresses or scripts that have already been spent from. Output classifies each coin as
`structural` (P2PK, bare multisig, P2TR key path), `reuse` (hash-locked but already revealed),
`hidden` (never revealed, or P2MR), `n/a` or `unknown`, and orders migration by exposure and
value. Nothing leaves the machine.

## Running

```bash
python -m pytest tests            # 120 tests, about a minute
python -m qrverify.conformance    # full run, about 20 s
python -m qrverify.assets pq_script_assets.json  # P2MR entries of the Hashcover Core vectors
scripts/refresh_bip360.sh <commit>  # re-vendor the BIP-360 material at another commit
```
