# Waystone and Wayscript vectors

[`vectors/waystone_p2mr_spending.json`](../vectors/waystone_p2mr_spending.json) follows these drafts:

| Draft | Version |
|---|---|
| Waystone | [BitcoinWaystone/bips #2](https://github.com/BitcoinWaystone/bips/pull/2), `e656aaba` |
| Wayscript | [BitcoinWaystone/bips #1](https://github.com/BitcoinWaystone/bips/pull/1), `4e627caf` |
| Schnorr on secp521r1 | [BitcoinWaystone/bips #3](https://github.com/BitcoinWaystone/bips/pull/3), `32ad5511` |
| SHRINCS (BIP 363) | [SHRINCS/shrincs-bip](https://github.com/SHRINCS/shrincs-bip), `996038b9` |

## Format

`vectors` is a list. Each entry is one input of one transaction:

| Field | Meaning |
|---|---|
| `id` | Unique name. Existing names do not change meaning |
| `tx` | The whole signed transaction, in hex, in network format |
| `prevouts` | The output that each input spends, in input order: `amountSats` and `scriptPubKey` in hex |
| `txinIndex` | The input to validate. The others only matter for the signature message |
| `valid` | The consensus verdict, assuming that Waystone and Wayscript are active |
| `error` | Only when invalid: why. Descriptive, since the drafts define no error names |
| `intermediary` | Sometimes, when valid: `sigMsg` (starting with the epoch byte `0x01`) and `sigHash` |
| `comment` | What the vector is about |

The verdict covers input validation only, not amounts, dust or standardness. All keys derive from
public strings.

## Coverage

Control blocks and undefined leaf versions, the annex, element size limits, key types, hash
types, the signature message, the signature operation budget, and the three signature schemes
alone and combined. All eight cases that the Wayscript draft asks for are included.

## How far to trust them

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
- BIP-360 and Waystone share the output type but not the leaf versions. The ten BIP-360 spend
  vectors with control byte `0xc1` are invalid under Waystone, and the outputs they spend need
  no signature there, because leaf version `0xc0` is undefined.
