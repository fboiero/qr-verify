# QR-Audit

```bash
python -m qraudit examples/utxos.csv --revealed examples/revealed.txt --json report.json
```

Input is a CSV of `outpoint,value_sats,address_or_script[,label]` and, optionally, a list of
addresses or scripts that have already been spent from. Output classifies each coin as
`structural` (P2PK, bare multisig, P2TR key path), `reuse` (hash-locked but already revealed),
`hidden` (never revealed, or P2MR), `n/a` or `unknown`, and orders migration by exposure and
value. Nothing leaves the machine.
