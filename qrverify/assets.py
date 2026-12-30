#!/usr/bin/env python3
"""Run the P2MR entries of a Bitcoin Core style script_assets_test file.

Written for src/test/data/pq_script_assets.json of the Hashcover branch
(https://github.com/bitcoin-hashcover/bitcoin, branch p2mr-checkshrincs). Only entries whose
"requires" is exactly ["P2MR"], with the P2MR flag set, are run, by verdict. Entries that need
another deployment, such as CHECKSHRINCS, or that test P2MR before activation are counted as
out of scope and never as agreement.

Usage:
    python -m qrverify.assets pq_script_assets.json [--verbose]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import p2mr
from .tx import Reader, Tx


def run_entry(entry: dict, kind: str) -> tuple:
    prevouts = []
    for raw in entry["prevouts"]:
        r = Reader(bytes.fromhex(raw))
        amount = r.u64()
        prevouts.append((amount, r.varbytes()))
    tx = Tx.parse(bytes.fromhex(entry["tx"]))
    tx.vin[entry["index"]].witness = [bytes.fromhex(w) for w in entry[kind]["witness"]]
    try:
        p2mr.validate_input(tx, entry["index"], prevouts)
        return "success", ""
    except p2mr.ValidationError as e:
        return "failure", str(e)
    except p2mr.Unsupported as e:
        return "unsupported", str(e)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("path", type=Path)
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    entries = json.loads(a.path.read_text())
    ran, agree, skipped = 0, 0, 0
    for entry in entries:
        if entry["requires"] != ["P2MR"] or "P2MR" not in entry["flags"].split(","):
            skipped += 1
            continue
        for kind in ("success", "failure"):
            if kind not in entry:
                continue
            got, why = run_entry(entry, kind)
            ran += 1
            agree += got == kind
            if got != kind or a.verbose:
                mark = "ok  " if got == kind else "DIFF"
                print(f"{mark} {entry['comment']}: expected {kind}, got {got} {why}".rstrip())
    print(f"{agree}/{ran} P2MR verdicts agree; {skipped} of {len(entries)} entries out of scope")
    return 0 if ran and agree == ran else 1


if __name__ == "__main__":
    sys.exit(main())
