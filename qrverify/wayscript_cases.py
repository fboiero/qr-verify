"""Script cases for the Wayscript vectors: every opcode, the large-element table and Miniscript.

Each case is (name, script, initial stack, error, comment). Nothing here uses the validator:
expected results are written out by hand and checked by the scripts themselves.
"""

from __future__ import annotations

import hashlib

NAMES = """
61 NOP 63 IF 64 NOTIF 65 VERIF 66 VERNOTIF 67 ELSE 68 ENDIF 69 VERIFY 6a RETURN 6b TOALTSTACK 6c FROMALTSTACK
6d 2DROP 6e 2DUP 6f 3DUP 70 2OVER 71 2ROT 72 2SWAP 73 IFDUP 74 DEPTH 75 DROP 76 DUP 77 NIP 78 OVER 79 PICK
7a ROLL 7b ROT 7c SWAP 7d TUCK 82 SIZE 87 EQUAL 88 EQUALVERIFY 8b 1ADD 8c 1SUB 8f NEGATE 90 ABS 91 NOT
92 0NOTEQUAL 93 ADD 94 SUB 9a BOOLAND 9b BOOLOR 9c NUMEQUAL 9d NUMEQUALVERIFY 9e NUMNOTEQUAL 9f LESSTHAN
a0 GREATERTHAN a1 LESSTHANOREQUAL a2 GREATERTHANOREQUAL a3 MIN a4 MAX a5 WITHIN a6 RIPEMD160 a7 SHA1 a8 SHA256
a9 HASH160 aa HASH256 ab CODESEPARATOR ac CHECKSIG ad CHECKSIGVERIFY ae CHECKMULTISIG af CHECKMULTISIGVERIFY
b0 NOP1 b1 CLTV b2 CSV b3 NOP4 b9 NOP10 ba CHECKSIGADD
""".split()
CODE = {name: bytes.fromhex(code) for code, name in zip(NAMES[::2], NAMES[1::2])}


def num(n: int) -> bytes:
    """Minimal script number."""
    if n == 0:
        return b""
    raw = abs(n).to_bytes((abs(n).bit_length() + 7) // 8, "little")
    if raw[-1] & 0x80:
        raw += b"\x00"
    return raw[:-1] + bytes([raw[-1] | (0x80 if n < 0 else 0)])


def asm(*parts) -> bytes:
    """Opcode names, integers and byte strings (pushes) to a script."""
    out = b""
    for part in parts:
        if isinstance(part, str):
            out += b"".join(CODE[name] for name in part.split())
        elif isinstance(part, int) and 1 <= part <= 16:
            out += bytes([0x50 + part])
        else:
            data = num(part) if isinstance(part, int) else part
            if data == b"\x81":
                out += b"\x4f"
            elif len(data) <= 75:
                out += bytes([len(data)]) + data
            elif len(data) <= 255:
                out += b"\x4c" + bytes([len(data)]) + data
            else:
                out += b"\x4d" + len(data).to_bytes(2, "little") + data
    return out


def expect(*items) -> bytes:
    """Consume the stack, which must be exactly ``items`` from bottom to top, and leave true."""
    return asm("DEPTH", len(items), "EQUALVERIFY", *(x for e in reversed(items) for x in (e, "EQUALVERIFY")), 1)


LARGE = "large element read or copied"
SHORT = "not enough stack elements"
VERIFY = "verify failed"
BIG = b"\x01" * 521
FALSE_BIG = bytes(521)
A, B, C, D, E, F = (bytes([x]) * 2 for x in b"\x11\x12\x13\x14\x15\x16")


def cases() -> list:
    out: list = []

    def add(name, script, stack, error, comment):
        out.append((name, script, list(stack), error, comment))

    # --- Moving and copying small elements ------------------------------------------------------
    for op, before, after in (
        ("DROP", (A, B), (A,)),
        ("2DROP", (A, B, C), (A,)),
        ("NIP", (A, B, C), (A, C)),
        ("SWAP", (A, B, C), (A, C, B)),
        ("2SWAP", (A, B, C, D), (C, D, A, B)),
        ("ROT", (A, B, C), (B, C, A)),
        ("2ROT", (A, B, C, D, E, F), (C, D, E, F, A, B)),
        ("DUP", (A, B), (A, B, B)),
        ("2DUP", (A, B), (A, B, A, B)),
        ("3DUP", (A, B, C), (A, B, C, A, B, C)),
        ("OVER", (A, B), (A, B, A)),
        ("2OVER", (A, B, C, D), (A, B, C, D, A, B)),
        ("TUCK", (A, B, C), (A, C, B, C)),
        ("TOALTSTACK TOALTSTACK FROMALTSTACK", (A, B, C), (A, B)),
        ("DEPTH", (A, B), (A, B, 2)),
        ("SIZE", (A, B), (A, B, 2)),
        ("IFDUP", (A, b"\x80"), (A, b"\x80")),
    ):
        name = "op_" + ("altstack" if "ALT" in op else op.lower())
        add(name, asm(op) + expect(*after), before, None, f"OP_{op.replace(' ', ' OP_')}: {len(before)} elements before, {len(after)} after")
    add("op_ifdup_true", asm("IFDUP") + expect(A, B, B), (A, B), None, "OP_IFDUP copies a true element")
    add("op_pick", asm(2, "PICK") + expect(A, B, C, A), (A, B, C), None, "OP_PICK copies the third element from the top")
    add("op_roll", asm(2, "ROLL") + expect(B, C, A), (A, B, C), None, "OP_ROLL moves the third element from the top")
    for op in ("PICK", "ROLL"):
        add(f"op_{op.lower()}_beyond_the_stack", asm(3, op) + expect(B, C, A), (A, B, C), SHORT, "there are only three elements under n")
        add(f"op_{op.lower()}_negative", asm(-1, op) + b"\x51", (A, B, C), SHORT, "n is negative")
    for op, n in (("2SWAP", 3), ("ROT", 2), ("2ROT", 5), ("3DUP", 2), ("2OVER", 3), ("TUCK", 1), ("NIP", 1), ("OVER", 1),
                  ("FROMALTSTACK", 1), ("WITHIN", 2)):
        add(f"op_{op.lower()}_too_few", asm(op, *["2DROP"] * 3, 1), [b"\x01"] * n, SHORT, f"OP_{op} with {n} element{'s' * (n > 1)} on the stack")

    # --- Large elements: the table of the draft ---------------------------------------------------
    sized = asm("SIZE", 521, "EQUALVERIFY DROP")
    for op, before, tail in (
        ("2DROP", (A, BIG, BIG), expect(A)),
        ("NIP", (A, BIG, C), expect(A, C)),
        ("2SWAP", (BIG, BIG, BIG, BIG), sized * 4 + b"\x51"),
        ("ROT", (BIG, BIG, BIG), sized * 3 + b"\x51"),
        ("2ROT", (BIG,) * 6, sized * 6 + b"\x51"),
        ("TOALTSTACK FROMALTSTACK", (A, BIG), sized + expect(A)),
        ("DEPTH", (A, BIG), asm(2, "EQUALVERIFY") + sized + expect(A)),
    ):
        name = "altstack" if "ALT" in op else op.lower()
        add(f"large_element_{name}", asm(op) + tail, before, None, f"OP_{op.replace(' ', ' OP_')} may move or drop large elements")
    for op, before, tail in (
        ("TUCK", (BIG, B), asm("DROP") + sized + expect(B)),
        ("OVER", (A, BIG), asm("DROP") + sized + expect(A)),
        ("2OVER", (A, B, BIG, BIG), asm("2DROP") + sized * 2 + expect(A, B)),
        ("2 PICK", (A, BIG, BIG), asm("DROP") + sized * 2 + expect(A)),
        ("2 ROLL", (BIG, B, C), sized + expect(B, C)),
    ):
        n, _, name = op.rpartition(" ")
        add(f"large_element_{name.lower()}_allowed", asm(*[int(n)] if n else [], name) + tail, before, None,
            f"OP_{name} does not copy or read the large element here")
    for name, script, before, why in (
        ("tuck_top", asm("TUCK 2DROP DROP", 1), (A, BIG), "OP_TUCK copies the top element"),
        ("over_second", asm("OVER 2DROP DROP", 1), (BIG, A), "OP_OVER copies the second element"),
        ("2over_third", asm("2OVER 2DROP 2DROP 2DROP", 1), (A, BIG, A, A), "OP_2OVER copies the third element"),
        ("2over_fourth", asm("2OVER 2DROP 2DROP 2DROP", 1), (BIG, A, A, A), "OP_2OVER copies the fourth element"),
        ("pick_copied", asm(1, "PICK 2DROP DROP", 1), (BIG, A), "OP_PICK copies a large element"),
        ("pick_n", asm("PICK DROP DROP", 1), (A, FALSE_BIG), "OP_PICK reads n"),
        ("roll_n", asm("ROLL DROP", 1), (A, FALSE_BIG), "OP_ROLL reads n"),
        ("2dup_top", asm("2DUP 2DROP 2DROP", 1), (A, BIG), "OP_2DUP copies both elements"),
        ("2dup_second", asm("2DUP 2DROP 2DROP", 1), (BIG, A), "OP_2DUP copies both elements"),
        ("3dup_third", asm("3DUP 2DROP 2DROP 2DROP", 1), (BIG, A, A), "OP_3DUP copies all three elements"),
        ("ifdup_true", asm("IFDUP 2DROP", 1), (BIG,), "OP_IFDUP reads its operand, and would copy this one"),
        ("ifdup_false", asm("IFDUP DROP", 1), (FALSE_BIG,), "OP_IFDUP reads its operand even when it pushes nothing"),
        ("equal", asm("EQUAL DROP", 1), (BIG, A), "OP_EQUAL reads both operands, also when the sizes differ"),
        ("equal_top", asm("EQUAL DROP", 1), (A, BIG), "OP_EQUAL reads both operands"),
        ("if", asm("IF", 1, "ELSE", 1, "ENDIF"), (BIG,), "OP_IF reads its operand"),
        ("sha256", asm("SHA256"), (BIG,), "OP_SHA256 reads its operand"),
        ("hash160", asm("HASH160"), (BIG,), "OP_HASH160 reads its operand"),
        ("not", asm("NOT DROP", 1), (FALSE_BIG,), "OP_NOT reads its operand"),
    ):
        add(f"large_element_{name}", script, before, LARGE, why)
    add("large_element_unexecuted", asm(0, "IF DUP SHA256 ENDIF DROP", 1), (BIG,), None, "the rule is only for executed opcodes")
    add("large_public_key", asm("CHECKSIG"), (b"\x01", b"\x04" * 521), None,
        "a signature opcode may read a large public key; its key type 0x04 is unknown")
    add("altstack_not_empty", asm("TOALTSTACK", 1), (BIG,), None, "elements left on the alternate stack do not matter")

    # --- Conditionals -----------------------------------------------------------------------------
    minimal = "OP_IF argument must be empty or 0x01"
    unbalanced = "unbalanced conditional"
    branch = asm("IF", 7, "ELSE", 8, "ENDIF")
    add("op_if_true", branch + asm(7, "EQUAL"), (b"\x01",), None, "OP_IF takes the first branch")
    add("op_if_false", branch + asm(8, "EQUAL"), (b"",), None, "OP_IF takes the second branch")
    add("op_notif_true", asm("NOTIF", 7, "ELSE", 8, "ENDIF", 8, "EQUAL"), (b"\x01",), None, "OP_NOTIF takes the second branch")
    add("op_notif_false", asm("NOTIF", 7, "ELSE", 8, "ENDIF", 7, "EQUAL"), (b"",), None, "OP_NOTIF takes the first branch")
    add("op_if_two_elses", asm("IF", 7, "ELSE RETURN ELSE", 9, "ENDIF") + expect(7, 9), (b"\x01",), None, "every OP_ELSE switches branches")
    for tag, value in (("02", b"\x02"), ("0100", b"\x01\x00"), ("00", b"\x00"), ("80", b"\x80")):
        add(f"op_if_argument_{tag}", asm("IF", 1, "ELSE", 1, "ENDIF"), (value,), minimal, "minimal OP_IF arguments are a consensus rule, as in BIP 342")
    add("op_notif_argument_02", asm("NOTIF", 1, "ELSE", 1, "ENDIF"), (b"\x02",), minimal, "the same rule for OP_NOTIF")
    add("op_if_nested_unexecuted", asm(0, "IF IF RETURN ELSE RETURN ENDIF RETURN ENDIF", 1), (), None,
        "a nested OP_IF in a branch that does not run takes no argument, and neither of its branches runs")
    add("op_if_without_endif", asm(1, "IF", 1), (), unbalanced, "OP_IF without OP_ENDIF")
    add("op_else_without_if", asm(1, "ELSE"), (), unbalanced, "OP_ELSE without OP_IF")
    add("op_endif_without_if", asm(1, "ENDIF"), (), unbalanced, "OP_ENDIF without OP_IF")
    add("op_if_empty_stack", asm("IF ENDIF", 1), (), SHORT, "OP_IF without an argument")
    for op in ("VERIF", "VERNOTIF"):
        add(f"op_{op.lower()}_unexecuted", asm(0, f"IF {op} ENDIF", 1), (), "invalid opcode", f"OP_{op} fails even in a branch that does not run")
    add("push_521_bytes_unexecuted", asm(0, "IF", BIG, "ENDIF", 1), (), "element size limit exceeded",
        "the limit on pushes is for every branch, executed or not")
    for op in ("CHECKMULTISIG", "CHECKMULTISIGVERIFY"):
        add(f"op_{op.lower()}", asm(0, 0, 0, op, 1), (), "OP_CHECKMULTISIG is disabled", "disabled, as in BIP 342")
    add("op_checkmultisig_unexecuted", asm(0, "IF CHECKMULTISIG CHECKMULTISIGVERIFY ENDIF", 1), (), None, "disabled opcodes only fail when they run")
    add("op_success_after_failure", asm("RETURN") + b"\x50", (), None, "OP_SUCCESS80 anywhere in the script makes it succeed")
    add("op_success_inside_push", asm("RETURN", b"\x50"), (), "OP_RETURN executed", "the byte 0x50 is data here, and not OP_SUCCESS80")
    add("op_success_unexecuted", asm(0, "IF") + b"\xfe", (), None, "OP_SUCCESS254 also wins over a missing OP_ENDIF")
    add("op_success_large_element", b"\x50", (b"\x01" * 6001,), None, "OP_SUCCESS80 comes before the limit on initial elements")
    add("truncated_push", asm(1) + b"\x02\x01", (), "script push past end", "a push of two bytes with only one left")
    add("op_nops", asm("NOP NOP1 NOP4 NOP10") + b"".join(bytes([x]) for x in range(0xB4, 0xB9)) + b"\x51", (), None, "all the remaining OP_NOPs do nothing")

    # --- Numbers ------------------------------------------------------------------------------------
    for op, args, result in (
        ("1ADD", (-1,), 0), ("1SUB", (0,), -1), ("NEGATE", (5,), -5), ("ABS", (-300,), 300),
        ("NOT", (0,), 1), ("NOT", (2,), 0), ("0NOTEQUAL", (-7,), 1), ("0NOTEQUAL", (0,), 0),
        ("ADD", (200, -73), 127), ("SUB", (3, 131), -128),
        ("BOOLAND", (2, 3), 1), ("BOOLAND", (2, 0), 0), ("BOOLOR", (0, 3), 1), ("BOOLOR", (0, 0), 0),
        ("NUMEQUAL", (4, 4), 1), ("NUMEQUAL", (4, -4), 0), ("NUMNOTEQUAL", (4, -4), 1), ("NUMNOTEQUAL", (4, 4), 0),
        ("LESSTHAN", (-1, 0), 1), ("LESSTHAN", (0, 0), 0), ("GREATERTHAN", (0, -1), 1), ("GREATERTHAN", (0, 0), 0),
        ("LESSTHANOREQUAL", (0, 0), 1), ("LESSTHANOREQUAL", (1, 0), 0),
        ("GREATERTHANOREQUAL", (0, 0), 1), ("GREATERTHANOREQUAL", (0, 1), 0),
        ("MIN", (-2, 1), -2), ("MAX", (-2, 1), 1),
        ("WITHIN", (2, 2, 4), 1), ("WITHIN", (4, 2, 4), 0), ("WITHIN", (1, 2, 4), 0),
    ):
        tag = "_".join(str(a).replace("-", "minus_") for a in args)
        add(f"op_{op.lower()}_{tag}", asm(op) + expect(result), [num(a) for a in args], None, f"OP_{op} of {', '.join(map(str, args))} is {result}")
    limit = 2**31 - 1
    add("number_result_of_five_bytes", asm("DUP ADD") + expect(num(2 * limit)), (num(limit),), None, "results may have five bytes")
    add("number_operand_of_five_bytes", asm("DUP ADD 1ADD DROP", 1), (num(limit),), "invalid script number", "operands may not have five bytes")
    add("number_not_minimal", asm("1ADD") + expect(3), (b"\x02\x00\x00\x00",), None, "minimal numbers are a policy rule in BIP 342, not a consensus rule")
    add("op_numequalverify", asm(4, "NUMEQUALVERIFY", 1), (b"\x04\x00",), None, "equal as numbers")
    add("op_numequalverify_fails", asm(5, "NUMEQUALVERIFY", 1), (b"\x04",), VERIFY, "different numbers")
    add("op_equal_different_encodings", asm(4, "EQUAL"), (b"\x04\x00",), "script evaluated to false", "OP_EQUAL compares bytes, not numbers")
    add("op_equalverify_fails", asm(5, "EQUALVERIFY", 1), (b"\x04",), VERIFY, "different bytes")
    add("op_verify_negative_zero", asm("VERIFY", 1), (b"\x00\x80",), VERIFY, "negative zero is false for OP_VERIFY")

    # --- Hashes ---------------------------------------------------------------------------------------
    data = bytes(range(256)) + bytes(range(256)) + b"wayscrip"  # 520 bytes, the most that a hash may read
    sha = hashlib.sha256(data).digest()
    for op, digest in (
        ("RIPEMD160", bytes.fromhex(RIPEMD160_520)), ("SHA1", hashlib.sha1(data).digest()), ("SHA256", sha),
        ("HASH160", bytes.fromhex(HASH160_520)), ("HASH256", hashlib.sha256(sha).digest()),
    ):
        add(f"op_{op.lower()}", asm(op) + expect(digest), (data,), None, f"OP_{op} of an element of 520 bytes")

    # --- Stack size -----------------------------------------------------------------------------------
    drop = asm(*["2DROP"] * 499, "DROP", 1)
    add("altstack_counts_for_the_limit", asm("TOALTSTACK DUP DROP") + drop, [b"\x01"] * 1000, "stack size limit exceeded",
        "999 elements and one on the alternate stack: OP_DUP makes the total 1,001")
    add("altstack_999_elements", asm("TOALTSTACK DUP DROP") + asm(*["2DROP"] * 499, 1), [b"\x01"] * 999, None,
        "998 elements and one on the alternate stack: OP_DUP makes the total 1,000")
    return out


RIPEMD160_520 = "487e5698b4fa28a1219986ba50f4d30a31dd7a4c"  # from OpenSSL
HASH160_520 = "46d2dde68acf8742e67eba8b134a507d99c0d81a"
