#!/usr/bin/env python3
"""Issue 04 Reproduction:
Signs one 0xda spend, then swaps its program item between the raw and the
compressed form without the key. Upstream's Python validator accepts both.
Also times upstream's relay encoder and consensus decoder on one program.
"""
import os
import random
import sys
import time

if len(sys.argv) != 2:
    print(f"Usage: {sys.argv[0]} <regscript_dir>", file=sys.stderr)
    sys.exit(2)

sys.path.insert(0, os.path.join(os.path.abspath(sys.argv[1]), "demo"))
sys.dont_write_bytecode = True

import compact_zstd
from curves.fixture_signer import bip340
from fips205_spend import make_p2mr_transaction
from p2mr_transport import encode_program
from register_validation import RegisterInput, verify_register_transaction
from register_vm import DEQUE_LEAF_VERSION
from script_vm import ScriptFailure, witness_size

SECRET = (1).to_bytes(32, "big")  # test key
PUBKEY = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")


def accepts(tx, *witness):
    try:
        verify_register_transaction([RegisterInput(tx.context, witness)], 4_000_000)
        return True
    except ScriptFailure:
        return False


def best_ms(function, runs):
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    return min(times) * 1e3


def main():
    program = (
        bytes.fromhex("00" "550000")            # no memory or routines; LOADCURVE secp256k1
        + bytes.fromhex("0140" "d200")          # READ r1 64; SIGHASH r2 DEFAULT
        + bytes.fromhex("2020") + PUBKEY        # CONST r0 <pubkey>
        + bytes.fromhex("b324000102" "5203")    # BIP340SCHNORR r3 r0 r1 r2; VERIFY r3
        + bytes.fromhex("b21500") * 100         # MOVE r2 r0, repeated so that compression helps
    )
    tx = make_p2mr_transaction(program, leaf_version=DEQUE_LEAF_VERSION)
    signature = bip340.schnorr_sign(tx.context.digest(program, 0xFFFFFFFF), SECRET, bytes(32))
    altered = signature[:-1] + bytes([signature[-1] ^ 1])
    forms = {"raw": program, "compressed": encode_program(program)}

    good = True
    for name, item in forms.items():
        weight = 4 * len(tx.serialize()) + 2 + witness_size((signature, item, tx.control_block))
        valid = accepts(tx, signature, item, tx.control_block)
        forged = accepts(tx, altered, item, tx.control_block)
        good = good and valid and not forged
        print(f"  {name:<10} : {weight} WU, accepted={valid}, with an altered signature accepted={forged}")

    rng = random.Random(7)
    large = bytearray(rng.randbytes(1024) * 128)
    for i in range(0, len(large), 61):
        large[i] = rng.randrange(256)
    large = bytes(large)
    body = compact_zstd.encode(large)
    good = good and compact_zstd.decode(body, len(large)) == large
    encode = best_ms(lambda: compact_zstd.stock(large), 5)
    decode = best_ms(lambda: compact_zstd.decode(body, len(large)), 50)
    print(f"  {len(large):,} B program: relay encode {encode:.1f} ms, consensus decode {decode:.2f} ms")

    if not good:
        print("FAIL: Issue 04 assertions failed", file=sys.stderr)
        sys.exit(1)
    print("REPRODUCED: Issue 04 verified (one signature, two valid witnesses).")


if __name__ == "__main__":
    main()
