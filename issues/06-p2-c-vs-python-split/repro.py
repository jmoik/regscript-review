#!/usr/bin/env python3
"""Issue 06 Reproduction:
Runs the same P2 (>128 KiB) compressed 0xda spend through upstream C
(z16_decode_p2 + rs_verify_pooled, without the page check that upstream leaves
to the host) and upstream Python (verify_register_transaction). They disagree.
"""
import ctypes as C
import os
import sys

if len(sys.argv) != 3:
    print(f"Usage: {sys.argv[0]} <regscript_dir> <libissue06.so/.dylib>", file=sys.stderr)
    sys.exit(2)

regscript_dir = os.path.abspath(sys.argv[1])
lib_path = os.path.abspath(sys.argv[2])
sys.path.insert(0, os.path.join(regscript_dir, "demo"))
sys.path.insert(0, os.path.join(regscript_dir, "p2mr-program-compression"))

from fips205_spend import make_p2mr_transaction
from p2mr_transport import decode_program, encode_program
from register_deque import Routine, call_routine, deque_program
from register_validation import RegisterInput, verify_register_transaction
from register_vm import DEQUE_LEAF_VERSION
from script_vm import ScriptFailure, witness_size


class RsSpan(C.Structure):
    _fields_ = [("data", C.POINTER(C.c_uint8)), ("len", C.c_size_t)]

    def to_bytes(self):
        return bytes(C.string_at(self.data, self.len)) if self.len else b""


AUTH_FN = C.CFUNCTYPE(C.c_bool, C.c_void_p, RsSpan, RsSpan, RsSpan)


def main():
    # Routine r0 sits on page 0 (offset ~7).
    # Routine r1 is 140,000 B of `VERIFY 1` (never called), pushing MAIN to page 68 (>128 KiB).
    # MAIN calls r0 (page 0). Under the cyclic P2 schedule (slot i % 64), page 64 overwrites
    # slot 0 (evicting page 0) BEFORE MAIN executes `CALL r0`.
    r0 = Routine(b"\x52\x11", arity=0, returns=())
    r1 = Routine(b"\x52\x11" * 70000, arity=0, returns=())
    prog = deque_program([], call_routine(0, (), restore=False), routines=[r0, r1])
    assert len(prog) > 131072, f"Expected >128 KiB program, got {len(prog)}"

    comp_item = encode_program(prog, plan=None)
    assert comp_item is not None and comp_item[0] == 0x04

    # Pad witness with a 9,000 B annex so 16 * W >= len(prog).
    annex = b"\x50" + bytes(9000)
    tx = make_p2mr_transaction(
        prog, annex=annex, leaf_version=DEQUE_LEAF_VERSION, sibling_hash=None
    )
    witness = (b"", comp_item, tx.control_block, annex)
    phys_w = witness_size(witness)
    assert len(prog) <= 16 * phys_w
    assert decode_program(comp_item, phys_w) == prog

    # 1. Upstream Python reference validator (enforces P2 page-residency reads):
    py_accepted = True
    py_reason = ""
    try:
        verify_register_transaction([RegisterInput(tx.context, witness)], 4_000_000)
    except ScriptFailure as exc:
        py_accepted = False
        py_reason = str(exc)

    # 2. Upstream C z16_decode_p2 + rs_verify_pooled (with authentic TapLeaf verification):
    lib = C.CDLL(lib_path)
    lib.issue03_c_decode_and_verify.argtypes = [
        C.c_char_p, C.c_size_t,
        C.c_char_p, C.c_size_t,
        C.c_char_p, C.c_size_t,
        C.c_char_p, C.c_size_t,
        C.c_uint32,
        AUTH_FN,
        C.POINTER(C.c_uint32),
        C.POINTER(C.c_uint32),
    ]
    lib.issue03_c_decode_and_verify.restype = C.c_int

    def auth_cb(_user, p_span, c_span, _a_span):
        try:
            tx.context.authenticate_leaf(p_span.to_bytes(), c_span.to_bytes())
            return True
        except ScriptFailure:
            return False

    c_auth = AUTH_FN(auth_cb)
    spent = C.c_uint32(0)
    dispatches = C.c_uint32(0)
    initial_ticks = 4 * (164 + phys_w)

    c_rc = lib.issue03_c_decode_and_verify(
        b"", 0,
        comp_item, len(comp_item),
        tx.control_block, len(tx.control_block),
        annex, len(annex),
        initial_ticks,
        c_auth,
        C.byref(spent),
        C.byref(dispatches),
    )

    print(f"Program length             : {len(prog)} B (> 131,072 B -> P2 mode)")
    print(f"Compressed item X          : {len(comp_item)} B (selector 0x{comp_item[0]:02x})")
    print(f"Physical witness W         : {phys_w} B (16*W = {16*phys_w} >= {len(prog)})")
    print(f"Python reference validator : {'ACCEPTED' if py_accepted else 'REJECTED'} ({py_reason})")
    print(f"C z16_decode_p2 + verify   : {'ACCEPTED' if c_rc == 1 else f'REJECTED (rc={c_rc})'} "
          f"(spent={spent.value} ticks, dispatches={dispatches.value})")

    if py_accepted or c_rc != 1:
        print("FAIL: Expected Python REJECT and C ACCEPT!", file=sys.stderr)
        sys.exit(1)

    print("REPRODUCED: Issue 06 verified (C ACCEPTS / Python REJECTS identical spend).")


if __name__ == "__main__":
    main()
