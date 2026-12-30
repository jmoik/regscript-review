# Design 06: A failed check without `VERIFY` still spends

**Type:** design observation (documented), not a bug.

- **Where:** `register-script.md` L303–307, L1107–1115; `interpreter/verify.c` L599.
- **What happens:** an invalid signature only writes false to a register. If the author forgets `VERIFY`, anyone can spend the
  output. In Tapscript a non-empty invalid signature fails the script (BIP 342), and the script must end with one true value.
  RegScript has neither safeguard.
- **What upstream says:** authors must use `VERIFY` (L305–306, L1107–1109).
- **Why it is worth noting:** upstream's playground assembler accepts a program that never checks its `EQUAL` result, without
  a warning.
- **It also hinders batch verification.** BIP 342 fails on an invalid signature (L93) and wants signatures to be checked together
  (L31). In RegScript a valid spend can contain an invalid signature, and one is enough to make a whole batch fail. A node could
  still batch checks that are directly followed by `VERIFY`. We found no mention of this upstream.
- **It allows swapping:** if a script continues after a failed check, anyone can replace the invalid signature with another
  invalid one. The transaction stays valid, but its wtxid changes.
- **Demonstrated (`repro.c`, part A):** a failing `BIP340SCHNORR` and a false `EQUAL` are both accepted without `VERIFY`.
- **Suggested change:** fail on a non-empty invalid signature, as BIP 342 does, and warn in the assembler about unread results.


<mark>JR: I agree this is a mistake I think. Probably should be `BIP340SCHNORRVERIFY` and no register argument. Note that with hash based signatures there's no way to fix this issue without a specific opcode. </mark>

## Note: reserved timelocks can still be relayed

The two reserved timelock modes, `5a xx` and `5b xx`, do nothing until a soft fork defines them (`register-script.md`
L1592–1595; `repro.c`, part C). The relay rule makes only `SUCCESS` markers nonstandard (L2039–2041). After such a soft fork,
nodes that have not upgraded would keep relaying spends that break the new rule, and their miners could include them. Bitcoin
Core avoids this for unused `OP_NOP`s with a relay rule.

**Suggested change:** treat `5a` and `5b` as nonstandard too.

<mark>jr: ACK. We can rethink this; maybe should just be op_success semantic since there's no reason to reserve in particular.</mark>

## Note: `SUCCESS` in unused code

A call to the same or a later routine is a `SUCCESS` marker, even in code that never runs (`register-script.md` L516–518,
L1661–1666). It accepts the whole leaf before `MAIN` runs (`repro.c`, part B).

We don't count this as a flaw. Tapscript and GSR also accept reserved opcodes in unused code, the behaviour is deliberate
(L1983–1986), and upstream's assembler rejects such programs. It matters for a co-signer who receives a leaf as bytes: they
must scan it first (L2033–2035), and the C interface has no function for that.

<mark>Yup.</mark>