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

> **JR** — I think returning a boolean here was a mistake. I'd give `BIP340SCHNORRVERIFY` an
> expected result in place of the destination register. We can fit a literal `0` or `1` in the
> existing destination nibble, so the instruction stays the same size and there's no result to ignore.
>
> Why allow `0`? Suppose Alice signs a statement claiming Bob's signature is valid, committing
> to his key, message and exact signature bytes. A fraud proof would require Alice's signature
> to be valid and Bob's to be invalid. I wouldn't require a canonical “false” signature.
> Any well-framed signature that fails verification counts as false. A wrong operand length
> still fails the script, and a host error never counts as false.
>
> We could also keep `0` through `d` for `r0` through `r13` and use `e` and `f` for the two
> literals. I doubt we'd miss `r14` here. The script would need the expected result before the
> check runs. It could compute it earlier or read a claimed result from the witness, verify it
> against the signature and then use that same register in the rest of the script.
>
> If we ever do batch verification, we'd know statically which literal checks require a valid
> signature. For a register we'd know when we read it. We could batch compatible positive
> checks and verify negative cases individually.
>
> For hash-based signatures implemented in script, the author still has to enforce the final
> comparison. Giving them the same automatic check would take a dedicated opcode.

## Note: reserved timelocks can still be relayed

The two reserved timelock modes, `5a xx` and `5b xx`, do nothing until a soft fork defines them (`register-script.md`
L1592–1595; `repro.c`, part C). The relay rule makes only `SUCCESS` markers nonstandard (L2039–2041). After such a soft fork,
nodes that have not upgraded would keep relaying spends that break the new rule, and their miners could include them. Bitcoin
Core avoids this for unused `OP_NOP`s with a relay rule.

**Suggested change:** treat `5a` and `5b` as nonstandard too.

> **JR** — Agreed. I don't see a strong reason to reserve these two encodings specifically for
> timelocks. We could give them the usual `SUCCESS` semantics, in which case the existing relay
> rule would cover them.

## Note: `SUCCESS` in unused code

A call to the same or a later routine is a `SUCCESS` marker, even in code that never runs (`register-script.md` L516–518,
L1661–1666). It accepts the whole leaf before `MAIN` runs (`repro.c`, part B).

We don't count this as a flaw. Tapscript and GSR also accept reserved opcodes in unused code, the behaviour is deliberate
(L1983–1986), and upstream's assembler rejects such programs. It matters for a co-signer who receives a leaf as bytes: they
must scan it first (L2033–2035), and the C interface has no function for that.

> **JR** — Agreed. A co-signer needs to check the whole leaf for `SUCCESS`, including unused code.
