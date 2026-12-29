# RegScript Review

A review of [JeremyRubin/regscript](https://github.com/JeremyRubin/regscript), a draft register-based script language for
Bitcoin, at commit `535375fa7388d2b84dd56dd740b8e213699cce79`. Every issue has a small reproduction that runs against
upstream's own code.

*Disclosure: written by a co-author of GSR.*

## Issues

### Protocol

The problem is in the proposed consensus rules.

| # | Issue | Type | Reproduced | Suggestion |
|---|---|---|---|---|
| [01](issues/01-compression-0xc0-dos/) | Compression before dispatch lifts Tapscript's size bound 16× | Validation budget | A valid 3,995,664 B `0xc0` script fits in 3,880 B | Compress only metered leaves (never `0xc0` or unassigned versions) |
| [02](issues/02-budget-double-stacking/) | The compute budget comes on top of block weight | Validation budget | A 372 WU transaction reserves a block's whole compute and leaves 3,999,628 WU free | Drop the second block cap; fund from `tx_weight - excluded_weight` ([how](design/01-cost-model/README.md#single-cap-effective_weight-and-budget-trade-offs)) |
| [03](issues/03-reduce-scalar-underpricing/) | `REDUCE` costs one tick for up to 520 byte pairs | Opcode pricing | 345 ns per tick without NEON, 36 ns with it | Price `REDUCE` by byte length (and add portable SIMD) |
| [04](issues/04-program-reencoding/) | Anyone can re-encode a signed program | Malleability (partly documented) | One signature is valid at 698 WU and at 412 WU | Commit to the transmitted program item in the sighash |
| [05](issues/05-later-leaf-budget/) | A later leaf's budget header can split the chain | Soft-fork compatibility (partly documented) | Old and new nodes calculate 1,732 and 4,904 ticks for the same transaction | Always count other inputs by weight, and put that rule in the specification |

### Implementation and documentation

The problem is in the C library, its interface or the documents.

| # | Issue | Type | Reproduced | Suggestion |
|---|---|---|---|---|
| [06](issues/06-p2-c-vs-python-split/) | The C verifier does not enforce a consensus rule: code on overwritten pages must not run | Integration hazard (documented) | Python rejects a spend that the C functions accept | Drop the rule and just limit the decoded program's size; otherwise enforce it in `rs_verify_pooled` |
| [07](issues/07-callback-error-conflation/) | A failed host callback looks like an invalid spend | API hazard (documented) | Same outputs as for a bad signature | Return a tri-state status (`valid` / `invalid` / `host error`) and reject `NULL` callbacks |
| [08](issues/08-stale-loadcurve-header/) | The curve document gives an outdated `LOADCURVE` header | Documentation error | A leaf with that header is spendable by anyone | Fix `register-curves.md` L195 to `55` ([PR 34](https://github.com/JeremyRubin/regscript/pull/34)) |

"Documented" means that upstream describes the behaviour. Those write-ups cite the text and say why it is not enough.

## Design observations

| # | Observation | Summary | Suggestion |
|---|---|---|---|
| [01](design/01-cost-model/) | A coarse cost model tuned on one CPU | A full block of one operation can take as long as 290 or as 384,000 signature checks, where 80,000 would be fair. Outputs fund nothing. A STARK verifier is 9% lighter than in GSR, but only 20 fit in a block instead of 73 | Composable costs calibrated on several CPUs, one block limit, and a [per-input budget](design/01-cost-model/README.md#transaction-wide-or-per-input-budget) unless scripts can read other inputs' witnesses |
| [02](design/02-memory-and-value-limits/) | Limits of 520 B per value and 520 kB of memory | They come from 2010 Script, and 520 is built into the encoding. Lattice signatures and covenants already outgrow 520 B, and a soft fork cannot raise either limit | Separate value width from the encoding, raise the 520 B limit, leave headroom in the memory limit, and drop the page-eviction rule |
| [03](design/03-bridge-batching/) | Batched covenants hit the 1,024 B `HASH` limit and pay for missing field reads | A bridge covenant works and is lighter than in GSR up to 8 deposits, but stops at 19. A prototype with a continuable hash and field reads takes 256 and is lighter at every size measured | Add continuable SHA-256 and field reads ([04](design/04-transaction-reads/)) |
| [04](design/04-transaction-reads/) | Scripts cannot read transaction fields directly | They must rebuild the signature message from the witness. Checking one of 23 Taproot outputs takes 1,208 B instead of 55 B, and from 24 on it does not fit in one `HASH`. Three ported covenants get 7–42% lighter with direct reads | Add `TXGET`, which upstream already sketched |
| [05](design/05-core-integration/) | Dependencies that complicate Bitcoin Core integration | The VM and decoder are self-contained, but fast P-521 needs OpenSSL, relay normalization pins `libzstd 1.5.7`, and a C++ rewrite loses the Lean proofs | Keep P-521, but on a backend without OpenSSL; drop the pinned relay normalization; decide whether Core ships the Lean-generated C |
| [06](design/06-explicit-verify/) | A failed check without `VERIFY` still spends | An invalid signature only writes false to a register; forgetting `VERIFY` lets anyone spend the output, and the playground assembler gives no warning. It also hinders batch verification | Fail on non-empty invalid signatures (as BIP 342 does) and warn in the assembler |
| [07](design/07-wider-integers/) | Open question: should integers be wider than 64 bits? | One 256-bit multiplication takes 217 ticks in a simple loop, against the equivalent of 2 in GSR. Pairing-based proofs would need it. Hash-based signatures and most STARKs don't | None yet. If so, up to the existing 520 B value limit |

## Run the reproductions

```bash
./verify_all.sh
```

This clones upstream at the reviewed commit. To use an existing clone, set `REGSCRIPT_DIR=/path/to/regscript`.

It needs a C11 and C++20 compiler, OpenSSL, libzstd, and Python 3.14 or later for 04 and 06. Nothing builds a full attack
block. Block totals are calculated from single inputs and small benchmarks.

## Checked and found sound

- **C memory safety:** no crash, memory error or undefined behaviour in 9.03M fuzzing runs of `verify.c`, `explicit_curve.c`
  and `z16.c` with sanitizers.
- **C against Python:** no mismatch on programs up to 128 KiB in 386 conformance tests (1,949 executions) and 4,136
  differential tests.
- **Decompression speed:** 64 MB with the most table rebuilds decodes in about 0.24 s on an Apple M4 Pro.
- **`RESTORE` and leftover witness data:** `RESTORE` takes constant time, and unread witness bytes fail the spend
  (`verify.c` L599).
- **Lean proofs, read but not run:** no `sorry`, `native_decide` or added axioms in `lean/`.
