# Design 03: Batched covenants hit the 1,024-byte `HASH` limit and pay for missing field reads

**Type:** design observation, not a bug. Written by a co-author of GSR, the proposal used for comparison.

**Test case:** the covenant of [gsr-bridge](https://github.com/bitcoin-gsr/gsr-bridge) (`7a7250e`), rebuilt in RegScript. One
coin carries the bridge's state. A settlement spends it together with users' deposits and exit requests, and must create its
successor. A stand-in signature replaces the validity proof everywhere.

**Result:** the bridge works. Small settlements are lighter than in GSR. Large ones are heavier, and the batch size is lower.
Two additions, both already in upstream's notes, remove these limits.

## Causes

1. **`HASH` takes at most 1,024 bytes and cannot be continued** (`register-script.md` L1006, `interpreter/hash.c` L68). The
   two settlements that follow must hash each settlement whole, to check that the coin descends from the genesis. That caps
   it at 1,024 bytes without witnesses.
2. **A script cannot read a transaction field.** `SIGHASH` returns only a digest (L1056), so the script takes the fields from
   its witness and rebuilds the signature message. Each deposit only needs input 0, but `sha_scriptpubkeys` commits to all
   inputs. So each deposit carries every other input's script hash, 32 bytes each.

## Suggested change

1. **A SHA-256 that can be continued** (`studies/opcode-design-space.md` L82). Keep the state in a register and charge per
   64-byte block, as today. This helps any contract that hashes ancestors or long lists.
2. **Indexed field reads** (`TXGET`, [Design 04](../04-transaction-reads/)). A deposit then reads input 0's script directly.

If only one is adopted, the hash matters more: it removes hard limits, while field reads mostly save weight.

## Measured

"Extended" is a prototype with both changes and a sorted branch hash (`TAPBRANCH`, also from upstream's notes). Weight of a
whole settlement:

| Deposits | GSR | RegScript | RegScript, extended |
|---:|---:|---:|---:|
| 0 | 3,560 WU | 2,344 WU | 2,326 WU |
| 1 | 4,380 WU | 3,062 WU | 2,734 WU |
| 2 | 5,200 WU | 3,844 WU | 3,142 WU |
| 10 | 11,762 WU | 12,404 WU | 6,406 WU |
| 19 | 19,142 WU | 26,930 WU | 10,078 WU |
| 32 | 29,802 WU | does not fit | 15,382 WU |
| 256 | not supported | does not fit | 106,784 WU |

The RegScript column equals `2,344 + 718n + 32n(n-1)`. RegScript is lighter than GSR up to 8 deposits.

| Limit per settlement | GSR | RegScript | RegScript, extended |
|---|---:|---:|---:|
| Deposits and requests | 32 of each | 19 together | 256 of each |
| Payouts inside the settlement (P2TR) | 250 | 19 | 256 |
| Forced exits paid inside the settlement | 32 | 10 | 256 |

On the current spec, a second transaction can pay everyone from one output. That lifts the payout limit and allows 19 forced
exits, but Script no longer checks that the payouts add up.

**New problem with field reads:** the default compute reservation follows the witness size, and a field that a script reads
has no witness bytes. A settlement with 256 payouts and nothing else uses 95% of its reservation.

## Limits of this comparison

- The RegScript versions are not published yet, so these figures cannot be reproduced from this repository.
- There is no real proof verifier, and nothing has run on a node. In GSR the RISC Zero verifier weighs 281,341 WU, which
  makes the batch limit matter far more than small differences in weight. Its weight in RegScript is not measured.
- 32 is gsr-bridge's chosen batch size, not a limit of GSR. Its script grows with each further slot, since GSR has no loops.
- Part of RegScript's lead comes from savings that would also work in GSR, such as reading less of the parent transaction.
- RegScript's Lean proofs do not cover the new instructions, and only an AI agent has reviewed the prototype.

> **JR** — Agreed. I'd like to expose the SHA-256 midstate so scripts can hash a long message
> in pieces. I left it out because we'd still need `CHAIN` and `PATH`, and I wasn't sure the extra
> complexity was worth it. Hashing an entire ancestor transaction is a good reason to include it.
> I've addressed `TXGET` in [Design 04](../04-transaction-reads/).
