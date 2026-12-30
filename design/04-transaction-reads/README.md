# Design 04: Add `TXGET`, which upstream already sketched

**Type:** design suggestion, not a bug. Written by a co-author of GSR, whose `OP_TX` also reads transaction fields.

RegScript scripts can already control where coins go. They take the transaction's fields from the witness, rebuild the signature
message and compare it with `SIGHASH DEFAULT`. Upstream's notes sketch a direct way, `TXGET dst field [index]`
(`web/editor/introspection.md` L133–160, `introspection-notes.md` L255–315), but it is not in the draft specification.

## Why add it

- **It allows no new kind of spending condition.** Every field in the sketch can already be checked through `SIGHASH DEFAULT`.
- **It removes a hard limit.** `HASH` takes 1,024 bytes, and the message commits to all outputs with one hash. From 24 Taproot
  outputs on, a script cannot open that hash. The same holds for the spent scripts from 30 inputs on.
- **Inputs stay independent.** An input's validity still depends only on the txid, the spent outputs and its own witness. This would
  change if scripts could also read other inputs' witnesses, as in `OP_TX`. We don't suggest that here.
- **It saves weight.** To check one output, the witness must carry all of them. The table shows program plus witness data for a leaf
  that requires output 0 to pay a fixed amount to a fixed script:

| Taproot outputs | Today | With `TXGET` |
|---:|---:|---:|
| 1 | 250 B | 55 B |
| 10 | 643 B | 55 B |
| 23 | 1,208 B | 55 B |
| 24 | not possible | 55 B |

For its own vault, upstream estimates 630 B instead of 803 B for the trigger and withdrawal witnesses.

## In real programs

We ported three GSR covenants to RegScript, with the same accept and reject tests. Whole transactions:

| Spend | Today | With `TXGET` | GSR with `OP_TX` |
|---|---:|---:|---:|
| DLC settlement | 1,084 WU | 882 WU | 846 WU |
| Rate-limited wallet, spend | 963 WU | 861 WU | 806 WU |
| Vault trigger | 795 WU | 652 WU | 627 WU |
| Vault trigger, 16 coins merged | 14,358 WU | 8,502 WU | 8,374 WU |

All three can be built today with small restrictions, so `TXGET` mainly makes them smaller. It closes most of the gap to GSR. Merging gains the
most, because today every input's witness must list all the inputs.

*Both tables were measured on 2026-12-29 at `535375fa`, in Python and C, with our own prototype of `TXGET`. The prototype and the ports
are not published. The wallet and the vault also use a `TAPBRANCH` instruction, which saves about 6 bytes per check. GSR runs in P2TR
outputs, RegScript in P2MR.*

## What it needs

- **A charge per byte read**, and compute funded by output weight, since a field that is read has no witness bytes
  ([Design 01](../01-cost-model/)).
- **A continuable SHA-256** to hash long lists of fields ([Design 03](../03-bridge-batching/)).

## The case against

- `SIGHASH` is enough for small transactions, and `SINGLE` checks the output with the same index at a fixed cost.
- Every instruction adds to the specification and the proofs. Our prototype does not update the Lean proofs.
- Rebuilding the message makes the author account for every field. With direct reads it is easier to forget one.


<mark>JR: ACK. I generally agree. I left it out because introspection isn't the focus/main goal, it just so happens to be possible, albeit a bit less efficient than ideal. However, it's pretty compelling to not make people's life hell if they're going to do it anyways, and I've received feedback from VAULT people that they want RegScript to be easy to write VAULTs in.</mark>