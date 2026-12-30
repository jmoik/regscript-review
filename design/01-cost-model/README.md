# Design 01: The cost model is coarse and tuned on one CPU

**Type:** design observation, not a bug. Written by a co-author of GSR, the proposal used for comparison.

RegScript and BIP 440 both allow 80,000 `secp256k1` checks per block, so one tick equals 2,500 varops. At that scale some
work is too cheap in RegScript, and much more is too expensive.

## Test case: a STARK verifier

The 100-bit ZisK verifier of [gsr-stark-verifier](https://github.com/bitcoin-gsr/gsr-stark-verifier/tree/main/wrapper/regscript)
(`5634366`), ported to RegScript and run in upstream's Python interpreter:

| | GSR | RegScript |
|---|---:|---:|
| Verifier | 12,450 B | **7,839 B** |
| Spend | 54,201 WU | **49,481 WU** |
| Compute, as a share of a block | **1.3%** (522M varops) | 4.8% (770,474 ticks) |
| Spends per block | **73**, limited by weight | 20, limited by compute (80 by weight) |

The default budget covers a quarter of the run, so the program declares `BUDGET 192,635 CU`. The port was not optimized for
ticks and does not use program compression. The GSR weight includes 500 WU to match this proof's longer Merkle paths.

## Causes

1. **Bulk operations are priced by the tick.** That fits a 64-bit `ADD`: 2,500 varops, against 2,168 in GSR. But copying
   costs a tick per 8 bytes, where BIP 440 charges 56 varops. A 520 B `MOVE` costs 35 times as much as `OP_DUP` in GSR, and a
   520 B `XOR` 68 times as much as `OP_XOR`.
2. **Every opcode has its own formula.** BIP 440 builds all costs from nine primitives. In RegScript, `READ` copies 255 bytes
   for 1 tick, while `ARG` charges 33 (`values.c` L189, `policy.c` L311).
3. **One CPU.** The prices come from an Apple M4. Upstream says its measurements do not establish portable upper bounds
   (`studies/pricing/README.md` L24–25). BIP 440 is fitted to seven CPUs, back to a 2017 Intel i7-7700.
4. **Only inputs fund the budget.** Outputs have weight and pay fees, but add no compute. A settlement with 256 payouts weighs
   46,326 WU, gets 1,900 CU and uses 95% of it ([Design 03](../03-bridge-batching/)).

## Opcode pricing audit

How long does a full block of 16,000,000 ticks take, counted in `secp256k1` Schnorr checks? A block allows 80,000 checks, so
**80,000** is a fair price. More is too cheap, far less is too expensive. Today's worst Tapscript block is at about 113,000
([varopsData](https://github.com/jmoik/varopsData): 1.56–1.59 s).

Measured with [`bench.c`](bench.c) on one thread of an Apple M4 Pro (clang 23.1.4 `-O2`, 2026-12-29). There, 80,000 checks take
1.11 s (measured in `bench.c` with `-DBENCH_SECP256K1` against `native_curve.c` and `libsecp256k1`). Other CPUs were not
measured. BIP 440 also charges more than many operations take on a fast CPU, because it covers the slowest of its seven.

| Work | Price | Schnorr equivalents / block (cap: 80,000) |
|---|---|---:|
| `REDUCE`, 520 B pairs ([Issue 03](../../issues/03-reduce-scalar-underpricing/)) | 1 tick | 39,000 NEON, **384,000** scalar (`L2`: 51,000 / **238,000**) |
| `CHAIN`, one block per round (`hash.c` L20–25) | about 1 tick per round | 33,000 HW SHA, **195,000** portable |
| `HASH`, 1,024 B | 1 tick per 64 B block, plus input | 20,000 HW SHA, **138,000** portable |
| Explicit curves (`policy.c` L248, L264) | by width | **108,000** at 20 B (dense `p, s`), 41,000 at 66 B |
| Named P-521 (`policy.c` L269) | 3,000 ticks | **89,000** OpenSSL, **1,100,000** if `explicit_curve.c` replaced it |
| `ADD`, `MUL`, `MULADD`, 64-bit | 1–3 ticks | 19,000 (`ADD`), 10,000 (`MUL`/`MULADD`) |
| `READ` vs `ARG`, 255 B (`values.c` L189, `policy.c` L311) | 1 vs 33 ticks | 11,500 vs 500 (`READ` capped by 4 MB witness) |
| `BREAD`, 8 B, scattered over 520 kB | 2 ticks | 8,400 |
| `CALL` with three 8 B arguments (`verify.c` L434) | 7 ticks and up (9 w/ `VERIFY 1`) | 4,200 |
| `XOR`, 520 B (`policy.c` L203) | 131 ticks | 3,500 |
| `MOVE` or `BREAD`, 520 B | 66 ticks | 290 |

The hashing figures without SHA instructions use upstream's plain C code. Bitcoin Core has faster routines for such CPUs, and
BIP 440 charges the same per 64-byte block, but adds a cost per call that `CHAIN` does not have.

Decompression is charged on entry, one tick per 8 decoded bytes, but only after decoding. A spend that cannot pay has already
been decoded.

## Single-cap `effective_weight` and budget trade-offs

Without `BUDGET`, a compute-heavy spend must pad its witness with useless bytes: 343 B for P-521 in an earlier RegScript
study (`register-script.md` L1953–1955), 6,114 B for SHAKE256 Falcon in GSR
([falcon-gsr](https://github.com/bitcoin-gsr/falcon-gsr)). But `BUDGET` has its own block cap, which adds a second limit next
to weight ([Issue 02](../../issues/02-budget-double-stacking/)).

Two options need only one cap. Both fund compute from weight that has no limit of its own:

```text
excluded_weight = weight of legacy, v0, P2TR key-path and 0xc0 inputs
funding_weight  = tx_weight - excluded_weight           # outputs, overhead and 0xda inputs
```

**Option 1: weight only**, as with varops in BIP 440. There is no second value at all. A spend that needs more compute adds padding.

```text
budget     = RATE × funding_weight
block rule : sum(tx_weight) <= 4,000,000 WU             # unchanged
```

**Option 2: `effective_weight`.** A spend declares extra compute, which counts as weight. It works like padding that is paid for but
not sent, so a block can do no more work than with real padding.

```text
budget           = RATE × (funding_weight + extra_wu)   # 0 <= extra_wu <= K × funding_weight
effective_weight = tx_weight + extra_wu

block rule : sum(effective_weight) <= 4,000,000 WU
relay rule : effective_weight <= 400,000 WU, fee rate = fee / effective_weight
```

Option 2 needs more rules:

- **Ratio cap `K`:** without it, an invalid transaction of a few hundred bytes could cause the work of 400,000 WU and pay nothing.
  With real padding, the sender must transmit about 400 kB for that.
- **Per-input form:** each input gets `RATE × (its weight + its own extra_wu)`. The block rule stays the same.
- **Mixed inputs:** `max(tx_weight, declared_cu)` is not enough. A 200,000 WU `0xc0` input next to a 400 WU `0xda` input that
  declares 200,000 CU would count as 200,400 WU, but can cause the work of 400,000 WU.
- **Where to declare:** in the annex of a `0xda` input, when spending. Signatures cover it, but a leaf without a signature needs
  another commitment, or anyone could change the fee rate. Core does not relay annexes today.
- **Where to check:** in `ConnectBlock`, before the transaction's scripts run, as for sigops.

| | RegScript today | Weight only | `effective_weight` |
|---|---|---|---|
| Adds to Tapscript's worst case | Yes | No | No |
| Padding for compute-heavy spends | None | Yes, mostly for compressed scripts | None up to the ratio cap |
| Program compressed after signing | A declared budget stays the same | The budget shrinks | Only the weight-funded part shrinks |
| Compute that a tiny invalid transaction can cause | Up to a whole block's | In proportion to its weight | In proportion to its weight, times `1 + K` |
| Wallets, PSBTs, explorers | Must track a second resource | No change | Must learn the effective size |

Which limit a spend reaches first depends on the script:

- **Ordinary and uncompressed scripts** usually reach the weight limit first, so either option works without padding.
- **Compressed scripts** (macros, loops or a compressor) can reach the compute limit first. The bytes that funded the compute are
  gone, but the compute stays. In GSR's [benchmark suite](https://github.com/bitcoin-gsr/gsr-tooling/blob/main/bench/RESULTS.md),
  compute limits none of 10 programs without macros and 5 of 10 with them.

Extra compute costs the same block space in both options. `effective_weight` only saves sending and storing the padding.

**The choice must be made before activation.** Adding `extra_wu` to the same leaf version later would accept spends that old nodes
reject, which is a hard fork. It would then need a new leaf version.

## Transaction-wide or per-input budget

Tapscript gives each input its own budget (BIP 342). RegScript and BIP 440 share one across the transaction. With the same
funding, sharing accepts everything that per-input accepts, plus transactions where one input borrows from another. An input
within its own contribution is equally safe under both. The differences come from borrowing:

| | Per-input | Transaction-wide |
|---|---|---|
| An input's validity depends on | The txid, the spent outputs and its own witness, unless the script reads other witnesses | Also every other input's witness and cost |
| Checking one input alone (wallets, PSBTs) | Gives the final answer | Does not: every input can pass and the transaction still fail |
| Overspending | The input at fault fails | Only the sum fails, and which input reports it can vary |
| Someone else's witness shrinks or costs more | Your input is unaffected, though any invalid input still fails the transaction | An input that borrows can fail |
| `ANYONECANPAY`, `NONE`, `SINGLE` | Only your own witness matters | Borrowed budget depends on unsigned parts, such as later inputs, or outputs if they fund it |
| Reading other inputs or outputs | The reader must bring the budget, if needed by padding | The data that is read helps pay, unless its input type is excluded |
| Weight of outputs | Needs a rule to split it | Joins the pool |
| Unused budget | Lost, so compact scripts get less | Lent out, but a script that relies on it can fail in a larger batch |
| Consensus rules | One formula | Also which inputs fund the pool, settled upfront so that old and new nodes agree |
| Parallel checks | Nothing shared | A shared counter. The result is deterministic, but a failing transaction can waste more work |

**The same either way:** the worst-case block (if inputs with their own limits do not fund the pool), signature and script
caches, the mempool cost of a late failure, and quadratic work when every input reads all others.

**Middle options:**
- **Per-input plus a share of the outputs' weight:** no shared counter. The split must follow from the txid, for example over
  all inputs, or validity again depends on other witnesses.
- **Per-input plus a pool from outputs and overhead:** an input within its own budget is safe, but the shared counter stays.
- **Per-input plus padding:** the simplest rule. It costs bytes, and scripts must commit to the padding.

**For RegScript, per-input looks like the better fit today:**
- BIP 440 shares the budget so that a small input can read larger ones. RegScript scripts cannot read other inputs, and an
  input that needs more compute can declare it.
- Sharing is why every input type funds the pool: old and new nodes must agree on the limit after a soft fork
  (`studies/normalized-ops/README.md` L246–252). That is how Tapscript weight pays twice
  ([Issue 02](../../issues/02-budget-double-stacking/)). We found no stated reason for sharing itself.
- `TXGET` ([Design 04](../04-transaction-reads/)) would not need sharing either, since each read is at most 520 bytes. But scripts
  that read many outputs need compute funded by output weight, as in the first middle option.

  > **JR** — What should `TXGET` do with a large `OP_RETURN` or legacy script? The current sketch
  > fails the read if the script exceeds 520 bytes. We could offer a selector for the output hash,
  > but we'd need to avoid quadratic work if many inputs ask for the same large output.

## What holds up

`FILL(0)` clears 520 kB for one tick, but a block of 21,273 such inputs, each touching 126 pages, takes only 0.09 s (~6,400
Schnorr equivalents). Slower memory and many threads on Linux were not tested.

> **JR** — Yeah, getting zeroed memory or zeroing it yourself is usually super cheap. `calloc`
> can take advantage of the OS supplying zeroed pages on demand. For memory you already have,
> the compiler or C library can turn `memset` into a platform-specific instruction like
> `REP STOSB` on x86 or just a tight loop of wide stores.
>
> That's why I didn't charge per slot for `FILL(0)`. A short Tapscript sequence like
> `<520 bytes> DUP 2DUP 3DUP*332` can fill all 1,000 stack slots, and I'd expect those copies to
> cost more than zeroing the same amount of memory. My goal is to bound worst-case validation
> time. If a whole block of these initializations is cheap, I see little reason to meter each slot.

## Suggestion

Build opcode costs from a few primitives and calibrate them on several CPUs, including some without NEON or SHA instructions.
Fund compute from all weight that has no limit of its own, and drop the separate 4,000,000 CU cap. Use weight only if padding for
some compressed scripts is acceptable, otherwise `effective_weight` with a ratio cap, and decide before activation. Keep the budget
per-input unless scripts can read other inputs' witnesses.

> **JR** — I agree we should measure across CPUs, revisit individual prices and work out how
> reservations count toward block weight. I'm less concerned about the spread in Schnorr
> equivalents. A conservative price can hurt throughput, as the STARK example shows, but I don't
> expect every operation to take the same time per tick. We can still tune these prices before
> activation.
