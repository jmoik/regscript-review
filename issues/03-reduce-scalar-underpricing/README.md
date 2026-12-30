# Issue 03: `REDUCE` costs one tick for up to 520 byte pairs

**Type:** opcode pricing (design and implementation)

- **Where:** `register-script.md` L1938 (one tick at any length); `interpreter/values.c` L126–134 (no extra charge);
  `interpreter/packed.h` L162–221 (vector code for ARM64 NEON only).
- **What goes wrong:** the price fits NEON. Other builds, including x86_64, use a byte-by-byte loop that is up to ten times
  slower for the same tick.
- **Reproduced (`repro.c`):** each 520 B `REDUCE` in `rs_verify_pooled` costs exactly one tick. Times are from three runs on
  an Apple M4 Pro (macOS 27.2.1, clang 23.1.4 at `-O2`, 2026-12-28). Block times are calculated. x86_64 was not measured.

  | Build | `HAMMING` | 16M ticks | `L2` | 16M ticks |
  |---|---:|---:|---:|---:|
  | NEON | 35–36 ns | 0.6 s | 47 ns | 0.8 s |
  | Portable fallback | 345–347 ns | 5.5–5.6 s | 209–211 ns | 3.3–3.4 s |

- **Why the fallback is slow:** its loops test `rhs ? rhs[i] : pivot` for every byte (`packed.h` L194–218). At `-O2`, upstream's
  default, this keeps the compiler from vectorizing them. With the test moved out of the loops, a modified copy took 90–99 ns for
  `HAMMING` and 63–66 ns for `L2`, with the same results (same machine, clang 23.1.4 and Apple clang 21, 2026-12-29).
- **What upstream says:** the price is deliberate. `studies/arithmetic/reduce.md` projects 0.34 s with NEON, 0.57 s with
  compiler vectorization and 2.63 s without. It timed a separate loop at `-O3`, not the fallback in `packed.h`, and asks
  for full VM measurements on more CPUs.
- **Smallest fix:** charge by length, as `XOR` and `VERIFY_EQUAL` do. Moving the test out of the loops also closes much
  of the gap, but changes a function that the Lean proofs cover.

> **JR** — I expected a vectorized `REDUCE` to be cheap enough to cover with the dispatch tick.
> I had hardware wallets in mind for the portable fallback, but x86-64 builds also use it today.
> I'll check which loops the compiler vectorizes at `-O3` on x86-64 and add explicit SIMD where needed.
>
> I'd like more operations to cost just the dispatch tick if the measurements support it.
> We need to check both a block full of one operation and the cost of mixing it with expensive
> operations in the same block.
