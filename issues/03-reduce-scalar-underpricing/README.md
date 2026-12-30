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

<mark>JR: This is going to be super fast on almost every real platform. The fallback path is really for platform-free fallback, such as running on a random microcontroller for a HWW, not for a real CPU. Maybe we need more specific support for vectorizing, but this should always just be really fast, even most compilers will figure out how to crush it, which is why I made it free... Can ensure more testing happens to ensure this is accurate. Probably, ideally we can make _more_ operations 0 cost as even a block full of them won't be slow. The main reason I suppose to charge is so that you don't do a bunch of stuff _then_ hit the expensive ops. I will check and verify that O3 gets vectorized for X86/add the manual SIMD implementation.</mark>