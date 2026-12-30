# Design 05: Dependencies that complicate Bitcoin Core integration

**Type:** design and integration observation, not a bug. Written by a co-author of GSR.

Most of RegScript's C code would drop into Bitcoin Core without new dependencies:

| Component | Files | Lines | External dependencies |
|---|---|---:|---|
| VM | `verify.c`, `memory.c`, `policy.c`, `values.c`, `hash.c`, `workspace.c`, headers | 2,461 | None |
| Program decoder | `z16.c`, `z16.h` | 848 | None |
| Explicit curves | `explicit_curve.c` and its headers | 561 | None |
| `secp256k1` | `native_curve.c` | — | `libsecp256k1`, already in Core |

Four things do not:

1. **Fast P-521 depends on OpenSSL today.** It is the initial curve of every leaf (`register-curves.md` L51), and `native_curve.c`
   L5–7 uses OpenSSL for it. Core removed OpenSSL from consensus years ago. The standalone `explicit_curve.c` is about 12 times
   slower: a block of P-521 checks at the named price would take about 15 s instead of 1.2 s on an Apple M4 Pro
   ([Design 01](../01-cost-model/)).

   > **JR** — Agreed. The OpenSSL measurements show how fast P-521 verification can be.
   > For Core, I'd link the verifier against a different P-521 library.

2. **Relay normalization pins `libzstd 1.5.7` at level 20** (`p2mr-program-compression.md` L293–305). Consensus decoding does not
   need it. But the relay policy that limits re-encoding ([Issue 04](../../issues/04-program-reencoding/)) needs byte-identical
   compressor output, so Core would have to ship that exact version.

   > **JR** — I think we can leave the choice of library to the integrator. A smaller encoder
   > would work if it produced the same bytes as the reference encoder. A minimal decoder alone
   > wouldn't cover relay normalization.

3. **A C++ rewrite loses the proofs.** Upstream's Lean pipeline generates 116 verifier and 31 decoder functions into the C files
   and verifies the compiled RV64 binary (`lean/PROOF_TRUST.md` L9–27). Shipping the generated C keeps the link to the source, but
   Core runs on x86_64 and ARM64. The page checks ([Issue 06](../../issues/06-p2-c-vs-python-split/)), P-521 and the callbacks stay
   unproved, as does explicit-curve arithmetic above 4-byte fields (`register-curves.md` L205–208).

   > **JR** — Core can link the generated C directly. Work on the translation proofs is ongoing.

4. **It depends on BIP 360 (P2MR)**, which is not activated.

   > **JR** — What matters to me is which features have to activate with P2MR. Compression
   > before leaf dispatch does, because it changes how P2MR authenticates leaves. RegScript
   > itself and a dedicated opt-in compression leaf can each activate later.
   >
   > For Scoped Authorization Delegation, the timing constraint is on funding. The delegating
   > output must opt in when it's created. An existing P2MR output can still serve as the
   > authorization source.

## Suggested changes

- Keep P-521, but give it a small backend without OpenSSL. Proven field arithmetic for it already exists:
  [fiat-crypto](https://github.com/mit-plv/fiat-crypto) as portable C, and
  [s2n-bignum](https://github.com/awslabs/s2n-bignum) as x86-64 and ARM64 assembly, which also has the point operations. Then set
  its price (3,000 ticks today) from that backend, on several CPUs. We have not measured either library. The cost is more consensus code to
  audit and maintain.

  > **JR** — I'd put the P-521 backend in a standalone repository so Hashstone, Waystone and
  > RegScript could share the arithmetic and the proofs of its correctness.

- Commit to the transmitted program in the sighash ([Issue 04](../../issues/04-program-reencoding/)), so that relay needs no
  normalization.

  > **JR** — I prefer [relay normalization](../../issues/04-program-reencoding/). A covenant
  > might require no signature at all, and a signer might want to let miners recompress the
  > program later.

- Decide early whether Core ships the Lean-generated C or treats the Lean model as a specification only.

  > **JR** — I'd ship the Lean-generated C.
