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


<mark>JR: ACK, you can link it against a different library, fast openssl really provides evidence that it can be fast. But would require a new library (I think all the hashstone, waystone, etc also would need)</mark>



2. **Relay normalization pins `libzstd 1.5.7` at level 20** (`p2mr-program-compression.md` L293–305). Consensus decoding does not
   need it. But the relay policy that limits re-encoding ([Issue 04](../../issues/04-program-reencoding/)) needs byte-identical
   compressor output, so Core would have to ship that exact version.


<mark>ACK, that can be a integration decision of what to use, libzstd or a custom minimal version (which there is one in the libzstd repo).</mark>

3. **A C++ rewrite loses the proofs.** Upstream's Lean pipeline generates 116 verifier and 31 decoder functions into the C files
   and verifies the compiled RV64 binary (`lean/PROOF_TRUST.md` L9–27). Shipping the generated C keeps the link to the source, but
   Core runs on x86_64 and ARM64. The page checks ([Issue 06](../../issues/06-p2-c-vs-python-split/)), P-521 and the callbacks stay
   unproved, as does explicit-curve arithmetic above 4-byte fields (`register-curves.md` L205–208).


<mark>JR: Translation proofs are in progress! C files can be linked directly, no need to C++ ify it.</mark>

4. **It depends on BIP 360 (P2MR)**, which is not activated.


<mark>JR: Generally, so what? The main reason to pay attention to things is if they need to go in at the same time as P2MR, Scoped Authorization Delegation and Compression would (for different reasons -- scoped would work later, but not for non-opted-in non-target outputs, so opt-in must be a-priori, compression must be included with p2mr for it to ever work)</mark>

## Suggested changes

- Keep P-521, but give it a small backend without OpenSSL. Proven field arithmetic for it already exists:
  [fiat-crypto](https://github.com/mit-plv/fiat-crypto) as portable C, and
  [s2n-bignum](https://github.com/awslabs/s2n-bignum) as x86-64 and ARM64 assembly, which also has the point operations. Then set
  its price (3,000 ticks today) from that backend, on several CPUs. We have not measured either library. The cost is more consensus code to
  audit and maintain.


<mark>JR: Agreed, this makes sense to do and can be proven to implement correctly. Think it should be a standalone repo though, because it could be used by all the stone proposals...</mark>
- Commit to the transmitted program in the sighash ([Issue 04](../../issues/04-program-reencoding/)), so that relay needs no
  normalization.

<mark>semi-NACK; this breaks some nice properties IMHO...
For example, what if someone makes a script intentionally malleable against encoding / has no signature is a covenant? We can't generally be sure that such a rule would work, and then we can't do better compressions in the future either. I think relay normalization is fine?
</mark>
- Decide early whether Core ships the Lean-generated C or treats the Lean model as a specification only.

<mark>JR: The C.</mark>
