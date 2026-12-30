# Design 07: Open question: should integers be wider than 64 bits?

**Type:** open question, not a suggestion. Written by a co-author of GSR, which has numbers of up to 4 MB.

RegScript calculates with 64-bit words (`register-script.md` L903–934). Larger numbers must be split into words and multiplied in a
loop. The alternative is to let the arithmetic instructions take larger numbers, up to a fixed limit.

## What it costs today

One multiplication of two numbers, with a simple loop, checked in Python and C at `535375fa`:

| Size | RegScript today | `OP_MUL` in GSR |
|---|---:|---:|
| 4 words (256 bits) | 217 ticks | 1.9 ticks (4,708 varops) |
| 8 words (512 bits) | 741 ticks | 3.6 ticks (8,964 varops) |

An optimized program would do better, but the `MULADD` instructions alone cost 48 and 192 ticks.

## For wider integers

- **Some programs become practical.** Pairing-based proofs and other curves need 254 to 381-bit numbers. In GSR, a Groth16 verifier
  on BN254 weighs 16,720 WU ([groth16-fs-verifier](https://github.com/jmoik/groth16-fs-verifier)).
- **Upstream has already measured the effect.** With trial instructions for modular arithmetic, a signature check on a 384-bit curve
  written in script fell from 380,835 to 40,462 WU under older rules (`studies/finney-modular/README.md` L32–33). Without them, the
  same check weighs 130,788 WU today (`studies/finney384.md`).
- **It fits the register model.** Registers already hold up to 520 bytes, but arithmetic works on 8. While calculating, a 256 to
  512-bit number takes 4 to 8 of the 15 registers, or extra instructions to cut out and store its words. With wider integers it
  takes one. The C code already does arithmetic on up to 66 bytes for `LOADCURVE` (`interpreter/explicit_curve.c`).

## Against

- **The most likely first programs don't need them.** None of upstream's 14 hash-based programs multiplies at all
  (`studies/arithmetic/README.md` L3), and STARK verifiers mostly use small fields.
- **Schnorr signatures on other curves already have an instruction**, for fields of up to 66 bytes.
- **It can wait.** A soft fork can add new instructions later, unlike a higher value limit ([Design 02](../02-memory-and-value-limits/)).
- **It is more to specify, price and prove.**

## If so, how wide?

**The existing 520-byte value limit looks simplest.** It needs no second limit, and upstream's trial instructions already worked on 1
to 520 bytes. `MUL` can keep writing the low and high halves of a product to two places, so each half fits in a value.

| Limit | Covers |
|---|---|
| 4 words | BN254 and `secp256k1` |
| 8 words | Also BLS12-381 and upstream's 384-bit curve |
| 520 bytes | Also P-521, 4,096-bit numbers, and Falcon in pieces: 25 products of 512 bytes instead of one of 2,560 |

The price must then grow with the length of both numbers. At GSR's prices, a product of two 520-byte numbers costs about 117 ticks. A
smaller limit would only make sense to keep the implementation and its proofs small.

There is also a choice of form. Wider `ADD`, `SUB` and `MUL` are the more general one. Modular instructions, as in upstream's trial, save
the witness data that otherwise proves each reduction, but need a division.

A pairing-based verifier written in today's RegScript would show how much this matters.

> **JR** — I think this is a real limitation for people implementing their own arithmetic.
> It might make sense to keep the 64-bit instructions and add separate wide operations.
> I've also considered a compact arithmetic section like
> `CIRCUIT { r1 <- r0 + r0; r1,r0 <- r1 * r1; }`. That might let us vectorize work across limbs.
>
> How wide should we go? I'd consider 260 bytes (`MAX_ELEM / 2`) or less if we want the entire
> product to fit in one register. If `MUL` writes the high and low halves separately, as suggested
> here, both halves fit even with 520-byte operands.
