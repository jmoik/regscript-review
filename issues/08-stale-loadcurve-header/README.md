# Issue 08: The curve document gives an outdated `LOADCURVE` header

**Type:** documentation error

- **Where:** `register-curves.md` L195 says the interpreter and proofs use the header `b0 23`. The table in the same file
  (L47) and `register-script.md` L1566 give `55`.
- **What goes wrong:** the C verifier uses `55`. `b0 23` is now a `SUCCESS` marker, so a tool that follows L195 produces
  leaves that anyone can spend.
- **Reproduced (`repro.c`):** a program with `b0 23` and a failing `VERIFY` is accepted with no instruction executed. The same
  program with `55` is rejected.
- **Smallest fix:** correct the sentence, as proposed in [JeremyRubin/regscript#34](https://github.com/JeremyRubin/regscript/pull/34).

> **JR** — Fixed in [RegScript #34](https://github.com/JeremyRubin/regscript/pull/34). Thanks for catching this.

> **JR** — Separately, `BIP340SCHNORR` only works on a subset of the curves that `LOADCURVE`
> accepts. I'm skeptical about the practical need for arbitrary curves, but I wonder whether
> we should support verification on more of them.
