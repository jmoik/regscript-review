# Issue 07: A failed host callback looks like an invalid spend

**Type:** API hazard (documented)

- **Where:** `interpreter/verify.c` L643 (only `authenticate` is checked for `NULL`); `interpreter/native_curve.c` L188–209;
  `interpreter/openssl_hash.c` L17–45.
- **What goes wrong:** when a callback is missing or fails, `rs_verify` returns `false` and `rs_workspace_error` returns
  `RS_WORKSPACE_OK`, exactly as for a bad signature. A node that uses the bundled P-521 callback could reject a valid block
  after a failed allocation. secp256k1 checks allocate nothing per call and are not affected.
- **What upstream says:** callbacks must set a host-side error (`interpreter/register_script.h` L23–25), and the host must
  check its own diagnostics before it reports an invalid spend (`interpreter/README.md` L174–178, L196–204).
- **Why that is not enough:** the four callbacks in the README's own example (L113–127) ignore `user` and record nothing.
  A host that follows the example has no diagnostic to check.
- **Reproduced (`repro.c`):** `HASH`, `SIGHASH` and `BIP340SCHNORR` with `NULL` callbacks, and a simulated allocation
  failure, give the same outputs as an invalid signature.
- **Smallest fix:** return valid, invalid or host error as three separate results, and reject `NULL` callbacks at entry.

> **JR** — Agreed. The host needs to know why verification failed so it can distinguish an
> operational failure from an invalid spend. Could we also require the libraries we link against
> to be deterministic and avoid allocating during verification?
