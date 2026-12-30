# Issue 06: The C verifier does not enforce the page-read rule

**Type:** integration hazard (documented)

A node that calls only the two C functions accepts spends that the specification rejects.

- **Where:** the rule is in `register-script.md` L1870–1891 and `p2mr-program-compression.md` L192–198. In a compressed
  program above 128 KiB, every byte read during execution must still be in the 64 × 2 KiB page cache.
  `interpreter/verify.c` L663–674 runs on the flat decoded program and does not check this.
- **What upstream says:** the host must enforce the rule: "The pooled C call alone cannot detect that violation."
  (`interpreter/README.md` L152–158).
- **Why that is not enough:** upstream enforces it in Python, in the Lean model and its CLI, and in an unproven streaming
  experiment (`studies/p2-stream/`), but ships no C check for hosts. The C interface does not report which bytes a run
  read, so a host has to replay the execution. If it forgets, nothing warns.
- **Reproduced (`repro.py`, `helper.c`):** a 140,010 B program, 111 B compressed, calls a routine on a page that the
  schedule has overwritten. Python rejects it (`read of overwritten page`). `z16_decode_p2` plus `rs_verify_pooled`
  accept it.
- **Suggested change:** drop the rule. Consensus then only limits the decoded program's size, as it already does
  (`p2mr-program-compression.md` L270–276), and each node decides how to store the program.
  - The rule saves only about 4 MB per validation thread, roughly 60 MB across 16 threads.
  - A node that keeps the whole program in memory must still track which pages would have been overwritten. A mistake there can
    split the chain.
  - Whether a backward jump or call is valid depends on what has been overwritten by then, so compilers must arrange code
    around it.
- **In RegScript's favour:** the rule guarantees that 128 KiB of decoded code is enough to validate any program. Only
  consensus can guarantee that. Without it, a node that stores less than the whole program may have to decompress it again for
  every backward jump.
- **If the rule stays:** enforce it inside `rs_verify_pooled`, so that no caller can forget it.

> **JR** — I'd keep decompression outside the VM. If we keep paging, the C API should expose the
> execution reads the host needs to enforce the schedule. It doesn't do that today because we're
> still deciding whether to adopt paging.
>
> What I like about paging is that it lets us choose the resident code limit independently of the
> program size limit. A validator could run a compressed program larger than 128 KiB while keeping
> only 128 KiB of decoded code in memory, subject to the schedule and compute limits.
