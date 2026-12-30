# Design 02: Limits of 520 B per value and 520 kB of memory

**Type:** design observation, not a bug. Written by a co-author of GSR.

RegScript caps every register and memory slot at **520 bytes** (`register-script.md` L296) and all working memory at
**520,000 bytes** (L1614–1626). Both numbers come from Bitcoin Script (520 B × 1,000 stack items), not from the needs of
post-quantum signatures or covenants.

## Why it matters

1. **A soft fork cannot raise them.** That takes a new leaf version. The 520 is also built into the encoding: bank descriptors
   pack fixed widths (1–520), variable widths (521–1040) and flags into one 12-bit code (L1281–1282,
   `interpreter/verify.c` L536–547). And `REDUCE` charges one tick at any length, which only works while values stay small.
2. **Some workloads already outgrow 520 B.** Falcon-512 has an 896 B packed public key and a 1,024 B uncompressed `s2`, and
   [falcon-gsr](https://github.com/bitcoin-gsr/falcon-gsr) multiplies two 2,560 B numbers in one operation. Transactions with a
   few inputs also exceed 520 B. All of these must be split across registers.
3. **The 520 kB limit has held so far.** STARK verifiers read their proof from the witness as a stream, so upstream's 224,896 B
   Stwo proof (`p2mr-program-compression.md` L439) does not count against it. It binds only for programs that need random access
   to more.

## What memory costs a node

| | Tapscript (`0xc0`) | GSR (`0xc2`) | RegScript (`0xda`) |
|---|---:|---:|---:|
| Data limit per input | 520 kB | 8 MB | 520 kB |
| Script and data, per thread | ~5 MB | ~24 MB | ~0.7 MB, or ~4.5 MB without paging |
| Worst block found, 16 threads (Linux / macOS) | 0.32 / 0.95 GB | 0.68 / 1.53 GB | not measured |

*RegScript figures are calculated from the drafts. The block figures are whole-node measurements without a filled coin cache or
mempool.*

- **In RegScript's favour:** it needs far less memory per thread, which also suits CPU caches.
- **In GSR's favour:** more than Tapscript, but under 2 GB. Its limits (4 MB per value, 8 MB in total) are not part of the
  encoding or the prices.
- **The page rule** saves roughly 60 MB across 16 threads, but every validator must enforce it, even with the whole program in
  memory. [Issue 06](../../issues/06-p2-c-vs-python-split/) has both sides.

## Suggested change

Separate value width from the 12-bit code and price `REDUCE` by length. Then raise the value limit, and leave headroom in the
memory limit. Drop the page rule and only limit the size of the decoded program.

> **JR** — I'd separate the 520-byte value limit from the 520 kB memory limit. The Falcon examples
> show why wider values might help. We'd need to rerun the cost analysis at any new width,
> particularly for [`REDUCE`](../../issues/03-reduce-scalar-underpricing/).
>
> I used 520 kB as a starting point because that's how much payload Script's stacks can hold.
> I'd compare peak memory per validation thread, including overhead on both sides. If RegScript
> has less overhead, we could use the savings for a larger arena or keep the smaller footprint.
> What workload needs random access to more than 520 kB? Parsing an entire maximum-weight block
> comes to mind, but I'd like a concrete use case to guide the choice.
