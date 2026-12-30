# Issue 05: A later leaf's budget header can split the chain

**Type:** soft-fork compatibility (design, partly documented)

- **Where:** `register-script-legacy-hashes.md` L31 and L127–128; `register-script.md` L1760–1767.
- **What goes wrong:** the legacy-hash draft adds a second leaf version, to be activated separately, and applies "the base
  RegScript rules" to it. If that includes the `BUDGET` header, old and new nodes calculate different limits for a transaction
  that spends both leaves. Old nodes don't know the new leaf and count its input as `164 + W` CU. New nodes read its header.
  - **It declares more:** new nodes accept a transaction that old nodes reject.
  - **It declares less:** it takes less of the block's compute for new nodes, so they accept a block that old nodes reject.
- **The other reading fails too:** if only `0xda` headers count, a transaction that spends only the new leaf reserves zero
  compute and cannot run.
- **What upstream says:** a study states the right rule, that old and new nodes "must derive the same limit"
  (`studies/normalized-ops/README.md` L246–259). Neither specification contains it.
- **Reproduced (`repro.c`):** both cases, with `rs_reserve_transaction`. The new leaf is not implemented upstream, so the new
  node is modelled by passing the leaf's header to the same function.
- **In proportion:** this does not affect `0xda` alone. It needs a later leaf that activates separately and funds the shared
  budget through its header.
- **Smallest fix:** put the rule in the main specification: in a transaction with a `0xda` input, every other input always
  counts as `164 + W`. A later leaf may only add limits. BIP 440 has a similar sentence. Funding compute by weight only
  ([Design 01](../../design/01-cost-model/)) avoids the problem, because no header changes the budget.

> **JR** — Agreed. I think the separate leaf is a holdover from when `0xda` rejected the legacy hash
> opcodes. Now that the proposed encodings are `SUCCESS` markers, I'd assign them in `0xda` itself.
>
> I still want an explicit `BUDGET` so scripts can reserve compute without padding. We can total the
> reservations before execution. For transactions already using the pool, old and upgraded nodes
> must calculate the same limit. I'd spell that out in the main draft.
>
> Separately, older nodes should keep spends of unknown leaf versions out of their mempools while
> accepting blocks that satisfy their consensus rules. Upgraded nodes can admit those spends after
> checking the new rules.
