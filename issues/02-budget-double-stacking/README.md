# Issue 02: The compute budget comes on top of block weight

**Type:** validation budget (design)

- **Where:** `register-script.md` L1754–1781; `interpreter/verify.c` L606–634 (`rs_reserve_transaction`);
  `demo/register_validation.py` L47–66.
- **What goes wrong:**
  1. **Two limits add up.** A 372 WU transaction can declare all 4,000,000 CU of a block. The other 3,999,628 WU stay free
     for Tapscript at today's worst case.
  2. **Other inputs fund the pool.** In a transaction with a `0xda` input, every other input adds `164 + W` CU, even if
     that weight already pays for its own signature checks.
  3. **Cheap to relay, expensive to reject.** A 385 WU transaction can run about 15.93M ticks and then fail.
  4. **A maximal budget blocks fee inputs.** A leaf that declares 4,000,000 CU cannot be spent with an ordinary second
     input, because any contribution exceeds the cap. Only a `0xda` input that declares 0 CU still fits.
  5. **Block building gets harder.** One transaction can use up the compute and crowd out others that still fit by weight, so
     miners must pack two limits at once.
- **What upstream says:** the two limits apply independently (`register-script.md` L1766–1767). We found no text that adds
  them up, no relay limit on declared compute, and no warning about large declarations. Letting every input fund the pool is
  deliberate: old and new nodes must compute the same limit after a soft fork (`studies/normalized-ops/README.md`
  L246–252). A fixed list of excluded input types, as in BIP 440, achieves that too, without paying twice.
- **Reproduced (`repro.c`):** items 1–4, with exact return values and tick counts from `rs_reserve_transaction` and
  `rs_verify_pooled`.
- **Smallest fix:** drop the second block cap and fund compute only from weight that has no limit of its own: outputs,
  overhead and `0xda` inputs. If spends must be able to buy extra compute, count it as weight. [Design 01](../../design/01-cost-model/README.md#single-cap-effective_weight-and-budget-trade-offs)
  gives the formula.

<mark>JR: Seem fixable/already designed? I think the budget rule just needs to go in with the weight... it's designed to be compatible. Sort of like option 2, but option 2 makes some mistakes. I think inputs should not permit work sharing. Use it or lose it. Wallets should be designed to not blow the entire budget to make invalid scripts, alternatively we could set the max CU decl to be a buffer below (e.g., 98% max).
</mark>