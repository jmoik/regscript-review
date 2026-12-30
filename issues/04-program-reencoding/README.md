# Issue 04: Anyone can re-encode a signed program

**Type:** third-party malleability (design, partly documented)

- **Where:** `p2mr-program-compression.md` L462–479 (malleability), L288–308 and L342–358 (relay normalization).
- **What goes wrong:** signatures do not commit to the encoding of the program. Without a key, anyone can swap the raw and
  the compressed form. Both are valid and share a txid, but the weight, fee rate and wtxid change.
- **In Bitcoin today:** a Tapscript cannot be re-encoded like this. The leaf hash commits to the exact bytes that are sent, and
  signatures cover that hash. Only witness data that the script does not check can be changed.
- **What upstream says:** nodes that apply the same relay rules converge on one form. A relayer can change the weight, but
  "A peer can already do the same by editing a signature."
- **Why that is not enough:** an edited signature makes the transaction invalid, while a re-encoded program stays valid.
  Normalization is optional and depends on one encoder version. It is also far more work than decoding.
- **Reproduced (`repro.py`):** one signature is valid at 698 WU raw and 412 WU compressed. For one 131,072 B program, the
  relay encoder takes 34 ms and the consensus decoder 0.04 ms (Apple M4 Pro, 2026-12-28). The effect on relay is reasoning,
  not a test.
- **In proportion:** many programs do not shrink. Upstream's study compressed 17 of 76 witnesses (L457–458). GSR has a
  related hole: a relayer can add zero bytes to an argument that is only used as a number.
- **Smallest fix:** commit to the transmitted program item in the signature message. The cost is that relays and miners can
  no longer compress a program for the sender.

> **JR** — I'm comfortable letting relayers and miners recompress a signed program. I'd prefer a
> standard relay encoder that we can upgrade over time. I'm open to a sighash commitment, but I'm
> reluctant to tie signatures to transport encoding. We'd lose the ability to recompress after
> signing, and the rule wouldn't help a covenant that requires no signature.
>
> My main concern with the changing wtxid is relay. We could define a separate relay ID using the
> decoded program, or explore omitting the program and retaining the Merkle path. Either approach
> would take coordination. We'd still need the actual wtxid to identify the exact witness, and we'd
> have to recheck the transaction's weight and budget after re-encoding.
>
> Another option would be encoder “seasons,” with coordinated switches from one standard encoder
> to the next. I'm less keen on that given how many encodings can represent the same program.
