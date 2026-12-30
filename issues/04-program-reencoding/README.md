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

  <mark>JR: I truly think this is fine. We just need a standard relay compressor, and it can be upgraded over time if we want to. We can even, if we like, update relay-WTXID to operate on the decompressed program bytes, or even just entirely drop the program itself (keeping the hash path) and WTXID is still fully bound. Updating for a different relay-WTXID is a bit of a hassle, but very doable. Signature message commitment isn't foolproof, and maybe is a bit of a layer violation. I agree we could consider it. WTXID malleability is only an issue for relay reasons fwiw.
  Another option would be to have encoder "seasons" and every so often do a fork where we retire the old standard encoder and switch to a new one. I don't love that as encoding isnt a bijection, but it could be an option.
  </mark>
