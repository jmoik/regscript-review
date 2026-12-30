# Issue 01: Compression before dispatch lifts Tapscript's size bound 16×

**Type:** validation budget (design)

- **Where:** `p2mr-program-compression.md` L53–79 (decoding comes before leaf-version dispatch), L270–280 (limit
  `D <= min(4,000,000, 16 * W)`), L670–713.
- **What goes wrong:** Tapscript (`0xc0`) has no script-size or opcode limit, because block weight bounds its work.
  Decoding a `0xc0` script up to 16× before dispatch keeps the sigop budget at `50 + W`, but lifts that bound for hashing.
- **What upstream says:** ordinary Tapscript opcodes have no charge per operation (L414–418). The only bound it adds is the
  16× ratio.
- **Reproduced (`repro.cpp`):** a valid 3,995,664 B `0xc0` script compresses to 3,880 B and decodes byte for byte with
  upstream's `z16_decode_p2`. Single operations are timed and the block total is calculated: about 27.4 million
  `OP_RIPEMD160` calls on 520 B, against about 1.71 million today.
- **Smallest fix:** compress only metered leaves. Never decode `0xc0` or unassigned leaf versions before dispatch.

> **JR** — I'm happy to leave Tapscript (`0xc0`) uncompressed. I'd keep compression available for
> unassigned leaf versions so older nodes can authenticate compressed spends of future leaves.
>
> If we want to compress Tapscript, I'd look at charging varops for expensive operations like
> `OP_RIPEMD160`. We could also reconsider including Tapscript in P2MR at all.
