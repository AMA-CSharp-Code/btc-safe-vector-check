# Notes on the BIP text, met while implementing it

Written while implementing rules 1-7 from `docs/bip/0001-pq-address-format.md` at `a6890b5`
without reading the reference code, and from an independent second reading of our code against
the text. None of these changes a result for the current vectors. Each says where two careful
implementers could differ, and suggests wording or a vector.

## Ordering and scope of the rules

1. **Rule 1 before rule 2.** A non-32-byte v3 program with a non-empty scriptSig fails, because
   rule 1 comes first (Bitcoin Core does the same: its WITNESS_MALLEATED check precedes the
   version dispatch). Read as "rule 2 succeeds whatever else", it would pass. No vector covers it.
   Suggest: a vector, and "Rules are applied in order; the first that fails or succeeds decides."
2. **Rule 2 and an empty witness.** "The spend succeeds" does not say whether the witness may be
   empty. Vector 31 settles it (20-byte program, empty witness, valid). Suggest "succeeds whatever
   the witness" in the text.
3. **Rule 7.1, "the stack".** It means the stack left after rule 3 removes an annex. Vector 10
   settles it (three elements with an annex, valid). Suggest "the remaining stack".
4. **Rule 3 with an empty last element.** "The first byte of the last element" is undefined for an
   empty element. Reading it as "no annex" is BIP-341's reading. The outcome is the same today (the
   empty element becomes the key blob and fails rule 5), but would matter if a later key type
   allowed an empty key blob. Suggest "is non-empty and its first byte is 0x50".

## Signature encoding

5. **Canonical ML-DSA encodings.** Rule 7.4 cites FIPS 204 Algorithm 3. FIPS 204's sigDecode and
   HintBitUnpack (Algorithms 27 and 21) reject non-canonical hint encodings, and all three
   libraries we ran do (section D). A verifier that skipped those checks would accept several
   encodings of one signature, i.e. a third party could change the wtxid. Suggest: state that
   a signature that FIPS 204 sigDecode rejects is invalid, and add one vector with a non-zero
   byte in an unused hint slot.

## Policy and wallet sections

6. **Relay policy scope.** The three bullets (annex, undefined key type, non-32-byte program)
   do not say whether Bitcoin Core's other witness policy limits (stack item counts and sizes)
   also apply to v3 inputs. We applied only the three bullets and the 400,000 WU limit.
7. **Derivation.** "SLIP-10-style HMAC-SHA512 derivation with path `m/3'/coin'/account'/index'`"
   does not give the HMAC key, the child-index encoding or how the 32-byte seed is taken from the
   output. The mnemonic-to-seed step of the derivation vectors cannot be implemented from the text
   alone. (We checked only key-generation seed to key and address.)

## For information

8. **The `sig_msg` label.** BIP-341's own wallet test vectors (`bip-0341/wallet-test-vectors.json`)
   name the epoch-prefixed preimage `sigMsg` too: their `sigMsg` is `0x00 || SigMsg`, the exact
   input to `TaggedHash("TapSighash", .)`. So the file's original naming followed BIP-341's vector
   convention; the clarified wording at HEAD removes the doubt either way.

## Candidate vectors for gaps

| # | case | expected |
|---|---|---|
| G1 | 20-byte v3 program, non-empty scriptSig | invalid, rule 1 |
| G2 | valid spend with a non-zero byte in an unused hint index slot | invalid, rule 7.4 |
| G3 | explicit hash types 0x80 and 0x84 | invalid, rule 7.2 |
| G4 | key type 0x01 with a 1,953-byte public key (too long) | invalid, rule 7.1 |
| G5 | signature with the empty context, and one over the BIP-341 TapSighash of the same tx | invalid, rule 7.4 |
| G6 | one-element stack whose element starts with 0x50 and matches the commitment | invalid, rule 6 (rule 3 needs two elements) |
| G7 | undefined key type with an annex | valid, non-standard |
| G8 | invalid addresses: the bech32 (non-m) form of a v3 program, a wrong HRP | rejected |
| G9 | SIGHASH_SINGLE\|ANYONECANPAY (0x83) without a matching output | invalid, rule 7.3 |
