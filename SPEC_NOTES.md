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

## After PR #7 (merge `7ae644d`, 2026-12-07)

Notes 1 to 7 are closed by the text at `7ae644d` (rule order; rule 2; rule 3; rule 7.1; rule 7.4 and `sigDecode`;
relay policy; the derivation, now fully specified). G1 to G9 are in the file as spends 32 to 42 and the
`invalid_addresses` section. Everything was checked again (`RESULTS-7ae644d.md`); nothing disagrees with the file.

Met while checking the new cases. None changes a result.

9. **Verdicts are per input, and the text does not say so.** The test-vector section says the spends are "complete
   signed transactions, each marked valid or invalid"; the verdict is in fact for the input named by `input_index`.
   It matters for spends 21 and 42 (SIGHASH_SINGLE without a matching output, input 1): their input 0 is a 32-byte
   witness v3 program with an EMPTY witness, which fails rule 4 by itself. A validator that checks the whole
   transaction rejects it at input 0 and never reaches the rule the vector is for. In every other multi-input spend
   (2 to 9) the other input is valid. Suggest: say in the text that the verdict is for `input_index`, or give input 0
   of spends 21 and 42 a valid signature so the tested rule is the transaction's only defect.
10. **What spends 35 and 36 test (as 14 does).** Their first 3,309 bytes are spend 1's SIGHASH_ALL (0x01) signature;
    only the hash-type byte is replaced (0x80, 0x84; in 14, 0x04). They catch a validator that ignores the byte and
    verifies the SIGHASH_ALL message. A validator that skips the list of allowed types but still writes the byte
    into the message rejects them anyway, at 7.4 instead of 7.2, so it passes the vector with the wrong rule.
    Optional: a second form signed over the message with the undefined byte in the hash_type field (as spends 21 and
    42 are signed over the message a validator computes when it skips the SIGHASH_SINGLE check) would catch that one.
11. **Rule 7.1 has two conditions and no order** (stack shape; public key length). Both fail, so the result cannot
    differ; only the error string could, for a spend with both defects. No vector has both. For information.
12. **P2SH-wrapped witness v3** is stated to remain unencumbered. No vector covers it, and this checker does not
    model it. For information.
13. **The credit paragraph** says spends 32 to 42 and the invalid addresses "have not yet been checked
    independently". They now have (`RESULTS-7ae644d.md`).

## After PR #8 (merge `3ff771f`, 2026-12-07)

Notes 9, 10, 11 and 13 are closed by PR #8; everything was checked again (`RESULTS-3ff771f.md`) and nothing disagrees
with the file.

* **9** closed both ways: the text says the verdict is for the input at `input_index`, and input 0 of spends 21 and
  42 now carries a valid signature. In every multi-input spend of the file every other input is valid, and the
  transaction-level conditions that can be tested without a chain pass for all 46 spends.
* **10** closed: spends 43 to 45 sign 0x04, 0x80 and 0x84 over a message that carries the byte, and every rule before
  7.2 passes. The older form (14, 35, 36) stays in the file. See note 14 for exactly which lax validators each form
  catches.
* **11** closed: rule 7.1 states the order (stack shape, then public key length), which is the order this checker
  always used.
* **12** (P2SH-wrapped witness v3) stays a note. The author's reason
  ([comment](https://github.com/Zaenus/btc-safe/issues/2#issuecomment-7490402331)): the vectors are per input. Agreed:
  a P2SH-wrapped program is not validated under these rules at all.
* **13** closed: the credit paragraph records the check of `7ae644d`.

Met while checking PR #8. It changes no result.

14. **Which message an undefined hash type is "signed over" (for information).** BIP-341 lists "using any undefined
    hash_type" as a validation failure (`bip-0341.mediawiki` line 94 at the pinned commit), so it defines no SigMsg for
    0x04, 0x80 or 0x84, and rule 7.3 imports SigMsg "exactly as defined in BIP-341". A validator that nevertheless
    fails to reject the byte computes some message, and two computations are natural. They agree on every defined
    type and differ on these bytes:
    * BIP-341's field rules applied as written, by bit masks: `sha_outputs` is included "if hash_type & 3 does not
      equal SIGHASH_NONE or SIGHASH_SINGLE" (line 111). Included for 0x04, 0x80, 0x84.
    * The structure of Bitcoin Core's `SignatureHashSchnorr` (v28.0, `src/script/interpreter.cpp` lines 1509 and
      1523): `output_type = hash_type & 3` (ALL for 0x00), and `sha_outputs` only `if (output_type == SIGHASH_ALL)`. Left out for
      0x04, 0x80, 0x84.

    Spends 43 to 45 are signed over the first. So:

    | vector | lax validator computing by the text | lax validator of Core's structure | lax validator ignoring the byte |
    |---|---|---|---|
    | 43, 44, 45 | accepts (caught) | rejects at 7.4 (right verdict, wrong rule) | rejects at 7.4 |
    | 14, 35, 36 | rejects at 7.4 | rejects at 7.4 | accepts (caught) |

    The middle column is the only gap, and it is a narrow one: Core's function carries its own range check (line
    1511), so code that reuses it unchanged rejects the byte before computing anything. A validator would have to copy
    Core's structure and drop that check. The text's sentence that 43 to 45 "fail only at rule 7.2" is accurate in the
    sense that nothing else in the spend is defective. If completeness is wanted, a third form signed over the
    message without `sha_outputs` would close the column; a sentence saying which computation 43 to 45 use would
    serve as well. Neither is needed for the vectors to be correct.

## Closed (2026-12-07)

Note 14 is closed by [Zaenus/btc-safe#9](https://github.com/Zaenus/btc-safe/pull/9) (merge `17e6e67`): the text now
says which message spends 43 to 45 are signed over (BIP-341's field rules applied to the byte, `sha_outputs`
included), that BIP-341 defines no SigMsg for undefined hash types, and that the structure of Bitcoin Core's
`SignatureHashSchnorr` would leave `sha_outputs` out. The credit paragraph records the check of `3ff771f`.

At `17e6e67` the vector file is byte for byte the file checked at `3ff771f` (SHA-256
`32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e`), so `RESULTS-3ff771f.md` is the result for the
final file. Only the text differs; a copy is in `upstream/17e6e67/` (SHA-256
`d2d64b4c8cec4ef1243a168bd43bfeef18df1eca28acc8ae1a986e83d714f955`). The issue
([Zaenus/btc-safe#2](https://github.com/Zaenus/btc-safe/issues/2)) was closed by the author on 2026-12-07.

All notes, 1 to 14: closed, or left as notes by agreement (12). Nothing is open.
