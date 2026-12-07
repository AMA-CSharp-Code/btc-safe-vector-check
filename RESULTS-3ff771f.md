# Results for the vectors after PR #8

Vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 3ff771f56af93646367a09986b216e646e960c77` (SHA-256 `32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e`). BIP text at the same commit: SHA-256 `4528e4c2773ae4d2f0f38cfdca8c68061b4ff07c8844aeb7de0af2811d9b15e7`.

The validator is the one written from the text at `a6890b5`, still unchanged. The reference code was not read.

ML-DSA-65 libraries in this run: **pq-crystals and openssl are the independent implementations** and must agree for a verdict. dilithium-py generated the vectors' signatures; it is run as a control and is not an independent check.

## Summary

* Against the `7ae644d` file: top-level sections all identical (constants, derivation, generator, invalid_addresses, keys, notes, sighash, title); spends 43 -> 46; of the old spends only 21, 42 changed, in input 0's witness only.
* All spends: **46 of 46** match on valid, standard, upgradable and reason; the new spends 43-45: **3 of 3**.
* Spends 43-45 are valid signatures over BIP-341's SigMsg evaluated by the text's formulas with the undefined byte, and every rule before 7.2 passes. See the section on them for what that does and does not establish.
* Other inputs: 10 other inputs in 10 multi-input spends, 0 not valid. Transaction-level conditions testable without a chain: 46 of 46 spends pass all of them.
* Regression: every check made at `7ae644d`, run again on this file, gives the recorded result: invalid_addresses yes, derivation yes, bip39_selftest yes, hint_detail yes, undo yes, address_single_change yes, isolation yes, nearest_old_spend yes, validator rows of spends 0-42 yes. (Compared on the libraries of this run. Not compared, because it is expected to differ: other_inputs (input 0 of spends 21 and 42 is now valid). The optional Japanese BIP-39 set is left out of the comparison; in this run: 24 of 24 (24 passphrases changed by NFKD).)

## What changed in spends 21 and 42

* **21**: `{"json_keys_changed": ["tx"], "fields_that_differ": ["in0.witness.n", "in0.witness[0]", "in0.witness[1]"], "txid_unchanged": true, "serialization_without_witness_unchanged": true, "spent_outputs_unchanged": true, "tested_input_witness_unchanged": true, "verdict_fields_unchanged": true, "input_0_witness_sizes_before": [], "input_0_witness_sizes_now": [3309, 1953]}`
* **42**: `{"json_keys_changed": ["tx"], "fields_that_differ": ["in0.witness.n", "in0.witness[0]", "in0.witness[1]"], "txid_unchanged": true, "serialization_without_witness_unchanged": true, "spent_outputs_unchanged": true, "tested_input_witness_unchanged": true, "verdict_fields_unchanged": true, "input_0_witness_sizes_before": [], "input_0_witness_sizes_now": [3309, 1953]}`

Input 0 is now valid by itself. The tested input is byte for byte what it was, so it is still a valid signature over the message a validator computes when it skips the SIGHASH_SINGLE check:

* **21**: `{"tested_input": 1, "tested_input_rule": "7.3", "tested_input_hash_type": "0x03", "input_0_valid": true, "input_0_rule": "ok", "input_0_ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "input_0_signature_bytes": 3309, "input_0_hash_type": "0x00", "input_0_and_tested_input_use_the_same_key": false, "tested_input_verifies_over_the_message_with_the_single_check_skipped": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **42**: `{"tested_input": 1, "tested_input_rule": "7.3", "tested_input_hash_type": "0x83", "input_0_valid": true, "input_0_rule": "ok", "input_0_ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "input_0_signature_bytes": 3309, "input_0_hash_type": "0x00", "input_0_and_tested_input_use_the_same_key": false, "tested_input_verifies_over_the_message_with_the_single_check_skipped": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`

## Spends 43 to 45

| # | description | file: error | ours: rule | all four match |
|---|---|---|---|---|
| 43 | invalid: undefined hash type 0x04, signed over the SigMsg carrying 0x04 | invalid explicit hash type 0x04 | 7.2b | yes |
| 44 | invalid: undefined hash type 0x80, signed over the SigMsg carrying 0x80 | invalid explicit hash type 0x80 | 7.2b | yes |
| 45 | invalid: undefined hash type 0x84, signed over the SigMsg carrying 0x84 | invalid explicit hash type 0x84 | 7.2b | yes |

### What "the SigMsg carrying the byte" is

BIP-341 forbids undefined hash types (`bip-0341.mediawiki` line 94 at the pinned `bitcoin/bips` commit), so it defines no SigMsg for 0x04, 0x80 or 0x84. A validator that fails to reject such a byte still computes some message, and two computations are natural:

* **By the text**: BIP-341's field rules applied as written, by bit masks. `sha_outputs` is included "if hash_type & 3 does not equal SIGHASH_NONE or SIGHASH_SINGLE" (line 111), so for these bytes it is included.
* **Core's shape**: the structure of Bitcoin Core's `SignatureHashSchnorr` (v28.0, `src/script/interpreter.cpp`) with its range check (line 1511) taken out. There `output_type = hash_type & 3` (ALL for 0x00) and `sha_outputs` is written only `if (output_type == SIGHASH_ALL)` (lines 1509, 1523), so for these bytes it is left out.

Both are written out in `check_3ff771f.py` from those sources, separately from `vc/bip341.py`. On the defined types (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83) of every spend's tested input they agree with it and with each other: 318 messages compared, 0 mismatches. On the undefined bytes they differ by exactly the 32-byte `sha_outputs`:

* spend 43, byte 0x04: `{"by_text_equals_the_defined_message_with_the_byte_substituted": true, "by_text_length": 174, "core_shape_length": 142, "core_shape_is_the_text_message_with_sha_outputs_removed": true}`
* spend 44, byte 0x80: `{"by_text_equals_the_defined_message_with_the_byte_substituted": true, "by_text_length": 125, "core_shape_length": 93, "core_shape_is_the_text_message_with_sha_outputs_removed": true}`
* spend 45, byte 0x84: `{"by_text_equals_the_defined_message_with_the_byte_substituted": true, "by_text_length": 125, "core_shape_length": 93, "core_shape_is_the_text_message_with_sha_outputs_removed": true}`

### What each vector's signature is valid over

| # | form | byte | our rule | rules before 7.2 all pass | over the message by the text | over the message of Core's shape | over the SIGHASH_ALL message |
|---|---|---|---|---|---|---|---|
| 43 | new (PR #8) | 0x04 | 7.2b | yes | pq-crystals accept, openssl accept, dilithium-py accept | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals reject, openssl reject, dilithium-py reject |
| 44 | new (PR #8) | 0x80 | 7.2b | yes | pq-crystals accept, openssl accept, dilithium-py accept | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals reject, openssl reject, dilithium-py reject |
| 45 | new (PR #8) | 0x84 | 7.2b | yes | pq-crystals accept, openssl accept, dilithium-py accept | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals reject, openssl reject, dilithium-py reject |
| 14 | older | 0x04 | 7.2b | yes | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals accept, openssl accept, dilithium-py accept |
| 35 | older | 0x80 | 7.2b | yes | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals accept, openssl accept, dilithium-py accept |
| 36 | older | 0x84 | 7.2b | yes | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals accept, openssl accept, dilithium-py accept |

### What a lax validator would do with each

A validator that does not reject the undefined byte (neither rule 7.2's list nor BIP-341's own restriction) reaches rule 7.4 with whatever message it computes:

| # | form | computes the message by the text | has Core's shape | ignores the byte (verifies SIGHASH_ALL) |
|---|---|---|---|---|
| 43 | new (PR #8) | ACCEPT | reject at 7.4 | reject at 7.4 |
| 44 | new (PR #8) | ACCEPT | reject at 7.4 | reject at 7.4 |
| 45 | new (PR #8) | ACCEPT | reject at 7.4 | reject at 7.4 |
| 14 | older | reject at 7.4 | reject at 7.4 | ACCEPT |
| 35 | older | reject at 7.4 | reject at 7.4 | ACCEPT |
| 36 | older | reject at 7.4 | reject at 7.4 | ACCEPT |

So 43-45 catch a lax validator that follows BIP-341's text, and 14, 35, 36 catch one that ignores the byte. A lax validator of Core's shape rejects all six at rule 7.4, i.e. with the right verdict and the wrong rule. Core's function carries its own range check, so code that reuses it unchanged is not lax in the first place.

Each new spend against the older one with the same byte (fields that differ): 43 vs 14: in0.witness[0]; 44 vs 35: in0.witness[0]; 45 vs 36: in0.witness[0].

## Other inputs, and the transactions as wholes

The text now says: "Every other input in the transaction is valid, so a validator that checks whole transactions reaches the same rule." Inputs:

| spend | file's verdict is for input | file: valid | other inputs |
|---|---|---|---|
| 2 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 3 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 4 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 5 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 6 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 7 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 8 | 0 | True | input 1: valid (rule ok), witness elements: 2 |
| 9 | 1 | True | input 0: valid (rule ok), witness elements: 2 |
| 21 | 1 | False | input 0: valid (rule ok), witness elements: 2 |
| 42 | 1 | False | input 0: valid (rule ok), witness elements: 2 |

Transactions: for all 46 spends, the conditions this checker can test without a chain (inputs match spent outputs, no duplicate inputs, has outputs, values in range, outputs do not exceed inputs, locktime is 0, weight at most 400000): spends failing any: none; largest weight 11,254 WU. Not tested, because they need chain context: that the spent outputs exist and are unspent, coinbase maturity, BIP-68 relative locks.

## Text

Rule 7.1 now reads: the stack must be exactly `[signature, key_blob]`; *then* the public key must be 1,952 bytes. The validator has always checked in that order (`vc/validator.py`: 7.1a, then 7.1b).

## Environment

* vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 3ff771f56af93646367a09986b216e646e960c77`
* vectors_sha256: `32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e`
* bip_text_sha256: `4528e4c2773ae4d2f0f38cfdca8c68061b4ff07c8844aeb7de0af2811d9b15e7`
* libraries_in_this_run: `['pq-crystals', 'openssl', 'dilithium-py']`
* independent_libraries_in_this_run: `['pq-crystals', 'openssl']`
* pq_crystals_commit: `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`
* python: `3.14.3`
* platform: `Windows-11-10.0.22631-SP0`
* bitcoin_bips_commit: `8a959f1c18583398b56f5e727c26ce2d2619020e`
* bitcoin_core_source_read: `bitcoin/bitcoin v28.0 src/script/interpreter.cpp, SignatureHashSchnorr (lines 1478-1554)`
* openssl_version: `OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)`
* dilithium_py_version: `1.4.0`
