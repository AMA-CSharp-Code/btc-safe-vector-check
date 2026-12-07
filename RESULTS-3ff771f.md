# Results for the vectors after PR #8

Vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 3ff771f56af93646367a09986b216e646e960c77` (SHA-256 `32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e`).

The validator is the one written from the text at `a6890b5`, still unchanged. The reference code was not read.

ML-DSA-65 libraries: **pq-crystals and OpenSSL are the two independent implementations** and must agree for a verdict. dilithium-py generated the vectors' signatures; it is run as a control and is not an independent check.

## Summary

* Against the `7ae644d` file: title identical, generator identical, notes identical, constants identical, keys identical, derivation identical, sighash identical, invalid_addresses identical; spends 43 -> 46; of the old spends only 21, 42 changed.
* All spends: **46 of 46** match on valid, standard, upgradable and reason; the new spends 43-45: **3 of 3**.
* Every other input valid (the text's new statement): 10 multi-input spends, 0 with an invalid other input.
* Every check made at `7ae644d`, run again on this file, gives the recorded result: invalid_addresses yes, derivation yes, bip39_selftest yes, hint_detail yes, undo yes, address_single_change yes, isolation yes, nearest_old_spend yes.

## What changed in spends 21 and 42

* **21**: `{"json_keys_changed": ["tx"], "fields_that_differ": ["in0.witness.n", "in0.witness[0]", "in0.witness[1]"], "txid_unchanged": true, "tested_input_witness_unchanged": true, "verdict_fields_unchanged": true}`
* **42**: `{"json_keys_changed": ["tx"], "fields_that_differ": ["in0.witness.n", "in0.witness[0]", "in0.witness[1]"], "txid_unchanged": true, "tested_input_witness_unchanged": true, "verdict_fields_unchanged": true}`

Input 0 is now valid by itself, and the tested input is byte for byte what it was (so it is still signed over the message a validator computes when it skips the SIGHASH_SINGLE check):

* **21**: `{"tested_input": 1, "tested_input_rule": "7.3", "hash_type": "0x3", "input_0_valid": true, "input_0_rule": "ok", "input_0_ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "input_0_hash_type": "0x0", "tested_input_still_verifies_over_the_message_with_the_single_check_skipped": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **42**: `{"tested_input": 1, "tested_input_rule": "7.3", "hash_type": "0x83", "input_0_valid": true, "input_0_rule": "ok", "input_0_ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "input_0_hash_type": "0x0", "tested_input_still_verifies_over_the_message_with_the_single_check_skipped": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`

## Spends 43 to 45

| # | description | file: error | ours: rule | all four match |
|---|---|---|---|---|
| 43 | invalid: undefined hash type 0x04, signed over the SigMsg carrying 0x04 | invalid explicit hash type 0x04 | 7.2b | yes |
| 44 | invalid: undefined hash type 0x80, signed over the SigMsg carrying 0x80 | invalid explicit hash type 0x80 | 7.2b | yes |
| 45 | invalid: undefined hash type 0x84, signed over the SigMsg carrying 0x84 | invalid explicit hash type 0x84 | 7.2b | yes |

"Signed over the SigMsg carrying the byte", checked directly. The message is BIP-341's SigMsg evaluated with the undefined byte: the byte in the hash_type field, inputs by its 0x80 bit, outputs by its low two bits (0 = all outputs). A validator that had no list of allowed types would reach rule 7.4 with that message. The older form (14, 35, 36: a SIGHASH_ALL signature with the byte replaced) is shown for comparison:

| # | form | byte | our rule | verifies over the message carrying the byte | verifies over the SIGHASH_ALL message | a validator without the list would |
|---|---|---|---|---|---|---|
| 43 | new | 0x4 | 7.2b | pq-crystals accept, openssl accept, dilithium-py accept | pq-crystals reject, openssl reject, dilithium-py reject | ACCEPT |
| 44 | new | 0x80 | 7.2b | pq-crystals accept, openssl accept, dilithium-py accept | pq-crystals reject, openssl reject, dilithium-py reject | ACCEPT |
| 45 | new | 0x84 | 7.2b | pq-crystals accept, openssl accept, dilithium-py accept | pq-crystals reject, openssl reject, dilithium-py reject | ACCEPT |
| 14 | older | 0x4 | 7.2b | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals accept, openssl accept, dilithium-py accept | reject at 7.4 |
| 35 | older | 0x80 | 7.2b | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals accept, openssl accept, dilithium-py accept | reject at 7.4 |
| 36 | older | 0x84 | 7.2b | pq-crystals reject, openssl reject, dilithium-py reject | pq-crystals accept, openssl accept, dilithium-py accept | reject at 7.4 |

Rules passed before 7.2 by 43, 44, 45: 43: 1:pass, 2:pass, 3:no annex, 4:pass, 5:pass, 6:pass (key type 0x01), 7.1:pass; 44: 1:pass, 2:pass, 3:no annex, 4:pass, 5:pass, 6:pass (key type 0x01), 7.1:pass; 45: 1:pass, 2:pass, 3:no annex, 4:pass, 5:pass, 6:pass (key type 0x01), 7.1:pass.

Each new spend against the older one with the same byte (fields that differ): 43 vs 14: in0.witness[0]; 44 vs 35: in0.witness[0]; 45 vs 36: in0.witness[0].

## Other inputs of multi-input spends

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

## Text

Rule 7.1 now reads: the stack must be exactly `[signature, key_blob]`; *then* the public key must be 1,952 bytes. The validator has always checked in that order (7.1a, then 7.1b).
