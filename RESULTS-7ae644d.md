# Results for the vectors after PR #7

Vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 7ae644d943042f319c12d719cbf387d444b12ab7` (SHA-256 `68789044cf128c90d3dbd14fff891344a68ac22681ce9bf6ab583bc34877192e`).

The validator is the one written from the text at `a6890b5`, unchanged: the clarified rules at `7ae644d` were re-read against it and already matched. The reference code was not read.

ML-DSA-65 libraries: **pq-crystals and OpenSSL are the two independent implementations** and must agree for a verdict. dilithium-py generated the vectors' signatures; it is run as a control and is not an independent check.

## Summary

* Unchanged from a6890b5: title yes, generator yes, constants yes, keys yes, derivation yes, sighash yes, spends 0-31 identical yes. New top-level sections: invalid_addresses, notes.
* All spends: **43 of 43** match on valid, standard, upgradable and reason; the new spends 32-42: **11 of 11**.
* Invalid addresses: **5 of 5** are not witness v3 key addresses for their network. 3 fail BIP-173/350 decoding; 2 are valid BIP-350 addresses (a sender following BIP-350 must accept them) that are not a v3 32-byte program.
* Derivation, mnemonic to address (now specified in the text): **3 of 3**; the seed-to-key step in both independent libraries and in the control.

## New spends

| # | description | file: error | ours: rule | all four match | ML-DSA |
|---|---|---|---|---|---|
| 32 | invalid: non-empty scriptSig on a 20-byte witness v3 program (rule 1 comes before rule 2) | scriptSig must be empty for native witness programs | 1 | yes |  |
| 33 | invalid: non-canonical signature encoding, non-zero byte in an unused hint slot (FIPS 204 sigDecode rejects it) | ML-DSA-65 signature verification failed | 7.4 | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 34 | invalid: non-canonical signature encoding, hint indices out of order in row 0 (FIPS 204 sigDecode rejects it) | ML-DSA-65 signature verification failed | 7.4 | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 35 | invalid: undefined hash type 0x80 | invalid explicit hash type 0x80 | 7.2b | yes |  |
| 36 | invalid: undefined hash type 0x84 | invalid explicit hash type 0x84 | 7.2b | yes |  |
| 37 | invalid: ML-DSA-65 key blob with a 1,953-byte public key | wrong ML-DSA-65 public key length | 7.1b | yes |  |
| 38 | invalid: signature made with the empty FIPS 204 context | ML-DSA-65 signature verification failed | 7.4 | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 39 | invalid: signature over the BIP-341 TapSighash of the same transaction | ML-DSA-65 signature verification failed | 7.4 | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 40 | invalid: one-element stack starting with 0x50 (not an annex; reserved key type) | key type 0x50 is reserved | 6a | yes |  |
| 41 | valid (upgrade hook), non-standard: undefined key type 0x02 with an annex | (valid) | 6b | yes |  |
| 42 | invalid: SIGHASH_SINGLE\|ANYONECANPAY without a corresponding output | SIGHASH_SINGLE without a corresponding output | 7.3 | yes |  |

## What each new invalid spend changes, checked directly

* **33**: `{"closest_valid_spend": 0, "bytes_changed": 1, "changed_offsets_from_hint_start": [54], "all_changes_in_hint_section": true, "original_signature_restored_valid": true}`
* **34**: `{"closest_valid_spend": 0, "bytes_changed": 2, "changed_offsets_from_hint_start": [0, 1], "all_changes_in_hint_section": true, "original_signature_restored_valid": true}`
* **38**: `{"reached_rule": "7.4", "verifies_with_empty_context": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "verifies_with_bitcoin_pq_tx": {"pq-crystals": false, "openssl": false, "dilithium-py": false}}`
* **39**: `{"hash_type": 0, "verifies_over_tapsighash": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **37**: `{"key_blob_len": 1954, "key_type": 1, "output_commits_to_blob": true}`
* **32**: `{"program_len": 20, "scriptSig_len": 1}`
* **40**: `{"stack_len": 1, "first_byte": 80, "output_commits_to_element": true}`
* **41**: `{"stack_len": 3, "last_is_annex": true, "key_type": 2}`
* **42**: `{"hash_type": "0x83", "input_index": 1, "outputs": 1, "verifies_over_the_message_with_the_single_check_skipped": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **35**: `{"sig_len": 3310, "hash_type": "0x80", "first_3309_bytes_equal_the_signature_of_old_spends": [1, 14, 26], "verifies_over_the_SIGHASH_ALL_0x01_message": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "verifies_over_the_message_with_this_byte_committed": {"pq-crystals": false, "openssl": false, "dilithium-py": false}}`
* **36**: `{"sig_len": 3310, "hash_type": "0x84", "first_3309_bytes_equal_the_signature_of_old_spends": [1, 14, 26], "verifies_over_the_SIGHASH_ALL_0x01_message": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "verifies_over_the_message_with_this_byte_committed": {"pq-crystals": false, "openssl": false, "dilithium-py": false}}`

## Invalid addresses

| address | network | file's reason | not a v3 key address | valid BIP-350 address | our decoder |
|---|---|---|---|---|---|
| `bc1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaqspntfs` | mainnet | bech32 checksum instead of bech32m (BIP-350) | yes | no | decoder refuses: wrong checksum variant for this witness version (hrp bc, bech32 checksum) |
| `bc1rRK6AMT25Z9J9TU8LUXNSWS678ZCATUDLY0ANG6RD5XJ0D5L3ALAQ9AR8VJ` | mainnet | mixed case | yes | no | decoder refuses: mixed case |
| `tb1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaqj44gka` | mainnet | testnet address where mainnet is expected | yes | no | decoder refuses: invalid human-readable part (hrp tb, bech32m checksum) |
| `bc1zrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaq6knz3v` | mainnet | witness version 2, not 3 | yes | yes | decodes (BIP-350) to witness v2, 32-byte program: not a v3 key address |
| `bc1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3au40zq0w` | mainnet | 31-byte witness v3 program: a valid BIP-350 address, but not a key address under this BIP | yes | yes | decodes (BIP-350) to witness v3, 31-byte program: not a v3 key address |

## Derivation (mnemonic -> BIP-39 seed -> HMAC chain -> keygen seed -> key -> address)

| path | passphrase | mnemonic->keygen_seed | pk_sha256 pq-crystals | pk_sha256 openssl | pk_sha256 dilithium-py | address_testnet |
|---|---|---|---|---|---|---|
| `m/3'/0'/0'/0'` | False | yes | yes | yes | yes | yes |
| `m/3'/1'/0'/0'` | False | yes | yes | yes | yes | yes |
| `m/3'/1'/0'/1'` | True | yes | yes | yes | yes | yes |

## Deeper checks

**BIP-39 seed code** (used for the derivation above), first checked against reference vectors (trezor/python-mnemonic, passphrase TREZOR; and the bip32JP Japanese set, whose passphrase is not ASCII): english 24 of 24, chinese_simplified 24 of 24, chinese_traditional 24 of 24, czech 24 of 24, french 24 of 24, italian 24 of 24, japanese 24 of 24, korean 24 of 24, portuguese 24 of 24, spanish 24 of 24, russian 24 of 24, turkish 24 of 24, japanese, non-ASCII passphrase (bip32JP) 24 of 24 (24 passphrases changed by NFKD).

**Hint section of spends 33 and 34** against spend 0's signature (FIPS 204 Algorithms 20 and 21; ML-DSA-65: c~ 48 bytes, z 3,200 bytes, then 55 index bytes and 6 cumulative row counts). Both keep the same hint positions as spend 0, so each is a second encoding of that valid signature, which a decoder that skipped the canonical checks would accept:
`{"original_total_hints": 45, "original_counts_nondecreasing": true, "original_rows_strictly_increasing": true, "original_unused_slots_all_zero": true, "33": {"changed_hint_bytes": [54], "slot_unused_in_original": true, "original_value": [0], "new_value": [1], "outside_hint_identical": true, "counts_unchanged": true, "same_hint_positions_as_spend_0": true}, "34": {"changed_hint_bytes": [0, 1], "row0_len": 13, "row0_original": [45, 60, 63, 73], "row0_new": [60, 45, 63, 73], "is_swap_of_first_two": true, "row0_new_not_increasing": true, "outside_hint_identical": true, "counts_unchanged": true, "same_hint_positions_as_spend_0": true}}`

**Each new spend against the old spend it was made from** (fewest differing fields, then fewest differing bytes). 37 and 40 also differ in the spent output only because the output commits to the changed key blob:

| new | nearest old | old valid | fields that differ | bytes that differ |
|---|---|---|---|---|
| 32 | 31 | True | in0.scriptSig | 1 |
| 33 | 0 | True | in0.witness[0] | 1 |
| 34 | 0 | True | in0.witness[0] | 2 |
| 35 | 1 | True | in0.witness[0] | 1 |
| 36 | 1 | True | in0.witness[0] | 1 |
| 37 | 25 | False | in0.witness[1], spent0 | 3 |
| 38 | 0 | True | in0.witness[0] | a new signature |
| 39 | 0 | True | in0.witness[0] | a new signature |
| 40 | 23 | False | in0.witness[0], spent0 | 2 |
| 41 | 29 | True | in0.witness.n, in0.witness[2] | 6 |
| 42 | 21 | False | in1.witness[0] | a new signature |

**Undone** where no new signature is needed: `{"32 with the scriptSig emptied": {"valid": true, "rule": "2"}, "41 without the annex": {"valid": true, "rule": "6b", "upgrade_hook": true, "standard": false}}`

**Each invalid address** as the key-1 address with one change: 0 = key-1 program, v3, bech32 (not m) checksum: yes, 1 = the valid key-1 mainnet address in mixed case: yes, 2 = the valid key-1 TESTNET address: yes, 3 = key-1 program as witness v2, bech32m: yes, 4 = key-1 program minus its last byte, v3, bech32m: yes.

**Verdicts are per input.** The file's verdict is for the input named by `input_index`. In the spends with more than one input, the other inputs under the same rules:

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
| 21 | 1 | False | input 0: INVALID (rule 4), witness elements: 0 |
| 42 | 1 | False | input 0: INVALID (rule 4), witness elements: 0 |
