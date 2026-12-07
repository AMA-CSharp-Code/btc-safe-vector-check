# Results for the vectors after PR #7

Vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 7ae644d943042f319c12d719cbf387d444b12ab7` (SHA-256 `68789044cf128c90d3dbd14fff891344a68ac22681ce9bf6ab583bc34877192e`).

## Summary

* Unchanged from a6890b5: title yes, generator yes, constants yes, keys yes, derivation yes, sighash yes, spends 0-31 identical yes.
* All spends: **43 of 43** match on valid, standard, upgradable and reason; the new spends 32-42: **11 of 11**.
* Invalid addresses refused: **5 of 5**.
* Derivation, mnemonic to address (now specified in the text): **3 of 3**, in all three libraries.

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
* **42**: `{"hash_type": "0x83", "input_index": 1, "outputs": 1}`
* **35**: `{"sig_len": 3310, "hash_type": "0x80"}`
* **36**: `{"sig_len": 3310, "hash_type": "0x84"}`

## Invalid addresses

| address | network | file's reason | refused | our decoder |
|---|---|---|---|---|
| `bc1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaqspntfs` | mainnet | bech32 checksum instead of bech32m (BIP-350) | yes | decoder refuses: wrong checksum variant for this witness version (hrp bc, bech32 checksum) |
| `bc1rRK6AMT25Z9J9TU8LUXNSWS678ZCATUDLY0ANG6RD5XJ0D5L3ALAQ9AR8VJ` | mainnet | mixed case | yes | decoder refuses: mixed case |
| `tb1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaqj44gka` | mainnet | testnet address where mainnet is expected | yes | decoder refuses: invalid human-readable part (hrp tb, bech32m checksum) |
| `bc1zrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaq6knz3v` | mainnet | witness version 2, not 3 | yes | decodes (BIP-350) to witness v2, 32-byte program: not a v3 key address |
| `bc1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3au40zq0w` | mainnet | 31-byte witness v3 program: a valid BIP-350 address, but not a key address under this BIP | yes | decodes (BIP-350) to witness v3, 31-byte program: not a v3 key address |

## Derivation (mnemonic -> BIP-39 seed -> HMAC chain -> keygen seed -> key -> address)

| path | passphrase | mnemonic->keygen_seed | pk_sha256 pq-crystals | pk_sha256 openssl | pk_sha256 dilithium-py | address_testnet |
|---|---|---|---|---|---|---|
| `m/3'/0'/0'/0'` | False | yes | yes | yes | yes | yes |
| `m/3'/1'/0'/0'` | False | yes | yes | yes | yes | yes |
| `m/3'/1'/0'/1'` | True | yes | yes | yes | yes | yes |
