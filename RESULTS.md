# Results

Vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ a6890b5429c5564067cf8fc9deb14b047463e61c` (SHA-256 `5828c6bdc960ffca13a24598a5058333fd8733eb1867a796a136746c531652ff`).  
BIP text SHA-256 `fb75856708b31e0a2d49501fb42cb27daad6314d7118becbbf8f0c26281a47f3`.

## Summary

* Invalid spends: **18 of 18** fail, each at the rule the file's `error` names.
* Upgrade-hook spends: **3 of 3** accepted, non-standard, through the hook the file names.
* Valid spends (run as positive controls): **11 of 11** accepted with the file's standardness.
* Keys and addresses: all checks agree (2 keys x 3 networks, seed to key in 3 libraries).
* Size and capacity statements in the BIP: 16 of 16 reproduce.
* Single-bit flips of one signature: pq-crystals 0 of 26,472 accepted; openssl 0 of 26,472 accepted; dilithium-py 0 of 26,472 accepted.

## A. Keys and addresses

| check | key 1 | key 2 |
|---|---|---|
| public_key_len_1952 | yes | yes |
| public_key_sha256 | yes | yes |
| commitment | yes | yes |
| scriptPubKey | yes | yes |
| seed->pk pq-crystals | yes | yes |
| seed->pk openssl | yes | yes |
| seed->pk dilithium-py | yes | yes |
| address mainnet | yes | yes |
| address testnet | yes | yes |
| address regtest | yes | yes |
| signet == testnet string | yes | yes |
| bech32 (non-m) form rejected | yes | yes |

The BIP text's example (key 1 commitment, mainnet and testnet addresses) matches the file: yes.

Derivation vectors, key-generation seed to key (the mnemonic step is not checked):

| path | seed->pk_sha256 pq-crystals | seed->pk_sha256 openssl | seed->pk_sha256 dilithium-py | address_testnet |
|---|---|---|---|---|
| `m/3'/0'/0'/0'` | yes | yes | yes | yes |
| `m/3'/1'/0'/0'` | yes | yes | yes | yes |
| `m/3'/1'/0'/1'` | yes | yes | yes | yes |

## B. Spends

`rule` is the BIP rule our implementation stops at (rule ids in `vc/validator.py`). Signature results are listed only where rule 7.4 is reached.

| # | description | file: error | ours: rule | valid | std | hook | ML-DSA |
|---|---|---|---|---|---|---|---|
| 0 | valid: SIGHASH_DEFAULT (3309-byte signature) | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 1 | valid: explicit SIGHASH_ALL (3310-byte signature) | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 2 | valid: SIGHASH_DEFAULT, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 3 | valid: SIGHASH_ALL, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 4 | valid: SIGHASH_NONE, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 5 | valid: SIGHASH_SINGLE, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 6 | valid: SIGHASH_ALL|ANYONECANPAY, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 7 | valid: SIGHASH_NONE|ANYONECANPAY, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 8 | valid: SIGHASH_SINGLE|ANYONECANPAY, input 0 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 9 | valid: SIGHASH_NONE, input 1 of 2 | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 10 | valid but non-standard: annex present (committed in the sighash) | (valid) | ok | yes | yes | yes | pq-crystals accept, openssl accept, dilithium-py accept |
| 11 | invalid: annex differs from the one signed | ML-DSA-65 signature verification failed | 7.4 | yes | yes | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 12 | invalid: signature made with the message-signing context | ML-DSA-65 signature verification failed | 7.4 | yes | yes | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 13 | invalid: explicit hash type byte 0x00 | invalid explicit hash type 0x00 | 7.2b | yes | yes | yes |  |
| 14 | invalid: undefined hash type 0x04 | invalid explicit hash type 0x04 | 7.2b | yes | yes | yes |  |
| 15 | invalid: valid signature by a key that does not match the commitment | key blob does not match the output commitment | 5b | yes | yes | yes |  |
| 16 | invalid: ML-DSA-65 spend with three witness elements | expected 2 witness elements, got 3 | 7.1a | yes | yes | yes |  |
| 17 | invalid: extra element after the key blob (last element must be the key blob) | key blob does not match the output commitment | 5b | yes | yes | yes |  |
| 18 | invalid: truncated signature (3308 bytes) | wrong ML-DSA-65 signature length | 7.2a | yes | yes | yes |  |
| 19 | invalid: transaction modified after signing | ML-DSA-65 signature verification failed | 7.4 | yes | yes | yes | pq-crystals reject, openssl reject, dilithium-py reject |
| 20 | invalid: non-empty scriptSig | scriptSig must be empty for native witness programs | 1 | yes | yes | yes |  |
| 21 | invalid: SIGHASH_SINGLE without a corresponding output | SIGHASH_SINGLE without a corresponding output | 7.3 | yes | yes | yes |  |
| 22 | invalid: empty witness | empty witness stack | 4 | yes | yes | yes |  |
| 23 | invalid: key blob without a signature (1 element) | expected 2 witness elements, got 1 | 7.1a | yes | yes | yes |  |
| 24 | invalid: empty key blob | empty key blob | 5a | yes | yes | yes |  |
| 25 | invalid: ML-DSA-65 key blob with a 1,951-byte public key | wrong ML-DSA-65 public key length | 7.1b | yes | yes | yes |  |
| 26 | invalid: 3,311-byte signature | wrong ML-DSA-65 signature length | 7.2a | yes | yes | yes |  |
| 27 | invalid: key blob starting with 0x50 is parsed as an annex | key blob does not match the output commitment | 5b | yes | yes | yes |  |
| 28 | invalid: key type 0x50 with an annex (reserved key type) | key type 0x50 is reserved | 6a | yes | yes | yes |  |
| 29 | valid (upgrade hook), non-standard: undefined key type 0x02 | (valid) | 6b | yes | yes | yes |  |
| 30 | valid (upgrade hook), non-standard: undefined key type 0x02 with 4 elements | (valid) | 6b | yes | yes | yes |  |
| 31 | valid (upgrade hook), non-standard: 20-byte witness v3 program | (valid) | 2 | yes | yes | yes |  |

## C. Isolation of each invalid spend

Each invalid vector was compared with the valid vectors to find the one thing changed, and where possible the change was undone and the spend checked again.

* **11** (invalid: annex differs from the one signed): same signature and key blob as vector 10; only the annex differs; with vector 10's annex it is valid.  
  `{"same_sig_as_10": true, "annexes": ["50deadbeee", "50deadbeef"], "repaired": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}}`
* **12** (invalid: signature made with the message-signing context): a genuine signature over the correct sighash, but under ctx bitcoin:pq:msg.  
  `{"under_tx_ctx": {"pq-crystals": false, "openssl": false, "dilithium-py": false}, "under_msg_ctx": {"pq-crystals": true, "openssl": true, "dilithium-py": true}, "under_empty_ctx": {"pq-crystals": false, "openssl": false, "dilithium-py": false}}`
* **13** (invalid: explicit hash type byte 0x00): the 3,309-byte signature + byte 0x00; stripped, it is the valid DEFAULT spend (two encodings of one signature).  
  `{"last_byte": "0x00", "stripped_equals_vector0_sig": true, "repaired": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}}`
* **14** (invalid: undefined hash type 0x04): vector 1's SIGHASH_ALL signature with the trailing 0x01 replaced by 0x04; restoring 0x01 makes it valid.  
  `{"last_byte": "0x04", "body_equals_vector1_sig_body": true, "repaired_with_0x01": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}, "hypothesis_signed_over_sigmsg_0x04": {"pq-crystals": false, "openssl": false, "dilithium-py": false}}`
* **15** (invalid: valid signature by a key that does not match the commitment): the signature verifies under the key in the blob; only the commitment check fails.  
  `{"blob_key_is_vector_key": 2, "commitment_of_blob": "a1fcf6691b356af922fa9ad17a6386efeedc24577c1dc12a2ce1d907e00e7a2e", "program": "1db5ddad54116455f0ffe1a707435e38b1d5f1bf23fb34686da1a4f6d3f1effa", "sig_under_blob_key": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **16** (invalid: ML-DSA-65 spend with three witness elements): an extra element before the signature; removed, the spend is valid.  
  `{"extra": "01", "repaired": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}}`
* **17** (invalid: extra element after the key blob (last element must be the key blob)): an extra element after the key blob (not 0x50, so not an annex); removed, the spend is valid.  
  `{"extra": "01", "repaired": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}}`
* **18** (invalid: truncated signature (3308 bytes)): vector 0's signature with its last byte removed.  
  `{"equals_vector0_sig_minus_last": true}`
* **19** (invalid: transaction modified after signing): the witness of vector 0 on a transaction with one field changed; the signature is valid for the original.  
  `{"fields_changed": ["vout[0].value 90000 -> 89999"], "same_witness_as_vector0": true, "sig_valid_for_original_tx": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **20** (invalid: non-empty scriptSig): vector 0 plus a scriptSig; cleared, the spend is valid and the txid returns to vector 0's.  
  `{"script_sig": "51", "txid": "2bf625a57ab0e4017acd11098ec77a40fe0c6d52f923e6f96f9f15392ebe3aa1", "txid_cleared": "22985858521d6c51c0dff2735edb2915b9d8ea99b32d29978ad8b7a0023baddb", "vector0_txid": "22985858521d6c51c0dff2735edb2915b9d8ea99b32d29978ad8b7a0023baddb", "repaired": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}}`
* **21** (invalid: SIGHASH_SINGLE without a corresponding output): signature is valid over the SigMsg with sha_single_output omitted (the 'lenient' message).  
  `{"hash_type": "0x03", "input_index": 1, "n_outputs": 1, "over_lenient_sigmsg": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}`
* **22** (invalid: empty witness): no witness elements at all.  
  `{"witness_items": 0}`
* **23** (invalid: key blob without a signature (1 element)): only the key blob; with vector 0's signature added, the spend is valid.  
  `{"blob_equals_vector0": true, "repaired": {"valid": true, "rule": "ok", "ml_dsa": {"pq-crystals": true, "openssl": true, "dilithium-py": true}}}`
* **24** (invalid: empty key blob): vector 0's signature with an empty key blob.  
  `{"sig_equals_vector0": true, "key_blob_len": 0}`
* **25** (invalid: ML-DSA-65 key blob with a 1,951-byte public key): the output commits to the 1+1,951-byte blob, so rules 1-6 pass and rule 7.1 is reached.  
  `{"blob_len": 1952, "commitment_matches": true, "blob_is_key1_truncated": true}`
* **26** (invalid: 3,311-byte signature): a 3,311-byte element; prefix analysis against vectors 0 and 1.  
  `{"starts_with_vector0_sig": false, "starts_with_vector1_sig": true, "tail": "0101"}`
* **27** (invalid: key blob starting with 0x50 is parsed as an annex): the output commits to the 0x50-led blob (witness[1]); rule 3 strips it as an annex, so the signature is taken as the key blob.  
  `{"last_element_first_byte": "0x50", "program_commits_to_last_element": true}`
* **28** (invalid: key type 0x50 with an annex (reserved key type)): [x, 0x50-blob, annex]: the annex is stripped, the blob matches the commitment, rule 6 rejects key type 0x50.  
  `{"annex": "50", "blob_type": "0x50", "program_commits_to_blob": true}`
* **29** (valid (upgrade hook), non-standard: undefined key type 0x02): accepted under rule 6 (undefined key type); the commitment does match.  
  `{"key_type": "0x02", "elements": 2, "program_commits_to_blob": true}`
* **30** (valid (upgrade hook), non-standard: undefined key type 0x02 with 4 elements): accepted under rule 6 (undefined key type); the commitment does match.  
  `{"key_type": "0x02", "elements": 4, "program_commits_to_blob": true}`
* **31** (valid (upgrade hook), non-standard: 20-byte witness v3 program): accepted under rule 2 (program is not 32 bytes), with an empty witness.  
  `{"program_len": 20, "witness_items": 0}`

## D. Malleability

Third-party changes to the valid spend of vector 0:

| change | valid | rule | txid changes | wtxid changes |
|---|---|---|---|---|
| append explicit 0x01 (DEFAULT -> ALL form) | False | 7.4 | False | True |
| append explicit 0x00 (vector 13 form) | False | 7.2b | False | True |
| add an annex 0x50 | False | 7.4 | False | True |
| non-empty scriptSig (one byte) | False | 1 | True | True |
| prepend an empty element | False | 7.1a | False | True |
| non-canonical compact size on the signature length | does not decode (non-canonical compact size) | | | |

Non-canonical ML-DSA signature encodings (hint section, FIPS 204 Algorithm 21):

| encoding | result |
|---|---|
| hint ones used / omega | 45/55 |
| control: original | pq-crystals accept, openssl accept, dilithium-py accept |
| non-zero byte in an unused index slot (last slot) | pq-crystals reject, openssl reject, dilithium-py reject |
| non-zero byte in the first unused index slot | pq-crystals reject, openssl reject, dilithium-py reject |
| two indices swapped in row 0 (order violated) | pq-crystals reject, openssl reject, dilithium-py reject |
| duplicate index in row 0 | pq-crystals reject, openssl reject, dilithium-py reject |
| final count > omega | pq-crystals reject, openssl reject, dilithium-py reject |
| count of row 0 above the next row's (non-monotone) | pq-crystals reject, openssl reject, dilithium-py reject |

Every single-bit flip of vector 0's signature:

| library | cases | accepted |
|---|---|---|
| pq-crystals | 26,472 | 0 |
| openssl | 26,472 | 0 |
| dilithium-py | 26,472 | 0 |

## E. Arithmetic in the BIP

| statement | BIP | computed | consistent |
|---|---|---|---|
| input witness, ML-DSA-65 | 5,269 bytes | 5269 | yes |
| input total, ML-DSA-65 | 5,433 WU | 5433 | yes |
| input total, ML-DSA-44 | 3,904 WU | 3904 | yes |
| output (amount + script) | 43 bytes / 172 WU | 43 | yes |
| vector 0 weight = overhead + input + output | (derived) | 5647 | yes |
| 1-in 1-out P2WPKH -> v3 (72-byte sig) | 486 WU | 486 | yes |
| per block at 486 WU | about 8,200 | 8230 | yes |
| blocks per 10M UTXOs | about 1,200 | 1215 | yes |
| days at 144 blocks/day | about 8.4 | 8.44 | yes |
| ML-DSA-65 inputs per 400,000 WU tx | at most 73 | 73 | yes |
| ML-DSA-65 inputs per block | about 736 | 736 | yes |
| ML-DSA-44 inputs per block | about 1,024 | 1024 | yes |
| 44 vs 65 input size | 28% smaller | 28.1% | yes |
| 1-in 2-out tx | about 1,455 vB | 1454.75 | yes |
| Taproot key-path input | 230 WU | 230 | yes |
| key in the output instead of a hash | about 45x larger | 45.7 | yes |

## Environment

* vectors: `Zaenus/btc-safe docs/bip/0001-test-vectors.json @ a6890b5429c5564067cf8fc9deb14b047463e61c`
* vectors_sha256: `5828c6bdc960ffca13a24598a5058333fd8733eb1867a796a136746c531652ff`
* bip_text_sha256: `fb75856708b31e0a2d49501fb42cb27daad6314d7118becbbf8f0c26281a47f3`
* pq_crystals_commit: `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`
* pq_crystals_build: `ref/, DILITHIUM_MODE=3, gcc 15.2.0 -O2`
* openssl: `OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)`
* dilithium_py: `1.4.0`
* python: `3.14.3`
* platform: `Windows-11-10.0.22631-SP0`
* bitcoin_bips_commit: `8a959f1c18583398b56f5e727c26ce2d2619020e`
