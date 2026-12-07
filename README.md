# btc-safe vector check

Independent checks of the test vectors for the draft BIP "Witness Version 3: ML-DSA-65
Post-Quantum Outputs" (`Zaenus/btc-safe`, `docs/bip/0001-test-vectors.json` at commit
`a6890b5429c5564067cf8fc9deb14b047463e61c`), done for
[Zaenus/btc-safe#2](https://github.com/Zaenus/btc-safe/issues/2).

## What is checked

| Section | Content |
|---|---|
| A | Both keys: public key from seed in three ML-DSA libraries, `PQKeyCommit` commitment, scriptPubKey, bech32m addresses for mainnet, testnet (= signet) and regtest; rejection of the bech32 (non-m) form; the three derivation vectors from key-generation seed to key and address |
| B | All 32 spends: valid/invalid, standard, upgrade hook, and the BIP rule that decides each one, compared with the file's `error` field |
| C | Isolation: for each invalid spend, the single defect is identified and, where possible, undone, and the spend checked again |
| D | Malleability: third-party re-encodings of a valid spend; non-canonical ML-DSA hint encodings; every single-bit flip of one signature in each library |
| E | The arithmetic behind the BIP's size and capacity statements |

## How it was written

* **From the BIP text alone.** The spending rules (`vc/validator.py`) follow rules 1 to 7 of
  `docs/bip/0001-pq-address-format.md` at `a6890b5` (copy in `upstream/`). The reference
  implementation (`src/safe_btc/`) was not read. The BIP-341 signature message
  (`vc/bip341.py`) is written from BIP-341; bech32m (`vc/bech32m.py`) from BIP-173 and BIP-350.
* **Checked against external references first.** `selftest.py` runs the components against
  the official BIP-341 wallet vectors and the BIP-350 lists (`reference/`, from
  `bitcoin/bips` at the commit in `reference/bitcoin-bips-commit.txt`), and against the
  BIP's own 24 sighash vectors.
* **Three ML-DSA-65 implementations** (`vc/backends.py`):
  * pq-crystals reference C at `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`, built for
    `DILITHIUM_MODE=3`, through a small shim (`native/pqc_shim.c`) that exposes FIPS 204
    pure verification with a context string, and key generation from a fixed seed;
  * OpenSSL 3.5.4, its own ML-DSA implementation, through the command line;
  * dilithium-py 1.4.0, the library that produced the vectors' signatures. It is run as a
    control only and is **not** an independent check. A verdict requires pq-crystals and
    OpenSSL to agree; a disagreement stops the run.

## Run

Requirements: Python 3.11+, gcc, OpenSSL 3.5 or later on `PATH`, `pip install dilithium-py==1.4.0`.

```
git clone https://github.com/pq-crystals/dilithium third_party/dilithium
git -C third_party/dilithium checkout d35ba3fe5449bee3e6d43e1f296c3ca818bd36be
./build.sh            # or the gcc line in it; on Windows (MinGW) it produces build/pqcrystals_mldsa65.dll
python -I selftest.py
python -I run_checks.py --sweep      # --sweep adds the bit-flip sweep (about 15 minutes)
```

`run_checks.py` refuses to run unless `upstream/0001-test-vectors.json` has SHA-256
`5828c6bdc960ffca13a24598a5058333fd8733eb1867a796a136746c531652ff`. Results go to
`results/results.json`; the written report is `RESULTS.md`.

### After PR #7 (merge `7ae644d`, 2026-12-07)

The spec notes and gap vectors led to [Zaenus/btc-safe#7](https://github.com/Zaenus/btc-safe/pull/7): the text
clarifications, spends 32 to 42, an `invalid_addresses` section, and a fully specified key derivation. Copies of the
text and the vectors at that commit are in `upstream/7ae644d/`.

```
python -I check_7ae644d.py
```

refuses to run unless the vector file has SHA-256 `68789044cf128c90d3dbd14fff891344a68ac22681ce9bf6ab583bc34877192e`.
It then:

* checks that everything from `a6890b5` is unchanged and lists the new top-level sections;
* runs all 43 spends through the same validator (not changed: the clarified rules already matched it) and libraries;
* checks what each new invalid spend's description claims: 33 and 34 keep spend 0's hint positions in a
  non-canonical encoding and become valid when the bytes are put back; 38 verifies under the empty context; 39 over
  the BIP-341 TapSighash; 35 and 36 are spend 1's signature with the hash-type byte replaced; 42 verifies over the
  message a validator would compute if it skipped the SIGHASH_SINGLE check;
* finds, for each new spend, the old spend it was made from and how many fields and bytes differ;
* checks each invalid address is the key-1 address with one change, and separates the ones that fail BIP-173/350
  decoding from the ones that are valid BIP-350 addresses but not witness v3 key addresses;
* derives the three derivation vectors from the mnemonic, as the clarified text gives the scheme. The BIP-39 step
  (`bip39_seed`) is first checked against the reference implementation's vectors in `reference/bip39-vectors.json`
  (trezor/python-mnemonic at the commit in `reference/bip39-vectors-commit.txt`; every passphrase there is ASCII);
* reports what the other inputs of multi-input spends give under the same rules.

Optional, for the passphrase's NFKD step: the Japanese set that BIP-39 links to has a non-ASCII passphrase. Its
repository states no licence, so it is not copied here. Download it and the script checks it by hash and uses it:

```
curl -L -o reference/bip39-vectors-jp.json https://raw.githubusercontent.com/bip32JP/bip32JP.github.io/5a43706289c55473c120e552244f6de348d0035b/test_JP_BIP39.json
```

Results: `results/results-7ae644d.json`; report `RESULTS-7ae644d.md`; notes for the author in `SPEC_NOTES.md`.

## Limits

* Only the input named by each vector's `input_index` is validated, as the file intends. `RESULTS-7ae644d.md` lists
  what the other inputs would give.
* Deserialization follows Bitcoin Core's rules that matter here (canonical compact sizes,
  no superfluous witness, no trailing bytes); it is not a full node.
* At `a6890b5` the mnemonic to key-generation-seed step could not be implemented from the text and was not checked
  (`RESULTS.md`). The text at `7ae644d` specifies it and it is checked in `RESULTS-7ae644d.md`.
* Standardness is checked only against the BIP's own "Relay policy" section.
* Only native witness v3 outputs are validated. The text says P2SH-wrapped v3 programs stay unencumbered; that is
  not modelled, and the file has no vector for it.
* The ML-DSA libraries decide whether a signature decodes (FIPS 204 `sigDecode`); the checker does not re-implement
  the decoder. It does parse the hint section itself to say what spends 33 and 34 changed.

## Licence

MIT. The files in `upstream/` are Zaenus's (MIT); the files in `reference/` are from `bitcoin/bips` under their own
licences, except `reference/bip39-vectors.json`, which is from trezor/python-mnemonic (MIT, licence text in
`reference/python-mnemonic-LICENSE`).
