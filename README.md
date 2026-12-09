# btc-safe vector check

Independent checks of the test vectors for the draft BIP "Witness Version 3: ML-DSA-65
Post-Quantum Outputs" (`Zaenus/btc-safe`, `docs/bip/0001-test-vectors.json` at commit
`a6890b5429c5564067cf8fc9deb14b047463e61c`), done for
[Zaenus/btc-safe#2](https://github.com/Zaenus/btc-safe/issues/2).

The file was checked three times, as it changed in response to the notes in `SPEC_NOTES.md`:

| Commit of `Zaenus/btc-safe` | Spends | Script | Report |
|---|---|---|---|
| `a6890b5` | 32 | `run_checks.py` | `RESULTS.md` |
| `7ae644d` (PR #7) | 43, and 5 invalid addresses | `check_7ae644d.py` | `RESULTS-7ae644d.md` |
| `3ff771f` (PR #8) | 46 | `check_3ff771f.py` | `RESULTS-3ff771f.md` |

The file at `3ff771f` is the final one: the author's last change (`17e6e67`, PR #9) altered only the text, and the
vector file there has the same SHA-256. The issue was closed on 2026-12-07 with every note in `SPEC_NOTES.md` settled.

The sections below describe the first round in full; the later rounds are under "Run".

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

### After PR #8 (merge `3ff771f`, 2026-12-07)

Notes 9 to 11 and 13 led to [Zaenus/btc-safe#8](https://github.com/Zaenus/btc-safe/pull/8): input 0 of spends 21 and
42 now carries a valid signature and the text says the verdict is for `input_index`; spends 43 to 45 sign the
undefined hash types 0x04, 0x80 and 0x84 over the SigMsg that carries the byte; rule 7.1 states its order. Copies of
the text and the vectors at that commit are in `upstream/3ff771f/`.

```
python -I check_3ff771f.py
```

refuses to run unless the vector file has SHA-256 `32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e`.
It then:

* shows exactly what differs from the `7ae644d` file (only spends 21 and 42, only input 0's witness, same txid and
  spent outputs, the tested input untouched; three spends added);
* runs all 46 spends through the same validator and libraries;
* examines spends 43 to 45. BIP-341 forbids undefined hash types, so it defines no message for them; the script
  writes out the two natural computations a validator might still make, from their sources: BIP-341's field rules
  applied as written (`sha_outputs` included unless the low two bits say NONE or SINGLE), and the structure of
  Bitcoin Core's `SignatureHashSchnorr` with its range check removed (`sha_outputs` only when the output type equals
  ALL). The two agree on every defined type of every spend and differ on these bytes. Spends 43 to 45 are valid
  signatures over the first, with every rule before 7.2 passing; the older 14, 35, 36 are valid over the SIGHASH_ALL
  message. The report tabulates what a validator that fails to reject the byte would do with each, by which message
  it computes;
* checks that input 0 of spends 21 and 42 is valid by itself, that in every multi-input spend of the file every other
  input is valid, and the transaction-level conditions that can be tested without a chain (values, duplicate inputs,
  weight, lock time), since the text now speaks of validators that check whole transactions;
* runs every `7ae644d` check again on the new file, and the validator's rows for spends 0 to 42, and compares each with
  the recorded result. This is a regression check: the inputs are the same bytes except input 0's witness in spends
  21 and 42. It is compared on the libraries present in the run, and the optional Japanese BIP-39 set is left out of
  the comparison (the report says whether it was run);
* records the environment (library versions, the commits of the sources read) in the report.

With `VC_BACKENDS` restricted to one independent library the script still runs, and the report says that the
agreement check between two implementations was not exercised.

Results: `results/results-3ff771f.json`; report `RESULTS-3ff771f.md`.

## Limits

* The verdict compared with the file is for the input named by each vector's `input_index`, as the file intends.
  From `7ae644d` on the other inputs are validated too and reported (`RESULTS-7ae644d.md`, `RESULTS-3ff771f.md`).
  Whole-transaction conditions are tested only as far as they need no chain.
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

MIT for this repository's own code and reports; see `LICENSE`. The files in `upstream/` are Zaenus's (MIT); the files in `reference/` are from `bitcoin/bips` under their own
licences, except `reference/bip39-vectors.json`, which is from trezor/python-mnemonic (MIT, licence text in
`reference/python-mnemonic-LICENSE`).
