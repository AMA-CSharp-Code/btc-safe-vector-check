"""Checks of the vector file after Zaenus/btc-safe PR #7 (merge 7ae644d): spends 32-42, the invalid_addresses section,
and the mnemonic -> keygen_seed derivation that the clarified text now specifies.

The validator (vc/validator.py) is the one written from the text at a6890b5 and is NOT changed: the clarified rules
were re-read against it and already matched (rule order, rule 2 before the witness is read, rule 3's non-empty test,
rule 7.1 on the stack after the annex is removed). The reference code is still not read.

ML-DSA-65: pq-crystals and OpenSSL are the two independent implementations and must agree for any verdict;
dilithium-py generated the vectors' signatures and is run as a control only.

    python -I check_7ae644d.py         -> results/results-7ae644d.json, RESULTS-7ae644d.md (written from the JSON)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import run_checks as rc  # noqa: E402  (B, spend, section_b, ERROR_TO_RULE, helpers)
from vc.bech32m import bech32_decode, decode_segwit, encode_segwit  # noqa: E402
from vc.bip341 import pq_sighash, sig_msg, tap_sighash  # noqa: E402
from vc.encoding import tagged_hash, witness_program  # noqa: E402
from vc.validator import CTX_TX, validate_input  # noqa: E402

VECTORS = ROOT / "upstream/7ae644d/0001-test-vectors.json"
EXPECTED_SHA = "68789044cf128c90d3dbd14fff891344a68ac22681ce9bf6ab583bc34877192e"
OLD = ROOT / "upstream/0001-test-vectors.json"
# bip32JP/bip32JP.github.io test_JP_BIP39.json at 5a43706289c55473c120e552244f6de348d0035b (not redistributed here)
JP_SHA = "780d6a5f21827e5b455fdad35703e2c60ed9dfd47c625daaf50c01600dc4c9e2"

# the new error strings -> the rule they describe (our reading of the text)
rc.ERROR_TO_RULE.update({
    "invalid explicit hash type 0x80": "7.2b",
    "invalid explicit hash type 0x84": "7.2b",
})


def load():
    raw = VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA, "vector file is not the 7ae644d copy"
    return json.loads(raw)


def unchanged(d):
    old = json.loads(OLD.read_bytes())
    out = {k: old[k] == d[k] for k in old if k != "spends"}
    out["spends 0-31 identical"] = old["spends"] == d["spends"][:len(old["spends"])]
    return out


def new_top_level(d):
    """Top-level sections the old file did not have (so nothing new goes unmentioned)."""
    old = json.loads(OLD.read_bytes())
    return sorted(k for k in d if k not in old)


def other_inputs(d):
    """The file's verdict is for the input named by input_index. For every spend with more than one input, what the
    OTHER inputs would give under the same rules: a validator that checks the whole transaction sees those too."""
    out = {}
    for i, v in enumerate(d["spends"]):
        tx, sp, idx = rc.spend(v)
        if len(tx.vin) < 2:
            continue
        row = {}
        for k in range(len(tx.vin)):
            if k == idx:
                continue
            wp = witness_program(sp[k].script_pubkey)
            if wp is None or wp[0] != 3:
                row[str(k)] = "not a native witness v3 output"
                continue
            r = validate_input(tx, sp, k, rc.B)
            row[str(k)] = f"{'valid' if r.ok else 'INVALID'} (rule {r.rule}), witness elements: {len(tx.vin[k].witness)}"
        out[str(i)] = {"file_verdict_for_input": idx, "file_valid": v["valid"], "other_inputs": row}
    return out


def sig_of(v):
    tx, _, idx = rc.spend(v)
    w = tx.vin[idx].witness
    return w[0] if w else b""


def isolate(d):
    """For each new invalid spend: the one claim its description makes, checked directly."""
    S = d["spends"]
    out = {}
    # 33, 34: a valid spend's signature with the hint section changed; the original must verify, the new one must not
    for i in (33, 34):
        tx, sp, idx = rc.spend(S[i])
        bad = tx.vin[idx].witness[0]
        best = None
        for j, v in enumerate(S[:32]):
            if not v["valid"] or v["upgradable"]:
                continue
            good = sig_of(v)
            if len(good) != len(bad):
                continue
            diff = [k for k in range(len(bad)) if bad[k] != good[k]]
            if best is None or len(diff) < len(best[1]):
                best = (j, diff, good)
        j, diff, good = best
        rest = tx.vin[idx].witness
        restored = rc._with_witness(tx, idx, [good] + list(rest[1:]))
        r = validate_input(restored, sp, idx, rc.B)
        hint_start = 48 + 3200
        out[i] = {"closest_valid_spend": j, "bytes_changed": len(diff),
                  "changed_offsets_from_hint_start": [k - hint_start for k in diff],
                  "all_changes_in_hint_section": all(k >= hint_start for k in diff),
                  "original_signature_restored_valid": r.ok}
    # 38: the signature must verify under the EMPTY context (and not under bitcoin:pq:tx)
    tx, sp, idx = rc.spend(S[38])
    r = validate_input(tx, sp, idx, rc.B)
    pk = tx.vin[idx].witness[-1][1:]
    sig = tx.vin[idx].witness[0][:3309]
    out[38] = {"reached_rule": r.rule, "verifies_with_empty_context": rc.verify_all(pk, r.msg, sig, b""),
               "verifies_with_bitcoin_pq_tx": rc.verify_all(pk, r.msg, sig, CTX_TX)}
    # 39: the signature must verify over the BIP-341 TapSighash of the same transaction (context bitcoin:pq:tx)
    tx, sp, idx = rc.spend(S[39])
    w = tx.vin[idx].witness
    sig = w[0]
    ht = sig[3309] if len(sig) == 3310 else 0
    pk = w[-1][1:]
    th = tap_sighash(tx, sp, idx, ht)[1]          # (preimage, TaggedHash("TapSighash", .))
    out[39] = {"hash_type": ht, "verifies_over_tapsighash": rc.verify_all(pk, th, sig[:3309], CTX_TX)}
    # 37: the key blob is 1 + 1,953 bytes and the output commits to it (so rule 5 passes and 7.1 is what fails)
    tx, sp, idx = rc.spend(S[37])
    blob = tx.vin[idx].witness[-1]
    out[37] = {"key_blob_len": len(blob), "key_type": blob[0],
               "output_commits_to_blob": tagged_hash("PQKeyCommit", blob) == witness_program(sp[idx].script_pubkey)[1]}
    # 32: a 20-byte program with a non-empty scriptSig
    tx, sp, idx = rc.spend(S[32])
    out[32] = {"program_len": len(witness_program(sp[idx].script_pubkey)[1]), "scriptSig_len": len(tx.vin[idx].script_sig)}
    # 40: one element starting with 0x50
    tx, sp, idx = rc.spend(S[40])
    w = tx.vin[idx].witness
    out[40] = {"stack_len": len(w), "first_byte": w[0][0] if w and w[0] else None,
               "output_commits_to_element": tagged_hash("PQKeyCommit", w[0]) == witness_program(sp[idx].script_pubkey)[1]}
    # 41: undefined key type with an annex
    tx, sp, idx = rc.spend(S[41])
    w = tx.vin[idx].witness
    out[41] = {"stack_len": len(w), "last_is_annex": bool(w and w[-1] and w[-1][0] == 0x50), "key_type": w[-2][0] if len(w) >= 2 else None}
    # 42: SIGHASH_SINGLE|ANYONECANPAY, input index vs output count
    tx, sp, idx = rc.spend(S[42])
    sig = tx.vin[idx].witness[0]
    # What 42 signed: there is no BIP-341 message for SINGLE without a matching output, so the generator must have
    # signed something else. It is the message a validator would compute if it skipped that check (sha_single_output
    # left out), as for old spend 21: a validator that forgets rule 7.3's check accepts this spend.
    pk = tx.vin[idx].witness[-1][1:]
    _, lenient = pq_sighash(tx, sp, idx, sig[3309], None, True)
    out[42] = {"hash_type": hex(sig[3309]) if len(sig) == 3310 else None, "input_index": idx, "outputs": len(tx.vout),
               "verifies_over_the_message_with_the_single_check_skipped": rc.verify_all(pk, lenient, sig[:3309], CTX_TX)}
    # 35, 36: which signature the 3,309 bytes are, and over which message they verify
    olds = {}
    for j, v in enumerate(S[:32]):
        s_j = sig_of(v)
        if len(s_j) >= 3309:
            olds.setdefault(s_j[:3309], []).append(j)
    for i in (35, 36):
        tx, sp, idx = rc.spend(S[i])
        sig = tx.vin[idx].witness[0]
        pk = tx.vin[idx].witness[-1][1:]
        ht = sig[3309]
        _, m_all = pq_sighash(tx, sp, idx, 0x01)
        # the message a validator would compute if it skipped the hash type list: BIP-341 SigMsg with this byte written
        # in the hash_type field (0x80 set = ANYONECANPAY input handling, output type 0 = all outputs)
        base = sig_msg(tx, sp, idx, 0x81 if ht & 0x80 else 0x01, 0)
        m_byte = tagged_hash("PQSighash", b"\x00" + bytes([ht]) + base[1:])
        out[i] = {"sig_len": len(sig), "hash_type": hex(ht),
                  "first_3309_bytes_equal_the_signature_of_old_spends": olds.get(sig[:3309]),
                  "verifies_over_the_SIGHASH_ALL_0x01_message": rc.verify_all(pk, m_all, sig[:3309], CTX_TX),
                  "verifies_over_the_message_with_this_byte_committed": rc.verify_all(pk, m_byte, sig[:3309], CTX_TX)}
    return out


def addresses(d):
    """Each string must be refused as a witness v3 key address for its network; our decoder's own reason is recorded,
    and for the 'valid BIP-350 but wrong shape' kind, what it does decode to."""
    hrps = {"mainnet": "bc", "testnet": "tb", "signet": "tb", "regtest": "bcrt"}
    rows = []
    for a in d["invalid_addresses"]:
        s, net = a["address"], a["network"]
        try:
            ver, prog = decode_segwit(hrps[net], s)
            ours = f"decodes (BIP-350) to witness v{ver}, {len(prog)}-byte program"
            key_address = ver == 3 and len(prog) == 32
            valid_bip350 = True
            if not key_address:
                ours += ": not a v3 key address"
        except ValueError as e:
            ours, key_address, valid_bip350 = f"decoder refuses: {e}", False, False
            try:
                h, _, enc = bech32_decode(s)
                ours += f" (hrp {h}, {enc} checksum)"
            except ValueError:
                pass
        # two different things: "is not a valid segwit address for this network at all" (BIP-173/350 decoding fails)
        # and "is a valid BIP-350 address, which a sender must accept, but not a v3 32-byte key address"
        rows.append({"address": s, "network": net, "reason_in_file": a["reason"],
                     "rejected_as_key_address": not key_address, "valid_bip350_address_for_network": valid_bip350,
                     "our_reading": ours})
    return rows


def bip39_seed(mnemonic: str, passphrase: str) -> bytes:
    m = unicodedata.normalize("NFKD", mnemonic).encode()
    s = ("mnemonic" + unicodedata.normalize("NFKD", passphrase)).encode()
    return hashlib.pbkdf2_hmac("sha512", m, s, 2048)


def derive(seed64: bytes, path: str) -> bytes:
    """The scheme as the clarified text gives it (7ae644d, key derivation)."""
    I = hmac.new(b"ML-DSA seed", seed64, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    parts = path.split("/")
    assert parts[0] == "m"
    for p in parts[1:]:
        assert p.endswith("'"), "hardened-only"
        i = int(p[:-1]) + 2 ** 31
        I = hmac.new(c, b"\x00" + k + i.to_bytes(4, "big"), hashlib.sha512).digest()
        k, c = I[:32], I[32:]
    return k


def derivation(d):
    rows = []
    for v in d["derivation"]:
        k = derive(bip39_seed(v["mnemonic"], v["passphrase"]), v["path"])
        row = {"path": v["path"], "passphrase": bool(v["passphrase"]), "mnemonic->keygen_seed": k.hex() == v["keygen_seed"]}
        for b in rc.B:
            pk = b.keygen(k)
            row[f"pk_sha256 {b.name}"] = hashlib.sha256(pk).hexdigest() == v["public_key_sha256"]
        pk = rc.B[0].keygen(k)
        row["address_testnet"] = encode_segwit("tb", 3, tagged_hash("PQKeyCommit", b"\x01" + pk)) == v["address_testnet"]
        rows.append(row)
    return rows


# ---------------------------------------------------------------- deeper checks (added for the academic pass)
HINT_START = 48 + 3200          # c~ (lambda/4 = 48 bytes) || z (L=5 polys x 256 coeffs x 20 bits = 3,200 bytes) || h
OMEGA, K = 55, 6                # ML-DSA-65: h = omega index bytes, then K cumulative row counts (FIPS 204 Alg. 20/21)


def hint_rows(sig: bytes):
    h = sig[HINT_START:HINT_START + OMEGA + K]
    counts = list(h[OMEGA:])
    rows, prev = [], 0
    for c in counts:
        rows.append(list(h[prev:c]))
        prev = c
    return h, counts, rows


def hint_detail(d):
    """Byte-level check of the hint claims of spends 33 and 34 against the valid signature they came from."""
    S = d["spends"]
    good = sig_of(S[0])[:3309]
    gh, gcounts, grows = hint_rows(good)
    out = {"original_total_hints": gcounts[-1], "original_counts_nondecreasing": gcounts == sorted(gcounts),
           "original_rows_strictly_increasing": all(all(r[k] < r[k + 1] for k in range(len(r) - 1)) for r in grows),
           "original_unused_slots_all_zero": all(b == 0 for b in gh[gcounts[-1]:OMEGA])}
    b33 = sig_of(S[33])[:3309]
    h33, c33, _ = hint_rows(b33)
    diff = [k for k in range(OMEGA + K) if h33[k] != gh[k]]
    # "same hints": a decoder that skipped Algorithm 21's two canonical checks (indices strictly increasing within a
    # row; unused slots zero) would read the same set of hint positions per row, i.e. the same (c~, z, h) as spend 0's
    # valid signature. That is what makes these a second ENCODING of a valid signature, not a different signature.
    same = lambda rows: [sorted(r) for r in rows] == [sorted(r) for r in grows]
    _, _, r33 = hint_rows(b33)
    out["33"] = {"changed_hint_bytes": diff, "slot_unused_in_original": all(k >= gcounts[-1] and k < OMEGA for k in diff),
                 "original_value": [gh[k] for k in diff], "new_value": [h33[k] for k in diff],
                 "outside_hint_identical": b33[:HINT_START] == good[:HINT_START],
                 "counts_unchanged": c33 == gcounts, "same_hint_positions_as_spend_0": same(r33)}
    b34 = sig_of(S[34])[:3309]
    h34, c34, r34 = hint_rows(b34)
    diff = [k for k in range(OMEGA + K) if h34[k] != gh[k]]
    out["34"] = {"changed_hint_bytes": diff, "row0_len": gcounts[0], "row0_original": grows[0][:4], "row0_new": r34[0][:4],
                 "is_swap_of_first_two": diff == [0, 1] and h34[0] == gh[1] and h34[1] == gh[0],
                 "row0_new_not_increasing": not all(r34[0][k] < r34[0][k + 1] for k in range(len(r34[0]) - 1)),
                 "outside_hint_identical": b34[:HINT_START] == good[:HINT_START],
                 "counts_unchanged": c34 == gcounts, "same_hint_positions_as_spend_0": same(r34)}
    return out


def _fields(tx, spent, idx):
    f = {"version": tx.version, "locktime": tx.locktime, "n_in": len(tx.vin), "n_out": len(tx.vout), "input_index": idx}
    for i, t in enumerate(tx.vin):
        f[f"in{i}.prevout"] = (t.prev_txid, t.prev_vout)
        f[f"in{i}.sequence"] = t.sequence
        f[f"in{i}.scriptSig"] = t.script_sig
        f[f"in{i}.witness.n"] = len(t.witness)
        for k, w in enumerate(t.witness):
            f[f"in{i}.witness[{k}]"] = w
    for i, o in enumerate(tx.vout):
        f[f"out{i}"] = (o.value, o.script_pubkey)
    for i, o in enumerate(spent):
        f[f"spent{i}"] = (o.value, o.script_pubkey)
    return f


def nearest(d):
    """For each new spend, the old spend (0-31) it differs least from, field by field (tx, witness elements, spent
    outputs). A test vector should be a known case with one deliberate change."""
    S = d["spends"]
    old = [(_fields(*rc.spend(v)), j) for j, v in enumerate(S[:32])]
    FRESH = 64        # more differing bytes than this in one element = a different signature, not an edited one

    def byte_distance(a, b):
        """Bytes that differ between two field values (length difference counted); non-bytes fields count 1."""
        if isinstance(a, (bytes, bytearray)) and isinstance(b, (bytes, bytearray)):
            n = min(len(a), len(b))
            return sum(1 for k in range(n) if a[k] != b[k]) + abs(len(a) - len(b))
        return 1

    out = {}
    for i in range(32, 43):
        f = _fields(*rc.spend(S[i]))
        best = None
        for g, j in old:
            keys = set(f) | set(g)
            diff = sorted(k for k in keys if f.get(k) != g.get(k))
            # fewest differing fields first; among those, fewest differing bytes (two old spends can share a transaction
            # and differ only in the signature, e.g. 0 and 1: the byte count says which one a new spend was made from)
            dist = sum(byte_distance(f.get(k, b""), g.get(k, b"")) for k in diff)
            # A NEW signature differs from every old one in about 3,280 of 3,309 bytes; ranking old spends by that
            # is noise. Such candidates tie, and the lowest-numbered old spend with the same transaction is reported.
            rank = dist if dist <= FRESH else FRESH + 1
            if best is None or (len(diff), rank) < (len(best[1]), best[3]):
                best = (j, diff, dist, rank)
        out[i] = {"nearest_old_spend": best[0], "old_spend_valid": S[best[0]]["valid"], "fields_that_differ": best[1],
                  "bytes_that_differ": best[2], "new_signature": best[2] > FRESH}
    return out


def undo(d):
    """Undo the one change where that is possible without a new signature, and check again."""
    S = d["spends"]
    out = {}
    tx, sp, idx = rc.spend(S[32])
    t = rc.copy.deepcopy(tx); t.vin[idx].script_sig = b""
    r = validate_input(t, sp, idx, rc.B)
    out["32 with the scriptSig emptied"] = {"valid": r.ok, "rule": r.rule}
    tx, sp, idx = rc.spend(S[41])
    w = tx.vin[idx].witness
    t = rc.copy.deepcopy(tx); t.vin[idx].witness = list(w[:-1])
    r = validate_input(t, sp, idx, rc.B)
    out["41 without the annex"] = {"valid": r.ok, "rule": r.rule, "upgrade_hook": r.upgrade_hook,
                                   "standard": rc.is_standard_v3_input(t, sp, idx, r)}
    return out


def address_changes(d):
    """Each invalid address should be the key-1 address (or its program) with one change."""
    k1 = d["keys"][0]
    main, test = k1["addresses"]["mainnet"], k1["addresses"]["testnet"]
    prog = bytes.fromhex(k1["commitment"])
    A = [a["address"] for a in d["invalid_addresses"]]
    from vc.bech32m import CHARSET, bech32_encode, convertbits  # noqa: E402
    v3_bech32 = bech32_encode("bc", [3] + convertbits(prog, 8, 5), 1)
    return {
        "0 = key-1 program, v3, bech32 (not m) checksum": A[0] == v3_bech32,
        "1 = the valid key-1 mainnet address in mixed case": A[1].lower() == main and A[1] != main,
        "2 = the valid key-1 TESTNET address": A[2] == test,
        "3 = key-1 program as witness v2, bech32m": A[3] == encode_segwit("bc", 2, prog),
        "4 = key-1 program minus its last byte, v3, bech32m": A[4] == encode_segwit("bc", 3, prog[:31]),
    }


def bip39_selftest():
    """bip39_seed against the reference implementation's vectors (trezor/python-mnemonic, commit in reference/),
    passphrase TREZOR, every language (the Japanese ones need NFKD: ideographic spaces)."""
    v = json.loads((ROOT / "reference/bip39-vectors.json").read_text(encoding="utf-8"))
    out = {}
    for lang, rows in v.items():
        out[lang] = f"{sum(bip39_seed(r[1], 'TREZOR').hex() == r[2] for r in rows)} of {len(rows)}"
    # Every passphrase above is ASCII, so the passphrase's own NFKD step is not exercised by them. The Japanese set
    # that BIP-39 links to (bip32JP) has a non-ASCII passphrase that NFKD changes. That repository states no licence,
    # so the file is not copied here: download it (README) and it is checked by hash and then used.
    jp = ROOT / "reference/bip39-vectors-jp.json"
    if jp.exists() and hashlib.sha256(jp.read_bytes()).hexdigest() == JP_SHA:
        rows = json.loads(jp.read_text(encoding="utf-8"))
        nfkd = sum(unicodedata.normalize("NFKD", r["passphrase"]) != r["passphrase"] for r in rows)
        out["japanese, non-ASCII passphrase (bip32JP)"] = (
            f"{sum(bip39_seed(r['mnemonic'], r['passphrase']).hex() == r['seed'] for r in rows)} of {len(rows)}"
            f" ({nfkd} passphrases changed by NFKD)")
    else:
        out["japanese, non-ASCII passphrase (bip32JP)"] = "not run (file not downloaded, or not the pinned copy)"
    return out


def write_report(res):
    """RESULTS-7ae644d.md from the results; no figure typed by hand."""
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    yn = lambda b: "yes" if b else "**NO**"
    rows, iso = res["spends"], res["isolation"]
    A = res["invalid_addresses"]
    n_dec_fail = sum(not a["valid_bip350_address_for_network"] for a in A)
    n_dec_ok = sum(a["valid_bip350_address_for_network"] and a["rejected_as_key_address"] for a in A)
    o = ["# Results for the vectors after PR #7\n",
         f"Vectors: `{res['vectors']}` (SHA-256 `{res['vectors_sha256']}`).\n",
         "The validator is the one written from the text at `a6890b5`, unchanged: the clarified rules at `7ae644d` were "
         "re-read against it and already matched. The reference code was not read.\n",
         "ML-DSA-65 libraries: **pq-crystals and OpenSSL are the two independent implementations** and must agree for a "
         "verdict. dilithium-py generated the vectors' signatures; it is run as a control and is not an independent check.\n",
         "## Summary\n",
         f"* Unchanged from a6890b5: " + ", ".join(f"{k} {yn(v)}" for k, v in res["unchanged"].items())
         + f". New top-level sections: {', '.join(res['new_top_level'])}.",
         f"* All spends: **{sum(ok4(r) for r in rows)} of {len(rows)}** match on valid, standard, upgradable and reason; "
         f"the new spends 32-42: **{sum(ok4(r) for r in rows[32:])} of {len(rows[32:])}**.",
         f"* Invalid addresses: **{sum(a['rejected_as_key_address'] for a in A)} of {len(A)}** are not witness v3 key "
         f"addresses for their network. {n_dec_fail} fail BIP-173/350 decoding; {n_dec_ok} are valid BIP-350 addresses "
         "(a sender following BIP-350 must accept them) that are not a v3 32-byte program.",
         f"* Derivation, mnemonic to address (now specified in the text): **{sum(all(v for k, v in r.items() if k not in ('path', 'passphrase')) for r in res['derivation'])} of {len(res['derivation'])}**; "
         "the seed-to-key step in both independent libraries and in the control.\n",
         "## New spends\n", "| # | description | file: error | ours: rule | all four match | ML-DSA |", "|---|---|---|---|---|---|"]
    for r in rows[32:]:
        lib = ", ".join(f"{k} {'accept' if v else 'reject'}" for k, v in (r["ml_dsa"] or {}).items())
        o.append(f"| {r['i']} | {r['description'].replace('|', chr(92) + '|')} | {r['file']['error'] or '(valid)'} | {r['ours']['rule']} | {yn(ok4(r))} | {lib} |")
    o += ["\n## What each new invalid spend changes, checked directly\n"]
    for k, v in iso.items():
        o.append(f"* **{k}**: `{json.dumps(v, default=str)}`")
    o += ["\n## Invalid addresses\n",
          "| address | network | file's reason | not a v3 key address | valid BIP-350 address | our decoder |", "|---|---|---|---|---|---|"]
    for a in res["invalid_addresses"]:
        o.append(f"| `{a['address']}` | {a['network']} | {a['reason_in_file']} | {yn(a['rejected_as_key_address'])} | "
                 f"{'yes' if a['valid_bip350_address_for_network'] else 'no'} | {a['our_reading']} |")
    o += ["\n## Derivation (mnemonic -> BIP-39 seed -> HMAC chain -> keygen seed -> key -> address)\n"]
    cols = [k for k in res["derivation"][0] if k != "path"]
    o += ["| path | " + " | ".join(cols) + " |", "|---|" + "---|" * len(cols)]
    for r in res["derivation"]:
        o.append(f"| `{r['path']}` | " + " | ".join(yn(r[c]) if isinstance(r[c], bool) and c != "passphrase" else str(r[c]) for c in cols) + " |")
    o += ["", "## Deeper checks", "",
          "**BIP-39 seed code** (used for the derivation above), first checked against reference vectors "
          "(trezor/python-mnemonic, passphrase TREZOR; and the bip32JP Japanese set, whose passphrase is not ASCII): "
          + ", ".join(f"{k} {v}" for k, v in res["bip39_selftest"].items()) + ".", ""]
    o.append("**Hint section of spends 33 and 34** against spend 0's signature (FIPS 204 Algorithms 20 and 21; ML-DSA-65: "
             "c~ 48 bytes, z 3,200 bytes, then 55 index bytes and 6 cumulative row counts). Both keep the same hint "
             "positions as spend 0, so each is a second encoding of that valid signature, which a decoder that skipped "
             "the canonical checks would accept:")
    o.append("`" + json.dumps(res["hint_detail"], default=str) + "`")
    o += ["", "**Each new spend against the old spend it was made from** (fewest differing fields, then fewest differing "
          "bytes). 37 and 40 also differ in the spent output only because the output commits to the changed key blob:", "",
          "| new | nearest old | old valid | fields that differ | bytes that differ |", "|---|---|---|---|---|"]
    for k, v in res["nearest_old_spend"].items():
        nb = "a new signature" if v["new_signature"] else f"{v['bytes_that_differ']:,}"
        o.append(f"| {k} | {v['nearest_old_spend']} | {v['old_spend_valid']} | {', '.join(v['fields_that_differ'])} | {nb} |")
    o += ["", "**Undone** where no new signature is needed: `" + json.dumps(res["undo"], default=str) + "`", "",
          "**Each invalid address** as the key-1 address with one change: "
          + ", ".join(f"{k}: {yn(v)}" for k, v in res["address_single_change"].items()) + ".", "",
          "**Verdicts are per input.** The file's verdict is for the input named by `input_index`. In the spends with "
          "more than one input, the other inputs under the same rules:", "",
          "| spend | file's verdict is for input | file: valid | other inputs |", "|---|---|---|---|"]
    for k, v in res["other_inputs"].items():
        o.append(f"| {k} | {v['file_verdict_for_input']} | {v['file_valid']} | "
                 + "; ".join(f"input {a}: {b}" for a, b in v["other_inputs"].items()) + " |")
    (ROOT / "RESULTS-7ae644d.md").write_text("\n".join(o) + "\n", encoding="utf-8")


if __name__ == "__main__":
    d = load()
    res = {"vectors": "Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 7ae644d943042f319c12d719cbf387d444b12ab7",
           "vectors_sha256": EXPECTED_SHA, "unchanged": unchanged(d), "new_top_level": new_top_level(d),
           "other_inputs": other_inputs(d)}
    rows = rc.section_b(d)
    res["spends"] = rows
    res["isolation"] = isolate(d)
    res["invalid_addresses"] = addresses(d)
    res["derivation"] = derivation(d)
    res["bip39_selftest"] = bip39_selftest()
    res["hint_detail"] = hint_detail(d)
    res["nearest_old_spend"] = nearest(d)
    res["undo"] = undo(d)
    res["address_single_change"] = address_changes(d)
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/results-7ae644d.json").write_text(json.dumps(res, indent=1, default=str))
    write_report(res)
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    print("unchanged:", res["unchanged"])
    print("all spends:", sum(ok4(r) for r in rows), "/", len(rows), "| new 32-42:", sum(ok4(r) for r in rows[32:]), "/", len(rows[32:]))
    for r in rows[32:]:
        print(f"  {r['i']}: file={r['file']['error'] or 'valid'} | ours rule {r['ours']['rule']} | valid/std/hook/reason "
              f"{r['match_valid']}/{r['match_standard']}/{r['match_upgradable']}/{r['match_reason']} | ml-dsa {r['ml_dsa']}")
    print(json.dumps(res["isolation"], indent=1, default=str))
    for a in res["invalid_addresses"]:
        print("  addr:", a["rejected_as_key_address"], "|", a["reason_in_file"], "|", a["our_reading"])
    for r in res["derivation"]:
        print("  deriv:", r)
