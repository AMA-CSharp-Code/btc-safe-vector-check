"""Checks of the vector file after Zaenus/btc-safe PR #7 (merge 7ae644d): spends 32-42, the invalid_addresses section,
and the mnemonic -> keygen_seed derivation that the clarified text now specifies. Same validator and the same three
ML-DSA-65 libraries as run_checks.py (written from the BIP text; the reference code is still not read).

    python check_7ae644d.py            -> results/results-7ae644d.json, RESULTS-7ae644d.md (written from the JSON)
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
from vc.bip341 import tap_sighash  # noqa: E402
from vc.encoding import tagged_hash, witness_program  # noqa: E402
from vc.validator import CTX_TX, validate_input  # noqa: E402

VECTORS = ROOT / "upstream/7ae644d/0001-test-vectors.json"
EXPECTED_SHA = "68789044cf128c90d3dbd14fff891344a68ac22681ce9bf6ab583bc34877192e"
OLD = ROOT / "upstream/0001-test-vectors.json"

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
    out[42] = {"hash_type": hex(sig[3309]) if len(sig) == 3310 else None, "input_index": idx, "outputs": len(tx.vout)}
    for i in (35, 36):
        tx, sp, idx = rc.spend(S[i])
        sig = tx.vin[idx].witness[0]
        out[i] = {"sig_len": len(sig), "hash_type": hex(sig[3309]) if len(sig) == 3310 else None}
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
            if not key_address:
                ours += ": not a v3 key address"
        except ValueError as e:
            ours, key_address = f"decoder refuses: {e}", False
            try:
                h, _, enc = bech32_decode(s)
                ours += f" (hrp {h}, {enc} checksum)"
            except ValueError:
                pass
        rows.append({"address": s, "network": net, "reason_in_file": a["reason"],
                     "rejected_as_key_address": not key_address, "our_reading": ours})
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


def write_report(res):
    """RESULTS-7ae644d.md from the results; no figure typed by hand."""
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    yn = lambda b: "yes" if b else "**NO**"
    rows, iso = res["spends"], res["isolation"]
    o = ["# Results for the vectors after PR #7\n",
         f"Vectors: `{res['vectors']}` (SHA-256 `{res['vectors_sha256']}`).\n",
         "## Summary\n",
         f"* Unchanged from a6890b5: " + ", ".join(f"{k} {yn(v)}" for k, v in res["unchanged"].items()) + ".",
         f"* All spends: **{sum(ok4(r) for r in rows)} of {len(rows)}** match on valid, standard, upgradable and reason; "
         f"the new spends 32-42: **{sum(ok4(r) for r in rows[32:])} of {len(rows[32:])}**.",
         f"* Invalid addresses refused: **{sum(a['rejected_as_key_address'] for a in res['invalid_addresses'])} of {len(res['invalid_addresses'])}**.",
         f"* Derivation, mnemonic to address (now specified in the text): **{sum(all(v for k, v in r.items() if k not in ('path', 'passphrase')) for r in res['derivation'])} of {len(res['derivation'])}**, in all three libraries.\n",
         "## New spends\n", "| # | description | file: error | ours: rule | all four match | ML-DSA |", "|---|---|---|---|---|---|"]
    for r in rows[32:]:
        lib = ", ".join(f"{k} {'accept' if v else 'reject'}" for k, v in (r["ml_dsa"] or {}).items())
        o.append(f"| {r['i']} | {r['description'].replace('|', chr(92) + '|')} | {r['file']['error'] or '(valid)'} | {r['ours']['rule']} | {yn(ok4(r))} | {lib} |")
    o += ["\n## What each new invalid spend changes, checked directly\n"]
    for k, v in iso.items():
        o.append(f"* **{k}**: `{json.dumps(v, default=str)}`")
    o += ["\n## Invalid addresses\n", "| address | network | file's reason | refused | our decoder |", "|---|---|---|---|---|"]
    for a in res["invalid_addresses"]:
        o.append(f"| `{a['address']}` | {a['network']} | {a['reason_in_file']} | {yn(a['rejected_as_key_address'])} | {a['our_reading']} |")
    o += ["\n## Derivation (mnemonic -> BIP-39 seed -> HMAC chain -> keygen seed -> key -> address)\n"]
    cols = [k for k in res["derivation"][0] if k != "path"]
    o += ["| path | " + " | ".join(cols) + " |", "|---|" + "---|" * len(cols)]
    for r in res["derivation"]:
        o.append(f"| `{r['path']}` | " + " | ".join(yn(r[c]) if isinstance(r[c], bool) and c != "passphrase" else str(r[c]) for c in cols) + " |")
    (ROOT / "RESULTS-7ae644d.md").write_text("\n".join(o) + "\n", encoding="utf-8")


if __name__ == "__main__":
    d = load()
    res = {"vectors": "Zaenus/btc-safe docs/bip/0001-test-vectors.json @ 7ae644d943042f319c12d719cbf387d444b12ab7",
           "vectors_sha256": EXPECTED_SHA, "unchanged": unchanged(d)}
    rows = rc.section_b(d)
    res["spends"] = rows
    res["isolation"] = isolate(d)
    res["invalid_addresses"] = addresses(d)
    res["derivation"] = derivation(d)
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
