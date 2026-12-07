"""Checks of the vector file after Zaenus/btc-safe PR #8 (merge 3ff771f): input 0 of spends 21 and 42 now carries a valid
signature, spends 43-45 sign undefined hash types over the SigMsg that carries the undefined byte, the text states
that the verdict is for input_index and that rule 7.1 checks the stack shape first.

Same validator (vc/validator.py, written from the text at a6890b5, still unchanged). pq-crystals and OpenSSL are the
two independent ML-DSA-65 implementations and must agree; dilithium-py generated the vectors and is a control only.
The reference code is still not read.

What "a message for an undefined hash type" can mean (it matters for spends 43-45, 14, 35, 36):
BIP-341 forbids undefined hash types outright (bip-0341.mediawiki line 94 at the pinned bitcoin/bips commit), so it
defines no SigMsg for them. A validator that fails to reject one still has to compute something. Two computations are
natural, they agree on every DEFINED type, and they differ on these bytes:
  by the text   BIP-341 lines 100-127 applied as written, by bit masks: sha_outputs is included "if hash_type & 3 does
                not equal SIGHASH_NONE or SIGHASH_SINGLE" (line 111), so for 0x04, 0x80, 0x84 it IS included.
  Core's shape  Bitcoin Core v28.0 src/script/interpreter.cpp, SignatureHashSchnorr: output_type = hash_type & 3 (ALL
                for 0x00), and sha_outputs only "if (output_type == SIGHASH_ALL)" (lines 1509, 1523), so for 0x04,
                0x80, 0x84 it is NOT included. (Core's own range check is line 1511; "Core's shape" here means that
                structure with the range check taken out.)
Both are written out below from those two sources, separately from vc/bip341.py, and checked against it on every
defined type of every spend.

Every check of check_7ae644d.py is also run again on the new file and compared with the results recorded for 7ae644d.
That comparison is a regression check (the inputs are the same bytes except input 0's witness in spends 21 and 42),
not new evidence.

    python -I check_3ff771f.py         -> results/results-3ff771f.json, RESULTS-3ff771f.md (written from the JSON)
"""
from __future__ import annotations

import hashlib
import json
import platform
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import check_7ae644d as c7  # noqa: E402
from vc.bip341 import SigMsgError, pq_sighash, sig_msg  # noqa: E402
from vc.encoding import ser_bytes, sha256, tagged_hash  # noqa: E402
from vc.validator import CTX_TX, validate_input  # noqa: E402

rc = c7.rc
VECTORS = ROOT / "upstream/3ff771f/0001-test-vectors.json"
EXPECTED_SHA = "32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e"
TEXT = ROOT / "upstream/3ff771f/0001-pq-address-format.md"
TEXT_SHA = "4528e4c2773ae4d2f0f38cfdca8c68061b4ff07c8844aeb7de0af2811d9b15e7"
PREV = ROOT / "upstream/7ae644d/0001-test-vectors.json"
PREV_RESULTS = ROOT / "results/results-7ae644d.json"
COMMIT = "3ff771f56af93646367a09986b216e646e960c77"
DEFINED = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)
UNDEFINED_TESTED = (0x04, 0x80, 0x84)
JP = "japanese, non-ASCII passphrase (bip32JP)"

# rc.ERROR_TO_RULE already has 0x04 (a6890b5) and 0x80 / 0x84 (added by check_7ae644d on import)


def load():
    raw = VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA, "vector file is not the 3ff771f copy"
    assert hashlib.sha256(TEXT.read_bytes()).hexdigest() == TEXT_SHA, "BIP text is not the 3ff771f copy"
    return json.loads(raw)


def environment():
    def run(cmd, cwd=None):
        try:
            return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True).stdout.strip()
        except OSError:
            return ""
    names = [b.name for b in rc.B]
    env = {"vectors": f"Zaenus/btc-safe docs/bip/0001-test-vectors.json @ {COMMIT}", "vectors_sha256": EXPECTED_SHA,
           "bip_text_sha256": TEXT_SHA, "libraries_in_this_run": names,
           "independent_libraries_in_this_run": [b.name for b in rc.INDEP],
           "pq_crystals_commit": run(["git", "rev-parse", "HEAD"], ROOT / "third_party/dilithium") or "(third_party/dilithium not a git checkout here)",
           "python": platform.python_version(), "platform": platform.platform(),
           "bitcoin_bips_commit": (ROOT / "reference/bitcoin-bips-commit.txt").read_text().strip(),
           "bitcoin_core_source_read": "bitcoin/bitcoin v28.0 src/script/interpreter.cpp, SignatureHashSchnorr (lines 1478-1554)"}
    for b in rc.B:
        if hasattr(b, "version"):
            env[b.name.replace("-", "_") + "_version"] = b.version
    return env


# ---------------------------------------------------------------- the two evaluations for an arbitrary hash_type byte
def _common_head(tx, ht):
    return bytes([ht]) + struct.pack("<i", tx.version) + struct.pack("<I", tx.locktime)


def _all_inputs(tx, sp):
    return (sha256(b"".join(i.outpoint() for i in tx.vin)) + sha256(b"".join(struct.pack("<q", o.value) for o in sp))
            + sha256(b"".join(ser_bytes(o.script_pubkey) for o in sp)) + sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin)))


def _this_input(tx, sp, idx):
    i = tx.vin[idx]
    return i.outpoint() + struct.pack("<q", sp[idx].value) + ser_bytes(sp[idx].script_pubkey) + struct.pack("<I", i.sequence)


def sigmsg_by_text(tx, sp, idx, ht):
    """BIP-341 "Common signature message" with each condition applied as the text writes it (bit masks), for any byte.
    ext_flag 0, no annex. Raises for SINGLE without a matching output."""
    m = _common_head(tx, ht)
    if (ht & 0x80) != 0x80:                          # "If the hash_type & 0x80 does not equal SIGHASH_ANYONECANPAY"
        m += _all_inputs(tx, sp)
    if (ht & 3) not in (2, 3):                       # "If hash_type & 3 does not equal SIGHASH_NONE or SIGHASH_SINGLE"
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    m += b"\x00"                                     # spend_type = ext_flag * 2 + annex_present
    m += _this_input(tx, sp, idx) if (ht & 0x80) == 0x80 else struct.pack("<I", idx)
    if (ht & 3) == 3:                                # "If hash_type & 3 equals SIGHASH_SINGLE"
        if idx >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE without a corresponding output")
        m += sha256(tx.vout[idx].serialize())
    return m


def sigmsg_core_shape(tx, sp, idx, ht):
    """The structure of Bitcoin Core's SignatureHashSchnorr (v28.0), with its range check (line 1511) taken out, for
    any byte. ext_flag 0, no annex."""
    output_type = 1 if ht == 0 else (ht & 3)         # line 1509
    input_type = ht & 0x80                           # line 1510
    m = _common_head(tx, ht)
    if input_type != 0x80:                           # line 1517
        m += _all_inputs(tx, sp)
    if output_type == 1:                             # line 1523: "if (output_type == SIGHASH_ALL)"
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    m += b"\x00"
    m += _this_input(tx, sp, idx) if input_type == 0x80 else struct.pack("<I", idx)
    if output_type == 3:                             # line 1544
        if idx >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE without a corresponding output")
        m += sha256(tx.vout[idx].serialize())
    return m


def digest(m):
    return tagged_hash("PQSighash", b"\x00" + m)


def two_evaluations(d):
    """On every defined type of every spend's tested input the two evaluations must equal vc/bip341.py (and so each
    other); on the three undefined bytes they must differ, by exactly the 32-byte sha_outputs."""
    compared = mism = both_refuse = 0
    for v in d["spends"]:
        tx, sp, idx = rc.spend(v)
        for ht in DEFINED:                            # all three are computed without an annex, so they are comparable
            try:
                ref = sig_msg(tx, sp, idx, ht, 0)
            except SigMsgError:
                ok = True
                for f in (sigmsg_by_text, sigmsg_core_shape):
                    try:
                        f(tx, sp, idx, ht)
                        ok = False
                    except ValueError:
                        pass
                both_refuse += ok
                mism += not ok
                continue
            compared += 1
            mism += not (sigmsg_by_text(tx, sp, idx, ht) == ref == sigmsg_core_shape(tx, sp, idx, ht))
    und = {}
    S = d["spends"]
    for i, ht in zip((43, 44, 45), UNDEFINED_TESTED):       # each spend with its own byte
        tx, sp, idx = rc.spend(S[i])
        assert c7.sig_of(S[i])[3309] == ht
        a, b = sigmsg_by_text(tx, sp, idx, ht), sigmsg_core_shape(tx, sp, idx, ht)
        base = sig_msg(tx, sp, idx, 0x81 if ht & 0x80 else 0x01, 0)
        so = sha256(b"".join(o.serialize() for o in tx.vout))
        und[f"spend {i}, byte {ht:#04x}"] = {
            "by_text_equals_the_defined_message_with_the_byte_substituted": a == bytes([ht]) + base[1:],
            "by_text_length": len(a), "core_shape_length": len(b),
            "core_shape_is_the_text_message_with_sha_outputs_removed": a.replace(so, b"", 1) == b and a.count(so) == 1}
    return {"defined_types": [f"{t:#04x}" for t in DEFINED], "messages_compared": compared, "mismatches": mism,
            "cases_where_all_three_refuse (SINGLE without a matching output)": both_refuse, "undefined_bytes": und}


# ---------------------------------------------------------------- what changed
def changes(d):
    """What differs from the 7ae644d file, exactly."""
    old = json.loads(PREV.read_bytes())
    out = {"top_level_keys_identical": sorted(old) == sorted(d),
           "sections_identical": {k: old.get(k) == d.get(k) for k in sorted(set(old) | set(d)) if k != "spends"},
           "new_top_level": sorted(k for k in d if k not in old),
           "spends_before": len(old["spends"]), "spends_now": len(d["spends"])}
    changed = [i for i in range(len(old["spends"])) if old["spends"][i] != d["spends"][i]]
    out["changed_old_spends"] = changed
    detail = {}
    for i in changed:
        a, b = old["spends"][i], d["spends"][i]
        fa, fb = c7._fields(*rc.spend(a)), c7._fields(*rc.spend(b))
        ta, _, ia = rc.spend(a)
        tb, _, ib = rc.spend(b)
        detail[str(i)] = {
            "json_keys_changed": sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k)),
            "fields_that_differ": sorted(k for k in set(fa) | set(fb) if fa.get(k) != fb.get(k)),
            "txid_unchanged": ta.txid() == tb.txid(),
            "serialization_without_witness_unchanged": ta.serialize(False) == tb.serialize(False),
            "spent_outputs_unchanged": a["spent_outputs"] == b["spent_outputs"],
            "tested_input_witness_unchanged": ia == ib and ta.vin[ia].witness == tb.vin[ib].witness,
            "verdict_fields_unchanged": all(a[k] == b[k] for k in ("valid", "standard", "upgradable", "error", "input_index", "description")),
            "input_0_witness_sizes_before": [len(w) for w in ta.vin[0].witness],
            "input_0_witness_sizes_now": [len(w) for w in tb.vin[0].witness],
        }
    out["detail"] = detail
    return out


# ---------------------------------------------------------------- spends 43-45 (and the older form 14, 35, 36)
def new_spends(d):
    """What each undefined-hash-type vector's signature is valid over, and so what three kinds of lax validator would
    do with it. In every case our validator stops at rule 7.2 (the list of allowed types)."""
    S = d["spends"]
    olds = {}
    for j, v in enumerate(S[:43]):
        s_j = c7.sig_of(v)
        if len(s_j) >= 3309:
            olds.setdefault(s_j[:3309], []).append(j)
    indep = [b.name for b in rc.INDEP]
    out = {}
    for i in (43, 44, 45, 14, 35, 36):
        tx, sp, idx = rc.spend(S[i])
        w = tx.vin[idx].witness
        sig, pk = w[0], w[-1][1:]
        ht = sig[3309]
        r = validate_input(tx, sp, idx, rc.B)
        clean = r.rule == "7.2b" and all(b in ("pass", "no annex") or b.startswith("pass") for _, b in r.trace[:-1])
        v_text = rc.verify_all(pk, digest(sigmsg_by_text(tx, sp, idx, ht)), sig[:3309], CTX_TX)
        v_core = rc.verify_all(pk, digest(sigmsg_core_shape(tx, sp, idx, ht)), sig[:3309], CTX_TX)
        _, m_all = pq_sighash(tx, sp, idx, 0x01)
        v_all = rc.verify_all(pk, m_all, sig[:3309], CTX_TX)
        acc = lambda res: "ACCEPT" if clean and all(res[n] for n in indep) else "reject at 7.4"
        out[str(i)] = {"form": "new (PR #8)" if i >= 43 else "older", "hash_type": f"{ht:#04x}", "sig_len": len(sig),
                       "our_rule": r.rule, "every_rule_before_7.2_passes": clean,
                       "rules_before": [f"{a}:{b}" for a, b in r.trace[:-1]],
                       "verifies_over_the_message_by_the_text": v_text,
                       "verifies_over_the_message_of_Core_shape": v_core,
                       "verifies_over_the_SIGHASH_ALL_0x01_message": v_all,
                       "first_3309_bytes_equal_an_older_spends_signature": [j for j in olds.get(sig[:3309], []) if j != i] or None,
                       "lax_validator_by_the_text": acc(v_text), "lax_validator_of_Core_shape": acc(v_core),
                       "lax_validator_that_ignores_the_byte": acc(v_all)}
    pairs = {}
    for new, older in ((43, 14), (44, 35), (45, 36)):
        fa, fb = c7._fields(*rc.spend(S[new])), c7._fields(*rc.spend(S[older]))
        pairs[f"{new} vs {older}"] = sorted(k for k in set(fa) | set(fb) if fa.get(k) != fb.get(k))
    out["fields_that_differ_from_the_older_vector_with_the_same_byte"] = pairs
    return out


# ---------------------------------------------------------------- spends 21 and 42, other inputs, whole transactions
def spends_21_42(d):
    """Input 0 now signed: it must be valid by itself, and the tested input must be exactly what it was."""
    S = d["spends"]
    out = {}
    for i in (21, 42):
        tx, sp, idx = rc.spend(S[i])
        r0 = validate_input(tx, sp, 0, rc.B)
        w = tx.vin[idx].witness
        sig, pk = w[0], w[-1][1:]
        _, lenient = pq_sighash(tx, sp, idx, sig[3309], None, True)
        r = validate_input(tx, sp, idx, rc.B)
        out[str(i)] = {"tested_input": idx, "tested_input_rule": r.rule, "tested_input_hash_type": f"{sig[3309]:#04x}",
                       "input_0_valid": r0.ok, "input_0_rule": r0.rule, "input_0_ml_dsa": r0.sig,
                       "input_0_signature_bytes": len(tx.vin[0].witness[0]),
                       "input_0_hash_type": f"{r0.hash_type:#04x}" if r0.hash_type is not None else None,
                       "input_0_and_tested_input_use_the_same_key": tx.vin[0].witness[-1] == w[-1],
                       "tested_input_verifies_over_the_message_with_the_single_check_skipped":
                           rc.verify_all(pk, lenient, sig[:3309], CTX_TX)}
    return out


def every_other_input_valid(d):
    """The text now says: 'Every other input in the transaction is valid'. Checked for the whole file."""
    oi = c7.other_inputs(d)
    bad = {k: v for k, v in oi.items() if not all(str(x).startswith("valid (rule ok)") for x in v["other_inputs"].values())}
    return {"multi_input_spends": len(oi), "other_inputs_checked": sum(len(v["other_inputs"]) for v in oi.values()),
            "not_valid_by_a_full_ML_DSA_spend": bad, "detail": oi}


def transaction_level(d):
    """The text speaks of 'a validator that checks whole transactions'. Besides the inputs, such a validator checks the
    transaction itself. The conditions this checker can test without a chain, for every spend. (Not tested, because
    they need chain context: that the spent outputs exist and are unspent, coinbase maturity, BIP-68 relative locks.)"""
    rows, bad = [], []
    for i, v in enumerate(d["spends"]):
        tx, sp, _ = rc.spend(v)
        prev = [(t.prev_txid, t.prev_vout) for t in tx.vin]
        row = {"i": i, "inputs_match_spent_outputs": len(sp) == len(tx.vin), "no_duplicate_inputs": len(set(prev)) == len(prev),
               "has_outputs": len(tx.vout) > 0,
               "values_in_range": all(0 <= o.value <= 21_000_000 * 10 ** 8 for o in list(tx.vout) + list(sp)),
               "outputs_do_not_exceed_inputs": sum(o.value for o in tx.vout) <= sum(o.value for o in sp),
               "locktime_is_0": tx.locktime == 0, "weight": tx.weight(), "weight_at_most_400000": tx.weight() <= 400_000}
        rows.append(row)
        if not all(val for k, val in row.items() if k not in ("i", "weight")):
            bad.append(i)
    return {"spends": len(rows), "spends_failing_a_condition": bad, "max_weight": max(r["weight"] for r in rows),
            "conditions": [k for k in rows[0] if k not in ("i", "weight")]}


# ---------------------------------------------------------------- regression against the 7ae644d results
def carried_over(d, rows_now):
    prev = json.loads(PREV_RESULTS.read_text())
    now = {"invalid_addresses": c7.addresses(d), "derivation": c7.derivation(d), "bip39_selftest": c7.bip39_selftest(),
           "hint_detail": c7.hint_detail(d), "undo": c7.undo(d), "address_single_change": c7.address_changes(d),
           "isolation": c7.isolate(d), "nearest_old_spend": c7.nearest(d)}
    now = json.loads(json.dumps(now, default=str))
    # The Japanese BIP-39 set is optional (not redistributed here, see README): whether it was downloaded for this run
    # or for the recorded one must not turn into a false difference. It tests the BIP-39 code, not the vector file.
    jp_now, jp_prev = now["bip39_selftest"].get(JP), prev["bip39_selftest"].get(JP)
    strip = lambda sec: {k: v for k, v in sec.items() if k != JP}
    # A run with fewer libraries (VC_BACKENDS) is compared on the libraries it has.
    absent = [n for n in ("pq-crystals", "openssl", "dilithium-py") if n not in [b.name for b in rc.B]]

    def present_only(x):
        if isinstance(x, dict):
            return {k: present_only(v) for k, v in x.items() if k not in absent and not any(k.endswith(" " + n) for n in absent)}
        if isinstance(x, list):
            return [present_only(v) for v in x]
        return x

    same = {}
    for k in now:
        a, b = (strip(now[k]), strip(prev[k])) if k == "bip39_selftest" else (now[k], prev[k])
        same[k] = present_only(a) == present_only(b)
    # the validator's own rows for the 43 spends of the 7ae644d file (rule, trace, per-library answers, the four matches)
    rows_now = json.loads(json.dumps(rows_now, default=str))
    row_diff = [i for i in range(len(prev["spends"])) if present_only(rows_now[i]) != present_only(prev["spends"][i])]
    same["validator rows of spends 0-42"] = not row_diff
    return {"identical_to_the_7ae644d_results": same, "spend_rows_that_differ": row_diff,
            "not_compared_because_expected_to_differ": "other_inputs (input 0 of spends 21 and 42 is now valid)",
            "optional_japanese_bip39_set": {"this_run": jp_now, "recorded_7ae644d_run": jp_prev}, "now": now}


# ---------------------------------------------------------------- report
def write_report(res):
    yn = lambda b: "yes" if b else "**NO**"
    lib = lambda dct: ", ".join(f"{k} {'accept' if v else 'reject'}" for k, v in (dct or {}).items())
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    rows, ch, ns, env = res["spends"], res["changes"], res["new_spends"], res["environment"]
    te, oi, tl, co = res["two_evaluations"], res["other_inputs"], res["transaction_level"], res["carried_over"]
    indep = env["independent_libraries_in_this_run"]
    if len(indep) >= 2:
        libs = (f"ML-DSA-65 libraries in this run: **{' and '.join(indep)} are the independent implementations** and must "
                "agree for a verdict." + (" dilithium-py generated the vectors' signatures; it is run as a control and is "
                                          "not an independent check." if "dilithium-py" in env["libraries_in_this_run"] else ""))
    else:
        libs = (f"ML-DSA-65 libraries in this run: **only {', '.join(env['libraries_in_this_run'])}**. With fewer than two "
                "independent implementations the agreement check is not exercised: this is a reproduction of one "
                "library's answers, not the full check.")
    o = ["# Results for the vectors after PR #8", "",
         f"Vectors: `{res['vectors']}` (SHA-256 `{res['vectors_sha256']}`). BIP text at the same commit: SHA-256 `{env['bip_text_sha256']}`.", "",
         "The validator is the one written from the text at `a6890b5`, still unchanged. The reference code was not read.", "",
         libs, "",
         "## Summary", "",
         "* Against the `7ae644d` file: top-level sections "
         + ("all identical" if all(ch["sections_identical"].values()) and ch["top_level_keys_identical"] else "**DIFFER**")
         + f" ({', '.join(ch['sections_identical'])}); spends {ch['spends_before']} -> {ch['spends_now']}; of the old spends only "
         + f"{', '.join(map(str, ch['changed_old_spends']))} changed, in input 0's witness only.",
         f"* All spends: **{sum(ok4(r) for r in rows)} of {len(rows)}** match on valid, standard, upgradable and reason; "
         f"the new spends 43-45: **{sum(ok4(r) for r in rows[43:])} of {len(rows[43:])}**.",
         "* Spends 43-45 are valid signatures over BIP-341's SigMsg evaluated by the text's formulas with the undefined byte, "
         "and every rule before 7.2 passes. See the section on them for what that does and does not establish.",
         f"* Other inputs: {oi['other_inputs_checked']} other inputs in {oi['multi_input_spends']} multi-input spends, "
         f"{len(oi['not_valid_by_a_full_ML_DSA_spend'])} not valid. Transaction-level conditions testable without a chain: "
         f"{tl['spends'] - len(tl['spends_failing_a_condition'])} of {tl['spends']} spends pass all of them.",
         "* Regression: every check made at `7ae644d`, run again on this file, gives the recorded result: "
         + ", ".join(f"{k} {yn(v)}" for k, v in co["identical_to_the_7ae644d_results"].items())
         + f". (Compared on the libraries of this run. Not compared, because it is expected to differ: {co['not_compared_because_expected_to_differ']}. "
         f"The optional Japanese BIP-39 set is left out of the comparison; in this run: {co['optional_japanese_bip39_set']['this_run']}.)", "",
         "## What changed in spends 21 and 42", ""]
    for k, v in ch["detail"].items():
        o.append(f"* **{k}**: `{json.dumps(v)}`")
    o += ["", "Input 0 is now valid by itself. The tested input is byte for byte what it was, so it is still a valid signature "
          "over the message a validator computes when it skips the SIGHASH_SINGLE check:", ""]
    for k, v in res["spends_21_42"].items():
        o.append(f"* **{k}**: `{json.dumps(v, default=str)}`")
    o += ["", "## Spends 43 to 45", "",
          "| # | description | file: error | ours: rule | all four match |", "|---|---|---|---|---|"]
    for r in rows[43:]:
        o.append(f"| {r['i']} | {r['description'].replace('|', chr(92) + '|')} | {r['file']['error'] or '(valid)'} | {r['ours']['rule']} | {yn(ok4(r))} |")
    o += ["", "### What \"the SigMsg carrying the byte\" is", "",
          "BIP-341 forbids undefined hash types (`bip-0341.mediawiki` line 94 at the pinned `bitcoin/bips` commit), so it "
          "defines no SigMsg for 0x04, 0x80 or 0x84. A validator that fails to reject such a byte still computes some "
          "message, and two computations are natural:", "",
          "* **By the text**: BIP-341's field rules applied as written, by bit masks. `sha_outputs` is included \"if "
          "hash_type & 3 does not equal SIGHASH_NONE or SIGHASH_SINGLE\" (line 111), so for these bytes it is included.",
          "* **Core's shape**: the structure of Bitcoin Core's `SignatureHashSchnorr` (v28.0, `src/script/interpreter.cpp`) "
          "with its range check (line 1511) taken out. There `output_type = hash_type & 3` (ALL for 0x00) and `sha_outputs` is written "
          "only `if (output_type == SIGHASH_ALL)` (lines 1509, 1523), so for these bytes it is left out.", "",
          f"Both are written out in `check_3ff771f.py` from those sources, separately from `vc/bip341.py`. On the defined types "
          f"({', '.join(te['defined_types'])}) of every spend's tested input they agree with it and with each other: "
          f"{te['messages_compared']} messages compared, {te['mismatches']} mismatches. On the undefined bytes they differ by "
          "exactly the 32-byte `sha_outputs`:", ""]
    for k, v in te["undefined_bytes"].items():
        o.append(f"* {k}: `{json.dumps(v)}`")
    o += ["", "### What each vector's signature is valid over", "",
          "| # | form | byte | our rule | rules before 7.2 all pass | over the message by the text | over the message of Core's shape | over the SIGHASH_ALL message |",
          "|---|---|---|---|---|---|---|---|"]
    for k in ("43", "44", "45", "14", "35", "36"):
        v = ns[k]
        o.append(f"| {k} | {v['form']} | {v['hash_type']} | {v['our_rule']} | {yn(v['every_rule_before_7.2_passes'])} | "
                 f"{lib(v['verifies_over_the_message_by_the_text'])} | {lib(v['verifies_over_the_message_of_Core_shape'])} | "
                 f"{lib(v['verifies_over_the_SIGHASH_ALL_0x01_message'])} |")
    o += ["", "### What a lax validator would do with each", "",
          "A validator that does not reject the undefined byte (neither rule 7.2's list nor BIP-341's own restriction) "
          "reaches rule 7.4 with whatever message it computes:", "",
          "| # | form | computes the message by the text | has Core's shape | ignores the byte (verifies SIGHASH_ALL) |",
          "|---|---|---|---|---|"]
    for k in ("43", "44", "45", "14", "35", "36"):
        v = ns[k]
        o.append(f"| {k} | {v['form']} | {v['lax_validator_by_the_text']} | {v['lax_validator_of_Core_shape']} | {v['lax_validator_that_ignores_the_byte']} |")
    o += ["", "So 43-45 catch a lax validator that follows BIP-341's text, and 14, 35, 36 catch one that ignores the byte. A "
          "lax validator of Core's shape rejects all six at rule 7.4, i.e. with the right verdict and the wrong rule. "
          "Core's function carries its own range check, so code that reuses it unchanged is not lax in the first place.", "",
          "Each new spend against the older one with the same byte (fields that differ): "
          + "; ".join(f"{k}: {', '.join(v)}" for k, v in ns["fields_that_differ_from_the_older_vector_with_the_same_byte"].items()) + ".", "",
          "## Other inputs, and the transactions as wholes", "",
          "The text now says: \"Every other input in the transaction is valid, so a validator that checks whole transactions "
          "reaches the same rule.\" Inputs:", "",
          "| spend | file's verdict is for input | file: valid | other inputs |", "|---|---|---|---|"]
    for k, v in oi["detail"].items():
        o.append(f"| {k} | {v['file_verdict_for_input']} | {v['file_valid']} | "
                 + "; ".join(f"input {a}: {b}" for a, b in v["other_inputs"].items()) + " |")
    o += ["", f"Transactions: for all {tl['spends']} spends, the conditions this checker can test without a chain "
          f"({', '.join(c.replace('_', ' ') for c in tl['conditions'])}): spends failing any: "
          f"{tl['spends_failing_a_condition'] or 'none'}; largest weight {tl['max_weight']:,} WU. Not tested, because they need "
          "chain context: that the spent outputs exist and are unspent, coinbase maturity, BIP-68 relative locks.", "",
          "## Text", "",
          "Rule 7.1 now reads: the stack must be exactly `[signature, key_blob]`; *then* the public key must be 1,952 bytes. "
          "The validator has always checked in that order (`vc/validator.py`: 7.1a, then 7.1b).", "",
          "## Environment", ""]
    for k, v in env.items():
        o.append(f"* {k}: `{v}`")
    (ROOT / "RESULTS-3ff771f.md").write_text("\n".join(o) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    d = load()
    rows = rc.section_b(d)
    res = {"vectors": f"Zaenus/btc-safe docs/bip/0001-test-vectors.json @ {COMMIT}", "vectors_sha256": EXPECTED_SHA,
           "environment": environment(), "changes": changes(d), "spends": rows, "two_evaluations": two_evaluations(d),
           "new_spends": new_spends(d), "spends_21_42": spends_21_42(d), "other_inputs": every_other_input_valid(d),
           "transaction_level": transaction_level(d), "carried_over": carried_over(d, rows)}
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/results-3ff771f.json").write_text(json.dumps(res, indent=1, default=str))
    write_report(res)
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    print("changes:", json.dumps({k: v for k, v in res["changes"].items() if k != "detail"}))
    print("all spends:", sum(ok4(r) for r in rows), "/", len(rows), "| new 43-45:", sum(ok4(r) for r in rows[43:]), "/", len(rows[43:]))
    te = res["two_evaluations"]
    print("two evaluations on defined types:", te["messages_compared"], "compared,", te["mismatches"], "mismatches;",
          te["cases_where_all_three_refuse (SINGLE without a matching output)"], "refused by all three")
    for k in ("43", "44", "45", "14", "35", "36"):
        v = res["new_spends"][k]
        print(f"  {k} {v['hash_type']}: rule {v['our_rule']}, clean {v['every_rule_before_7.2_passes']} | lax by text: {v['lax_validator_by_the_text']} | "
              f"Core shape: {v['lax_validator_of_Core_shape']} | ignores byte: {v['lax_validator_that_ignores_the_byte']}")
    print("21/42:", json.dumps(res["spends_21_42"], default=str))
    print("other inputs not valid:", res["other_inputs"]["not_valid_by_a_full_ML_DSA_spend"], "| tx-level failing:", res["transaction_level"]["spends_failing_a_condition"])
    print("regression:", res["carried_over"]["identical_to_the_7ae644d_results"])
