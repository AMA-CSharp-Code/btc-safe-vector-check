"""Checks of the vector file after Zaenus/btc-safe PR #8 (merge 3ff771f): input 0 of spends 21 and 42 now carries a valid
signature, spends 43-45 sign undefined hash types over the SigMsg that carries the undefined byte, the text states
that the verdict is for input_index and that rule 7.1 checks the stack shape first.

Same validator (vc/validator.py, written from the text at a6890b5, still unchanged) and the same libraries: pq-crystals
and OpenSSL are the two independent ML-DSA-65 implementations and must agree; dilithium-py generated the vectors and is
a control only. The reference code is still not read.

Every check of check_7ae644d.py is run again on the new file, and its results are compared with the ones recorded for
7ae644d, so a change anywhere in the old cases would show.

    python -I check_3ff771f.py         -> results/results-3ff771f.json, RESULTS-3ff771f.md (written from the JSON)
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import check_7ae644d as c7  # noqa: E402
from vc.bip341 import pq_sighash, sig_msg  # noqa: E402
from vc.encoding import tagged_hash  # noqa: E402
from vc.validator import CTX_TX, validate_input  # noqa: E402

rc = c7.rc
VECTORS = ROOT / "upstream/3ff771f/0001-test-vectors.json"
EXPECTED_SHA = "32ff71ea932c459bb83b3eeba61d7477040db8483cc0b7edbbc9ad459728eb3e"
PREV = ROOT / "upstream/7ae644d/0001-test-vectors.json"
PREV_RESULTS = ROOT / "results/results-7ae644d.json"
COMMIT = "3ff771f56af93646367a09986b216e646e960c77"

# rc.ERROR_TO_RULE already has 0x04 (a6890b5) and 0x80 / 0x84 (added by check_7ae644d on import)


def load():
    raw = VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA, "vector file is not the 3ff771f copy"
    return json.loads(raw)


def changes(d):
    """What differs from the 7ae644d file, exactly."""
    old = json.loads(PREV.read_bytes())
    out = {"sections_identical": {k: old[k] == d[k] for k in old if k != "spends"},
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
            "json_keys_changed": sorted(k for k in a if a[k] != b.get(k)),
            "fields_that_differ": sorted(k for k in set(fa) | set(fb) if fa.get(k) != fb.get(k)),
            "txid_unchanged": ta.txid() == tb.txid(),
            "tested_input_witness_unchanged": ia == ib and ta.vin[ia].witness == tb.vin[ib].witness,
            "verdict_fields_unchanged": all(a[k] == b[k] for k in ("valid", "standard", "upgradable", "error", "input_index", "description")),
        }
    out["detail"] = detail
    return out


def literal_sigmsg_digest(tx, sp, idx, ht):
    """BIP-341's SigMsg formulas evaluated with an UNDEFINED hash_type byte, as a validator would compute them if it
    skipped rule 7.2's list of allowed types: the byte itself in the hash_type field, inputs handled by its 0x80 bit
    (set = ANYONECANPAY), outputs by its low two bits (0 = all outputs, as for 0x00 and 0x01). Only defined here for
    bytes whose low two bits are 0, i.e. neither NONE nor SINGLE. Returns TaggedHash("PQSighash", 0x00 || SigMsg)."""
    assert ht & 3 == 0, "low two bits must be 0 (all outputs)"
    base = sig_msg(tx, sp, idx, 0x81 if ht & 0x80 else 0x01, 0)
    assert base[0] == (0x81 if ht & 0x80 else 0x01)          # the hash_type byte is the first byte of SigMsg
    return tagged_hash("PQSighash", b"\x00" + bytes([ht]) + base[1:])


def new_spends(d):
    """43-45: 'signed over the SigMsg carrying the byte', so that they fail ONLY at rule 7.2. Checked directly: the
    signature verifies over the literal message (a validator without the list would accept the spend), not over the
    SIGHASH_ALL message, and everything before 7.2 passes. For comparison, the older form (14, 35, 36)."""
    S = d["spends"]
    olds = {}
    for j, v in enumerate(S[:43]):
        s_j = c7.sig_of(v)
        if len(s_j) >= 3309:
            olds.setdefault(s_j[:3309], []).append(j)
    out = {}
    for i in (43, 44, 45, 14, 35, 36):
        tx, sp, idx = rc.spend(S[i])
        w = tx.vin[idx].witness
        sig, pk = w[0], w[-1][1:]
        ht = sig[3309]
        r = validate_input(tx, sp, idx, rc.B)
        _, m_all = pq_sighash(tx, sp, idx, 0x01)
        lit = rc.verify_all(pk, literal_sigmsg_digest(tx, sp, idx, ht), sig[:3309], CTX_TX)
        out[str(i)] = {"form": "new" if i >= 43 else "older", "hash_type": hex(ht), "sig_len": len(sig),
                       "our_rule": r.rule, "rules_passed_before": [f"{a}:{b}" for a, b in r.trace[:-1]],
                       "verifies_over_the_message_carrying_the_byte": lit,
                       "verifies_over_the_SIGHASH_ALL_0x01_message": rc.verify_all(pk, m_all, sig[:3309], CTX_TX),
                       "first_3309_bytes_equal_an_older_spends_signature": [j for j in olds.get(sig[:3309], []) if j != i] or None,
                       # what a validator WITHOUT rule 7.2's list would conclude (it reaches 7.4 with the literal message)
                       "a_validator_without_the_list_would": "ACCEPT" if all(lit[b.name] for b in rc.INDEP) else "reject at 7.4"}
    # each new one against the older vector with the same byte: same transaction, a different signature
    pairs = {}
    for new, older in ((43, 14), (44, 35), (45, 36)):
        fa, fb = c7._fields(*rc.spend(S[new])), c7._fields(*rc.spend(S[older]))
        pairs[f"{new} vs {older}"] = sorted(k for k in set(fa) | set(fb) if fa.get(k) != fb.get(k))
    out["fields_that_differ_from_the_older_vector_with_the_same_byte"] = pairs
    return out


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
        # with input 0 valid, is the tested rule the transaction's only defect? i.e. every other input valid
        out[str(i)] = {"tested_input": idx, "tested_input_rule": r.rule, "hash_type": hex(sig[3309]),
                       "input_0_valid": r0.ok, "input_0_rule": r0.rule, "input_0_ml_dsa": r0.sig,
                       "input_0_hash_type": hex(r0.hash_type) if r0.hash_type is not None else None,
                       "tested_input_still_verifies_over_the_message_with_the_single_check_skipped":
                           rc.verify_all(pk, lenient, sig[:3309], CTX_TX)}
    return out


def every_other_input_valid(d):
    """The text now says: 'Every other input in the transaction is valid'. Checked for the whole file."""
    oi = c7.other_inputs(d)
    bad = {k: v for k, v in oi.items() if not all(str(x).startswith("valid") for x in v["other_inputs"].values())}
    return {"multi_input_spends": len(oi), "with_an_invalid_or_unvalidated_other_input": bad, "detail": oi}


def carried_over(d):
    """Every 7ae644d check again on this file, compared with the recorded 7ae644d results."""
    prev = json.loads(PREV_RESULTS.read_text())
    now = {"invalid_addresses": c7.addresses(d), "derivation": c7.derivation(d), "bip39_selftest": c7.bip39_selftest(),
           "hint_detail": c7.hint_detail(d), "undo": c7.undo(d), "address_single_change": c7.address_changes(d),
           "isolation": c7.isolate(d), "nearest_old_spend": c7.nearest(d)}
    now = json.loads(json.dumps(now, default=str))
    same = {k: now[k] == prev[k] for k in now}
    return {"identical_to_the_7ae644d_results": same, "now": now}


def write_report(res):
    yn = lambda b: "yes" if b else "**NO**"
    lib = lambda dct: ", ".join(f"{k} {'accept' if v else 'reject'}" for k, v in (dct or {}).items())
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    rows, ch, ns = res["spends"], res["changes"], res["new_spends"]
    o = ["# Results for the vectors after PR #8", "",
         f"Vectors: `{res['vectors']}` (SHA-256 `{res['vectors_sha256']}`).", "",
         "The validator is the one written from the text at `a6890b5`, still unchanged. The reference code was not read.", "",
         "ML-DSA-65 libraries: **pq-crystals and OpenSSL are the two independent implementations** and must agree for a "
         "verdict. dilithium-py generated the vectors' signatures; it is run as a control and is not an independent check.", "",
         "## Summary", "",
         "* Against the `7ae644d` file: " + ", ".join(f"{k} {'identical' if v else '**CHANGED**'}" for k, v in ch["sections_identical"].items())
         + f"; spends {ch['spends_before']} -> {ch['spends_now']}; of the old spends only {', '.join(map(str, ch['changed_old_spends']))} changed.",
         f"* All spends: **{sum(ok4(r) for r in rows)} of {len(rows)}** match on valid, standard, upgradable and reason; "
         f"the new spends 43-45: **{sum(ok4(r) for r in rows[43:])} of {len(rows[43:])}**.",
         f"* Every other input valid (the text's new statement): {res['other_inputs']['multi_input_spends']} multi-input spends, "
         f"{len(res['other_inputs']['with_an_invalid_or_unvalidated_other_input'])} with an invalid other input.",
         "* Every check made at `7ae644d`, run again on this file, gives the recorded result: "
         + ", ".join(f"{k} {yn(v)}" for k, v in res["carried_over"]["identical_to_the_7ae644d_results"].items()) + ".", "",
         "## What changed in spends 21 and 42", ""]
    for k, v in ch["detail"].items():
        o.append(f"* **{k}**: `{json.dumps(v)}`")
    o += ["", "Input 0 is now valid by itself, and the tested input is byte for byte what it was (so it is still signed over "
          "the message a validator computes when it skips the SIGHASH_SINGLE check):", ""]
    for k, v in res["spends_21_42"].items():
        o.append(f"* **{k}**: `{json.dumps(v, default=str)}`")
    o += ["", "## Spends 43 to 45", "",
          "| # | description | file: error | ours: rule | all four match |", "|---|---|---|---|---|"]
    for r in rows[43:]:
        o.append(f"| {r['i']} | {r['description'].replace('|', chr(92) + '|')} | {r['file']['error'] or '(valid)'} | {r['ours']['rule']} | {yn(ok4(r))} |")
    o += ["", "\"Signed over the SigMsg carrying the byte\", checked directly. The message is BIP-341's SigMsg evaluated with "
          "the undefined byte: the byte in the hash_type field, inputs by its 0x80 bit, outputs by its low two bits (0 = all "
          "outputs). A validator that had no list of allowed types would reach rule 7.4 with that message. The older form "
          "(14, 35, 36: a SIGHASH_ALL signature with the byte replaced) is shown for comparison:", "",
          "| # | form | byte | our rule | verifies over the message carrying the byte | verifies over the SIGHASH_ALL message | a validator without the list would |",
          "|---|---|---|---|---|---|---|"]
    for k in ("43", "44", "45", "14", "35", "36"):
        v = ns[k]
        o.append(f"| {k} | {v['form']} | {v['hash_type']} | {v['our_rule']} | {lib(v['verifies_over_the_message_carrying_the_byte'])} | "
                 f"{lib(v['verifies_over_the_SIGHASH_ALL_0x01_message'])} | {v['a_validator_without_the_list_would']} |")
    o += ["", "Rules passed before 7.2 by 43, 44, 45: " + "; ".join(f"{k}: {', '.join(ns[k]['rules_passed_before'])}" for k in ("43", "44", "45")) + ".", "",
          "Each new spend against the older one with the same byte (fields that differ): "
          + "; ".join(f"{k}: {', '.join(v)}" for k, v in ns["fields_that_differ_from_the_older_vector_with_the_same_byte"].items()) + ".", "",
          "## Other inputs of multi-input spends", "",
          "| spend | file's verdict is for input | file: valid | other inputs |", "|---|---|---|---|"]
    for k, v in res["other_inputs"]["detail"].items():
        o.append(f"| {k} | {v['file_verdict_for_input']} | {v['file_valid']} | "
                 + "; ".join(f"input {a}: {b}" for a, b in v["other_inputs"].items()) + " |")
    o += ["", "## Text", "",
          "Rule 7.1 now reads: the stack must be exactly `[signature, key_blob]`; *then* the public key must be 1,952 bytes. "
          "The validator has always checked in that order (7.1a, then 7.1b)."]
    (ROOT / "RESULTS-3ff771f.md").write_text("\n".join(o) + "\n", encoding="utf-8")


if __name__ == "__main__":
    d = load()
    res = {"vectors": f"Zaenus/btc-safe docs/bip/0001-test-vectors.json @ {COMMIT}", "vectors_sha256": EXPECTED_SHA,
           "changes": changes(d), "spends": rc.section_b(d), "new_spends": new_spends(d), "spends_21_42": spends_21_42(d),
           "other_inputs": every_other_input_valid(d), "carried_over": carried_over(d)}
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/results-3ff771f.json").write_text(json.dumps(res, indent=1, default=str))
    write_report(res)
    ok4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]
    rows = res["spends"]
    print("changes:", json.dumps({k: v for k, v in res["changes"].items() if k != "detail"}))
    print("all spends:", sum(ok4(r) for r in rows), "/", len(rows), "| new 43-45:", sum(ok4(r) for r in rows[43:]), "/", len(rows[43:]))
    for k in ("43", "44", "45", "14", "35", "36"):
        v = res["new_spends"][k]
        print(f"  {k}: rule {v['our_rule']} byte {v['hash_type']} | literal {v['verifies_over_the_message_carrying_the_byte']} | "
              f"ALL {v['verifies_over_the_SIGHASH_ALL_0x01_message']} | without the list: {v['a_validator_without_the_list_would']}")
    print("21/42:", json.dumps(res["spends_21_42"], default=str))
    print("other inputs invalid:", res["other_inputs"]["with_an_invalid_or_unvalidated_other_input"])
    print("carried over:", res["carried_over"]["identical_to_the_7ae644d_results"])
