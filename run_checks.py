"""Checks of docs/bip/0001-test-vectors.json (Zaenus/btc-safe @ a6890b5) against an
implementation written from the BIP text alone, with three ML-DSA-65 implementations.

  python -I selftest.py      (must pass first)
  python -I run_checks.py    -> results/results.json, printed summary

Sections
  A  keys and addresses (2 keys x mainnet/testnet/regtest, seed -> key in 3 libraries)
  B  all 32 spends: valid / standard / upgrade-hook / failing rule vs the file's error
  C  isolation: for each invalid spend, the single defect is undone and the spend re-checked
  D  malleability: third-party re-encodings of a valid spend, and non-canonical ML-DSA
     signature encodings (hint section) in each library
  E  arithmetic in the BIP's size and capacity statements
"""
from __future__ import annotations

import copy
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from vc import bip341  # noqa: E402
from vc.backends import all_backends  # noqa: E402
from vc.bech32m import decode_segwit, encode_segwit  # noqa: E402
from vc.encoding import (Tx, TxOut, deserialize_tx, ser_bytes, sha256,  # noqa: E402
                         tagged_hash, witness_program)
from vc.validator import CTX_TX, validate_input, is_standard_v3_input  # noqa: E402

VECTORS = ROOT / "upstream/0001-test-vectors.json"
EXPECTED_SHA = "5828c6bdc960ffca13a24598a5058333fd8733eb1867a796a136746c531652ff"
CTX_MSG = b"bitcoin:pq:msg"

# The file's error strings -> the BIP rule they describe (our reading of the text).
ERROR_TO_RULE = {
    "ML-DSA-65 signature verification failed": "7.4",
    "invalid explicit hash type 0x00": "7.2b",
    "invalid explicit hash type 0x04": "7.2b",
    "key blob does not match the output commitment": "5b",
    "expected 2 witness elements, got 3": "7.1a",
    "expected 2 witness elements, got 1": "7.1a",
    "wrong ML-DSA-65 signature length": "7.2a",
    "scriptSig must be empty for native witness programs": "1",
    "SIGHASH_SINGLE without a corresponding output": "7.3",
    "empty witness stack": "4",
    "empty key blob": "5a",
    "wrong ML-DSA-65 public key length": "7.1b",
    "key type 0x50 is reserved": "6a",
}

B = all_backends()
INDEP = [b for b in B if b.independent]


def load():
    raw = VECTORS.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_SHA, "vector file is not the a6890b5 copy"
    return json.loads(raw)


def spend(v):
    tx = deserialize_tx(bytes.fromhex(v["tx"]))
    spent = [TxOut(o["value"], bytes.fromhex(o["scriptPubKey"])) for o in v["spent_outputs"]]
    return tx, spent, v["input_index"]


def verify_all(pk, msg, sig, ctx):
    return {b.name: b.verify(pk, msg, sig, ctx) for b in B}


def unanimous(res: dict):
    vals = set(res.values())
    return vals.pop() if len(vals) == 1 else None


# ---------------------------------------------------------------- A: keys and addresses
def section_a(d):
    hrps = d["constants"]["hrps"]
    rows = []
    for n, k in enumerate(d["keys"], 1):
        pk = bytes.fromhex(k["public_key"])
        blob = bytes([k["key_type"]]) + pk
        commit = tagged_hash("PQKeyCommit", blob)
        spk = b"\x53\x20" + commit
        r = {"key": n,
             "public_key_len_1952": len(pk) == 1952,
             "public_key_sha256": hashlib.sha256(pk).hexdigest() == k["public_key_sha256"],
             "commitment": commit.hex() == k["commitment"],
             "scriptPubKey": spk.hex() == k["scriptPubKey"]}
        for b in B:
            r[f"seed->pk {b.name}"] = b.keygen(bytes.fromhex(k["seed"])) == pk
        for net, addr in k["addresses"].items():
            enc = encode_segwit(hrps[net], 3, commit)
            ver, prog = decode_segwit(hrps[net], addr)
            r[f"address {net}"] = enc == addr and ver == 3 and prog == commit
        # signet shares the testnet HRP (constants.hrps); not listed separately in the file
        r["signet == testnet string"] = encode_segwit(hrps["signet"], 3, commit) == k["addresses"]["testnet"]
        # bech32 (not bech32m) encoding of the same v3 program must NOT decode
        from vc.bech32m import BECH32_CONST, bech32_encode, convertbits
        wrong = bech32_encode(hrps["mainnet"], [3] + convertbits(commit, 8, 5), BECH32_CONST)
        try:
            decode_segwit(hrps["mainnet"], wrong)
            r["bech32 (non-m) form rejected"] = False
        except ValueError:
            r["bech32 (non-m) form rejected"] = True
        rows.append(r)
    # the BIP text's in-line example (key 1)
    k1 = d["keys"][0]
    example = {"commitment": "1db5ddad54116455f0ffe1a707435e38b1d5f1bf23fb34686da1a4f6d3f1effa",
               "mainnet": "bc1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaq9ar8vj",
               "testnet": "tb1rrk6amt25z9j9tu8luxnsws678zcatudly0ang6rd5xj0d5l3alaqj44gka"}
    text_example = (k1["commitment"] == example["commitment"] and
                    k1["addresses"]["mainnet"] == example["mainnet"] and
                    k1["addresses"]["testnet"] == example["testnet"])
    # derivation vectors: only keygen_seed -> public key (the mnemonic -> keygen_seed step
    # is described in the BIP as "SLIP-10-style" and is not specified precisely enough
    # to implement from the text; see the spec notes)
    deriv = []
    for v in d["derivation"]:
        seed = bytes.fromhex(v["keygen_seed"])
        row = {"path": v["path"]}
        pks = {}
        for b in B:
            pk = b.keygen(seed)
            pks[b.name] = pk
            row[f"seed->pk_sha256 {b.name}"] = hashlib.sha256(pk).hexdigest() == v["public_key_sha256"]
        pk = pks["pq-crystals"]
        commit = tagged_hash("PQKeyCommit", b"\x01" + pk)
        row["address_testnet"] = encode_segwit("tb", 3, commit) == v["address_testnet"]
        deriv.append(row)
    return {"keys": rows, "bip_text_example_matches_key1": text_example, "derivation_seed_to_key": deriv}


# ---------------------------------------------------------------- B: spends
def section_b(d):
    rows = []
    for i, v in enumerate(d["spends"]):
        tx, spent, idx = spend(v)
        r = validate_input(tx, spent, idx, B)
        std = is_standard_v3_input(tx, spent, idx, r)
        row = {"i": i, "description": v["description"],
               "file": {"valid": v["valid"], "standard": v["standard"], "upgradable": v["upgradable"],
                        "error": v["error"]},
               "ours": {"valid": r.ok, "standard": std, "upgradable": r.upgrade_hook,
                        "rule": r.rule, "reason": r.reason},
               "trace": [f"{a}:{b}" for a, b in r.trace],
               "ml_dsa": r.sig or None}
        row["match_valid"] = r.ok == v["valid"]
        row["match_standard"] = std == v["standard"]
        row["match_upgradable"] = r.upgrade_hook == v["upgradable"]
        if v["error"] is None:
            row["match_reason"] = r.ok
        else:
            row["match_reason"] = ERROR_TO_RULE.get(v["error"]) == r.rule
        rows.append(row)
    return rows


# ---------------------------------------------------------------- C: isolation
def _with_witness(tx: Tx, idx: int, wit):
    t = copy.deepcopy(tx)
    t.vin[idx].witness = list(wit)
    return t


def _check(tx, spent, idx):
    r = validate_input(tx, spent, idx, B)
    return {"valid": r.ok, "rule": r.rule, "ml_dsa": r.sig or None}


def section_c(d):
    S = d["spends"]
    base_tx, base_spent, _ = spend(S[0])            # vector 0: valid DEFAULT spend, key 1
    base_sig, base_blob = base_tx.vin[0].witness
    pk1 = base_blob[1:]
    out = {}

    def note(i, claim, **kw):
        out[i] = {"description": S[i]["description"], "claim": claim, **kw}

    # 11: annex differs from the one signed. Replace it with vector 10's annex.
    tx, sp, idx = spend(S[11]); tx10, _, _ = spend(S[10])
    w11, w10 = tx.vin[0].witness, tx10.vin[0].witness
    note(11, "same signature and key blob as vector 10; only the annex differs; with vector 10's annex it is valid",
         same_sig_as_10=w11[0] == w10[0], annexes=[w11[2].hex(), w10[2].hex()],
         repaired=_check(_with_witness(tx, 0, [w11[0], w11[1], w10[2]]), sp, 0))

    # 12: signed under the message-signing context. Verify under each context.
    tx, sp, idx = spend(S[12])
    sig, blob = tx.vin[0].witness
    _, msg = bip341.pq_sighash(tx, sp, 0, 0x00)
    note(12, "a genuine signature over the correct sighash, but under ctx bitcoin:pq:msg",
         under_tx_ctx=verify_all(blob[1:], msg, sig, CTX_TX),
         under_msg_ctx=verify_all(blob[1:], msg, sig, CTX_MSG),
         under_empty_ctx=verify_all(blob[1:], msg, sig, b""))

    # 13: explicit 0x00 hash type byte. Strip it.
    tx, sp, idx = spend(S[13])
    sig, blob = tx.vin[0].witness
    note(13, "the 3,309-byte signature + byte 0x00; stripped, it is the valid DEFAULT spend (two encodings of one signature)",
         last_byte=f"0x{sig[-1]:02x}", stripped_equals_vector0_sig=sig[:-1] == base_sig,
         repaired=_check(_with_witness(tx, 0, [sig[:-1], blob]), sp, 0))

    # 14: undefined hash type 0x04. First hypothesis (signed over a SigMsg carrying byte
    # 0x04) was WRONG; kept as a recorded negative. Actual construction: vector 1's valid
    # SIGHASH_ALL signature with its trailing 0x01 replaced by 0x04.
    tx, sp, idx = spend(S[14])
    sig, blob = tx.vin[0].witness
    tx1, _, _ = spend(S[1])
    m = _sigmsg_any_byte(tx, sp, 0, 0x04)
    msg = tagged_hash("PQSighash", b"\x00" + m)
    note(14, "vector 1's SIGHASH_ALL signature with the trailing 0x01 replaced by 0x04; restoring 0x01 makes it valid",
         last_byte=f"0x{sig[-1]:02x}",
         body_equals_vector1_sig_body=sig[:-1] == tx1.vin[0].witness[0][:-1],
         repaired_with_0x01=_check(_with_witness(tx, 0, [sig[:-1] + b"\x01", blob]), sp, 0),
         hypothesis_signed_over_sigmsg_0x04=verify_all(blob[1:], msg, sig[:-1], CTX_TX))

    # 15: valid signature by a key that does not match the commitment.
    tx, sp, idx = spend(S[15])
    sig, blob = tx.vin[0].witness
    _, msg = bip341.pq_sighash(tx, sp, 0, 0x00)
    keys = {d["keys"][j]["public_key"]: j + 1 for j in range(len(d["keys"]))}
    note(15, "the signature verifies under the key in the blob; only the commitment check fails",
         blob_key_is_vector_key=keys.get(blob[1:].hex()),
         commitment_of_blob=tagged_hash("PQKeyCommit", blob).hex(),
         program=witness_program(sp[0].script_pubkey)[1].hex(),
         sig_under_blob_key=verify_all(blob[1:], msg, sig, CTX_TX))

    # 16: three elements [x, sig, blob]. Drop the first.
    tx, sp, idx = spend(S[16])
    w = tx.vin[0].witness
    note(16, "an extra element before the signature; removed, the spend is valid",
         extra=w[0].hex(), repaired=_check(_with_witness(tx, 0, w[1:]), sp, 0))

    # 17: [sig, blob, x]. Drop the last.
    tx, sp, idx = spend(S[17])
    w = tx.vin[0].witness
    note(17, "an extra element after the key blob (not 0x50, so not an annex); removed, the spend is valid",
         extra=w[2].hex(), repaired=_check(_with_witness(tx, 0, w[:2]), sp, 0))

    # 18: 3,308-byte signature.
    tx, sp, idx = spend(S[18])
    sig, blob = tx.vin[0].witness
    note(18, "vector 0's signature with its last byte removed",
         equals_vector0_sig_minus_last=sig == base_sig[:-1])

    # 19: transaction modified after signing. Find the change.
    tx, sp, idx = spend(S[19])
    diffs = _tx_diff(base_tx, tx)
    sig, blob = tx.vin[0].witness
    _, msg0 = bip341.pq_sighash(base_tx, base_spent, 0, 0x00)
    note(19, "the witness of vector 0 on a transaction with one field changed; the signature is valid for the original",
         fields_changed=diffs, same_witness_as_vector0=[sig, blob] == [base_sig, base_blob],
         sig_valid_for_original_tx=verify_all(blob[1:], msg0, sig, CTX_TX))

    # 20: non-empty scriptSig. Clear it.
    tx, sp, idx = spend(S[20])
    t2 = copy.deepcopy(tx); t2.vin[0].script_sig = b""
    note(20, "vector 0 plus a scriptSig; cleared, the spend is valid and the txid returns to vector 0's",
         script_sig=tx.vin[0].script_sig.hex(), txid=tx.txid(), txid_cleared=t2.txid(),
         vector0_txid=base_tx.txid(), repaired=_check(t2, sp, 0))

    # 21: SIGHASH_SINGLE, input 1, one output. "signed over the message a lenient implementation would compute"
    tx, sp, idx = spend(S[21])
    sig, blob = tx.vin[idx].witness
    ht = sig[-1]
    m = bip341.sig_msg(tx, sp, idx, ht, 0, None, lenient_single=True)
    msg = tagged_hash("PQSighash", b"\x00" + m)
    note(21, "signature is valid over the SigMsg with sha_single_output omitted (the 'lenient' message)",
         hash_type=f"0x{ht:02x}", input_index=idx, n_outputs=len(tx.vout),
         over_lenient_sigmsg=verify_all(blob[1:], msg, sig[:-1], CTX_TX))

    # 22, 23, 24: structural
    tx, sp, idx = spend(S[22])
    note(22, "no witness elements at all", witness_items=len(tx.vin[0].witness))
    tx, sp, idx = spend(S[23])
    w = tx.vin[0].witness
    note(23, "only the key blob; with vector 0's signature added, the spend is valid",
         blob_equals_vector0=w[0] == base_blob,
         repaired=_check(_with_witness(tx, 0, [base_sig, w[0]]), sp, 0))
    tx, sp, idx = spend(S[24])
    w = tx.vin[0].witness
    note(24, "vector 0's signature with an empty key blob", sig_equals_vector0=w[0] == base_sig,
         key_blob_len=len(w[1]))

    # 25: 1,951-byte public key. The output commits to the short blob, so rule 5 passes.
    tx, sp, idx = spend(S[25])
    sig, blob = tx.vin[0].witness
    note(25, "the output commits to the 1+1,951-byte blob, so rules 1-6 pass and rule 7.1 is reached",
         blob_len=len(blob), commitment_matches=tagged_hash("PQKeyCommit", blob) == witness_program(sp[0].script_pubkey)[1],
         blob_is_key1_truncated=blob[1:] == pk1[:-1])

    # 26: 3,311-byte signature.
    tx, sp, idx = spend(S[26])
    sig, blob = tx.vin[0].witness
    tx1, sp1, _ = spend(S[1])
    note(26, "a 3,311-byte element; prefix analysis against vectors 0 and 1",
         starts_with_vector0_sig=sig[:3309] == base_sig,
         starts_with_vector1_sig=sig[:3310] == tx1.vin[0].witness[0],
         tail=sig[3309:].hex())

    # 27: output commits to a blob that starts with 0x50; a 2-element spend parses it as an annex.
    tx, sp, idx = spend(S[27])
    w = tx.vin[0].witness
    prog = witness_program(sp[0].script_pubkey)[1]
    note(27, "the output commits to the 0x50-led blob (witness[1]); rule 3 strips it as an annex, so the signature is taken as the key blob",
         last_element_first_byte=f"0x{w[1][0]:02x}",
         program_commits_to_last_element=tagged_hash("PQKeyCommit", w[1]) == prog)

    # 28: key type 0x50 with an annex.
    tx, sp, idx = spend(S[28])
    w = tx.vin[0].witness
    prog = witness_program(sp[0].script_pubkey)[1]
    note(28, "[x, 0x50-blob, annex]: the annex is stripped, the blob matches the commitment, rule 6 rejects key type 0x50",
         annex=w[2].hex(), blob_type=f"0x{w[1][0]:02x}",
         program_commits_to_blob=tagged_hash("PQKeyCommit", w[1]) == prog)

    # 29-31: upgrade hooks
    for i in (29, 30):
        tx, sp, idx = spend(S[i])
        w = tx.vin[0].witness
        prog = witness_program(sp[0].script_pubkey)[1]
        note(i, "accepted under rule 6 (undefined key type); the commitment does match",
             key_type=f"0x{w[-1][0]:02x}", elements=len(w),
             program_commits_to_blob=tagged_hash("PQKeyCommit", w[-1]) == prog)
    tx, sp, idx = spend(S[31])
    note(31, "accepted under rule 2 (program is not 32 bytes), with an empty witness",
         program_len=len(witness_program(sp[0].script_pubkey)[1]), witness_items=len(tx.vin[0].witness))
    return out


def _sigmsg_any_byte(tx, spent, idx, byte):
    """SigMsg with an arbitrary hash_type byte and ALL semantics (byte & 3 == 0, no ACP).
    NOT a BIP-341 message: used only to examine vector 14."""
    assert byte & 0x80 == 0 and byte & 3 == 0
    m = bip341.sig_msg(tx, spent, idx, 0x01, 0)
    return bytes([byte]) + m[1:]


def _tx_diff(a: Tx, b: Tx):
    diffs = []
    if a.version != b.version:
        diffs.append(f"version {a.version} -> {b.version}")
    if a.locktime != b.locktime:
        diffs.append(f"locktime {a.locktime} -> {b.locktime}")
    for j, (x, y) in enumerate(zip(a.vin, b.vin)):
        if x.outpoint() != y.outpoint():
            diffs.append(f"vin[{j}].outpoint")
        if x.sequence != y.sequence:
            diffs.append(f"vin[{j}].sequence {x.sequence:#x} -> {y.sequence:#x}")
        if x.script_sig != y.script_sig:
            diffs.append(f"vin[{j}].scriptSig")
    for j, (x, y) in enumerate(zip(a.vout, b.vout)):
        if x.value != y.value:
            diffs.append(f"vout[{j}].value {x.value} -> {y.value}")
        if x.script_pubkey != y.script_pubkey:
            diffs.append(f"vout[{j}].scriptPubKey")
    if len(a.vin) != len(b.vin) or len(a.vout) != len(b.vout):
        diffs.append("input/output count")
    return diffs


# ---------------------------------------------------------------- D: malleability
OMEGA, K_ROWS, N_COEF = 55, 6, 256
CTILDE, ZBYTES = 48, 5 * 640           # ML-DSA-65: c~ 48 bytes, z = L(5) x 640 bytes
H_OFF = CTILDE + ZBYTES                # hint section: omega index bytes, then K counts


def _hint_parts(sig):
    h = sig[H_OFF:]
    assert len(h) == OMEGA + K_ROWS
    return h[:OMEGA], h[OMEGA:]


def section_d(d):
    S = d["spends"]
    tx, sp, _ = spend(S[0])
    sig, blob = tx.vin[0].witness
    pk = blob[1:]
    _, msg = bip341.pq_sighash(tx, sp, 0, 0x00)
    res = {"third_party_reencodings": {}, "signature_encoding": {}}
    T = res["third_party_reencodings"]

    def chk(t):
        r = validate_input(t, sp, 0, B)
        return {"valid": r.ok, "rule": r.rule, "wtxid_changed": t.wtxid() != tx.wtxid(), "txid_changed": t.txid() != tx.txid()}

    T["append explicit 0x01 (DEFAULT -> ALL form)"] = chk(_with_witness(tx, 0, [sig + b"\x01", blob]))
    T["append explicit 0x00 (vector 13 form)"] = chk(_with_witness(tx, 0, [sig + b"\x00", blob]))
    T["add an annex 0x50"] = chk(_with_witness(tx, 0, [sig, blob, b"\x50"]))
    t = copy.deepcopy(tx); t.vin[0].script_sig = b"\x00"
    T["non-empty scriptSig (one byte)"] = chk(t)
    T["prepend an empty element"] = chk(_with_witness(tx, 0, [b"", sig, blob]))
    # non-canonical compact size for a witness element length is a deserialization error
    raw = tx.serialize(True)
    canon = ser_bytes(sig)[:3]                       # fd ed 0c
    noncanon = b"\xfe" + len(sig).to_bytes(4, "little")
    pos = raw.find(canon + sig[:8])
    alt = raw[:pos] + noncanon + raw[pos + 3:]
    try:
        deserialize_tx(alt)
        T["non-canonical compact size on the signature length"] = {"decodes": True}
    except Exception as e:
        T["non-canonical compact size on the signature length"] = {"decodes": False, "error": str(e)}

    # ML-DSA signature encodings: FIPS 204 sigDecode/HintBitUnpack (Alg. 27/21) must reject
    # non-canonical hint encodings. A verifier that accepts them makes signatures malleable.
    E = res["signature_encoding"]
    idxs, counts = _hint_parts(sig)
    used = counts[-1]
    E["hint ones used / omega"] = f"{used}/{OMEGA}"
    E["control: original"] = verify_all(pk, msg, sig, CTX_TX)

    def mut(name, new_h):
        s = sig[:H_OFF] + bytes(new_h)
        assert len(s) == len(sig)
        E[name] = verify_all(pk, msg, s, CTX_TX)

    if used < OMEGA:
        h = bytearray(idxs + counts); h[OMEGA - 1] = 1
        mut("non-zero byte in an unused index slot (last slot)", h)
        h = bytearray(idxs + counts); h[used] = 0xFF
        mut("non-zero byte in the first unused index slot", h)
    # find a row with >= 2 hints and swap two indices (non-increasing order)
    start = 0
    for r in range(K_ROWS):
        end = counts[r]
        if end - start >= 2:
            h = bytearray(idxs + counts)
            h[start], h[start + 1] = h[start + 1], h[start]
            mut(f"two indices swapped in row {r} (order violated)", h)
            h = bytearray(idxs + counts)
            h[start + 1] = h[start]
            mut(f"duplicate index in row {r}", h)
            break
        start = end
    h = bytearray(idxs + counts); h[OMEGA + K_ROWS - 1] = OMEGA + 1
    mut("final count > omega", h)
    for r in range(K_ROWS - 1):
        if counts[r] > 0:
            h = bytearray(idxs + counts); h[OMEGA + r] = counts[r + 1] + 1 if counts[r + 1] < OMEGA else OMEGA
            mut(f"count of row {r} above the next row's (non-monotone)", h)
            break
    return res


def bitflip_sweep(d, backend_names=("pq-crystals", "openssl", "dilithium-py")):
    """Every single-bit flip of vector 0's signature (3,309 x 8 = 26,472 cases) in the
    three backends. Any acceptance would be a strong-unforgeability failure."""
    S = d["spends"]
    tx, sp, _ = spend(S[0])
    sig, blob = tx.vin[0].witness
    pk = blob[1:]
    _, msg = bip341.pq_sighash(tx, sp, 0, 0x00)
    out = {}
    for b in B:
        if b.name not in backend_names:
            continue
        accepted = []
        for i in range(len(sig) * 8):
            s = bytearray(sig); s[i // 8] ^= 1 << (i % 8)
            if b.verify(pk, msg, bytes(s), CTX_TX):
                accepted.append(i)
        out[b.name] = {"cases": len(sig) * 8, "accepted": accepted}
    return out


# ---------------------------------------------------------------- E: arithmetic
def section_e(d):
    tx0, _, _ = spend(d["spends"][0])
    w0 = tx0.weight()
    cs = lambda n: len(ser_bytes(b"\x00" * n)) - n
    wit65 = 1 + cs(3309) + 3309 + cs(1953) + 1953
    wit44 = 1 + cs(2420) + 2420 + cs(1313) + 1313
    in65, in44 = 164 + wit65, 164 + wit44
    tx_overhead = (4 + 1 + 1 + 4) * 4 + 2          # version, counts, locktime; marker+flag
    p2wpkh_wit = 1 + 1 + 72 + 1 + 33
    rows = [
        ("input witness, ML-DSA-65", "5,269 bytes", wit65, wit65 == 5269),
        ("input total, ML-DSA-65", "5,433 WU", in65, in65 == 5433),
        ("input total, ML-DSA-44", "3,904 WU", in44, in44 == 3904),
        ("output (amount + script)", "43 bytes / 172 WU", 8 + 1 + 34, 8 + 1 + 34 == 43),
        ("vector 0 weight = overhead + input + output", "(derived)", w0, w0 == tx_overhead + in65 + 172),
        ("1-in 1-out P2WPKH -> v3 (72-byte sig)", "486 WU", tx_overhead + 164 + p2wpkh_wit + 172,
         tx_overhead + 164 + p2wpkh_wit + 172 == 486),
        ("per block at 486 WU", "about 8,200", 4_000_000 // 486, 8_100 <= 4_000_000 // 486 <= 8_300),
        ("blocks per 10M UTXOs", "about 1,200", round(10_000_000 / (4_000_000 / 486)), 1_150 <= 10_000_000 / (4_000_000 / 486) <= 1_250),
        ("days at 144 blocks/day", "about 8.4", round(10_000_000 / (4_000_000 / 486) / 144, 2), abs(10_000_000 / (4_000_000 / 486) / 144 - 8.4) < 0.1),
        ("ML-DSA-65 inputs per 400,000 WU tx", "at most 73", 400_000 // in65, 400_000 // in65 == 73),
        ("ML-DSA-65 inputs per block", "about 736", 4_000_000 // in65, 4_000_000 // in65 == 736),
        ("ML-DSA-44 inputs per block", "about 1,024", 4_000_000 // in44, 4_000_000 // in44 == 1024),
        ("44 vs 65 input size", "28% smaller", f"{(1 - in44 / in65) * 100:.1f}%", round((1 - in44 / in65) * 100) == 28),
        ("1-in 2-out tx", "about 1,455 vB", round((tx_overhead + in65 + 2 * 172) / 4, 2), abs((tx_overhead + in65 + 2 * 172) / 4 - 1455) < 1),
        ("Taproot key-path input", "230 WU", 164 + 1 + 1 + 64, 164 + 66 == 230),
        ("key in the output instead of a hash", "about 45x larger", round((8 + 3 + 2 + 1953) / 43, 1), 44.5 <= (8 + 3 + 2 + 1953) / 43 <= 46.5),
    ]
    return [{"statement": a, "bip_says": b, "computed": c, "consistent": ok} for a, b, c, ok in rows]


def environment():
    def git(args, cwd):
        return subprocess.run(["git"] + args, cwd=cwd, capture_output=True, text=True).stdout.strip()
    return {
        "vectors": "Zaenus/btc-safe docs/bip/0001-test-vectors.json @ a6890b5429c5564067cf8fc9deb14b047463e61c",
        "vectors_sha256": EXPECTED_SHA,
        "bip_text_sha256": hashlib.sha256((ROOT / "upstream/0001-pq-address-format.md").read_bytes()).hexdigest(),
        "pq_crystals_commit": git(["rev-parse", "HEAD"], ROOT / "third_party/dilithium"),
        "pq_crystals_build": "ref/, DILITHIUM_MODE=3, gcc " + subprocess.run(["gcc", "-dumpfullversion"], capture_output=True, text=True).stdout.strip() + " -O2",
        "openssl": next(b.version for b in B if b.name == "openssl"),
        "dilithium_py": next(b.version for b in B if b.name == "dilithium-py"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "bitcoin_bips_commit": (ROOT / "reference/bitcoin-bips-commit.txt").read_text().strip(),
    }


if __name__ == "__main__":
    d = load()
    results = {"environment": environment(), "A": section_a(d), "B": section_b(d),
               "C": section_c(d), "D": section_d(d), "E": section_e(d)}
    if "--sweep" in sys.argv:
        results["D"]["bitflip_sweep"] = bitflip_sweep(d)
    (ROOT / "results").mkdir(exist_ok=True)
    (ROOT / "results/results.json").write_text(json.dumps(results, indent=1, default=str))
    b = results["B"]
    print("B:", sum(r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"] for r in b), "/", len(b), "spends match on all four fields")
    print("A:", all(all(v for k, v in r.items() if k != "key") for r in results["A"]["keys"]), "keys;",
          results["A"]["bip_text_example_matches_key1"], "text example;",
          all(all(v for k, v in r.items() if k != "path") for r in results["A"]["derivation_seed_to_key"]), "derivation seed->key")
    print("E:", sum(r["consistent"] for r in results["E"]), "/", len(results["E"]), "arithmetic statements consistent")
    print(json.dumps(results["C"], indent=1, default=str)[:20000])
    print(json.dumps(results["D"], indent=1, default=str))
    for r in results["E"]:
        print(r)
