"""Self-tests of the clean-room components against EXTERNAL references, before any
witness v3 vector is judged:

  1. BIP-341 SigMsg and key-path sighash: bitcoin/bips bip-0341/wallet-test-vectors.json
  2. BIP-350 bech32m strings and segwit addresses: bitcoin/bips bip-0350.mediawiki lists
  3. The witness v3 BIP's own 24 sighash vectors (Blackcoin-Dev reproduced these first;
     repeated here because the validator depends on this code)

Exit code 0 only if every check passes.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vc.bip341 import pq_sighash, tap_sighash  # noqa: E402
from vc.bech32m import bech32_decode, decode_segwit, encode_segwit  # noqa: E402
from vc.encoding import TxOut, deserialize_tx  # noqa: E402

ROOT = Path(__file__).resolve().parent
fails = []


def check(cond, label):
    if not cond:
        fails.append(label)
    return cond


def bip341():
    d = json.loads((ROOT / "reference/bip341_wallet_test_vectors.json").read_text())
    n = 0
    for case in d["keyPathSpending"]:
        tx = deserialize_tx(bytes.fromhex(case["given"]["rawUnsignedTx"]))
        spent = [TxOut(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in case["given"]["utxosSpent"]]
        for inp in case["inputSpending"]:
            g, im = inp["given"], inp["intermediary"]
            m, h = tap_sighash(tx, spent, g["txinIndex"], g["hashType"])
            # NB: the official vectors' "sigMsg" field is the EPOCH-PREFIXED preimage,
            # 0x00 || SigMsg, i.e. the exact input to TaggedHash("TapSighash", .).
            # (Same convention as the witness v3 file's sig_msg field.)
            check("00" + m.hex() == im["sigMsg"], f"bip341 sigMsg input {g['txinIndex']}")
            check(h.hex() == im["sigHash"], f"bip341 sigHash input {g['txinIndex']}")
            n += 1
    return n


def bip350():
    text = (ROOT / "reference/bip-0350.mediawiki").read_text(encoding="utf-8")
    sec = text.split("===Test vectors for Bech32m===")[1]
    valid_str_sec, rest = sec.split("The following string are not valid Bech32m")
    valid_strs = re.findall(r"^\* <tt>(.*?)</tt>\s*$", valid_str_sec, re.M)
    n = 0
    for s in valid_strs:
        try:
            _, _, enc = bech32_decode(s)
            check(enc == "bech32m", f"bech32m valid string {s}")
        except ValueError as e:
            check(False, f"bech32m valid string {s}: {e}")
        n += 1
    invalid_sec, addr_sec = rest.split("===Test vectors for v0-v16 native segregated witness addresses===")
    for line in invalid_sec.splitlines():
        m = re.match(r"^\* (0x[0-9A-F]{2} \+ )?<tt>(.*?)</tt>:", line)
        if not m:
            continue
        s = (chr(int(m.group(1)[:4], 16)) if m.group(1) else "") + m.group(2)
        try:
            _, _, enc = bech32_decode(s)
            check(enc != "bech32m", f"bech32m invalid string accepted {s!r}")
        except ValueError:
            pass
        n += 1
    valid_addr_sec, invalid_addr_sec = addr_sec.split("The following list gives invalid segwit addresses")
    for addr, spk in re.findall(r"^\* <tt>(.*?)</tt>: <tt>([0-9a-f]+)</tt>", valid_addr_sec, re.M):
        hrp = addr.lower().split("1")[0]
        ver, prog = decode_segwit(hrp, addr)
        got = bytes([0 if ver == 0 else 0x50 + ver, len(prog)]) + prog
        check(got.hex() == spk, f"segwit address {addr}")
        check(encode_segwit(hrp, ver, prog) == addr.lower(), f"segwit re-encode {addr}")
        n += 1
    for addr in re.findall(r"^\* <tt>(.*?)</tt>:", invalid_addr_sec.split("==Appendix")[0], re.M):
        ok = False
        for hrp in ("bc", "tb"):
            try:
                decode_segwit(hrp, addr)
                ok = True
            except ValueError:
                pass
        check(not ok, f"invalid segwit address accepted {addr}")
        n += 1
    return n


def bip_v3_sighash():
    d = json.loads((ROOT / "upstream/0001-test-vectors.json").read_text())
    n = 0
    for i, v in enumerate(d["sighash"]):
        tx = deserialize_tx(bytes.fromhex(v["tx"]))
        spent = [TxOut(o["value"], bytes.fromhex(o["scriptPubKey"])) for o in v["spent_outputs"]]
        annex = bytes.fromhex(v["annex"]) if v["annex"] else None
        pre, h = pq_sighash(tx, spent, v["input_index"], v["hash_type"], annex)
        check(pre.hex() == v["sig_msg"], f"v3 sighash {i} preimage")
        check(h.hex() == v["sighash"], f"v3 sighash {i} digest")
        n += 1
    return n


if __name__ == "__main__":
    counts = {"BIP-341 key-path inputs": bip341(), "BIP-350 strings/addresses": bip350(),
              "witness v3 sighash vectors": bip_v3_sighash()}
    for k, v in counts.items():
        print(f"{k}: {v} checked")
    if fails:
        print("FAILURES:")
        for f in fails:
            print("  ", f)
        sys.exit(1)
    print("selftest: all passed")
