"""Writes RESULTS.md from results/results.json. No figure in the report is typed by hand."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
R = json.loads((ROOT / "results/results.json").read_text())


def yn(b):
    return "yes" if b else "**NO**"


def libs(d):
    if not d:
        return ""
    return ", ".join(f"{k} {'accept' if v else 'reject'}" for k, v in d.items())


out = []
w = out.append
env = R["environment"]
B = R["B"]
inv = [r for r in B if not r["file"]["valid"]]
hooks = [r for r in B if r["file"]["upgradable"]]
valid = [r for r in B if r["file"]["valid"] and not r["file"]["upgradable"]]
all4 = lambda r: r["match_valid"] and r["match_standard"] and r["match_upgradable"] and r["match_reason"]

w("# Results\n")
w(f"Vectors: `{env['vectors']}` (SHA-256 `{env['vectors_sha256']}`).  ")
w(f"BIP text SHA-256 `{env['bip_text_sha256']}`.\n")
w("## Summary\n")
w(f"* Invalid spends: **{sum(all4(r) for r in inv)} of {len(inv)}** fail, each at the rule the file's `error` names.")
w(f"* Upgrade-hook spends: **{sum(all4(r) for r in hooks)} of {len(hooks)}** accepted, non-standard, through the hook the file names.")
w(f"* Valid spends (run as positive controls): **{sum(all4(r) for r in valid)} of {len(valid)}** accepted with the file's standardness.")
keys_ok = all(all(v for k, v in r.items() if k != "key") for r in R["A"]["keys"])
w(f"* Keys and addresses: {'all checks agree' if keys_ok else 'DIFFERENCES, see section A'} "
  f"({len(R['A']['keys'])} keys x 3 networks, seed to key in 3 libraries).")
E = R["E"]
w(f"* Size and capacity statements in the BIP: {sum(r['consistent'] for r in E)} of {len(E)} reproduce.")
sweep = R["D"].get("bitflip_sweep")
if sweep:
    w("* Single-bit flips of one signature: " + "; ".join(
        f"{k} {len(v['accepted'])} of {v['cases']:,} accepted" for k, v in sweep.items()) + ".")
w("")

w("## A. Keys and addresses\n")
cols = [k for k in R["A"]["keys"][0] if k != "key"]
w("| check | " + " | ".join(f"key {r['key']}" for r in R["A"]["keys"]) + " |")
w("|---|" + "---|" * len(R["A"]["keys"]))
for c in cols:
    w(f"| {c} | " + " | ".join(yn(r[c]) for r in R["A"]["keys"]) + " |")
w(f"\nThe BIP text's example (key 1 commitment, mainnet and testnet addresses) matches the file: "
  f"{yn(R['A']['bip_text_example_matches_key1'])}.\n")
w("Derivation vectors, key-generation seed to key (the mnemonic step is not checked):\n")
dcols = [k for k in R["A"]["derivation_seed_to_key"][0] if k != "path"]
w("| path | " + " | ".join(dcols) + " |")
w("|---|" + "---|" * len(dcols))
for r in R["A"]["derivation_seed_to_key"]:
    w(f"| `{r['path']}` | " + " | ".join(yn(r[c]) for c in dcols) + " |")
w("")

w("## B. Spends\n")
w("`rule` is the BIP rule our implementation stops at (rule ids in `vc/validator.py`). "
  "Signature results are listed only where rule 7.4 is reached.\n")
w("| # | description | file: error | ours: rule | valid | std | hook | ML-DSA |")
w("|---|---|---|---|---|---|---|---|")
for r in B:
    w(f"| {r['i']} | {r['description']} | {r['file']['error'] or '(valid)'} | {r['ours']['rule']} | "
      f"{yn(r['match_valid'])} | {yn(r['match_standard'])} | {yn(r['match_upgradable'])} | {libs(r['ml_dsa'])} |")
w("")

w("## C. Isolation of each invalid spend\n")
w("Each invalid vector was compared with the valid vectors to find the one thing changed, and where possible "
  "the change was undone and the spend checked again.\n")
for i, c in R["C"].items():
    extra = {k: v for k, v in c.items() if k not in ("description", "claim")}
    w(f"* **{i}** ({c['description']}): {c['claim']}.  ")
    w("  `" + json.dumps(extra, default=str)[:600] + "`")
w("")

w("## D. Malleability\n")
w("Third-party changes to the valid spend of vector 0:\n")
w("| change | valid | rule | txid changes | wtxid changes |")
w("|---|---|---|---|---|")
for k, v in R["D"]["third_party_reencodings"].items():
    if "valid" in v:
        w(f"| {k} | {v['valid']} | {v['rule']} | {v['txid_changed']} | {v['wtxid_changed']} |")
    else:
        w(f"| {k} | does not decode ({v.get('error')}) | | | |")
w("\nNon-canonical ML-DSA signature encodings (hint section, FIPS 204 Algorithm 21):\n")
w("| encoding | result |")
w("|---|---|")
for k, v in R["D"]["signature_encoding"].items():
    w(f"| {k} | {v if isinstance(v, str) else libs(v)} |")
if sweep:
    w("\nEvery single-bit flip of vector 0's signature:\n")
    w("| library | cases | accepted |")
    w("|---|---|---|")
    for k, v in sweep.items():
        w(f"| {k} | {v['cases']:,} | {len(v['accepted'])} |")
w("")

w("## E. Arithmetic in the BIP\n")
w("| statement | BIP | computed | consistent |")
w("|---|---|---|---|")
for r in E:
    w(f"| {r['statement']} | {r['bip_says']} | {r['computed']} | {yn(r['consistent'])} |")
w("")

w("## Environment\n")
for k, v in env.items():
    w(f"* {k}: `{v}`")
w("")
(ROOT / "RESULTS.md").write_text("\n".join(out), encoding="utf-8")
print("wrote RESULTS.md")
