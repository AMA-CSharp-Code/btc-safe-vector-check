"""Witness v3 spending rules, implemented from the BIP text alone
(docs/bip/0001-pq-address-format.md at a6890b5, section "Spending rules", rules 1-7).

The reference implementation (src/safe_btc/*) was not read.

2026-12-07: re-read against the clarified text at 7ae644d (rule order stated; rule 2 "whatever the witness"; rule 3
"non-empty and starts with 0x50"; rule 7.1 "the stack remaining after rule 3"; rule 7.4 sigDecode). The code below
already did each of these, so nothing but this note changed. Rule 7.1 names two conditions without an order; this
code checks the stack shape (7.1a) before the public key length (7.1b).

validate_input() returns a Result with:
  ok        True (valid) / False (invalid)
  rule      the BIP rule that decided the outcome, e.g. "5b" or "7.4"
  reason    our own wording of that rule
  trace     every rule reached, in order, with pass/fail/accept
  sig       per-backend ML-DSA results when rule 7.4 was reached
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .bip341 import SIGHASH_SINGLE, SigMsgError, pq_sighash
from .encoding import Tx, TxOut, tagged_hash, witness_program

CTX_TX = b"bitcoin:pq:tx"
KEY_TYPE_MLDSA65 = 0x01
ANNEX_TAG = 0x50
PK_LEN = 1952
SIG_LEN = 3309
EXPLICIT_HASH_TYPES = {0x01, 0x02, 0x03, 0x81, 0x82, 0x83}
DEFINED_KEY_TYPES = {KEY_TYPE_MLDSA65}

# Our rule ids. Sub-letters split a numbered BIP rule that can fail in two ways.
RULES = {
    "1": "rule 1: scriptSig must be empty",
    "2": "rule 2: witness program not 32 bytes -> succeeds (upgrade hook)",
    "4": "rule 4: no witness element remains",
    "5a": "rule 5: key_blob is empty",
    "5b": "rule 5: TaggedHash(PQKeyCommit, key_blob) != witness program",
    "6a": "rule 6: key type 0x50 is never valid",
    "6b": "rule 6: undefined key type -> succeeds (upgrade hook)",
    "7.1a": "rule 7.1: stack is not exactly [signature, key_blob]",
    "7.1b": "rule 7.1: public key is not 1,952 bytes",
    "7.2a": "rule 7.2: signature is neither 3,309 nor 3,310 bytes",
    "7.2b": "rule 7.2: explicit hash_type byte not in {01,02,03,81,82,83}",
    "7.3": "rule 7.3: SIGHASH_SINGLE without an output at the input's index",
    "7.4": "rule 7.4: ML-DSA.Verify(pk, msg, sig, ctx=bitcoin:pq:tx) fails",
    "ok": "rule 7.4: signature valid",
}


@dataclass
class Result:
    ok: bool
    rule: str
    reason: str
    trace: list = field(default_factory=list)
    sig: dict = field(default_factory=dict)
    hash_type: int | None = None
    annex: bytes | None = None
    msg: bytes | None = None
    upgrade_hook: bool = False


class BackendDisagreement(RuntimeError):
    pass


def validate_input(tx: Tx, spent: list[TxOut], idx: int, backends, ctx: bytes = CTX_TX) -> Result:
    trace = []

    def done(ok, rule, **kw):
        trace.append((rule, "accept" if ok else "fail"))
        return Result(ok, rule, RULES[rule], trace, **kw)

    txin = tx.vin[idx]
    wp = witness_program(spent[idx].script_pubkey)
    if wp is None or wp[0] != 3:
        raise ValueError("input does not spend a native witness v3 output")
    program = wp[1]

    # Rule 1
    if len(txin.script_sig) != 0:
        return done(False, "1")
    trace.append(("1", "pass"))

    # Rule 2
    if len(program) != 32:
        return done(True, "2", upgrade_hook=True)
    trace.append(("2", "pass"))

    # Rule 3: annex
    stack = list(txin.witness)
    annex = None
    if len(stack) >= 2 and len(stack[-1]) > 0 and stack[-1][0] == ANNEX_TAG:
        annex = stack.pop()
        trace.append(("3", "annex removed"))
    else:
        trace.append(("3", "no annex"))

    # Rule 4
    if len(stack) < 1:
        return done(False, "4")
    key_blob = stack[-1]
    trace.append(("4", "pass"))

    # Rule 5
    if len(key_blob) == 0:
        return done(False, "5a")
    if tagged_hash("PQKeyCommit", key_blob) != program:
        return done(False, "5b")
    trace.append(("5", "pass"))

    # Rule 6
    key_type = key_blob[0]
    if key_type == ANNEX_TAG:
        return done(False, "6a")
    if key_type not in DEFINED_KEY_TYPES:
        return done(True, "6b", upgrade_hook=True, annex=annex)
    trace.append(("6", "pass (key type 0x01)"))

    # Rule 7.1
    if len(stack) != 2:
        return done(False, "7.1a")
    sig, pk = stack[0], key_blob[1:]
    if len(pk) != PK_LEN:
        return done(False, "7.1b")
    trace.append(("7.1", "pass"))

    # Rule 7.2
    if len(sig) == SIG_LEN:
        hash_type = 0x00
    elif len(sig) == SIG_LEN + 1:
        hash_type = sig[-1]
        sig = sig[:-1]
        if hash_type not in EXPLICIT_HASH_TYPES:
            return done(False, "7.2b", hash_type=hash_type)
    else:
        return done(False, "7.2a")
    trace.append(("7.2", f"pass (hash_type 0x{hash_type:02x})"))

    # Rule 7.3
    if (hash_type & 3) == SIGHASH_SINGLE and idx >= len(tx.vout):
        return done(False, "7.3", hash_type=hash_type, annex=annex)
    try:
        _, msg = pq_sighash(tx, spent, idx, hash_type, annex)
    except SigMsgError as e:  # unreachable if the checks above are complete
        raise AssertionError(f"SigMsg failed after rule 7.3: {e}")
    trace.append(("7.3", "pass"))

    # Rule 7.4
    results = {b.name: b.verify(pk, msg, sig, ctx) for b in backends}
    independent = {b.name: results[b.name] for b in backends if b.independent}
    if len(set(independent.values())) != 1:
        raise BackendDisagreement(f"ML-DSA backends disagree: {results}")
    ok = next(iter(independent.values()))
    return done(ok, "ok" if ok else "7.4", sig=results, hash_type=hash_type, annex=annex, msg=msg)


def is_standard_v3_input(tx: Tx, spent: list[TxOut], idx: int, res: Result) -> bool:
    """The BIP's "Relay policy" section only (plus: invalid is never standard).
    It lists annex, undefined key type, and non-32-byte program as non-standard, and
    gives the 400,000 WU standard weight limit."""
    if not res.ok:
        return False
    if res.upgrade_hook:
        return False
    if res.annex is not None:
        return False
    return tx.weight() <= 400_000
