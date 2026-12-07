"""BIP-341 signature message, written from the BIP-341 text ("Common signature message").

SigMsg(hash_type, ext_flag) exactly as BIP-341 defines it. The witness v3 BIP under test
hashes TaggedHash("PQSighash", 0x00 || SigMsg(hash_type, 0)).
"""
from __future__ import annotations

import struct

from .encoding import Tx, TxOut, sha256, ser_bytes, tagged_hash

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

VALID_TAPROOT_HASH_TYPES = {0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83}


class SigMsgError(ValueError):
    pass


def sig_msg(tx: Tx, spent: list[TxOut], idx: int, hash_type: int, ext_flag: int = 0,
            annex: bytes | None = None, lenient_single: bool = False) -> bytes:
    """Returns SigMsg(hash_type, ext_flag) WITHOUT the leading epoch byte.

    lenient_single=True is NOT BIP-341: it skips the SIGHASH_SINGLE "no matching output"
    failure and omits sha_single_output. Used only to examine one invalid vector."""
    if hash_type not in VALID_TAPROOT_HASH_TYPES:
        raise SigMsgError(f"hash_type 0x{hash_type:02x} not defined by BIP-341")
    if len(spent) != len(tx.vin):
        raise SigMsgError("spent outputs do not match inputs")
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else (hash_type & 3)
    acp = bool(hash_type & SIGHASH_ANYONECANPAY)

    m = bytes([hash_type])
    m += struct.pack("<i", tx.version)
    m += struct.pack("<I", tx.locktime)
    if not acp:
        m += sha256(b"".join(i.outpoint() for i in tx.vin))
        m += sha256(b"".join(struct.pack("<q", o.value) for o in spent))
        m += sha256(b"".join(ser_bytes(o.script_pubkey) for o in spent))
        m += sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.vin))
    if out_type not in (SIGHASH_NONE, SIGHASH_SINGLE):
        m += sha256(b"".join(o.serialize() for o in tx.vout))
    annex_present = annex is not None
    m += bytes([ext_flag * 2 + (1 if annex_present else 0)])
    if acp:
        i = tx.vin[idx]
        m += i.outpoint()
        m += struct.pack("<q", spent[idx].value)
        m += ser_bytes(spent[idx].script_pubkey)
        m += struct.pack("<I", i.sequence)
    else:
        m += struct.pack("<I", idx)
    if annex_present:
        m += sha256(ser_bytes(annex))
    if out_type == SIGHASH_SINGLE:
        if idx >= len(tx.vout):
            if not lenient_single:
                raise SigMsgError("SIGHASH_SINGLE without a corresponding output")
        else:
            m += sha256(tx.vout[idx].serialize())
    return m


def pq_sighash(tx: Tx, spent: list[TxOut], idx: int, hash_type: int,
               annex: bytes | None = None, lenient_single: bool = False) -> tuple[bytes, bytes]:
    """Returns (preimage, digest), preimage = 0x00 || SigMsg(hash_type, 0)."""
    pre = b"\x00" + sig_msg(tx, spent, idx, hash_type, 0, annex, lenient_single)
    return pre, tagged_hash("PQSighash", pre)


def tap_sighash(tx: Tx, spent: list[TxOut], idx: int, hash_type: int,
                annex: bytes | None = None) -> tuple[bytes, bytes]:
    """BIP-341 key-path sighash, used only for the self-test against the BIP-341 vectors."""
    m = sig_msg(tx, spent, idx, hash_type, 0, annex)
    return m, tagged_hash("TapSighash", b"\x00" + m)
