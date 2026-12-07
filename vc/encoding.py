"""Bitcoin transaction (de)serialization, written from BIP-141 / BIP-144.

Strict: compact sizes must be canonical (as Bitcoin Core's ReadCompactSize enforces),
no trailing bytes, and a witness-flagged transaction must carry at least one non-empty
witness (Core rejects a "superfluous witness record").
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field


class DecodeError(ValueError):
    pass


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def tagged_hash(tag: str, msg: bytes) -> bytes:
    """BIP-340: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


def ser_compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_bytes(b: bytes) -> bytes:
    return ser_compact_size(len(b)) + b


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise DecodeError("unexpected end of data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def compact_size(self) -> int:
        first = self.u8()
        if first < 0xFD:
            return first
        if first == 0xFD:
            n = struct.unpack("<H", self.read(2))[0]
            if n < 0xFD:
                raise DecodeError("non-canonical compact size")
            return n
        if first == 0xFE:
            n = struct.unpack("<I", self.read(4))[0]
            if n <= 0xFFFF:
                raise DecodeError("non-canonical compact size")
            return n
        n = struct.unpack("<Q", self.read(8))[0]
        if n <= 0xFFFFFFFF:
            raise DecodeError("non-canonical compact size")
        return n

    def var_bytes(self) -> bytes:
        return self.read(self.compact_size())

    def done(self) -> bool:
        return self.pos == len(self.data)


@dataclass
class TxIn:
    prev_txid: bytes          # 32 bytes, internal byte order
    prev_vout: int
    script_sig: bytes
    sequence: int
    witness: list[bytes] = field(default_factory=list)

    def outpoint(self) -> bytes:
        return self.prev_txid + struct.pack("<I", self.prev_vout)


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + ser_bytes(self.script_pubkey)


@dataclass
class Tx:
    version: int
    vin: list[TxIn]
    vout: list[TxOut]
    locktime: int

    def has_witness(self) -> bool:
        return any(len(i.witness) > 0 for i in self.vin)

    def serialize(self, with_witness: bool = True) -> bytes:
        w = with_witness and self.has_witness()
        out = struct.pack("<i", self.version)
        if w:
            out += b"\x00\x01"
        out += ser_compact_size(len(self.vin))
        for i in self.vin:
            out += i.outpoint() + ser_bytes(i.script_sig) + struct.pack("<I", i.sequence)
        out += ser_compact_size(len(self.vout))
        for o in self.vout:
            out += o.serialize()
        if w:
            for i in self.vin:
                out += ser_compact_size(len(i.witness))
                for item in i.witness:
                    out += ser_bytes(item)
        out += struct.pack("<I", self.locktime)
        return out

    def txid(self) -> str:
        return sha256d(self.serialize(False))[::-1].hex()

    def wtxid(self) -> str:
        return sha256d(self.serialize(True))[::-1].hex()

    def weight(self) -> int:
        base = len(self.serialize(False))
        total = len(self.serialize(True))
        return base * 3 + total


def deserialize_tx(raw: bytes) -> Tx:
    r = Reader(raw)
    version = r.i32()
    segwit = False
    # BIP-144: marker 0x00 followed by flag 0x01.
    if r.data[r.pos:r.pos + 1] == b"\x00":
        r.u8()
        flag = r.u8()
        if flag != 0x01:
            raise DecodeError("unknown segwit flag")
        segwit = True
    n_in = r.compact_size()
    if n_in == 0:
        raise DecodeError("no inputs")
    vin = []
    for _ in range(n_in):
        txid = r.read(32)
        vout = r.u32()
        script_sig = r.var_bytes()
        seq = r.u32()
        vin.append(TxIn(txid, vout, script_sig, seq))
    n_out = r.compact_size()
    vout_l = []
    for _ in range(n_out):
        value = struct.unpack("<q", r.read(8))[0]
        spk = r.var_bytes()
        vout_l.append(TxOut(value, spk))
    if segwit:
        for i in vin:
            n_items = r.compact_size()
            i.witness = [r.var_bytes() for _ in range(n_items)]
        if not any(i.witness for i in vin):
            raise DecodeError("superfluous witness record")
    locktime = r.u32()
    if not r.done():
        raise DecodeError("trailing bytes")
    return Tx(version, vin, vout_l, locktime)


def witness_program(spk: bytes):
    """BIP-141: a scriptPubKey of 4..42 bytes, a version opcode (OP_0, OP_1..OP_16),
    then one direct push of 2..40 bytes that covers the rest. Returns (version, program)
    or None."""
    if len(spk) < 4 or len(spk) > 42:
        return None
    op = spk[0]
    if op == 0x00:
        ver = 0
    elif 0x51 <= op <= 0x60:
        ver = op - 0x50
    else:
        return None
    if spk[1] + 2 != len(spk):
        return None
    return ver, spk[2:]
