"""Bech32 / Bech32m and segwit addresses, written from BIP-173 and BIP-350."""
from __future__ import annotations

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_encode(hrp: str, data: list[int], const: int) -> str:
    values = _hrp_expand(hrp) + data
    pm = _polymod(values + [0] * 6) ^ const
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + checksum)


def bech32_decode(s: str):
    """Returns (hrp, data, encoding) with encoding in {'bech32','bech32m'}, or raises."""
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise ValueError("character out of range")
    if s.lower() != s and s.upper() != s:
        raise ValueError("mixed case")
    s = s.lower()
    if len(s) > 90:
        raise ValueError("overall max length exceeded")
    pos = s.rfind("1")
    if pos < 1:
        raise ValueError("empty HRP or no separator")
    if pos + 7 > len(s):
        raise ValueError("too short checksum")
    hrp = s[:pos]
    if any(c not in CHARSET for c in s[pos + 1:]):
        raise ValueError("invalid data character")
    data = [CHARSET.find(c) for c in s[pos + 1:]]
    pm = _polymod(_hrp_expand(hrp) + data)
    if pm == BECH32_CONST:
        enc = "bech32"
    elif pm == BECH32M_CONST:
        enc = "bech32m"
    else:
        raise ValueError("invalid checksum")
    return hrp, data[:-6], enc


def convertbits(data, frombits, tobits, pad=True):
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or (v >> frombits):
            raise ValueError("invalid value")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits:
        raise ValueError("zero padding of more than 4 bits")
    elif (acc << (tobits - bits)) & maxv:
        raise ValueError("non-zero padding")
    return ret


def encode_segwit(hrp: str, version: int, program: bytes) -> str:
    const = BECH32_CONST if version == 0 else BECH32M_CONST
    s = bech32_encode(hrp, [version] + convertbits(program, 8, 5), const)
    decode_segwit(hrp, s)  # round-trip guard
    return s


def decode_segwit(hrp: str, addr: str):
    got_hrp, data, enc = bech32_decode(addr)
    if got_hrp != hrp:
        raise ValueError("invalid human-readable part")
    if len(data) < 1:
        raise ValueError("empty data section")
    version = data[0]
    if version > 16:
        raise ValueError("invalid witness version")
    prog = bytes(convertbits(data[1:], 5, 8, False))
    if len(prog) < 2 or len(prog) > 40:
        raise ValueError("invalid program length")
    if version == 0 and len(prog) not in (20, 32):
        raise ValueError("invalid program length for witness version 0")
    if (version == 0 and enc != "bech32") or (version != 0 and enc != "bech32m"):
        raise ValueError("wrong checksum variant for this witness version")
    return version, prog
