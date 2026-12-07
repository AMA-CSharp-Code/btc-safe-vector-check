"""ML-DSA-65 implementations used by the checker.

Every backend implements FIPS 204 Algorithm 3 (pure ML-DSA.Verify) with a context string,
and key generation from the 32-byte seed xi (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal).

  pq-crystals  reference C (github.com/pq-crystals/dilithium, commit pinned in RESULTS),
               built here for DILITHIUM_MODE=3 (= ML-DSA-65) with MinGW gcc.
  openssl      OpenSSL 3.5.4 command line (its own ML-DSA implementation).
  dilithium-py the library that GENERATED the vectors' signatures. Run as a control only;
               it is not an independent check.
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PK_LEN = 1952
SIG_LEN = 3309

# DER prefix of a SubjectPublicKeyInfo for id-ml-dsa-65 (OID 2.16.840.1.101.3.4.3.18),
# RFC 9881 / draft-ietf-lamps-dilithium-certificates: the public key is the raw encoding.
_OID = bytes.fromhex("0609608648016503040312")
_ALG = b"\x30" + bytes([len(_OID)]) + _OID


def spki_der(pk: bytes) -> bytes:
    bitstr = b"\x03\x82" + (len(pk) + 1).to_bytes(2, "big") + b"\x00" + pk
    body = _ALG + bitstr
    return b"\x30\x82" + len(body).to_bytes(2, "big") + body


class PqCrystals:
    name = "pq-crystals"
    independent = True

    def __init__(self):
        dll = ROOT / "build" / ("pqcrystals_mldsa65.dll" if os.name == "nt" else "pqcrystals_mldsa65.so")
        self.lib = ctypes.CDLL(str(dll))
        f = self.lib.shim_verify
        f.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                      ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        f.restype = ctypes.c_int
        g = self.lib.shim_keypair_from_seed
        g.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        g.restype = ctypes.c_int
        assert self.lib.shim_pk_bytes() == PK_LEN and self.lib.shim_sig_bytes() == SIG_LEN

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        if len(pk) != PK_LEN:
            return False
        return self.lib.shim_verify(sig, len(sig), msg, len(msg), ctx, len(ctx), pk) == 0

    def keygen(self, seed: bytes) -> bytes:
        pk = ctypes.create_string_buffer(PK_LEN)
        sk = ctypes.create_string_buffer(4032)
        assert self.lib.shim_keypair_from_seed(seed, pk, sk) == 0
        return pk.raw


class OpenSSL:
    name = "openssl"
    independent = True

    def __init__(self, exe: str = "openssl"):
        self.exe = exe
        v = subprocess.run([exe, "version"], capture_output=True, text=True, check=True).stdout
        self.version = v.strip()
        assert "3.5" in self.version or "3.6" in self.version, self.version

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "pk.der").write_bytes(spki_der(pk))
            (p / "msg.bin").write_bytes(msg)
            (p / "sig.bin").write_bytes(sig)
            cmd = [self.exe, "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
                   "-inkey", str(p / "pk.der"), "-rawin", "-in", str(p / "msg.bin"),
                   "-sigfile", str(p / "sig.bin")]
            if ctx:
                cmd += ["-pkeyopt", "hexcontext-string:" + ctx.hex()]
            r = subprocess.run(cmd, capture_output=True, text=True)
            out = (r.stdout + r.stderr)
            if r.returncode == 0 and "Signature Verified Successfully" in out:
                return True
            if "Signature Verification Failure" in out or r.returncode != 0:
                return False
            raise RuntimeError("unexpected openssl output: " + out)

    def keygen(self, seed: bytes) -> bytes:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            subprocess.run([self.exe, "genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt",
                            "hexseed:" + seed.hex(), "-out", str(p / "k.pem")],
                           check=True, capture_output=True)
            der = subprocess.run([self.exe, "pkey", "-in", str(p / "k.pem"), "-pubout",
                                  "-outform", "DER"], check=True, capture_output=True).stdout
            assert der[:len(spki_der(b"\x00" * PK_LEN)) - PK_LEN] == spki_der(b"\x00" * PK_LEN)[:-PK_LEN]
            return der[-PK_LEN:]


class DilithiumPy:
    name = "dilithium-py"
    independent = False   # generated the vectors

    def __init__(self):
        from dilithium_py.ml_dsa import ML_DSA_65
        import importlib.metadata as md
        self.impl = ML_DSA_65
        self.version = md.version("dilithium-py")

    def verify(self, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        try:
            return bool(self.impl.verify(pk, msg, sig, ctx=ctx))
        except Exception:
            return False

    def keygen(self, seed: bytes) -> bytes:
        pk, _ = self.impl.key_derive(seed)
        return pk


def all_backends():
    """VC_BACKENDS=pq-crystals,openssl restricts the set (e.g. to reproduce on a machine
    without OpenSSL 3.5 or dilithium-py)."""
    sel = os.environ.get("VC_BACKENDS")
    makers = {"pq-crystals": PqCrystals, "openssl": OpenSSL, "dilithium-py": DilithiumPy}
    names = sel.split(",") if sel else list(makers)
    return [makers[n]() for n in names]
