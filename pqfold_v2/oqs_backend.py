"""Pinned liboqs ctypes reference backend; no global RNG overrides."""
import ctypes as C
import hashlib
import hmac
import os
import re
from pathlib import Path


_PINNED_OQS_VERSION = b"0.17.0"
_MIN_OQS_VERSION = (0, 17, 0)
_OQS_VERSION_FORMAT = re.compile(
    rb"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-dev|-rc[0-9]*)?"
)


def _require_oqs_version(version):
    if os.environ.get("PQFOLD_ALLOW_UNPINNED_OQS") == "1":
        match = _OQS_VERSION_FORMAT.fullmatch(version) if version is not None else None
        if not match or tuple(map(int, match.groups())) < _MIN_OQS_VERSION:
            raise RuntimeError("unsupported liboqs version in upstream radar")
    elif version != _PINNED_OQS_VERSION:
        raise RuntimeError(f"unsupported liboqs version; expected {_PINNED_OQS_VERSION.decode('ascii')}")


class _Kem(C.Structure):
    _fields_ = [("name", C.c_char_p), ("version", C.c_char_p), ("level", C.c_uint8),
                ("cca", C.c_bool), ("pk", C.c_size_t), ("sk", C.c_size_t),
                ("ct", C.c_size_t), ("ss", C.c_size_t),
                ("keyseed", C.c_size_t), ("encseed", C.c_size_t)]


class _Sig(C.Structure):
    _fields_ = [("name", C.c_char_p), ("version", C.c_char_p), ("level", C.c_uint8),
                ("euf", C.c_bool), ("suf", C.c_bool), ("ctx", C.c_bool),
                ("pk", C.c_size_t), ("sk", C.c_size_t), ("sig", C.c_size_t)]


def _input(value, expected=None):
    if not isinstance(value, bytes) or (expected is not None and len(value) != expected):
        raise ValueError(f"invalid input length, expected {expected}")
    return C.create_string_buffer(value, max(1, len(value)))


def _out(size):
    return C.create_string_buffer(size)


class OqsBackend:
    def __init__(self, path=None):
        default = Path(__file__).resolve().parent.parent / "pqfold" / "build" / "_deps" / "liboqs-build" / "bin" / "oqs.dll"
        self.lib = C.CDLL(str(path or os.environ.get("PQFOLD_OQS_LIBRARY") or default))
        lib = self.lib
        lib.OQS_version.restype = C.c_char_p
        _require_oqs_version(lib.OQS_version())
        lib.OQS_init.argtypes, lib.OQS_init.restype = [], None
        lib.OQS_init()
        for kind in ("KEM", "SIG"):
            new = getattr(lib, f"OQS_{kind}_new")
            new.argtypes, new.restype = [C.c_char_p], C.c_void_p
            free = getattr(lib, f"OQS_{kind}_free")
            free.argtypes, free.restype = [C.c_void_p], None
        signatures = {
            "KEM_keypair": 3, "KEM_keypair_derand": 4, "KEM_encaps": 4,
            "KEM_encaps_derand": 5, "KEM_decaps": 4, "SIG_keypair": 3,
        }
        for name, count in signatures.items():
            fn = getattr(lib, "OQS_" + name)
            fn.argtypes, fn.restype = [C.c_void_p] * count, C.c_int
        lib.OQS_SIG_sign.argtypes = [C.c_void_p, C.c_void_p, C.POINTER(C.c_size_t),
                                     C.c_void_p, C.c_size_t, C.c_void_p]
        lib.OQS_SIG_sign.restype = C.c_int
        lib.OQS_SIG_verify_with_ctx_str.argtypes = [
            C.c_void_p, C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t,
            C.c_void_p, C.c_size_t, C.c_void_p]
        lib.OQS_SIG_verify_with_ctx_str.restype = C.c_int
        self._ml = self._hqc = self._sig = None
        try:
            self._ml = lib.OQS_KEM_new(b"ML-KEM-1024")
            self._hqc = lib.OQS_KEM_new(b"HQC-5")
            self._sig = lib.OQS_SIG_new(b"ML-DSA-87")
            if not all((self._ml, self._hqc, self._sig)):
                raise RuntimeError("required liboqs algorithm unavailable")
            ml = C.cast(self._ml, C.POINTER(_Kem)).contents
            hqc = C.cast(self._hqc, C.POINTER(_Kem)).contents
            sig = C.cast(self._sig, C.POINTER(_Sig)).contents
            if (ml.pk, ml.sk, ml.ct, ml.ss, ml.keyseed, ml.encseed) != (1568, 3168, 1568, 32, 64, 32):
                raise RuntimeError("incompatible ML-KEM-1024 parameters")
            if (hqc.version, hqc.pk, hqc.sk, hqc.ct, hqc.ss) != (
                b"v5.1.0", 7237, 32, 14421, 32
            ):
                raise RuntimeError("incompatible HQC-5 revision or parameters")
            if (sig.pk, sig.sk, sig.sig) != (2592, 4896, 4627):
                raise RuntimeError("incompatible ML-DSA-87 parameters")
        except Exception:
            self.close()
            raise

    def close(self):
        for attr, kind in (("_ml", "KEM"), ("_hqc", "KEM"), ("_sig", "SIG")):
            ptr = getattr(self, attr, None)
            if ptr:
                getattr(self.lib, f"OQS_{kind}_free")(ptr)
                setattr(self, attr, None)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _pointer(self, attr):
        ptr = getattr(self, attr)
        if not ptr:
            raise RuntimeError("backend is closed")
        return ptr

    @staticmethod
    def _check(status):
        if status != 0:
            raise RuntimeError(f"liboqs operation failed: {status}")

    def _keypair(self, attr, pk_len, sk_len, seed=None):
        ptr = self._pointer(attr)
        pk, sk = _out(pk_len), _out(sk_len)
        if seed is None:
            status = self.lib.OQS_KEM_keypair(ptr, pk, sk)
        else:
            status = self.lib.OQS_KEM_keypair_derand(ptr, pk, sk, _input(seed, 64))
        self._check(status)
        return pk.raw, sk.raw

    def _encaps(self, attr, pk, pk_len, ct_len, seed=None):
        ptr = self._pointer(attr)
        pk_buf = _input(pk, pk_len)
        ct, ss = _out(ct_len), _out(32)
        if seed is None:
            status = self.lib.OQS_KEM_encaps(ptr, ct, ss, pk_buf)
        else:
            status = self.lib.OQS_KEM_encaps_derand(ptr, ct, ss, pk_buf, _input(seed, 32))
        self._check(status)
        return ct.raw, ss.raw

    def _decaps(self, attr, ct, sk, ct_len, sk_len):
        ss = _out(32)
        self._check(self.lib.OQS_KEM_decaps(self._pointer(attr), ss, _input(ct, ct_len), _input(sk, sk_len)))
        return ss.raw

    def mlkem_keypair(self):
        return self._keypair("_ml", 1568, 3168)

    def mlkem_keypair_derand(self, seed):
        return self._keypair("_ml", 1568, 3168, seed)

    @staticmethod
    def _mlkem_public(pk):
        _input(pk, 1568)
        for i in range(0, 1536, 3):
            a = pk[i] | ((pk[i + 1] & 15) << 8)
            b = (pk[i + 1] >> 4) | (pk[i + 2] << 4)
            if a >= 3329 or b >= 3329:
                raise ValueError("invalid ML-KEM public key")

    def validate_mlkem_public(self, pk):
        self._pointer("_ml")
        self._mlkem_public(pk)

    def mlkem_encaps(self, pk):
        self._mlkem_public(pk)
        return self._encaps("_ml", pk, 1568, 1568)

    def mlkem_encaps_derand(self, pk, seed):
        self._mlkem_public(pk)
        return self._encaps("_ml", pk, 1568, 1568, seed)

    def mlkem_decaps(self, ct, sk):
        _input(sk, 3168)
        if not hmac.compare_digest(hashlib.sha3_256(sk[1536:3104]).digest(), sk[3104:3136]):
            raise ValueError("invalid ML-KEM secret key")
        return self._decaps("_ml", ct, sk, 1568, 3168)

    def hqc_keypair(self):
        return self._keypair("_hqc", 7237, 32)

    def hqc_encaps(self, pk):
        return self._encaps("_hqc", pk, 7237, 14421)

    def hqc_decaps(self, ct, sk):
        if isinstance(sk, bytearray):
            if len(sk) != 32:
                raise ValueError("invalid HQC secret key length")
            shared = _out(32)
            secret = (C.c_ubyte * len(sk)).from_buffer(sk)
            self._check(self.lib.OQS_KEM_decaps(self._pointer("_hqc"), shared, _input(ct, 14421), secret))
            return shared.raw
        return self._decaps("_hqc", ct, sk, 14421, 32)

    def mldsa_keypair(self):
        pk, sk = _out(2592), _out(4896)
        self._check(self.lib.OQS_SIG_keypair(self._pointer("_sig"), pk, sk))
        return pk.raw, sk.raw

    def mldsa_sign(self, message, sk):
        sig, n = _out(4627), C.c_size_t()
        self._check(self.lib.OQS_SIG_sign(self._pointer("_sig"), sig, C.byref(n),
                                          _input(message), len(message), _input(sk, 4896)))
        if n.value != 4627:
            raise RuntimeError("unexpected ML-DSA signature length")
        return sig.raw

    def mldsa_verify(self, message, signature, pk):
        result = self.lib.OQS_SIG_verify_with_ctx_str(
            self._pointer("_sig"), _input(message), len(message), _input(signature, 4627),
            len(signature), None, 0, _input(pk, 2592))
        return result == 0
