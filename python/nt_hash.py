"""nt_hash.py -- Task B: call the C++ library (libnt_hash.so / nt_hash.dll) from Python via ctypes."""
import ctypes
import os
from pathlib import Path
import sys


def _default_libdir():
    root = Path(__file__).resolve().parent.parent
    if sys.platform == "win32":
        candidates = [
            root / "build_windows_msvc" / "bin",
            root / "build_windows_mingw" / "bin",
            root / "build" / "bin" / "Release",
            root / "build" / "bin",
        ]
    else:
        candidates = [
            root / "build_linux_gcc" / "bin",
            root / "build_linux_clang" / "bin",
            root / "build" / "bin",
        ]
    for path in candidates:
        if path.is_dir():
            return str(path)
    return str(candidates[0])


def _load(libdir):
    libdir = str(Path(libdir).resolve())
    if sys.platform == "win32":
        os.add_dll_directory(libdir)
        openssl_bin = os.environ.get(
            "OPENSSL_BIN",
            r"D:\UIT\NT219\libs\openssl\msvc\bin",
        )
        for directory in openssl_bin.split(os.pathsep):
            if directory and os.path.isdir(directory):
                os.add_dll_directory(directory)
        for dll_name in ("nt_hash.dll", "libnt_hash.dll"):
            dll_path = os.path.join(libdir, dll_name)
            if os.path.isfile(dll_path):
                return ctypes.CDLL(dll_path)
        return ctypes.CDLL(os.path.join(libdir, "nt_hash.dll"))
    name = "libnt_hash.dylib" if sys.platform == "darwin" else "libnt_hash.so"
    return ctypes.CDLL(os.path.join(libdir, name))


_LIBDIR = os.environ.get("NT_HASH_DIR", _default_libdir())
_lib = _load(os.path.abspath(_LIBDIR))

# Declare the C signatures: without this ctypes guesses int for everything.
_lib.nt_digest.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_size_t,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.nt_digest.restype = ctypes.c_int

_lib.nt_digest_file.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.nt_digest_file.restype = ctypes.c_int

_lib.nt_ctx_new.argtypes = [ctypes.c_char_p]
_lib.nt_ctx_new.restype = ctypes.c_void_p

_lib.nt_ctx_update.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
_lib.nt_ctx_update.restype = ctypes.c_int

_lib.nt_ctx_final.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.nt_ctx_final.restype = ctypes.c_int

_lib.nt_ctx_free.argtypes = [ctypes.c_void_p]
_lib.nt_ctx_free.restype = None

_lib.nt_openssl_version.argtypes = []
_lib.nt_openssl_version.restype = ctypes.c_char_p


def digest(alg: str, data: bytes, outlen: int = 32) -> bytes:
    """outlen matters only for SHAKE128/SHAKE256."""
    out = ctypes.create_string_buffer(max(outlen, 64))
    n = ctypes.c_size_t(outlen)
    if not _lib.nt_digest(alg.encode(), data, len(data), out, ctypes.byref(n)):
        raise ValueError(f"nt_digest failed for {alg}")
    return out.raw[: n.value]


def digest_file(alg: str, path: str, outlen: int = 32) -> bytes:
    out = ctypes.create_string_buffer(max(outlen, 64))
    n = ctypes.c_size_t(outlen)
    if not _lib.nt_digest_file(
        alg.encode(),
        os.fsencode(path),
        out,
        ctypes.byref(n),
    ):
        raise ValueError(f"nt_digest_file failed for {alg} {path}")
    return out.raw[: n.value]


class HashContext:
    """Reusable EVP_MD_CTX wrapper (Task B3) that fetches the algorithm once."""

    def __init__(self, alg: str):
        self.alg = alg
        self._ctx = _lib.nt_ctx_new(alg.encode())
        if not self._ctx:
            raise ValueError(f"nt_ctx_new failed for {alg}")
        self._out = ctypes.create_string_buffer(64)
        self._n = ctypes.c_size_t(32)

    def update(self, data: bytes) -> "HashContext":
        if not self._ctx:
            raise ValueError("HashContext is closed")
        if not _lib.nt_ctx_update(self._ctx, data, len(data)):
            raise ValueError(f"nt_ctx_update failed for {self.alg}")
        return self

    def digest(self, outlen: int = 32) -> bytes:
        if not self._ctx:
            raise ValueError("HashContext is closed")
        out = self._out if outlen <= 64 else ctypes.create_string_buffer(outlen)
        self._n.value = outlen
        if not _lib.nt_ctx_final(self._ctx, out, ctypes.byref(self._n)):
            raise ValueError(f"nt_ctx_final failed for {self.alg}")
        return out.raw[: self._n.value]

    def close(self) -> None:
        if getattr(self, "_ctx", None):
            _lib.nt_ctx_free(self._ctx)
            self._ctx = None

    def __enter__(self) -> "HashContext":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self):
        self.close()


def openssl_version() -> str:
    return _lib.nt_openssl_version().decode()
