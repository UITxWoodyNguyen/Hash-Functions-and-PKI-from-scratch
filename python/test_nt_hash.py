"""Tests for the ctypes nt_hash wrapper, with hashlib as the reference."""
import hashlib
import io
import os
import sys
import tempfile
import time
import unittest

import nt_hash


ALGORITHMS = (
    ("SHA224", "sha224", None),
    ("SHA256", "sha256", None),
    ("SHA384", "sha384", None),
    ("SHA512", "sha512", None),
    ("SHA512-256", "sha512_256", None),
    ("SHA3-224", "sha3_224", None),
    ("SHA3-256", "sha3_256", None),
    ("SHA3-384", "sha3_384", None),
    ("SHA3-512", "sha3_512", None),
    ("SHAKE128", "shake_128", 32),
    ("SHAKE256", "shake_256", 32),
)

DATA_CASES = (
    ("empty", b""),
    ("abc", b"abc"),
    ("random-1000", os.urandom(1000)),
    ("million-a", b"a" * 1_000_000),
)


def reference_digest(hashlib_name, data, shake_length):
    digest = hashlib.new(hashlib_name, data)
    if shake_length is not None:
        return digest.digest(shake_length)
    return digest.digest()


class NtHashTests(unittest.TestCase):
    def test_digest_matches_hashlib(self):
        for algorithm, hashlib_name, shake_length in ALGORITHMS:
            for case_name, data in DATA_CASES:
                with self.subTest(algorithm=algorithm, data=case_name):
                    expected = reference_digest(hashlib_name, data, shake_length)
                    actual = nt_hash.digest(
                        algorithm,
                        data,
                        outlen=shake_length or 32,
                    )
                    self.assertEqual(actual, expected)

    def test_digest_file_matches_hashlib(self):
        for algorithm, hashlib_name, shake_length in ALGORITHMS:
            for case_name, data in DATA_CASES:
                with self.subTest(algorithm=algorithm, data=case_name):
                    with tempfile.NamedTemporaryFile(delete=False) as file:
                        file.write(data)
                        path = file.name
                    try:
                        expected = reference_digest(
                            hashlib_name,
                            data,
                            shake_length,
                        )
                        actual = nt_hash.digest_file(
                            algorithm,
                            path,
                            outlen=shake_length or 32,
                        )
                        self.assertEqual(actual, expected)
                    finally:
                        os.unlink(path)

    def test_shake_output_length(self):
        data = b"abc"
        for algorithm, hashlib_name in (
            ("SHAKE128", "shake_128"),
            ("SHAKE256", "shake_256"),
        ):
            with self.subTest(algorithm=algorithm):
                length = 16
                expected = hashlib.new(hashlib_name, data).digest(length)
                self.assertEqual(nt_hash.digest(algorithm, data, length), expected)

    def test_unknown_algorithm_fails(self):
        with self.assertRaises(ValueError):
            nt_hash.digest("MD99", b"abc")
        with self.assertRaises(ValueError):
            nt_hash.HashContext("MD99")

    def test_hash_context_streaming_and_reuse(self):
        for algorithm, hashlib_name, shake_length in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                with nt_hash.HashContext(algorithm) as ctx:
                    ctx.update(b"a")
                    ctx.update(b"bc")
                    expected = reference_digest(hashlib_name, b"abc", shake_length)
                    self.assertEqual(
                        ctx.digest(outlen=shake_length or 32),
                        expected,
                    )
                    # Context resets automatically on digest() for fast reuse.
                    ctx.update(b"")
                    expected_empty = reference_digest(hashlib_name, b"", shake_length)
                    self.assertEqual(
                        ctx.digest(outlen=shake_length or 32),
                        expected_empty,
                    )

    def test_openssl_version_is_reported(self):
        version = nt_hash.openssl_version()
        self.assertTrue(version.startswith("OpenSSL "))


def benchmark_short_messages(iterations=100_000):
    message = b"a" * 64
    start = time.perf_counter()
    for _ in range(iterations):
        nt_hash.digest("SHA256", message)
    ctypes_elapsed = time.perf_counter() - start

    ctx = nt_hash.HashContext("SHA256")
    start = time.perf_counter()
    for _ in range(iterations):
        ctx.update(message)
        ctx.digest()
    ctx_elapsed = time.perf_counter() - start
    ctx.close()

    start = time.perf_counter()
    for _ in range(iterations):
        hashlib.sha256(message).digest()
    hashlib_elapsed = time.perf_counter() - start

    return (
        iterations / ctypes_elapsed,
        iterations / ctx_elapsed,
        iterations / hashlib_elapsed,
    )


def print_report(iterations=100_000):
    print(f"library linked with: {nt_hash.openssl_version()}")

    for algorithm, hashlib_name, shake_length in ALGORITHMS:
        if shake_length is not None:
            continue
        actual = nt_hash.digest(algorithm, b"abc")
        expected = reference_digest(hashlib_name, b"abc", None)
        if actual != expected:
            raise AssertionError(f"{algorithm} does not match hashlib")
        print(f"{algorithm} OK {actual.hex()[:32]}...")

    for algorithm, hashlib_name, output_length in (
        ("SHAKE128", "shake_128", 16),
        ("SHAKE256", "shake_256", 64),
    ):
        actual = nt_hash.digest(algorithm, b"abc", outlen=output_length)
        expected = hashlib.new(hashlib_name, b"abc").digest(output_length)
        if actual != expected:
            raise AssertionError(f"{algorithm} does not match hashlib")
        print(f"{algorithm} OK ({output_length}-byte output)")

    ctypes_rate, ctx_rate, hashlib_rate = benchmark_short_messages(iterations)
    print(f"ctypes nt_hash (one-shot): {ctypes_rate:,.0f} hashes/s (64-byte messages)")
    print(f"ctypes nt_hash (context) : {ctx_rate:,.0f} hashes/s (64-byte messages)")
    print(f"hashlib                  : {hashlib_rate:,.0f} hashes/s (64-byte messages)")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NtHashTests)
    test_output = io.StringIO()
    result = unittest.TextTestRunner(stream=test_output, verbosity=0).run(suite)
    if not result.wasSuccessful():
        sys.stderr.write(test_output.getvalue())
        raise SystemExit(1)

    count = int(os.environ.get("NT_HASH_BENCH_ITERATIONS", "100000"))
    print_report(count)