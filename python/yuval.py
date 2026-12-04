"""Task C2 -- Yuval's attack: a MEANINGFUL collision on t-bit truncated SHA-256.
Two contracts, each with 2^k harmless variants (spaces, synonyms).
Find one 'fair' variant and one 'fraud' variant with the same t-bit hash."""
import hashlib
import itertools
import sys
import time

T = int(sys.argv[1]) if len(sys.argv) > 1 else 40

CHOICES = [
    ("I", "I,"),
    ("Nguyen Minh Thanh (MSSV 25521710)", "Nguyen Minh Thanh, MSSV 25521710,"),
    ("agree", "hereby agree"),
    ("to pay", "to transfer"),
    ("the sum of", "an amount of"),
    ("to", "to the account of"),
    ("Tran Thi B", "Tran Thi B,"),
    ("on", "no later than"),
    ("1 December 2026", "01/12/2026"),
    (".", " ."),
    ("Signed:", "Signature:"),
    ("", " "),
    ("", "\n"),
    ("Date:", "Dated:"),
    ("HCMC", "Ho Chi Minh City"),
    ("", " "),
    ("contract", "agreement"),
    ("No.", "Number"),
    ("05", "5"),
    ("This", "The"),
    ("is binding", "is legally binding"),
    ("", "\t"),
    ("", "\r"),
]  # 23 binary choices = 2^23 variants

TEMPLATE = (
    "{16} {17} {18}{12}\n"
    "{0} {1} {2} {3} {4} {AMOUNT} {5} {6} {7} {8}{9}{15}\n"
    "{19} {16} {20}.{11}{21}{22}\n"
    "{10} ______ {13} 04/12/2026 {14}"
)


def variants(amount: str, k: int):
    for bits in itertools.product((0, 1), repeat=k):
        parts = [
            CHOICES[i][bits[i]] if i < k else CHOICES[i][0]
            for i in range(len(CHOICES))
        ]
        yield TEMPLATE.format(*parts, AMOUNT=amount).encode()


def th(m: bytes) -> int:
    return int.from_bytes(hashlib.sha256(m).digest(), "big") >> (256 - T)


def main() -> None:
    k = min(len(CHOICES), T // 2 + 1)  # about 2^(T/2) variants of each contract
    t0 = time.perf_counter()
    fair = {th(m): m for m in variants("1,000,000 VND", k)}
    for m in variants("1,000,000,000 VND", k):
        digest_t = th(m)
        if digest_t in fair:
            a, b = fair[digest_t], m
            print(
                f"T={T}: found after {2**k:,} fair + some fraud variants "
                f"in {time.perf_counter() - t0:.1f} s\n"
            )
            print(a.decode(), "\n----\n", b.decode(), sep="")
            print(
                f"\nSHA-256 first {T} bits: "
                f"{hashlib.sha256(a).hexdigest()[: T // 4]} = "
                f"{hashlib.sha256(b).hexdigest()[: T // 4]}"
            )
            with open("contract_fair.txt", "wb") as f_fair:
                f_fair.write(a)
            with open("contract_fraud.txt", "wb") as f_fraud:
                f_fraud.write(b)
            break
    else:
        print("no collision: increase k")


if __name__ == "__main__":
    main()
