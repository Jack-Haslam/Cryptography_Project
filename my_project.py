"""Cryptography benchmark: key establishment, signatures and AEAD.

Requires pyca/cryptography >= 50.
Usage: python my_project.py results/run-1
"""

import csv
import os
import statistics
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mlkem, mldsa, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305


CSV_HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]


def benchmark(operation, runs=101):
    """Record all timings, including run 0 (warm-up)."""
    timings = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        operation()
        timings.append(time.perf_counter_ns() - start)
    return timings


def record_benchmark(results, part, algorithm, operation, function, runs=101, message_bytes=0):
    print(f"  Benchmarking {operation} ({runs} runs)...", flush=True)
    timings = benchmark(function, runs)
    for run, nanoseconds in enumerate(timings):
        results.append([part, algorithm, operation, message_bytes, run, nanoseconds])
    measured = timings[1:]
    quartiles = statistics.quantiles(measured, n=4)
    print(f"    Median: {statistics.median(measured):,.0f} ns")
    print(f"    IQR: {quartiles[2] - quartiles[0]:,.0f} ns", flush=True)


# -------------------- Key establishment --------------------

def rsa_keygen(key_size=3072):
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def rsa_oaep_padding():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def rsa_encapsulate(public_key):
    secret = os.urandom(32)
    ciphertext = public_key.encrypt(secret, rsa_oaep_padding())
    return secret, ciphertext


def rsa_decapsulate(private_key, ciphertext):
    return private_key.decrypt(ciphertext, rsa_oaep_padding())


def benchmark_rsa_oaep(results, key_size):
    name = f"RSA-OAEP-{key_size}"
    print(f"\nStarting {name} benchmarks...", flush=True)
    private_key = rsa_keygen(key_size)
    public_key = private_key.public_key()
    secret, ciphertext = rsa_encapsulate(public_key)
    if rsa_decapsulate(private_key, ciphertext) != secret:
        raise ValueError(f"{name}: shared-secret mismatch")
    record_benchmark(results, "kem", name, "keygen", lambda: rsa_keygen(key_size), 21)
    record_benchmark(results, "kem", name, "encapsulate", lambda: rsa_encapsulate(public_key))
    record_benchmark(results, "kem", name, "decapsulate", lambda: rsa_decapsulate(private_key, ciphertext))


def ecdh_keygen(curve):
    return ec.generate_private_key(curve)


def ecdh_encapsulate(public_key, curve):
    ephemeral_private_key = ec.generate_private_key(curve)
    shared_secret = ephemeral_private_key.exchange(ec.ECDH(), public_key)
    ciphertext = ephemeral_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return shared_secret, ciphertext


def ecdh_decapsulate(private_key, ciphertext, curve):
    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve, ciphertext)
    return private_key.exchange(ec.ECDH(), ephemeral_public_key)


def benchmark_ecdh(results):
    curves = {
        "ECDH-P-256": ec.SECP256R1(),
        "ECDH-P-384": ec.SECP384R1(),
        "ECDH-P-521": ec.SECP521R1(),
    }
    for name, curve in curves.items():
        print(f"\nStarting {name} benchmarks...", flush=True)
        private_key = ecdh_keygen(curve)
        public_key = private_key.public_key()
        secret, ciphertext = ecdh_encapsulate(public_key, curve)
        if ecdh_decapsulate(private_key, ciphertext, curve) != secret:
            raise ValueError(f"{name}: shared-secret mismatch")
        record_benchmark(results, "kem", name, "keygen", lambda: ecdh_keygen(curve))
        record_benchmark(results, "kem", name, "encapsulate", lambda: ecdh_encapsulate(public_key, curve))
        record_benchmark(results, "kem", name, "decapsulate", lambda: ecdh_decapsulate(private_key, ciphertext, curve))


def x25519_keygen():
    return x25519.X25519PrivateKey.generate()


def x25519_encapsulate(public_key):
    ephemeral_private_key = x25519_keygen()
    shared_secret = ephemeral_private_key.exchange(public_key)
    ciphertext = ephemeral_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return shared_secret, ciphertext


def x25519_decapsulate(private_key, ciphertext):
    ephemeral_public_key = x25519.X25519PublicKey.from_public_bytes(ciphertext)
    return private_key.exchange(ephemeral_public_key)


def benchmark_x25519(results):
    name = "X25519"
    print(f"\nStarting {name} benchmarks...", flush=True)
    private_key = x25519_keygen()
    public_key = private_key.public_key()
    secret, ciphertext = x25519_encapsulate(public_key)
    if x25519_decapsulate(private_key, ciphertext) != secret:
        raise ValueError("X25519: shared-secret mismatch")
    record_benchmark(results, "kem", name, "keygen", x25519_keygen)
    record_benchmark(results, "kem", name, "encapsulate", lambda: x25519_encapsulate(public_key))
    record_benchmark(results, "kem", name, "decapsulate", lambda: x25519_decapsulate(private_key, ciphertext))


def mlkem_keygen(key_class):
    return key_class.generate()


def mlkem_encapsulate(public_key):
    return public_key.encapsulate()


def mlkem_decapsulate(private_key, ciphertext):
    return private_key.decapsulate(ciphertext)


def benchmark_mlkem(results):
    algorithms = {
        "ML-KEM-768": mlkem.MLKEM768PrivateKey,
        "ML-KEM-1024": mlkem.MLKEM1024PrivateKey,
    }
    for name, key_class in algorithms.items():
        print(f"\nStarting {name} benchmarks...", flush=True)
        private_key = mlkem_keygen(key_class)
        public_key = private_key.public_key()
        secret, ciphertext = mlkem_encapsulate(public_key)
        if mlkem_decapsulate(private_key, ciphertext) != secret:
            raise ValueError(f"{name}: shared-secret mismatch")
        record_benchmark(results, "kem", name, "keygen", lambda: mlkem_keygen(key_class))
        record_benchmark(results, "kem", name, "encapsulate", lambda: mlkem_encapsulate(public_key))
        record_benchmark(results, "kem", name, "decapsulate", lambda: mlkem_decapsulate(private_key, ciphertext))


# -------------------- Digital signatures --------------------

def rsa_pss_padding():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=hashes.SHA256().digest_size,
    )


def rsa_pss_sign(private_key, message):
    return private_key.sign(message, rsa_pss_padding(), hashes.SHA256())


def rsa_pss_verify(public_key, signature, message):
    public_key.verify(signature, message, rsa_pss_padding(), hashes.SHA256())


def benchmark_rsa_signatures(results, message):
    for name, key_size in (("RSA-PSS-3072", 3072), ("RSA-PSS-7680", 7680)):
        print(f"\nStarting {name} benchmarks...", flush=True)
        private_key = rsa_keygen(key_size)
        public_key = private_key.public_key()
        signature = rsa_pss_sign(private_key, message)
        rsa_pss_verify(public_key, signature, message)
        record_benchmark(results, "signature", name, "keygen", lambda: rsa_keygen(key_size), 21)
        record_benchmark(results, "signature", name, "sign", lambda: rsa_pss_sign(private_key, message))
        record_benchmark(results, "signature", name, "verify", lambda: rsa_pss_verify(public_key, signature, message))


def ecdsa_keygen(curve):
    return ec.generate_private_key(curve)


def ecdsa_sign(private_key, message, hash_algorithm):
    return private_key.sign(message, ec.ECDSA(hash_algorithm))


def ecdsa_verify(public_key, signature, message, hash_algorithm):
    public_key.verify(signature, message, ec.ECDSA(hash_algorithm))


def benchmark_ecdsa_signatures(results, message):
    algorithms = {
        "ECDSA-P-256": (ec.SECP256R1(), hashes.SHA256()),
        "ECDSA-P-384": (ec.SECP384R1(), hashes.SHA384()),
        "ECDSA-P-521": (ec.SECP521R1(), hashes.SHA512()),
    }
    for name, (curve, hash_algorithm) in algorithms.items():
        print(f"\nStarting {name} benchmarks...", flush=True)
        private_key = ecdsa_keygen(curve)
        public_key = private_key.public_key()
        signature = ecdsa_sign(private_key, message, hash_algorithm)
        ecdsa_verify(public_key, signature, message, hash_algorithm)
        record_benchmark(results, "signature", name, "keygen", lambda: ecdsa_keygen(curve))
        record_benchmark(results, "signature", name, "sign", lambda: ecdsa_sign(private_key, message, hash_algorithm))
        record_benchmark(results, "signature", name, "verify", lambda: ecdsa_verify(public_key, signature, message, hash_algorithm))



# -------------------- Ed25519 and post-quantum signatures --------------------

def benchmark_ed25519(results, message):
    name = "Ed25519"
    print(f"\nStarting {name} benchmarks...", flush=True)
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    signature = private_key.sign(message)
    public_key.verify(signature, message)
    record_benchmark(results, "signature", name, "keygen", ed25519.Ed25519PrivateKey.generate)
    record_benchmark(results, "signature", name, "sign", lambda: private_key.sign(message))
    record_benchmark(results, "signature", name, "verify", lambda: public_key.verify(signature, message))


def benchmark_mldsa(results, message):
    algorithms = {
        "ML-DSA-44": mldsa.MLDSA44PrivateKey,
        "ML-DSA-65": mldsa.MLDSA65PrivateKey,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey,
    }
    for name, key_class in algorithms.items():
        print(f"\nStarting {name} benchmarks...", flush=True)
        private_key = key_class.generate()
        public_key = private_key.public_key()
        signature = private_key.sign(message)
        public_key.verify(signature, message)
        record_benchmark(results, "signature", name, "keygen", key_class.generate)
        record_benchmark(results, "signature", name, "sign", lambda: private_key.sign(message))
        record_benchmark(results, "signature", name, "verify", lambda: public_key.verify(signature, message))


# -------------------- Authenticated encryption --------------------

def benchmark_aead(results):
    algorithms = {
        "AES-128-GCM": (AESGCM, 16),
        "AES-256-GCM": (AESGCM, 32),
        "ChaCha20-Poly1305": (ChaCha20Poly1305, 32),
        "AES-256-GCM-SIV": (AESGCMSIV, 32),
    }
    message_lengths = (64, 1024, 16384, 1048576)

    for name, (aead_class, key_length) in algorithms.items():
        # Key generation and object construction are outside timed operations.
        key = os.urandom(key_length)
        cipher = aead_class(key)
        for length in message_lengths:
            print(f"\nStarting {name}, {length} bytes...", flush=True)
            plaintext = os.urandom(length)
            associated_data = None

            # Use a pre-generated ciphertext and nonce for all decrypt runs.
            decrypt_nonce = os.urandom(12)
            ciphertext = cipher.encrypt(decrypt_nonce, plaintext, associated_data)
            if cipher.decrypt(decrypt_nonce, ciphertext, associated_data) != plaintext:
                raise ValueError(f"{name}: decryption mismatch for {length} bytes")

            # Each encrypt run has a fresh nonce, generated OUTSIDE the timed section.
            nonces = [os.urandom(12) for _ in range(101)]
            nonce_index = iter(nonces)
            def encrypt_once():
                nonce = next(nonce_index)
                return cipher.encrypt(nonce, plaintext, associated_data)

            record_benchmark(
                results, "aead", name, "encrypt", encrypt_once,
                message_bytes=length,
            )
            record_benchmark(
                results, "aead", name, "decrypt",
                lambda: cipher.decrypt(decrypt_nonce, ciphertext, associated_data),
                message_bytes=length,
            )


def main():
    if len(sys.argv) != 2:
        print("Usage: python my_project.py results/run-1")
        sys.exit(1)

    output_directory = Path(sys.argv[1])
    output_directory.mkdir(parents=True, exist_ok=True)
    output_file = output_directory / "raw.csv"
    results = []

    benchmark_rsa_oaep(results, 3072)
    benchmark_ecdh(results)
    benchmark_x25519(results)
    benchmark_rsa_oaep(results, 7680)
    benchmark_mlkem(results)

    signature_message = os.urandom(1024)
    benchmark_rsa_signatures(results, signature_message)
    benchmark_ecdsa_signatures(results, signature_message)
    benchmark_ed25519(results, signature_message)
    benchmark_mldsa(results, signature_message)

    benchmark_aead(results)

    # Write only after all benchmarks have completed successfully.
    with output_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(CSV_HEADER)
        writer.writerows(results)

    print(f"\nSaved {len(results)} measurements to {output_file}")


if __name__ == "__main__":
    main()
