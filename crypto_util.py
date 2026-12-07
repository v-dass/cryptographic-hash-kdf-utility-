#!/usr/bin/env python3
"""
Cryptographic Hash & Key Derivation Utility
===========================================
CodeNova Cybersecurity Internship (Batch 02) — Task 1

A defensive command-line cryptographic utility demonstrating:
  - Standard cryptographic hashing (SHA-256, SHA-512) for text and files
  - Cryptographically secure salt generation via Python's `secrets` module
  - Key derivation via PBKDF2-HMAC with configurable salt and iteration counts
  - HMAC generation and constant-time verification against a shared secret
  - File and text checksum verification to detect corruption or tampering
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple

SUPPORTED_ALGORITHMS = ("sha256", "sha512")
DEFAULT_PBKDF2_ITERATIONS = 600_000  # OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256
DEFAULT_SALT_BYTES = 16
CHUNK_SIZE = 65_536  # 64 KiB streaming buffer for file hashing


def _validate_algorithm(algorithm: str) -> str:
    """Normalize and validate the requested hash algorithm."""
    algo = algorithm.strip().lower()
    if algo not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported algorithm '{algorithm}'. Choose from: {', '.join(SUPPORTED_ALGORITHMS)}."
        )
    return algo


def hash_text(text: str, algorithm: str = "sha256", encoding: str = "utf-8") -> str:
    """Compute a cryptographic hex digest for a UTF-8 text string."""
    algo = _validate_algorithm(algorithm)
    hasher = hashlib.new(algo)
    hasher.update(text.encode(encoding))
    return hasher.hexdigest()


def hash_file(file_path: Path | str, algorithm: str = "sha256") -> Tuple[str, int]:
    """
    Compute a cryptographic hex digest for a file using chunked streaming.

    Returns:
        Tuple of (hex_digest, total_bytes_read).
    """
    algo = _validate_algorithm(algorithm)
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Target file not found: {path}")

    hasher = hashlib.new(algo)
    total_bytes = 0
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            hasher.update(chunk)
            total_bytes += len(chunk)
    return hasher.hexdigest(), total_bytes


def generate_salt(num_bytes: int = DEFAULT_SALT_BYTES) -> bytes:
    """Generate cryptographically secure random salt bytes using `secrets`."""
    if num_bytes < 8:
        raise ValueError("Salt length must be at least 8 bytes (recommended: >= 16 bytes).")
    return secrets.token_bytes(num_bytes)


def parse_salt(salt_hex: Optional[str], num_bytes: int = DEFAULT_SALT_BYTES) -> Tuple[bytes, bool]:
    """
    Parse a hex-encoded salt or generate a new CSPRNG salt if omitted.

    Returns:
        Tuple of (salt_bytes, was_auto_generated).
    """
    if salt_hex is None:
        return generate_salt(num_bytes), True
    cleaned = salt_hex.strip()
    if not cleaned:
        raise ValueError("Provided salt hex string cannot be empty.")
    try:
        return bytes.fromhex(cleaned), False
    except ValueError as exc:
        raise ValueError(f"Invalid hex string for salt: '{salt_hex}'.") from exc


def derive_key_pbkdf2(
    password: str,
    salt: bytes,
    algorithm: str = "sha256",
    iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    dklen: Optional[int] = None,
) -> str:
    """
    Derive a cryptographic key from a password/passphrase using PBKDF2-HMAC.

    Returns:
        Hex-encoded derived key.
    """
    algo = _validate_algorithm(algorithm)
    if iterations < 1:
        raise ValueError("Iteration count must be a positive integer.")
    if dklen is not None and dklen < 1:
        raise ValueError("Derived key length (dklen) must be a positive integer.")

    derived = hashlib.pbkdf2_hmac(
        algo,
        password.encode("utf-8"),
        salt,
        iterations,
        dklen=dklen,
    )
    return derived.hex()


def compute_hmac_bytes(data: bytes, secret_key: str, algorithm: str = "sha256") -> str:
    """Generate an HMAC hex digest for raw bytes using a shared secret."""
    algo = _validate_algorithm(algorithm)
    if not secret_key:
        raise ValueError("Shared secret key must not be empty.")
    mac = hmac.new(secret_key.encode("utf-8"), data, getattr(hashlib, algo))
    return mac.hexdigest()


def compute_hmac_file(file_path: Path | str, secret_key: str, algorithm: str = "sha256") -> str:
    """Generate an HMAC hex digest for a file using chunked streaming."""
    algo = _validate_algorithm(algorithm)
    if not secret_key:
        raise ValueError("Shared secret key must not be empty.")
    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Target file not found: {path}")

    mac = hmac.new(secret_key.encode("utf-8"), b"", getattr(hashlib, algo))
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            mac.update(chunk)
    return mac.hexdigest()


def verify_digest(computed_hex: str, expected_hex: str) -> bool:
    """
    Compare two hex digests in constant time to prevent timing side-channels.
    """
    normalized_computed = computed_hex.strip().lower()
    normalized_expected = expected_hex.strip().lower()
    if len(normalized_computed) != len(normalized_expected):
        return False
    return hmac.compare_digest(normalized_computed, normalized_expected)


def _format_card(title: str, fields: Dict[str, str]) -> str:
    """Render a clean, readable terminal output card without external dependencies."""
    key_width = max(len(k) for k in fields) if fields else 10
    lines = [
        f"=== {title} ===",
        *[f"  {key.ljust(key_width)} : {value}" for key, value in fields.items()],
    ]
    return "\n".join(lines)


def _handle_hash(args: argparse.Namespace) -> int:
    if args.text is not None:
        digest = hash_text(args.text, algorithm=args.algo)
        print(
            _format_card(
                "Cryptographic Hash Result",
                {
                    "Input Type": "Text",
                    "Algorithm": args.algo.upper(),
                    "Byte Length": f"{len(args.text.encode('utf-8'))} bytes",
                    "Digest": digest,
                },
            )
        )
        return 0

    digest, size = hash_file(args.file, algorithm=args.algo)
    print(
        _format_card(
            "Cryptographic Hash Result",
            {
                "Input Type": "File",
                "Path": str(Path(args.file)),
                "File Size": f"{size} bytes",
                "Algorithm": args.algo.upper(),
                "Digest": digest,
            },
        )
    )
    return 0


def _handle_salt(args: argparse.Namespace) -> int:
    salt_bytes = generate_salt(args.bytes)
    print(
        _format_card(
            "CSPRNG Salt Generated (secrets module)",
            {
                "Length": f"{len(salt_bytes)} bytes ({len(salt_bytes) * 8} bits)",
                "Salt (Hex)": salt_bytes.hex(),
            },
        )
    )
    return 0


def _handle_kdf(args: argparse.Namespace) -> int:
    salt_bytes, generated = parse_salt(args.salt, num_bytes=args.salt_bytes)
    derived_hex = derive_key_pbkdf2(
        password=args.password,
        salt=salt_bytes,
        algorithm=args.algo,
        iterations=args.iterations,
        dklen=args.dklen,
    )
    fields = {
        "KDF": f"PBKDF2-HMAC-{args.algo.upper()}",
        "Iterations": f"{args.iterations:,}",
        "Salt Source": "Auto-generated (secrets)" if generated else "User-supplied",
        "Salt (Hex)": salt_bytes.hex(),
        "Key Length": f"{len(bytes.fromhex(derived_hex))} bytes ({len(derived_hex) * 4} bits)",
        "Derived Key": derived_hex,
    }
    if args.iterations < 100_000:
        fields["Security Note"] = (
            "Iteration count < 100,000 is low for password storage; use >= 600,000 in production."
        )
    print(_format_card("PBKDF2 Key Derivation Result", fields))
    return 0


def _handle_hmac(args: argparse.Namespace) -> int:
    if args.text is not None:
        computed = compute_hmac_bytes(args.text.encode("utf-8"), args.key, algorithm=args.algo)
        target_label = "Text message"
    else:
        computed = compute_hmac_file(args.file, args.key, algorithm=args.algo)
        target_label = f"File ({args.file})"

    fields = {
        "Algorithm": f"HMAC-{args.algo.upper()}",
        "Target": target_label,
        "HMAC Digest": computed,
    }

    if args.verify:
        is_valid = verify_digest(computed, args.verify)
        fields["Expected HMAC"] = args.verify.strip().lower()
        fields["Verification"] = "VALID (Authentic & Unmodified)" if is_valid else "INVALID (Tampered or Wrong Key)"
        print(_format_card("HMAC Verification Result", fields))
        return 0 if is_valid else 2

    print(_format_card("HMAC Generation Result", fields))
    return 0


def _handle_verify(args: argparse.Namespace) -> int:
    if args.text is not None:
        computed = hash_text(args.text, algorithm=args.algo)
        target_label = "Text string"
    else:
        computed, size = hash_file(args.file, algorithm=args.algo)
        target_label = f"{args.file} ({size} bytes)"

    is_match = verify_digest(computed, args.checksum)
    print(
        _format_card(
            "Checksum Integrity Verification",
            {
                "Target": target_label,
                "Algorithm": args.algo.upper(),
                "Expected": args.checksum.strip().lower(),
                "Computed": computed,
                "Status": "MATCH (Integrity Verified)" if is_match else "MISMATCH (Corruption/Tampering Detected)",
            },
        )
    )
    return 0 if is_match else 2


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser with subcommands and usage examples."""
    epilog = """
Examples:
  python crypto_util.py hash --text "CodeNova Cybersecurity" --algo sha256
  python crypto_util.py hash --file ./README.md --algo sha512
  python crypto_util.py salt --bytes 16
  python crypto_util.py kdf --password "CorrectHorseBatteryStaple" --iterations 600000
  python crypto_util.py hmac --text "Transfer $100" --key "shared-secret" --algo sha256
  python crypto_util.py hmac --text "Transfer $100" --key "shared-secret" --verify <hex>
  python crypto_util.py verify --file ./README.md --checksum <expected_sha256_hex>
"""
    parser = argparse.ArgumentParser(
        prog="crypto_util.py",
        description="Cryptographic Hash, Salt, PBKDF2 Key Derivation & HMAC Utility",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True, help="Cryptographic operation")

    # 1. hash
    hash_p = subparsers.add_parser("hash", help="Generate SHA-256 or SHA-512 hash for text or a file")
    hash_src = hash_p.add_mutually_exclusive_group(required=True)
    hash_src.add_argument("-t", "--text", help="Text string to hash (UTF-8)")
    hash_src.add_argument("-f", "--file", help="Path to file to hash")
    hash_p.add_argument(
        "-a", "--algo", choices=SUPPORTED_ALGORITHMS, default="sha256", help="Hash algorithm (default: sha256)"
    )
    hash_p.set_defaults(func=_handle_hash)

    # 2. salt
    salt_p = subparsers.add_parser("salt", help="Generate a cryptographically secure random salt")
    salt_p.add_argument(
        "-b", "--bytes", type=int, default=DEFAULT_SALT_BYTES, help="Salt size in bytes (default: 16)"
    )
    salt_p.set_defaults(func=_handle_salt)

    # 3. kdf
    kdf_p = subparsers.add_parser("kdf", help="Derive a key using PBKDF2-HMAC")
    kdf_p.add_argument("-p", "--password", required=True, help="Input password or passphrase")
    kdf_p.add_argument("-s", "--salt", help="Optional hex-encoded salt (auto-generated via secrets if omitted)")
    kdf_p.add_argument(
        "--salt-bytes", type=int, default=DEFAULT_SALT_BYTES, help="Auto-generated salt size in bytes (default: 16)"
    )
    kdf_p.add_argument(
        "-i",
        "--iterations",
        type=int,
        default=DEFAULT_PBKDF2_ITERATIONS,
        help=f"PBKDF2 iteration count (default: {DEFAULT_PBKDF2_ITERATIONS})",
    )
    kdf_p.add_argument(
        "-a", "--algo", choices=SUPPORTED_ALGORITHMS, default="sha256", help="HMAC digest algorithm (default: sha256)"
    )
    kdf_p.add_argument("--dklen", type=int, default=None, help="Derived key length in bytes (default: digest length)")
    kdf_p.set_defaults(func=_handle_kdf)

    # 4. hmac
    hmac_p = subparsers.add_parser("hmac", help="Generate or verify an HMAC tag")
    hmac_src = hmac_p.add_mutually_exclusive_group(required=True)
    hmac_src.add_argument("-t", "--text", help="Message text to authenticate")
    hmac_src.add_argument("-f", "--file", help="File to authenticate")
    hmac_p.add_argument("-k", "--key", required=True, help="Shared secret key")
    hmac_p.add_argument(
        "-a", "--algo", choices=SUPPORTED_ALGORITHMS, default="sha256", help="Hash algorithm (default: sha256)"
    )
    hmac_p.add_argument("-v", "--verify", help="Expected HMAC hex digest to verify against")
    hmac_p.set_defaults(func=_handle_hmac)

    # 5. verify
    verify_p = subparsers.add_parser("verify", help="Verify file or text integrity against a known checksum")
    verify_src = verify_p.add_mutually_exclusive_group(required=True)
    verify_src.add_argument("-f", "--file", help="Path to file to verify")
    verify_src.add_argument("-t", "--text", help="Text string to verify")
    verify_p.add_argument("-c", "--checksum", required=True, help="Known expected hex checksum")
    verify_p.add_argument(
        "-a", "--algo", choices=SUPPORTED_ALGORITHMS, default="sha256", help="Hash algorithm (default: sha256)"
    )
    verify_p.set_defaults(func=_handle_verify)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
