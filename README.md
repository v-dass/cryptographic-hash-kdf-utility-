# Cryptographic Hash & Key Derivation Utility

> **CodeNova Cybersecurity Internship (Batch 02) — Task 1**  
> A Python CLI cryptographic utility demonstrating secure hashing (**SHA-256**, **SHA-512**), CSPRNG salt generation (**`secrets`**), key derivation (**PBKDF2-HMAC**), **HMAC** authentication, and checksum integrity verification.

---

## Features

- **Standard Cryptographic Hashing (`hash`)**: Computes SHA-256 and SHA-512 digests for UTF-8 text strings or files (using 64 KiB chunked streaming for memory efficiency on large files).
- **CSPRNG Salt Generator (`salt`)**: Generates cryptographically secure random salts using Python's `secrets.token_bytes()`.
- **Key Derivation (`kdf`)**: Derives keys using `hashlib.pbkdf2_hmac` with configurable salt, iteration counts (default `600,000` per OWASP guidance), digest algorithm (`sha256` / `sha512`), and derived key length (`--dklen`).
- **HMAC Generation & Verification (`hmac`)**: Produces and verifies HMAC-SHA256 / HMAC-SHA512 tags against a shared secret using constant-time comparison (`hmac.compare_digest`).
- **Integrity Verification Mode (`verify`)**: Compares computed file or text digests against a known checksum string to detect corruption or tampering, returning non-zero exit status (`2`) on mismatch.
- **Zero External Dependencies**: Built strictly with the Python 3 standard library (`hashlib`, `hmac`, `secrets`, `argparse`).

---

## Tech Stack

- **Language**: Python 3.10+
- **Standard Library Modules**: `hashlib`, `hmac`, `secrets`, `argparse`, `pathlib`, `unittest`

---

## Setup & Installation

```bash
git clone <your-repo-url>
cd cryptographic-hash-kdf-utility
python --version   # Requires Python 3.8+
```

No `pip install` or third-party packages are required.

---

## CLI Usage & Verification Examples

View the top-level help menu or subcommand help:

```bash
python crypto_util.py --help
python crypto_util.py kdf --help
```

### 1. Generate SHA-256 / SHA-512 Hashes

```bash
python crypto_util.py hash --text "abc" --algo sha256
```

Output:
```text
=== Cryptographic Hash Result ===
  Input Type  : Text
  Algorithm   : SHA256
  Byte Length : 3 bytes
  Digest      : ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

Hash a file:
```bash
python crypto_util.py hash --file README.md --algo sha512
```

### 2. Generate a Cryptographically Secure Salt

```bash
python crypto_util.py salt --bytes 16
```

Output:
```text
=== CSPRNG Salt Generated (secrets module) ===
  Length     : 16 bytes (128 bits)
  Salt (Hex) : ed76a1932cdfc371344d620d7058c9d0
```

### 3. Derive a Key with PBKDF2-HMAC

```bash
python crypto_util.py kdf --password "CorrectHorseBatteryStaple" --salt 73616c74 --iterations 600000
```

Output:
```text
=== PBKDF2 Key Derivation Result ===
  KDF         : PBKDF2-HMAC-SHA256
  Iterations  : 600,000
  Salt Source : User-supplied
  Salt (Hex)  : 73616c74
  Key Length  : 32 bytes (256 bits)
  Derived Key : 806125749b899df247dc9cb736b57845b45f8f58ea83e16dbaaf2741f0e4dfe0
```

Omit `--salt` to automatically generate a fresh 16-byte CSPRNG salt via `secrets`.

### 4. Generate and Verify an HMAC

```bash
python crypto_util.py hmac --text "what do ya want for nothing?" --key "Jefe" --algo sha256 --verify 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
```

Output:
```text
=== HMAC Verification Result ===
  Algorithm     : HMAC-SHA256
  Target        : Text message
  HMAC Digest   : 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
  Expected HMAC : 5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843
  Verification  : VALID (Authentic & Unmodified)
```

### 5. Verify File Integrity Against a Known Checksum

```bash
python crypto_util.py verify --file path/to/file.bin --checksum <expected_sha256_hex> --algo sha256
```

Returns exit code `0` on `MATCH` and exit code `2` on `MISMATCH`.

---

## Security Principles Explained

### Collision Resistance
A cryptographic hash function $H$ maps arbitrary-length data to a fixed-size digest and must satisfy three core security properties:
1. **Preimage Resistance (One-wayness)**: Given a digest $h$, it is computationally infeasible to find an input $m$ such that $H(m) = h$.
2. **Second-Preimage Resistance**: Given an input $m_1$, it is infeasible to find a different input $m_2 \neq m_1$ with $H(m_2) = H(m_1)$.
3. **Collision Resistance**: It is infeasible to find *any* two distinct inputs $m_1 \neq m_2$ such that $H(m_1) = H(m_2)$.

Legacy hashes such as MD5 and SHA-1 suffer from practical collision attacks and must not be used for integrity verification or digital signatures. **SHA-256** (128-bit collision resistance) and **SHA-512** (256-bit collision resistance) remain NIST-approved standards in FIPS 180-4.

### Salting & Key Stretching (PBKDF2)
Unsalted hashes of passwords are vulnerable to **rainbow table** lookups and simultaneous multi-target cracking because identical passwords produce identical digests.
- **Salting**: Combining each password with a unique, unpredictable random value generated from a Cryptographically Secure Pseudo-Random Number Generator (`secrets.token_bytes`) ensures identical passwords produce completely different derived keys and forces an attacker to crack each target individually. (Note: `random` is a Mersenne Twister PRNG and is **not** safe for security salts; `secrets` uses OS entropy).
- **Key Stretching (PBKDF2)**: Fast hashes like raw SHA-256 can be brute-forced at billions of guesses per second on GPUs. PBKDF2 applies HMAC iteratively (e.g., `600,000` rounds for SHA-256) to intentionally increase the computational cost per guess.

### Constant-Time Comparison
Both `verify` and `hmac --verify` use `hmac.compare_digest()` rather than `==` so comparison time does not leak how many leading characters matched (mitigating timing side-channel attacks).

---

## Running the Test Suite

The test suite verifies outputs against official **NIST FIPS 180-4** (SHA-256 / SHA-512), **RFC 4231** (HMAC-SHA256 / HMAC-SHA512), and **RFC 6070 / 7914** (PBKDF2-HMAC-SHA256) test vectors, plus CSPRNG salt uniqueness and file corruption detection:

```bash
python -m unittest discover -s tests -v
```
