#!/usr/bin/env python3
"""
C2 Configuration Decryptor for iApp/Dex2C Android InfoStealer ('OrangeSuper' Stream Cipher)

Description:
    Reverses the 4-stage custom stream cipher extracted from `activity.eventDispa()`
    to recover hardcoded Command-and-Control (C2) endpoints and AES-128-ECB keys
    from the obfuscated `assets/OrangeSuper` payload.

Algorithm Breakdown:
    1. Strip all whitespace (\s+) from the hex-encoded asset file.
    2. Parse pairs of hexadecimal characters into raw bytes.
    3. Apply rolling XOR and linear congruential subtraction:
       byte[i] = ((val ^ 109) - ((i * 7 + 19) & 0xFF)) & 0xFF
    4. Reverse the entire resulting byte array and decode as UTF-8.

Usage:
    python3 decode_orangesuper.py <path_to_OrangeSuper_file>
"""

import re
import sys
from pathlib import Path


def decrypt_orangesuper(raw_hex_text: str) -> str:
    """Decrypts the hex-encoded OrangeSuper configuration string."""
    cleaned_hex = re.sub(r"\s+", "", raw_hex_text)
    if len(cleaned_hex) % 2 != 0:
        raise ValueError("Invalid hex payload length: must be an even number of characters.")

    length = len(cleaned_hex) // 2
    decrypted_bytes = bytearray(length)

    for i in range(length):
        val = int(cleaned_hex[i * 2 : i * 2 + 2], 16)
        decrypted_bytes[i] = ((val ^ 109) - ((i * 7 + 19) & 0xFF)) & 0xFF

    decrypted_bytes.reverse()
    return decrypted_bytes.decode("utf-8", errors="replace").strip()


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: python3 {sys.argv[0]} <path_to_OrangeSuper>")
        sys.exit(1)

    target_file = Path(sys.argv[1])
    if not target_file.is_file():
        print(f"[!] Error: File not found -> {target_file}")
        sys.exit(1)

    raw_content = target_file.read_text(encoding="utf-8", errors="ignore")
    plaintext_config = decrypt_orangesuper(raw_content)

    print("[+] Decrypted C2 Configuration:")
    print(plaintext_config)


if __name__ == "__main__":
    main()
