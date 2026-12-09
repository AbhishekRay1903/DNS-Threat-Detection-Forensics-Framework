"""Confidentiality, integrity, and authentication helpers for the security module.

CIA mapping
-----------
* Confidentiality: Fernet (AES-128-CBC + HMAC) shared by Alice and Bob; also AES-CBC
  with a fixed IV when measuring confusion / diffusion / avalanche.
* Integrity: SHA-256 digests (pre-image, second pre-image, collision resistance).
* Authentication: RSA-PSS signatures over SHA-256.

Text security metrics use a *deterministic* AES-CBC path so avalanche is attributable
to the cipher, not to Fernet's random IV. The GUI encrypt/decrypt path still uses Fernet.
"""

from __future__ import annotations

import hashlib
import os
import time
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from PIL import Image

# Fixed lab key/IV for reproducible avalanche numbers (NOT a production secret).
_LAB_AES_KEY = hashlib.sha256(b"alice-bob-lab-aes-key").digest()[:16]
_LAB_AES_IV = b"ALICEBOBIV16BYTE"


def generate_fernet_key() -> bytes:
    return Fernet.generate_key()


def get_fernet(key: bytes) -> Fernet:
    return Fernet(key)


def encrypt_text(plaintext: str, key: bytes) -> dict[str, str]:
    token = get_fernet(key).encrypt(plaintext.encode("utf-8"))
    return {
        "plaintext": plaintext,
        "ciphertext_b64": token.decode("ascii"),
        "ciphertext_hex": token.hex(),
    }


def decrypt_text(token_b64: str, key: bytes) -> str:
    token = token_b64.encode("ascii")
    return get_fernet(key).decrypt(token).decode("utf-8")


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    return get_fernet(key).encrypt(data)


def decrypt_bytes(token: bytes, key: bytes) -> bytes:
    return get_fernet(key).decrypt(token)


def sha256_digest(data: bytes | str) -> dict[str, Any]:
    if isinstance(data, str):
        data = data.encode("utf-8")
    t0 = time.perf_counter()
    digest = hashlib.sha256(data).hexdigest()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "digest": digest,
        "generation_time_ms": round(elapsed_ms, 4),
        "input_bytes": len(data),
    }


HASH_CRITERIA = {
    "pre_image_resistance": (
        "Pre-image resistance: given digest H, it is infeasible to find any message M "
        "such that SHA-256(M) = H. The GUI never attempts a brute-force inversion; "
        "256-bit output implies ~2^256 work for a generic pre-image search."
    ),
    "second_pre_image_resistance": (
        "Second pre-image resistance: given a known message M1, it is infeasible to find "
        "a different M2 with SHA-256(M1) = SHA-256(M2). Changing even one bit of the "
        "lab text produces an unrelated digest (avalanche of the hash)."
    ),
    "collision_resistance": (
        "Collision resistance: it is infeasible to find any pair M1 != M2 with the same "
        "SHA-256 digest. Birthday-bound work is ~2^128, which is not practical here. "
        "This module demonstrates distinct digests for distinct inputs rather than "
        "searching for collisions."
    ),
}


def demonstrate_hash_criteria(text: str) -> dict[str, Any]:
    """Show the three SHA-256 criteria with concrete lab values (no brute force)."""
    base = sha256_digest(text)
    tweaked = text[:-1] + ("*" if not text.endswith("*") else "!") if text else "x"
    second = sha256_digest(tweaked)
    return {
        "original_text": text,
        "original_digest": base["digest"],
        "tweaked_text": tweaked,
        "tweaked_digest": second["digest"],
        "digests_differ": base["digest"] != second["digest"],
        "generation_time_ms": base["generation_time_ms"],
        "criteria": HASH_CRITERIA,
    }


def generate_rsa_keypair(key_size: int = 2048) -> dict[str, Any]:
    t0 = time.perf_counter()
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    public_key = private_key.public_key()
    pem_pub = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return {
        "private_key": private_key,
        "public_key": public_key,
        "public_pem": pem_pub,
        "generation_time_ms": round(elapsed_ms, 2),
        "key_size": key_size,
    }


def sign_text(private_key, text: str) -> dict[str, Any]:
    message = text.encode("utf-8")
    t0 = time.perf_counter()
    signature = private_key.sign(
        message,
        asym_padding.PSS(
            mgf=asym_padding.MGF1(hashes.SHA256()),
            salt_length=asym_padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    sign_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "signature_hex": signature.hex(),
        "signature_truncated": signature.hex()[:64] + "...",
        "signature_bytes": signature,
        "sign_time_ms": round(sign_ms, 4),
    }


def verify_signature(public_key, text: str, signature: bytes) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        public_key.verify(
            signature,
            text.encode("utf-8"),
            asym_padding.PSS(
                mgf=asym_padding.MGF1(hashes.SHA256()),
                salt_length=asym_padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        valid = True
        error = ""
    except Exception as exc:  # invalid signature or payload
        valid = False
        error = str(exc)
    verify_ms = (time.perf_counter() - t0) * 1000.0
    return {"valid": valid, "verify_time_ms": round(verify_ms, 4), "error": error}


def _pkcs7_pad(data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    return padder.update(data) + padder.finalize()


def aes_cbc_encrypt(data: bytes, key: bytes = _LAB_AES_KEY, iv: bytes = _LAB_AES_IV) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    padded = _pkcs7_pad(data)
    return encryptor.update(padded) + encryptor.finalize()


def shannon_entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256).astype(float)
    probs = counts[counts > 0] / len(data)
    return float(-(probs * np.log2(probs)).sum())


def _bit_hamming(a: bytes, b: bytes) -> tuple[int, int]:
    n = min(len(a), len(b))
    bits = 0
    for x, y in zip(a[:n], b[:n]):
        bits += (x ^ y).bit_count()
    bits += 8 * abs(len(a) - len(b))
    total = 8 * max(len(a), len(b), 1)
    return bits, total


def avalanche_effect(text: str) -> dict[str, float]:
    """Flip 1 bit of UTF-8 input; compare AES-CBC ciphertexts (fixed key/IV)."""
    data = text.encode("utf-8") or b"A"
    flipped = bytearray(data)
    flipped[0] ^= 0x01
    c1 = aes_cbc_encrypt(data)
    c2 = aes_cbc_encrypt(bytes(flipped))
    diff_bits, total_bits = _bit_hamming(c1, c2)
    n = max(len(c1), len(c2), 1)
    char_diff = sum(1 for x, y in zip(c1, c2) if x != y) + abs(len(c1) - len(c2))
    return {
        "avalanche_bit_pct": round(100.0 * diff_bits / total_bits, 2),
        "avalanche_char_pct": round(100.0 * char_diff / n, 2),
        "ideal_bit_pct": 50.0,
        "ideal_char_pct": 100.0,
    }


def analyze_text_security(text: str) -> dict[str, Any]:
    """Confusion (ciphertext entropy), diffusion, and avalanche for `text`."""
    data = text.encode("utf-8")
    ciphertext = aes_cbc_encrypt(data or b"A")
    confusion = shannon_entropy_bytes(ciphertext)
    # Diffusion: average avalanche across several single-bit flips
    samples = []
    payload = bytearray(data or b"ABCDE")
    for i in range(min(8, len(payload))):
        mutated = bytearray(payload)
        mutated[i] ^= 0x01
        c1 = aes_cbc_encrypt(bytes(payload))
        c2 = aes_cbc_encrypt(bytes(mutated))
        bits, total = _bit_hamming(c1, c2)
        samples.append(100.0 * bits / total)
    diffusion = round(float(np.mean(samples)) if samples else 0.0, 2)
    av = avalanche_effect(text)
    return {
        "confusion_entropy": round(confusion, 4),
        "confusion_max_bits": 8.0,
        "diffusion_index": diffusion,
        **av,
        "ciphertext_hex_preview": ciphertext[:32].hex(),
        "notes": (
            "Confusion ≈ ciphertext byte entropy (ideal ~8.0). "
            "Diffusion/avalanche ≈ bit-level output change after a 1-bit input flip "
            "(ideal ~50% bits, ~100% bytes with PKCS7-aligned AES blocks)."
        ),
    }


def measure_text_performance(text: str, key: bytes, rounds: int = 40) -> dict[str, Any]:
    payload = text.encode("utf-8") or b"performance-probe"
    f = get_fernet(key)
    # Warm-up
    token = f.encrypt(payload)
    f.decrypt(token)

    t0 = time.perf_counter()
    last = b""
    for _ in range(rounds):
        last = f.encrypt(payload)
    enc_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    for _ in range(rounds):
        f.decrypt(last)
    dec_s = time.perf_counter() - t1

    total_mb = (len(payload) * rounds) / (1024 * 1024)
    enc_ms = (enc_s / rounds) * 1000.0
    dec_ms = (dec_s / rounds) * 1000.0
    enc_speed = total_mb / enc_s if enc_s > 0 else 0.0
    dec_speed = total_mb / dec_s if dec_s > 0 else 0.0
    return {
        "rounds": rounds,
        "payload_bytes": len(payload),
        "encrypt_time_ms": round(enc_ms, 4),
        "decrypt_time_ms": round(dec_ms, 4),
        "encrypt_speed_mb_s": round(enc_speed, 4),
        "decrypt_speed_mb_s": round(dec_speed, 4),
    }


def build_performance_figure(perf: dict[str, Any]):
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.6))
    axes[0].bar(
        ["Encrypt", "Decrypt"],
        [perf["encrypt_time_ms"], perf["decrypt_time_ms"]],
        color=["#3498db", "#9b59b6"],
    )
    axes[0].set_title("Time (ms / operation)")
    axes[0].set_ylabel("Milliseconds")

    axes[1].bar(
        ["Encrypt", "Decrypt"],
        [perf["encrypt_speed_mb_s"], perf["decrypt_speed_mb_s"]],
        color=["#1abc9c", "#e67e22"],
    )
    axes[1].set_title("Throughput (MB/s)")
    axes[1].set_ylabel("MB/s")
    fig.suptitle("Fernet text performance")
    fig.tight_layout()
    return fig


def build_avalanche_figure(metrics: dict[str, Any]):
    fig, ax = plt.subplots(figsize=(7, 3.6))
    labels = ["Bit change %", "Char/byte change %"]
    observed = [metrics["avalanche_bit_pct"], metrics["avalanche_char_pct"]]
    ideal = [metrics["ideal_bit_pct"], metrics["ideal_char_pct"]]
    x = np.arange(len(labels))
    width = 0.35
    ax.bar(x - width / 2, observed, width, label="Observed", color="#e74c3c")
    ax.bar(x + width / 2, ideal, width, label="Ideal", color="#95a5a6")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Percent")
    ax.set_ylim(0, 110)
    ax.set_title("Avalanche effect (1-bit input flip)")
    ax.legend()
    fig.tight_layout()
    return fig


def ciphertext_preview_image(data: bytes, size: int = 128) -> Image.Image:
    arr = np.frombuffer(data, dtype=np.uint8)
    if arr.size == 0:
        arr = np.zeros(1, dtype=np.uint8)
    need = size * size
    if arr.size >= need:
        tile = arr[:need]
    else:
        reps = int(np.ceil(need / arr.size))
        tile = np.tile(arr, reps)[:need]
    return Image.fromarray(tile.reshape(size, size), mode="L")


def bytes_to_image(data: bytes) -> Image.Image:
    from io import BytesIO

    return Image.open(BytesIO(data)).convert("RGB")


def make_demo_image(width: int = 120, height: int = 80) -> Image.Image:
    img = Image.new("RGB", (width, height), (20, 40, 80))
    pixels = img.load()
    for x in range(width):
        for y in range(height):
            pixels[x, y] = ((x * 3) % 256, (y * 5) % 256, (x + y) % 256)
    return img
