"""Private-key operations. This module only runs on the trusted Client App."""
import os
from uuid import UUID

import tenseal as ts
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from common.bfv import (
    DAYS_PER_WEEK,
    MAX_DAILY_STEPS,
    PLAIN_MODULUS,
    POLY_MODULUS_DEGREE,
    load_scalar,
)


def new_context(*, degree: int = POLY_MODULUS_DEGREE, packed: bool = False):
    context = ts.context(
        ts.SCHEME_TYPE.BFV,
        poly_modulus_degree=degree,
        plain_modulus=PLAIN_MODULUS,
        n_threads=1,
    )
    if packed:
        context.generate_galois_keys()
    return context


def encrypt_daily(context, steps: int) -> bytes:
    if type(steps) is not int or not 0 <= steps <= MAX_DAILY_STEPS:
        raise ValueError("Step count must be an integer between 0 and 100,000")
    return ts.bfv_vector(context, [steps]).serialize()


def encrypt_packed_week(context, steps: list[int]) -> bytes:
    """Optional packing for local experiments with Galois keys."""
    if not 1 <= len(steps) <= DAYS_PER_WEEK:
        raise ValueError("Expected between one and seven days")
    if any(type(value) is not int or not 0 <= value <= MAX_DAILY_STEPS for value in steps):
        raise ValueError("Step counts must be integers between 0 and 100,000")
    return ts.bfv_vector(context, steps).serialize()


def decrypt_total(context, ciphertext: bytes) -> int:
    return load_scalar(context, ciphertext).decrypt()[0]


def derive_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase.encode("utf-8"))


def bundle_aad(user_id: UUID, version: int) -> bytes:
    return f"fitness-private-key-v1/{user_id}/{version}".encode("ascii")


def create_key_material(user_id: UUID, version: int, passphrase: str) -> dict:
    context = new_context()
    signing_key = Ed25519PrivateKey.generate()
    public_context = context.serialize(
        save_secret_key=False, save_galois_keys=False, save_relin_keys=False
    )
    private_context = context.serialize(
        save_secret_key=True, save_galois_keys=False, save_relin_keys=False
    )
    salt = os.urandom(16)
    nonce = os.urandom(12)
    private_bundle = signing_key.private_bytes_raw() + private_context
    wrapped = AESGCM(derive_key(passphrase, salt)).encrypt(
        nonce, private_bundle, bundle_aad(user_id, version)
    )
    return {
        "user_id": str(user_id),
        "version": version,
        "public_context": public_context,
        "signing_public_key": signing_key.public_key().public_bytes_raw(),
        "salt": salt,
        "wrap_nonce": nonce,
        "wrapped": wrapped,
    }


def unlock_key(user_id: UUID, row, passphrase: str):
    private_bundle = AESGCM(derive_key(passphrase, row["salt"])).decrypt(
        row["wrap_nonce"], row["wrapped"], bundle_aad(user_id, row["version"])
    )
    signing_key = Ed25519PrivateKey.from_private_bytes(private_bundle[:32])
    return ts.context_from(private_bundle[32:], n_threads=1), signing_key
