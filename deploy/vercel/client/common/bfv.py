"""Shared BFV parameters and public-only operations."""
import tenseal as ts
from tenseal.sealapi import Modulus

POLY_MODULUS_DEGREE = 8192
PLAIN_MODULUS = 1_769_473
MAX_DAILY_STEPS = 100_000
DAYS_PER_WEEK = 7
MAX_WEEKLY_STEPS = DAYS_PER_WEEK * MAX_DAILY_STEPS

# TenSEAL decodes signed integers. Even the maximum weekly total is
# below the halfway point at which the signed representation flips.
assert 2 * MAX_WEEKLY_STEPS < PLAIN_MODULUS
assert (PLAIN_MODULUS - 1) % (2 * POLY_MODULUS_DEGREE) == 0


def load_public_context(payload: bytes):
    context = ts.context_from(payload, n_threads=1)
    if not context.is_public() or not context.has_public_key():
        raise ValueError("The server requires a public-only BFV context")
    parameters = context.seal_context().data.key_context_data().parms()
    plain_modulus: Modulus = parameters.plain_modulus()
    if (parameters.scheme() != ts.SCHEME_TYPE.BFV.value
            or parameters.poly_modulus_degree() != POLY_MODULUS_DEGREE
            or plain_modulus.value() != PLAIN_MODULUS):
        raise ValueError("Unexpected BFV parameters")
    return context


def sum_packed_week(context, ciphertext: bytes) -> bytes:
    """Use Galois rotations to sum a packed week for the local benchmark."""
    vector = ts.bfv_vector_from(context, ciphertext)
    if not 1 <= vector.size() <= DAYS_PER_WEEK:
        raise ValueError("Expected between one and seven packed days")
    return vector.sum().serialize()


def load_scalar(context, payload: bytes):
    vector = ts.bfv_vector_from(context, payload)
    if vector.size() != 1:
        raise ValueError("Expected one encrypted step count")
    return vector


def sum_ciphertexts(context, ciphertexts: list[bytes]) -> bytes:
    if not 1 <= len(ciphertexts) <= DAYS_PER_WEEK:
        raise ValueError("Expected between one and seven ciphertexts")

    result = load_scalar(context, ciphertexts[0])
    for ciphertext in ciphertexts[1:]:
        result += load_scalar(context, ciphertext)
    return result.serialize()
