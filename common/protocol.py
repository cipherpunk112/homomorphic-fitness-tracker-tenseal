"""JSON wire models and the signed upload format used by both services."""
import base64
import binascii
import json
from datetime import date
from hashlib import sha256
from typing import Annotated
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, field_validator

from common.bfv import DAYS_PER_WEEK

# Limits include room for the measured SEAL serialization at degree 8192.
# Seven base64-encoded daily ciphertexts still fit in one Vercel response.
MAX_CIPHERTEXT_BYTES = 460_000
MAX_PUBLIC_CONTEXT_BYTES = 700_000
Version = Annotated[int, Field(strict=True, ge=1, le=2_147_483_647)]
CiphertextText = Annotated[str, Field(min_length=4, max_length=613_336)]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


def encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def decode(value: str, *, maximum: int, length: int | None = None) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Invalid base64") from error
    if not 0 < len(raw) <= maximum or (length is not None and len(raw) != length):
        raise ValueError("Unexpected binary payload size")
    return raw


class PublicKey(Model):
    version: Version
    context: Annotated[str, Field(min_length=4, max_length=933_336)]
    signing_public_key: Annotated[str, Field(min_length=44, max_length=44)]


class SignedUpload(Model):
    version: Version
    day: date
    nonce: UUID
    ciphertext: CiphertextText
    signature: Annotated[str, Field(min_length=88, max_length=88)]

    @field_validator("nonce")
    @classmethod
    def require_random_uuid(cls, value: UUID) -> UUID:
        if value.version != 4:
            raise ValueError("Use a version 4 UUID")
        return value


class Subtotal(Model):
    version: Version
    days: list[date] = Field(min_length=1, max_length=DAYS_PER_WEEK)
    ciphertext: CiphertextText


class EncryptedWeek(Model):
    week_start: date
    subtotals: list[Subtotal] = Field(max_length=DAYS_PER_WEEK)


def upload_message(user_id: UUID, version: int, day: date, nonce: UUID, ciphertext: bytes) -> bytes:
    fields = ["fitness-upload-v1", str(user_id), version, day.isoformat(), str(nonce),
              sha256(ciphertext).hexdigest()]
    return json.dumps(fields, separators=(",", ":")).encode("ascii")


def verify_upload_signature(
    public_key: bytes, signature: bytes, user_id: UUID, version: int,
    day: date, nonce: UUID, ciphertext: bytes,
) -> None:
    Ed25519PublicKey.from_public_bytes(public_key).verify(
        signature, upload_message(user_id, version, day, nonce, ciphertext)
    )


def valid_week_start(value: date) -> bool:
    return value.weekday() == 0 and value.toordinal() <= date.max.toordinal() - 6
