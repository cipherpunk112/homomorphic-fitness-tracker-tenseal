from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag

from client_app.crypto import (
    create_key_material, decrypt_total, encrypt_daily, encrypt_packed_week,
    new_context, unlock_key,
)
from common.bfv import (
    MAX_DAILY_STEPS, MAX_WEEKLY_STEPS, load_public_context, load_scalar,
    sum_ciphertexts, sum_packed_week,
)
from common.protocol import MAX_CIPHERTEXT_BYTES, MAX_PUBLIC_CONTEXT_BYTES


def test_public_only_sum_at_maximum():
    client = new_context()
    public_bytes = client.serialize(save_secret_key=False, save_relin_keys=False)
    server = load_public_context(public_bytes)
    assert not server.has_secret_key()
    assert len(public_bytes) < MAX_PUBLIC_CONTEXT_BYTES

    daily = [encrypt_daily(client, MAX_DAILY_STEPS) for _ in range(7)]
    assert len(set(daily)) == 7
    assert all(len(item) < MAX_CIPHERTEXT_BYTES for item in daily)
    encrypted_total = sum_ciphertexts(server, daily)
    assert decrypt_total(client, encrypted_total) == MAX_WEEKLY_STEPS
    with pytest.raises(ValueError):
        load_scalar(server, encrypted_total).decrypt()
    with pytest.raises(ValueError):
        load_public_context(client.serialize(save_secret_key=True))


@pytest.mark.parametrize("steps", [-1, 100_001, 2.5, True, "500"])
def test_daily_values_rejected(steps):
    with pytest.raises(ValueError):
        encrypt_daily(None, steps)


def test_private_bundle_binds_owner_version_and_passphrase():
    owner = uuid4()
    material = create_key_material(owner, 2, "a distinct key passphrase")
    context, signer = unlock_key(owner, material, "a distinct key passphrase")
    assert context.has_secret_key()
    assert signer.public_key().public_bytes_raw() == material["signing_public_key"]
    assert decrypt_total(context, encrypt_daily(context, 0)) == 0
    with pytest.raises(InvalidTag):
        unlock_key(uuid4(), material, "a distinct key passphrase")
    with pytest.raises(InvalidTag):
        unlock_key(owner, {**material, "version": 1}, "a distinct key passphrase")
    with pytest.raises(InvalidTag):
        unlock_key(owner, material, "incorrect passphrase")


def test_local_packed_sum_with_galois_keys():
    client = new_context(packed=True)
    public = load_public_context(client.serialize(save_secret_key=False, save_relin_keys=False))
    ciphertext = encrypt_packed_week(client, [0, 1, 5, 14, 59, 99_999, 100_000])
    assert public.has_galois_keys()
    assert decrypt_total(client, sum_packed_week(public, ciphertext)) == 200_078
