"""Repeatable checks over fixed examples, with no access to user data or external targets."""
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import date
from statistics import median
from time import perf_counter_ns
from typing import Callable
from uuid import UUID

import tenseal as ts
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from sqlalchemy import create_engine

from client_app.auth import LOGIN_USER_ATTEMPTS, RATE_WINDOW_SECONDS, rate_limit
from client_app.crypto import decrypt_total, encrypt_daily, new_context
from client_app.schema import limits
from client_app.trace import ciphertext_info
from common.bfv import (
    MAX_DAILY_STEPS, PLAIN_MODULUS, load_public_context, load_scalar, sum_ciphertexts,
)
from common.protocol import encode, upload_message, verify_upload_signature

SAMPLE_STEPS = 7_425
SAMPLE_USER = UUID("151ffe3e-0218-4424-8bf6-94bfb69c53b4")
SAMPLE_DAY = date(2026, 11, 23)
SAMPLE_NONCE = UUID("ad284737-c09b-4714-8ecb-50ab5d45cd21")


@dataclass(frozen=True)
class Exercise:
    title: str
    description: str
    icon: str
    run: Callable[[], dict]


def outcome(before: str, after: str, summary: str, passed: bool) -> dict:
    return {"before": before, "after": after, "summary": summary, "passed": passed}


def public_context(private):
    return load_public_context(private.serialize(
        save_secret_key=False, save_galois_keys=False, save_relin_keys=False,
    ))


def database_inspection():
    private = new_context()
    public = public_context(private)
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE sample_rows (kind TEXT PRIMARY KEY, content)")
        db.executemany("INSERT INTO sample_rows VALUES (?, ?)", [
            ("plain", SAMPLE_STEPS), ("encrypted", encrypt_daily(private, SAMPLE_STEPS)),
        ])
        rows = dict(db.execute("SELECT kind, content FROM sample_rows"))
    ciphertext = rows["encrypted"]
    prefix = ciphertext_info(ciphertext, encode(ciphertext))["preview"]
    try:
        decrypt_total(public, ciphertext)
    except ValueError:
        blocked = True
    else:
        blocked = False
    return outcome(
        f"Plaintext row: steps = {rows['plain']:,}",
        f"Encrypted row: {prefix}\nPublic-context decryption: {'blocked' if blocked else 'unexpected success'}",
        "The Cloud Server can see the date and key version. Recovering the step count requires the secret key.",
        blocked,
    )


def signature_check():
    context = new_context()
    original = encrypt_daily(context, SAMPLE_STEPS)
    different_fixture = encrypt_daily(context, 8_175)
    public_bfv = public_context(context)
    parseable = sum(load_scalar(public_bfv, item).size() == 1 for item in (original, different_fixture))
    signer = Ed25519PrivateKey.generate()
    message = upload_message(SAMPLE_USER, 1, SAMPLE_DAY, SAMPLE_NONCE, original)
    signature = signer.sign(message)
    public = signer.public_key().public_bytes_raw()
    verify_upload_signature(public, signature, SAMPLE_USER, 1, SAMPLE_DAY, SAMPLE_NONCE, original)
    try:
        verify_upload_signature(public, signature, SAMPLE_USER, 1, SAMPLE_DAY, SAMPLE_NONCE,
                                different_fixture)
    except InvalidSignature:
        blocked = True
    else:
        blocked = False
    return outcome(
        f"Format-only check: {parseable} of 2 sample ciphertexts parse as a daily count.",
        "Original signed fixture: accepted\nDifferent fixture with the original signature: "
        + ("rejected" if blocked else "unexpected success"),
        "Ed25519 binds the submitted ciphertext to the user, day, key version and nonce.",
        blocked and parseable == 2,
    )


def replay_check():
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE uploads (day TEXT NOT NULL, nonce TEXT NOT NULL)")
        fixture = ((str(SAMPLE_DAY), str(SAMPLE_NONCE)),) * 2
        db.executemany("INSERT INTO uploads VALUES (?, ?)", fixture)
        unprotected_count = db.execute("SELECT count(*) FROM uploads").fetchone()[0]
        db.execute("DELETE FROM uploads")
        db.execute("CREATE UNIQUE INDEX date_guard ON uploads(day)")
        db.execute("CREATE UNIQUE INDEX nonce_guard ON uploads(nonce)")
        db.execute("INSERT INTO uploads VALUES (?, ?)", fixture[0])
        blocked = []
        for day, nonce in (
            fixture[1],
            ("2026-11-24", str(SAMPLE_NONCE)),
            (str(SAMPLE_DAY), "0a6679fc-6752-48e1-b736-ff9fceffd774"),
        ):
            try:
                db.execute("INSERT INTO uploads VALUES (?, ?)", (day, nonce))
            except sqlite3.IntegrityError:
                blocked.append(True)
            else:
                blocked.append(False)
    return outcome(
        f"The two identical submissions produce {unprotected_count} rows.",
        f"Rejected {sum(blocked)} of 3 repeats: exact copy, reused nonce and reused date.",
        "The app enforces a unique date and a unique nonce per user, including across key rotations.",
        all(blocked),
    )


def bounds_check():
    private = new_context()
    public = public_context(private)
    unsafe_daily = 150_000
    unchecked = ts.bfv_vector(private, [unsafe_daily]).serialize()
    decoded = decrypt_total(private, sum_ciphertexts(public, [unchecked] * 7))
    capped = encrypt_daily(private, MAX_DAILY_STEPS)
    verified = decrypt_total(private, sum_ciphertexts(public, [capped] * 7))
    try:
        encrypt_daily(private, unsafe_daily)
    except ValueError:
        blocked = True
    else:
        blocked = False
    try:
        public_context(new_context(degree=4096))
    except ValueError:
        wrong_parameters_blocked = True
    else:
        wrong_parameters_blocked = False
    return outcome(
        f"Unchecked total: {unsafe_daily * 7:,}\nBFV decoded total: {decoded:,}",
        f"150,000-step input: {'rejected' if blocked else 'unexpected success'}\n"
        f"Maximum allowed week: {verified:,}\nWrong BFV parameters: "
        + ("rejected" if wrong_parameters_blocked else "unexpected success"),
        f"BFV uses modulus {PLAIN_MODULUS:,}. The app keeps the weekly total below half that modulus "
        "so it decodes as a nonnegative value.",
        blocked and wrong_parameters_blocked
        and decoded == unsafe_daily * 7 - PLAIN_MODULUS and verified == MAX_DAILY_STEPS * 7,
    )


def equal_value_check():
    private = new_context()
    public = public_context(private)
    reference = encrypt_daily(private, SAMPLE_STEPS)
    candidates = (6_000, SAMPLE_STEPS, 9_000)
    plaintext_matches = sum(value == SAMPLE_STEPS for value in candidates)
    encrypted_matches = sum(encrypt_daily(public, value) == reference for value in candidates)
    return outcome(
        f"Plaintext equality: {plaintext_matches} of 3 candidates match.",
        f"Ciphertext equality: {encrypted_matches} of 3 candidates match.",
        "BFV encryption uses randomness. Even the same input encrypted under the same public key produces distinct ciphertexts.",
        plaintext_matches == 1 and encrypted_matches == 0,
    )


def login_limit():
    arrivals = LOGIN_USER_ATTEMPTS + 2
    database = create_engine("sqlite://")
    permitted = 0
    try:
        limits.create(database)
        for _ in range(arrivals):
            try:
                rate_limit(database, "lab-account", "sample-account", LOGIN_USER_ATTEMPTS, now=0)
            except HTTPException as error:
                if error.status_code != 429:
                    raise
            else:
                permitted += 1
    finally:
        database.dispose()
    return outcome(
        f"With no per-account limit, all {arrivals} sample requests reach password verification.",
        f"In one {RATE_WINDOW_SECONDS}-second window: {permitted} processed · {arrivals - permitted} rate limited.",
        "This runs the app's rate limiter against a temporary database and a fixed clock. The sign-in API also limits requests per IP.",
        permitted == LOGIN_USER_ATTEMPTS and arrivals - permitted == 2,
    )


def compare_timing():
    steps = [6_720, 8_000, 4_500, 10_000, 5_200, 7_010, 4_870]
    private = new_context()
    public = public_context(private)
    encrypted = [encrypt_daily(private, day) for day in steps]
    plain_ns, encrypted_ns = [], []
    for _ in range(7):
        start = perf_counter_ns()
        plain_total = sum(steps)
        plain_ns.append(perf_counter_ns() - start)
        start = perf_counter_ns()
        encrypted_total = sum_ciphertexts(public, encrypted)
        encrypted_ns.append(perf_counter_ns() - start)
    recovered = decrypt_total(private, encrypted_total)
    return outcome(
        f"Plaintext sum: {median(plain_ns) / 1_000:.2f} µs median",
        f"Encrypted sum: {median(encrypted_ns) / 1_000:.2f} µs median",
        f"Both paths returned {plain_total:,} for the same sample week. The BFV figure includes ciphertext loading and "
        "serialization. The timings describe this run's local computation.",
        recovered == plain_total,
    )


CASES = {
    "database": Exercise("Database inspection", "See what a cloud database reader can learn from a row.", "database", database_inspection),
    "signature": Exercise("Ciphertext tampering", "Check whether a signature still verifies for a different ciphertext.", "shield-check", signature_check),
    "replay": Exercise("Replay and duplicates", "Compare repeated submissions with and without database constraints.", "copy", replay_check),
    "bounds": Exercise("Integer overflow", "See how the daily cap keeps a weekly total inside BFV’s signed range.", "triangle-alert", bounds_check),
    "equality": Exercise("Guess by encryption", "Compare a known ciphertext with fresh encryptions of sample guesses.", "fingerprint", equal_value_check),
    "login": Exercise("Login rate limiting", "See what happens to repeated sign-in requests within a fixed window.", "lock-keyhole", login_limit),
    "timing": Exercise("Timing comparison", "Measure plain addition and encrypted addition over the same seven counts.", "timer", compare_timing),
}
