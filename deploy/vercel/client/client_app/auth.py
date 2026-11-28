import hashlib
import secrets
import time
from dataclasses import dataclass
from ipaddress import ip_address
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import HTTPException, Request, Response
from sqlalchemy import case, select

from client_app.schema import accounts, limits, sessions
from common.database import upsert
from common.protocol import encode
from common.runtime import hosted_on_vercel

SESSION_SECONDS = 60 * 60 * 8
RATE_WINDOW_SECONDS = 60
LOGIN_USER_ATTEMPTS = 10
LOGIN_IP_ATTEMPTS = 25
PASSWORDS = PasswordHasher(time_cost=2, memory_cost=19_456, parallelism=1)


@dataclass(frozen=True)
class Identity:
    user_id: UUID
    username: str
    active_version: int
    token_hash: str
    csrf_hash: str
    csrf_token: str


def client_ip(request: Request) -> str:
    # Vercel replaces X-Forwarded-For with the platform-observed address.
    # Local and Docker deployments use the ASGI peer address.
    if hosted_on_vercel():
        forwarded = request.headers.get("x-forwarded-for", "")
        try:
            return str(ip_address(forwarded.strip()))
        except ValueError:
            pass
    return request.client.host if request.client else "unknown"


def digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def check_password(encoded: str, supplied: str) -> bool:
    try:
        return PASSWORDS.verify(encoded, supplied)
    except VerificationError:
        return False


def rate_limit(db, scope: str, identifier: str, maximum: int, *, now: int | None = None):
    instant = int(time.time()) if now is None else now
    window = instant // RATE_WINDOW_SECONDS
    bucket = digest(f"{scope}/{identifier}")
    with db.begin() as connection:
        base = upsert(connection, limits).values(bucket=bucket, window=window, attempts=1)
        statement = base.on_conflict_do_update(
            index_elements=[limits.c.bucket],
            set_={
                "window": case((limits.c.window < window, window), else_=limits.c.window),
                "attempts": case(
                    (limits.c.window < window, 1), else_=limits.c.attempts + 1
                ),
            },
        ).returning(limits.c.attempts)
        attempts = connection.execute(statement).scalar_one()
    if attempts > maximum:
        raise HTTPException(429, "Too many requests. Try again shortly", headers={"Retry-After": "60"})


def cookie_name(secure: bool) -> str:
    return "__Host-fitness_session" if secure else "fitness_session"


def csrf_for(token: str) -> str:
    return encode(hashlib.sha256(f"fitness-csrf-v1/{token}".encode("ascii")).digest())


def start_session(db, user_id: UUID, response: Response, secure: bool) -> str:
    token = secrets.token_urlsafe(32)
    csrf = csrf_for(token)
    now = int(time.time())
    with db.begin() as connection:
        connection.execute(sessions.delete().where(sessions.c.expires_at <= now))
        connection.execute(sessions.insert().values(
            token_hash=digest(token), csrf_hash=digest(csrf), user_id=str(user_id),
            expires_at=now + SESSION_SECONDS,
        ))
    response.set_cookie(
        cookie_name(secure), token, max_age=SESSION_SECONDS, path="/",
        httponly=True, secure=secure, samesite="strict",
    )
    return csrf


def current_identity(request: Request) -> Identity:
    token = request.cookies.get(cookie_name(request.app.state.secure_cookies), "")
    if len(token) != 43 or not token.isascii():
        raise HTTPException(401, "Sign in first")

    with request.app.state.db.connect() as connection:
        row = connection.execute(select(
            accounts.c.user_id, accounts.c.username, accounts.c.active_version,
            sessions.c.token_hash, sessions.c.csrf_hash,
        ).select_from(sessions.join(accounts)).where(
            sessions.c.token_hash == digest(token), sessions.c.expires_at > int(time.time())
        )).mappings().one_or_none()
    if row is None:
        raise HTTPException(401, "Sign in first")
    return Identity(
        user_id=UUID(row["user_id"]), username=row["username"],
        active_version=row["active_version"], token_hash=row["token_hash"],
        csrf_hash=row["csrf_hash"], csrf_token=csrf_for(token),
    )


def check_csrf(identity: Identity, csrf: str | None):
    if not csrf or len(csrf) != 44 or not secrets.compare_digest(identity.csrf_hash, digest(csrf)):
        raise HTTPException(403, "A valid X-CSRF-Token header is required")
