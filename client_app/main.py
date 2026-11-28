"""Trusted API used by the browser. Plaintext is handled only here."""
import os
import time
from contextlib import asynccontextmanager
from datetime import date
from typing import Annotated
from uuid import UUID, uuid4

import httpx
from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, Header, HTTPException, Path, Request, Response
from sqlalchemy import select

from client_app.auth import (
    LOGIN_IP_ATTEMPTS, LOGIN_USER_ATTEMPTS, PASSWORDS, Identity, check_csrf,
    check_password, client_ip, cookie_name, current_identity, rate_limit, start_session,
)
from client_app.cloud import Cloud
from client_app.crypto import create_key_material, decrypt_total, encrypt_daily, unlock_key
from client_app.lab import CASES
from client_app.pages import attach_pages
from client_app.trace import ciphertext_info, read_encrypted_week, week_info
from client_app.models import DailySteps, Login, Registration, Rotate, Unlock
from client_app.schema import accounts, keys, metadata, sessions
from common.bfv import MAX_DAILY_STEPS
from common.database import initialize_tables, open_database, upsert
from common.http import configure_http
from common.runtime import hosted_on_vercel
from common.protocol import (
    SignedUpload, encode, upload_message, valid_week_start,
)


def read_key(connection, user_id: UUID, version: int):
    return connection.execute(select(keys).where(
        keys.c.user_id == str(user_id), keys.c.version == version
    )).mappings().one_or_none()


def open_private_key(user_id: UUID, row, passphrase: str):
    try:
        return unlock_key(user_id, row, passphrase)
    except InvalidTag as error:
        raise HTTPException(403, "Incorrect key passphrase") from error


def create_app(
    *, database_url: str | None = None, cloud_http=None,
    service_token: str | None = None, secure_cookies: bool | None = None,
):
    def initialize(app):
        token = service_token if service_token is not None else os.getenv("SERVICE_TOKEN", "")
        if len(token) < 32 or not token.isascii() or not token.isalnum():
            raise RuntimeError("Set SERVICE_TOKEN to a random alphanumeric string (32+ characters)")
        cookie_security = secure_cookies
        if cookie_security is None:
            cookie_security = os.getenv("SECURE_COOKIES", "true").lower() != "false"
        cloud_url = os.getenv("CLOUD_BASE_URL", "http://127.0.0.1:8001")
        if hosted_on_vercel() and (not cookie_security or not cloud_url.startswith("https://")):
            raise RuntimeError("Vercel requires Secure cookies and an HTTPS CLOUD_BASE_URL")

        db = open_database(database_url or os.environ["CLIENT_DATABASE_URL"])
        initialize_tables(db, metadata)
        http = cloud_http if cloud_http is not None else httpx.Client(
            base_url=cloud_url, timeout=httpx.Timeout(30, connect=5), trust_env=False,
        )
        app.state.db = db
        app.state.secure_cookies = cookie_security
        app.state.cloud = Cloud(http, token)
        app.state.invalid_login_hash = PASSWORDS.hash(str(uuid4()))

    @asynccontextmanager
    async def lifespan(app):
        yield
        if getattr(app.state, "ready", False):
            if cloud_http is None:
                app.state.cloud.http.close()
            app.state.db.dispose()
            app.state.ready = False

    app = FastAPI(title="Fitness Tracker Client App", lifespan=lifespan)
    configure_http(app, initialize)
    attach_pages(app)

    Session = Annotated[Identity, Depends(current_identity)]

    def protected_session(session: Session, csrf: Annotated[str | None, Header(alias="X-CSRF-Token")] = None):
        check_csrf(session, csrf)
        return session

    Protected = Annotated[Identity, Depends(protected_session)]

    def account_session(user_id: UUID, username: str, version: int, response: Response):
        csrf = start_session(app.state.db, user_id, response, app.state.secure_cookies)
        return {"username": username, "active_version": version, "csrf_token": csrf}

    @app.get("/health")
    def health():
        with app.state.db.connect() as connection:
            connection.execute(select(1))
        return {"status": "ok", "service": "client"}

    @app.post("/api/register", status_code=201)
    def register(body: Registration, request: Request, response: Response):
        username = body.username.lower()
        ip_address = client_ip(request)
        rate_limit(app.state.db, "register", ip_address, 8)
        password = body.password.get_secret_value()
        passphrase = body.passphrase.get_secret_value()
        if password == passphrase:
            raise HTTPException(422, "Choose a separate key passphrase")

        user_id = uuid4()
        material = create_key_material(user_id, 1, passphrase)
        password_hash = PASSWORDS.hash(password)
        with app.state.db.begin() as connection:
            statement = upsert(connection, accounts).values(
                user_id=str(user_id), username=username, password_hash=password_hash, active_version=1
            )
            inserted = connection.execute(statement.on_conflict_do_nothing().returning(
                accounts.c.user_id
            )).scalar_one_or_none()
            if inserted is None:
                raise HTTPException(409, "Username already in use")
            connection.execute(keys.insert().values(**material))
        return account_session(user_id, username, 1, response)

    @app.post("/api/login")
    def login(body: Login, request: Request, response: Response):
        username = body.username.lower()
        ip_address = client_ip(request)
        rate_limit(app.state.db, "login-ip", ip_address, LOGIN_IP_ATTEMPTS)
        rate_limit(app.state.db, "login-user", username, LOGIN_USER_ATTEMPTS)
        with app.state.db.connect() as connection:
            row = connection.execute(
                select(accounts).where(accounts.c.username == username)
            ).mappings().one_or_none()

        password_hash = row["password_hash"] if row else app.state.invalid_login_hash
        verified = check_password(password_hash, body.password.get_secret_value())
        if not verified or row is None:
            raise HTTPException(401, "Invalid username or password")
        return account_session(UUID(row["user_id"]), username, row["active_version"], response)

    @app.get("/api/session")
    def session_status(session: Session):
        return {
            "username": session.username, "active_version": session.active_version,
            "csrf_token": session.csrf_token,
        }

    @app.post("/api/logout", status_code=204)
    def logout(session: Protected, response: Response):
        with app.state.db.begin() as connection:
            connection.execute(sessions.delete().where(sessions.c.token_hash == session.token_hash))
        secure = app.state.secure_cookies
        response.delete_cookie(cookie_name(secure), secure=secure, httponly=True, samesite="strict")

    @app.post("/api/steps", status_code=201)
    def upload_steps(body: DailySteps, session: Protected, include_trace: bool = False):
        rate_limit(app.state.db, "steps", str(session.user_id), 20)
        with app.state.db.connect() as connection:
            key = read_key(connection, session.user_id, session.active_version)
        context, signing_key = open_private_key(session.user_id, key, body.passphrase.get_secret_value())
        ciphertext = encrypt_daily(context, body.steps)
        nonce = uuid4()
        signature = signing_key.sign(
            upload_message(session.user_id, key["version"], body.day, nonce, ciphertext)
        )
        envelope = SignedUpload(
            version=key["version"], day=body.day, nonce=nonce,
            ciphertext=encode(ciphertext), signature=encode(signature),
        )
        app.state.cloud.publish_key(session.user_id, key)
        app.state.cloud.upload(session.user_id, envelope)
        result = {"day": body.day, "version": key["version"]}
        if include_trace:
            result["ciphertext"] = ciphertext_info(ciphertext, envelope.ciphertext)
        return result

    @app.get("/api/weekly/{week_start}/encrypted")
    def encrypted_week(week_start: date, session: Session):
        rate_limit(app.state.db, "encrypted-week", str(session.user_id), 15)
        days, groups = read_encrypted_week(app.state.cloud, session.user_id, week_start)
        return week_info(week_start, days, groups)

    @app.post("/api/weekly/{week_start}")
    def weekly_total(week_start: date, body: Unlock, session: Protected, include_trace: bool = False):
        if not valid_week_start(week_start):
            raise HTTPException(422, "Use a Monday followed by six valid calendar dates")
        rate_limit(app.state.db, "weekly", str(session.user_id), 15)
        passphrase = body.passphrase.get_secret_value()
        with app.state.db.connect() as connection:
            active = read_key(connection, session.user_id, session.active_version)
        context, _signing = open_private_key(session.user_id, active, passphrase)
        days, groups = read_encrypted_week(app.state.cloud, session.user_id, week_start)

        total = 0
        for subtotal, ciphertext in groups:
            group_context = context
            if subtotal.version != active["version"]:
                with app.state.db.connect() as connection:
                    archived = read_key(connection, session.user_id, subtotal.version)
                if archived is None:
                    raise HTTPException(502, "Cloud returned an unknown key version")
                group_context, _signing = open_private_key(session.user_id, archived, passphrase)

            try:
                part = decrypt_total(group_context, ciphertext)
            except (RuntimeError, ValueError) as error:
                raise HTTPException(502, "Cloud returned an invalid encrypted subtotal") from error
            if not 0 <= part <= len(subtotal.days) * MAX_DAILY_STEPS:
                raise HTTPException(502, "Decrypted subtotal is outside the allowable range")
            total += part
        count = len(days)
        result = {
            "week_start": week_start, "days": days, "days_logged": count,
            "total": total, "average": total / count if count else None,
        }
        if include_trace:
            result["encrypted_subtotals"] = week_info(week_start, days, groups)["encrypted_subtotals"]
        return result

    @app.post("/api/lab/{case_id}")
    def run_lab_case(case_id: str, request: Request):
        case = CASES.get(case_id)
        if not case:
            raise HTTPException(404, "Lab exercise not found")
        ip_address = client_ip(request)
        rate_limit(app.state.db, "lab", ip_address, 30)
        return case.run()

    @app.get("/api/keys")
    def list_keys(session: Session):
        with app.state.db.connect() as connection:
            active = connection.execute(select(accounts.c.active_version).where(
                accounts.c.user_id == str(session.user_id)
            )).scalar_one()
            rows = connection.execute(select(keys.c.version, keys.c.revoked_at).where(
                keys.c.user_id == str(session.user_id)
            ).order_by(keys.c.version)).mappings().all()
        return {
            "active_version": active,
            "keys": [
                {
                    "version": row["version"],
                    "status": (
                        "active" if row["version"] == active
                        else "revoked" if row["revoked_at"] is not None
                        else "retired"
                    ),
                }
                for row in rows
            ],
        }

    @app.post("/api/keys/rotate")
    def rotate_key(body: Rotate, session: Protected):
        rate_limit(app.state.db, "rotate", str(session.user_id), 5)
        passphrase = body.passphrase.get_secret_value()
        owner = str(session.user_id)
        old = body.expected_version
        current = session.active_version
        if current not in (old, old + 1):
            raise HTTPException(409, "Key version changed. Refresh before rotating")
        if old == 2_147_483_647:
            raise HTTPException(409, "Key version limit reached")

        with app.state.db.connect() as connection:
            current_key = read_key(connection, session.user_id, current)
        open_private_key(session.user_id, current_key, passphrase)
        new_version = old + 1
        if current == old:
            material = create_key_material(session.user_id, new_version, passphrase)
            with app.state.db.begin() as connection:
                changed = connection.execute(accounts.update().where(
                    accounts.c.user_id == owner, accounts.c.active_version == old
                ).values(active_version=new_version).returning(accounts.c.user_id)).scalar_one_or_none()
                if changed is not None:
                    connection.execute(keys.insert().values(**material))

        with app.state.db.connect() as connection:
            latest = connection.execute(select(accounts.c.active_version).where(
                accounts.c.user_id == owner
            )).scalar_one()
            new_key = read_key(connection, session.user_id, new_version)
        if latest != new_version or new_key is None:
            raise HTTPException(409, "Key version changed. Refresh before rotating")
        # Persist first so that a timeout after cloud activation can be retried
        # with the same expected version and exactly the same key material.
        app.state.cloud.publish_key(session.user_id, new_key)
        return {"active_version": new_version}

    @app.post("/api/keys/{version}/revoke")
    def revoke_key(version: Annotated[int, Path(ge=1, le=2_147_483_647)], body: Unlock, session: Protected):
        rate_limit(app.state.db, "revoke", str(session.user_id), 5)
        with app.state.db.connect() as connection:
            active = read_key(connection, session.user_id, session.active_version)
            target = read_key(connection, session.user_id, version)
        if target is None:
            raise HTTPException(404, "Key version not found")
        if version == active["version"]:
            raise HTTPException(409, "Rotate the active key before revoking it")
        open_private_key(session.user_id, active, body.passphrase.get_secret_value())
        app.state.cloud.publish_key(session.user_id, active)
        with app.state.db.begin() as connection:
            connection.execute(keys.update().where(
                keys.c.user_id == str(session.user_id), keys.c.version == version,
                keys.c.revoked_at.is_(None),
            ).values(revoked_at=int(time.time())))
        return {"version": version, "status": "revoked"}

    return app


app = create_app()
