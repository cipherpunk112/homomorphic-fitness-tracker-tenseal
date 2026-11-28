"""The untrusted service has only public keys and ciphertexts."""
import os
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import date, timedelta
from secrets import compare_digest
from typing import Annotated
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from fastapi import Depends, FastAPI, Header, HTTPException
from sqlalchemy import and_, select

from cloud_server.schema import keys, metadata, uploads, users
from common.bfv import load_public_context, load_scalar, sum_ciphertexts
from common.database import initialize_tables, open_database, upsert
from common.http import configure_http
from common.protocol import (
    EncryptedWeek, MAX_CIPHERTEXT_BYTES, MAX_PUBLIC_CONTEXT_BYTES, PublicKey,
    SignedUpload, Subtotal, decode, encode, valid_week_start, verify_upload_signature,
)


def create_app(*, database_url: str | None = None, service_token: str | None = None):
    def initialize(app):
        token = service_token if service_token is not None else os.getenv("SERVICE_TOKEN", "")
        if len(token) < 32 or not token.isascii() or not token.isalnum():
            raise RuntimeError("Set SERVICE_TOKEN to a random alphanumeric string (32+ characters)")
        db = open_database(database_url or os.environ["CLOUD_DATABASE_URL"])
        initialize_tables(db, metadata)
        app.state.db = db
        app.state.service_token = token

    @asynccontextmanager
    async def lifespan(app):
        yield
        if getattr(app.state, "ready", False):
            app.state.db.dispose()
            app.state.ready = False

    app = FastAPI(title="Fitness Tracker Cloud Server", lifespan=lifespan)
    configure_http(app, initialize)

    def authorize(authorization: Annotated[str | None, Header()] = None):
        supplied = (authorization or "").encode("utf-8")
        required = f"Bearer {app.state.service_token}".encode("ascii")
        if not compare_digest(supplied, required):
            raise HTTPException(401, "Service credentials required")

    protected = [Depends(authorize)]

    @app.get("/health")
    def health():
        with app.state.db.connect() as connection:
            connection.execute(select(1))
        return {"status": "ok", "service": "cloud"}

    @app.put("/v1/users/{user_id}/keys", dependencies=protected)
    def publish_key(user_id: UUID, body: PublicKey):
        owner = str(user_id)
        try:
            public_context = decode(body.context, maximum=MAX_PUBLIC_CONTEXT_BYTES)
            signing_public_key = decode(body.signing_public_key, maximum=32, length=32)
            load_public_context(public_context)
        except (RuntimeError, ValueError) as error:
            raise HTTPException(422, "Invalid public context or signing key") from error

        with app.state.db.begin() as connection:
            statement = upsert(connection, users).values(user_id=owner, active_version=body.version)
            activated = connection.execute(statement.on_conflict_do_update(
                index_elements=[users.c.user_id],
                set_={"active_version": body.version},
                where=users.c.active_version <= body.version,
            ).returning(users.c.active_version)).scalar_one_or_none()
            if activated is None:
                raise HTTPException(409, "This key version has been retired")

            statement = upsert(connection, keys).values(
                user_id=owner, version=body.version, public_context=public_context,
                signing_public_key=signing_public_key,
            )
            inserted = connection.execute(statement.on_conflict_do_nothing().returning(
                keys.c.version
            )).scalar_one_or_none()
            if inserted is None:
                existing = connection.execute(select(keys).where(
                    keys.c.user_id == owner, keys.c.version == body.version
                )).mappings().one()
                if (existing["public_context"] != public_context
                        or existing["signing_public_key"] != signing_public_key):
                    raise HTTPException(409, "Key version already registered with different material")

        return {"version": body.version}

    @app.post("/v1/users/{user_id}/steps", status_code=201, dependencies=protected)
    def upload(user_id: UUID, body: SignedUpload):
        owner = str(user_id)
        try:
            ciphertext = decode(body.ciphertext, maximum=MAX_CIPHERTEXT_BYTES)
            signature = decode(body.signature, maximum=64, length=64)
        except ValueError as error:
            raise HTTPException(422, "Invalid ciphertext or signature encoding") from error

        with app.state.db.begin() as connection:
            # Serialize uploads with activation for this owner. Recheck which
            # key is active after waiting for a concurrent rotation to finish.
            active = connection.execute(users.update().where(
                users.c.user_id == owner, users.c.active_version == body.version
            ).values(active_version=body.version).returning(users.c.active_version)).scalar_one_or_none()
            if active is None:
                raise HTTPException(409, "This key version is not active")

            key = connection.execute(select(keys).where(
                keys.c.user_id == owner, keys.c.version == body.version
            )).mappings().one()
            try:
                verify_upload_signature(
                    key["signing_public_key"], signature, user_id, body.version,
                    body.day, body.nonce, ciphertext,
                )
            except (InvalidSignature, ValueError) as error:
                raise HTTPException(403, "Upload signature verification failed") from error

            try:
                load_scalar(load_public_context(key["public_context"]), ciphertext)
            except (RuntimeError, ValueError) as error:
                raise HTTPException(422, "Invalid encrypted daily step count") from error

            statement = upsert(connection, uploads).values(
                user_id=owner, day=body.day, version=body.version, nonce=str(body.nonce),
                ciphertext=ciphertext, signature=signature,
            )
            inserted = connection.execute(statement.on_conflict_do_nothing().returning(
                uploads.c.day
            )).scalar_one_or_none()
            if inserted is None:
                raise HTTPException(409, "A step count already exists for this date or nonce")

        return {"day": body.day, "version": body.version}

    @app.get("/v1/users/{user_id}/weekly/{week_start}", dependencies=protected)
    def weekly_total(user_id: UUID, week_start: date) -> EncryptedWeek:
        if not valid_week_start(week_start):
            raise HTTPException(422, "Use a Monday followed by six valid calendar dates")

        week_end = week_start + timedelta(days=6)
        query = select(
            uploads.c.version, uploads.c.day, uploads.c.ciphertext, keys.c.public_context,
        ).select_from(uploads.join(keys, and_(
            uploads.c.user_id == keys.c.user_id, uploads.c.version == keys.c.version,
        ))).where(
            uploads.c.user_id == str(user_id), uploads.c.day.between(week_start, week_end),
        ).order_by(uploads.c.version, uploads.c.day)

        with app.state.db.connect() as connection:
            rows = connection.execute(query).mappings().all()

        groups = defaultdict(list)
        for row in rows:
            groups[row["version"]].append(row)

        subtotals = []
        for version, group in groups.items():
            context = load_public_context(group[0]["public_context"])
            encrypted = sum_ciphertexts(context, [row["ciphertext"] for row in group])
            subtotals.append(Subtotal(
                version=version, days=[row["day"] for row in group], ciphertext=encode(encrypted)
            ))
        return EncryptedWeek(week_start=week_start, subtotals=subtotals)

    return app


app = create_app()
