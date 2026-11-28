from datetime import date, timedelta
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import inspect, select

from client_app.crypto import encrypt_daily, unlock_key
from client_app.schema import accounts, keys
from cloud_server.schema import keys as cloud_keys, uploads
from common.bfv import load_public_context
from common.protocol import encode, upload_message
from conftest import TOKEN

PASSWORD = "demo password 2026"
PASSPHRASE = "demo encryption passphrase 2026"
MONDAY = date(2026, 11, 23)
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def register(http, username="saim_team"):
    response = http.post("/api/register", json={
        "username": username, "password": PASSWORD, "passphrase": PASSPHRASE,
    })
    assert response.status_code == 201, response.text
    assert "HttpOnly" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"
    return {"X-CSRF-Token": response.json()["csrf_token"]}


def daily(http, headers, offset=0, steps=100_000, **changes):
    return http.post("/api/steps", headers=headers, json={
        "day": (MONDAY + timedelta(days=offset)).isoformat(), "steps": steps,
        "passphrase": PASSPHRASE, **changes,
    })


def weekly(http, headers, **changes):
    return http.post(f"/api/weekly/{MONDAY.isoformat()}", headers=headers, json={
        "passphrase": PASSPHRASE, **changes,
    })


def test_full_week_and_cloud_storage_boundary(api):
    http, cloud_http, client, cloud = api
    assert http.get("/health").json() == {"status": "ok", "service": "client"}
    assert cloud_http.get("/health").status_code == 200
    headers = register(http)
    assert weekly(http, headers).json()["average"] is None

    for offset in range(7):
        response = daily(http, headers, offset)
        assert response.status_code == 201, response.text
    assert daily(http, headers).status_code == 409

    result = weekly(http, headers)
    assert result.status_code == 200, result.text
    assert result.json() == {
        "week_start": MONDAY.isoformat(),
        "days": [(MONDAY + timedelta(days=i)).isoformat() for i in range(7)],
        "days_logged": 7, "total": 700_000, "average": 100_000.0,
    }

    with client.state.db.connect() as connection:
        account = connection.execute(select(accounts)).mappings().one()
        key = connection.execute(select(keys)).mappings().one()
        assert account["password_hash"].startswith("$argon2id$")
        assert key["wrapped"] != key["public_context"]
    with cloud.state.db.connect() as connection:
        assert all(name.startswith("cloud_") for name in inspect(connection).get_table_names())
        assert len(connection.execute(select(uploads.c.ciphertext)).all()) == 7
        context = connection.execute(select(cloud_keys.c.public_context)).scalar_one()
        assert not load_public_context(context).has_secret_key()

    path = f"/v1/users/{account['user_id']}/weekly/{MONDAY}"
    assert cloud_http.get(path).status_code == 401
    result = cloud_http.get(path, headers=AUTH).json()
    assert set(result["subtotals"][0]) == {"version", "days", "ciphertext"}


def test_auth_validation_and_user_isolation(api):
    http, _, _, _ = api
    assert http.get("/api/session").status_code == 401
    headers = register(http)
    assert daily(http, {}).status_code == 403
    response = daily(http, headers, steps=100_001)
    assert response.status_code == 422 and "100001" not in response.text
    assert daily(http, headers, steps="100").status_code == 422
    assert daily(http, headers, passphrase="definitely the wrong phrase").status_code == 403
    assert daily(http, headers, steps=6_420).status_code == 201

    assert http.post("/api/logout", headers=headers).status_code == 204
    assert http.get("/api/session").status_code == 401
    other = register(http, "another_team")
    assert weekly(http, other).json()["days_logged"] == 0
    assert http.post("/api/login", json={"username": "saim_team", "password": "incorrect password"}).status_code == 401
    reply = http.post("/api/login", json={"username": "SAIM_TEAM", "password": PASSWORD})
    assert reply.status_code == 200
    new_headers = {"X-CSRF-Token": http.get("/api/session").json()["csrf_token"]}
    assert daily(http, headers, offset=1).status_code == 403
    assert weekly(http, new_headers).json()["average"] == 6_420.0


def test_signed_upload_replay_and_metadata_binding(api):
    http, cloud, trusted, _ = api
    headers = register(http)
    assert daily(http, headers, offset=0, steps=10).status_code == 201
    with trusted.state.db.connect() as connection:
        record = connection.execute(select(keys)).mappings().one()

    user_id = UUID(record["user_id"])
    context, signer = unlock_key(user_id, record, PASSPHRASE)
    ciphertext = encrypt_daily(context, 42)
    nonce = uuid4()
    day = MONDAY + timedelta(days=1)

    def payload(day):
        signature = signer.sign(upload_message(user_id, 1, day, nonce, ciphertext))
        return {
            "day": day.isoformat(), "version": 1, "nonce": str(nonce),
            "ciphertext": encode(ciphertext), "signature": encode(signature),
        }

    path = f"/v1/users/{user_id}/steps"
    envelope = payload(day)
    tampered = {**envelope, "day": (day + timedelta(days=1)).isoformat()}
    assert cloud.post(path, json=tampered, headers=AUTH).status_code == 403
    assert cloud.post(path, json=envelope, headers=AUTH).status_code == 201
    assert cloud.post(path, json=envelope, headers=AUTH).status_code == 409
    assert cloud.post(path, json=payload(day + timedelta(days=2)), headers=AUTH).status_code == 409


def test_rotate_revoke_and_decrypt_both_versions(api):
    http, cloud, trusted, _ = api
    headers = register(http)
    assert daily(http, headers, steps=4_000).status_code == 201
    unlock = {"passphrase": PASSPHRASE}
    rotate = {**unlock, "expected_version": 1}
    assert http.post("/api/keys/1/revoke", json=unlock, headers=headers).status_code == 409
    for _ in range(2):
        reply = http.post("/api/keys/rotate", json=rotate, headers=headers)
        assert reply.status_code == 200 and reply.json() == {"active_version": 2}
    assert daily(http, headers, offset=1, steps=6_000).status_code == 201
    assert http.post("/api/keys/1/revoke", json=unlock, headers=headers).status_code == 200
    assert http.get("/api/keys").json()["keys"] == [
        {"version": 1, "status": "revoked"}, {"version": 2, "status": "active"},
    ]
    with trusted.state.db.connect() as connection:
        old = connection.execute(select(keys).where(keys.c.version == 1)).mappings().one()
    stale = cloud.put(f"/v1/users/{old['user_id']}/keys", headers=AUTH, json={
        "version": 1, "context": encode(old["public_context"]),
        "signing_public_key": encode(old["signing_public_key"]),
    })
    assert stale.status_code == 409
    result = weekly(http, headers).json()
    assert result["days_logged"] == 2
    assert result["total"] == 10_000 and result["average"] == 5_000.0


def test_database_survives_new_app_instance(database_urls):
    from client_app.main import create_app as trusted_app
    from cloud_server.main import create_app as cloud_app

    client_url, cloud_url = database_urls
    for first_run in (True, False):
        with TestClient(cloud_app(database_url=cloud_url, service_token=TOKEN)) as server:
            app = trusted_app(
                database_url=client_url, cloud_http=server, service_token=TOKEN, secure_cookies=False
            )
            with TestClient(app) as http:
                if first_run:
                    headers = register(http)
                    assert daily(http, headers, steps=12_345).status_code == 201
                else:
                    login = http.post("/api/login", json={"username": "saim_team", "password": PASSWORD})
                    headers = {"X-CSRF-Token": login.json()["csrf_token"]}
                    assert weekly(http, headers).json()["total"] == 12_345
