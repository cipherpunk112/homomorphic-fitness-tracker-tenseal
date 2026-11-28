from test_services import MONDAY, PASSPHRASE, daily, register


def test_pages_and_bundled_assets(api):
    trusted, cloud, _, _ = api
    overview = trusted.get("/")
    assert overview.status_code == 200
    assert overview.headers["cache-control"] == "no-store"
    assert "Activity overview" in overview.text
    assert "What the server stores" in overview.text
    assert "/assets/app.js" in overview.text
    lab = trusted.get("/lab")
    assert lab.status_code == 200
    assert lab.text.count("data-lab-case=") == 7
    assert trusted.get("/assets/app.js").status_code == 200
    assert trusted.get("/assets/vendor/driver.js").status_code == 200
    assert cloud.get("/").status_code == 404
    assert cloud.get("/lab").status_code == 404


def test_crypto_trace_preserves_the_existing_api_contract(api):
    http, _, _, _ = api
    encrypted_path = f"/api/weekly/{MONDAY}/encrypted"
    assert http.get(encrypted_path).status_code == 401
    headers = register(http)
    assert http.get(encrypted_path).json()["encrypted_subtotals"] == []
    regular = daily(http, headers, offset=0, steps=0)
    assert set(regular.json()) == {"day", "version"}

    response = http.post("/api/steps?include_trace=true", headers=headers, json={
        "day": "2026-11-24", "steps": 8_500, "passphrase": PASSPHRASE,
    })
    assert response.status_code == 201
    snippet = response.json()["ciphertext"]
    assert snippet["bytes"] > 100_000
    assert "…" in snippet["preview"] and len(snippet["preview"]) <= 60

    encrypted = http.get(encrypted_path).json()
    assert encrypted["days_logged"] == 2
    assert encrypted["days"] == ["2026-11-23", "2026-11-24"]
    assert "total" not in encrypted and "average" not in encrypted
    assert len(encrypted["encrypted_subtotals"]) == 1
    assert encrypted["encrypted_subtotals"][0]["days_logged"] == 2

    decrypted = http.post(f"/api/weekly/{MONDAY}?include_trace=true", headers=headers,
                          json={"passphrase": PASSPHRASE}).json()
    assert decrypted["total"] == 8_500
    assert decrypted["average"] == 4_250.0
    assert decrypted["encrypted_subtotals"] == encrypted["encrypted_subtotals"]


def test_all_seven_lab_exercises_use_sample_fixtures(api):

    http, _, trusted, cloud = api
    cases = ("database", "signature", "replay", "bounds", "equality", "login", "timing")
    for case in cases:
        response = http.post(f"/api/lab/{case}")
        assert response.status_code == 200, response.text
        assert response.json()["passed"] is True, (case, response.json())
        assert response.json()["before"] and response.json()["after"]
    assert http.post("/api/lab/custom").status_code == 404
    with trusted.state.db.connect() as connection:
        rows = connection.exec_driver_sql("SELECT count(*) FROM client_accounts").scalar_one()
        assert rows == 0
    assert not getattr(cloud.state, "ready", False)


def test_live_login_rate_limiter(api, monkeypatch):
    from types import SimpleNamespace

    from client_app import auth

    http, _, _, _ = api
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: 1_700_000_000))
    credentials = {"username": "sample_unknown", "password": "sample wrong password"}
    for _ in range(auth.LOGIN_USER_ATTEMPTS):
        assert http.post("/api/login", json=credentials).status_code == 401
    assert http.post("/api/login", json=credentials).status_code == 429
