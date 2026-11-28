from pathlib import Path
from subprocess import run
from sys import executable

import pytest

from common.database import open_database
from common.runtime import hosted_on_vercel


def test_generated_service_roots_are_current():
    root = Path(__file__).resolve().parents[1]
    run([executable, "scripts/prepare_vercel.py", "--check"], cwd=root, check=True)
    cloud = root / "deploy" / "vercel" / "cloud"
    assert (cloud / "app.py").read_text().strip() == "from cloud_server.main import app"
    assert not (cloud / "client_app").exists()
    assert "argon2-cffi" not in (cloud / "requirements.txt").read_text()


def test_vercel_requires_persistent_database(monkeypatch, tmp_path):
    url = f"sqlite:///{tmp_path / 'client.sqlite3'}"
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    assert hosted_on_vercel()
    with pytest.raises(ValueError, match="PostgreSQL"):
        open_database(url)
    monkeypatch.setenv("VERCEL_ENV", "development")
    engine = open_database(url)
    engine.dispose()


def test_app_is_same_origin(api):
    client, cloud, _, _ = api
    headers = {
        "Origin": "https://another-origin.example",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type",
    }
    for http, path in [(client, "/api/login"), (cloud, "/v1/users/example/steps")]:
        result = http.options(path, headers=headers)
        assert "access-control-allow-origin" not in result.headers


def test_vercel_ip_selection(monkeypatch):
    from starlette.requests import Request
    from client_app.auth import client_ip

    request = Request({
        "type": "http", "headers": [(b"x-forwarded-for", b"203.0.113.8")],
        "client": ("127.0.0.1", 1234),
    })
    monkeypatch.delenv("VERCEL", raising=False)
    assert client_ip(request) == "127.0.0.1"
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    assert client_ip(request) == "203.0.113.8"
