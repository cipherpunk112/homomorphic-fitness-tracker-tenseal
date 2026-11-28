import os
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import make_conninfo
from sqlalchemy.engine import make_url

from client_app.main import create_app as create_client
from cloud_server.main import create_app as create_cloud

TOKEN = "IntegrationTestToken000000000000000000000000"


@pytest.fixture
def database_urls(tmp_path):
    postgres = os.environ.get("TEST_POSTGRES_URL")
    if not postgres:
        yield tuple(f"sqlite:///{tmp_path / (name + '.sqlite3')}" for name in ("client", "cloud"))
        return

    names = [f"fitness_{uuid4().hex}" for _ in range(2)]
    with psycopg.connect(make_conninfo(postgres), autocommit=True) as admin:
        for name in names:
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            yield tuple(
                make_url(postgres).set(database=name).render_as_string(hide_password=False)
                for name in names
            )
        finally:
            for name in names:
                admin.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))


@pytest.fixture
def api(database_urls):
    client_url, cloud_url = database_urls
    cloud = create_cloud(database_url=cloud_url, service_token=TOKEN)
    with TestClient(cloud) as cloud_http:
        trusted = create_client(
            database_url=client_url, service_token=TOKEN, cloud_http=cloud_http,
            secure_cookies=False,
        )
        with TestClient(trusted) as http:
            yield http, cloud_http, trusted, cloud
