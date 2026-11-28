"""Check normal application functionality against a deployment you own."""
import argparse
import math
import secrets
from datetime import date, timedelta

import httpx

STEPS = [6_720, 8_000, 4_500, 10_000, 5_200, 7_010, 4_870]


def require(condition, message: str):
    if not condition:
        raise RuntimeError(message)


def json_response(response, operation: str):
    require(response.is_success, f"{operation}: HTTP {response.status_code}")
    return response.json()


def check_deployment(client_url: str, cloud_url: str):
    timeout = httpx.Timeout(90, connect=15)
    with httpx.Client(base_url=cloud_url, timeout=timeout, trust_env=False) as cloud:
        health = json_response(cloud.get("/health"), "Cloud health")
        require(health == {"status": "ok", "service": "cloud"}, "Wrong cloud service")

    username = "smoke_" + secrets.token_hex(6)
    password = secrets.token_urlsafe(24)
    passphrase = secrets.token_urlsafe(32)
    today = date.today()
    monday = today - timedelta(days=today.weekday() + 7)

    with httpx.Client(base_url=client_url, timeout=timeout, trust_env=False) as client:
        health = json_response(client.get("/health"), "Client health")
        require(health == {"status": "ok", "service": "client"}, "Wrong client service")
        dashboard = client.get("/")
        require(dashboard.is_success and "Activity overview" in dashboard.text, "Dashboard missing")
        require(client.get("/assets/app.js").is_success, "Static JavaScript missing")
        require(client.get("/lab").is_success, "Attack Lab page missing")
        registered = json_response(client.post("/api/register", json={
            "username": username, "password": password, "passphrase": passphrase,
        }), "Synthetic account registration")
        csrf = {"X-CSRF-Token": registered["csrf_token"]}
        for offset, steps in enumerate(STEPS):
            day = monday + timedelta(days=offset)
            saved = json_response(client.post("/api/steps?include_trace=true", headers=csrf, json={
                "day": day.isoformat(), "steps": steps, "passphrase": passphrase,
            }), f"Encrypted upload for {day}")
            require(saved["ciphertext"]["bytes"] > 0, "Ciphertext trace missing")

        path = f"/api/weekly/{monday}"
        encrypted = json_response(client.get(path + "/encrypted"), "Encrypted weekly sum")
        require(encrypted["days_logged"] == 7, "Wrong encrypted day count")
        require("total" not in encrypted and "average" not in encrypted, "Unexpected decrypted result")
        require(len(encrypted["encrypted_subtotals"]) == 1, "Wrong number of encrypted subtotals")
        decrypted = json_response(client.post(path, headers=csrf, json={
            "passphrase": passphrase,
        }), "Weekly decryption")
        require(decrypted["total"] == sum(STEPS), "Incorrect weekly total")
        require(math.isclose(decrypted["average"], sum(STEPS) / 7), "Incorrect weekly average")
        logout = client.post("/api/logout", headers=csrf)
        require(logout.status_code == 204, "Logout failed")

    print(f"PASS: seven encrypted days · total {sum(STEPS):,} · mean {sum(STEPS) / 7:.2f}")
    print(f"Synthetic account retained for this check: {username}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-url", required=True)
    parser.add_argument("--cloud-url", required=True)
    args = parser.parse_args()
    check_deployment(args.client_url, args.cloud_url)


if __name__ == "__main__":
    main()
