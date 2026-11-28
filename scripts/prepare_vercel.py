"""Prepare two independent Vercel project roots from the canonical source."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy" / "vercel"


def service_files(service: str) -> dict[Path, bytes]:
    package = "client_app" if service == "client" else "cloud_server"
    result = {}
    for name in (package, "common"):
        for path in sorted((ROOT / name).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                result[path.relative_to(ROOT)] = path.read_bytes()

    requirements = (ROOT / "requirements-cloud.txt").read_text()
    if service == "client":
        requirements += "\n".join(
            line for line in (ROOT / "requirements.txt").read_text().splitlines()
            if not line.startswith("-r ")
        ) + "\n"
    result[Path("requirements.txt")] = requirements.encode()
    result[Path(".python-version")] = (ROOT / ".python-version").read_bytes()
    result[Path("app.py")] = f"from {package}.main import app\n".encode()
    settings = {
        "$schema": "https://openapi.vercel.sh/vercel.json",
        "framework": "fastapi",
        "functions": {"app.py": {"maxDuration": 60}},
    }
    result[Path("vercel.json")] = (json.dumps(settings, indent=2) + "\n").encode()
    return result


def write_or_check(service: str, check: bool):
    target = DEPLOY / service
    intended = service_files(service)
    existing = {
        path.relative_to(target)
        for path in target.rglob("*")
        if path.is_file()
        and not {"__pycache__", ".vercel", ".venv"}.intersection(path.parts)
        and not path.name.startswith(".env")
        and path.suffix != ".sqlite3"
    }
    if check:
        absent_or_changed = [
            name for name, data in intended.items()
            if not (target / name).is_file() or (target / name).read_bytes() != data
        ]
        if absent_or_changed or existing - intended.keys():
            raise SystemExit(f"Vercel {service} directory is out of date. Run python scripts/prepare_vercel.py")
        return
    for name in existing - intended.keys():
        if name.parts[0] not in {"client_app", "cloud_server", "common"}:
            raise SystemExit(f"Unexpected file in generated directory: {target / name}")
        (target / name).unlink()
    for name, data in intended.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Verify generated files without changing them")
    args = parser.parse_args()
    for service in ("cloud", "client"):
        write_or_check(service, args.check)
        print(f"{service}: {'verified' if args.check else 'prepared'}")


if __name__ == "__main__":
    main()
