from pathlib import Path

from fastapi import Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from client_app.lab import CASES

WEB_ROOT = Path(__file__).parent / "web"


def attach_pages(app):
    templates = Jinja2Templates(directory=WEB_ROOT / "templates")
    app.mount("/assets", StaticFiles(directory=WEB_ROOT / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    def dashboard(request: Request):
        return templates.TemplateResponse(
            request, "dashboard.html", {"page": "dashboard", "title": "Activity overview"}
        )

    @app.get("/lab", include_in_schema=False)
    def attack_lab(request: Request):
        return templates.TemplateResponse(
            request, "lab.html", {"page": "lab", "title": "Attack Lab", "cases": CASES}
        )
