from threading import Lock

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool


def configure_http(app, initialize):
    lock = Lock()

    def ensure_ready():
        with lock:
            if not getattr(app.state, "ready", False):
                initialize(app)
                app.state.ready = True

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError):
        # Default validation errors can include the submitted secrets or step count.
        issues = [{"loc": error["loc"], "type": error["type"]} for error in exc.errors()]
        return JSONResponse({"detail": issues}, status_code=422)

    @app.middleware("http")
    async def no_store(request: Request, call_next):
        # Some ASGI hosts start serving requests without a lifespan event.
        if not getattr(app.state, "ready", False):
            await run_in_threadpool(ensure_ready)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response
