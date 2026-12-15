"""Routes: / gallery, /a/<uid> and /<slug> viewers, /_/ API, /mcp."""

import logging
from html import escape
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.routing import Route

from . import api, auth, config, mcp
from .store import User, store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
for problem in config.problems():
    logging.warning("config: %s", problem)

STATIC = Path(__file__).parent / "static"
app = FastAPI(openapi_url=None, lifespan=lambda _: mcp.mcp.session_manager.run())
app.mount("/_/static", StaticFiles(directory=STATIC))
app.include_router(api.router)
app.include_router(mcp.router)
app.router.routes.append(Route("/mcp", mcp.Endpoint()))


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
                                "form-action 'self'")
    # Otherwise browsers may reuse private pages after logout.
    static = request.url.path.startswith("/_/static/")
    response.headers["Cache-Control"] = "no-cache" if static else "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


@app.get("/")
def index(user: User | None = Depends(auth.session_user)):
    return FileResponse(STATIC / "index.html") if user else RedirectResponse("/_/auth/login", 302)


@app.get("/a/{uid}")
def view(uid: str):
    return HTMLResponse((STATIC / "view.html").read_text("utf-8").replace("{{uid}}", escape(uid)))


@app.get("/{slug}")
def view_slug(slug: str):
    artifact = store.artifact_by_slug(slug)
    if artifact is None:
        raise HTTPException(404, "Not found.")
    return view(artifact.uid)
