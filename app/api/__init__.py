"""Everything under /_/ except the static files."""

from fastapi import APIRouter

from .. import config
from . import artifacts, auth

router = APIRouter(prefix="/_")
router.include_router(auth.router)
router.include_router(artifacts.router)


@router.get("/healthz")
def healthz():
    problems = config.problems()
    return {"status": "degraded" if problems else "ok", "problems": problems}
