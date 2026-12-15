"""Declarative per-route permissions, seeded on top of the identity layer.

Usage::

    @app.get("/a/{uid}", response_class=HTMLResponse)
    @permission(Permission.VIEW, resolve="uid")
    async def view_uid(request: Request, uid: str):
        meta = request.state.meta   # resolved + checked by the decorator
        ...

    @app.post("/a/{uid}/delete")
    @permission(Permission.OWNER)
    async def ui_delete(request: Request, uid: str): ...

    @app.get("/{slug}")
    @permission(Permission.VIEW, resolve="slug")
    async def view_short(request: Request, slug: str): ...

The decorator resolves the artifact from the request's path params (the
``resolve`` name, defaulting to ``uid``) FIRST, then checks the permission:

* ``Permission.VIEW`` — a **public** artifact is world-readable: anonymous
  visitors are admitted without any identity resolution (``request.state.user``
  is ``None``). A private artifact requires an authenticated, allowed user;
  anonymous callers get a 401 (the exception handler turns that into the
  /login redirect, so they return to the artifact after signing in).
* ``Permission.OWNER`` — identity is always required.

The resolved artifact is stashed on ``request.state.meta`` so the handler does
not re-resolve it. The short-name catch-all uses ``resolve="slug"`` and
renders the identical view as ``/a/{uid}`` — no redirect involved.

Note on decorator order: ``@app.get(...)`` must be ABOVE ``@permission(...)``,
so the route registers the permission-wrapped callable.

The group allow-list stays in the ``access_control`` middleware (it is an
app-level gate, not a per-route permission).
"""

from __future__ import annotations

import enum
from typing import Awaitable, Callable

from fastapi import Depends, HTTPException, Request

from . import artifacts as art
from .identity import Identity, IdentityResolver, Surface
from .store import Store, User


class Permission(enum.Enum):
    VIEW = "view"    # public artifact OR owner
    OWNER = "owner"  # only the artifact's owner


def permission(perm: Permission, resolve: str = "uid",
               surface: str | None = None) -> Callable:
    """Route decorator enforcing ``perm`` on an artifact identified by a path param.

    Args:
        perm: the Permission to enforce.
        resolve: name of the path param holding the artifact identifier
                 (``"uid"`` for /a/{uid} routes, ``"slug"`` for /{slug}).
        surface: optional identity surface to use (Surface.BROWSER / Surface.MCP).
                 Defaults to the browser surface (session cookie).
    """

    def decorator(fn: Callable[..., Awaitable]):
        async def auth_dep(request: Request) -> User | None:
            """Resolve the artifact, then check the caller against it.

            Order matters: the artifact's visibility is inspected BEFORE any
            identity is resolved, so a public artifact is servable to anonymous
            visitors and the access-control middleware's login gate does not
            hide it. The resolved artifact is stashed on request.state.meta.
            """
            app = request.app
            store: Store = app.state.store
            resolver: IdentityResolver = app.state.identity

            ident = (request.path_params.get(resolve) or "").strip()
            try:
                meta = art.resolve(store, ident)
            except art.ArtifactError:
                raise HTTPException(status_code=404, detail="Artifact not found")

            # Public artifacts are world-readable: no identity needed.
            if perm is Permission.VIEW and meta.visibility == "public":
                identity = _peek_identity(request, resolver, surface)
                request.state.meta = meta
                request.state.identity = identity
                request.state.user = identity.user if identity else None
                return request.state.user

            identity = await _resolve_identity(request, resolver, surface)
            if identity is None:
                raise HTTPException(status_code=401, detail="Not authenticated")
            user = identity.user

            # The access_control middleware publishes request.state.user for
            # wrong-group sessions on artifact-view paths (so ownership can be
            # attributed), but it does NOT enforce the allow-list there. The
            # decorator owns that check for everything non-public: a caller
            # outside the allowed groups may only ever see public artifacts.
            if not identity.is_allowed:
                raise HTTPException(status_code=403,
                                    detail="Your account is not a member of an allowed group.")

            if perm is Permission.VIEW and not art.can_view(meta, user):
                raise HTTPException(status_code=403, detail="This artifact is private.")
            if perm is Permission.OWNER and meta.owner_id != user.id:
                raise HTTPException(status_code=403,
                                    detail="Only the owner can perform this action.")

            request.state.meta = meta
            request.state.identity = identity
            request.state.user = user
            return user

        async def endpoint(request: Request, user: User | None = Depends(auth_dep)):
            """The function FastAPI actually registers: request + auth only.
            The handler gets the identifier back from request.path_params."""
            return await fn(request, **{resolve: request.path_params.get(resolve)})

        # NB: do NOT set __wrapped__ on `endpoint` — Python >= 3.13's
        # inspect.signature() follows it, which would make FastAPI inspect
        # the handler's signature and skip the auth dependency. `endpoint`
        # has no **kwargs, so FastAPI sees exactly (request, user).
        endpoint.__name__ = getattr(fn, "__name__", "route")
        endpoint.__doc__ = fn.__doc__
        return endpoint

    return decorator


async def _resolve_identity(request: Request, resolver: IdentityResolver, surface: str | None):
    """Resolve the caller for a permission check, honoring the route's surface."""
    # The access_control middleware already resolved a browser user.
    user = getattr(request.state, "user", None)
    if user is not None and surface in (None, Surface.BROWSER):
        return Identity(user=user, groups=user.groups, surface=Surface.BROWSER, method="session")

    if surface == Surface.MCP:
        return await resolver.resolve_mcp(request)

    return resolver.resolve_browser(request)


def _peek_identity(request: Request, resolver: IdentityResolver, surface: str | None):
    """Best-effort identity lookup for already-authorized (public) requests.

    Used only to decorate the page with 'who is signed in' affordances; never
    raises and never gates access. Returns None for anonymous visitors.
    """
    try:
        user = getattr(request.state, "user", None)
        if user is not None and surface in (None, Surface.BROWSER):
            return Identity(user=user, groups=user.groups, surface=Surface.BROWSER, method="session")
        if surface != Surface.MCP:
            return resolver.resolve_browser(request)
    except Exception:  # noqa: BLE001
        return None
    return None