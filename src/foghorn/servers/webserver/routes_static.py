from __future__ import annotations

from typing import Any, Dict

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from .http_helpers import guess_static_content_type, resolve_www_file


def _register_static_routes(
    app: FastAPI, web_cfg: Dict[str, Any], www_root: str, auth_dep: Any
) -> None:
    """Register index and static-file routes for the multi-page admin UI.

    Inputs:
      - app: FastAPI application instance.
      - web_cfg: Webserver configuration mapping.
      - www_root: Resolved www_root path from create_app.
      - auth_dep: FastAPI dependency for authentication (unused; kept for
        symmetry with other registration helpers).

    Outputs:
      - None (routes are registered on the app).

    Notes:
      - Serves ``/`` and ``/index.html`` from ``index.html`` when enabled.
      - Catch-all ``/{path:path}`` serves multi-page UI assets under www_root
        (``*.html``, ``js/``, ``assets/``, ``styles.css``, ``tokens.css``, etc.).
      - API routes registered earlier take precedence over the catch-all, so
        ``/config`` remains the YAML API while ``/config.html`` is static.
      - These routes are unauthenticated: www_root must contain public admin
        UI assets only, and symlinked files resolving outside www_root are
        rejected by ``resolve_www_file``.
    """

    index_enabled = bool(web_cfg.get("index", True))

    @app.get("/index.html", response_class=HTMLResponse)
    @app.get("/", response_class=HTMLResponse)
    async def index() -> FileResponse:
        """Serve html/index.html for root and index when enabled.

        Inputs: none
        Outputs: FileResponse when enabled and index.html exists; otherwise 404.
        """

        if not index_enabled:
            raise HTTPException(
                status_code=404,
                detail="index disabled",
            )

        www_root_local = getattr(app.state, "www_root", www_root)
        index_path = resolve_www_file(www_root_local, "index.html")
        if index_path is None:
            raise HTTPException(
                status_code=404,
                detail="index not found",
            )
        return FileResponse(
            index_path,
            media_type=guess_static_content_type(index_path),
        )

    @app.get("/{path:path}")
    async def static_www(path: str) -> Any:
        """Serve files from the project-level html/ directory when they exist.

        Inputs:
          - path: Requested path segment (e.g., ``config.html``, ``js/app.js``,
            ``assets/favicon.ico``, ``styles.css``).

        Outputs:
          - FileResponse when the file exists under html/, otherwise 404.
        """

        if not path:
            raise HTTPException(status_code=404, detail="not found")

        www_root_local = getattr(app.state, "www_root", www_root)
        candidate = resolve_www_file(www_root_local, path)
        if candidate is None:
            raise HTTPException(status_code=404, detail="not found")

        return FileResponse(
            candidate,
            media_type=guess_static_content_type(candidate),
        )
