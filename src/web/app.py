from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from langchain_core.language_models import BaseChatModel

from src.web.history import init_db

_BASE_DIR = Path(__file__).parent


def create_app(
    data_dir: str,
    db_path: str,
    use_docker: bool = True,
    llm: BaseChatModel | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(title="Threat Hunter")

    # Configure templates and static files
    app.state.templates = Jinja2Templates(directory=str(_BASE_DIR / "templates"))
    app.mount("/static", StaticFiles(directory=str(_BASE_DIR / "static")), name="static")

    # Ensure data directory exists
    Path(data_dir).mkdir(parents=True, exist_ok=True)

    # Store config on app.state for access in route handlers
    app.state.data_dir = data_dir
    app.state.db_path = db_path
    app.state.use_docker = use_docker
    app.state.llm = llm

    # Check OPNsense configuration
    from src.web.opnsense_client import from_env as opnsense_from_env
    app.state.opnsense_configured = opnsense_from_env() is not None

    # Initialize database
    init_db(db_path)

    # Register routes
    from src.web.routes import router as page_router
    app.include_router(page_router)

    from src.web.sse import router as sse_router
    app.include_router(sse_router)

    return app
