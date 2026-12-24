import logging
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import (
    analytics,
    applications,
    approvals,
    auth,
    documents,
    feedback,
    gateway,
    health,
    logs,
    settings as settings_route,
)
from app.config import get_settings
from app.database import Base, SessionLocal, check_database_health, engine
from app.models.entities import Application, ModelMetadata, User
from app.security.authentication import hash_password

logger = logging.getLogger("prompt_gateway")


def _seed_initial_records() -> None:
    """Create initial admin user and metadata safely if PostgreSQL is connected."""
    settings = get_settings()
    ok, err = check_database_health()
    if not ok:
        logger.warning("Database unavailable at startup (no silent SQLite fallback): %s", err)
        return

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if not db.query(User).filter(User.username == settings.DEFAULT_ADMIN_USERNAME).first():
            db.add(
                User(
                    username=settings.DEFAULT_ADMIN_USERNAME,
                    email=settings.DEFAULT_ADMIN_EMAIL,
                    password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                    role="ADMIN",
                    is_active=True,
                )
            )
        if not db.query(Application).filter(Application.app_id == "app_demo_client").first():
            db.add(
                Application(
                    app_id="app_demo_client",
                    name="Gateway Demo Client",
                    description="Default protected AI application for inline gateway testing.",
                    status="ACTIVE",
                    flag_mode=settings.DEFAULT_FLAG_MODE,
                )
            )
        if not db.query(ModelMetadata).first():
            db.add(
                ModelMetadata(
                    model_name=settings.ML_MODEL_NAME,
                    version="base-untrained",
                    framework="transformers/pytorch",
                    is_finetuned=False,
                    dataset_info="Run scripts/train_distilbert.py with a labelled dataset before enabling ML scoring.",
                    metrics_json={},
                )
            )
        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _seed_initial_records()
    yield


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title=cfg.APP_NAME,
        version=cfg.APP_VERSION,
        description="Reusable inline security middleware protecting LLM integrations against direct and indirect prompt injection.",
        openapi_url=f"{cfg.API_V1_PREFIX}/openapi.json",
        docs_url="/docs",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(Exception)
    async def safe_exception_handler(_req: Request, exc: Exception):
        logger.exception("Unhandled gateway error: %s", exc)
        return JSONResponse(status_code=500, content={"detail": "Internal security gateway error."})

    prefix = cfg.API_V1_PREFIX
    app.include_router(health.router, prefix=prefix)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(gateway.router, prefix=prefix)
    app.include_router(logs.router, prefix=prefix)
    app.include_router(approvals.router, prefix=prefix)
    app.include_router(documents.router, prefix=prefix)
    app.include_router(applications.router, prefix=prefix)
    app.include_router(analytics.router, prefix=prefix)
    app.include_router(feedback.router, prefix=prefix)
    app.include_router(settings_route.router, prefix=prefix)

    frontend_dist = (Path(__file__).resolve().parents[2] / "frontend" / "dist").resolve()
    index_file = frontend_dist / "index.html"
    assets_dir = frontend_dist / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

    if index_file.is_file():
        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_frontend(full_path: str):
            normalized = full_path.lstrip("/")
            if normalized == "api" or normalized.startswith("api/") or normalized in ("docs", "redoc", "openapi.json"):
                raise HTTPException(status_code=404, detail="Not found")
            if normalized:
                candidate = (frontend_dist / normalized).resolve()
                if candidate.is_relative_to(frontend_dist) and candidate.is_file():
                    return FileResponse(str(candidate))
            return FileResponse(str(index_file))

    return app


app = create_app()
