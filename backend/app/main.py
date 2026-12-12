import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware

from app.api import (
    alerts,
    approvals,
    auth,
    backups,
    bulk,
    cli,
    compliance,
    dashboard,
    devices,
    finder,
    logs,
    policy,
    ports,
    routing,
    settings as settings_api,
    topology,
    users,
    vlans,
)
from app.models import approval as _approval_model  # noqa: F401
from app.config import get_settings, validate_startup_settings
from app.database import Base, SessionLocal, engine
from app.core.store import get_state_store
from app.services.alert_service import collect_health_and_evaluate
from app.services.backup_service import backup_all_online_devices
from app.services.command_safety import UnsafeCommandError
from app.services.host_key_service import HostKeyError
from redis.exceptions import ConnectionError as RedisConnectionError
from app.services.seed import seed_initial_data
from app.services.settings_service import get_backup_settings

logger = logging.getLogger("cisco_web_manager.scheduler")


def _run_scheduled_backup():
    """Runs in a worker thread with its own DB session so the event loop is never blocked."""
    db = SessionLocal()
    try:
        return backup_all_online_devices(db, created_by="scheduler", trigger_type="scheduled")
    finally:
        db.close()


async def _scheduled_backup_loop() -> None:
    """Lightweight daily backup scheduler checking configured HH:MM time."""
    last_run_date: str | None = None
    while True:
        try:
            await asyncio.sleep(45)
            now = datetime.now()
            today = now.strftime("%Y-%m-%d")
            hhmm = now.strftime("%H:%M")
            if last_run_date == today:
                continue

            db = SessionLocal()
            try:
                cfg = get_backup_settings(db)
                if cfg.scheduled_enabled and cfg.schedule_time == hhmm:
                    last_run_date = today
                    stats = await asyncio.to_thread(_run_scheduled_backup)
                    logger.info("Scheduled config backup completed: %s", stats)
            finally:
                db.close()
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.debug("Backup scheduler tick warning: %s", exc)


async def _periodic_health_poller() -> None:
    """Keep health metrics cache warm every 2 minutes in background so Dashboard loads instantly."""
    while True:
        try:
            def _tick():
                db = SessionLocal()
                try:
                    collect_health_and_evaluate(db, create_alerts=True)
                finally:
                    db.close()

            await asyncio.to_thread(_tick)
            await asyncio.sleep(120)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.debug("Health poller tick warning: %s", exc)
            await asyncio.sleep(30)


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()

    # Executions interrupted by a crash/restart must not stay "executing" forever.
    db = SessionLocal()
    try:
        from app.api import approvals as _appr  # lazy: keep import of main independent of approvals internals

        getattr(_appr, "fail_stale_executing", lambda *a, **k: None)(db)
    except Exception as exc:
        logger.warning("Stale approval cleanup skipped: %s", exc)
    finally:
        db.close()

    scheduler_task = asyncio.create_task(_scheduled_backup_loop())
    health_task = asyncio.create_task(_periodic_health_poller())
    try:
        yield
    finally:
        scheduler_task.cancel()
        health_task.cancel()
        for t in (scheduler_task, health_task):
            try:
                await t
            except asyncio.CancelledError:
                pass


def create_app() -> FastAPI:
    cfg = get_settings()
    validate_startup_settings(cfg)
    is_prod = not cfg.is_development
    app = FastAPI(
        title=cfg.APP_NAME,
        description="Kurumsal Cisco Ağ Yönetim ve Otomasyon Platformu API",
        version="2.0.0",
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(UnsafeCommandError)
    async def _unsafe_command_handler(_: Request, exc: UnsafeCommandError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(RedisConnectionError)
    async def _redis_down_handler(_: Request, __: RedisConnectionError):
        return JSONResponse(
            status_code=503,
            content={"detail": "Oturum deposuna (Redis) ulaşılamıyor; lütfen biraz sonra tekrar deneyin."},
            headers={"Retry-After": "10"},
        )

    @app.exception_handler(HostKeyError)
    async def _host_key_handler(_: Request, __: HostKeyError):
        # Static text only: never echo key material or fingerprints to the caller.
        return JSONResponse(
            status_code=502,
            content={
                "detail": "Cihazın SSH host key doğrulaması başarısız (anahtar değişmiş veya bilinmiyor); "
                "kimlik bilgileri gönderilmedi. Cihaz bilinçli olarak değiştirildiyse yönetici "
                "'host key sıfırla' işlemiyle kayıtlı anahtarı sıfırlayabilir."
            },
        )

    @app.get("/api/health", tags=["Health"])
    def health():
        client = getattr(get_state_store(), "_client", None)  # only RedisStateStore has one
        if client is not None:
            try:
                client.ping()
            except Exception:
                return JSONResponse(status_code=503, content={"status": "unavailable"})
        return {
            "status": "ok",
            "app": cfg.APP_NAME,
            "environment": cfg.ENVIRONMENT,
            "demo_mode": cfg.SEED_DEMO_DATA,
            "version": "2.0.0",
        }

    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(devices.router)
    app.include_router(ports.router)
    app.include_router(vlans.router)
    app.include_router(routing.router)
    app.include_router(policy.router)
    app.include_router(cli.router)
    app.include_router(backups.router)
    app.include_router(bulk.router)
    app.include_router(alerts.router)
    app.include_router(finder.router)
    app.include_router(logs.router)
    app.include_router(users.router)
    app.include_router(settings_api.router)
    app.include_router(topology.router)
    app.include_router(compliance.router)
    app.include_router(approvals.router)

    return app


app = create_app()
