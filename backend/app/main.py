import asyncio
import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse

from app.api import (
    alerts,
    apikeys,
    audit,
    auth,
    awg,
    awg3,
    awg_settings,
    awg_legacy,
    backup,
    branding,
    bulk_clients,
    cascades,
    client_diagnostics,
    clients,
    debug_logs,
    fullaccess,
    health,
    importer,
    native_vpn,
    openvpn,
    protocols,
    servers,
    share,
    stats,
    transfer,
    updates,
    v1,
    xray,
)
from app.autobackup import backup_loop
from app import awg_boot, backup_files, deploywatch, geo_vet
from app.client_diagnostics import Checks
from app.cascadewatch import cascade_watch_loop
from app.bootstrap import ensure_admin, prune_api_key_scopes
from app.collector import collector_loop
from app.expiry import expiry_loop
from app.heartbeat import heartbeat_loop
from app.config import get_settings
from app.db import create_engine_and_factory
from app.debug_context import (
    DiagnosticMiddleware, arecord, bind, database_exception, diagnostic_http_exception, validation_exception,
)
from app.debuglog import DebugLogStore
from app.release_check import ReleaseCheck
from app.sshkeys import ensure_panel_key
from sqlalchemy.exc import DBAPIError
from starlette.exceptions import HTTPException as StarletteHTTPException


log = logging.getLogger("acontrol")

_WEAK_SECRETS = {"", "changeme", "dev-insecure-change-me"}
_WEAK_PASSWORDS = {"", "changeme", "admin"}


def _enforce_secrets(settings) -> None:
    """Отказываемся стартовать в проде с дефолтными/слабыми секретами."""
    weak_secret = settings.jwt_secret in _WEAK_SECRETS or len(settings.jwt_secret) < 32
    if settings.debug:
        # в отладке пускаем, но не с секретом из публичного репо: с ним любой
        # подделал бы токен админа. Случайный секрет живет до рестарта.
        if weak_secret:
            settings.jwt_secret = secrets.token_hex(32)
            log.warning("debug: слабый VPNPANEL_JWT_SECRET заменен случайным")
        return
    if weak_secret:
        raise RuntimeError(
            "VPNPANEL_JWT_SECRET не задан или слишком слабый — задайте случайный "
            "секрет (openssl rand -hex 32). Панель не запущена в целях безопасности."
        )
    if settings.admin_password in _WEAK_PASSWORDS:
        raise RuntimeError(
            "VPNPANEL_ADMIN_PASSWORD не задан или дефолтный — задайте надёжный "
            "пароль. Панель не запущена в целях безопасности."
        )


def create_app() -> FastAPI:
    settings = get_settings()
    engine, session_factory = create_engine_and_factory(settings.db_url)

    async def background(coro, operation, stage):
        with bind(store=app.state.debug_logs, operation=operation, stage=stage):
            try:
                await coro
            except Exception as exc:
                await arecord(exc=exc)
                raise

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        _enforce_secrets(settings)
        ensure_panel_key(settings.data_dir)
        await ensure_admin(session_factory, settings)
        await prune_api_key_scopes(session_factory)
        from app import ssh_access
        async with session_factory() as session:
            await ssh_access.recover(session, settings)
        await backup_files.report_interrupted(session_factory, settings)
        await deploywatch.resume(app)
        task = asyncio.create_task(background(collector_loop(session_factory, settings), "system", "collect"))
        backup_task = asyncio.create_task(background(backup_loop(session_factory, settings), "backup", "backup"))
        expiry_task = asyncio.create_task(background(expiry_loop(session_factory, settings), "clients", "remove"))
        hb_task = asyncio.create_task(background(heartbeat_loop(session_factory, settings), "system", "verify"))
        cas_task = asyncio.create_task(background(cascade_watch_loop(session_factory, settings), "cascade", "verify"))
        geo_task = asyncio.create_task(background(geo_vet.geo_vet_loop(session_factory, settings), "cascade", "verify"))
        awg_boot_task = asyncio.create_task(background(awg_boot.watch_loop(session_factory, settings), "awg3", "verify"))
        try:
            yield
        finally:
            task.cancel()
            backup_task.cancel()
            expiry_task.cancel()
            hb_task.cancel()
            cas_task.cancel()
            geo_task.cancel()
            awg_boot_task.cancel()
            await app.state.client_diagnostics.close()
            await engine.dispose()

    # Доки/схему отдаём в debug ИЛИ когда явно включены (api_docs) — интегратору
    # нужен читаемый контракт /api/v1. Сами ручки при этом всё равно закрыты
    # (JWT или X-API-Key), доки раскрывают только форму запросов.
    show_docs = settings.debug or settings.api_docs
    app = FastAPI(
        title=settings.app_name,
        # версия контракта /api/v1, а не версия панели: схема открыта без входа,
        # а по версии панели подбирают известные уязвимости (/health ее прячет)
        version="1",
        # Штатную страницу доков отключаем и отдаём свою (см. ниже): встроенная
        # тянет JS/CSS с внешнего CDN и инициализируется ИНЛАЙН-скриптом, а CSP
        # панели (script-src 'self', без 'unsafe-inline') блокирует и то, и то —
        # страница открывалась пустой.
        docs_url=None,
        redoc_url=None,  # ReDoc тоже со внешнего CDN; снаружи /redoc и так не проксируется
        openapi_url="/api/openapi.json" if show_docs else None,
        lifespan=lifespan,
        description=(
            "Панель управления VPN-серверами.\n\n"
            "**`/api/v1/*` — интеграционный API** со стабильным контрактом для "
            "внешних систем: аутентификация ключом в заголовке `X-API-Key` "
            "(создать ключ: в панели → «API-ключи»). Права ключа ограничены "
            "клиентскими операциями AmneziaWG и чтением списка серверов.\n\n"
            "Остальные ручки обслуживают веб-интерфейс панели и могут меняться без "
            "сохранения совместимости. Для управления нужен пользовательский JWT; "
            "чтение логотипа доступно и на экране входа."
        ),
    )
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.client_diagnostics = Checks(session_factory)
    app.state.debug_logs = DebugLogStore(Path(settings.data_dir) / "debug-logs")
    app.state.release_check = ReleaseCheck(settings.version, enabled=settings.release_check_enabled)
    app.add_middleware(DiagnosticMiddleware, store=app.state.debug_logs)
    app.add_exception_handler(StarletteHTTPException, diagnostic_http_exception)
    app.add_exception_handler(RequestValidationError, validation_exception)
    app.add_exception_handler(DBAPIError, database_exception)

    app.include_router(health.router, prefix="/api")
    app.include_router(auth.router, prefix="/api")
    app.include_router(branding.router, prefix="/api")
    app.include_router(servers.router, prefix="/api")
    app.include_router(awg.router, prefix="/api")
    app.include_router(awg_legacy.router, prefix="/api")
    app.include_router(awg3.router, prefix="/api")
    app.include_router(awg_settings.router, prefix="/api")
    app.include_router(clients.router, prefix="/api")
    app.include_router(client_diagnostics.router, prefix="/api")
    app.include_router(clients.metadata_router, prefix="/api")
    app.include_router(bulk_clients.router, prefix="/api")
    app.include_router(openvpn.router, prefix="/api")
    app.include_router(native_vpn.wireguard_router, prefix="/api")
    app.include_router(native_vpn.openvpn_router, prefix="/api")
    app.include_router(xray.router, prefix="/api")
    app.include_router(protocols.router, prefix="/api")
    app.include_router(importer.router, prefix="/api")
    app.include_router(transfer.router, prefix="/api")
    app.include_router(stats.router, prefix="/api")
    app.include_router(updates.router, prefix="/api")
    app.include_router(backup.router, prefix="/api")
    app.include_router(fullaccess.router, prefix="/api")
    app.include_router(audit.router, prefix="/api")
    app.include_router(debug_logs.router, prefix="/api")
    app.include_router(alerts.router, prefix="/api")
    app.include_router(apikeys.router, prefix="/api")
    app.include_router(share.router, prefix="/api")
    app.include_router(cascades.router, prefix="/api")
    app.include_router(v1.router, prefix="/api")

    if show_docs:
        # Ассеты берём со своего origin (/swagger/* раздаёт nginx фронтенда из
        # npm-пакета swagger-ui-dist), инициализацию — отдельным файлом, а не
        # инлайном: так строгая CSP не ослабляется и внешний CDN не нужен —
        # доки работают и в сети, где jsdelivr недоступен.
        @app.get("/api/docs", include_in_schema=False)
        async def swagger_ui() -> HTMLResponse:
            return HTMLResponse(
                "<!DOCTYPE html>"
                '<html lang="ru"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1">'
                '<meta name="robots" content="noindex,nofollow">'
                f"<title>{settings.app_name} — API</title>"
                '<link rel="stylesheet" href="/swagger/swagger-ui.css">'
                "</head><body>"
                '<div id="swagger-ui"></div>'
                '<script src="/swagger/swagger-ui-bundle.js"></script>'
                '<script src="/swagger/swagger-init.js"></script>'
                "</body></html>"
            )

    return app


app = create_app()
