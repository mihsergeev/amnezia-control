"""Фоновая слежка за результатом (пере)развёртывания.

Деплой запускается детачед; окно с логом пользователь мог закрыть. Эта задача
дожидается финального маркера в логе на ноде и, если DEPLOY_ERROR, шлёт алерт —
чтобы провал не остался незамеченным.

The list of watched installations is kept in the database: the script on the node
survives a restart of the panel, and so must the watch (see resume)."""

import asyncio
import logging
import time

from app import alerts, deploy, server_ops, settings_store, sshops
from app.config import get_settings
from app import debug_context
from app.models import Server
from app.sshkeys import key_paths

log = logging.getLogger("acontrol.deploywatch")

# держим ссылки на активные задачи, иначе их может собрать GC
_tasks: set[asyncio.Task] = set()

_POLL_SECONDS = 20
WATCH_MINUTES = 40  # загрузка образов и предел сборки (image_build.BUILD_MINUTES)
_MAX_POLLS = WATCH_MINUTES * 60 // _POLL_SECONDS
# an older record comes from a restored backup, not from a restart
_RESUME_HOURS = 24

# steps after a successful installation, by name: a restart needs to find them
_AFTER: dict = {}
_store_lock = asyncio.Lock()


def after_step(func):
    _AFTER[func.__name__] = func
    return func


async def _remember(session_factory, key: str, entry: dict) -> None:
    try:
        async with _store_lock, session_factory() as session:
            watches = await settings_store.get_deploy_watches(session)
            watches[key] = entry
            await settings_store.set_deploy_watches(session, watches)
    except Exception:  # noqa: BLE001 - the watch itself matters more
        log.warning("deployment watch %s was not saved", key, exc_info=True)


async def _forget(session_factory, key: str, entry: dict) -> None:
    """Drops the record unless a newer installation has taken its place."""
    try:
        async with _store_lock, session_factory() as session:
            watches = await settings_store.get_deploy_watches(session)
            if watches.get(key) == entry:
                del watches[key]
                await settings_store.set_deploy_watches(session, watches)
    except Exception:  # noqa: BLE001
        log.warning("deployment watch %s was not removed", key, exc_info=True)


async def _watch(
    host: str, port: int, user: str, tag: str, label: str,
    server_id: int, session_factory, settings, diagnostic_store=None, after_done=None,
    started: float | None = None,
) -> None:
    key = f"{server_id}:{tag}"
    entry = {"at": time.time() if started is None else started,
             "after": after_done.__name__ if after_done else ""}
    if started is None:
        await _remember(session_factory, key, entry)
    with debug_context.bind(store=diagnostic_store, operation="deploy", protocol=tag, server_id=server_id):
        try:
            await _watch_job(host, port, user, tag, label, server_id, session_factory, settings,
                             after_done, time.time() - entry["at"])
        except Exception as exc:
            await debug_context.arecord(exc=exc, stage="verify")
            await _forget(session_factory, key, entry)
            raise
    # a cancelled watch (the panel stops) keeps its record for resume()
    await _forget(session_factory, key, entry)


async def _watch_job(host, port, user, tag, label, server_id, session_factory, settings,
                     after_done=None, elapsed: float = 0) -> None:
    async def report(**fields):
        await debug_context.arecord(**fields)

    await report(level="info", code="started", stage="install")
    key_path, _pub = key_paths(settings.data_dir)
    # срок на один опрос: зависшая нода иначе остановила бы слежку навсегда
    step = max(settings.ssh_connect_timeout * 4, 30)
    reported_poll_error = False
    # after a restart at least a few polls: the installation may be long over
    spent = int(elapsed // _POLL_SECONDS) if _POLL_SECONDS else 0
    for _ in range(max(_MAX_POLLS - spent, 3)):
        await asyncio.sleep(_POLL_SECONDS)
        try:
            async with session_factory() as session:
                target = await session.get(Server, server_id)
            if target is None:
                return
            async with asyncio.timeout(step), sshops.connect(
                target.host, target.ssh_port, target.ssh_user, key_path, settings.ssh_connect_timeout,
                **sshops.route_options(target),
            ) as conn:
                st = await deploy.read_status(conn, tag=tag)
        except Exception as exc:  # noqa: BLE001 — нода моргнула, попробуем ещё
            if not reported_poll_error:
                await report(level="warning", exc=exc, stage="verify")
                reported_poll_error = True
            continue
        state = st.get("state")
        if state == "done":
            await report(level="info", code="completed", stage="install")
            # После успешного деплоя перечитываем статус ноды, иначе карточка
            # держит доеплойный снимок (docker=false, без протокола) и пугает
            # надписью «docker недоступен», хотя контейнер уже поднят.
            try:
                async with session_factory() as session:
                    server = await session.get(Server, server_id)
                    if server is not None:
                        await server_ops.run_check(session, server, settings)
            except Exception as exc:  # noqa: BLE001 — best-effort, деплой уже успешен
                await report(level="warning", exc=exc, stage="verify")
                log.warning(
                    "post-deploy re-check failed for server %s", server_id,
                    exc_info=True,
                )
            if after_done is not None:
                try:
                    await after_done(session_factory, settings, server_id)
                except Exception as exc:  # noqa: BLE001 - best-effort, the deploy succeeded
                    await report(level="warning", exc=exc, stage="verify")
                    log.warning("post-deploy step failed for server %s", server_id, exc_info=True)
            return
        if state == "error":
            await report(text=st.get("log", ""), stage="install")
            await alerts.maybe_alert(
                session_factory, settings,
                alerts.Card("crit", "🚀", alerts.t("Развертывание {proto} не удалось",
                                                    proto=tag.upper()),
                            alerts.t("лог в карточке сервера"), subject=label),
                server_id=server_id,
            )
            return
    await report(code="timeout", stage="verify")
    await alerts.maybe_alert(
        session_factory, settings,
        alerts.Card("crit", "🚀", alerts.t("Развертывание {proto} не завершилось за {mins} мин",
                                            proto=tag.upper(), mins=WATCH_MINUTES),
                    alerts.t("лог в карточке сервера"), subject=label),
        server_id=server_id,
    )


async def resume(app) -> None:
    """Picks up the installations that were being watched when the panel stopped."""
    factory = app.state.session_factory
    try:
        async with factory() as session:
            watches = await settings_store.get_deploy_watches(session)
            found = []
            for key, entry in watches.items():
                sid, _, tag = key.partition(":")
                at = entry.get("at")
                server = await session.get(Server, int(sid)) if sid.isascii() and sid.isdigit() else None
                if server is None or not tag or not isinstance(at, (int, float)) \
                        or not 0 <= time.time() - at < _RESUME_HOURS * 3600:
                    found.append((key, entry, None))
                else:
                    found.append((key, entry, server))
    except Exception:  # noqa: BLE001 - must not stop the panel from starting
        log.warning("deployment watches were not resumed", exc_info=True)
        return
    for key, entry, server in found:
        if server is None:
            await _forget(factory, key, entry)
            continue
        spawn(app, server, key.partition(":")[2], after_done=_AFTER.get(entry.get("after")),
              started=entry["at"])


def spawn(app, server, tag: str, after_done=None, started: float | None = None) -> None:
    """Запускает фоновую слежку за деплоем (best-effort, не блокирует ответ).
    after_done(session_factory, settings, server_id) runs after a successful one,
    registered with after_step. started - for resume()."""
    factory = getattr(app.state, "session_factory", None)
    if factory is None:
        return
    task = asyncio.create_task(
        _watch(
            server.host, server.ssh_port, server.ssh_user, tag, server.name,
            server.id, factory, get_settings(), getattr(app.state, "debug_logs", None),
            after_done, started,
        )
    )
    _tasks.add(task)
    def done(t):
        _tasks.discard(t)
        if not t.cancelled() and t.exception() is not None:
            log.error("deployment watcher failed", exc_info=t.exception())

    task.add_done_callback(done)
