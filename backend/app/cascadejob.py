"""Фоновая установка каскада: сначала выход, потом вход (см. app/cascade.py).

Скрипты на нодах идут детачед (deploy.launch), задача ждет маркер DEPLOY_DONE
или DEPLOY_ERROR на каждой стороне по очереди. Ход установки держим в памяти:
окно мастера можно закрыть и открыть снова, а после рестарта панели незаконченная
установка помечается ошибкой, ее можно запустить повторно (скрипты идемпотентны).
"""

import asyncio
import ipaddress
import json
import logging
import secrets
from datetime import datetime, timezone

from fastapi import HTTPException

from app import alerts, cascade, cascade_exit, cascade_lock, cascade_progress, deploy, geo, geo_vet, nodelock, server_ops, sshops
from app.config import get_settings
from app import debug_context
from app.models import Cascade, Server
from app.sshkeys import ensure_panel_key, key_paths

log = logging.getLogger("acontrol.cascade")

_POLL_SECONDS = 4
# геобазы с github и docker pull на медленном входе бывают долгими
# сборка AWG сама идет до image_build.BUILD_MINUTES, к ней Docker и геобазы
_MAX_SECONDS = 45 * 60

_tasks: dict[int, asyncio.Task] = {}
# id каскада -> текущая фаза, лог и отдельные реальные этапы двух сторон
_progress: dict[int, dict] = {}

PHASE_LABEL = {"exit": "выход", "entry": "вход"}


def running(cascade_id: int) -> bool:
    task = _tasks.get(cascade_id)
    return task is not None and not task.done()


def any_running() -> bool:
    return any(not task.done() for task in _tasks.values())


def progress(cascade_id: int) -> dict:
    return _progress.get(cascade_id, {})


def _side_progress(cid: int, phase: str, stage: str, status: str = "running") -> None:
    item = _progress.setdefault(cid, {"phase": "", "log": "", "sides": cascade_progress.pending()})
    sides = item.setdefault("sides", cascade_progress.pending())
    cascade_progress.update(sides, phase, stage, status)


def connect(server: Server, settings=None):
    settings = settings or get_settings()
    ensure_panel_key(settings.data_dir)
    key_path, _pub = key_paths(settings.data_dir)
    return sshops.connect(
        server.host, server.ssh_port, server.ssh_user, key_path,
        settings.ssh_connect_timeout, **sshops.route_options(server)
    )


def _joined(logs: dict[str, tuple[str, str]]) -> str:
    parts = []
    for phase in ("exit", "entry"):
        if phase in logs:
            name, text = logs[phase]
            parts.append(f"== {PHASE_LABEL[phase]}: {name} ==\n{text}".rstrip())
    return "\n".join(parts)


async def _side(
    cid: int, phase: str, server: Server, script: str, logs: dict, settings, *, tag: str | None = None,
    owner: str = "",
) -> tuple[str, str]:
    """Запускает скрипт на стороне и ждет итог. (state, хвост лога)."""
    await debug_context.arecord(operation="cascade", level="info", code="started",
                         server_id=server.id, stage=phase)
    logs[phase] = (server.name, "")
    _side_progress(cid, phase, "connecting")
    _progress[cid].update(phase=phase, log=_joined(logs))
    # шаг SSH без своего срока: зависшая нода иначе держала бы установку вечно
    step = max(settings.ssh_connect_timeout * 4, 30)
    async with asyncio.timeout(step), connect(server, settings) as conn:
        if owner:
            generation = secrets.token_hex(16)
            armed = await conn.run(cascade_lock.arm_command(cid, owner, generation), check=False, timeout=20)
            if armed.exit_status != 0 or "CASCADE_OPERATION_ARMED" not in (armed.stdout or ""):
                _side_progress(cid, phase, "failed", "error")
                return "error", "DEPLOY_ERROR: previous cascade operation is still active or ownership is unknown"
            script = cascade_lock.wrap(cid, script, owner, generation=generation)
        await deploy.launch(conn, script, tag=tag or cascade.TAG)
        _side_progress(cid, phase, "installing")
    st: dict = {"state": "unknown", "log": ""}
    reported_poll_error = False
    try:
        async with asyncio.timeout(_MAX_SECONDS):
            while True:
                await asyncio.sleep(_POLL_SECONDS)
                try:
                    async with asyncio.timeout(step), connect(server, settings) as conn:
                        st = await deploy.read_status(conn, tag=tag or cascade.TAG)
                except Exception as exc:  # noqa: BLE001 — нода моргнула, спросим еще раз
                    if not reported_poll_error:
                        await debug_context.arecord(operation="cascade", level="warning", exc=exc,
                                                    server_id=server.id, stage=phase)
                        reported_poll_error = True
                    continue
                logs[phase] = (server.name, st.get("log", ""))
                _progress[cid].update(phase=phase, log=_joined(logs))
                _side_progress(cid, phase, "installing")
                if st.get("state") in ("done", "error"):
                    _side_progress(cid, phase, "completed" if st["state"] == "done" else "failed",
                                   "done" if st["state"] == "done" else "error")
                    if st["state"] == "done":
                        await debug_context.arecord(operation="cascade", level="info", code="completed",
                                             server_id=server.id, stage=phase)
                    return st["state"], st.get("log", "")
    except TimeoutError:
        await debug_context.arecord(operation="cascade", code="timeout", server_id=server.id, stage=phase)
    _side_progress(cid, phase, "failed", "error")
    return "error", st.get("log", "") + "\nDEPLOY_ERROR: не дождался конца установки"


def _error_line(text: str) -> str:
    fallback = "ошибка установки"
    for line in reversed(text.splitlines()):
        if "DEPLOY_ERROR:" in line:
            detail = line.split("DEPLOY_ERROR:", 1)[1].strip()
            if detail == cascade_lock.OPERATION_FAILED:
                fallback = detail
            elif detail:
                return detail
    return fallback


async def _run(cid: int, factory, settings) -> None:
    async with factory() as session:
        c = await session.get(Cascade, cid)
        if c is None:
            return
        first, second = sorted((c.entry_server_id, c.exit_server_id))
        protocol, server_id = c.transport, c.entry_server_id
    # Retain both node locks through both phases. Another entry may share the
    # exit, but install/delete must not interleave with a half-finished job.
    with debug_context.bind(protocol=protocol, server_id=server_id):
        try:
            async with nodelock.hold("cascade", first), nodelock.hold("cascade", second):
                await _run_locked(cid, factory, settings)
        except HTTPException as exc:
            await debug_context.arecord(operation="cascade", code="conflict" if exc.status_code == 409 else None,
                                        exc=exc, stage="install")
            message = "Не удалось дождаться освобождения узлов каскада" if exc.status_code == 409 else "Установка каскада прервана"
            await _finish(factory, cid, "error", message, "", {"failed_phase": "exit"})
        except Exception as exc:
            await debug_context.arecord(operation="cascade", exc=exc, stage="install")
            log.exception("unexpected cascade job failure for %s", cid)
            await _finish(factory, cid, "error", "Установка каскада прервана", "", {"failed_phase": "exit"})


async def _run_locked(cid: int, factory, settings) -> None:
    async with factory() as session:
        c = await session.get(Cascade, cid)
        if c is None:
            return
        entry = await session.get(Server, c.entry_server_id)
        exit_ = await session.get(Server, c.exit_server_id)
        transport = c.transport
        params = json.loads(c.params or "{}")
    if entry is None or exit_ is None:
        return
    country = await _entry_country(entry, params)
    if not country:
        _side_progress(cid, "entry", "failed", "error")
        await _finish(factory, cid, "error",
                      "Не удалось определить страну входа. Укажите ее вручную и повторите установку.",
                      "", {"error_code": "cascade_entry_country_unknown"})
        return
    if params.get("entry_country") != country:
        params["entry_country"] = country
        async with factory() as session:
            c = await session.get(Cascade, cid)
            if c is None:
                return
            c.params = json.dumps(params)
            await session.commit()
    async with factory() as session:
        geo_pin = await geo_vet.accepted_pin(session)
    steps = [
        ("exit", exit_, cascade.build_exit_script(transport, params["entry_ip"], cid, params)),
        ("entry", entry, cascade.build_entry_script(transport, params["exit_ip"], cid, params,
                                                     country, geo_pin=geo_pin)),
    ]
    logs: dict[str, tuple[str, str]] = {}
    entry_log = ""
    for phase, server, script in steps:
        try:
            state, tail = await _side(cid, phase, server, script, logs, settings,
                                      tag=f"{cascade.TAG}-{cid}" if cascade_exit.scoped(params) else None,
                                      owner=params["runtime_owner"] if cascade_exit.scoped(params) else "")
        except Exception as exc:  # noqa: BLE001 — SSH при запуске
            _side_progress(cid, phase, "failed", "error")
            await debug_context.arecord(operation="cascade", protocol=transport, exc=exc,
                                        server_id=server.id, stage=phase)
            state, tail = "error", f"DEPLOY_ERROR: SSH: {exc or type(exc).__name__}"
        if state != "done":
            detail = _error_line(tail)
            msg = f"{PHASE_LABEL[phase]} «{server.name}»: {detail}"
            # хвост этой стороны кладем на ее место (при сбое SSH его там еще нет)
            logs[phase] = (server.name, tail)
            result = {"failed_phase": phase}
            if phase == "entry" and detail in ("entry ownership", "gateway ownership"):
                result["error_code"] = "cascade_entry_ownership"
            await _finish(factory, cid, "error", msg, _joined(logs), result)
            if entry.alerts_enabled or exit_.alerts_enabled:
                await alerts.maybe_alert(
                    factory, settings,
                    alerts.Card(
                        "crit", "", alerts.t("Каскад не собрался"), msg,
                        subject=entry.name,
                    ),
                )
            return
        if phase == "entry":
            entry_log = tail
    result = cascade.check_result(cascade.parse_kv(entry_log))
    result["checked_at"] = datetime.now(timezone.utc).isoformat()
    await _finish(factory, cid, "ready", "", _joined(logs), result)
    # адрес выхода и бейджи в карточках: перечитываем обе ноды
    async with factory() as session:
        for sid in (entry.id, exit_.id):
            server = await session.get(Server, sid)
            if server is None:
                continue
            try:
                await server_ops.run_check(session, server, settings)
            except Exception as exc:  # noqa: BLE001 — каскад уже собран
                await debug_context.arecord(operation="cascade", protocol=transport, level="warning",
                                            server_id=sid, exc=exc, stage="verify")
                log.warning("post-cascade check failed for server %s", sid, exc_info=True)
        server = await session.get(Server, entry.id)
        if server is not None and result.get("egress"):
            desc = await server_ops.describe_egress(server.host, result["egress"])
            server_ops.apply_egress(server, desc, datetime.now(timezone.utc))
            await session.commit()


async def _entry_country(entry: Server, params: dict) -> str:
    country = (
        geo.normalize_country_code(params.get("entry_country_override", params.get("entry_country")))
        or geo.normalize_country_code(entry.country)
    )
    if country:
        return country
    # The collector may not have looked up a newly added entry yet. Prefer its
    # public address when known, rather than leaving DNS resolution to the geoservice.
    host = entry.host
    try:
        address = ipaddress.ip_address(params.get("entry_ip", ""))
        if address.is_global:
            host = str(address)
    except ValueError:
        pass
    country = geo.normalize_country_code(await geo.country_code(host))
    if country:
        return country
    try:
        async with connect(entry) as conn:
            public_ip = await sshops.probe_host_egress(conn)
        return geo.normalize_country_code(await geo.country_code(public_ip)) if public_ip else ""
    except Exception:  # noqa: BLE001 - manual country remains available
        return ""


def mark_interrupted(c: Cascade) -> None:
    """Панель перезапустили посреди установки. failed_phase оставляет каскад под
    наблюдением: прежний шлюз на входе мог уцелеть."""
    c.status = "error"
    c.error = "установка прервана перезапуском панели, запустите ее еще раз"
    c.result = json.dumps({"failed_phase": "exit"})


async def _finish(factory, cid: int, status: str, error: str, text: str, result: dict) -> None:
    metadata = {}
    async with factory() as session:
        c = await session.get(Cascade, cid)
        if c is not None:
            metadata = {"protocol": c.transport, "server_id": c.entry_server_id}
            c.status = status
            c.error = error
            if result:
                c.result = json.dumps(result)
            await session.commit()
    # последний лог оставляем: мастер покажет его на шаге «Готово» или при ошибке
    if status == "error" and result.get("failed_phase"):
        _side_progress(cid, result["failed_phase"], "failed", "error")
    item = _progress.setdefault(cid, {"sides": cascade_progress.pending()})
    item.update(phase=result.get("failed_phase", ""), log=text)
    await debug_context.arecord(operation="cascade", **metadata, level="error" if status == "error" else "info",
                         code=None if status == "error" else "completed", text=error + "\n" + text,
                         stage=result.get("failed_phase") or "completed")


def spawn(app, cascade_id: int) -> None:
    factory = getattr(app.state, "session_factory", None)
    if factory is None or running(cascade_id):
        return
    _progress[cascade_id] = {"phase": "exit", "log": "", "sides": cascade_progress.pending()}
    with debug_context.bind(store=getattr(app.state, "debug_logs", None), operation="cascade"):
        task = asyncio.create_task(_run(cascade_id, factory, get_settings()))
    _tasks[cascade_id] = task

    def _done(t: asyncio.Task) -> None:
        if _tasks.get(cascade_id) is t:
            _tasks.pop(cascade_id, None)
        if not t.cancelled() and t.exception() is not None:
            log.error("cascade %s install crashed", cascade_id, exc_info=t.exception())

    task.add_done_callback(_done)
