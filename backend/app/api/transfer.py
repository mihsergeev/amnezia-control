"""Перенос ОДНОГО сервера между панелями: выгрузка в файл и загрузка из него.

Полный бэкап (`/backup`) переносит панель целиком — всё или ничего. Когда нужно
отделить один сервер (отдать проект другой команде, разнести парк по панелям),
он не годится: восстановление затирает всю принимающую панель.

Просто «добавить сервер» на новой панели тоже недостаточно. Живых клиентов она
подтянет с ноды, но панельная обвязка — сохранённые конфиги (без них клиенту
нельзя отдать файл или QR, только перевыпустить), заметки, сроки действия и
паузы — живёт в БД старой панели и потерялась бы молча.

Формат — обычный JSON: файл можно открыть и посмотреть, что именно уезжает.
Он содержит СЕКРЕТЫ (приватные ключи в сохранённых конфигах клиентов), поэтому
обращаться с ним нужно как с бэкапом.

SSH-ключ панели в файл НЕ кладём: он один на все ноды, и его переезд отдал бы
новой панели доступ ко всему парку старой. Принимающая панель ходит на ноду
своим ключом — после загрузки её нужно пустить на сервер (кнопка «Установить
ключ» / setup-script), об этом сообщает ответ на импорт.
"""

import json
from datetime import date, datetime, timezone
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import Response
from sqlalchemy import DateTime, func, insert, select

from app import alerts, audit, bulk_issue_state, client_endpoint, geo, native_snapshots, nodelock, ssh_access, ssh_archives, sshops, stepup
from app.clientip import client_ip
from app.config import get_settings
from app.db import Base
from app.deps import CurrentUser, SessionDep
from app.models import AwgSettingsChange, BulkClientIssue, Server, SshAccessChange
from app.schemas import ServerImportResult
from app.sshkeys import jump_key_path, key_paths

router = APIRouter(tags=["transfer"])

FORMAT = "acontrol-server-export"
FORMAT_VERSION = 1

# Влезать в файл переноса должно только то, что панель НЕ может перечитать с
# ноды. Рантайм-таблицы (статус проверки, метрики) осознанно пропускаем — они
# наполнятся сами при первом же опросе, а перенос устаревших значений только
# путал бы: новая панель показывала бы чужое «онлайн» до первой проверки.
_RUNTIME_TABLES = {"server_status", "node_metrics", "torrent_hits"}

# Recovery journals belong to the panel that prepared the operation. The
# separately stored profiles and other client metadata belong in a transfer.
_PANEL_LOCAL_TABLES = {AwgSettingsChange.__tablename__, BulkClientIssue.__tablename__, SshAccessChange.__tablename__}
_AWG_SETTINGS_TERMINAL = ("done", "rolledback")
_AWG_SETTINGS_PENDING = "Сначала завершите восстановление настроек AmneziaWG на исходной панели"

# История трафика на активной ноде — сотни тысяч строк (у боевого сервера это
# ~0.8 млн). Тащим только по явному запросу, иначе файл раздувается в сотни
# мегабайт ради графиков, которые новая панель и так наберёт заново.
_HISTORY_TABLES = {"traffic_samples", "client_traffic_samples"}

# поля сервера, которые имеет смысл переносить: адрес, доступ и то, как карточка
# выглядит. id/position/результаты последней проверки — местные, их не берём
_SERVER_FIELDS = ("name", "host", "client_endpoint", "ssh_port", "ssh_user", "note", "group_name",
                  "country", "country_override", "torrent_block", "torrent_autopause", "alerts_enabled",
                  *ssh_archives.POLICY_FIELDS)

_MAX_IMPORT_BYTES = 200 * 1024 * 1024


def server_scoped_models() -> list:
    """Модели с колонкой server_id — «панельные хвосты» сервера.

    Список выводим из реестра моделей, а не пишем руками: новая таблица с
    server_id попадёт в перенос сама. Иначе её бы молча теряли при переезде —
    ровно так однажды потеряли конфиги OpenVPN при удалении сервера.
    """
    models = []
    for mapper in Base.registry.mappers:
        model = mapper.class_
        if model is Server:
            continue
        if "server_id" in model.__table__.columns:
            models.append(model)
    return models


def _jsonable(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _coerce_row(model, row: dict) -> dict:
    """Значения из JSON — к типам колонок: даты приезжают ISO-строками, а
    SQLAlchemy ждёт datetime (иначе вставка падает уже на приёме)."""
    if model.__tablename__ == "client_metadata":
        from app.metadata_schemas import ClientMetadataRequest
        clean = ClientMetadataRequest.model_validate(row).model_dump()
        row = {**row, **clean}
    out = {}
    for col in model.__table__.columns:
        if col.name not in row:
            continue
        val = row[col.name]
        if isinstance(col.type, DateTime) and val is not None:
            if not isinstance(val, (str, datetime)):
                raise ValueError(f"{model.__tablename__}.{col.name}: неверная дата")
            if isinstance(val, str):
                try:
                    val = datetime.fromisoformat(val)
                except ValueError as exc:
                    raise ValueError(f"{model.__tablename__}.{col.name}: неверная дата") from exc
        out[col.name] = val
    return out


def _selected_models(history: bool) -> list:
    skip = _RUNTIME_TABLES | _PANEL_LOCAL_TABLES
    if not history:
        skip |= _HISTORY_TABLES
    return [m for m in server_scoped_models() if m.__tablename__ not in skip]


@bulk_issue_state.guard()
@nodelock.operation("awg")
async def _export_payload(server_id: int, session, history: bool) -> tuple[Server, dict]:
    server = await session.get(Server, server_id)
    if server is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Сервер не найден")
    if await session.scalar(select(AwgSettingsChange.id).where(
            AwgSettingsChange.server_id == server_id,
            AwgSettingsChange.phase.not_in(_AWG_SETTINGS_TERMINAL)).limit(1)):
        raise HTTPException(409, _AWG_SETTINGS_PENDING)
    if await session.scalar(select(SshAccessChange.id).where(
            SshAccessChange.server_id == server_id,
            SshAccessChange.phase.not_in(ssh_access.TERMINAL)).limit(1)):
        raise HTTPException(409, "Сначала завершите восстановление настройки SSH этого сервера")

    jump_descriptor = None
    if server.ssh_jump_server_id is not None:
        jump = await session.get(Server, server.ssh_jump_server_id)
        if jump is None or jump.ssh_jump_server_id is not None or jump.id == server.id:
            raise HTTPException(409, "Исправьте сохраненный маршрут SSH перед переносом сервера")
        # Inventory IDs and forwarding keys are panel-local. A receiving panel
        # may bind only an already existing direct node with this exact address.
        jump_descriptor = {field: getattr(jump, field) for field in ("name", "host", "ssh_port")}

    tables: dict[str, list[dict]] = {}
    for model in _selected_models(history):
        rows = await session.scalars(
            select(model).where(model.server_id == server_id)
        )
        tables[model.__tablename__] = [
            {
                c.name: _jsonable(getattr(row, c.name))
                for c in row.__table__.columns
                # id локален для БД-источника: на приёме строки вставляются
                # заново, свой автоинкремент назначит принимающая панель
                if c.name not in ("id", "server_id")
            }
            for row in rows
        ]

    payload = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "panel_version": get_settings().version,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "with_history": history,
        "server": {**{f: getattr(server, f) for f in _SERVER_FIELDS}, "ssh_jump": jump_descriptor},
        "tables": tables,
        "native_snapshots": await native_snapshots.export_server(session, server_id),
    }
    return server, payload


@router.get("/servers/{server_id}/export")
async def export_server(
    server_id: int, request: Request, user: CurrentUser, session: SessionDep,
    history: bool = False,
) -> Response:
    """Выгрузка одного сервера со всей его панельной обвязкой в JSON-файл.

    В файле приватные ключи всех клиентов сервера, поэтому нужен пароль (и код
    2FA): заголовками X-Confirm-Password и X-Confirm-OTP, как у восстановления."""
    await stepup.verify(user, request.headers.get("x-confirm-password", ""), request)
    server, payload = await _export_payload(server_id, session, history)
    body = json.dumps(payload, ensure_ascii=False, indent=2).encode()

    await audit.record(session, user.username, "server_export", server.name, server.host)
    await alerts.security_alert(
        session, get_settings(),
        alerts.Card("warn", "🗄", alerts.t("Выгружен сервер {name}", name=server.name),
                    alerts.t("{user} с {ip}", user=user.username, ip=client_ip(request))),
    )
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in server.name)
    fallback = "".join(ch if ch.isascii() else "-" for ch in safe).strip(".-_") or "server"
    suffix = ".acontrol-server.json"
    disposition = f'attachment; filename="{fallback}{suffix}"'
    if safe != fallback:
        disposition += f"; filename*=UTF-8''{quote(safe.strip('.-_') or 'server', safe='')}{suffix}"
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": disposition},
    )


@router.post("/servers/import-file", response_model=ServerImportResult)
@bulk_issue_state.guard()
@ssh_access.serialized
async def import_server_file(
    request: Request, user: CurrentUser, session: SessionDep
) -> ServerImportResult:
    """Загрузка сервера из файла, полученного через export_server."""
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > _MAX_IMPORT_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "файл слишком большой")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_IMPORT_BYTES:
            raise HTTPException(
                status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "файл слишком большой"
            )
        chunks.append(chunk)
    try:
        payload = json.loads(b"".join(chunks))
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "файл не читается как JSON"
        ) from exc

    if not isinstance(payload, dict) or payload.get("format") != FORMAT:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "не файл переноса сервера (ожидается выгрузка из раздела «Серверы»)",
        )
    if payload.get("format_version") != FORMAT_VERSION:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"версия формата {payload.get('format_version')} не поддерживается "
            f"(панель понимает {FORMAT_VERSION})",
        )
    spec = payload.get("server") or {}
    if not isinstance(spec, dict):
        raise HTTPException(400, "В файле неверное описание сервера")
    torrent_block = spec.get("torrent_block", False)
    torrent_autopause = spec.get("torrent_autopause", False)
    if not isinstance(torrent_block, bool) or not isinstance(torrent_autopause, bool):
        raise HTTPException(400, "В файле torrent_block и torrent_autopause должны быть логическими значениями")
    tables = payload.get("tables", {})
    if not isinstance(tables, dict):
        raise HTTPException(400, "В файле неверное описание таблиц")
    awg_journal = tables.get(AwgSettingsChange.__tablename__, [])
    if not isinstance(awg_journal, list) or any(not isinstance(row, dict) for row in awg_journal):
        raise HTTPException(400, "В файле неверный журнал настройки AmneziaWG")
    if any(row.get("phase") not in _AWG_SETTINGS_TERMINAL for row in awg_journal):
        raise HTTPException(409, _AWG_SETTINGS_PENDING)
    if spec.get("ssh_jump_server_id") is not None:
        raise HTTPException(400, "Номер промежуточной ноды относится к другой панели; используйте адрес ноды в файле переноса")
    try:
        ssh_archives.validate_endpoint(spec)
        access_policy = ssh_archives.policy(spec)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    jump_id = None
    descriptor = spec.get("ssh_jump")
    if descriptor is not None:
        if (not isinstance(descriptor, dict) or not isinstance(descriptor.get("host"), str)
                or not 1 <= len(descriptor["host"]) <= 255
                or type(descriptor.get("ssh_port")) is not int or not 1 <= descriptor["ssh_port"] <= 65535):
            raise HTTPException(400, "В файле неверный адрес промежуточной ноды SSH")
        try:
            ssh_archives.validate_endpoint(descriptor)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        jumps = list((await session.scalars(select(Server).where(
            Server.host == descriptor["host"], Server.ssh_port == descriptor["ssh_port"]))).all())
        if len(jumps) != 1 or jumps[0].ssh_jump_server_id is not None:
            raise HTTPException(409, "Сначала добавьте промежуточную ноду из файла как прямой сервер и повторите импорт")
        jump_id = jumps[0].id
        await ssh_access.require_idle(session, jump_id)
    host, name = spec.get("host"), spec.get("name")
    if not host or not name:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "в файле нет адреса сервера")
    note, group_name = spec.get("note") or "", spec.get("group_name") or ""
    if not all(isinstance(value, str) for value in (name, note, group_name)):
        raise HTTPException(400, "В файле название, заметка или группа сервера не строка")

    ssh_user = spec.get("ssh_user") or "root"
    if not sshops.valid_ssh_user(ssh_user):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"недопустимое имя SSH-пользователя в файле: {ssh_user!r}",
        )
    endpoint = spec.get("client_endpoint", "")
    try:
        if not isinstance(endpoint, str) or len(endpoint) > 255:
            raise ValueError(client_endpoint.INVALID)
        endpoint = client_endpoint.normalize(endpoint)
        override = geo.country_override(spec.get("country_override") or "")
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
    ssh_port = spec.get("ssh_port", 22)
    if type(ssh_port) is not int or not 1 <= ssh_port <= 65535:
        raise HTTPException(400, "В файле неверный SSH-порт сервера")
    # тот же адрес и порт = тот же сервер. Молча заводить дубль нельзя: две
    # карточки начали бы независимо править один и тот же конфиг на ноде
    dup = await session.scalar(
        select(Server).where(Server.host == host, Server.ssh_port == ssh_port)
    )
    if dup is not None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"Сервер {host}:{ssh_port} уже есть в панели («{dup.name}»). "
            "Удалите его или загружайте файл в другую панель.",
        )

    max_pos = await session.scalar(select(func.max(Server.position)))
    server = Server(
        name=name[:128],
        host=host[:255],
        client_endpoint=endpoint,
        ssh_port=ssh_port,
        ssh_user=ssh_user,
        ssh_jump_server_id=jump_id,
        **access_policy,
        note=note,
        group_name=group_name[:64],
        country=override or geo.normalize_country_code(spec.get("country")),
        country_override=override,
        torrent_block=torrent_block,
        torrent_autopause=torrent_autopause,
        # Уведомления новой панели включаются только в настройках сервера.
        alerts_enabled=False,
        position=(max_pos or 0) + 1,
    )
    session.add(server)
    await session.flush()

    by_table = {m.__tablename__: m for m in server_scoped_models()}
    imported: dict[str, int] = {}
    skipped: list[str] = []
    now = datetime.now(timezone.utc)
    for table, rows in tables.items():
        model = by_table.get(table)
        if table in _PANEL_LOCAL_TABLES:
            # Older exports carried these journals. Keep recovery records on
            # the panel where the operation was prepared.
            if rows:
                skipped.append(table)
            continue
        if table in _RUNTIME_TABLES:
            # статус и метрики панель наберет сама, из файла их не берем
            continue
        if model is None:
            # таблица из более новой панели — пропускаем, но говорим об этом
            # вслух: тихо потерянные данные хуже, чем явно названные
            if rows:
                skipped.append(table)
            continue
        values = []
        if not isinstance(rows, list):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, f"{table}: ожидается список строк")
        for row in rows:
            if not isinstance(row, dict):
                raise HTTPException(status.HTTP_400_BAD_REQUEST, f"{table}: неверная строка")
            try:
                clean = _coerce_row(model, row)
            except ValueError as exc:
                raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
            clean.pop("id", None)
            exp = clean.get("expires_at") if table == "client_limits" else None
            if isinstance(exp, datetime):
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if exp <= now:
                    # прошедший срок отзыв по сроку исполнил бы сразу после
                    # загрузки, на живом клиенте ноды; такие не переносим
                    continue
            clean["server_id"] = server.id
            values.append(clean)
        if values:
            try:
                await session.execute(insert(model), values)
            except Exception as exc:  # noqa: BLE001 - кривые значения в файле
                await session.rollback()
                raise HTTPException(
                    status.HTTP_400_BAD_REQUEST,
                    f"не удалось загрузить таблицу {table} из файла",
                ) from exc
            imported[table] = len(values)

    try:
        await native_snapshots.import_server(session, server, payload.get("native_snapshots", []))
    except ValueError as exc:
        await session.rollback()
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from None
    # Validation is complete. Remove any stale identity before the new ID becomes visible.
    jump_key_path(key_paths(get_settings().data_dir)[0], server.id).unlink(missing_ok=True)
    await session.commit()
    await session.refresh(server)
    await audit.record(
        session, user.username, "server_import_file", server.name, server.host
    )
    return ServerImportResult(
        server_id=server.id,
        name=server.name,
        host=server.host,
        imported=imported,
        skipped_tables=skipped,
        warnings=(["Маршрут SSH сопоставлен по адресу промежуточной ноды. Подготовьте доступ ключом этой панели перед проверкой сервера."] if jump_id is not None else []),
    )
