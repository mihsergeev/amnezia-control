"""Скачивание резервной копии панели: дамп БД (JSON) + data-каталог (SSH-ключ)."""

import asyncio
import gzip
import io
import json
import logging
import os
import re
import sqlite3
import tarfile
import uuid
import zlib
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import Response
from sqlalchemy import DateTime, Integer, delete, insert, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError

from app import (
    alerts, apikeys, audit, backup_files, bulk_issue_state, cascadejob, expiry, geo_vet, remembered_sessions,
    settings_store, ssh_access, ssh_archives, sshops, stepup, trusted_devices,
)
from app.clientip import client_ip
from app.config import get_settings
from app.deps import CurrentUser, SessionDep
from app.models import (
    ApiKey,
    AppSetting,
    AuditLog,
    AwgConfig,
    AwgNote,
    AwgSettingsChange,
    BulkClientIssue,
    Cascade,
    ClientMetadata,
    ClientLimit,
    ClientName,
    ClientTrafficSample,
    NodeMetric,
    NodeResourceSample,
    NativeVpnConfig,
    OvpnConfig,
    PausedClient,
    RememberedSession,
    Server,
    ServerStatus,
    SshAccessChange,
    TorrentHit,
    TrafficSample,
    TrustedDevice,
    User,
)
from app.schemas import StepUpRequest
from app.security import create_access_token

router = APIRouter(prefix="/backup", tags=["backup"])
log = logging.getLogger(__name__)

_MAX_RESTORE_BYTES = 100 * 1024 * 1024  # 100 МБ — бэкапы много меньше
# Лимит выше - на сжатый архив. Распакованный gzip может быть в тысячи раз
# больше: db.json и файлы читаются в память и пишутся в data/, и такой архив
# занял бы всю память и диск хоста. Настоящие бэкапы - сотни килобайт, с
# историей трафика - сотни мегабайт.
_MAX_RESTORE_UNPACKED = 512 * 1024 * 1024
_MAX_RESTORE_MEMBERS = 5000
# Расширенные заголовки tar (PAX, длинные имена GNU) tarfile читает в память
# целиком, и размер заголовка в сумму размеров файлов не входит: архив в 0.2 МБ
# с PAX-комментарием на 200 МБ занимал почти гигабайт памяти до всех проверок.
# Лимит - на все заголовки архива вместе: настоящему бэкапу хватает ~1.5 КБ на
# файл даже с длинными именами.
_MAX_TAR_HEADERS = 16 * 1024 * 1024
_TOO_BIG = "архив в распакованном виде слишком большой для бэкапа панели"

# ВСЕ таблицы БД (нет FK, но держим осмысленный порядок: зависимые после
# servers). Раньше сюда не входили client_limits (сроки авто-отзыва),
# app_settings (токен/чат/вебхук алертов), audit_log, client_names, а потом
# cascades и torrent_hits - их потеря при restore была тихой и опасной.
# Новая таблица обязана попасть сюда или в _NOT_BACKED_UP (тест сверяет).
_MODELS = [
    User,
    Server,
    Cascade,
    AwgConfig,
    AwgNote,
    ClientMetadata,
    BulkClientIssue,
    OvpnConfig,
    NativeVpnConfig,
    ClientLimit,
    AppSetting,
    AuditLog,
    ClientName,
    PausedClient,
    AwgSettingsChange,
    ApiKey,
    ServerStatus,
    TorrentHit,
    NodeMetric,
    NodeResourceSample,
    TrafficSample,
    ClientTrafficSample,
]

# таблицы, которые в бэкап сознательно не берем: {имя: причина}
_NOT_BACKED_UP: dict[str, str] = {
    SshAccessChange.__tablename__: "Panel-local SSH preparation plans cannot be replayed after restore",
    RememberedSession.__tablename__: "Remembered sign-ins cannot survive backup restore",
    TrustedDevice.__tablename__: "Browser trust cannot survive backup restore",
}

# история трафика — объёмная и некритичная; в «лёгком» бэкапе её пропускаем
_TRAFFIC_MODELS = (TrafficSample, ClientTrafficSample, NodeResourceSample)

_RESTORE = """# Восстановление Amnezia Control

Архив содержит состояние панели на момент бэкапа.

## Что внутри
- `db.json` - все таблицы БД (пользователи, серверы, каскады, выданные конфиги,
  заметки, сроки действия клиентов, настройки алертов, журнал действий, метрики).
  Содержит СЕКРЕТЫ (хэш пароля админа, приватные ключи в сохраненных
  awg/ovpn-конфигах, токен Telegram) - храните архив в безопасном месте.
- `data/` - рабочий каталог панели, включая SSH-ключ панели
  (`ssh/id_ed25519`). БЕЗ него восстановленная панель сгенерирует новый ключ и
  потеряет доступ ко всем нодам - ключ критичен. Сертификаты TLS (`caddy/`) и
  файл пульса (`heartbeat`) в архив не входят: Caddy выпустит сертификат заново,
  пульс панель перепишет сама.
- Архив не содержит планы групповой выдачи. Завершите или отмените текущую
  выдачу перед восстановлением. Старые запросы не запускаются повторно.
- Журнал незавершенных изменений AmneziaWG сохраняется вместе с профилями.
  Перед восстановлением разрешите текущие незавершенные изменения панели.
  После восстановления архивной операции первый запрос AmneziaWG сверит ее
  с исходной нодой по SSH. При неизвестном результате выдача профилей остается
  заблокированной до восстановления доступа и успешной сверки. Архив панели
  сам по себе не восстанавливает конфигурацию VPN-ноды.
  Старый архив без журнала можно восстановить после разрешения текущих
  операций; завершенные записи старой базы удаляются при замене серверов,
  чтобы не привязать их к другому серверу с тем же номером.

## Как восстановить
1. Разверните панель той же или более новой версии (docker compose up) и
   войдите в нее.
2. Меню -> "Восстановить из файла..." и выберите этот архив (или
   "Авто-бэкапы...", если архив лежит в data/backups). Панель спросит пароль,
   заменит все таблицы и data/, страница перезагрузится.
3. Учетная запись админа и пароль после восстановления - из архива. Значения
   из `.env` при старте их не трогают; пароль из `.env` применится только с
   `ACONTROL_ADMIN_PASSWORD_RESET=1` (аварийный сброс, флаг потом убрать).

В PostgreSQL роль панели должна владеть последовательностями ее таблиц или
иметь права роли-владельца, чтобы пересчитать номера в транзакции восстановления.

Откат на СТАРУЮ версию панели: старый образ не стартует на базе новой схемы
(alembic "Can't locate revision"). Остановите панель, удалите data/postgres,
поднимите старую версию на пустой базе и восстановите архив, лучше снятый
до обновления (данные, которых старая версия не знает, она пропустит).
"""


def _to_jsonable(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _dump_row(row) -> dict:
    return {c.name: _to_jsonable(getattr(row, c.name)) for c in row.__table__.columns}


def _retired_issue(request_id: str) -> dict:
    return {"request_id": request_id, "server_id": 0, "owner_id": 0, "protocol": "",
            "prefix": "", "count": 0, "items": [], "complete": True}


def _add_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mtime = 0
    tar.addfile(info, io.BytesIO(data))


def _skip_data_dir(name: str) -> bool:
    """Что внутри ./data НЕ кладём в бэкап и не восстанавливаем: сырые файлы
    кластера Postgres (postgres, pgdata и откатные postgres.v17 и т.п.), сами
    бэкапы, ключи TLS/ACME Caddy (caddy), пульс с токеном Telegram (heartbeat,
    панель перепишет его сама через минуту) и временные каталоги панели."""
    return (
        name in ("backups", "caddy", "heartbeat", "heartbeat.tmp")
        or name.startswith(backup_files.WORK_PREFIX)
        # временные загрузки проверки геобаз (до сотен МБ)
        or name.startswith(geo_vet.WORK_PREFIX)
        or name.startswith("postgres")
        or name.startswith("pgdata")
    )


def _sqlite_runtime_paths(session) -> set[str]:
    """SQLite восстанавливаем из db.json, никогда копированием открытой БД.

    Сырые main/WAL/SHM/journal могут быть несогласованными; запись поверх
    живого файла после JSON-restore откатывает в том числе версии токенов.
    """
    url = session.bind.url
    if url.get_backend_name() != "sqlite" or not url.database or url.database == ":memory:":
        return set()
    path = os.path.normcase(os.path.realpath(url.database))
    return {path + suffix for suffix in ("", "-wal", "-shm", "-journal")}


def _restore_files(tar: tarfile.TarFile, data_dir: str, sqlite_paths: set[str]) -> dict[Path, tarfile.TarInfo]:
    """Проверяет пути архива и существующие типы файлов до записи в БД."""
    root = Path(data_dir).resolve()
    files: dict[Path, tarfile.TarInfo] = {}
    directories: set[Path] = set()
    for member in tar.getmembers():
        if not (member.isfile() or member.isdir()) or not member.name.startswith("data/"):
            continue
        ssh_archives.validate_path(root, member.name)
        rel = member.name[len("data/"):]
        if not rel or ".." in rel or os.path.isabs(rel) or _skip_data_dir(rel.split("/", 1)[0]):
            continue
        target = (root / rel).resolve()
        if not target.is_relative_to(root) or os.path.normcase(target) in sqlite_paths:
            continue
        if target == root:
            if member.isfile():
                raise ValueError("в архиве файл занимает путь каталога данных")
            continue
        if _skip_data_dir(target.relative_to(root).parts[0]):
            continue
        if member.isfile():
            if target in files:
                raise ValueError("в архиве несколько файлов с одинаковым путем")
            files[target] = member
        else:
            directories.add(target)
        for parent in target.parents:
            directories.add(parent)
            if parent == root:
                break
    if (
        files.keys() & directories
        or any(path.exists() and not path.is_file() for path in files)
        or any(path.exists() and not path.is_dir() for path in directories)
    ):
        raise ValueError("конфликт файла и каталога при восстановлении данных")
    return files


class _BoundedReads:
    """Распакованный поток для tarfile: пока идем по заголовкам, через read()
    можно прочитать не больше limit байт суммарно. Данные файлов tarfile при
    этом пропускает seek-ом, а читает только заголовки (Python 3.15 - кусками),
    так что огромный PAX/GNU-заголовок отвергается, не заняв память. После
    проверки limit снимаем."""

    def __init__(self, raw, limit: int | None):
        self.raw, self.limit = raw, limit

    def read(self, size: int = -1) -> bytes:
        if self.limit is not None:
            if size is None or size < 0 or size > self.limit:
                raise HTTPException(413, _TOO_BIG)
            self.limit -= size
        return self.raw.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.raw.seek(offset, whence)

    def tell(self) -> int:
        return self.raw.tell()


def _open_restore_archive(body: bytes) -> tarfile.TarFile:
    raw = gzip.GzipFile(fileobj=io.BytesIO(body))
    stream = _BoundedReads(raw, _MAX_TAR_HEADERS)
    tar = tarfile.open(fileobj=stream, mode="r:")
    _check_unpacked_size(tar)
    # tarfile stops at the end-of-archive block, and the gzip checksum comes after
    # it: without reading to the end a flipped bit in a client key goes unnoticed.
    while raw.read(1024 * 1024):
        if raw.tell() > _MAX_RESTORE_UNPACKED + _MAX_TAR_HEADERS:
            raise HTTPException(413, _TOO_BIG)
    stream.limit = None
    return tar


def _check_unpacked_size(tar: tarfile.TarFile) -> None:
    """Размеры берем из заголовков tar до чтения содержимого и прерываемся на
    первом превышении: огромный член архива даже не распаковывается."""
    total = count = 0
    for member in tar:
        count += 1
        total += max(member.size, 0)
        if count > _MAX_RESTORE_MEMBERS or total > _MAX_RESTORE_UNPACKED:
            raise HTTPException(413, _TOO_BIG)


def verify_archive(archive: bytes) -> list[str]:
    """Self-тест бэкапа: архив открывается, MANIFEST/db.json парсятся, число строк
    сходится с манифестом (ловит обрыв записи/битый файл), а критичные данные —
    админ и приватный ssh-ключ панели — на месте. Возвращает список проблем;
    пустой список = бэкап целый и восстановимый."""
    if len(archive) > _MAX_RESTORE_BYTES:
        return [_TOO_BIG]
    try:
        with _open_restore_archive(archive) as tar:
            names = set(tar.getnames())
            mf = tar.extractfile("MANIFEST.json")
            dbf = tar.extractfile("db.json")
            if mf is None or dbf is None:
                return ["в архиве нет MANIFEST.json или db.json"]
            manifest = json.loads(mf.read())
            dump = json.loads(dbf.read())
    except HTTPException as exc:  # the same limits as in a restore
        return [str(exc.detail)]
    except (tarfile.TarError, OSError, EOFError, zlib.error, KeyError, ValueError) as exc:
        return [f"архив не открывается/не парсится: {exc}"]

    errors: list[str] = []
    for tbl, cnt in manifest.get("tables", {}).items():
        actual = len(dump.get(tbl, []))
        if actual != cnt:
            errors.append(f"{tbl}: манифест {cnt} ≠ db.json {actual} (обрыв записи?)")
    if not dump.get("users"):
        errors.append("нет админа (таблица users пуста) — после restore не войти")
    if not any(n.endswith("ssh/id_ed25519") for n in names):
        errors.append("нет приватного ssh-ключа панели (data/ssh/id_ed25519)")
    return errors


@bulk_issue_state.guard(restore=True)
async def _build_archive(
    session, data_dir: str, version: str, include_traffic: bool = False
) -> bytes:
    await _require_no_ssh_change(session)
    dump: dict[str, list] = {}
    sqlite_paths = _sqlite_runtime_paths(session)
    for model in _MODELS:
        # лёгкий бэкап: историю трафика (сотни МБ) не тащим — она некритична
        if model in _TRAFFIC_MODELS and not include_traffic:
            continue
        if model is BulkClientIssue:
            ids = await session.scalars(select(BulkClientIssue.request_id))
            dump[model.__tablename__] = [_retired_issue(request_id) for request_id in ids]
        else:
            rows = (await session.scalars(select(model))).all()
            dump[model.__tablename__] = [_dump_row(r) for r in rows]

    manifest = {
        "app": "Amnezia Control",
        "version": version,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "include_traffic": include_traffic,
        "tables": {name: len(rows) for name, rows in dump.items()},
    }

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        _add_bytes(tar, "MANIFEST.json", json.dumps(manifest, indent=2).encode())
        _add_bytes(tar, "RESTORE.md", _RESTORE.encode())
        _add_bytes(
            tar, "db.json",
            json.dumps(dump, ensure_ascii=False, indent=2).encode("utf-8"),
        )
        # data-каталог панели (ssh-ключи и пр.). ВАЖНО: исключаем postgres —
        # его бинд-маунт лежит внутри ./data, но БД уже сохранена в db.json,
        # а сырые файлы кластера огромны и не нужны. Префиксом ловим и откатные
        # каталоги вроде postgres.v17 (остаются после мажорного апгрейда).
        if os.path.isdir(data_dir):
            for root, dirs, files in os.walk(data_dir):
                dirs[:] = [d for d in dirs if not _skip_data_dir(d)]
                if os.path.samefile(root, data_dir):
                    files = [f for f in files if not _skip_data_dir(f)]
                for fn in files:
                    full = os.path.join(root, fn)
                    if os.path.normcase(os.path.realpath(full)) in sqlite_paths:
                        continue
                    rel = os.path.relpath(full, data_dir).replace(os.sep, "/")
                    try:
                        with open(full, "rb") as fh:
                            _add_bytes(tar, f"data/{rel}", fh.read())
                    except OSError:
                        continue
    return buf.getvalue()


async def build_restorable(session, settings) -> bytes:
    """Traffic history grows past what a restore accepts on a panel with hundreds
    of clients. Such an archive is useless, so it is made again without history."""
    archive = await _build_archive(
        session, settings.data_dir, settings.version, settings.backup_include_traffic
    )
    if settings.backup_include_traffic and _TOO_BIG in await asyncio.to_thread(verify_archive, archive):
        log.warning("backup with traffic history is too big to restore, made without the history")
        archive = await _build_archive(session, settings.data_dir, settings.version, False)
    return archive


async def _confirm(user, password: str, request: Request, session, what: str) -> None:
    """Повторный ввод пароля перед выдачей или заменой всей панели. В бэкапе
    SSH-ключ ко всем нодам, секрет 2FA и приватные ключи клиентов: по одному
    токену он превращал украденную сессию в постоянный доступ к нодам."""
    try:
        await stepup.verify(user, password, request)
    except HTTPException as exc:
        if reason := stepup.denied_reason(exc):
            await audit.record(session, user.username, f"{what}_denied", "", reason)
        raise


async def _announce(session, user, request: Request, action: str, title) -> None:
    await audit.record(session, user.username, action, "", client_ip(request))
    await alerts.security_alert(
        session, get_settings(),
        alerts.Card("warn", "🗄", title,
                    alerts.t("{user} с {ip}", user=user.username, ip=client_ip(request))),
    )


@router.post("/download")
async def download_backup(
    body: StepUpRequest, request: Request, user: CurrentUser, session: SessionDep
) -> Response:
    await _confirm(user, body.password, request, session, "backup_download")
    settings = get_settings()
    archive = await build_restorable(session, settings)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"acontrol-backup-{stamp}.tar.gz"
    await _announce(
        session, user, request, "backup_download", alerts.t("Скачан бэкап панели")
    )
    return Response(
        content=archive,
        media_type="application/gzip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _coerce_row(model, row: dict) -> dict:
    """Приводит значения из JSON к типам колонок (ISO-строки → datetime)."""
    if model is ClientMetadata:
        from app.metadata_schemas import ClientMetadataRequest
        row = {**row, **ClientMetadataRequest.model_validate(row).model_dump()}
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


async def _require_no_ssh_change(session) -> None:
    if await session.scalar(select(SshAccessChange.id).where(
            SshAccessChange.phase.not_in(ssh_access.TERMINAL)).limit(1)):
        raise HTTPException(409, "Завершите восстановление незавершенной настройки SSH перед резервным копированием или восстановлением панели")


def _validate_awg_journal(prepared: dict[str, list[dict]]) -> None:
    """A restored pending transaction must retain its exact profile snapshot.

    Never print payloads: both sides contain the same private client keys.
    Prepared + remotely committed stays unknown in normal recovery; restoring
    the archive must not turn that state into permission to roll back the node.
    """
    from app.awg_settings import previous_binding
    seen, pending_servers = set(), set()
    for change in prepared.get(AwgSettingsChange.__tablename__, []):
        token, phase, payload = change.get("id"), change.get("phase"), change.get("payload")
        sid, protocol = change.get("server_id"), change.get("protocol")
        if (not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token)
                or token in seen or phase not in ("prepared", "applied", "done", "rolledback")
                or type(sid) is not int or sid <= 0 or protocol not in ("awg", "awg3")
                or not isinstance(payload, dict)):
            raise ValueError("Неверный журнал изменения настроек AmneziaWG в архиве")
        seen.add(token)
        if phase in ("done", "rolledback"):
            if payload:
                raise ValueError("Завершенный журнал AmneziaWG содержит незавершенное состояние")
            continue
        if sid in pending_servers:
            raise ValueError("Неверный журнал изменения настроек AmneziaWG в архиве")
        pending_servers.add(sid)
        previous_binding(payload)
        tables = (Server.__tablename__, AwgConfig.__tablename__, PausedClient.__tablename__)
        if any(table not in prepared for table in tables) or not any(
                row.get("id") == sid for row in prepared[Server.__tablename__]):
            raise ValueError("В архиве нет связанных данных незавершенного изменения AmneziaWG")
        for key, model, field in (("profiles", AwgConfig, "config"), ("paused", PausedClient, "data")):
            items = payload.get(key)
            if not isinstance(items, list):
                raise ValueError("Неверные данные восстановления AmneziaWG в архиве")
            rows = {}
            for row in prepared[model.__tablename__]:
                row_id = row.get("id")
                if type(row_id) is not int or row_id <= 0 or row_id in rows:
                    raise ValueError("Неверные данные восстановления AmneziaWG в архиве")
                rows[row_id] = row
            ids = set()
            for item in items:
                if (not isinstance(item, dict) or type(item.get("id")) is not int
                        or item["id"] in ids or not all(isinstance(item.get(k), str) for k in ("old", "new"))):
                    raise ValueError("Неверные данные восстановления AmneziaWG в архиве")
                ids.add(item["id"])
                row = rows.get(item["id"], {})
                if (row.get("server_id") != sid or row.get("protocol") != protocol
                        or row.get(field) != item["new" if phase == "applied" else "old"]):
                    raise ValueError("Журнал AmneziaWG не согласован с профилями в архиве")
            expected = {row_id for row_id, row in rows.items()
                        if row.get("server_id") == sid and row.get("protocol") == protocol}
            if ids != expected:
                raise ValueError("Журнал AmneziaWG не согласован с профилями в архиве")


async def _reset_sequences(session, models) -> None:
    """Explicit integer IDs need reseeding; journal tokens have no sequence."""
    dialect = session.bind.dialect
    if dialect.name != "postgresql":
        return
    for model in models:
        pk = list(model.__table__.primary_key.columns)
        if len(pk) == 1 and pk[0].name == "id" and isinstance(pk[0].type, Integer):
            table = dialect.identifier_preparer.quote(model.__tablename__)
            sequence = (await session.execute(text(
                f"SELECT format('%I.%I', ns.nspname, seq.relname), "
                f"(SELECT COALESCE(MAX(id)::bigint + 1, 1) FROM {table}) "
                "FROM pg_catalog.pg_class seq "
                "JOIN pg_catalog.pg_namespace ns ON ns.oid = seq.relnamespace "
                "WHERE seq.oid = CAST(pg_get_serial_sequence(:table, 'id') AS regclass)"
            ), {"table": table})).one_or_none()
            if sequence is not None:
                name, next_id = sequence
                # RESTART rolls back with the transaction. setval does not.
                connection = await session.connection()
                await connection.exec_driver_sql(f"ALTER SEQUENCE {name} RESTART WITH {int(next_id)}")


def _commit_rejected(exc: BaseException) -> bool:
    """Compensate only when the driver reports the transaction did not commit."""
    if not isinstance(exc, DBAPIError) or exc.connection_invalidated:
        return False
    if isinstance(exc, IntegrityError) or getattr(exc.orig, "sqlstate", None) in ("40001", "40P01"):
        return True
    sqlite_code = getattr(exc.orig, "sqlite_errorcode", None)
    return isinstance(sqlite_code, int) and (sqlite_code & 0xFF) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


async def _commit_restore(session, data_dir: str, files, stale, tar) -> None:
    copies = None
    try:
        with backup_files.replace_files(data_dir, files, stale, tar) as copies:
            try:
                await session.commit()
            except BaseException as exc:
                if not _commit_rejected(exc):
                    copies.retain = True
                raise
    except BaseException as exc:
        try:
            await session.rollback()
        except Exception:
            log.warning("Could not roll back database session after failed panel restore")
        if not isinstance(exc, Exception):
            raise
        if isinstance(exc, backup_files.RestoreRollbackError):
            raise HTTPException(500, f"Не удалось полностью вернуть файлы. Проверьте каталог {exc} перед повтором.") from exc
        if copies is not None and copies.retain:
            message = "Результат записи в БД неизвестен. Проверьте состояние панели перед повтором."
            if copies.directory:
                message += f" Исходные файлы сохранены в каталоге {copies.directory.name}."
            raise HTTPException(500, message) from exc
        if isinstance(exc, (OSError, tarfile.TarError, EOFError, DBAPIError)):
            raise HTTPException(500, "Не удалось завершить восстановление панели") from exc
        raise


@router.get("/list")
async def list_backups(_: CurrentUser) -> dict:
    from app import autobackup

    settings = get_settings()
    return {"backups": autobackup.list_backups(settings.data_dir)}


@router.post("/now")
async def backup_now(user: CurrentUser, session: SessionDep) -> dict:
    """Сделать бэкап немедленно (в data/backups), переиспользуя текущую сессию."""
    from app import autobackup

    settings = get_settings()
    d = autobackup.ensure_backups_dir(settings.data_dir)
    archive = await build_restorable(session, settings)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path, problems = autobackup.save_checked(d, f"acontrol-backup-{stamp}.tar.gz", archive)
    if problems:
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "бэкап не записан: " + "; ".join(problems),
        )
    autobackup._prune(d, settings.backup_keep)
    await audit.record(session, user.username, "backup_create", os.path.basename(path))
    return {"filename": os.path.basename(path)}


@router.post("/file/{filename}")
async def download_saved_backup(
    filename: str, body: StepUpRequest, request: Request, user: CurrentUser,
    session: SessionDep,
) -> Response:
    from app import autobackup

    await _confirm(user, body.password, request, session, "backup_download")
    settings = get_settings()
    if not autobackup.is_backup_name(filename):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "некорректное имя файла")
    path = os.path.join(autobackup.backups_dir(settings.data_dir), filename)
    if not os.path.isfile(path):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "бэкап не найден")
    with open(path, "rb") as fh:
        data = fh.read()
    await _announce(
        session, user, request, "backup_download",
        alerts.t("Скачан бэкап панели {name}", name=filename),
    )
    return Response(
        content=data,
        media_type="application/gzip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _channels(cfg: dict) -> tuple:
    return tuple(cfg.get(k) or "" for k in (
        "telegram_token", "telegram_chat", "telegram_topic", "telegram_api", "webhook"))


@router.post("/restore")
@bulk_issue_state.guard(restore=True)
async def restore_backup(
    request: Request, response: Response, user: CurrentUser, session: SessionDep,
) -> dict:
    """Восстановление из архива (тело запроса = tar.gz от POST /backup/download).

    ПЕРЕЗАПИСЫВАЕТ все таблицы, включая учетку админа, и SSH-ключ панели
    данными из архива, поэтому нужен пароль: тело занято архивом, и он идет
    заголовком X-Confirm-Password (в URL пароль попал бы в логи прокси).
    """
    await _confirm(
        user, stepup.header_password(request), request, session,
        "restore",
    )
    # ограничение размера тела (бэкапы маленькие; защита от memory-DoS)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > _MAX_RESTORE_BYTES:
        raise HTTPException(413, "архив слишком большой")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_RESTORE_BYTES:
            raise HTTPException(
                413, "архив слишком большой"
            )
        chunks.append(chunk)
    body = b"".join(chunks)
    try:
        tar = _open_restore_archive(body)
    except (tarfile.TarError, OSError, EOFError, zlib.error) as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "не удалось прочитать архив (ожидается .tar.gz)"
        ) from exc

    try:
        db_member = tar.extractfile("db.json")
        if db_member is None:
            raise KeyError
        dump = json.loads(db_member.read())
    except (KeyError, ValueError, tarfile.TarError, OSError, EOFError) as exc:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "в архиве нет валидного db.json"
        ) from exc

    if not isinstance(dump, dict):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "db.json должен содержать объект таблиц")
    # SSH compensation belongs to the panel which prepared it. An archive from
    # another revision must not silently discard an unresolved node operation.
    ssh_journal = dump.get(SshAccessChange.__tablename__, [])
    if not isinstance(ssh_journal, list) or any(not isinstance(row, dict) for row in ssh_journal):
        raise HTTPException(400, "В архиве неверный журнал настройки SSH")
    if any(row.get("phase") not in ssh_access.TERMINAL for row in ssh_journal):
        raise HTTPException(409, "В архиве есть незавершенная настройка SSH; сначала восстановите ее на исходной панели")
    # Проверяем структуру и даты до DELETE: поврежденный expires_at нельзя
    # превращать в NULL, иначе ограниченный клиент становится бессрочным.
    prepared: dict[str, list[dict]] = {}
    try:
        for model in _MODELS:
            if model.__tablename__ not in dump:
                continue
            rows = dump[model.__tablename__]
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                raise ValueError(f"{model.__tablename__}: ожидается список строк")
            if model is User and not rows:
                raise ValueError("users: нет учетной записи для входа")
            prepared[model.__tablename__] = [_coerce_row(model, row) for row in rows]
        _validate_awg_journal(prepared)
        if Server.__tablename__ in prepared:
            ssh_archives.validate_servers(prepared[Server.__tablename__])
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc

    settings = get_settings()
    try:
        files = _restore_files(tar, settings.data_dir, _sqlite_runtime_paths(session))
        ssh_requires_prepare = ssh_archives.validate_keys(tar, files, settings.data_dir, prepared.get(Server.__tablename__, []))
        stale_ssh_keys = ssh_archives.missing_key_files(files, settings.data_dir) if Server.__tablename__ in prepared else []
        for row in prepared.get(Server.__tablename__, []):
            if row.get("id") in ssh_requires_prepare:
                row["last_check_ok"] = None
                row["last_check_info"] = json.dumps({"ssh_route_pending": True})
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
    except (tarfile.TarError, OSError, EOFError, RuntimeError) as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "не удалось прочитать файлы архива") from exc

    # восстанавливаем ТОЛЬКО таблицы, присутствующие в db.json. Отсутствующие
    # (напр. история трафика в лёгком бэкапе) не трогаем — иначе restore затёр бы
    # их существующие строки пустотой.
    # имя SSH-пользователя уходит в скрипт настройки под root - чужой архив не
    # должен протаскивать туда команды. Проверяем ДО очистки таблиц.
    for row in dump.get(Server.__tablename__) or []:
        if isinstance(row, dict) and not sshops.valid_ssh_user(row.get("ssh_user")):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                f"в архиве недопустимое имя SSH-пользователя: {row.get('ssh_user')!r}",
            )
    present = [m for m in _MODELS if m.__tablename__ in dump]
    await _require_no_ssh_change(session)
    if cascadejob.any_running():
        # its final status would land on the restored row with the same id
        raise HTTPException(409, "Дождитесь окончания установки каскада перед восстановлением панели")
    # Archived server IDs must never inherit a live preview or old compensation
    # plan. SSH nodes themselves are not changed by a panel backup restore.
    if Server in present:
        await session.execute(delete(SshAccessChange))
    # Older archives predate display labels. Server/client IDs restored from
    # them must not inherit labels belonging to the current database.
    if Server in present and ClientMetadata not in present:
        present.append(ClientMetadata)
        prepared[ClientMetadata.__tablename__] = []
    if Server in present and NodeResourceSample not in present:
        present.append(NodeResourceSample)
        prepared[NodeResourceSample.__tablename__] = []
    # Panel backups do not roll back VPN nodes. Replaying an archived plan can
    # re-enable a revoked credential; IDs can also map to different users and
    # nodes after restore. Keep only retired request IDs, including IDs newer
    # than the backup. Live pending plans must be reconciled on the node first.
    live_issues = (await session.execute(select(
        BulkClientIssue.request_id, BulkClientIssue.complete,
    ))).all()
    if any(not complete for _, complete in live_issues):
        raise HTTPException(409, "Завершите или отмените незавершенную групповую выдачу перед восстановлением панели")
    # An older archive may have no journal at all. Replacing its server/profile
    # IDs must never erase or rebind a live compensation record. The restore
    # guard also excludes writers/recovery for the entire check + replacement.
    if await session.scalar(select(AwgSettingsChange.id).where(
            AwgSettingsChange.phase.not_in(("done", "rolledback"))).limit(1)):
        raise HTTPException(409, "Разрешите незавершенное изменение настроек AmneziaWG перед восстановлением панели")
    if Server in present and AwgSettingsChange not in present:
        # Legacy archives have no settings journal. Only terminal live rows can
        # reach here; discard them rather than attach old transaction IDs to a
        # different node/profile which inherits a restored inventory ID.
        present.append(AwgSettingsChange)
        prepared[AwgSettingsChange.__tablename__] = []
    journal = BulkClientIssue.__tablename__
    ids = {request_id for request_id, _ in live_issues}
    try:
        ids.update(str(uuid.UUID(row["request_id"])) for row in prepared.get(journal, []))
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(400, "В архиве неверный идентификатор групповой выдачи") from exc
    if ids:
        prepared[journal] = [_retired_issue(request_id) for request_id in sorted(ids)]
        if BulkClientIssue not in present:
            present.append(BulkClientIssue)
    # The restore alert also goes to the channels set before it: a restored
    # archive may bring other channels or none, and the owner would not learn
    # that the panel was overwritten.
    previous_alerts = await settings_store.get_alert_config(session, settings)
    # Старый архив не должен оживлять JWT или отозванные API-ключи.
    retired_keys = []
    if ApiKey in present:
        archived_keys = {}
        for row in prepared[ApiKey.__tablename__]:
            prefix = row.get("prefix")
            if not isinstance(prefix, str) or not prefix or prefix in archived_keys:
                raise HTTPException(400, "В архиве неверный или повторяющийся префикс API-ключа")
            archived_keys[prefix] = row
        for key in await session.scalars(select(ApiKey)):
            archived = archived_keys.get(key.prefix)
            if archived is None:
                # Удаление ключа при восстановлении тоже отзывает доступ.
                # Сохраняем отзыв для следующего архива, где ключ ещё активен.
                retired_keys.append({
                    column.name: getattr(key, column.name)
                    for column in ApiKey.__table__.columns if not column.primary_key
                } | {"revoked": True})
            elif key.revoked:
                archived["revoked"] = True
    # Сначала блокируем учетные записи, как при выдаче доверия.
    # Иначе параллельный вход может создать доверие после очистки устройств.
    old_versions = dict((await session.execute(
        update(User).values(token_version=User.token_version)
        .returning(User.username, User.token_version)
        .execution_options(synchronize_session=False)
    )).all())
    # Сессии и доверие привязаны к состоянию панели до восстановления.
    await session.execute(delete(RememberedSession))
    await session.execute(delete(TrustedDevice))
    # The history stays only with a server that is the same node as before: after a
    # restore an ID can belong to another node, and its graphs and the "clients
    # gone" alert would use foreign numbers.
    if Server in present:
        live_hosts = dict((await session.execute(select(Server.id, Server.host))).all())
        same = [row["id"] for row in prepared[Server.__tablename__]
                if "id" in row and live_hosts.get(row["id"], "") == row.get("host")]
        for model in (TrafficSample, ClientTrafficSample):
            if model not in present:
                await session.execute(delete(model).where(model.server_id.not_in(same)))
    restored: dict[str, int] = {}
    for model in reversed(present):
        await session.execute(delete(model))
    for model in present:
        rows = prepared[model.__tablename__]
        for row in rows:
            await session.execute(insert(model).values(**row))
        restored[model.__tablename__] = len(rows)
    if User in present:
        rows = (
            await session.execute(select(User.id, User.username, User.token_version))
        ).all()
        for uid, name, ver in rows:
            await session.execute(
                update(User).where(User.id == uid).values(
                    token_version=max(old_versions.get(name, 0), ver or 0) + 1
                )
            )
    # Postgres: строки вставлены с явными id, но identity-sequence не сдвинулась →
    # следующий INSERT упал бы на duplicate key. Догоняем sequence до max(id).
    # (На SQLite не нужно; таблицы с натуральным PK — server_status/app_settings/
    # node_metrics — пропускаем, у них нет sequence на id.)
    await _reset_sequences(session, present)
    expired = 0
    if ClientLimit in present:
        # An expiry from the archive may be older than the one the owner has set
        # since. See expiry.RESTORE_HOLD.
        restored_at = datetime.now(timezone.utc)
        await session.execute(delete(AppSetting).where(AppSetting.key == expiry.RESTORED_KEY))
        await session.execute(insert(AppSetting).values(
            key=expiry.RESTORED_KEY, value=restored_at.isoformat()))
        expired = sum(1 for row in prepared[ClientLimit.__tablename__]
                      if row.get("expires_at") and alerts._aware(row["expires_at"]) < restored_at)
    if retired_keys:
        await session.execute(insert(ApiKey), retired_keys)
    if ApiKey in present:
        # a key limited to a server missing from the archive would match a
        # server added later under the same id
        await apikeys.forget_servers(session, existing=set(await session.scalars(select(Server.id))))
    await _commit_restore(session, settings.data_dir, files, stale_ssh_keys, tar)
    remembered_sessions.clear_cookie(response)
    trusted_devices.clear_cookie(response)
    response.headers["Cache-Control"] = "no-store"

    await audit.record(
        session, user.username, "restore", "", f"строк: {sum(restored.values())}"
    )
    card = alerts.Card("warn", "🗄", alerts.t("Панель восстановлена из бэкапа"),
                       alerts.t("{user} с {ip}", user=user.username, ip=client_ip(request)))
    await alerts.security_alert(session, get_settings(), card)
    current = await settings_store.get_alert_config(session, get_settings())
    if alerts.alerts_enabled(previous_alerts) and _channels(previous_alerts) != _channels(current):
        try:
            await alerts.send_card(previous_alerts, get_settings(), card)
        except Exception:  # noqa: BLE001
            log.warning("restore alert to the previous channels failed", exc_info=True)
    out: dict = {"restored": restored}
    if expired:
        out["expired_held"] = {"clients": expired, "days": expiry.RESTORE_HOLD.days}
    if ssh_requires_prepare:
        out["ssh_requires_check"] = ssh_requires_prepare
    # все старые токены отозваны версией; тому, кто восстанавливал (он только
    # что ввел пароль), выдаем новый, чтобы не выкидывать его на вход
    ver = await session.scalar(
        select(User.token_version).where(User.username == user.username)
    )
    if ver is not None:
        out["access_token"] = create_access_token(
            user.username, settings.jwt_secret, settings.jwt_ttl_minutes, ver
        )
    return out
