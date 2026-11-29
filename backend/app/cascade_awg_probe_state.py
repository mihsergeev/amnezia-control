"""Latest AWG probe outcomes and short-lived receipts for creating a cascade."""

import json
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.conflict import conflict
from app.models import AppSetting, Server
from app.schemas import CascadeCreate

RECEIPT_TTL = timedelta(minutes=15)
MAX_RESULTS = 24
FAILURE_TOMBSTONE_TTL = timedelta(hours=24)
MAX_FAILURE_TOMBSTONES = 96
MEASUREMENT_FIELDS = frozenset({
    "address_family", "transport", "measurement", "purpose", "run_id", "requested_bytes", "status", "ok", "bytes",
    "secs", "mbps", "checked_at", "entry_ip", "exit_ip", "entry_port", "exit_port", "entry_nat", "exit_nat",
})


def _key(entry: Server, exit_: Server) -> str:
    return f"cascade_awg_probe:{entry.id}:{exit_.id}"


def _node_identity(server: Server) -> str:
    fields = [server.created_at.isoformat(), server.host, server.ssh_port, server.ssh_user, server.ssh_jump_server_id]
    return sha256(json.dumps(fields).encode()).hexdigest()


def _state(row: AppSetting | None, entry: Server, exit_: Server) -> dict:
    nodes = [_node_identity(entry), _node_identity(exit_)]
    if row is not None:
        saved = json.loads(row.value)
        if saved["nodes"] == nodes:
            return saved
    return {"nodes": nodes, "sequence": 0, "results": [], "failure_tombstones": {}}


def _requested(body: CascadeCreate) -> str:
    return json.dumps([body.address_family, body.entry_endpoint, body.exit_endpoint,
                       body.entry_ipv4_source, body.entry_port, body.exit_port])


def _effective(family: str, fields: dict) -> str | None:
    values = [fields.get(key) for key in ("entry_ip", "exit_ip", "entry_port", "exit_port")]
    return json.dumps([family, *values]) if all(values) else None


def _fingerprints(requested: str, effective: str | None) -> set[str]:
    keys = {sha256(f"requested:{requested}".encode()).hexdigest()}
    if effective is not None:
        keys.add(sha256(f"effective:{effective}".encode()).hexdigest())
    return keys


def _remember(state: dict, latest: dict) -> None:
    now = datetime.now(timezone.utc)
    tombstones = {key: value for key, value in state.get("failure_tombstones", {}).items()
                  if value[1] > now.timestamp()}
    for key in _fingerprints(latest["requested"], latest["effective"]):
        tombstones.pop(key, None)
    cutoff = (now + FAILURE_TOMBSTONE_TTL).timestamp()
    # Keep only the newest outcome for each requested or effective profile.
    retained, covered = [], set()
    for item in [latest, *state["results"]]:
        keys = _fingerprints(item["requested"], item["effective"]) - covered
        if not keys:
            continue
        covered.update(keys)
        if len(retained) < MAX_RESULTS:
            retained.append(item)
        elif not item["passed"]:
            for key in keys:
                tombstones[key] = [item["sequence"], cutoff]
    state["results"] = retained
    # Preserve recent evicted failures only for their exact settings. An unrelated
    # port or address family should continue to work without a legacy receipt.
    state["failure_tombstones"] = dict(sorted(
        tombstones.items(), key=lambda pair: pair[1][0], reverse=True,
    )[:MAX_FAILURE_TOMBSTONES])
    state.pop("older_failure", None)


def _recheck(code: str, message: str) -> HTTPException:
    error = conflict(code, message)
    return HTTPException(error.status_code, {"code": code, "message": error.detail})


def _failed() -> HTTPException:
    return _recheck("cascade_awg_probe_failed",
                    "Последняя проверка AWG для этих настроек не прошла. Повторите проверку перед сборкой.")


def stale() -> HTTPException:
    return _recheck("cascade_awg_probe_stale", "Настройки или результат проверки AWG устарели. Повторите проверку.")


async def save(
    session: AsyncSession, body: CascadeCreate, entry: Server, exit_: Server, user_id: int, result: dict,
) -> tuple[str | None, datetime | None]:
    # Probe and create both hold the ordered node locks. Commit the outcome
    # before releasing them, independently of the response's GeoIP lookup.
    key = _key(entry, exit_)
    row = await session.get(AppSetting, key, populate_existing=True)
    state = _state(row, entry, exit_)
    state["sequence"] += 1
    request_key = _requested(body)
    effective = _effective(body.address_family, result)
    passed = effective is not None and result["status"] == "ok" and result["ok"] is True
    if effective is None:
        # A rerun may fail on SSH before resolving ports. Supersede the
        # link most recently resolved for this same request, if known.
        previous = next((item for item in state["results"] if item["requested"] == request_key), None)
        if previous is not None:
            effective = previous["effective"]
    item = {"sequence": state["sequence"], "requested": request_key, "effective": effective, "passed": passed}
    expires_at, receipt = None, None
    if passed:
        expires_at = datetime.fromisoformat(result["checked_at"]) + RECEIPT_TTL
        receipt = str(uuid4())
        item.update(receipt=receipt, user_id=user_id, expires_at=expires_at.isoformat(),
                    measurement={key: result[key] for key in MEASUREMENT_FIELDS if key in result})
    _remember(state, item)
    if row is None:
        row = AppSetting(key=key)
        session.add(row)
    row.value = json.dumps(state, ensure_ascii=False)
    await session.commit()
    return receipt, expires_at


async def check(
    session: AsyncSession, body: CascadeCreate, entry: Server, exit_: Server, user_id: int, params: dict,
) -> dict | None:
    row = await session.get(AppSetting, _key(entry, exit_), populate_existing=True)
    state = _state(row, entry, exit_)
    request_key = _requested(body)
    requested = next((item for item in state["results"] if item["requested"] == request_key), None)
    effective = _effective(body.address_family, params)
    actual = next((item for item in state["results"] if effective is not None and item["effective"] == effective), None)
    if body.probe_receipt is not None:
        if requested is not None and not requested["passed"]:
            raise _failed()
        if (requested is None or requested.get("receipt") != str(body.probe_receipt)
                or requested["user_id"] != user_id or requested["effective"] != effective
                or datetime.fromisoformat(requested["expires_at"]) <= datetime.now(timezone.utc)):
            raise stale()

    # A pass on different effective ports cannot clear a failure on the link
    # that would actually be installed. An equivalent newer pass can clear it.
    latest = actual
    if (requested is not None and (not requested["passed"] or requested["effective"] == effective)
            and (actual is None or requested["sequence"] > actual["sequence"])):
        latest = requested
    if latest is not None and not latest["passed"]:
        raise _failed()
    tombstones = state.get("failure_tombstones", {})
    now = datetime.now(timezone.utc).timestamp()
    latest_sequence = latest["sequence"] if latest is not None else 0
    for key in _fingerprints(request_key, effective) & tombstones.keys():
        sequence, expires_at = tombstones[key]
        if sequence > latest_sequence and expires_at > now:
            raise _failed()
    if body.probe_receipt is not None and (latest is None or latest["receipt"] != str(body.probe_receipt)):
        raise stale()
    return actual.get("measurement") if actual is not None else None
