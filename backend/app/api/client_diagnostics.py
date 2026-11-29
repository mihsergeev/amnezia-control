"""Operator-owned reports and a one-time browser capability."""

import ipaddress
from typing import Annotated, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.requests import ClientDisconnect

from app import client_diagnostics as diagnostics
from app.clientip import client_ip
from app.deps import CurrentUser


router = APIRouter(prefix="/client-diagnostics", tags=["client-diagnostics"])
_NO_STORE = {"Cache-Control": "no-store"}
_BODY_LIMIT = 2048
_Body = TypeVar("_Body", bound=BaseModel)


class StartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    server_id: int = Field(gt=0, le=2**31 - 1)
    protocol: diagnostics.Protocol
    client_id: str = Field(min_length=1, max_length=128)


class ObserveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    token: str = Field(min_length=43, max_length=43, pattern="^[A-Za-z0-9_-]{43}$")


async def _checks(request: Request, response: Response) -> diagnostics.Checks:
    response.headers.update(_NO_STORE)
    return request.app.state.client_diagnostics


Checks = Annotated[diagnostics.Checks, Depends(_checks)]


def _error(code: int, detail: str, *, retry_after: int | None = None) -> HTTPException:
    headers = dict(_NO_STORE)
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return HTTPException(code, detail, headers=headers)


async def _body(request: Request, model: type[_Body]) -> _Body:
    # JSON requires an origin-controlled fetch. A cross-site HTML form cannot
    # send it, and the public endpoint has no ambient credential dependency.
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise _error(415, "Ожидается JSON")
    raw = bytearray()
    try:
        async for chunk in request.stream():
            if len(raw) + len(chunk) > _BODY_LIMIT:
                raise _error(413, "Слишком большой запрос")
            raw.extend(chunk)
        return model.model_validate_json(raw)
    except (ClientDisconnect, ValidationError):
        # The usual FastAPI validation response echoes submitted input.
        raise _error(400, "Неверные данные запроса") from None


def _browser_ip(request: Request) -> str | None:
    try:
        source = ipaddress.ip_address(client_ip(request))
    except ValueError:
        return None
    if isinstance(source, ipaddress.IPv6Address) and source.ipv4_mapped:
        source = source.ipv4_mapped
    return str(source) if source.is_global and not source.is_multicast else None


@router.post(
    "", status_code=201, response_model=diagnostics.Created,
    openapi_extra={"requestBody": {
        "required": True,
        "content": {"application/json": {"schema": StartRequest.model_json_schema()}},
    }},
)
async def start(request: Request, user: CurrentUser, checks: Checks) -> diagnostics.Created:
    body = await _body(request, StartRequest)
    try:
        return checks.create((user.id, user.username), body.server_id, body.protocol, body.client_id)
    except diagnostics.LimitReached:
        raise _error(429, "Уже выполняются активные проверки", retry_after=15) from None


@router.post("/observe", status_code=204, include_in_schema=False)
async def observe(request: Request, checks: Checks) -> None:
    if request.headers.get("sec-fetch-site") == "cross-site":
        raise _error(403, "Запрос с другого сайта")
    body = await _body(request, ObserveRequest)
    outcome = checks.observe(body.token, _browser_ip(request))
    if outcome == "preparing":
        raise _error(409, "Подготовка проверки", retry_after=2)
    if outcome == "missing":
        raise _error(404, "Проверка недоступна")


async def _owned(run_id: str, user: CurrentUser, checks: Checks) -> diagnostics.Run:
    run = checks.get(run_id, (user.id, user.username))
    if run is None:
        raise _error(404, "Проверка недоступна")
    return run


Owned = Annotated[diagnostics.Run, Depends(_owned)]


@router.get("/{run_id}", response_model=diagnostics.Snapshot)
async def snapshot(run: Owned) -> diagnostics.Snapshot:
    return diagnostics.Snapshot(id=run.id, **run.report().model_dump())


@router.get("/{run_id}/report", response_model=diagnostics.Report)
async def report(run: Owned, response: Response) -> diagnostics.Report:
    response.headers["Content-Disposition"] = 'attachment; filename="client-diagnostic.json"'
    return run.report()


@router.delete("/{run_id}", status_code=204)
async def cancel(run: Owned, checks: Checks) -> None:
    checks.cancel(run)
