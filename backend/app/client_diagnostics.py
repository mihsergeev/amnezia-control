"""Short-lived, read-only connectivity checks in the panel's single worker."""

import asyncio
import hashlib
import secrets
from contextvars import Context
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


Protocol = Literal["awg", "awg3", "awglegacy", "wireguard", "openvpn", "openvpn-native", "xray"]
Status = Literal["preparing", "waiting", "checking", "complete", "expired", "cancelled", "unavailable"]
Evidence = Literal["observed", "not_observed", "unknown", "unsupported"]
Egress = Literal["matches", "different", "unknown"]

WINDOW_SECONDS = 60
BASELINE_SECONDS = 15
FINAL_SECONDS = 10
FINAL_GRACE_SECONDS = 2
REPORT_SECONDS = 15 * 60
MAX_REPORTS = 128
MAX_ACTIVE = 4
MAX_PER_OPERATOR = 2


class Stages(BaseModel):
    model_config = ConfigDict(validate_assignment=True)

    browser: Literal["observed", "not_observed"] = "not_observed"
    handshake: Evidence = "unknown"
    traffic: Evidence = "unknown"
    egress: Egress = "unknown"
    rx_bytes: int | None = Field(default=None, ge=0)
    tx_bytes: int | None = Field(default=None, ge=0)


class Report(BaseModel):
    schema_version: Literal[1] = 1
    status: Status
    protocol: Protocol
    created_at: datetime
    window_started_at: datetime | None
    expires_at: datetime
    browser_observed_at: datetime | None
    final_sampled_at: datetime | None
    finished_at: datetime | None
    stages: Stages


class Snapshot(Report):
    id: str


class Created(Snapshot):
    token: str = Field(repr=False)


@dataclass
class Run:
    id: str
    owner: tuple[int, str] = field(repr=False)
    server_id: int
    protocol: Protocol
    token_digest: bytes | None = field(repr=False)
    created_at: datetime
    deadline: float
    expires_at: datetime
    status: Status = "preparing"
    window_started_at: datetime | None = None
    browser_observed_at: datetime | None = None
    final_sampled_at: datetime | None = None
    finished_at: datetime | None = None
    retain_until: float | None = None
    stages: Stages = field(default_factory=Stages)
    browser_ip: str | None = field(default=None, repr=False)
    received: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] = field(init=False, repr=False)
    retention_timer: asyncio.TimerHandle | None = field(default=None, repr=False)

    def report(self) -> Report:
        return Report(
            status=self.status, protocol=self.protocol, created_at=self.created_at,
            window_started_at=self.window_started_at, expires_at=self.expires_at,
            browser_observed_at=self.browser_observed_at, final_sampled_at=self.final_sampled_at,
            finished_at=self.finished_at, stages=self.stages,
        )


class LimitReached(Exception):
    pass


class Checks:
    def __init__(self, session_factory):
        self.session_factory = session_factory
        self.runs: dict[str, Run] = {}
        self.tokens: dict[bytes, Run] = {}

    def _prune(self, now: float) -> None:
        for run in tuple(self.runs.values()):
            if run.retain_until is not None and run.retain_until <= now and run.task.done():
                self._remove(run)

    def _remove(self, run: Run) -> None:
        self.runs.pop(run.id, None)
        if run.retention_timer is not None:
            run.retention_timer.cancel()

    def create(self, owner: tuple[int, str], server_id: int, protocol: Protocol, client_id: str) -> Created:
        # No await between the capacity check, reservation and worker scheduling.
        now = asyncio.get_running_loop().time()
        self._prune(now)
        active = [run for run in self.runs.values() if not run.task.done()]
        if (len(active) >= MAX_ACTIVE or sum(run.owner == owner for run in active) >= MAX_PER_OPERATOR
                or any(run.server_id == server_id for run in active)):
            raise LimitReached
        if len(self.runs) >= MAX_REPORTS:
            oldest = next(run for run in self.runs.values() if run.task.done())
            self._remove(oldest)

        created_at = datetime.now(UTC)
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        run = Run(
            id=secrets.token_hex(16), owner=owner, server_id=server_id, protocol=protocol,
            token_digest=digest, created_at=created_at, deadline=now + BASELINE_SECONDS,
            expires_at=created_at + timedelta(seconds=BASELINE_SECONDS + WINDOW_SECONDS),
        )
        self.runs[run.id] = run
        self.tokens[digest] = run
        # The worker keeps no HTTP context, auth headers, or request body.
        run.task = asyncio.create_task(self._check(run, client_id), context=Context())
        run.task.add_done_callback(lambda task: self._retain(run), context=Context())
        return Created(id=run.id, token=token, **run.report().model_dump())

    def get(self, run_id: str, owner: tuple[int, str]) -> Run | None:
        self._prune(asyncio.get_running_loop().time())
        run = self.runs.get(run_id)
        return run if run is not None and run.owner == owner else None

    def observe(self, token: str, browser_ip: str | None) -> Literal["accepted", "preparing", "missing"]:
        # The capability lookup, deadline check and consumption are one event-loop action.
        digest = hashlib.sha256(token.encode("ascii")).digest()
        run = self.tokens.get(digest)
        if run is None or run.deadline <= asyncio.get_running_loop().time():
            return "missing"
        if run.status == "preparing":
            return "preparing"
        self._forget_token(run)
        run.status = "checking"
        run.browser_ip = browser_ip
        run.browser_observed_at = datetime.now(UTC)
        run.stages.browser = "observed"
        run.received.set()
        return "accepted"

    def cancel(self, run: Run) -> None:
        if run.finished_at is None:
            self._finish(run, "cancelled")
            run.task.cancel()

    async def close(self) -> None:
        tasks = [run.task for run in self.runs.values() if not run.task.done()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.tokens.clear()
        for run in tuple(self.runs.values()):
            self._remove(run)

    def _forget_token(self, run: Run) -> None:
        if run.token_digest is not None:
            self.tokens.pop(run.token_digest, None)
            run.token_digest = None

    def _finish(self, run: Run, status: Status) -> None:
        self._forget_token(run)
        run.browser_ip = None
        run.status = status
        run.finished_at = datetime.now(UTC)
        run.retain_until = asyncio.get_running_loop().time() + REPORT_SECONDS

    def _retain(self, run: Run) -> None:
        if run.id in self.runs and run.retain_until is not None:
            run.retention_timer = asyncio.get_running_loop().call_at(run.retain_until, self._remove, run)

    async def _check(self, run: Run, client_id: str) -> None:
        from app import client_diagnostic_observation as observation

        try:
            async with asyncio.timeout(BASELINE_SECONDS), self.session_factory() as session:
                identity, baseline = await observation.capture_baseline(session, run.server_id, run.protocol, client_id)
        except Exception:
            # Connection/collection errors can contain node addresses and client IDs.
            self._finish(run, "unavailable")
            return

        run.deadline = asyncio.get_running_loop().time() + WINDOW_SECONDS
        run.window_started_at = datetime.now(UTC)
        run.expires_at = run.window_started_at + timedelta(seconds=WINDOW_SECONDS)
        run.status = "waiting"
        try:
            async with asyncio.timeout_at(run.deadline):
                await run.received.wait()
        except TimeoutError:
            pass

        self._forget_token(run)
        run.status = "checking"
        if run.received.is_set():
            await asyncio.sleep(FINAL_GRACE_SECONDS)
        final = None
        try:
            async with asyncio.timeout(FINAL_SECONDS), self.session_factory() as session:
                final = await observation.capture_current(session, identity)
            run.final_sampled_at = datetime.now(UTC)
        except Exception:
            # A failed collection still permits a report with the browser stage.
            pass
        try:
            evidence = observation.assess(baseline, final)
            run.stages = Stages(
                browser=run.stages.browser, handshake=evidence["handshake"], traffic=evidence["traffic"],
                rx_bytes=evidence["rx_bytes"], tx_bytes=evidence["tx_bytes"],
            )
        except Exception:
            pass
        if run.browser_ip is not None:
            try:
                run.stages.egress = observation.assess_egress(identity, baseline, final, run.browser_ip)
            except Exception:
                pass
        self._finish(run, "complete" if run.received.is_set() else "expired")
