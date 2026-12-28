"""Installations are watched across a restart of the panel, scripts do not stay on nodes."""

import asyncio
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from app import collector, deploy, deploywatch, openvpn, settings_store
from app.models import Server

BASH = shutil.which("bash") if os.name == "posix" else None


@pytest.fixture
async def app(session_factory, tmp_path, monkeypatch):
    async with session_factory() as session:
        session.add(Server(id=4, name="node", host="203.0.113.40", ssh_port=22, ssh_user="svc"))
        await session.commit()
    monkeypatch.setattr(deploywatch, "get_settings",
                        lambda: SimpleNamespace(data_dir=str(tmp_path), ssh_connect_timeout=1))
    monkeypatch.setattr(deploywatch, "_POLL_SECONDS", 0)
    return SimpleNamespace(state=SimpleNamespace(session_factory=session_factory, debug_logs=None))


async def _watches(factory):
    async with factory() as session:
        return await settings_store.get_deploy_watches(session)


async def _save(factory, watches):
    async with factory() as session:
        await settings_store.set_deploy_watches(session, watches)


async def _finish():
    await asyncio.gather(*list(deploywatch._tasks))


async def test_watch_is_recorded_until_it_ends(app, monkeypatch):
    seen = []

    async def job(*_a, **_kw):
        seen.append(await _watches(app.state.session_factory))

    monkeypatch.setattr(deploywatch, "_watch_job", job)
    server = SimpleNamespace(id=4, name="node", host="h", ssh_port=22, ssh_user="svc")
    deploywatch.spawn(app, server, "awg3")
    await _finish()
    assert list(seen[0]) == ["4:awg3"] and seen[0]["4:awg3"]["after"] == ""
    assert await _watches(app.state.session_factory) == {}


async def test_stopped_panel_keeps_the_record(app, monkeypatch):
    async def job(*_a, **_kw):
        await asyncio.Event().wait()

    monkeypatch.setattr(deploywatch, "_watch_job", job)
    server = SimpleNamespace(id=4, name="node", host="h", ssh_port=22, ssh_user="svc")
    deploywatch.spawn(app, server, "xray")
    async with asyncio.timeout(5):
        while not await _watches(app.state.session_factory):
            await asyncio.sleep(0.01)
    task = next(iter(deploywatch._tasks))
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert list(await _watches(app.state.session_factory)) == ["4:xray"]


async def test_resume_reports_failure_and_runs_the_step(app, monkeypatch):
    now = time.time()
    await _save(app.state.session_factory, {
        "4:openvpn": {"at": now - 60, "after": "_refresh_after_deploy"},
        "4:awg": {"at": now - 7200, "after": ""},
        "4:xray": {"at": now - 3 * 86400, "after": ""},
        "9:awg": {"at": now, "after": ""},
        "bad": {"at": now},
    })
    jobs = []

    async def job(host, port, user, tag, label, server_id, factory, settings, after_done=None, elapsed=0):
        jobs.append((tag, getattr(after_done, "__name__", None), round(elapsed, -1)))

    from app.api import openvpn as _  # noqa: F401 - registers the step
    monkeypatch.setattr(deploywatch, "_watch_job", job)
    await deploywatch.resume(app)
    await _finish()
    assert sorted(jobs) == [("awg", None, 7200), ("openvpn", "_refresh_after_deploy", 60)]
    assert await _watches(app.state.session_factory) == {}


async def test_long_finished_installation_is_still_polled(app, monkeypatch, tmp_path):
    cards = []

    class Conn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_a):
            return False

    async def status(*_a, **_kw):
        return {"state": "error", "log": "DEPLOY_ERROR"}

    async def alert(_f, _s, card, **_kw):
        cards.append(card)

    monkeypatch.setattr(deploywatch, "_POLL_SECONDS", 0.001)
    monkeypatch.setattr(deploywatch.sshops, "connect", lambda *a, **kw: Conn())
    monkeypatch.setattr(deploywatch.deploy, "read_status", status)
    monkeypatch.setattr(deploywatch.alerts, "maybe_alert", alert)
    await _save(app.state.session_factory, {"4:awg3": {"at": time.time() - 7200, "after": ""}})
    await deploywatch.resume(app)
    await _finish()
    assert len(cards) == 1


async def test_older_watch_does_not_drop_a_newer_record(app):
    factory = app.state.session_factory
    newer = {"at": 2.0, "after": ""}
    await _save(factory, {"4:awg": newer})
    await deploywatch._forget(factory, "4:awg", {"at": 1.0, "after": ""})
    assert await _watches(factory) == {"4:awg": newer}


class _LocalConn:
    """Runs node commands in a local shell with a private HOME."""

    def __init__(self, home):
        self.env = {**os.environ, "HOME": str(home)}

    async def run(self, cmd, *, input=None, check=False, timeout=None):
        done = await asyncio.to_thread(
            subprocess.run, ["bash", "-c", cmd], input=input, text=True, env=self.env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)
        return SimpleNamespace(stdout=done.stdout, stderr=done.stderr, exit_status=done.returncode)


@pytest.mark.skipif(BASH is None or shutil.which("pgrep") is None, reason="needs bash and pgrep")
async def test_script_removes_itself_and_runs_to_the_end(tmp_path):
    conn = _LocalConn(tmp_path)
    # longer than one read of bash, so the rest comes from the removed file
    filler = "".join(f": line {i} {'x' * 80}\n" for i in range(3000))
    await deploy.launch(conn, "#!/bin/bash\nset -e\necho start\nsleep 2\n" + filler + "echo DEPLOY_DONE\n", tag="awg3")
    run = tmp_path / ".acontrol/awg3/run.sh"
    async with asyncio.timeout(10):
        while "start" not in (await deploy.read_status(conn, tag="awg3"))["log"]:
            await asyncio.sleep(0.05)
    assert not run.exists()
    with pytest.raises(deploy.DeployBusy):
        await deploy.ensure_idle(conn, tag="awg3")
    async with asyncio.timeout(20):
        while (await deploy.read_status(conn, tag="awg3"))["state"] != "done":
            await asyncio.sleep(0.1)


@pytest.mark.skipif(BASH is None, reason="needs bash")
@pytest.mark.parametrize("linked", [False, True])
async def test_old_scripts_are_removed_and_logs_stay(tmp_path, linked):
    base = tmp_path / ".acontrol"
    if linked:
        (tmp_path / "jobs").mkdir()
        base.symlink_to(tmp_path / "jobs")
    for name in ("awg/run.sh", "awg/deploy.log", "xray/run.sh.tmp", "cascade-1/run.sh"):
        path = base / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
        os.utime(path, (time.time() - 7200,) * 2)
    fresh = base / "awg3/run.sh"
    fresh.parent.mkdir()
    fresh.write_text("x")
    assert (await _LocalConn(tmp_path).run(deploy.CLEAN_OLD_SCRIPTS)).exit_status == 0
    assert sorted(p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()) == [
        "awg/deploy.log", "awg3/run.sh"]
    # no directory at all is not an error
    assert (await _LocalConn(tmp_path / "none").run(deploy.CLEAN_OLD_SCRIPTS)).exit_status == 0


async def test_server_cert_expiry_takes_the_first_to_end(monkeypatch):
    async def run(_conn, _cmd):
        return "notAfter=Mar  5 10:00:00 2029 GMT\nnotAfter=Jan 12 08:30:00 2028 GMT\n"

    monkeypatch.setattr(openvpn, "_run", run)
    assert await openvpn.server_cert_expiry(None, "c") == datetime(2028, 1, 12, 8, 30, tzinfo=timezone.utc)

    async def garbage(_conn, _cmd):
        return "notAfter=$(id) GMT\nunable to load certificate"

    monkeypatch.setattr(openvpn, "_run", garbage)
    with pytest.raises(openvpn.OpenVpnError):
        await openvpn.server_cert_expiry(None, "c")


async def test_certificate_alert_once_until_replaced(monkeypatch):
    cards, accept = [], [False]

    async def maybe(_f, _s, card, *, server_id=None):
        cards.append((server_id, card.level, card.render(lang="en")[0]))
        return accept[0]

    monkeypatch.setattr(collector.alerts, "maybe_alert", maybe)
    now = datetime.now(timezone.utc)
    key = (4, "openvpn")
    monkeypatch.setattr(collector, "_cert_expires", {
        key: (time.monotonic(), now + timedelta(days=10)),
        (5, "openvpn-native"): (time.monotonic(), now + timedelta(days=400)),
        (4, "openvpn-native"): (time.monotonic() - 3 * 86400, now),  # removed from the node
        (6, "openvpn"): (time.monotonic(), now)})
    monkeypatch.setattr(collector, "_cert_alerted", {})
    names = {4: "node", 5: "other"}  # 6 was deleted
    await collector._certificate_alerts(None, None, names)
    assert [c[:2] for c in cards] == [(4, "warn")] and "about to expire" in cards[0][2]
    accept[0] = True  # not delivered: tried again, then quiet
    await collector._certificate_alerts(None, None, names)
    await collector._certificate_alerts(None, None, names)
    assert len(cards) == 2 and (6, "openvpn") not in collector._cert_expires
    collector._cert_expires[key] = time.monotonic(), now + timedelta(days=3650)
    await collector._certificate_alerts(None, None, names)
    collector._cert_expires[key] = time.monotonic(), now - timedelta(days=1)
    await collector._certificate_alerts(None, None, names)
    assert cards[-1][1] == "crit" and "clients cannot connect" in cards[-1][2]
