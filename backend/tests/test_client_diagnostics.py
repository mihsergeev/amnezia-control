import asyncio
from datetime import datetime
from types import SimpleNamespace

import httpx
import pytest

from app import apikeys, client_diagnostic_observation as observation, client_diagnostics as diagnostics
from app.config import get_settings
from app.models import ApiKey, User
from app.security import create_access_token


API = "/api/client-diagnostics"
OBSERVE = f"{API}/observe"
PEER = "private-profile-identifier"
TARGET = {"server_id": 7, "protocol": "awg3", "client_id": PEER}


@pytest.fixture
async def readings(client, monkeypatch):
    monkeypatch.setattr(diagnostics, "FINAL_GRACE_SECONDS", 0)
    fake = SimpleNamespace(baseline=[], final=[], sources=[], ready=asyncio.Event(), baseline_error=None, error=None)
    fake.ready.set()
    identity = object()
    baseline_reading = object()
    final_reading = object()

    async def capture_baseline(session, server_id, protocol, client_id):
        fake.baseline.append((server_id, protocol, client_id))
        await fake.ready.wait()
        if fake.baseline_error:
            raise fake.baseline_error
        if client_id != PEER:
            raise observation.TargetNotFound()
        return identity, baseline_reading

    async def capture_current(session, known_identity):
        assert known_identity is identity
        fake.final.append(known_identity)
        if fake.error:
            raise fake.error
        return final_reading

    def assess(initial, final):
        assert initial is baseline_reading
        if final is None:
            return {"handshake": "unknown", "traffic": "unknown", "rx_bytes": None, "tx_bytes": None}
        assert final is final_reading
        return {"handshake": "observed", "traffic": "observed", "rx_bytes": 120, "tx_bytes": 0}

    def egress(known_identity, initial, final, address):
        assert known_identity is identity and initial is baseline_reading
        fake.sources.append(address)
        return "matches" if final is final_reading else "unknown"

    monkeypatch.setattr(observation, "capture_baseline", capture_baseline)
    monkeypatch.setattr(observation, "capture_current", capture_current)
    monkeypatch.setattr(observation, "assess", assess)
    monkeypatch.setattr(observation, "assess_egress", egress)
    checks = client._transport.app.state.client_diagnostics
    fake.checks = checks
    yield fake
    await checks.close()


async def _start(client, headers, body=TARGET):
    response = await client.post(API, json=body, headers=headers)
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    result = response.json()
    assert result["status"] == "preparing"
    assert len(result["token"]) == 43
    return result


async def _wait(client, headers, run, status):
    async with asyncio.timeout(3):
        while True:
            response = await client.get(f"{API}/{run['id']}", headers=headers)
            assert response.status_code == 200
            result = response.json()
            if result["status"] == status:
                return result
            await asyncio.sleep(0.01)


async def test_observation_is_explicit_and_atomic(client, auth_headers, readings):
    readings.ready.clear()
    run = await _start(client, auth_headers)
    token = run["token"]
    assert (await client.get(f"{OBSERVE}#{token}")).status_code == 401
    preparing = await client.post(OBSERVE, json={"token": token})
    assert preparing.status_code == 409 and preparing.headers["retry-after"] == "2"
    readings.ready.set()
    waiting = await _wait(client, auth_headers, run, "waiting")
    start = datetime.fromisoformat(waiting["window_started_at"])
    expiry = datetime.fromisoformat(waiting["expires_at"])
    assert (expiry - start).total_seconds() == diagnostics.WINDOW_SECONDS
    assert readings.final == []

    responses = await asyncio.gather(*[
        client.post(OBSERVE, json={"token": token}, headers={"X-Forwarded-For": "9.9.9.9, 8.8.8.8"})
        for _ in range(12)
    ])
    assert sorted(r.status_code for r in responses) == [204, *([404] * 11)]
    assert all(r.headers["cache-control"] == "no-store" for r in responses)
    assert all(token not in r.text and PEER not in r.text for r in responses)
    assert next(r for r in responses if r.status_code == 204).content == b""

    complete = await _wait(client, auth_headers, run, "complete")
    assert readings.baseline == [(7, "awg3", PEER)]
    assert len(readings.final) == 1
    assert readings.sources == ["8.8.8.8"]
    assert complete["stages"] == {
        "browser": "observed", "handshake": "observed", "traffic": "observed",
        "egress": "matches", "rx_bytes": 120, "tx_bytes": 0,
    }
    assert start <= datetime.fromisoformat(complete["browser_observed_at"]) <= expiry
    assert datetime.fromisoformat(complete["final_sampled_at"]) <= datetime.fromisoformat(complete["finished_at"])
    assert "token" not in complete
    report = await client.get(f"{API}/{run['id']}/report", headers=auth_headers)
    assert report.status_code == 200
    assert report.headers["cache-control"] == "no-store"
    assert "attachment" in report.headers["content-disposition"]
    assert report.json()["schema_version"] == 1
    assert report.json() == {key: value for key, value in complete.items() if key != "id"}
    assert all(value not in report.text for value in [token, PEER, "8.8.8.8", "9.9.9.9"])


async def test_owner_bearer_required_and_cancel_is_idempotent(client, auth_headers, readings, session_factory):
    key, prefix, key_hash = apikeys.generate()
    async with session_factory() as session:
        session.add_all([
            User(username="operator", password_hash="test", token_version=0),
            ApiKey(name="integration", prefix=prefix, key_hash=key_hash, scope="clients"),
        ])
        await session.commit()
    other_token = create_access_token("operator", get_settings().jwt_secret, 2)
    other = {"Authorization": f"Bearer {other_token}"}
    api_key = {"X-API-Key": key}
    assert (await client.post(API, json=TARGET)).status_code == 401
    assert (await client.post(API, json=TARGET, headers=api_key)).status_code == 401

    run = await _start(client, auth_headers)
    await _wait(client, auth_headers, run, "waiting")
    url = f"{API}/{run['id']}"
    assert (await client.get(f"{url}/report", headers=api_key)).status_code == 401
    assert (await client.get(url, headers=other)).status_code == 404
    assert (await client.get(f"{url}/report", headers=other)).status_code == 404
    assert (await client.delete(url, headers=other)).status_code == 404
    for _ in range(2):
        assert (await client.delete(url, headers=auth_headers)).status_code == 204
    assert (await client.post(OBSERVE, json={"token": run["token"]})).status_code == 404
    cancelled = await client.get(f"{url}/report", headers=auth_headers)
    assert cancelled.json()["status"] == "cancelled"
    assert readings.final == []


async def test_redeem_rejects_non_json_other_origin_and_network_targets(client, auth_headers, readings):
    bad_start = await client.post(API, headers=auth_headers, json={**TARGET, "host": "metadata.invalid"})
    assert bad_start.status_code == 400 and "metadata.invalid" not in bad_start.text
    assert readings.baseline == []
    run = await _start(client, auth_headers)
    await _wait(client, auth_headers, run, "waiting")
    body = {"token": run["token"]}
    forbidden = await client.post(OBSERVE, json=body, headers={"Sec-Fetch-Site": "cross-site"})
    assert forbidden.status_code == 403
    assert (await client.post(OBSERVE, data=body)).status_code == 415
    assert (await client.post(OBSERVE, params=body, json={})).status_code == 400
    unexpected = await client.post(OBSERVE, json={**body, "server_id": 8, "url": "https://example.invalid"})
    assert unexpected.status_code == 400 and run["token"] not in unexpected.text
    too_large = await client.post(OBSERVE, json={**body, "x": "x" * 3000})
    assert too_large.status_code == 413 and run["token"] not in too_large.text

    # An untrusted socket peer must never be replaced by its forwarding headers.
    transport = httpx.ASGITransport(app=client._transport.app, client=("1.1.1.1", 1234))
    async with httpx.AsyncClient(transport=transport, base_url="https://test") as direct:
        assert (await direct.post(OBSERVE, json=body, headers={"X-Forwarded-For": "8.8.8.8"})).status_code == 204
    await _wait(client, auth_headers, run, "complete")
    assert readings.sources == ["1.1.1.1"]


async def test_expiry_collects_once_and_keeps_report_then_cleans_up(client, auth_headers, readings, monkeypatch):
    monkeypatch.setattr(diagnostics, "WINDOW_SECONDS", 0.06)
    monkeypatch.setattr(diagnostics, "REPORT_SECONDS", 0.3)
    run = await _start(client, auth_headers)
    expired = await _wait(client, auth_headers, run, "expired")
    assert expired["browser_observed_at"] is None
    assert expired["stages"]["browser"] == "not_observed"
    assert expired["stages"]["traffic"] == "observed"
    assert expired["stages"]["egress"] == "unknown"
    assert (await client.post(OBSERVE, json={"token": run["token"]})).status_code == 404
    assert (await client.get(f"{API}/{run['id']}/report", headers=auth_headers)).status_code == 200
    assert len(readings.final) == 1
    await asyncio.sleep(0.32)
    assert not readings.checks.runs and not readings.checks.tokens
    assert (await client.get(f"{API}/{run['id']}/report", headers=auth_headers)).status_code == 404


async def test_ssh_failure_does_not_hide_browser_observation(client, auth_headers, readings):
    readings.error = RuntimeError(PEER)
    run = await _start(client, auth_headers)
    await _wait(client, auth_headers, run, "waiting")
    assert (await client.post(OBSERVE, json={"token": run["token"]})).status_code == 204
    complete = await _wait(client, auth_headers, run, "complete")
    assert complete["stages"]["browser"] == "observed"
    assert complete["browser_observed_at"] is not None
    assert complete["final_sampled_at"] is None
    assert complete["stages"]["rx_bytes"] is None
    assert complete["stages"]["tx_bytes"] is None
    assert complete["stages"]["traffic"] == "unknown"
    assert PEER not in str(complete)


async def test_ssh_unavailable_at_start_leaves_no_active_token(client, auth_headers, readings, caplog):
    readings.baseline_error = RuntimeError(PEER)
    run = await _start(client, auth_headers)
    unavailable = await _wait(client, auth_headers, run, "unavailable")
    assert unavailable["window_started_at"] is None
    assert unavailable["browser_observed_at"] is None
    assert unavailable["finished_at"] is not None
    assert unavailable["stages"]["browser"] == "not_observed"
    assert unavailable["stages"]["traffic"] == "unknown"
    assert (await client.post(OBSERVE, json={"token": run["token"]})).status_code == 404
    assert readings.final == []
    assert PEER not in caplog.text


async def test_uncorrelated_peer_and_resource_limits(client, auth_headers, readings):
    invalid = await _start(client, auth_headers, {**TARGET, "client_id": "missing"})
    await _wait(client, auth_headers, invalid, "unavailable")
    assert (await client.post(OBSERVE, json={"token": invalid["token"]})).status_code == 404
    assert readings.final == []

    readings.ready.clear()
    first = await _start(client, auth_headers)
    same_node = await client.post(API, json=TARGET, headers=auth_headers)
    assert same_node.status_code == 429 and same_node.headers["retry-after"] == "15"
    second = await _start(client, auth_headers, {**TARGET, "server_id": 8})
    same_operator = await client.post(API, json={**TARGET, "server_id": 9}, headers=auth_headers)
    assert same_operator.status_code == 429
    await readings.checks.close()
    for run in (first, second):
        assert (await client.post(OBSERVE, json={"token": run["token"]})).status_code == 404
        assert (await client.get(f"{API}/{run['id']}", headers=auth_headers)).status_code == 404
