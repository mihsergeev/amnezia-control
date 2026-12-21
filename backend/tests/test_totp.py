import time
from types import SimpleNamespace

import httpx

from app import totp


def _code(secret: str) -> str:
    return totp._hotp(secret, int(time.time() // 30))


def test_totp_verify_roundtrip():
    secret = totp.random_secret()
    assert totp.verify(secret, _code(secret)) is True
    assert totp.verify(secret, "000000") is False
    assert totp.verify(secret, "") is False
    assert totp.verify(secret, "abc") is False


def test_totp_window_tolerates_drift():
    secret = totp.random_secret()
    now = 1_000_000_000.0
    step = int(now // 30)
    prev = totp._hotp(secret, step - 1)
    assert totp.verify(secret, prev, now=now) is True  # ±1 шаг допускается


def test_provisioning_uri():
    uri = totp.provisioning_uri("ABCDEF", "admin")
    assert uri.startswith("otpauth://totp/")
    assert "secret=ABCDEF" in uri and "issuer=Amnezia" in uri


async def test_2fa_full_flow(client: httpx.AsyncClient, auth_headers, monkeypatch):
    # изначально выключена
    r = await client.get("/api/auth/2fa", headers=auth_headers)
    assert r.status_code == 200 and r.json()["enabled"] is False

    # setup → секрет
    r = await client.post("/api/auth/2fa/setup", headers=auth_headers, json={"password": "testpass"})
    assert r.status_code == 200
    secret = r.json()["secret"]
    assert r.json()["otpauth_uri"].startswith("otpauth://")

    # enable с неверным кодом → 400
    r = await client.post(
        "/api/auth/2fa/enable", headers=auth_headers, json={"otp": "000000", "password": "testpass"}
    )
    assert r.status_code == 400

    # enable с верным кодом → включено
    enable_code = _code(secret)
    r = await client.post(
        "/api/auth/2fa/enable", headers=auth_headers, json={"otp": enable_code, "password": "testpass"}
    )
    assert r.status_code == 200 and r.json()["enabled"] is True
    # сессия, открытая до включения 2FA, закрыта, текущая получила новый токен
    assert (await client.get("/api/auth/me", headers=auth_headers)).status_code == 401
    auth_headers = {"Authorization": "Bearer " + r.json()["access_token"]}
    assert (await client.get("/api/auth/me", headers=auth_headers)).status_code == 200

    # логин без кода → 401 «2fa_required»
    r = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "testpass"}
    )
    assert r.status_code == 401 and r.json()["detail"] == "2fa_required"

    # код, ушедший на включение, на входе повторно не проходит
    r = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "testpass", "otp": enable_code},
    )
    assert r.status_code == 401 and r.json()["detail"] == "2fa_invalid"

    # логин с новым кодом (следующее окно) → токен
    r = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "testpass",
              "otp": totp._hotp(secret, int(time.time() // 30) + 1)},
    )
    assert r.status_code == 200 and "access_token" in r.json()

    # неверный код при логине → «2fa_invalid»
    r = await client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "testpass", "otp": "000000"},
    )
    assert r.status_code == 401 and r.json()["detail"] == "2fa_invalid"

    # disable с верным кодом: часы панели на минуту вперед, ведь коды текущего
    # и следующего окна уже потрачены, а повтор кода отвергается и здесь
    later = time.time() + 60
    monkeypatch.setattr(totp, "time", SimpleNamespace(time=lambda: later))
    r = await client.post(
        "/api/auth/2fa/disable", headers=auth_headers,
        json={"otp": totp._hotp(secret, int(later // 30)), "password": "testpass"},
    )
    assert r.status_code == 200 and r.json()["enabled"] is False

    # снова можно логиниться без кода
    r = await client.post(
        "/api/auth/login", json={"username": "admin", "password": "testpass"}
    )
    assert r.status_code == 200
