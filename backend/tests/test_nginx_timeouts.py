import re
from pathlib import Path

NGINX = Path(__file__).resolve().parents[2] / "frontend" / "nginx.conf"


def _location(timeout: str) -> tuple[re.Pattern, str]:
    text = NGINX.read_text(encoding="utf-8")
    for match in re.finditer(r"location ~ (\S+) \{(.*?)\n    \}", text, re.S):
        if f"proxy_read_timeout {timeout};" in match.group(2):
            return re.compile(match.group(1)), match.group(2)
    raise AssertionError(f"no location with proxy_read_timeout {timeout}")


def _long_awg_location() -> re.Pattern:
    return _location("450s")[0]


def test_every_awg_client_operation_waits_for_the_node_lock() -> None:
    long = _long_awg_location()
    for path in (
        "/api/v1/servers/7/clients", "/api/v1/servers/7/clients/config",
        "/api/v1/servers/7/clients/pause", "/api/v1/servers/7/clients/resume",
        "/api/v1/servers/7/awg3/clients", "/api/v1/servers/7/awg3/clients/config",
        "/api/v1/servers/7/awg3/clients/pause", "/api/v1/servers/7/awg3/clients/resume",
        *(f"/api/servers/7/{proto}/{op}"
          for proto in ("awg", "awg3", "awg-legacy", "xray", "openvpn", "wireguard", "openvpn-native")
          for op in ("clients", "config", "reissue", "pause", "resume", "revoke")),
        *(f"/api/servers/7/bulk-clients/{proto}/{op}" for proto in ("awg", "xray")
          for op in ("issue", "export", "revoke")),
        "/api/clients/revoke-bulk",
    ):
        assert long.fullmatch(path), path
    for path in ("/api/v1/servers", "/api/v1/servers/7/clients/x", "/api/servers/x/awg/clients",
                 "/api/servers/7/awg/note", "/api/servers/7/awg/settings", "/api/clients/search",
                 "/api/cascades/7", "/api/cascades/7/routes", "/api/cascades/probe-transport"):
        assert not long.fullmatch(path), path


def test_other_node_lock_operations_wait_for_the_node_lock() -> None:
    """Deploy и update берут блокировку ноды до запуска фоновой задачи, REALITY,
    удаление протокола и переименование клиента - на все время SSH: при 60 с
    nginx отвечал 504, а операция на ноде все равно выполнялась."""
    long = _long_awg_location()
    for path in (
        *(f"/api/servers/7/{proto}/{op}"
          for proto in ("awg", "awg3", "xray", "openvpn", "wireguard", "openvpn-native")
          for op in ("deploy", "update", "config-restore")),
        "/api/servers/7/awg/adopt", "/api/servers/7/awg/upgrade31", "/api/servers/7/xray/reality",
        "/api/servers/7/openvpn/client-profile", "/api/servers/7/openvpn/router-files",
        "/api/servers/7/openvpn/diagnostics",
        "/api/servers/7/protocols/awg/remove", "/api/servers/7/protocols/openvpn-native/rename",
        "/api/cascades/probe", "/api/cascades/7/install", "/api/cascades/7/check",
        "/api/cascades/entry-recovery/7", "/api/cascades",
        "/api/servers/7/limit", "/api/servers/7/egress-check",
        "/api/servers/7/client-metadata", "/api/servers/7/client-metadata/bulk",
    ):
        assert long.fullmatch(path), path


def test_adding_and_checking_a_server_waits_for_the_node() -> None:
    long = _long_awg_location()
    for path in ("/api/servers", "/api/servers/7/check", "/api/servers/7/bootstrap",
                 "/api/servers/7/export", "/api/servers/7/ssh-access/apply"):
        assert long.fullmatch(path), path
    for path in ("/api/servers/order", "/api/servers/7/ssh-access", "/api/servers/status"):
        assert not long.fullmatch(path), path
    for path in ("/api/import/amnezia", "/api/import/bulk", "/api/import/host-keys"):
        assert _location("780s")[0].fullmatch(path), path


def test_double_lock_operations_have_a_longer_timeout() -> None:
    """Настройки AWG ждут две блокировки (каскад и AWG) по 120 с и до 300 с SSH:
    450 с не хватало."""
    pattern, body = _location("780s")
    assert "proxy_next_upstream off;" in body
    for path in ("/api/servers/7/awg/settings", "/api/servers/7/awg3/settings",
                 "/api/cascades/7", "/api/cascades/7/routes", "/api/servers/7"):
        assert pattern.fullmatch(path), path
    for path in ("/api/servers/7/xray/settings", "/api/servers/7/awg/settings/defaults",
                 "/api/servers/order", "/api/cascades/probe"):
        assert not pattern.fullmatch(path), path


def test_backend_is_resolved_at_request_time() -> None:
    """Пересозданный backend получает новый IP: адрес ищем через DNS Docker при
    запросе, а не один раз при старте nginx."""
    text = NGINX.read_text(encoding="utf-8")
    assert re.search(r"^\s+resolver 127\.0\.0\.11 valid=\d+s", text, re.M)
    passes = re.findall(r"^\s*proxy_pass ([^;\n]+);", text, re.M)
    assert passes and set(passes) == {"$backend"}
    assert "set $backend http://backend:8000;" in text
