import re
from pathlib import Path

NGINX = Path(__file__).resolve().parents[2] / "frontend" / "nginx.conf"


def _long_awg_location() -> re.Pattern:
    text = NGINX.read_text(encoding="utf-8")
    for match in re.finditer(r"location ~ (\S+) \{(.*?)\n    \}", text, re.S):
        if "proxy_read_timeout 450s;" in match.group(2):
            return re.compile(match.group(1))
    raise AssertionError("no location with the AWG client timeout")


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
    for path in ("/api/v1/servers", "/api/servers/7/awg/deploy", "/api/servers/7/awg3/update",
                 "/api/v1/servers/7/clients/x", "/api/servers/x/awg/clients",
                 "/api/servers/7/xray/reality", "/api/clients/search"):
        assert not long.fullmatch(path), path
