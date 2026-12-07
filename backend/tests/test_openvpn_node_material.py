"""CA, tls-auth and the client certificate are read from the node and inlined
into the client profile: node text must never become profile directives."""

import secrets
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app import native_vpn, openvpn

INJECTED = "</ca>\nscript-security 2\nup \"/bin/sh -c 'id'\"\n<ca>"


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject: str, public_key, issuer_key) -> str:
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(subject)).issuer_name(_name("fixture-ca"))
        .public_key(public_key).serial_number(x509.random_serial_number())
        .not_valid_before(now).not_valid_after(now + timedelta(days=1))
        .sign(issuer_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.fixture(scope="module")
def ca_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _ta() -> str:
    lines = "".join(secrets.token_hex(16) + "\n" for _ in range(16))
    return f"-----BEGIN OpenVPN Static key V1-----\n{lines}-----END OpenVPN Static key V1-----"


def test_ca_keeps_only_certificates(ca_key):
    ca = _cert("fixture-ca", ca_key.public_key(), ca_key)
    clean = openvpn.node_ca(ca + INJECTED + "\n")
    assert clean == ca.strip()
    assert "script-security" not in clean
    for bad in ("", "garbage", INJECTED):
        with pytest.raises(openvpn.OpenVpnError):
            openvpn.node_ca(bad)


def test_tls_auth_keeps_only_the_key_block():
    ta = _ta()
    header = "#\n# 2048 bit OpenVPN static key\n#\n"
    assert openvpn.node_ta(header + ta + "\n") == ta
    assert openvpn.node_ta((header + ta).replace("\n", "\r\n")) == ta
    assert "script-security" not in openvpn.node_ta(ta + "\n" + INJECTED)
    broken = ta.replace("-----END", "script-security 2\n-----END")
    for bad in ("", INJECTED, broken, ta.replace("0", "g").replace("1", "z")):
        with pytest.raises(openvpn.OpenVpnError):
            openvpn.node_ta(bad)


def test_client_certificate_must_match_the_csr(ca_key):
    key_pem, csr_pem = openvpn._gen_key_csr("fixture-client")
    key = serialization.load_pem_private_key(key_pem.encode(), None)
    signed = _cert("fixture-client", key.public_key(), ca_key)
    # easy-rsa prints a text dump before the PEM block
    assert openvpn.node_certificate("Certificate:\n    Data: ...\n" + signed + INJECTED, csr_pem) == signed.strip()

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for bad in (_cert("fixture-client", other.public_key(), ca_key),
                _cert("someone-else", key.public_key(), ca_key), "garbage"):
        with pytest.raises(openvpn.OpenVpnError):
            openvpn.node_certificate(bad, csr_pem)


async def test_native_profile_refuses_tampered_node_files(monkeypatch, ca_key):
    async def metadata(conn, protocol):
        return {"port": 1194, "transport": "udp"}

    async def table(conn, protocol):
        return []

    async def sign(conn, container, cid, csr):
        key = x509.load_pem_x509_csr(csr.encode()).public_key()
        return _cert(cid, key, ca_key)

    async def run(conn, command):
        return f"===CA===\n{INJECTED}\n===TA===\n{_ta()}\n"

    monkeypatch.setattr(native_vpn, "metadata", metadata)
    monkeypatch.setattr(native_vpn, "table", table)
    monkeypatch.setattr(native_vpn, "run", run)
    monkeypatch.setattr(openvpn, "_sign_csr", sign)
    with pytest.raises(native_vpn.NativeError):
        await native_vpn.issue(object(), "openvpn-native", "phone", "203.0.113.10", "")
