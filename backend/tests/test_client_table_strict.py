"""XRay and OpenVPN keep client names in clientsTable. A corrupt table must
stop the write: read as [] it would be rewritten with one client."""

import pytest

from app import openvpn, xray

MODULES = [(xray, xray.XrayError), (openvpn, openvpn.OpenVpnError)]


class _Result:
    def __init__(self, stdout: str):
        self.stdout, self.stderr, self.exit_status = stdout, "", 0


class _Conn:
    def __init__(self, text: str):
        self.text = text
        self.commands: list[str] = []

    async def run(self, cmd, input=None, check=False):  # noqa: A002
        self.commands.append(cmd)
        return _Result(self.text)


@pytest.mark.parametrize(("module", "error"), MODULES)
@pytest.mark.parametrize("text", ["", "\n"])
async def test_missing_or_empty_table_is_empty(module, error, text):
    conn = _Conn(text)
    assert await module._read_table(conn, "fixture") == []
    assert "if [ -e " in conn.commands[0]


@pytest.mark.parametrize(("module", "error"), MODULES)
@pytest.mark.parametrize("text", ['[{"clientId": ', '{"a": 1}', "garbage", "[null]"])
async def test_corrupt_table_refuses(module, error, text):
    with pytest.raises(error):
        await module._read_table(_Conn(text), "fixture")


@pytest.mark.parametrize(("module", "error"), MODULES)
async def test_valid_table(module, error):
    assert await module._read_table(_Conn('[{"clientId": "K"}]\n'), "fixture") == [{"clientId": "K"}]
