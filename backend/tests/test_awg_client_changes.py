import base64
import shlex
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app import awg


CONTAINER = "amnezia-awg3"
CONF_PATH = f"{awg.AWG_DIR}/awg0.conf"
TABLE_PATH = f"{awg.AWG_DIR}/clientsTable"
TEST_PRIVATE = "fixture-private-key"
TEST_SERVER_PUBLIC = base64.b64encode(bytes(32)).decode()
TEST_PSK = base64.b64encode(bytes(range(32))).decode()
INTERFACE = f"[Interface]\nPrivateKey = {TEST_PRIVATE}\nListenPort = 47300\n"
PEER = f"[Peer]\nPublicKey = existing\nPresharedKey = {TEST_PSK}\nAllowedIPs = 10.8.3.3/32\n"
OLD_ENDPOINT = "192.0.2.3:50001"
NEW_ENDPOINT = "192.0.2.4:50002"


def _state():
    return awg.AwgState(CONTAINER, "awg0", 47300, TEST_SERVER_PUBLIC, "192.0.2.10:47300", "10.8.3.1/24")


def _result(stdout="", stderr="", code=0):
    return SimpleNamespace(exit_status=code, stdout=stdout, stderr=stderr)


def _sensitive_failure():
    return _result(stdout=TEST_PRIVATE, stderr=TEST_PSK, code=1)


class _Node:
    def __init__(self, table):
        self.files = {CONF_PATH: INTERFACE + PEER}
        if table is not None:
            self.files[TABLE_PATH] = table
        self.runtime = INTERFACE + PEER + f"Endpoint = {OLD_ENDPOINT}\n"
        self.fail_snapshot = False
        self.fail_file_write = False
        self.synced = False

    async def run(self, command, *, input, check):
        command = shlex.split(command.split("$DOCKER exec ", 1)[1])
        assert command[-4:-1] == [CONTAINER, "sh", "-c"]
        script = command[-1]
        if script == f"cat {CONF_PATH}":
            return _result(self.files[CONF_PATH])
        if script.startswith(f"if [ -e {TABLE_PATH} ]"):
            return _result("1" + self.files[TABLE_PATH] if TABLE_PATH in self.files else "")
        if script == f"rm -f {TABLE_PATH}":
            self.files.pop(TABLE_PATH)
            return _result()
        if script == "wg showconf awg0":
            return _sensitive_failure() if self.fail_snapshot else _result(self.runtime)
        if script == "wg syncconf awg0 /dev/stdin":
            assert command[0] == "-i"
            self.runtime = input
            self.synced = True
            return _result()
        for path in (CONF_PATH, TABLE_PATH):
            if script.startswith(f"umask 077; cat > {path}.acontrol-tmp "):
                assert command[0] == "-i"
                if self.fail_file_write and path == CONF_PATH:
                    return _sensitive_failure()
                self.files[path] = input
                return _result()
        pytest.fail(f"Unexpected node command: {script}")

    def apply_partial_change(self):
        new_peer = "[Peer]\nPublicKey = added\nAllowedIPs = 10.8.3.4/32\n"
        self.files[CONF_PATH] = INTERFACE + PEER + new_peer
        self.files[TABLE_PATH] = '[{"clientId":"added"}]\n'
        self.runtime = INTERFACE + PEER + f"Endpoint = {NEW_ENDPOINT}\n" + new_peer


@pytest.mark.parametrize("table", [None, '[{"clientId":"existing"}]\n'])
async def test_client_changes_restores_node_files_and_live_peers_after_failed_write(table):
    node = _Node(table)
    original = node.files.copy()
    with pytest.raises(OSError, match="lost acknowledgement"):
        async with awg.client_changes(node, _state()):
            node.apply_partial_change()
            raise OSError("lost acknowledgement")

    assert node.files == original
    assert node.synced
    interface, peers = awg.parse_conf(node.runtime)
    assert interface == {"PrivateKey": TEST_PRIVATE, "ListenPort": "47300"}
    assert peers == [{
        "PublicKey": "existing", "PresharedKey": TEST_PSK,
        "AllowedIPs": "10.8.3.3/32", "Endpoint": NEW_ENDPOINT,
    }]


async def test_client_changes_stops_before_mutating_when_sensitive_snapshot_fails():
    node = _Node("[]\n")
    node.fail_snapshot = True
    with pytest.raises(awg.AwgError, match="Не удалось сохранить исходное состояние") as error:
        async with awg.client_changes(node, _state()):
            pytest.fail("Mutation began without a complete snapshot")
    assert TEST_PRIVATE not in str(error.value)
    assert TEST_PSK not in str(error.value)


async def test_client_changes_attempts_other_repairs_and_sanitizes_rollback_failure():
    node = _Node("[]\n")
    node.fail_file_write = True
    with pytest.raises(awg.AwgError, match="Не удалось подтвердить откат") as error:
        async with awg.client_changes(node, _state()):
            node.apply_partial_change()
            raise OSError("lost acknowledgement")
    assert node.files[TABLE_PATH] == "[]\n"
    assert node.synced
    assert TEST_PRIVATE not in str(error.value)
    assert TEST_PSK not in str(error.value)


@pytest.mark.parametrize("operation", ["config", "state", "issue-psk", "issue-write"])
async def test_failed_sensitive_awg_command_omits_secret_stdout_and_stderr(operation):
    async def run(command, *, input, check):
        if f"ls {awg.AWG_DIR}/*.conf" in command:
            return _result(CONF_PATH)
        if f"if [ -e {TABLE_PATH} ]" in command:
            return _result("[]")
        if operation == "issue-write" and "wireguard_psk.key" in command and "wg set" not in command:
            return _result(TEST_PSK)
        return _sensitive_failure()

    conn = SimpleNamespace(run=AsyncMock(side_effect=run))
    with pytest.raises(awg.AwgError, match="Не удалось прочитать данные") as error:
        if operation == "config":
            await awg.read_awg_conf(conn, CONTAINER)
        elif operation == "state":
            await awg.read_state(conn, "192.0.2.10", container=CONTAINER)
        else:
            await awg.create_client(conn, _state(), "phone", "192.0.2.53")

    assert TEST_PRIVATE not in str(error.value)
    assert TEST_PSK not in str(error.value)
    writes = [call.args[0] for call in conn.run.call_args_list if "wg set" in call.args[0]]
    if operation == "issue-write":
        command, = writes
        assert TEST_PSK not in command
    else:
        assert not writes
