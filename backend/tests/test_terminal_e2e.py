"""End-to-end proof the new terminal architecture actually works:
spins up a real local SSH server (AsyncSSH acting as its own test
server, not a mock), points a real Device at it, and drives the real
/cli/ws/{device_id} WebSocket against it -- input goes in, PTY-echoed
output comes back, resize works, and closing the socket cleans up the
SSH connection. This is deliberately not mocked at the SSH layer;
mocking asyncssh itself would just prove the mock works.
"""
import asyncio
import threading
import time

import asyncssh
import pytest
from starlette.testclient import TestClient

from app.main import app
from app.models import Device, Vendor, DeviceType
from app.store import store
from app.vault import vault
from app.terminal_manager import terminal_manager

TEST_SSH_PORT = None  # discovered at fixture setup -- see fake_ssh_device


class _EchoServer(asyncssh.SSHServer):
    def begin_auth(self, username):
        return False

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return True


async def _handle_client(process):
    process.stdout.write("device> ")
    try:
        async for line in process.stdin:
            cmd = line.strip()
            if cmd == "exit":
                break
            process.stdout.write(f"you said: {cmd}\r\ndevice> ")
    except asyncssh.BreakReceived:
        pass
    process.exit(0)


def _run_test_ssh_server_in_thread(ready_event: threading.Event, port_holder: list, stop_event: threading.Event):
    async def _serve():
        server = await asyncssh.create_server(
            _EchoServer, "127.0.0.1", 0,  # 0 = let the OS pick a free port, never hardcode one
            server_host_keys=[asyncssh.generate_private_key("ssh-rsa")],
            process_factory=_handle_client,
        )
        port_holder.append(server.sockets[0].getsockname()[1])
        ready_event.set()
        # Poll for the test session's stop signal instead of running
        # forever -- lets the fixture actually close the server
        # (and free the port) at teardown instead of leaking a daemon
        # thread + listening socket for the life of the interpreter.
        while not stop_event.is_set():
            await asyncio.sleep(0.1)
        server.close()
        await server.wait_closed()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(_serve())


@pytest.fixture(scope="module", autouse=True)
def fake_ssh_device():
    global TEST_SSH_PORT
    ready = threading.Event()
    stop = threading.Event()
    port_holder = []
    thread = threading.Thread(target=_run_test_ssh_server_in_thread, args=(ready, port_holder, stop), daemon=True)
    thread.start()
    assert ready.wait(timeout=5), "test SSH server never started"
    TEST_SSH_PORT = port_holder[0]
    time.sleep(0.2)
    yield
    stop.set()
    thread.join(timeout=5)


def setup_function():
    store.clear_all_for_tests()


def _onboard_fake_device() -> str:
    ref = vault.store({"username": "test", "password": "test"})
    device = Device(device_id="term-test-fw", hostname="term-test-fw", mgmt_ip="127.0.0.1",
                     vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL, credential_ref=ref,
                     ssh_port=TEST_SSH_PORT)
    store.add_device(device)
    return device.device_id


def test_terminal_streams_real_output_from_real_ssh_session():
    device_id = _onboard_fake_device()
    client = TestClient(app)

    with client.websocket_connect(f"/cli/ws/{device_id}?admin_user=vish&role=config_admin") as ws:
        ready = ws.receive_json()
        assert ready["type"] == "ready"
        assert ready["readonly"] is False

        # Initial prompt should stream through without us sending anything.
        first = ws.receive_json()
        assert first["type"] == "output"
        assert "device>" in first["data"]

        ws.send_json({"type": "input", "data": "hello world\r"})
        # PTY echo, then our handler's reply -- may arrive as one or
        # more chunks, so accumulate until we see what we expect.
        collected = ""
        for _ in range(10):
            msg = ws.receive_json()
            if msg["type"] == "output":
                collected += msg["data"]
            if "you said: hello world" in collected:
                break
        assert "you said: hello world" in collected

    assert terminal_manager.active_count() == 0  # closing the socket cleaned up the SSH connection


def test_terminal_resize_does_not_error():
    device_id = _onboard_fake_device()
    client = TestClient(app)

    with client.websocket_connect(f"/cli/ws/{device_id}?admin_user=vish&role=config_admin") as ws:
        ws.receive_json()  # ready
        ws.receive_json()  # initial prompt
        ws.send_json({"type": "resize", "cols": 120, "rows": 40})
        ws.send_json({"type": "ping"})
        pong = None
        for _ in range(5):
            msg = ws.receive_json()
            if msg["type"] == "pong":
                pong = msg
                break
        assert pong is not None


def test_readonly_role_blocked_from_config_shaped_line():
    device_id = _onboard_fake_device()
    client = TestClient(app)

    with client.websocket_connect(f"/cli/ws/{device_id}?admin_user=viewer&role=read_only_auditor") as ws:
        ready = ws.receive_json()
        assert ready["readonly"] is True
        ws.receive_json()  # initial prompt

        ws.send_json({"type": "input", "data": "configure terminal\r"})
        msg = ws.receive_json()
        assert msg["type"] == "error"
        assert "read-only" in msg["message"].lower()


def test_unknown_device_closes_immediately():
    client = TestClient(app)
    with pytest.raises(Exception):
        with client.websocket_connect("/cli/ws/does-not-exist") as ws:
            ws.receive_json()


def test_active_sessions_endpoint_reflects_open_and_closed_sessions():
    device_id = _onboard_fake_device()
    client = TestClient(app)

    assert client.get("/cli/active-sessions").json()["active_sessions"] == 0
    with client.websocket_connect(f"/cli/ws/{device_id}?admin_user=vish&role=config_admin") as ws:
        ws.receive_json()
        ws.receive_json()
        assert client.get("/cli/active-sessions").json()["active_sessions"] == 1
    assert client.get("/cli/active-sessions").json()["active_sessions"] == 0
