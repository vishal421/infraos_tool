from unittest.mock import patch, MagicMock

from fastapi.testclient import TestClient

from app.main import app
from app.models import Device, Vendor, DeviceType
from app.store import store

client = TestClient(app)


def setup_function():
    store.clear_all_for_tests()


@patch("app.api.devices.get_driver")
def test_unreachable_device_is_rejected_and_not_persisted(mock_get_driver):
    mock_driver = MagicMock()
    mock_driver.connect.side_effect = ConnectionError("no route to host")
    mock_get_driver.return_value = mock_driver

    resp = client.post("/devices", json={
        "hostname": "fake-device", "mgmt_ip": "10.99.99.99",
        "vendor": "cisco_ios", "device_type": "router",
        "username": "admin", "password": "x",
    })

    assert resp.status_code == 502
    assert "could not reach" in resp.json()["detail"].lower()
    assert store.list_devices() == []  # never persisted


@patch("app.api.devices.get_driver")
def test_device_with_bad_credentials_is_rejected(mock_get_driver):
    mock_driver = MagicMock()
    mock_driver.connect.return_value = None
    mock_driver.get_facts.side_effect = Exception("authentication failed")
    mock_get_driver.return_value = mock_driver

    resp = client.post("/devices", json={
        "hostname": "fw1", "mgmt_ip": "10.0.0.1",
        "vendor": "paloalto", "device_type": "firewall",
        "username": "admin", "password": "wrong",
    })

    assert resp.status_code == 502
    assert store.list_devices() == []


@patch("app.api.devices.parse_and_store")
@patch("app.api.devices.get_driver")
def test_reachable_device_is_persisted_with_real_facts(mock_get_driver, mock_parse_and_store):
    mock_driver = MagicMock()
    mock_driver.connect.return_value = None
    mock_driver.get_facts.return_value = Device(
        device_id="will-be-overwritten", hostname="real-hostname", mgmt_ip="10.0.0.5",
        vendor=Vendor.CISCO_IOS, device_type=DeviceType.ROUTER,
        model="ISR4451", os_version="17.3", serial_number="ABC123",
    )
    mock_driver.get_running_config.return_value = "hostname real-hostname\n"
    mock_get_driver.return_value = mock_driver

    resp = client.post("/devices", json={
        "hostname": "will-be-overwritten", "mgmt_ip": "10.0.0.5",
        "vendor": "cisco_ios", "device_type": "router",
        "username": "admin", "password": "x",
    })

    assert resp.status_code == 200
    body = resp.json()
    assert body["hostname"] == "real-hostname"  # real facts, not just the submitted form values
    assert body["model"] == "ISR4451"
    assert len(store.list_devices()) == 1
