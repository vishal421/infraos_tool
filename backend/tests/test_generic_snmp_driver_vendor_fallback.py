from unittest.mock import patch

from app.models import Device, Vendor, DeviceType
from app.drivers.generic_snmp import SNMPDriver, OID_HR_PROCESSOR_LOAD, OID_SYS_OBJECT_ID, OID_SYS_UPTIME


def make_driver():
    device = Device(device_id="snmp-1", hostname="test", mgmt_ip="10.0.0.1",
                     vendor=Vendor.GENERIC_SNMP, device_type=DeviceType.ROUTER)
    return SNMPDriver(device, {"community": "public"})


def test_health_check_uses_host_resources_mib_when_available():
    driver = make_driver()
    with patch.object(driver, "_sync_get") as mock_get, patch.object(driver, "_sync_walk") as mock_walk:
        mock_get.side_effect = lambda oid: {OID_SYS_UPTIME: 12000, OID_SYS_OBJECT_ID: "1.3.6.1.4.1.9.1.516"}.get(oid)
        mock_walk.side_effect = lambda oid: [("x.1", 15)] if oid == OID_HR_PROCESSOR_LOAD else []
        snapshot = driver.health_check()
    assert snapshot.cpu_pct == 15.0
    assert snapshot.uptime_seconds == 120


def test_health_check_falls_back_to_cisco_mibs_when_host_resources_absent():
    driver = make_driver()
    cisco_cpu_oid = "1.3.6.1.4.1.9.9.109.1.1.1.1.7"
    cisco_mem_used_oid = "1.3.6.1.4.1.9.9.48.1.1.1.5"
    cisco_mem_free_oid = "1.3.6.1.4.1.9.9.48.1.1.1.6"
    cisco_temp_oid = "1.3.6.1.4.1.9.9.13.1.3.1.3"

    def fake_walk(oid):
        return {
            OID_HR_PROCESSOR_LOAD: [],  # not implemented on this device
            cisco_cpu_oid: [("x.1", 22)],
            cisco_mem_used_oid: [("x.1", 6000)],
            cisco_mem_free_oid: [("x.1", 4000)],
            cisco_temp_oid: [("x.1", 41), ("x.2", 39)],
        }.get(oid, [])

    with patch.object(driver, "_sync_get") as mock_get, patch.object(driver, "_sync_walk", side_effect=fake_walk):
        mock_get.side_effect = lambda oid: {OID_SYS_OBJECT_ID: "1.3.6.1.4.1.9.1.516"}.get(oid)
        snapshot = driver.health_check()

    assert snapshot.cpu_pct == 22.0
    assert snapshot.memory_pct == 60.0  # 6000 / (6000+4000)
    assert snapshot.temperature_c == 40.0  # avg of 41, 39


def test_health_check_falls_back_to_juniper_mibs():
    driver = make_driver()
    jnx_cpu = "1.3.6.1.4.1.2636.3.1.13.1.8"
    jnx_mem = "1.3.6.1.4.1.2636.3.1.13.1.11"
    jnx_temp = "1.3.6.1.4.1.2636.3.1.13.1.7"

    def fake_walk(oid):
        return {
            OID_HR_PROCESSOR_LOAD: [],
            jnx_cpu: [("x.1", 18)],
            jnx_mem: [("x.1", 44)],
            jnx_temp: [("x.1", 35)],
        }.get(oid, [])

    with patch.object(driver, "_sync_get") as mock_get, patch.object(driver, "_sync_walk", side_effect=fake_walk):
        mock_get.side_effect = lambda oid: {OID_SYS_OBJECT_ID: "1.3.6.1.4.1.2636.1.1.1.2.57"}.get(oid)
        snapshot = driver.health_check()

    assert snapshot.cpu_pct == 18.0
    assert snapshot.memory_pct == 44.0
    assert snapshot.temperature_c == 35.0


def test_health_check_falls_back_to_fortinet_mibs_no_temperature():
    driver = make_driver()
    fg_cpu = "1.3.6.1.4.1.12356.101.4.1.3.0"
    fg_mem = "1.3.6.1.4.1.12356.101.4.1.4.0"

    with patch.object(driver, "_sync_get") as mock_get, patch.object(driver, "_sync_walk", return_value=[]):
        mock_get.side_effect = lambda oid: {
            OID_SYS_OBJECT_ID: "1.3.6.1.4.1.12356.101.1.10001",
            fg_cpu: 7, fg_mem: 52,
        }.get(oid)
        snapshot = driver.health_check()

    assert snapshot.cpu_pct == 7.0
    assert snapshot.memory_pct == 52.0
    assert snapshot.temperature_c is None  # deliberately not guessed for Fortinet


def test_health_check_unknown_vendor_returns_none_not_fabricated():
    driver = make_driver()
    with patch.object(driver, "_sync_get") as mock_get, patch.object(driver, "_sync_walk", return_value=[]):
        mock_get.side_effect = lambda oid: {OID_SYS_OBJECT_ID: "1.3.6.1.4.1.99999.1.1"}.get(oid)  # unrecognized enterprise
        snapshot = driver.health_check()

    assert snapshot.cpu_pct is None
    assert snapshot.memory_pct is None
    assert snapshot.temperature_c is None
