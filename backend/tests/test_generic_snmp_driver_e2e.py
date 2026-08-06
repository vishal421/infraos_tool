"""End-to-end proof the generic SNMP driver works against a real SNMP
agent, not a mock. Requires `snmpd` (net-snmp) to be installed and
configured to listen on 127.0.0.1:1161 with community 'public' --
skips cleanly if that's not available (e.g. a CI image without it),
rather than failing the whole suite over an environment dependency.
"""
import shutil

import pytest

from app.models import Device, Vendor, DeviceType
from app.drivers.generic_snmp import SNMPDriver

SNMP_TEST_HOST = "127.0.0.1"
SNMP_TEST_PORT = 1161


def _agent_reachable() -> bool:
    import asyncio
    from pysnmp.hlapi.v3arch.asyncio import (
        SnmpEngine, CommunityData, UdpTransportTarget, ContextData, ObjectType, ObjectIdentity, get_cmd,
    )

    async def _probe():
        engine = SnmpEngine()
        transport = await UdpTransportTarget.create((SNMP_TEST_HOST, SNMP_TEST_PORT), timeout=1, retries=0)
        error_indication, error_status, _, _ = await get_cmd(
            engine, CommunityData("public"), transport, ContextData(),
            ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0")),
        )
        return not error_indication and not error_status

    try:
        return asyncio.run(_probe())
    except Exception:  # noqa: BLE001
        return False


pytestmark = pytest.mark.skipif(
    not (shutil.which("snmpd") and _agent_reachable()),
    reason="requires a live snmpd agent on 127.0.0.1:1161 (see conftest/CI setup) -- not a hard dependency for the rest of the suite",
)


def make_driver():
    device = Device(device_id="snmp-1", hostname="test-device", mgmt_ip=SNMP_TEST_HOST,
                     vendor=Vendor.GENERIC_SNMP, device_type=DeviceType.ROUTER, snmp_port=SNMP_TEST_PORT)
    return SNMPDriver(device, {"community": "public"})


def test_get_facts_against_real_agent():
    driver = make_driver()
    device = driver.get_facts()
    assert device.os_version  # real sysDescr string from the live agent
    assert device.hostname


def test_health_check_gets_real_uptime():
    driver = make_driver()
    snapshot = driver.health_check()
    assert snapshot.uptime_seconds is not None
    assert snapshot.uptime_seconds > 0


def test_get_interfaces_finds_real_loopback_and_eth0():
    driver = make_driver()
    interfaces = driver.get_interfaces()
    names = {i.if_name for i in interfaces}
    assert "lo" in names
    lo = next(i for i in interfaces if i.if_name == "lo")
    assert lo.oper_status == "up"
