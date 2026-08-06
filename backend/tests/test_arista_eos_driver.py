from app.models import Device, Vendor, DeviceType
from app.drivers.arista_eos import AristaEOSRouterDriver, AristaEOSSwitchDriver


class FakeAristaSession:
    """Same pattern as FakeCiscoSession -- keyed by command substring."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.sent = []

    def send_command(self, command: str) -> str:
        self.sent.append(command)
        for key, resp in self.responses.items():
            if key in command:
                return resp
        return ""

    def close(self):
        pass


SHOW_VERSION = """Arista DCS-7050SX3-48YC8
Hardware version:    21.02
Serial number:       ABC12345678
System MAC address:  001c.7300.1234

Software image version: 4.28.0F
Architecture:           x86_64
Uptime:                 3 days, 4:12:45
"""

SHOW_SYSTEM_RESOURCES = """
Load average: 1 min: 0.15, 5 min: 0.20, 15 min: 0.18

Processes: 245 total, 1 running
CPU states: Cpu(s): 8.0%us, 2.0%sy, 0.0%ni, 89.0%id, 1.0%wa
Mem:  16000000k total, 6400000k used, 9600000k free
"""


def make_router():
    device = Device(device_id="rt-1", hostname="arista-core-1", mgmt_ip="10.0.0.1",
                     vendor=Vendor.ARISTA_EOS, device_type=DeviceType.ROUTER)
    session = FakeAristaSession({
        "show version": SHOW_VERSION,
        "show system resources": SHOW_SYSTEM_RESOURCES,
        "show system environment temperature": "Sensor1  36.5C  ok\nSensor2  38.0C  ok\n",
        "show ip route 8.8.8.8": "S    0.0.0.0/0 [1/0] via 203.0.113.1, Ethernet1\n",
        "show ip route 10.1.0.0": "C    10.1.0.0/24 is directly connected, Ethernet2\n",
        "ping 8.8.8.8 count 3": "3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 1.0/2.0/3.0/0.5 ms\n",
    })
    return AristaEOSRouterDriver(device, {"username": "admin", "password": "x"}, cli_session_factory=lambda: session)


def make_switch():
    device = Device(device_id="sw-1", hostname="arista-access-1", mgmt_ip="10.0.0.2",
                     vendor=Vendor.ARISTA_EOS, device_type=DeviceType.SWITCH)
    session = FakeAristaSession({
        "show version": SHOW_VERSION,
        "show mac address-table": "  20    0011.2233.4455   DYNAMIC   Ethernet3\n",
        "show ip arp": "10.10.20.15   0   0011.2233.4455   Ethernet3   ARPA\n",
    })
    return AristaEOSSwitchDriver(device, {"username": "admin", "password": "x"}, cli_session_factory=lambda: session)


def test_get_facts_parses_model_version_serial():
    driver = make_router()
    device = driver.get_facts()
    assert device.model == "DCS-7050SX3-48YC8"
    assert device.os_version == "4.28.0F"
    assert device.serial_number == "ABC12345678"


def test_health_check_parses_cpu_mem_and_temperature():
    driver = make_router()
    snap = driver.health_check()
    assert snap.cpu_pct == 11.0  # 100 - 89.0 idle
    assert snap.memory_pct == 40.0  # 6400000/16000000
    assert snap.temperature_c == 37.2  # avg of 36.5, 38.0, rounded


def test_router_get_route_via_next_hop():
    driver = make_router()
    routes = driver.get_route("8.8.8.8")
    assert len(routes) == 1
    assert routes[0].next_hop == "203.0.113.1"
    assert routes[0].egress_interface == "Ethernet1"
    assert routes[0].protocol == "static"


def test_router_get_route_directly_connected():
    driver = make_router()
    routes = driver.get_route("10.1.0.0")
    assert routes[0].next_hop == "(directly connected)"
    assert routes[0].protocol == "connected"


def test_router_ping_parses_linux_style_output():
    driver = make_router()
    result = driver.ping("8.8.8.8", count=3)
    assert result.packets_received == 3
    assert result.packet_loss_pct == 0.0
    assert result.avg_rtt_ms == 2.0


def test_switch_get_arp_mac_table_correlates_ip_mac_port_vlan():
    driver = make_switch()
    entries = driver.get_arp_mac_table()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.ip_address == "10.10.20.15"
    assert entry.vlan_id == 20
    assert entry.interface == "Ethernet3"
