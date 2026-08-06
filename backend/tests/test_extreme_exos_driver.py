from app.models import Device, Vendor, DeviceType
from app.drivers.extreme_exos import ExtremeEXOSRouterDriver, ExtremeEXOSSwitchDriver


class FakeExtremeSession:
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


SHOW_VERSION = """Switch      : 800284-00-06 2101W-25100010
System Type: X670G2-48x-4q
ExtremeXOS version 30.7.1.4 by release-manager
Serial number: 1234W-12345
"""

SHOW_SWITCH = """
SysName:            core-switch-1
CPU Utilization:
       -1 second average: 6 %
       -1 minute average: 5 %
      -20 second average: 6 %
Memory Utilization:
     -Current Utilization: 38 %
Temperature: 33 C  Fan: normal
"""


def make_router():
    device = Device(device_id="rt-1", hostname="core-switch-1", mgmt_ip="10.0.0.1",
                     vendor=Vendor.EXTREME_EXOS, device_type=DeviceType.ROUTER)
    session = FakeExtremeSession({
        "show version": SHOW_VERSION,
        "show switch": SHOW_SWITCH,
        "show iproute 8.8.8.8": "Destination        Gateway         Mtr  Flags        VLAN     Duration\n0.0.0.0/0           203.0.113.1     1    UG           Wan      3d2h\n",
        "ping 8.8.8.8 count 3": "3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 1.0/2.0/3.0 ms\n",
    })
    return ExtremeEXOSRouterDriver(device, {"username": "admin", "password": "x"}, cli_session_factory=lambda: session)


def make_switch():
    device = Device(device_id="sw-1", hostname="access-sw-1", mgmt_ip="10.0.0.2",
                     vendor=Vendor.EXTREME_EXOS, device_type=DeviceType.SWITCH)
    session = FakeExtremeSession({
        "show version": SHOW_VERSION,
        "show fdb": "00:11:22:33:44:55 20        0    Dynamic       1:3\n",
        "show iparp": "10.10.20.15      00:11:22:33:44:55 20       0    1:3\n",
    })
    return ExtremeEXOSSwitchDriver(device, {"username": "admin", "password": "x"}, cli_session_factory=lambda: session)


def test_get_facts_parses_model_version_serial():
    driver = make_router()
    device = driver.get_facts()
    assert device.model == "X670G2-48x-4q"
    assert device.os_version == "30.7.1.4"
    assert device.serial_number == "1234W-12345"


def test_health_check_parses_cpu_mem_temperature_from_one_command():
    driver = make_router()
    snap = driver.health_check()
    assert snap.cpu_pct == 6.0
    assert snap.memory_pct == 38.0
    assert snap.temperature_c == 33.0


def test_router_get_route_via_next_hop():
    driver = make_router()
    routes = driver.get_route("8.8.8.8")
    assert len(routes) == 1
    assert routes[0].next_hop == "203.0.113.1"
    assert routes[0].egress_interface == "Wan"


def test_router_ping_parses_unix_style_output():
    driver = make_router()
    result = driver.ping("8.8.8.8", count=3)
    assert result.packets_received == 3
    assert result.packet_loss_pct == 0.0
    assert result.avg_rtt_ms == 2.0


def test_switch_get_arp_mac_table_uses_fdb_and_iparp():
    driver = make_switch()
    entries = driver.get_arp_mac_table()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.ip_address == "10.10.20.15"
    assert entry.vlan_id == 20
    assert entry.interface == "1:3"
