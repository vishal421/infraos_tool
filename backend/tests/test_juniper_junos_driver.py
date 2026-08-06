from app.models import Device, Vendor, DeviceType
from app.drivers.juniper_junos import JuniperJunosRouterDriver, JuniperJunosSwitchDriver


class FakeJunosSession:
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


SHOW_VERSION = """Hostname: edge-router-1
Model: mx204
Junos: 21.4R3.15
"""

SHOW_CHASSIS_HARDWARE = "Chassis                             JN123456789   MX204\n"

SHOW_ROUTING_ENGINE = """
Routing Engine status:
    Up Time                    3 days, 4 hours, 12 minutes, 5 seconds
    CPU utilization:
        User                       8 percent
        Background                 0 percent
        Kernel                     3 percent
        Interrupt                  0 percent
        Idle                       89 percent
    Memory utilization             42 percent
"""


def make_router():
    device = Device(device_id="rt-1", hostname="edge-router-1", mgmt_ip="10.0.0.1",
                     vendor=Vendor.JUNIPER_JUNOS, device_type=DeviceType.ROUTER)
    session = FakeJunosSession({
        "show version": SHOW_VERSION,
        "show chassis hardware | match Chassis": SHOW_CHASSIS_HARDWARE,
        "show chassis routing-engine": SHOW_ROUTING_ENGINE,
        "show chassis environment": "Routing Engine 0   Temp   OK   34 degrees C / 93 degrees F\n",
        "show route 8.8.8.8": "0.0.0.0/0    *[Static/5] 3d 02:14:22\n    > to 203.0.113.1 via ge-0/0/0.0\n",
        "show route 10.1.0.0": "10.1.0.0/24 *[Direct/0] 3d 02:14:22\n  Local via ge-0/0/1.0\n",
        "ping 8.8.8.8 count 3": "3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max/stddev = 1.0/2.0/3.0/0.5 ms\n",
    })
    return JuniperJunosRouterDriver(device, {"username": "admin", "password": "x"}, cli_session_factory=lambda: session)


def make_switch():
    device = Device(device_id="sw-1", hostname="access-sw-1", mgmt_ip="10.0.0.2",
                     vendor=Vendor.JUNIPER_JUNOS, device_type=DeviceType.SWITCH)
    session = FakeJunosSession({
        "show version": SHOW_VERSION,
        "show ethernet-switching table": "20     00:11:22:33:44:55  Learn      -    ge-0/0/3.0\n",
        "show arp": "00:11:22:33:44:55  10.10.20.15     ge-0/0/3.0\n",
    })
    return JuniperJunosSwitchDriver(device, {"username": "admin", "password": "x"}, cli_session_factory=lambda: session)


def test_get_facts_parses_model_version_hostname_serial():
    driver = make_router()
    device = driver.get_facts()
    assert device.model == "mx204"
    assert device.os_version == "21.4R3.15"
    assert device.hostname == "edge-router-1"
    assert device.serial_number == "JN123456789"


def test_health_check_parses_cpu_mem_uptime_temperature():
    driver = make_router()
    snap = driver.health_check()
    assert snap.cpu_pct == 11.0  # 100 - 89 idle
    assert snap.memory_pct == 42.0
    assert snap.temperature_c == 34.0
    assert snap.uptime_seconds == 3 * 86400 + 4 * 3600 + 12 * 60 + 5


def test_router_get_route_via_next_hop():
    driver = make_router()
    routes = driver.get_route("8.8.8.8")
    assert routes[0].next_hop == "203.0.113.1"
    assert routes[0].egress_interface == "ge-0/0/0.0"
    assert routes[0].protocol == "static"


def test_router_get_route_directly_connected():
    driver = make_router()
    routes = driver.get_route("10.1.0.0")
    assert routes[0].next_hop == "(directly connected)"
    assert routes[0].egress_interface == "ge-0/0/1.0"
    assert routes[0].protocol == "connected"


def test_router_ping_parses_unix_style_output():
    driver = make_router()
    result = driver.ping("8.8.8.8", count=3)
    assert result.packets_received == 3
    assert result.packet_loss_pct == 0.0
    assert result.avg_rtt_ms == 2.0


def test_get_running_config_uses_flat_set_format():
    driver = make_router()
    config = driver.get_running_config()
    assert "sent" not in config  # sanity: real return, not the fake's echo
    assert driver._session.sent[-1] == "show configuration | display set"


def test_switch_get_arp_mac_table_correlates_ip_mac_port_vlan():
    driver = make_switch()
    entries = driver.get_arp_mac_table()
    assert len(entries) == 1
    entry = entries[0]
    assert entry.ip_address == "10.10.20.15"
    assert entry.vlan_id == 20
    assert entry.interface == "ge-0/0/3.0"
