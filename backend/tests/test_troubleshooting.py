from datetime import datetime
from unittest.mock import patch, MagicMock

from app.models import Device, Vendor, DeviceType, LogEvent, LogEventType, ConfigBackup
from app.store import store
from app.drivers.base import DriverNotSupported
from app.log_store import reset_log_store_for_tests
from app.troubleshooting import run_troubleshooting

PALOALTO_CONFIG = """<config>
  <devices><entry name="localhost.localdomain">
    <network>
      <virtual-router><entry name="default">
        <routing-table><ip><static-route>
          <entry name="default"><destination>0.0.0.0/0</destination>
            <nexthop><ip-address>203.0.113.1</ip-address></nexthop>
            <interface>ethernet1/1</interface></entry>
        </static-route></ip></routing-table>
      </entry></virtual-router>
    </network>
    <vsys><entry name="vsys1">
      <rulebase><nat><rules>
        <entry name="outbound-pat">
          <source><member>any</member></source>
          <destination><member>any</member></destination>
          <source-translation><dynamic-ip-and-port>
            <interface-address><interface>ethernet1/1</interface></interface-address>
          </dynamic-ip-and-port></source-translation>
        </entry>
      </rules></nat></rulebase>
    </entry></vsys>
  </entry></devices>
</config>"""


def setup_function():
    store.clear_all_for_tests()
    reset_log_store_for_tests()


def test_no_devices_onboarded():
    result = run_troubleshooting("10.1.1.5", "1.1.1.1")
    assert "No devices onboarded" in result.verdict


def test_firewall_traffic_log_shows_deny():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_logs([LogEvent(
        device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
        event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="157.240.1.1",
        action="deny", matched_rule="Block-Social-Media",
    )])

    result = run_troubleshooting("10.1.1.5", "157.240.1.1")

    traffic_step = next(s for s in result.steps if s.stage == "firewall_traffic")
    assert traffic_step.status == "fail"
    assert "deny" in traffic_step.summary
    assert traffic_step.detail["matched_rule"] == "Block-Social-Media"
    assert "fw-1" in result.verdict
    assert "Block-Social-Media" in result.verdict


def test_firewall_traffic_never_reached():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)

    result = run_troubleshooting("10.1.1.5", "157.240.1.1")

    traffic_step = next(s for s in result.steps if s.stage == "firewall_traffic")
    assert traffic_step.status == "fail"
    assert traffic_step.summary == "Traffic never reached firewall."
    assert traffic_step.source == "traffic_log"


def test_allowed_traffic_with_return_traffic_passes():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="157.240.1.1", action="allow"),
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="157.240.1.1", dst_ip="10.1.1.5", action="allow"),
    ])

    result = run_troubleshooting("10.1.1.5", "157.240.1.1")

    traffic_step = next(s for s in result.steps if s.stage == "firewall_traffic")
    return_step = next(s for s in result.steps if s.stage == "return_traffic")
    assert traffic_step.status == "pass"
    assert return_step.status == "pass"


@patch("app.troubleshooting.get_driver")
def test_router_step_reports_no_router_log_when_driver_lacks_sessions(mock_get_driver):
    rt = Device(device_id="rt-1", hostname="rt1", mgmt_ip="10.0.0.2",
                vendor=Vendor.CISCO_IOS, device_type=DeviceType.ROUTER)
    store.add_device(rt)

    mock_driver = MagicMock()
    mock_driver.get_sessions.side_effect = DriverNotSupported("no flow cache")
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "157.240.1.1")

    router_step = next(s for s in result.steps if s.stage == "router_log")
    assert router_step.status == "fail"
    assert router_step.summary == "No router log found."


@patch("app.troubleshooting.get_driver")
def test_flow_records_give_router_evidence_even_without_driver_session_support(mock_get_driver):
    """The actual fix for 'Arista/Juniper/Extreme routers have no
    session table': if NetFlow/sFlow export is configured and InfraOS
    has received real flow data for this device, that's used as
    evidence -- regardless of whether the driver implements
    get_sessions() at all."""
    from app.models import FlowRecord
    rt = Device(device_id="rt-arista-1", hostname="arista-rt1", mgmt_ip="10.0.0.5",
                vendor=Vendor.ARISTA_EOS, device_type=DeviceType.ROUTER)
    store.add_device(rt)
    store.add_flow_records([
        FlowRecord(exporter_ip="10.0.0.5", device_id="rt-arista-1", timestamp=datetime.utcnow(),
                   src_ip="10.1.1.5", dst_ip="157.240.1.1", src_port=5555, dst_port=443,
                   protocol="tcp", bytes_count=4096, packets_count=12),
    ])

    mock_driver = MagicMock()
    mock_driver.get_sessions.side_effect = DriverNotSupported("no flow tracking configured")
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "157.240.1.1")

    router_step = next(s for s in result.steps if s.stage == "router_log")
    assert router_step.status == "pass"
    assert router_step.detail["via"] == "netflow_sflow"
    mock_driver.get_sessions.assert_not_called()  # flow evidence found first, never needed to fall back


@patch("app.troubleshooting.get_driver")
def test_router_step_passes_when_session_found(mock_get_driver):
    from app.models import Session
    rt = Device(device_id="rt-1", hostname="rt1", mgmt_ip="10.0.0.2",
                vendor=Vendor.CISCO_IOS, device_type=DeviceType.ROUTER)
    store.add_device(rt)

    mock_driver = MagicMock()
    mock_driver.get_sessions.return_value = [
        Session(device_id="rt-1", src_ip="10.1.1.5", dst_ip="157.240.1.1",
                src_port=1234, dst_port=443, protocol="tcp"),
    ]
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "157.240.1.1")

    router_step = next(s for s in result.steps if s.stage == "router_log")
    assert router_step.status == "pass"
    assert router_step.source == "session_log"


def test_nat_and_routing_steps_use_config_backup():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_config_backup(ConfigBackup(
        device_id="fw-1", taken_at=datetime.utcnow(), status="success",
        size_bytes=len(PALOALTO_CONFIG), content=PALOALTO_CONFIG,
    ))

    result = run_troubleshooting("10.1.1.5", "8.8.8.8")

    nat_step = next(s for s in result.steps if s.stage == "nat")
    routing_step = next(s for s in result.steps if s.stage == "routing")
    assert nat_step.status == "pass"
    assert nat_step.source == "config_file"
    assert routing_step.status == "pass"
    assert routing_step.detail["is_default_route"] is True


def test_nat_and_routing_steps_honest_when_no_config_backup():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)

    result = run_troubleshooting("10.1.1.5", "8.8.8.8")

    nat_step = next(s for s in result.steps if s.stage == "nat")
    routing_step = next(s for s in result.steps if s.stage == "routing")
    assert nat_step.status == "not_applicable"
    assert "configuration backup" in nat_step.summary.lower()
    assert routing_step.status == "not_applicable"


def test_device_id_filter_scopes_to_one_device():
    fw1 = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                 vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    fw2 = Device(device_id="fw-2", hostname="fw2", mgmt_ip="10.0.0.2",
                 vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw1)
    store.add_device(fw2)

    result = run_troubleshooting("10.1.1.5", "157.240.1.1", device_id="fw-1")

    device_ids = {s.device_id for s in result.steps if s.device_id is not None}
    assert device_ids == {"fw-1"}


def test_username_resolves_to_ip_and_runs_trace():
    from app.models import Identity
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_identity(Identity(username="jsmith", ip_address="10.1.1.5", mac_address=None, valid_from=datetime.utcnow()))
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="1.1.1.1", action="allow"),
    ])

    result = run_troubleshooting(src_ip=None, dst_ip="1.1.1.1", username="jsmith")

    assert result.src_ip == "10.1.1.5"
    assert any("Resolved user 'jsmith'" in line for line in result.narrative)


def test_username_with_no_identity_binding_fails_honestly():
    result = run_troubleshooting(src_ip=None, dst_ip="1.1.1.1", username="ghost-user")
    assert "no known ip binding" in result.verdict.lower()
    assert result.steps == []


def test_no_src_ip_and_no_username_fails_honestly():
    result = run_troubleshooting(src_ip=None, dst_ip="1.1.1.1")
    assert "nothing to trace" in result.verdict.lower()


@patch("app.troubleshooting.get_driver")
def test_diagram_path_scopes_trace_to_connected_devices_only(mock_get_driver):
    from app.models import MacArpEntry, DiagramNode, DiagramEdge

    sw = Device(device_id="sw-1", hostname="access-sw1", mgmt_ip="10.0.0.3",
                vendor=Vendor.CISCO_IOS, device_type=DeviceType.SWITCH)
    fw_connected = Device(device_id="fw-connected", hostname="fw-connected", mgmt_ip="10.0.0.4",
                           vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    fw_unrelated = Device(device_id="fw-unrelated", hostname="fw-unrelated", mgmt_ip="10.0.0.5",
                           vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(sw)
    store.add_device(fw_connected)
    store.add_device(fw_unrelated)  # onboarded, but NOT on the diagram path -- should be excluded

    mock_driver = MagicMock()
    mock_driver.get_arp_mac_table.return_value = [
        MacArpEntry(device_id="sw-1", mac_address="aa:bb:cc:dd:ee:ff", ip_address="10.10.20.15",
                    vlan_id=20, interface="Gi1/0/24"),
    ]
    mock_driver.test_policy_match.return_value = None
    mock_get_driver.return_value = mock_driver

    # Draw the diagram: switch <-> connected firewall (fw-unrelated is
    # onboarded but never placed on the diagram, or placed with no edge).
    sw_node = store.save_diagram_node(DiagramNode(node_id="n-sw", node_type="l2_switch", label="SW1", device_id="sw-1"))
    fw_node = store.save_diagram_node(DiagramNode(node_id="n-fw", node_type="firewall", label="FW", device_id="fw-connected"))
    store.save_diagram_edge(DiagramEdge(edge_id="e-1", node_a="n-sw", node_b="n-fw"))

    result = run_troubleshooting("10.10.20.15", "1.1.1.1")

    device_ids_checked = {s.device_id for s in result.steps if s.device_id}
    assert "fw-connected" in device_ids_checked
    assert "fw-unrelated" not in device_ids_checked
    assert any("drawn Network Diagram" in line for line in result.narrative)


@patch("app.troubleshooting.get_driver")
def test_no_diagram_mapping_falls_back_to_all_devices(mock_get_driver):
    from app.models import MacArpEntry
    sw = Device(device_id="sw-1", hostname="access-sw1", mgmt_ip="10.0.0.3",
                vendor=Vendor.CISCO_IOS, device_type=DeviceType.SWITCH)
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.4",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(sw)
    store.add_device(fw)
    # No diagram nodes/edges saved at all.

    mock_driver = MagicMock()
    mock_driver.get_arp_mac_table.return_value = [
        MacArpEntry(device_id="sw-1", mac_address="aa:bb:cc:dd:ee:ff", ip_address="10.10.20.15",
                    vlan_id=20, interface="Gi1/0/24"),
    ]
    mock_driver.test_policy_match.return_value = None
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.10.20.15", "1.1.1.1")

    device_ids_checked = {s.device_id for s in result.steps if s.device_id}
    assert "fw-1" in device_ids_checked  # old behavior preserved: every onboarded firewall checked
    assert not any("drawn Network Diagram" in line for line in result.narrative)


@patch("app.troubleshooting.get_driver")
def test_l2_correlation_works_for_arista_switch_with_zero_troubleshooting_changes(mock_get_driver):
    from app.models import MacArpEntry
    sw = Device(device_id="sw-arista-1", hostname="arista-access1", mgmt_ip="10.0.0.9",
                vendor=Vendor.ARISTA_EOS, device_type=DeviceType.SWITCH)
    store.add_device(sw)

    mock_driver = MagicMock()
    mock_driver.get_arp_mac_table.return_value = [
        MacArpEntry(device_id="sw-arista-1", mac_address="aa:bb:cc:00:11:22", ip_address="10.10.20.15",
                    vlan_id=30, interface="Ethernet5"),
    ]
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.10.20.15", "1.1.1.1")

    l2_step = next(s for s in result.steps if s.stage == "l2_switch")
    assert l2_step.status == "pass"
    assert l2_step.device_id == "sw-arista-1"
    assert l2_step.detail["interface"] == "Ethernet5"


def test_l2_correlation_works_for_juniper_and_extreme_too():
    # Not a live-parse test (that's covered in the driver test files) --
    # this just confirms the vendor enum values exist and are usable
    # end-to-end through the same DeviceType.SWITCH path as Cisco/Arista,
    # with no vendor-specific branching required in troubleshooting.py.
    for vendor in (Vendor.JUNIPER_JUNOS, Vendor.EXTREME_EXOS):
        sw = Device(device_id=f"sw-{vendor.value}", hostname=f"sw-{vendor.value}", mgmt_ip="10.0.0.10",
                    vendor=vendor, device_type=DeviceType.SWITCH)
        store.add_device(sw)
    result = run_troubleshooting("10.10.20.99", "1.1.1.1")
    # No crash, and both devices got a real (not_applicable, since no
    # mock driver wired here) l2_switch step rather than blowing up.
    assert any(s.stage == "l2_switch" for s in result.steps)


@patch("app.troubleshooting.get_driver")
def test_l2_correlation_finds_host_on_switch(mock_get_driver):
    from app.models import MacArpEntry
    sw = Device(device_id="sw-1", hostname="access-sw1", mgmt_ip="10.0.0.3",
                vendor=Vendor.CISCO_IOS, device_type=DeviceType.SWITCH)
    store.add_device(sw)

    mock_driver = MagicMock()
    mock_driver.get_arp_mac_table.return_value = [
        MacArpEntry(device_id="sw-1", mac_address="aa:bb:cc:dd:ee:ff", ip_address="10.10.20.15",
                    vlan_id=20, interface="GigabitEthernet1/0/24"),
    ]
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.10.20.15", "1.1.1.1")

    l2_step = next(s for s in result.steps if s.stage == "l2_switch")
    assert l2_step.status == "pass"
    assert l2_step.device_id == "sw-1"
    assert l2_step.detail["interface"] == "GigabitEthernet1/0/24"
    assert l2_step.detail["vlan_id"] == 20


@patch("app.troubleshooting.get_driver")
def test_switch_port_administratively_down_blocks_trace(mock_get_driver):
    from app.models import MacArpEntry, Interface
    sw = Device(device_id="sw-1", hostname="access-sw1", mgmt_ip="10.0.0.3",
                vendor=Vendor.CISCO_IOS, device_type=DeviceType.SWITCH)
    store.add_device(sw)
    store.set_interface_stats("sw-1", [
        Interface(device_id="sw-1", if_name="GigabitEthernet1/0/24", admin_status="disabled", oper_status="down"),
    ])

    mock_driver = MagicMock()
    mock_driver.get_arp_mac_table.return_value = [
        MacArpEntry(device_id="sw-1", mac_address="aa:bb:cc:dd:ee:ff", ip_address="10.10.20.15",
                    vlan_id=20, interface="GigabitEthernet1/0/24"),
    ]
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.10.20.15", "1.1.1.1")

    port_step = next(s for s in result.steps if s.stage == "switch_port")
    assert port_step.status == "fail"
    assert "administratively down" in port_step.summary
    assert "administratively down" in result.recommendation.lower()
    assert result.narrative[-1].startswith("Stopped at the switch port")


def test_security_profile_block_detected_despite_policy_allow():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.10.20.15", dst_ip="1.1.1.1",
                 action="allow", matched_rule="Rule 120"),
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.THREAT, src_ip="10.10.20.15", dst_ip="1.1.1.1",
                 action="block", threat_name="Application Filter"),
    ])

    result = run_troubleshooting("10.10.20.15", "1.1.1.1")

    traffic_step = next(s for s in result.steps if s.stage == "firewall_traffic")
    assert traffic_step.status == "fail"
    assert "Application Filter" in traffic_step.summary
    assert result.matched_rule == "Rule 120"
    assert result.blocked_by == "Application Filter"
    assert "application filter" in result.recommendation.lower()


def test_narrative_shows_full_reached_chain_when_nothing_blocks():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="1.1.1.1", action="allow"),
    ])

    result = run_troubleshooting("10.1.1.5", "1.1.1.1")

    assert any("Traffic reached the firewall" in line for line in result.narrative)


@patch("app.troubleshooting.get_driver")
def test_live_policy_match_deny_is_detected(mock_get_driver):
    from app.models import PolicyRule
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)

    mock_driver = MagicMock()
    mock_driver.test_policy_match.return_value = PolicyRule(
        device_id="fw-1", rule_id="deny-icmp", name="deny-icmp", action="deny",
    )
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "1.1.1.1")

    live_step = next(s for s in result.steps if s.stage == "live_policy_match")
    assert live_step.status == "fail"
    assert live_step.detail["action"] == "deny"
    mock_driver.test_policy_match.assert_called_once()
    # Ping (no protocol given) should default to icmp, not tcp.
    assert mock_driver.test_policy_match.call_args[0][3] == "icmp"


@patch("app.troubleshooting.get_driver")
def test_live_policy_match_skipped_when_driver_unsupported(mock_get_driver):
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)

    mock_driver = MagicMock(spec=["connect"])  # no test_policy_match attribute at all
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "1.1.1.1")

    assert not any(s.stage == "live_policy_match" for s in result.steps)


def test_wan_port_down_is_the_isp_proxy_signal():
    from app.models import Interface
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_config_backup(ConfigBackup(
        device_id="fw-1", taken_at=datetime.utcnow(), status="success",
        size_bytes=len(PALOALTO_CONFIG), content=PALOALTO_CONFIG,
    ))
    store.set_interface_stats("fw-1", [
        Interface(device_id="fw-1", if_name="ethernet1/1", admin_status="enabled", oper_status="down"),
    ])
    # Traffic reached and was allowed by the firewall -- the trace
    # should get past that stage and hit the WAN port as the actual
    # blocker, matching "traffic reached firewall, NAT matched, ISP
    # gateway unreachable" from the worked example.
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="8.8.8.8", action="allow"),
    ])

    result = run_troubleshooting("10.1.1.5", "8.8.8.8")

    wan_step = next(s for s in result.steps if s.stage == "wan_port")
    assert wan_step.status == "fail"
    assert "outside this device" in result.recommendation.lower() or "isp" in result.recommendation.lower()


def test_device_health_flags_high_cpu():
    from app.models import HealthSnapshot
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_health_snapshot(HealthSnapshot(device_id="fw-1", timestamp=datetime.utcnow(), cpu_pct=97.0, memory_pct=40.0))

    result = run_troubleshooting("10.1.1.5", "1.1.1.1")

    health_step = next(s for s in result.steps if s.stage == "device_health")
    assert health_step.status == "fail"
    assert "cpu" in health_step.summary.lower()


def test_device_health_normal_when_no_data():
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)

    result = run_troubleshooting("10.1.1.5", "1.1.1.1")

    health_step = next(s for s in result.steps if s.stage == "device_health")
    assert health_step.status == "not_applicable"


@patch("app.troubleshooting.get_driver")
def test_wan_gateway_ping_confirms_real_reachability(mock_get_driver):
    from app.models import Interface, PingResult
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_config_backup(ConfigBackup(
        device_id="fw-1", taken_at=datetime.utcnow(), status="success",
        size_bytes=len(PALOALTO_CONFIG), content=PALOALTO_CONFIG,
    ))
    store.set_interface_stats("fw-1", [
        Interface(device_id="fw-1", if_name="ethernet1/1", admin_status="enabled", oper_status="up"),
    ])
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="8.8.8.8", action="allow"),
    ])

    mock_driver = MagicMock()
    mock_driver.test_policy_match.return_value = None
    mock_driver.ping.return_value = PingResult(
        device_id="fw-1", target_ip="203.0.113.1", packets_sent=3, packets_received=3,
        packet_loss_pct=0.0, avg_rtt_ms=8.2,
    )
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "8.8.8.8")

    ping_step = next(s for s in result.steps if s.stage == "wan_gateway_ping")
    assert ping_step.status == "pass"
    mock_driver.ping.assert_called_once_with("203.0.113.1", count=3)


@patch("app.troubleshooting.get_driver")
def test_wan_gateway_ping_reports_unreachable_gateway(mock_get_driver):
    from app.models import Interface, PingResult
    fw = Device(device_id="fw-1", hostname="fw1", mgmt_ip="10.0.0.1",
                vendor=Vendor.PALOALTO, device_type=DeviceType.FIREWALL)
    store.add_device(fw)
    store.add_config_backup(ConfigBackup(
        device_id="fw-1", taken_at=datetime.utcnow(), status="success",
        size_bytes=len(PALOALTO_CONFIG), content=PALOALTO_CONFIG,
    ))
    store.set_interface_stats("fw-1", [
        Interface(device_id="fw-1", if_name="ethernet1/1", admin_status="enabled", oper_status="up"),
    ])
    store.add_logs([
        LogEvent(device_id="fw-1", timestamp=datetime.utcnow(), severity="info",
                 event_type=LogEventType.TRAFFIC, src_ip="10.1.1.5", dst_ip="8.8.8.8", action="allow"),
    ])

    mock_driver = MagicMock()
    mock_driver.test_policy_match.return_value = None
    mock_driver.ping.return_value = PingResult(
        device_id="fw-1", target_ip="203.0.113.1", packets_sent=3, packets_received=0,
        packet_loss_pct=100.0, avg_rtt_ms=None,
    )
    mock_get_driver.return_value = mock_driver

    result = run_troubleshooting("10.1.1.5", "8.8.8.8")

    ping_step = next(s for s in result.steps if s.stage == "wan_gateway_ping")
    assert ping_step.status == "fail"
    assert "did not respond" in ping_step.summary
    assert "outside the firewall" in result.recommendation.lower() or "isp" in result.recommendation.lower()
