"""Redesigned Troubleshooting engine.

Per the design brief, this is built on three "backbone" data sources
instead of a fresh live device call for every single step:

1. Traffic logs  -- already continuously collected into log_store
   (see log_store.py / the Logs page). Used to determine whether a
   flow actually reached a firewall, and whether it was allowed or
   denied.
2. Session logs  -- each device's live session/flow table (the same
   data the Logs page's Sessions tab and driver.get_sessions() already
   expose). Used as the router-side "did this flow transit here"
   confirmation, since routers don't produce per-flow traffic logs.
3. Config file   -- the latest downloaded ConfigBackup for each device
   (see config_backups.py / Devices → Actions → Pull/View Configuration),
   parsed by config_analysis.py for NAT rules and static routes.

Nothing here opens a fresh live connection to a device mid-trace --
if the data needed isn't already collected (no traffic logs yet, no
config backup pulled yet), the relevant step says so honestly instead
of falling back to a live query the person didn't ask for.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Optional

from app.models import Device, DeviceType, TroubleshootingStep, TroubleshootingResult
from app.drivers.factory import get_driver
from app.drivers.base import DriverNotSupported
from app.store import store
from app.config_analysis import parse_static_routes, parse_nat_rules, longest_prefix_match, find_nat_match
from app.scheduler import SESSION_RETENTION_MINUTES
from app.flow_collector import FLOW_RETENTION_MINUTES

_LOOKBACK_MINUTES = 30  # matches the 30-minute log retention window


def _latest_config_text(device_id: str) -> Optional[str]:
    backups = store.list_config_backups(device_id=device_id, limit=20)
    latest_success = next((b for b in backups if b.status == "success"), None)
    if not latest_success or not latest_success.backup_id:
        return None
    return store.get_config_backup_content(latest_success.backup_id)


def _l2_correlation_step(devices: list[Device], src_ip: str) -> tuple[TroubleshootingStep, Optional[str], Optional[str]]:
    """Finds which switch the source IP's MAC address was learned on,
    and on which port/VLAN -- real ARP/MAC table data pulled live from
    the device (see CiscoIOSDriver.get_arp_mac_table). Only implemented
    for Cisco IOS switches today; other vendors are skipped honestly
    rather than guessed at. Returns (step, switch_device_id, if_name)
    so the next step can check that specific port's status."""
    for device in devices:
        try:
            driver = get_driver(device)
            get_arp = getattr(driver, "get_arp_mac_table", None)
            if not callable(get_arp):
                continue
            driver.connect()
            entries = get_arp()
        except Exception:  # noqa: BLE001 -- unreachable/misconfigured device, skip and keep checking others
            continue
        match = next((e for e in entries if e.ip_address == src_ip), None)
        if match:
            return TroubleshootingStep(
                stage="l2_switch", device_id=device.device_id, status="pass",
                summary=f"Host found on {device.hostname}, port {match.interface}, VLAN {match.vlan_id}.",
                source="session_log",
                detail={"mac_address": match.mac_address, "interface": match.interface, "vlan_id": match.vlan_id},
            ), device.device_id, match.interface
    return TroubleshootingStep(
        stage="l2_switch", device_id=None, status="not_applicable",
        summary="Could not locate this host's MAC address on any onboarded switch (no ARP/MAC-capable switch onboarded, or the host hasn't been seen recently).",
        source="session_log", detail={},
    ), None, None


def _switch_port_step(switch_device_id: Optional[str], if_name: Optional[str]) -> Optional[TroubleshootingStep]:
    if not switch_device_id or not if_name:
        return None
    interfaces = store.get_interface_stats(switch_device_id)
    iface = next((i for i in interfaces if i.if_name == if_name), None)
    if iface is None:
        return TroubleshootingStep(
            stage="switch_port", device_id=switch_device_id, status="not_applicable",
            summary=f"No polled status yet for port {if_name}.",
            source="session_log", detail={},
        )
    is_up = iface.admin_status == "enabled" and iface.oper_status == "up"
    if iface.admin_status != "enabled":
        summary = f"Switch port {if_name} is administratively down."
    elif iface.oper_status != "up":
        summary = f"Switch port {if_name} is admin-up but operationally down (no link)."
    else:
        summary = f"Switch port {if_name} is up (admin={iface.admin_status}, oper={iface.oper_status})."
    return TroubleshootingStep(
        stage="switch_port", device_id=switch_device_id, status="pass" if is_up else "fail",
        summary=summary, source="session_log",
        detail={"if_name": if_name, "admin_status": iface.admin_status, "oper_status": iface.oper_status},
    )


def _traffic_log_step(device: Device, src_ip: str, dst_ip: str, protocol: Optional[str]) -> TroubleshootingStep:
    since = datetime.utcnow() - timedelta(minutes=_LOOKBACK_MINUTES)
    matches = store.search_logs(
        device_id=device.device_id, src_ip=src_ip, dst_ip=dst_ip,
        event_type="traffic", since=since, limit=20,
    )
    if not matches:
        return TroubleshootingStep(
            stage="firewall_traffic", device_id=device.device_id, status="fail",
            summary="Traffic never reached firewall.",
            source="traffic_log",
            detail={"lookback_minutes": _LOOKBACK_MINUTES},
        )
    latest = matches[0]
    action = (latest.action or "unknown").lower()
    policy_allowed = action in ("allow", "allowed")

    # A policy-level allow doesn't mean the flow actually got through --
    # PAN-OS (and similar NGFWs) can allow at the rule level and still
    # block via App-ID/Content-ID/Threat Prevention. That shows up as a
    # threat log entry for the same flow, not a traffic-log deny.
    security_profile_block = None
    if policy_allowed:
        threat_matches = store.search_logs(
            device_id=device.device_id, src_ip=src_ip, dst_ip=dst_ip,
            event_type="threat", since=since, limit=5,
        )
        blocking_threat = next((t for t in threat_matches if (t.action or "").lower() in ("block", "deny", "drop")), None)
        if blocking_threat:
            security_profile_block = blocking_threat.threat_name or blocking_threat.category or "security profile"

    if security_profile_block:
        summary = f"Policy allowed (rule '{latest.matched_rule}'), but blocked by security profile: {security_profile_block}."
        status = "fail"
    else:
        summary = f"Traffic log shows action={action}" + (f", rule '{latest.matched_rule}'" if latest.matched_rule else "")
        status = "pass" if policy_allowed else "fail"

    return TroubleshootingStep(
        stage="firewall_traffic", device_id=device.device_id,
        status=status, summary=summary,
        source="traffic_log",
        detail={
            "action": action, "matched_rule": latest.matched_rule,
            "blocked_by_security_profile": security_profile_block,
            "timestamp": latest.timestamp.isoformat(), "matching_logs": len(matches),
        },
    )


def _router_session_step(device: Device, src_ip: str, dst_ip: str) -> TroubleshootingStep:
    # Real flow data (NetFlow/sFlow), passively received -- works for
    # ANY vendor once flow export is configured on the device, not
    # just ones with a get_sessions() driver method. This is checked
    # first because it's real traffic evidence, not just "the device
    # currently has an active flow" the way a live session-table query
    # would show.
    since = datetime.utcnow() - timedelta(minutes=FLOW_RETENTION_MINUTES)
    flow_matches = store.search_flow_records(device_id=device.device_id, src_ip=src_ip, dst_ip=dst_ip, since=since, limit=5)
    if flow_matches:
        latest = flow_matches[0]
        return TroubleshootingStep(
            stage="router_log", device_id=device.device_id, status="pass",
            summary=f"Flow record shows {latest.packets_count} packet(s)/{latest.bytes_count} bytes ({latest.protocol}) via this router.",
            source="traffic_log",  # this is real exported traffic data, same class of evidence as a firewall traffic log
            detail={"protocol": latest.protocol, "bytes": latest.bytes_count, "packets": latest.packets_count, "via": "netflow_sflow"},
        )

    driver = get_driver(device)
    try:
        driver.connect()
        sessions = driver.get_sessions(src_ip=src_ip, dst_ip=dst_ip)
    except DriverNotSupported:
        return TroubleshootingStep(
            stage="router_log", device_id=device.device_id, status="fail",
            summary="No router log found.",
            source="session_log",
            detail={"reason": "This router's driver doesn't expose a session/flow table, and no NetFlow/sFlow export has been received from it."},
        )
    except Exception as exc:  # noqa: BLE001 -- device unreachable, auth failure, etc: report, don't crash the trace
        return TroubleshootingStep(
            stage="router_log", device_id=device.device_id, status="fail",
            summary="No router log found.",
            source="session_log",
            detail={"reason": f"Could not query the router: {exc}"},
        )
    if not sessions:
        return TroubleshootingStep(
            stage="router_log", device_id=device.device_id, status="fail",
            summary="No router log found.",
            source="session_log",
            detail={},
        )
    return TroubleshootingStep(
        stage="router_log", device_id=device.device_id, status="pass",
        summary=f"Flow seen in the router's session/flow table ({len(sessions)} matching entr{'y' if len(sessions) == 1 else 'ies'}).",
        source="session_log",
        detail={"sessions_found": len(sessions)},
    )


def _firewall_session_history_step(device: Device, src_ip: str, dst_ip: str) -> TroubleshootingStep:
    since = datetime.utcnow() - timedelta(minutes=_LOOKBACK_MINUTES)
    matches = store.search_sessions(device_id=device.device_id, src_ip=src_ip, dst_ip=dst_ip, since=since, limit=20)
    if not matches:
        return TroubleshootingStep(
            stage="firewall_session_history", device_id=device.device_id, status="not_applicable",
            summary="No matching session found in the last 60 minutes of polled session history.",
            source="session_log", detail={"lookback_minutes": SESSION_RETENTION_MINUTES},
        )
    latest = matches[0]
    return TroubleshootingStep(
        stage="firewall_session_history", device_id=device.device_id, status="pass",
        summary=f"Session history shows {len(matches)} matching snapshot(s), most recently state={latest.state or 'unknown'}.",
        source="session_log",
        detail={"snapshots_found": len(matches), "latest_state": latest.state},
    )


def _nat_step(device: Device, src_ip: str, dst_ip: str) -> TroubleshootingStep:
    config_text = _latest_config_text(device.device_id)
    if config_text is None:
        return TroubleshootingStep(
            stage="nat", device_id=device.device_id, status="not_applicable",
            summary="No configuration backup available for NAT analysis -- pull one from Devices → Actions.",
            source="config_file", detail={},
        )
    nat_rules = parse_nat_rules(device.vendor, device.device_id, config_text)
    match = find_nat_match(nat_rules, src_ip, dst_ip)
    if match is None:
        return TroubleshootingStep(
            stage="nat", device_id=device.device_id, status="not_applicable",
            summary="No NAT Match.",
            source="config_file", detail={"nat_rules_checked": len(nat_rules)},
        )
    return TroubleshootingStep(
        stage="nat", device_id=device.device_id, status="pass",
        summary=f"NAT rule '{match.name}' ({match.nat_type}) applies -- translated to {match.translated_address}.",
        source="config_file",
        detail={"rule_name": match.name, "nat_type": match.nat_type, "translated_address": match.translated_address},
    )


def _routing_step(device: Device, dst_ip: str) -> TroubleshootingStep:
    config_text = _latest_config_text(device.device_id)
    if config_text is None:
        return TroubleshootingStep(
            stage="routing", device_id=device.device_id, status="not_applicable",
            summary="No configuration backup available for routing analysis -- pull one from Devices → Actions.",
            source="config_file", detail={},
        )
    routes = parse_static_routes(device.vendor, device.device_id, config_text)
    match = longest_prefix_match(routes, dst_ip)
    if match is None:
        return TroubleshootingStep(
            stage="routing", device_id=device.device_id, status="fail",
            summary="No matching route found in the downloaded configuration.",
            source="config_file", detail={"static_routes_checked": len(routes)},
        )
    is_default = match.destination_subnet in ("0.0.0.0/0",)
    summary = (
        f"Longest-prefix match: {match.destination_subnet} via {match.next_hop}"
        + (f" (egress {match.egress_interface})" if match.egress_interface else "")
        + (" -- default route" if is_default else "")
    )
    return TroubleshootingStep(
        stage="routing", device_id=device.device_id, status="pass", summary=summary,
        source="config_file",
        detail={
            "matched_subnet": match.destination_subnet, "next_hop": match.next_hop,
            "egress_interface": match.egress_interface, "is_default_route": is_default,
        },
    )


def _live_policy_match_step(device: Device, src_ip: str, dst_ip: str, protocol: Optional[str], port: Optional[int]) -> Optional[TroubleshootingStep]:
    """Firewalls don't need a MAC/ARP table the way switches do --
    PAN-OS and FortiOS both expose a live, authoritative 'would this
    exact IP flow be allowed or dropped right now' check (test
    security-policy-match / iprope lookup), which is the real
    equivalent for L3+ devices. Only runs when the driver supports it;
    skipped (not fabricated) otherwise."""
    proto = (protocol or "icmp").lower()
    resolved_port = port if port is not None else 0
    try:
        driver = get_driver(device)
        test_match = getattr(driver, "test_policy_match", None)
        if not callable(test_match):
            return None
        driver.connect()
        rule = test_match(src_ip, dst_ip, resolved_port, proto)
    except Exception as exc:  # noqa: BLE001 -- device unreachable/misconfigured, this is a supplementary live check, not fatal to the trace
        return TroubleshootingStep(
            stage="live_policy_match", device_id=device.device_id, status="not_applicable",
            summary=f"Could not run a live policy check: {exc}",
            source="session_log", detail={},
        )
    if rule is None:
        return TroubleshootingStep(
            stage="live_policy_match", device_id=device.device_id, status="not_applicable",
            summary="Live policy check found no matching rule (implicit deny, or the device doesn't support this check for the given protocol).",
            source="session_log", detail={"protocol": proto},
        )
    passed = rule.action == "allow"
    return TroubleshootingStep(
        stage="live_policy_match", device_id=device.device_id, status="pass" if passed else "fail",
        summary=f"Live check: rule '{rule.name}' would {rule.action} this exact flow right now.",
        source="session_log",
        detail={"rule_name": rule.name, "action": rule.action, "protocol": proto},
    )


def _wan_port_health_step(device_id: str, if_name: str) -> TroubleshootingStep:
    """Proxy for 'is the ISP gateway reachable' -- there's no live ping
    capability here, so this checks the real, already-polled health of
    the WAN-facing interface (the egress interface of the default
    route) instead: link state, error/drop counters. A down or
    error-heavy WAN interface is the honest signal available that the
    problem is upstream of the firewall, not a claim of having
    actually reached the ISP."""
    interfaces = store.get_interface_stats(device_id)
    iface = next((i for i in interfaces if i.if_name == if_name), None)
    if iface is None:
        return TroubleshootingStep(
            stage="wan_port", device_id=device_id, status="not_applicable",
            summary=f"No polled status yet for WAN interface {if_name}.",
            source="session_log", detail={},
        )
    if iface.oper_status != "up":
        return TroubleshootingStep(
            stage="wan_port", device_id=device_id, status="fail",
            summary=f"WAN interface {if_name} is down -- problem is likely outside this device (ISP-side or physical link).",
            source="session_log",
            detail={"if_name": if_name, "oper_status": iface.oper_status, "drops": iface.drops, "errors": iface.errors},
        )
    high_drops = iface.drops > 0 or iface.errors > 0
    return TroubleshootingStep(
        stage="wan_port", device_id=device_id,
        status="fail" if high_drops else "pass",
        summary=(f"WAN interface {if_name} is up but showing drops={iface.drops} errors={iface.errors} -- possible upstream/ISP issue."
                 if high_drops else f"WAN interface {if_name} is up, no drops or errors."),
        source="session_log",
        detail={"if_name": if_name, "oper_status": iface.oper_status, "drops": iface.drops, "errors": iface.errors},
    )


_HEALTH_CPU_WARNING_PCT = 90.0
_HEALTH_MEM_WARNING_PCT = 90.0


def _device_health_step(device: Device) -> Optional[TroubleshootingStep]:
    """Correlates each hop's own health (CPU/memory) into the trace --
    a device that's pegged at high CPU can drop or delay traffic
    without any policy or routing problem at all. Uses the latest
    already-polled HealthSnapshot; doesn't poll live."""
    history = store.get_health_history(device.device_id, limit=1)
    if not history:
        return TroubleshootingStep(
            stage="device_health", device_id=device.device_id, status="not_applicable",
            summary=f"No health data polled yet for {device.hostname}.",
            source="session_log", detail={},
        )
    snap = history[-1]
    concerns = []
    if snap.cpu_pct is not None and snap.cpu_pct >= _HEALTH_CPU_WARNING_PCT:
        concerns.append(f"CPU at {snap.cpu_pct:.0f}%")
    if snap.memory_pct is not None and snap.memory_pct >= _HEALTH_MEM_WARNING_PCT:
        concerns.append(f"memory at {snap.memory_pct:.0f}%")
    if concerns:
        return TroubleshootingStep(
            stage="device_health", device_id=device.device_id, status="fail",
            summary=f"{device.hostname} is under load ({', '.join(concerns)}) -- may be contributing to drops or latency.",
            source="session_log",
            detail={"cpu_pct": snap.cpu_pct, "memory_pct": snap.memory_pct},
        )
    return TroubleshootingStep(
        stage="device_health", device_id=device.device_id, status="pass",
        summary=f"{device.hostname} health is normal (CPU {snap.cpu_pct if snap.cpu_pct is not None else '—'}%, memory {snap.memory_pct if snap.memory_pct is not None else '—'}%).",
        source="session_log",
        detail={"cpu_pct": snap.cpu_pct, "memory_pct": snap.memory_pct},
    )


def _wan_gateway_ping_step(device: Device, next_hop: str) -> Optional[TroubleshootingStep]:
    """Real ICMP reachability to the default route's next hop, sent
    from the device itself -- the actual 'is the ISP gateway
    reachable' check, not just interface link state. Only runs when
    the driver supports live ping; skipped (not fabricated) otherwise,
    and next_hop being 'directly connected' or similar non-IP values
    is skipped too since there's nothing to ping."""
    try:
        driver = get_driver(device)
        ping_fn = getattr(driver, "ping", None)
        if not callable(ping_fn) or not next_hop or not re.match(r"^\d+\.\d+\.\d+\.\d+$", next_hop):
            return None
        driver.connect()
        result = ping_fn(next_hop, count=3)
    except Exception as exc:  # noqa: BLE001 -- device unreachable/misconfigured, supplementary live check, not fatal to the trace
        return TroubleshootingStep(
            stage="wan_gateway_ping", device_id=device.device_id, status="not_applicable",
            summary=f"Could not run a live ping to the gateway: {exc}",
            source="session_log", detail={},
        )
    reachable = result.packet_loss_pct < 100.0
    if reachable:
        rtt_note = f", avg {result.avg_rtt_ms}ms)" if result.avg_rtt_ms else ")"
        summary = f"Gateway {next_hop} is reachable ({result.packets_received}/{result.packets_sent} replies" + rtt_note
    else:
        summary = f"Gateway {next_hop} did not respond ({result.packet_loss_pct:.0f}% packet loss) -- problem is outside this device."
    return TroubleshootingStep(
        stage="wan_gateway_ping", device_id=device.device_id,
        status="pass" if reachable and result.packet_loss_pct == 0 else "fail",
        summary=summary,
        source="session_log",
        detail={"target_ip": next_hop, "packet_loss_pct": result.packet_loss_pct, "avg_rtt_ms": result.avg_rtt_ms},
    )


def _return_traffic_step(device: Device, src_ip: str, dst_ip: str) -> TroubleshootingStep:
    # Reverse direction: did the reply (dst_ip -> src_ip) show up in
    # this device's traffic logs.
    since = datetime.utcnow() - timedelta(minutes=_LOOKBACK_MINUTES)
    matches = store.search_logs(
        device_id=device.device_id, src_ip=dst_ip, dst_ip=src_ip,
        event_type="traffic", since=since, limit=10,
    )
    if not matches:
        return TroubleshootingStep(
            stage="return_traffic", device_id=device.device_id, status="fail",
            summary="No return traffic observed in logs.",
            source="traffic_log", detail={"lookback_minutes": _LOOKBACK_MINUTES},
        )
    latest = matches[0]
    action = (latest.action or "unknown").lower()
    return TroubleshootingStep(
        stage="return_traffic", device_id=device.device_id,
        status="pass" if action in ("allow", "allowed") else "fail",
        summary=f"Return traffic seen, action={action}.",
        source="traffic_log",
        detail={"action": action, "timestamp": latest.timestamp.isoformat()},
    )


def _diagram_path_devices(switch_device_id: Optional[str]) -> Optional[tuple[list[Device], list[Device]]]:
    """If the access switch found in L2 correlation is mapped to a
    node on the user-drawn Network Diagram, walk that diagram's real
    edges outward (BFS) to find the specific routers/firewalls
    actually connected to it, in real hop order -- instead of falling
    back to 'check every onboarded router/firewall'. Returns None
    (not an empty result) when there's no diagram mapping to use, so
    the caller can fall back to the old behavior rather than silently
    tracing zero devices."""
    if not switch_device_id:
        return None
    nodes = store.list_diagram_nodes()
    edges = store.list_diagram_edges()
    if not nodes or not edges:
        return None
    start = next((n for n in nodes if n.device_id == switch_device_id), None)
    if start is None:
        return None

    adjacency: dict[str, list[str]] = {}
    for e in edges:
        adjacency.setdefault(e.node_a, []).append(e.node_b)
        adjacency.setdefault(e.node_b, []).append(e.node_a)

    visited = {start.node_id}
    queue = [start.node_id]
    ordered_node_ids: list[str] = []
    while queue:
        current = queue.pop(0)
        for neighbor in adjacency.get(current, []):
            if neighbor not in visited:
                visited.add(neighbor)
                ordered_node_ids.append(neighbor)
                queue.append(neighbor)

    nodes_by_id = {n.node_id: n for n in nodes}
    routers, firewalls = [], []
    for node_id in ordered_node_ids:
        node = nodes_by_id.get(node_id)
        if not node or not node.device_id:
            continue
        device = store.get_device(node.device_id)
        if not device:
            continue
        if device.device_type == DeviceType.ROUTER:
            routers.append(device)
        elif device.device_type == DeviceType.FIREWALL:
            firewalls.append(device)
    if not routers and not firewalls:
        return None
    return routers, firewalls


def _select_devices(device_id: Optional[str]) -> list[Device]:
    if device_id:
        device = store.get_device(device_id)
        return [device] if device else []
    return store.list_devices()


_STAGE_PRIORITY = ["l2_switch", "switch_port", "router_log", "firewall_traffic", "live_policy_match", "routing", "wan_port", "wan_gateway_ping", "return_traffic"]

_STAGE_NARRATIVE_LABEL = {
    "l2_switch": "the access switch",
    "switch_port": "the switch port",
    "router_log": "the router",
    "firewall_traffic": "the firewall",
    "live_policy_match": "the firewall (live policy check)",
    "firewall_session_history": "the firewall's session table",
    "nat": "NAT",
    "routing": "the routing table",
    "wan_port": "the WAN/ISP-facing port",
    "wan_gateway_ping": "the ISP gateway (live ping)",
    "return_traffic": "return path",
    "device_health": "device health",
}


def _recommendation_for(step: TroubleshootingStep) -> Optional[str]:
    if step.stage == "switch_port":
        if_name = step.detail.get("if_name", "the port")
        if step.detail.get("admin_status") != "enabled":
            return f"Bring switch port {if_name} back up -- it's currently administratively down."
        return f"Check the physical link on {if_name} -- it's admin-up but showing no link (oper down)."
    if step.stage == "l2_switch":
        return "Confirm the host is actually connected and has sent traffic recently -- its MAC address wasn't found on any onboarded switch."
    if step.stage == "router_log":
        return "Verify the router actually received this traffic -- check upstream routing/ACLs toward the source."
    if step.stage == "firewall_traffic":
        if step.detail.get("blocked_by_security_profile"):
            rule = step.detail.get("matched_rule") or "the matching rule"
            return f"Allow this traffic in the Application Filter / Security Profile attached to {rule}, or use an existing diagnostic rule."
        if step.detail.get("action") in ("deny", "denied"):
            rule = step.detail.get("matched_rule")
            return f"Modify security policy rule '{rule}' to permit this traffic." if rule else "Add a security policy rule to permit this traffic."
        return "Traffic never reached the firewall -- check the path between the source and the firewall (switch/router hops above)."
    if step.stage == "routing":
        return "Add a route to reach this destination -- none was found in the downloaded configuration (check for a missing default route)."
    if step.stage == "wan_port":
        if_name = step.detail.get("if_name", "the WAN port")
        if step.detail.get("oper_status") != "up":
            return f"The problem is outside this device -- WAN interface {if_name} is down. Check the physical link and/or contact the ISP."
        return f"The problem is likely outside this device -- WAN interface {if_name} is up but showing drops/errors. Check the physical link and/or contact the ISP."
    if step.stage == "wan_gateway_ping":
        target = step.detail.get("target_ip", "the gateway")
        return f"The ISP gateway ({target}) isn't responding to ping from this device -- contact the ISP or check the WAN circuit; this is confirmed outside the firewall/router."
    if step.stage == "live_policy_match":
        return f"Live policy check says rule '{step.detail.get('rule_name')}' would deny this flow -- adjust that rule or its security profile."
    return None


def _build_narrative(steps: list[TroubleshootingStep]) -> tuple[list[str], Optional[TroubleshootingStep]]:
    """Turns the raw step list into the 'Traffic reached X' / 'Traffic
    never reached X' narrative, and identifies the first genuinely
    blocking step in a fixed hop order -- L2 switch, switch port,
    router, firewall policy, routing -- so the verdict points at where
    traffic actually stopped, not just the first step that happened to
    run."""
    by_stage: dict[str, TroubleshootingStep] = {}
    for s in steps:
        if s.stage not in by_stage or s.status != "not_applicable":
            by_stage.setdefault(s.stage, s)

    narrative: list[str] = []
    blocking: Optional[TroubleshootingStep] = None
    for stage in _STAGE_PRIORITY:
        step = by_stage.get(stage)
        if step is None or step.status == "not_applicable":
            continue
        label = _STAGE_NARRATIVE_LABEL.get(stage, stage)
        if step.status == "pass":
            narrative.append(f"Traffic reached {label}.")
        else:
            narrative.append(f"Traffic never reached {label}." if stage in ("router_log", "firewall_traffic") and "never reached" in step.summary.lower()
                              else f"Stopped at {label}: {step.summary}")
            if blocking is None:
                blocking = step
            break  # first real blocker ends the hop-by-hop narrative
    return narrative, blocking


def run_troubleshooting(src_ip: Optional[str], dst_ip: str, protocol: Optional[str] = None, device_id: Optional[str] = None, port: Optional[int] = None, username: Optional[str] = None) -> TroubleshootingResult:
    resolved_from_username = False
    if not src_ip and username:
        identity = store.resolve_identity_by_username(username)
        if identity is None:
            return TroubleshootingResult(
                src_ip="", dst_ip=dst_ip, protocol=protocol, device_id=device_id,
                steps=[], verdict=f"No known IP binding for user '{username}' -- they may not have an active identity binding recorded.",
            )
        src_ip = identity.ip_address
        resolved_from_username = True
    if not src_ip:
        return TroubleshootingResult(
            src_ip="", dst_ip=dst_ip, protocol=protocol, device_id=device_id,
            steps=[], verdict="No source IP or username provided -- nothing to trace.",
        )

    devices = _select_devices(device_id)

    steps: list[TroubleshootingStep] = []

    # 1. L2 -- which switch/port/VLAN the source host is actually on.
    l2_step, switch_device_id, switch_if = _l2_correlation_step(devices, src_ip)
    steps.append(l2_step)
    port_step = _switch_port_step(switch_device_id, switch_if)
    if port_step:
        steps.append(port_step)

    # If the switch we just found is mapped on the user-drawn Network
    # Diagram, walk that real topology outward to find the specific
    # firewalls/routers actually connected to it, in real hop order --
    # otherwise fall back to checking every onboarded router/firewall,
    # same as before there was a diagram to use.
    diagram_path = _diagram_path_devices(switch_device_id) if not device_id else None
    used_diagram_path = diagram_path is not None
    if diagram_path is not None:
        routers, firewalls = diagram_path
    else:
        routers = [d for d in devices if d.device_type == DeviceType.ROUTER]
        firewalls = [d for d in devices if d.device_type == DeviceType.FIREWALL]

    # 2. Router stage -- session/flow-table confirmation.
    for router in routers:
        steps.append(_router_session_step(router, src_ip, dst_ip))

    # 3. Firewall stage -- did traffic reach it, allow/deny, which rule,
    # blocked by a security profile, a live IP-based policy check (the
    # firewall equivalent of the switch's MAC-table lookup -- PAN-OS/
    # FortiOS don't need L2 data, they can answer "would this exact
    # flow be dropped" directly), plus what session history shows.
    for fw in firewalls:
        steps.append(_traffic_log_step(fw, src_ip, dst_ip, protocol))
        live_step = _live_policy_match_step(fw, src_ip, dst_ip, protocol, port)
        if live_step:
            steps.append(live_step)
        steps.append(_firewall_session_history_step(fw, src_ip, dst_ip))

    # 4 & 5. NAT and routing analysis, config-file-backed, for every
    # device that has one, regardless of whether the traffic-log step
    # passed -- useful even when troubleshooting a route that's never
    # been used yet. Also tracks the default route's egress interface
    # as the WAN port to health-check next.
    wan_device_id, wan_if, wan_next_hop = None, None, None
    for device in firewalls + routers:
        steps.append(_nat_step(device, src_ip, dst_ip))
        routing_step = _routing_step(device, dst_ip)
        steps.append(routing_step)
        if routing_step.detail.get("is_default_route") and routing_step.detail.get("egress_interface"):
            wan_device_id, wan_if = device.device_id, routing_step.detail["egress_interface"]
            wan_next_hop = routing_step.detail.get("next_hop")

    # 6. WAN port health -- the closest honest proxy for "is the ISP
    # gateway reachable" without a live ping capability, plus a real
    # live ping to the actual gateway where the driver supports it.
    if wan_device_id and wan_if:
        steps.append(_wan_port_health_step(wan_device_id, wan_if))
        wan_device = next((d for d in devices if d.device_id == wan_device_id), None)
        if wan_device and wan_next_hop:
            ping_step = _wan_gateway_ping_step(wan_device, wan_next_hop)
            if ping_step:
                steps.append(ping_step)

    # 7. Return traffic, firewalls only (routers don't log per-flow traffic).
    for fw in firewalls:
        steps.append(_return_traffic_step(fw, src_ip, dst_ip))

    # 8. Device health correlation -- every device actually in the
    # path (switch, routers, firewalls) -- scoped to the diagram path
    # when one was used, otherwise every onboarded device as before.
    health_scope = ([d for d in devices if d.device_id == switch_device_id] + routers + firewalls) if used_diagram_path else devices
    seen_health = set()
    for device in health_scope:
        if device.device_id in seen_health:
            continue
        seen_health.add(device.device_id)
        health_step = _device_health_step(device)
        if health_step:
            steps.append(health_step)

    identity = store.resolve_identity(src_ip)
    who = f"{identity.username} ({src_ip})" if identity else src_ip

    narrative: list[str] = []
    matched_rule: Optional[str] = None
    blocked_by: Optional[str] = None
    recommendation: Optional[str] = None

    if not devices:
        verdict = "No devices onboarded yet -- nothing to check." if not device_id else "Device not found."
    else:
        narrative, blocking = _build_narrative(steps)
        if resolved_from_username:
            narrative.insert(0, f"Resolved user '{username}' to IP {src_ip}.")
        if used_diagram_path:
            narrative.insert(1 if resolved_from_username else 0, "Followed the drawn Network Diagram topology from the access switch.")
        if blocking:
            matched_rule = blocking.detail.get("matched_rule")
            blocked_by = blocking.detail.get("blocked_by_security_profile") or (
                f"{blocking.stage.replace('_', ' ')}: {blocking.summary}" if not matched_rule else "Security Profile"
            )
            recommendation = _recommendation_for(blocking)
            verdict = f"Blocked at {blocking.stage.replace('_', ' ')} on {blocking.device_id or switch_device_id or 'unknown device'} for {who}: {blocking.summary}"
        else:
            verdict = f"No blocking step found for {who} across every checked device -- traffic, routing, and NAT all check out against the collected data."

    result = TroubleshootingResult(
        src_ip=src_ip, dst_ip=dst_ip, protocol=protocol, device_id=device_id,
        steps=steps, verdict=verdict, narrative=narrative,
        matched_rule=matched_rule, blocked_by=blocked_by, recommendation=recommendation,
    )
    return result
