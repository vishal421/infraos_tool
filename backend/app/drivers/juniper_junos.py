"""Juniper Junos driver.

Junos is a genuinely different CLI lineage from Cisco IOS/EOS -- both
its operational commands and config format are structured differently
(hierarchical, curly-brace by default). Two choices worth calling out:

1. For config, this pulls `show configuration | display set` instead
   of the default curly-brace `show configuration` -- Junos really
   does support that flag, and it turns the config into flat
   `set ...` lines that are dramatically easier (and more reliable)
   to regex-parse than nested braces, at the cost of losing the
   config_analysis.py hook that expects raw text either way, so this
   is a real, intentional choice, not an accident.
2. CPU/memory come from `show chassis routing-engine` (the control
   plane's own resource usage), which is the right analog to
   "how loaded is this device" for a router -- not per-interface ASIC
   utilization.

Exact output formatting should be verified against your Junos version
(older vs newer releases reformat some of these tables).
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Optional

from app.models import (
    Device, Interface, RouteEntry, MacArpEntry, LogEvent, LogEventType,
    HealthSnapshot, PingResult,
)
from app.drivers.base import DeviceDriver, CLISession, SSHShellSession


class JuniperJunosCLISession(SSHShellSession):
    """Junos drops into operational mode on connect -- no vendor-
    specific setup needed for a scripted session."""


class JuniperJunosDriverBase(DeviceDriver):
    def __init__(self, device: Device, credential: dict, cli_session_factory=None):
        super().__init__(device, credential)
        self._cli_session_factory = cli_session_factory or (
            lambda: JuniperJunosCLISession(device.mgmt_ip, credential["username"], credential["password"])
        )
        self._session: Optional[CLISession] = None

    def connect(self) -> None:
        if self._session is None:
            self._session = self._cli_session_factory()

    def _run(self, command: str) -> str:
        self.connect()
        return self._session.send_command(command)

    def get_facts(self) -> Device:
        output = self._run("show version")
        model_m = re.search(r"Model:\s*(\S+)", output)
        version_m = re.search(r"Junos:\s*(\S+)", output)
        hostname_m = re.search(r"Hostname:\s*(\S+)", output)

        chassis_output = self._run("show chassis hardware | match Chassis")
        serial_m = re.search(r"Chassis\s+(\S+)", chassis_output)

        if model_m:
            self.device.model = model_m.group(1)
        if version_m:
            self.device.os_version = version_m.group(1)
        if hostname_m:
            self.device.hostname = hostname_m.group(1)
        if serial_m:
            self.device.serial_number = serial_m.group(1)
        self.device.last_seen = datetime.utcnow()
        return self.device

    def get_interfaces(self) -> list[Interface]:
        output = self._run("show interfaces terse")
        interfaces = []
        # "Interface   Admin Link Proto Local  Remote"
        # "ge-0/0/0.0  up    up   inet  10.0.0.1/24"
        for line in output.splitlines():
            m = re.match(r"^(\S+)\s+(up|down)\s+(up|down)(?:\s+(\S+)\s+([\d.]+/\d+))?", line)
            if not m:
                continue
            if_name, admin, oper, proto, local = m.groups()
            interfaces.append(Interface(
                device_id=self.device.device_id, if_name=if_name,
                status=oper, oper_status=oper,
                admin_status="enabled" if admin == "up" else "disabled",
                ip_address=local.split("/")[0] if local else None,
            ))
        return interfaces

    def get_running_config(self) -> str:
        """Flat `set` format -- see module docstring for why, real
        Junos capability (`show configuration | display set`)."""
        return self._run("show configuration | display set")

    def get_logs(self, filters: dict, time_range: tuple) -> list[LogEvent]:
        """Junos's local message buffer -- production deployments
        should also ship syslog centrally. Switches/routers don't
        produce threat/URL logs (a firewall/UTM feature, that's the
        SRX product line, not covered by this router/switch driver);
        honestly returns nothing for those log types."""
        if filters.get("log_type", "system") != "system":
            return []
        output = self._run("show log messages | last 200")
        events = []
        for line in output.splitlines():
            if not line.strip():
                continue
            events.append(LogEvent(
                device_id=self.device.device_id, timestamp=datetime.utcnow(),
                severity="info", event_type=LogEventType.SYSTEM, raw_original=line,
            ))
        return events

    def health_check(self) -> HealthSnapshot:
        output = self._run("show chassis routing-engine")
        cpu_m = re.search(r"CPU utilization:\s*\n?\s*User\s+(\d+)\s*percent.*?Idle\s+(\d+)\s*percent", output, re.DOTALL)
        mem_m = re.search(r"Memory utilization\s+(\d+)\s*percent", output)
        uptime_m = re.search(r"Up Time\s+(.+)", output)
        cpu_pct = None
        if cpu_m:
            cpu_pct = float(100 - int(cpu_m.group(2)))
        return HealthSnapshot(
            device_id=self.device.device_id, timestamp=datetime.utcnow(),
            cpu_pct=cpu_pct,
            memory_pct=float(mem_m.group(1)) if mem_m else None,
            uptime_seconds=_parse_uptime(uptime_m.group(1)) if uptime_m else None,
            temperature_c=self._get_temperature(),
        )

    def _get_temperature(self) -> Optional[float]:
        """Junos's real `show chassis environment` -- one row per
        component, temperature rows look like
        'Routing Engine 0   Temp  OK   32 degrees C / 89 degrees F'.
        Averages every temperature reading found; verify component
        naming against your exact chassis."""
        try:
            output = self._run("show chassis environment")
        except Exception:  # noqa: BLE001
            return None
        readings = [float(v) for v in re.findall(r"(\d+(?:\.\d+)?)\s*degrees C", output)]
        return round(sum(readings) / len(readings), 1) if readings else None

    def ping(self, target_ip: str, count: int = 3) -> PingResult:
        """Junos ping output is standard Unix-style, same shape as
        FreeBSD/Linux ping (Junos runs on FreeBSD/Linux under the
        hood)."""
        output = self._run(f"ping {target_ip} count {count}")
        sent_m = re.search(r"(\d+)\s+packets transmitted", output)
        recv_m = re.search(r"(\d+)\s+packets received", output)
        loss_m = re.search(r"([\d.]+)%\s+packet loss", output)
        rtt_m = re.search(r"=\s*[\d.]+/([\d.]+)/", output)
        sent = int(sent_m.group(1)) if sent_m else count
        received = int(recv_m.group(1)) if recv_m else 0
        loss_pct = float(loss_m.group(1)) if loss_m else (100.0 * (sent - received) / sent if sent else 100.0)
        return PingResult(
            device_id=self.device.device_id, target_ip=target_ip,
            packets_sent=sent, packets_received=received, packet_loss_pct=loss_pct,
            avg_rtt_ms=float(rtt_m.group(1)) if rtt_m else None, raw_output=output,
        )

    def open_cli_session(self) -> CLISession:
        return self._cli_session_factory()


def _parse_uptime(text: str) -> Optional[int]:
    """'3 days, 4 hours, 12 minutes, 5 seconds' -> seconds."""
    units = {"day": 86400, "hour": 3600, "minute": 60, "second": 1}
    total = 0
    for value, unit in re.findall(r"(\d+)\s+(day|hour|minute|second)", text):
        total += int(value) * units[unit]
    return total or None


class JuniperJunosRouterDriver(JuniperJunosDriverBase):
    def get_route(self, destination_ip: str) -> list[RouteEntry]:
        output = self._run(f"show route {destination_ip}")
        routes = []
        # "0.0.0.0/0    *[Static/5] 3d 02:14:22\n    > to 203.0.113.1 via ge-0/0/0.0"
        proto_m = re.search(r"\*\[(\w+)/\d+\]", output)
        hop_m = re.search(r">?\s*to\s+([\d.]+)\s+via\s+(\S+)", output)
        connected_m = re.search(r"Local via\s+(\S+)", output)
        protocol = (proto_m.group(1).lower() if proto_m else "static")
        if hop_m:
            next_hop, egress_if = hop_m.groups()
            routes.append(RouteEntry(
                device_id=self.device.device_id, destination_subnet=destination_ip,
                next_hop=next_hop, egress_interface=egress_if, protocol=protocol,
            ))
        elif connected_m:
            routes.append(RouteEntry(
                device_id=self.device.device_id, destination_subnet=destination_ip,
                next_hop="(directly connected)", egress_interface=connected_m.group(1), protocol="connected",
            ))
        return routes


class JuniperJunosSwitchDriver(JuniperJunosDriverBase):
    def get_arp_mac_table(self) -> list[MacArpEntry]:
        mac_output = self._run("show ethernet-switching table")
        arp_output = self._run("show arp")

        mac_by_addr: dict[str, tuple[Optional[int], str]] = {}
        # "VLAN   MAC address        Type      Age  Interfaces"
        # "data   00:11:22:33:44:55  Learn      -   ge-0/0/1.0"
        for line in mac_output.splitlines():
            m = re.match(r"^(\S+)\s+([0-9a-fA-F:]{17})\s+\S+\s+\S+\s+(\S+)", line)
            if m:
                vlan_name, mac, port = m.groups()
                vlan_id = int(vlan_name) if vlan_name.isdigit() else None
                mac_by_addr[mac.lower()] = (vlan_id, port)

        ip_by_mac: dict[str, str] = {}
        # "MAC Address        Address         Interface"
        for line in arp_output.splitlines():
            m = re.match(r"^([0-9a-fA-F:]{17})\s+([\d.]+)", line)
            if m:
                mac, ip = m.groups()
                ip_by_mac[mac.lower()] = ip

        entries = []
        for mac, (vlan, port) in mac_by_addr.items():
            entries.append(MacArpEntry(
                device_id=self.device.device_id, mac_address=mac,
                ip_address=ip_by_mac.get(mac), vlan_id=vlan, interface=port,
            ))
        return entries
