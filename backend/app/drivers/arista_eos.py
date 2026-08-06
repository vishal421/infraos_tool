"""Arista EOS driver.

EOS syntax closely tracks Cisco IOS for most `show` commands (same
lineage of CLI conventions), but it runs on Linux underneath and a
few things are genuinely different: `show system resources` gives
CPU/memory in one command instead of two, ping output looks like
standard Linux ping rather than IOS's "Success rate is X percent",
and `show ip route` output/route display uses CIDR notation. Exact
output formatting should be verified against your EOS version (4.2x
vs 4.3x) -- this targets a mainstream recent release.

Router and switch share everything except get_route/get_arp_mac_table,
same split as the Cisco IOS driver.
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


class AristaEOSCLISession(SSHShellSession):
    """EOS drops straight into a usable prompt on connect, and paging
    is off by default for a scripted/non-tty session -- no vendor-
    specific setup needed."""


class AristaEOSDriverBase(DeviceDriver):
    def __init__(self, device: Device, credential: dict, cli_session_factory=None):
        super().__init__(device, credential)
        self._cli_session_factory = cli_session_factory or (
            lambda: AristaEOSCLISession(device.mgmt_ip, credential["username"], credential["password"])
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
        model_m = re.search(r"Arista\s+(\S+)", output)
        version_m = re.search(r"Software image version:\s*(\S+)", output)
        serial_m = re.search(r"Serial number:\s*(\S+)", output)

        if model_m:
            self.device.model = model_m.group(1)
        if version_m:
            self.device.os_version = version_m.group(1)
        if serial_m:
            self.device.serial_number = serial_m.group(1)
        self.device.last_seen = datetime.utcnow()
        return self.device

    def get_interfaces(self) -> list[Interface]:
        status_output = self._run("show interfaces status")
        interfaces = []
        for line in status_output.splitlines():
            m = re.match(r"^(\S+)\s+.*?\s+(connected|notconnect|disabled)\s+", line)
            if not m:
                continue
            if_name, link_state = m.groups()
            interfaces.append(Interface(
                device_id=self.device.device_id, if_name=if_name,
                status="up" if link_state == "connected" else "down",
                oper_status="up" if link_state == "connected" else "down",
                admin_status="disabled" if link_state == "disabled" else "enabled",
            ))
        return interfaces

    def get_running_config(self) -> str:
        return self._run("show running-config")

    def get_logs(self, filters: dict, time_range: tuple) -> list[LogEvent]:
        """EOS's local logging buffer -- production deployments should
        also ship syslog centrally. Switches/routers don't produce
        threat/URL logs (a firewall/UTM feature); honestly returns
        nothing for those log types rather than fabricating."""
        if filters.get("log_type", "system") != "system":
            return []
        output = self._run("show logging")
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
        output = self._run("show system resources")
        cpu_m = re.search(r"Cpu\(s\):.*?(\d+(?:\.\d+)?)\s*%\s*id", output, re.IGNORECASE)
        mem_total_m = re.search(r"(\d+)k?\s+total.*?(\d+)k?\s+used", output, re.IGNORECASE)
        uptime_m = re.search(r"up\s+(.+?),\s*\d+ users?", output)
        cpu_pct = round(100 - float(cpu_m.group(1)), 1) if cpu_m else None
        mem_pct = None
        if mem_total_m:
            total, used = int(mem_total_m.group(1)), int(mem_total_m.group(2))
            mem_pct = round((used / total) * 100, 1) if total else None
        return HealthSnapshot(
            device_id=self.device.device_id, timestamp=datetime.utcnow(),
            cpu_pct=cpu_pct, memory_pct=mem_pct,
            uptime_seconds=_parse_uptime(uptime_m.group(1)) if uptime_m else None,
            temperature_c=self._get_temperature(),
        )

    def _get_temperature(self) -> Optional[float]:
        """EOS's real `show system environment temperature` -- one row
        per sensor. Averages every sensor found; verify sensor naming
        against your exact platform."""
        try:
            output = self._run("show system environment temperature")
        except Exception:  # noqa: BLE001
            return None
        readings = [float(v) for v in re.findall(r"\b(\d+(?:\.\d+)?)\s*C\b", output)]
        return round(sum(readings) / len(readings), 1) if readings else None

    def ping(self, target_ip: str, count: int = 3) -> PingResult:
        """EOS runs on Linux, so ping output is standard Linux ping
        format, not IOS's 'Success rate is X percent'."""
        output = self._run(f"ping {target_ip} count {count}")
        sent_m = re.search(r"(\d+)\s+packets transmitted", output)
        recv_m = re.search(r"(\d+)\s+(?:packets\s+)?received", output)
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
    """Linux-style uptime text ('3 days, 4:12' or '5 min') -> seconds.
    Best-effort across the couple of formats Linux `uptime` commonly
    prints."""
    total = 0
    days_m = re.search(r"(\d+)\s+days?", text)
    if days_m:
        total += int(days_m.group(1)) * 86400
    hm_m = re.search(r"(\d+):(\d+)", text)
    if hm_m:
        total += int(hm_m.group(1)) * 3600 + int(hm_m.group(2)) * 60
    min_m = re.search(r"(\d+)\s+min", text)
    if min_m and not hm_m:
        total += int(min_m.group(1)) * 60
    return total or None


class AristaEOSRouterDriver(AristaEOSDriverBase):
    def get_route(self, destination_ip: str) -> list[RouteEntry]:
        output = self._run(f"show ip route {destination_ip}")
        routes = []
        m = re.search(r"via\s+([\d.]+),\s*(\S+)", output)
        connected_m = re.search(r"directly connected,\s*(\S+)", output)
        protocol = "static"
        if re.search(r"^O", output, re.MULTILINE):
            protocol = "ospf"
        elif re.search(r"^B", output, re.MULTILINE):
            protocol = "bgp"
        if m:
            next_hop, egress_if = m.groups()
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


class AristaEOSSwitchDriver(AristaEOSDriverBase):
    def get_arp_mac_table(self) -> list[MacArpEntry]:
        mac_output = self._run("show mac address-table")
        arp_output = self._run("show ip arp")

        mac_by_addr: dict[str, tuple[int, str]] = {}
        for line in mac_output.splitlines():
            m = re.match(r"^\s*(\d+)\s+([0-9a-fA-F.:]{14,17})\s+\S+\s+(\S+)", line)
            if m:
                vlan, mac, port = m.groups()
                mac_by_addr[mac.lower()] = (int(vlan), port)

        ip_by_mac: dict[str, str] = {}
        for line in arp_output.splitlines():
            m = re.match(r"^\s*([\d.]+)\s+\S+\s+([0-9a-fA-F.:]{14,17})", line)
            if m:
                ip, mac = m.groups()
                ip_by_mac[mac.lower()] = ip

        entries = []
        for mac, (vlan, port) in mac_by_addr.items():
            entries.append(MacArpEntry(
                device_id=self.device.device_id, mac_address=mac,
                ip_address=ip_by_mac.get(mac), vlan_id=vlan, interface=port,
            ))
        return entries
