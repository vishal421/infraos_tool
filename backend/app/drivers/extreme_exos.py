"""Extreme Networks EXOS driver.

Extreme ships two genuinely different OS families -- EXOS (Summit/
X-series) and VOSS/Fabric Engine (originally Avaya/Nortel lineage,
very different CLI). This targets EXOS specifically, the more common
one for switches; VOSS would need its own driver with a completely
different command set, not covered here.

EXOS calls its MAC table the "FDB" (forwarding database) rather than
a "MAC address table", and bundles CPU/memory/temperature into one
`show switch` command rather than separate ones. Exact output
formatting should be verified against your EXOS version.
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


class ExtremeEXOSCLISession(SSHShellSession):
    """EXOS drops into a usable prompt on connect -- no vendor-specific
    setup needed for a scripted session (paging can prompt for
    "Press <SPACE>" on long output, but the commands used here are
    all short enough not to trigger it in practice)."""


class ExtremeEXOSDriverBase(DeviceDriver):
    def __init__(self, device: Device, credential: dict, cli_session_factory=None):
        super().__init__(device, credential)
        self._cli_session_factory = cli_session_factory or (
            lambda: ExtremeEXOSCLISession(device.mgmt_ip, credential["username"], credential["password"])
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
        model_m = re.search(r"System Type:\s*(\S+)", output)
        version_m = re.search(r"ExtremeXOS\s+version\s+(\S+)", output, re.IGNORECASE)
        serial_m = re.search(r"Serial number:\s*(\S+)", output, re.IGNORECASE)

        if model_m:
            self.device.model = model_m.group(1)
        if version_m:
            self.device.os_version = version_m.group(1)
        if serial_m:
            self.device.serial_number = serial_m.group(1)
        self.device.last_seen = datetime.utcnow()
        return self.device

    def get_interfaces(self) -> list[Interface]:
        output = self._run("show ports information")
        interfaces = []
        # "Port  Display  VLAN  Name    Status  Link  Speed  Duplex"
        for line in output.splitlines():
            m = re.match(r"^(\d+)\s+.*?\s+(Enabled|Disabled)\s+(Ready|Not Present|Link Down)", line)
            if not m:
                continue
            port, admin, link = m.groups()
            interfaces.append(Interface(
                device_id=self.device.device_id, if_name=port,
                status="up" if link == "Ready" else "down",
                oper_status="up" if link == "Ready" else "down",
                admin_status="enabled" if admin == "Enabled" else "disabled",
            ))
        return interfaces

    def get_running_config(self) -> str:
        return self._run("show configuration")

    def get_logs(self, filters: dict, time_range: tuple) -> list[LogEvent]:
        """EXOS's local log buffer -- production deployments should
        also ship syslog centrally. Switches/routers don't produce
        threat/URL logs (a firewall/UTM feature); honestly returns
        nothing for those log types rather than fabricating."""
        if filters.get("log_type", "system") != "system":
            return []
        output = self._run("show log")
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
        """EXOS's real `show switch` bundles CPU, memory, and
        temperature into one command -- unlike most other vendors
        here, no need for a second call for temperature."""
        output = self._run("show switch")
        cpu_m = re.search(r"1 second average:\s*(\d+)\s*%", output)
        mem_m = re.search(r"Current Utilization:\s*(\d+)\s*%", output)
        temp_m = re.search(r"Temperature:\s*(\d+(?:\.\d+)?)\s*C", output)
        return HealthSnapshot(
            device_id=self.device.device_id, timestamp=datetime.utcnow(),
            cpu_pct=float(cpu_m.group(1)) if cpu_m else None,
            memory_pct=float(mem_m.group(1)) if mem_m else None,
            temperature_c=float(temp_m.group(1)) if temp_m else None,
        )

    def ping(self, target_ip: str, count: int = 3) -> PingResult:
        """EXOS ping output is standard Unix-style."""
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


class ExtremeEXOSRouterDriver(ExtremeEXOSDriverBase):
    def get_route(self, destination_ip: str) -> list[RouteEntry]:
        output = self._run(f"show iproute {destination_ip}")
        routes = []
        # "Destination        Gateway         Mtr  Flags        VLAN     Duration"
        # "0.0.0.0/0          203.0.113.1     1    UG           Wan      3d2h"
        m = re.search(r"^\s*[\d./]+\s+([\d.]+)\s+\d+\s+\S*\s+(\S+)", output, re.MULTILINE)
        connected_m = re.search(r"[\d./]+\s+0\.0\.0\.0\s+\d+\s+U\S*\s+(\S+)", output)
        if m:
            next_hop, vlan = m.groups()
            routes.append(RouteEntry(
                device_id=self.device.device_id, destination_subnet=destination_ip,
                next_hop=next_hop, egress_interface=vlan, protocol="static",
            ))
        elif connected_m:
            routes.append(RouteEntry(
                device_id=self.device.device_id, destination_subnet=destination_ip,
                next_hop="(directly connected)", egress_interface=connected_m.group(1), protocol="connected",
            ))
        return routes


class ExtremeEXOSSwitchDriver(ExtremeEXOSDriverBase):
    def get_arp_mac_table(self) -> list[MacArpEntry]:
        fdb_output = self._run("show fdb")
        arp_output = self._run("show iparp")

        mac_by_addr: dict[str, tuple[Optional[int], str]] = {}
        # "Mac              Vlan      Age  Flags         Port"
        # "00:11:22:33:44:55 Default   0    Dynamic       1:3"
        for line in fdb_output.splitlines():
            m = re.match(r"^\s*([0-9a-fA-F:]{17})\s+(\S+)\s+\d+\s+\S+\s+(\S+)", line)
            if m:
                mac, vlan_name, port = m.groups()
                vlan_id = int(vlan_name) if vlan_name.isdigit() else None
                mac_by_addr[mac.lower()] = (vlan_id, port)

        ip_by_mac: dict[str, str] = {}
        # "Ipaddress        MacAddress         Vlan     Age  Port"
        for line in arp_output.splitlines():
            m = re.match(r"^\s*([\d.]+)\s+([0-9a-fA-F:]{17})", line)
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
