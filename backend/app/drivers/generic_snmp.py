"""Generic SNMP driver.

Unlike every other driver in this codebase, this one isn't tied to a
vendor -- it works against any device that speaks SNMP, using
standard, vendor-neutral MIBs:

- IF-MIB (interfaces)      -- genuinely universal, every SNMP device has it
- IP-MIB (ARP + routing)   -- also standard, present on essentially
                               every device with an IP stack
- sysDescr/sysName/sysUpTime (the base MIB-II .1.3.6.1.2.1.1 tree) --
  universal

CPU/memory/temperature have no single cross-vendor OID -- HOST-
RESOURCES-MIB (hrProcessorLoad) is common but far from universal on
network gear (as opposed to servers), and there's no standard MIB for
temperature at all. Rather than stop there, health_check() tries
HOST-RESOURCES-MIB first, and if that's absent, detects the vendor
from sysObjectID's enterprise-number prefix (a stable, IANA-assigned
identifier) and falls back to that vendor's own well-documented
enterprise MIB:

- Cisco (9): CISCO-PROCESS-MIB, CISCO-MEMORY-POOL-MIB, CISCO-ENVMON-MIB
- Juniper (2636): JUNIPER-MIB (jnxOperatingCPU/Buffer/Temp)
- Fortinet (12356): FORTINET-FORTIGATE-MIB (fgSysCpuUsage/MemUsage) --
  no temperature OID included; FortiGate's hardware sensor MIB varies
  enough by model that guessing one fixed OID risked being wrong

Palo Alto and Arista are deliberately NOT included in this fallback --
I don't have confident, verified enterprise OIDs for them, and a
wrong OID returning a plausible-looking number is worse than no
number at all. Both already have full CLI-based drivers with real
temperature/CPU/memory support anyway (see paloalto.py, arista_eos.py)
-- this generic path is for devices with no dedicated driver, not a
replacement for a vendor driver that already does better.

Running config, CLI access, live ping are all raised as
DriverNotSupported -- SNMP is a polling protocol, not an interactive
or configuration-retrieval one.

Bridges pysnmp's async API into this codebase's synchronous driver
interface via asyncio.run() in each method -- safe here because every
caller of a driver method already does so either from an APScheduler
worker thread or from a sync FastAPI route (which FastAPI itself runs
in a thread pool), never directly on the main event loop. Each call
creates its own short-lived SnmpEngine rather than reusing one across
calls -- reusing an engine across separate asyncio.run() invocations
(each with its own event loop) left the engine's transport bound to a
dead loop and hung indefinitely; this was caught by a real end-to-end
test against a live local snmpd agent, not assumed.
"""
from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Optional

from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine, CommunityData, UdpTransportTarget, ContextData,
    ObjectType, ObjectIdentity, get_cmd, next_cmd,
)

from app.models import Device, Interface, RouteEntry, MacArpEntry, HealthSnapshot
from app.drivers.base import DeviceDriver, DriverNotSupported

# MIB-II / IF-MIB / IP-MIB OIDs -- standard, RFC-defined, not vendor-specific.
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_HR_PROCESSOR_LOAD = "1.3.6.1.2.1.25.3.3.1.2"  # HOST-RESOURCES-MIB -- common but not universal

# Enterprise-specific MIBs, tried as a fallback chain when
# HOST-RESOURCES-MIB isn't implemented (true for most pure network
# gear -- HOST-RESOURCES-MIB is really a server/host thing). Vendor is
# detected from sysObjectID's enterprise-number prefix (IANA-assigned,
# public, stable identifiers -- 9=Cisco, 2636=Juniper, 12356=Fortinet).
# Only vendors where these exact OIDs are well-documented, widely
# referenced values are included here -- Palo Alto and Arista are
# deliberately left out rather than guess at enterprise OIDs I'm not
# confident are exactly right; get a wrong OID confidently is worse
# than honestly returning None.
_ENTERPRISE_HEALTH_OIDS = {
    "1.3.6.1.4.1.9": {  # Cisco
        "cpu": "1.3.6.1.4.1.9.9.109.1.1.1.1.7",       # CISCO-PROCESS-MIB cpmCPUTotal5minRev (%), table
        "mem_used": "1.3.6.1.4.1.9.9.48.1.1.1.5",      # CISCO-MEMORY-POOL-MIB ciscoMemoryPoolUsed, table
        "mem_free": "1.3.6.1.4.1.9.9.48.1.1.1.6",      # ciscoMemoryPoolFree, table
        "temp": "1.3.6.1.4.1.9.9.13.1.3.1.3",          # CISCO-ENVMON-MIB ciscoEnvMonTemperatureStatusValue (Celsius), table
    },
    "1.3.6.1.4.1.2636": {  # Juniper
        "cpu": "1.3.6.1.4.1.2636.3.1.13.1.8",          # JUNIPER-MIB jnxOperatingCPU (%), table
        "mem_pct": "1.3.6.1.4.1.2636.3.1.13.1.11",     # jnxOperatingBuffer (%), table
        "temp": "1.3.6.1.4.1.2636.3.1.13.1.7",         # jnxOperatingTemp (Celsius), table
    },
    "1.3.6.1.4.1.12356": {  # Fortinet
        "cpu": "1.3.6.1.4.1.12356.101.4.1.3.0",        # FORTINET-FORTIGATE-MIB fgSysCpuUsage (%), scalar
        "mem_pct": "1.3.6.1.4.1.12356.101.4.1.4.0",    # fgSysMemUsage (%), scalar
        # No temperature OID included -- FortiGate's hardware sensor
        # MIB varies enough by model that I'm not confident in one
        # fixed OID being right across the product line.
    },
}
OID_IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
OID_IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
OID_IP_NET_TO_MEDIA_MAC = "1.3.6.1.2.1.4.22.1.2"   # ARP table: MAC by (ifIndex, ip)
OID_IP_ROUTE_DEST = "1.3.6.1.2.1.4.21.1.1"
OID_IP_ROUTE_NEXTHOP = "1.3.6.1.2.1.4.21.1.7"
OID_IP_ROUTE_MASK = "1.3.6.1.2.1.4.21.1.11"

_STATUS_MAP = {1: "up", 2: "down", 3: "testing"}
_ADMIN_MAP = {1: "enabled", 2: "disabled", 3: "testing"}


def _is_number(value) -> bool:
    try:
        float(str(value))
        return True
    except (ValueError, TypeError):
        return False


class SNMPDriver(DeviceDriver):
    def __init__(self, device: Device, credential: dict):
        super().__init__(device, credential)
        self._community = credential.get("community", "public")

    def connect(self) -> None:
        pass  # nothing to pre-establish -- SNMP is connectionless; each call creates its own short-lived engine (see module note on asyncio.run)

    async def _get(self, oid: str):
        engine = SnmpEngine()
        transport = await UdpTransportTarget.create((self.device.mgmt_ip, self.device.snmp_port), timeout=5, retries=1)
        error_indication, error_status, _, var_binds = await get_cmd(
            engine, CommunityData(self._community), transport, ContextData(),
            ObjectType(ObjectIdentity(oid)),
        )
        if error_indication or error_status:
            return None
        for _, value in var_binds:
            return value
        return None

    async def _walk(self, base_oid: str) -> list[tuple[str, object]]:
        engine = SnmpEngine()
        transport = await UdpTransportTarget.create((self.device.mgmt_ip, self.device.snmp_port), timeout=5, retries=1)
        results = []
        current = base_oid
        for _ in range(2000):  # hard cap so a misbehaving agent can't loop forever
            error_indication, error_status, _, var_binds = await next_cmd(
                engine, CommunityData(self._community), transport, ContextData(),
                ObjectType(ObjectIdentity(current)),
            )
            if error_indication or error_status or not var_binds:
                break
            name, value = var_binds[0]
            oid_str = str(name)
            if not oid_str.startswith(base_oid + ".") and oid_str != base_oid:
                break
            results.append((oid_str, value))
            current = oid_str
        return results

    def _sync_get(self, oid: str):
        return asyncio.run(self._get(oid))

    def _sync_walk(self, base_oid: str) -> list[tuple[str, object]]:
        return asyncio.run(self._walk(base_oid))

    def _detect_enterprise(self, sys_object_id: str) -> Optional[dict]:
        for prefix, oids in _ENTERPRISE_HEALTH_OIDS.items():
            if sys_object_id.startswith(prefix + "."):
                return oids
        return None

    def get_facts(self) -> Device:
        sys_descr = self._sync_get(OID_SYS_DESCR)
        sys_name = self._sync_get(OID_SYS_NAME)
        sys_object_id = self._sync_get(OID_SYS_OBJECT_ID)
        if sys_descr:
            self.device.os_version = str(sys_descr)[:120]
        if sys_name:
            self.device.hostname = str(sys_name)
        if sys_object_id:
            self.device.model = str(sys_object_id)  # enterprise OID, not a friendly model name -- SNMP has no universal "model" string
        self.device.last_seen = datetime.utcnow()
        return self.device

    def _avg_walk(self, oid: str) -> Optional[float]:
        readings = self._sync_walk(oid)
        values = [float(v) for _, v in readings if _is_number(v)]
        return round(sum(values) / len(values), 1) if values else None

    def health_check(self) -> HealthSnapshot:
        uptime_ticks = self._sync_get(OID_SYS_UPTIME)
        sys_object_id = self._sync_get(OID_SYS_OBJECT_ID)

        cpu_pct = self._avg_walk(OID_HR_PROCESSOR_LOAD)
        memory_pct = None
        temperature_c = None

        enterprise_oids = self._detect_enterprise(str(sys_object_id)) if sys_object_id else None
        if enterprise_oids:
            if cpu_pct is None and "cpu" in enterprise_oids:
                cpu_pct = self._avg_walk(enterprise_oids["cpu"]) or self._sync_get_number(enterprise_oids["cpu"])
            if "mem_pct" in enterprise_oids:
                memory_pct = self._sync_get_number(enterprise_oids["mem_pct"]) or self._avg_walk(enterprise_oids["mem_pct"])
            elif "mem_used" in enterprise_oids and "mem_free" in enterprise_oids:
                used = self._sync_walk(enterprise_oids["mem_used"])
                free = self._sync_walk(enterprise_oids["mem_free"])
                if used and free:
                    used_val = next((float(v) for _, v in used if _is_number(v)), None)
                    free_val = next((float(v) for _, v in free if _is_number(v)), None)
                    if used_val is not None and free_val is not None and (used_val + free_val) > 0:
                        memory_pct = round(100 * used_val / (used_val + free_val), 1)
            if "temp" in enterprise_oids:
                temperature_c = self._avg_walk(enterprise_oids["temp"])

        return HealthSnapshot(
            device_id=self.device.device_id, timestamp=datetime.utcnow(),
            cpu_pct=cpu_pct, memory_pct=memory_pct,
            uptime_seconds=int(uptime_ticks) // 100 if uptime_ticks is not None else None,
            temperature_c=temperature_c,
        )

    def _sync_get_number(self, oid: str) -> Optional[float]:
        value = self._sync_get(oid)
        return float(value) if value is not None and _is_number(value) else None

    def get_interfaces(self) -> list[Interface]:
        names = dict(self._sync_walk(OID_IF_DESCR))
        admin = dict(self._sync_walk(OID_IF_ADMIN_STATUS))
        oper = dict(self._sync_walk(OID_IF_OPER_STATUS))
        interfaces = []
        for oid, name in names.items():
            index = oid.rsplit(".", 1)[-1]
            admin_val = int(admin.get(f"{OID_IF_ADMIN_STATUS}.{index}", 0))
            oper_val = int(oper.get(f"{OID_IF_OPER_STATUS}.{index}", 0))
            interfaces.append(Interface(
                device_id=self.device.device_id, if_name=str(name),
                status=_STATUS_MAP.get(oper_val, "unknown"),
                oper_status=_STATUS_MAP.get(oper_val, "unknown"),
                admin_status=_ADMIN_MAP.get(admin_val, "unknown"),
            ))
        return interfaces

    def get_arp_mac_table(self) -> list[MacArpEntry]:
        """IP-MIB's ipNetToMediaPhysAddress table -- the SNMP-standard
        ARP table. OID suffix is `<ifIndex>.<ip octets>`, so the IP is
        recoverable directly from the OID itself without a second walk."""
        entries = []
        for oid, mac_bytes in self._sync_walk(OID_IP_NET_TO_MEDIA_MAC):
            suffix = oid[len(OID_IP_NET_TO_MEDIA_MAC) + 1:]
            parts = suffix.split(".")
            if len(parts) != 5:
                continue
            if_index, *ip_octets = parts
            ip_address = ".".join(ip_octets)
            mac = ":".join(f"{b:02x}" for b in bytes(mac_bytes)) if mac_bytes else None
            if not mac:
                continue
            entries.append(MacArpEntry(
                device_id=self.device.device_id, mac_address=mac,
                ip_address=ip_address, vlan_id=None,  # ipNetToMedia doesn't carry VLAN -- would need a vendor-specific Q-BRIDGE-MIB extension
                interface=if_index,
            ))
        return entries

    def get_route(self, destination_ip: str) -> list[RouteEntry]:
        """IP-MIB's ipRouteTable -- standard routing table. Walks
        every entry rather than querying the destination directly,
        since SNMP tables don't support server-side longest-prefix
        lookup; the caller (config_analysis.longest_prefix_match-style
        logic) does that client-side same as the config-file path."""
        dest_entries = dict(self._sync_walk(OID_IP_ROUTE_DEST))
        nexthop_entries = dict(self._sync_walk(OID_IP_ROUTE_NEXTHOP))
        mask_entries = dict(self._sync_walk(OID_IP_ROUTE_MASK))
        routes = []
        for oid, dest in dest_entries.items():
            suffix = oid[len(OID_IP_ROUTE_DEST) + 1:]
            next_hop = nexthop_entries.get(f"{OID_IP_ROUTE_NEXTHOP}.{suffix}")
            mask = mask_entries.get(f"{OID_IP_ROUTE_MASK}.{suffix}")
            prefix_len = sum(bin(int(o)).count("1") for o in str(mask).split(".")) if mask else 32
            routes.append(RouteEntry(
                device_id=self.device.device_id,
                destination_subnet=f"{dest}/{prefix_len}",
                next_hop=str(next_hop) if next_hop else "(none)",
                egress_interface="", protocol="unknown",  # SNMP's ipRouteType distinguishes direct/indirect, not the originating protocol
            ))
        return routes

    def get_running_config(self) -> str:
        raise DriverNotSupported("SNMP has no standard MIB for retrieving a full device configuration")

    def open_cli_session(self):
        raise DriverNotSupported("SNMP is a polling protocol, not an interactive session -- no CLI access via this driver")

    def get_logs(self, filters: dict, time_range: tuple) -> list:
        raise DriverNotSupported("SNMP polling doesn't carry log data -- SNMP traps are a different, event-driven mechanism not implemented here")
