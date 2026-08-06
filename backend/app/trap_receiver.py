"""SNMP trap receiver (SNMPv1 and SNMPv2c traps), UDP port 162.

This is InfraOS acting as an SNMP *server* for the first time --
everything else in generic_snmp.py is InfraOS as an SNMP *client*
polling devices. For this to receive anything, each device needs a
trap destination configured pointing at InfraOS's IP on port 162 --
that's a one-time device-side config change, same as NetFlow/sFlow
export in flow_collector.py; InfraOS only listens, it never pushes
that configuration to a device.

Why this is a hand-rolled BER/ASN.1 decoder instead of using
pysnmp's own trap receiver (pysnmp.entity.rfc3413.ntfrcv): that API
is built around SnmpEngine.open_dispatcher(), which internally calls
loop.run_forever() -- designed to own an event loop, not to be
embedded inside one that's already running (which is exactly
InfraOS's situation, since FastAPI/uvicorn already owns the loop).
Confirmed with a real test: calling it from inside a running loop
raises "Cannot run the event loop while another loop is running".
Rather than fight an API that isn't built for this integration
pattern, this decodes the same well-documented, fixed BER structure
directly -- validated against a REAL packet captured from the actual
`snmptrap` command (net-snmp), not a synthetic guess (see the test
file for the exact captured hex).

Scope: SNMPv1 traps (RFC 1157, PDU tag 0xA4) and SNMPv2c traps
(RFC 3416, PDU tag 0xA7) -- the two both InfraOS's own SNMP client
and virtually all real network gear still use for trap notifications.
SNMPv3 traps (authenticated/encrypted) are NOT handled -- they need a
full USM security-model implementation, a materially bigger scope
than decoding a fixed cleartext structure.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Optional

from app.models import Alarm, AlarmSeverity

logger = logging.getLogger("infraos.trap_receiver")

SNMP_TRAP_PORT = 162

_TAG_INTEGER = 0x02
_TAG_OCTET_STRING = 0x04
_TAG_NULL = 0x05
_TAG_OID = 0x06
_TAG_SEQUENCE = 0x30
_TAG_IP_ADDRESS = 0x40       # application class
_TAG_TIME_TICKS = 0x43       # application class
_TAG_V1_TRAP_PDU = 0xA4      # context class, constructed
_TAG_V2_TRAP_PDU = 0xA7      # context class, constructed

_GENERIC_TRAP_NAMES = {
    0: "coldStart", 1: "warmStart", 2: "linkDown", 3: "linkUp",
    4: "authenticationFailure", 5: "egpNeighborLoss", 6: "enterpriseSpecific",
}


class TrapParseError(Exception):
    pass


def _read_length(data: bytes, pos: int) -> tuple[int, int]:
    """BER length octets -- short form (<128, one byte) or long form
    (high bit set, low 7 bits = number of following length bytes)."""
    first = data[pos]
    if first < 0x80:
        return first, pos + 1
    num_bytes = first & 0x7F
    if num_bytes == 0:
        raise TrapParseError("indefinite-length BER not supported")
    length = int.from_bytes(data[pos + 1:pos + 1 + num_bytes], "big")
    return length, pos + 1 + num_bytes


def _read_tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """Returns (tag, value_bytes, offset_after_this_tlv)."""
    if pos >= len(data):
        raise TrapParseError("unexpected end of data")
    tag = data[pos]
    length, value_start = _read_length(data, pos + 1)
    value_end = value_start + length
    if value_end > len(data):
        raise TrapParseError("declared length exceeds available data")
    return tag, data[value_start:value_end], value_end


def _decode_integer(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True) if value else 0


def _decode_oid(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    arcs = [first // 40, first % 40]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            arcs.append(current)
            current = 0
    return ".".join(str(a) for a in arcs)


def _decode_value(tag: int, value: bytes):
    if tag == _TAG_INTEGER:
        return _decode_integer(value)
    if tag == _TAG_OCTET_STRING:
        try:
            return value.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return value.hex()
    if tag == _TAG_OID:
        return _decode_oid(value)
    if tag == _TAG_NULL:
        return None
    if tag == _TAG_IP_ADDRESS and len(value) == 4:
        return ".".join(str(b) for b in value)
    if tag == _TAG_TIME_TICKS:
        return _decode_integer(value)
    return value.hex()  # unrecognized type -- surface raw hex rather than silently dropping it


def _parse_varbinds(data: bytes) -> list[tuple[str, object]]:
    tag, seq_value, _ = _read_tlv(data, 0)
    if tag != _TAG_SEQUENCE:
        raise TrapParseError("expected varbind-list SEQUENCE")
    varbinds = []
    pos = 0
    while pos < len(seq_value):
        pair_tag, pair_value, pos = _read_tlv(seq_value, pos)
        if pair_tag != _TAG_SEQUENCE:
            raise TrapParseError("expected varbind SEQUENCE")
        oid_tag, oid_bytes, inner_pos = _read_tlv(pair_value, 0)
        if oid_tag != _TAG_OID:
            raise TrapParseError("expected OID in varbind")
        val_tag, val_bytes, _ = _read_tlv(pair_value, inner_pos)
        varbinds.append((_decode_oid(oid_bytes), _decode_value(val_tag, val_bytes)))
    return varbinds


def parse_snmp_trap(data: bytes, source_ip: str) -> Optional[Alarm]:
    """Top-level entry point. Returns None for anything not a
    recognized v1/v2c trap (malformed packets, v3 traps, non-trap PDU
    types on the trap port) -- never raises out to the caller."""
    try:
        return _parse_snmp_trap_inner(data, source_ip)
    except (TrapParseError, IndexError, ValueError) as exc:
        logger.warning("SNMP trap parse error from %s: %s", source_ip, exc)
        return None


def _parse_snmp_trap_inner(data: bytes, source_ip: str) -> Optional[Alarm]:
    outer_tag, outer_value, _ = _read_tlv(data, 0)
    if outer_tag != _TAG_SEQUENCE:
        return None

    version_tag, version_bytes, pos = _read_tlv(outer_value, 0)
    version = _decode_integer(version_bytes)
    community_tag, _community_bytes, pos = _read_tlv(outer_value, pos)
    pdu_tag, pdu_value, _ = _read_tlv(outer_value, pos)

    if pdu_tag == _TAG_V2_TRAP_PDU and version == 1:
        return _handle_v2_trap(pdu_value, source_ip)
    if pdu_tag == _TAG_V1_TRAP_PDU and version == 0:
        return _handle_v1_trap(pdu_value, source_ip)
    return None  # not a v1/v2c trap PDU -- e.g. a v3 message, or a different PDU type entirely


def _handle_v2_trap(pdu_value: bytes, source_ip: str) -> Alarm:
    pos = 0
    _tag, _req_id, pos = _read_tlv(pdu_value, pos)
    _tag, _err_status, pos = _read_tlv(pdu_value, pos)
    _tag, _err_index, pos = _read_tlv(pdu_value, pos)
    varbinds = _parse_varbinds(pdu_value[pos:])

    trap_oid = next((v for oid, v in varbinds if oid == "1.3.6.1.6.3.1.1.4.1.0"), None)
    extra_varbinds = [(oid, v) for oid, v in varbinds if oid not in ("1.3.6.1.2.1.1.3.0", "1.3.6.1.6.3.1.1.4.1.0")]
    description = f"SNMP trap {trap_oid}" if trap_oid else "SNMP trap (v2c)"
    if extra_varbinds:
        description += ": " + ", ".join(f"{oid}={v}" for oid, v in extra_varbinds[:5])

    return Alarm(
        device_id="", severity=_infer_severity(trap_oid),
        metric="snmp_trap", description=description, triggered_at=datetime.utcnow(),
        detail={"trap_oid": trap_oid, "source_ip": source_ip, "version": "v2c",
                "varbinds": [{"oid": oid, "value": _jsonable(v)} for oid, v in varbinds]},
    )


def _handle_v1_trap(pdu_value: bytes, source_ip: str) -> Alarm:
    pos = 0
    _tag, enterprise_bytes, pos = _read_tlv(pdu_value, pos)
    enterprise = _decode_oid(enterprise_bytes)
    _tag, agent_addr_bytes, pos = _read_tlv(pdu_value, pos)
    agent_addr = _decode_value(_TAG_IP_ADDRESS, agent_addr_bytes) if len(agent_addr_bytes) == 4 else source_ip
    _tag, generic_bytes, pos = _read_tlv(pdu_value, pos)
    generic_trap = _decode_integer(generic_bytes)
    _tag, specific_bytes, pos = _read_tlv(pdu_value, pos)
    specific_trap = _decode_integer(specific_bytes)
    _tag, _timestamp_bytes, pos = _read_tlv(pdu_value, pos)
    varbinds = _parse_varbinds(pdu_value[pos:])

    trap_name = _GENERIC_TRAP_NAMES.get(generic_trap, f"enterprise-specific({specific_trap})")
    description = f"SNMP trap {trap_name} from {agent_addr} (enterprise {enterprise})"
    severity = AlarmSeverity.CRITICAL if generic_trap in (2, 4) else AlarmSeverity.MEDIUM  # linkDown, authFailure

    return Alarm(
        device_id="", severity=severity,
        metric="snmp_trap", description=description, triggered_at=datetime.utcnow(),
        detail={"trap_name": trap_name, "enterprise": enterprise, "agent_addr": agent_addr,
                "source_ip": source_ip, "version": "v1",
                "varbinds": [{"oid": oid, "value": _jsonable(v)} for oid, v in varbinds]},
    )


def _infer_severity(trap_oid: Optional[str]) -> AlarmSeverity:
    # The two truly standard SNMPv2 traps worth a hard severity call
    # without MIB translation -- linkDown and authenticationFailure.
    # Everything else (including enterprise-specific traps, which need
    # a vendor MIB to interpret meaningfully) gets a neutral default
    # rather than a guessed severity.
    if trap_oid in ("1.3.6.1.6.3.1.1.5.3", "1.3.6.1.6.3.1.1.5.5"):  # linkDown, authenticationFailure
        return AlarmSeverity.CRITICAL
    return AlarmSeverity.MEDIUM


def _jsonable(value):
    if isinstance(value, (str, int, float, type(None))):
        return value
    return str(value)


class _TrapUDPProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr) -> None:
        from app.store import store
        source_ip = addr[0]
        alarm = parse_snmp_trap(data, source_ip)
        if alarm is None:
            return
        device = store.get_device_by_mgmt_ip(source_ip)
        if device:
            alarm.device_id = device.device_id
        else:
            alarm.detail["unmatched_source_ip"] = source_ip
        store.create_alarm(alarm)
        logger.info("SNMP trap received from %s: %s", source_ip, alarm.description)

    def error_received(self, exc) -> None:
        logger.warning("trap receiver UDP error: %s", exc)


async def start_trap_receiver():
    loop = asyncio.get_event_loop()
    transport, _ = await loop.create_datagram_endpoint(
        _TrapUDPProtocol, local_addr=("0.0.0.0", SNMP_TRAP_PORT),
    )
    logger.info("SNMP trap receiver listening on UDP :%d", SNMP_TRAP_PORT)
    return transport
