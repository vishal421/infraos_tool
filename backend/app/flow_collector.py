"""Passive NetFlow v5 / sFlow v5 collector.

This is architecturally different from every other data source in
this codebase: devices push flow export packets *to* InfraOS over
UDP, InfraOS doesn't poll for them. That's what makes this a real fix
for the "no session data on routers without a stateful firewall"
problem -- once flow export is enabled on a device (a one-time config
change on the device itself, not something InfraOS can do remotely),
every flow that crosses it becomes visible here, regardless of vendor
or whether that vendor has a dedicated driver at all.

Two protocols, two listeners (real devices are configured to export
to one specific well-known port per protocol, so there's no need to
sniff/detect format on a shared port):

- NetFlow v5 on UDP 2055 -- fixed 24-byte header + 48-byte flow
  records, precisely documented (Cisco's NetFlow v5 export format).
  High confidence this parser is exactly right; it's tested by
  constructing real byte-for-byte packets per the spec and parsing
  them back, not just assumed correct.
- sFlow v5 on UDP 6343 -- genuinely more complex (nested sample
  types). This implementation deliberately covers ONLY the common
  case that matters for flow/session visibility: "Raw Packet Header"
  flow samples (sample type 1, flow record format 1), which contain
  an embedded Ethernet+IPv4 header that's parsed out here. Counter
  samples, expanded flow samples, and other flow record formats
  (extended switch/gateway data, IPv6) are NOT parsed -- skipped, not
  guessed at.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import struct
from datetime import datetime, timedelta
from typing import Optional

from app.models import FlowRecord

logger = logging.getLogger("infraos.flow_collector")

NETFLOW_V5_PORT = 2055
SFLOW_V5_PORT = 6343
FLOW_RETENTION_MINUTES = 60  # same window as the firewall session snapshots

_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


def _proto_name(proto_num: int) -> str:
    return _PROTO_NAMES.get(proto_num, str(proto_num))


def parse_netflow_v5(data: bytes, exporter_ip: str) -> list[FlowRecord]:
    """Cisco NetFlow v5 export format:
      header (24 bytes): version(H) count(H) sys_uptime(I) unix_secs(I)
                         unix_nsecs(I) flow_sequence(I) engine_type(B)
                         engine_id(B) sampling_interval(H)
      per-record (48 bytes): srcaddr(4s) dstaddr(4s) nexthop(4s)
                         input(H) output(H) dPkts(I) dOctets(I)
                         first(I) last(I) srcport(H) dstport(H)
                         pad1(B) tcp_flags(B) prot(B) tos(B)
                         src_as(H) dst_as(H) src_mask(B) dst_mask(B) pad2(H)
    """
    if len(data) < 24:
        return []
    version, count, _sys_uptime, unix_secs, _unix_nsecs, _seq, _etype, _eid, _sampling = struct.unpack(
        "!HHIIIIBBH", data[:24]
    )
    if version != 5:
        return []

    records = []
    offset = 24
    for _ in range(count):
        if offset + 48 > len(data):
            break
        (src_raw, dst_raw, _nexthop_raw, _input_if, _output_if, dpkts, doctets,
         _first, _last, srcport, dstport, _pad1, _tcp_flags, prot, _tos,
         _src_as, _dst_as, _src_mask, _dst_mask, _pad2) = struct.unpack("!4s4s4sHHIIIIHHBBBBHHBBH", data[offset:offset + 48])
        records.append(FlowRecord(
            exporter_ip=exporter_ip, timestamp=datetime.utcfromtimestamp(unix_secs),
            src_ip=socket.inet_ntoa(src_raw), dst_ip=socket.inet_ntoa(dst_raw),
            src_port=srcport, dst_port=dstport, protocol=_proto_name(prot),
            bytes_count=doctets, packets_count=dpkts,
        ))
        offset += 48
    return records


def parse_sflow_v5(data: bytes, exporter_ip: str) -> list[FlowRecord]:
    """sFlow v5 -- deliberately scoped to Raw Packet Header flow
    samples only (the common case for basic src/dst/port visibility).
    See module docstring for exactly what's NOT covered."""
    try:
        return _parse_sflow_v5_inner(data, exporter_ip)
    except (struct.error, IndexError) as exc:
        logger.warning("sFlow parse error from %s: %s (malformed or unsupported sample type)", exporter_ip, exc)
        return []


def _parse_sflow_v5_inner(data: bytes, exporter_ip: str) -> list[FlowRecord]:
    offset = 0
    version, = struct.unpack("!I", data[offset:offset + 4]); offset += 4
    if version != 5:
        return []
    addr_type, = struct.unpack("!I", data[offset:offset + 4]); offset += 4
    offset += 4 if addr_type == 1 else 16  # agent address: 4 bytes IPv4 or 16 bytes IPv6
    offset += 4  # sub-agent id
    offset += 4  # sequence number
    offset += 4  # uptime
    num_samples, = struct.unpack("!I", data[offset:offset + 4]); offset += 4

    records: list[FlowRecord] = []
    now = datetime.utcnow()
    for _ in range(num_samples):
        if offset + 8 > len(data):
            break
        sample_type, sample_length = struct.unpack("!II", data[offset:offset + 8])
        sample_start = offset + 8
        sample_end = sample_start + sample_length
        if sample_type == 1:  # Flow Sample
            records.extend(_parse_sflow_flow_sample(data, sample_start, sample_end, exporter_ip, now))
        # sample_type 2 (counters), 3 (expanded flow), 4 (expanded counters)
        # are intentionally not parsed -- not needed for flow visibility,
        # and expanded formats have a different field layout this
        # function doesn't attempt.
        offset = sample_end
    return records


def _parse_sflow_flow_sample(data: bytes, start: int, end: int, exporter_ip: str, timestamp: datetime) -> list[FlowRecord]:
    pos = start
    pos += 4   # sequence number
    pos += 4   # source ID
    pos += 4   # sampling rate
    pos += 4   # sample pool
    pos += 4   # drops
    pos += 4   # input interface
    pos += 4   # output interface
    num_records, = struct.unpack("!I", data[pos:pos + 4]); pos += 4

    records = []
    for _ in range(num_records):
        if pos + 8 > end:
            break
        flow_format, flow_length = struct.unpack("!II", data[pos:pos + 8])
        flow_start = pos + 8
        if flow_format == 1:  # Raw Packet Header
            record = _parse_raw_packet_header(data, flow_start, flow_length, exporter_ip, timestamp)
            if record:
                records.append(record)
        pos = flow_start + flow_length
    return records


def _parse_raw_packet_header(data: bytes, start: int, length: int, exporter_ip: str, timestamp: datetime) -> Optional[FlowRecord]:
    # Raw Packet Header record: header_protocol(I) frame_length(I)
    # stripped(I) header_length(I) then the actual captured header
    # bytes (Ethernet + IP + L4), padded to a 4-byte boundary.
    header_protocol, frame_length, _stripped, header_length = struct.unpack("!IIII", data[start:start + 16])
    if header_protocol != 1:  # 1 = Ethernet -- other L2 media types not handled
        return None
    packet = data[start + 16:start + 16 + header_length]
    if len(packet) < 14 + 20:  # Ethernet header + minimum IPv4 header
        return None
    ethertype = struct.unpack("!H", packet[12:14])[0]
    if ethertype != 0x0800:  # IPv4 only -- no VLAN-tagged (0x8100) or IPv6 (0x86DD) handling
        return None
    ip_header = packet[14:34]
    ihl = (ip_header[0] & 0x0F) * 4
    proto_num = ip_header[9]
    src_ip = socket.inet_ntoa(ip_header[12:16])
    dst_ip = socket.inet_ntoa(ip_header[16:20])
    src_port = dst_port = None
    if proto_num in (6, 17) and len(packet) >= 14 + ihl + 4:  # TCP/UDP -- ports are the first 4 bytes of L4
        l4_start = 14 + ihl
        src_port, dst_port = struct.unpack("!HH", packet[l4_start:l4_start + 4])
    return FlowRecord(
        exporter_ip=exporter_ip, timestamp=timestamp,
        src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
        protocol=_proto_name(proto_num), bytes_count=frame_length, packets_count=1,
    )


class _FlowUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, parser):
        self._parser = parser

    def datagram_received(self, data: bytes, addr) -> None:
        from app.store import store
        exporter_ip = addr[0]
        try:
            records = self._parser(data, exporter_ip)
        except Exception as exc:  # noqa: BLE001 -- one malformed packet must never take the listener down
            logger.warning("flow parse error from %s: %s", exporter_ip, exc)
            return
        if records:
            store.add_flow_records(records)

    def error_received(self, exc) -> None:
        logger.warning("flow collector UDP error: %s", exc)


async def start_flow_collectors() -> tuple:
    """Starts both UDP listeners on the running event loop. Returns
    the transports so callers can close them on shutdown."""
    loop = asyncio.get_event_loop()
    netflow_transport, _ = await loop.create_datagram_endpoint(
        lambda: _FlowUDPProtocol(parse_netflow_v5), local_addr=("0.0.0.0", NETFLOW_V5_PORT),
    )
    sflow_transport, _ = await loop.create_datagram_endpoint(
        lambda: _FlowUDPProtocol(parse_sflow_v5), local_addr=("0.0.0.0", SFLOW_V5_PORT),
    )
    logger.info("flow collectors listening: NetFlow v5 on :%d, sFlow v5 on :%d", NETFLOW_V5_PORT, SFLOW_V5_PORT)
    return netflow_transport, sflow_transport


def cleanup_old_flow_records() -> None:
    from app.store import store
    store.cleanup_old_flow_records(datetime.utcnow() - timedelta(minutes=FLOW_RETENTION_MINUTES))
