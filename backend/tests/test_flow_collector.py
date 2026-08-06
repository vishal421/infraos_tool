import socket
import struct
from datetime import datetime

from app.flow_collector import parse_netflow_v5, parse_sflow_v5


def _build_netflow_v5_packet(flows: list[dict], unix_secs: int) -> bytes:
    header = struct.pack(
        "!HHIIIIBBH",
        5, len(flows), 12345, unix_secs, 0, 1, 0, 0, 0,
    )
    body = b""
    for f in flows:
        body += struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH",
            socket.inet_aton(f["src_ip"]), socket.inet_aton(f["dst_ip"]), socket.inet_aton("0.0.0.0"),
            1, 2, f["packets"], f["bytes"], 1000, 2000,
            f["src_port"], f["dst_port"], 0, 0, f["proto"], 0, 0, 0, 24, 24, 0,
        )
    return header + body


def test_netflow_v5_round_trip_single_flow():
    packet = _build_netflow_v5_packet(
        [{"src_ip": "10.1.1.5", "dst_ip": "157.240.1.1", "src_port": 5555, "dst_port": 443,
          "proto": 6, "packets": 12, "bytes": 4096}],
        unix_secs=1700000000,
    )
    records = parse_netflow_v5(packet, exporter_ip="10.0.0.1")
    assert len(records) == 1
    r = records[0]
    assert r.src_ip == "10.1.1.5"
    assert r.dst_ip == "157.240.1.1"
    assert r.src_port == 5555
    assert r.dst_port == 443
    assert r.protocol == "tcp"
    assert r.packets_count == 12
    assert r.bytes_count == 4096
    assert r.exporter_ip == "10.0.0.1"
    assert r.timestamp == datetime.utcfromtimestamp(1700000000)


def test_netflow_v5_round_trip_multiple_flows_in_one_packet():
    packet = _build_netflow_v5_packet(
        [
            {"src_ip": "10.1.1.5", "dst_ip": "1.1.1.1", "src_port": 1111, "dst_port": 53, "proto": 17, "packets": 1, "bytes": 64},
            {"src_ip": "10.1.1.9", "dst_ip": "8.8.8.8", "src_port": 2222, "dst_port": 443, "proto": 6, "packets": 5, "bytes": 2048},
        ],
        unix_secs=1700000100,
    )
    records = parse_netflow_v5(packet, exporter_ip="10.0.0.2")
    assert len(records) == 2
    assert records[0].protocol == "udp"
    assert records[1].protocol == "tcp"
    assert records[1].dst_ip == "8.8.8.8"


def test_netflow_v5_rejects_wrong_version():
    bad_header = struct.pack("!HHIIIIBBH", 9, 0, 0, 0, 0, 0, 0, 0, 0)
    assert parse_netflow_v5(bad_header, "10.0.0.1") == []


def test_netflow_v5_handles_truncated_packet_gracefully():
    assert parse_netflow_v5(b"\x00\x05", "10.0.0.1") == []


def _build_sflow_v5_raw_packet_header_sample(src_ip: str, dst_ip: str, src_port: int, dst_port: int, proto: int) -> bytes:
    # Build the inner captured Ethernet+IPv4+L4 header first.
    eth_header = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800)  # dst mac, src mac, ethertype=IPv4
    ip_header = bytearray(20)
    ip_header[0] = 0x45  # version=4, IHL=5 (20 bytes, no options)
    ip_header[9] = proto
    ip_header[12:16] = socket.inet_aton(src_ip)
    ip_header[16:20] = socket.inet_aton(dst_ip)
    l4 = struct.pack("!HH", src_port, dst_port) if proto in (6, 17) else b""
    captured = eth_header + bytes(ip_header) + l4
    header_length = len(captured)
    # pad captured data to 4-byte boundary
    pad = (-header_length) % 4
    captured_padded = captured + b"\x00" * pad

    flow_record_data = struct.pack("!IIII", 1, header_length + 100, 0, header_length) + captured_padded  # header_protocol=1(Ethernet), frame_length=+100 for wire overhead
    flow_record = struct.pack("!II", 1, len(flow_record_data)) + flow_record_data  # flow_format=1 (Raw Packet Header)

    flow_sample_body = (
        struct.pack("!I", 42)      # sequence number
        + struct.pack("!I", 99)    # source id
        + struct.pack("!I", 512)   # sampling rate
        + struct.pack("!I", 1000)  # sample pool
        + struct.pack("!I", 0)     # drops
        + struct.pack("!I", 3)     # input interface
        + struct.pack("!I", 4)     # output interface
        + struct.pack("!I", 1)     # num flow records
        + flow_record
    )
    sample = struct.pack("!II", 1, len(flow_sample_body)) + flow_sample_body  # sample_type=1 (Flow Sample)

    datagram_header = (
        struct.pack("!I", 5)                       # version
        + struct.pack("!I", 1)                      # address type = IPv4
        + socket.inet_aton("10.0.0.9")               # agent address
        + struct.pack("!I", 0)                       # sub-agent id
        + struct.pack("!I", 7)                       # sequence number
        + struct.pack("!I", 123456)                  # uptime
        + struct.pack("!I", 1)                       # num samples
    )
    return datagram_header + sample


def test_sflow_v5_raw_packet_header_round_trip():
    packet = _build_sflow_v5_raw_packet_header_sample("10.10.20.15", "157.240.1.1", 5555, 443, 6)
    records = parse_sflow_v5(packet, exporter_ip="10.0.0.9")
    assert len(records) == 1
    r = records[0]
    assert r.src_ip == "10.10.20.15"
    assert r.dst_ip == "157.240.1.1"
    assert r.src_port == 5555
    assert r.dst_port == 443
    assert r.protocol == "tcp"


def test_sflow_v5_udp_flow_round_trip():
    packet = _build_sflow_v5_raw_packet_header_sample("10.10.20.15", "8.8.8.8", 33445, 53, 17)
    records = parse_sflow_v5(packet, exporter_ip="10.0.0.9")
    assert len(records) == 1
    assert records[0].protocol == "udp"
    assert records[0].dst_port == 53


def test_sflow_v5_rejects_wrong_version():
    bad = struct.pack("!I", 4) + b"\x00" * 20
    assert parse_sflow_v5(bad, "10.0.0.9") == []


def test_sflow_v5_handles_malformed_packet_without_crashing():
    assert parse_sflow_v5(b"\x00\x00\x00\x05garbage", "10.0.0.9") == []
