import struct

from app.models import AlarmSeverity
from app.trap_receiver import parse_snmp_trap, _decode_oid

# Captured with: snmptrap -v2c -c public 127.0.0.1:1163 '' 1.3.6.1.6.3.1.1.5.3 \
#                  1.3.6.1.2.1.2.2.1.1 i 5 1.3.6.1.2.1.2.2.1.7 i 2
# This is a REAL packet from the real net-snmp snmptrap binary, byte for byte --
# not synthesized. Hand-decoded and verified against RFC 3416 structure
# before writing the parser (see trap_receiver.py module docstring).
REAL_SNMPV2C_TRAP_HEX = (
    "306402010104067075626c6963a75702041"
    "1a4d3bf0201000201003049300e06082b06"
    "01020101030043021ae33017060a2b06010"
    "6030101040100060"
    "92b0601060301010503300e06092b060102"
    "01020201010201053"
    "00e06092b0601020102020107020102"
)


def test_decode_oid_matches_well_known_oids():
    # 2b = 0x2b = 43 = 1*40+3 -> "1.3", then 06 01 02 01 01 03 00
    assert _decode_oid(bytes.fromhex("2b06010201010300")) == "1.3.6.1.2.1.1.3.0"


def test_real_captured_snmpv2c_trap_parses_correctly():
    data = bytes.fromhex(REAL_SNMPV2C_TRAP_HEX)
    alarm = parse_snmp_trap(data, source_ip="10.0.0.5")
    assert alarm is not None
    assert alarm.metric == "snmp_trap"
    assert alarm.detail["version"] == "v2c"
    assert alarm.detail["trap_oid"] == "1.3.6.1.6.3.1.1.5.3"  # linkDown, exactly what was sent
    assert alarm.severity == AlarmSeverity.CRITICAL  # linkDown is one of the two hard-coded critical traps
    oids = {v["oid"] for v in alarm.detail["varbinds"]}
    assert "1.3.6.1.2.1.2.2.1.1" in oids
    assert "1.3.6.1.2.1.2.2.1.7" in oids
    ifindex_varbind = next(v for v in alarm.detail["varbinds"] if v["oid"] == "1.3.6.1.2.1.2.2.1.1")
    assert ifindex_varbind["value"] == 5  # the "5" passed on the snmptrap command line


def test_real_captured_trap_has_sysuptime_excluded_from_extra_varbinds_in_description():
    data = bytes.fromhex(REAL_SNMPV2C_TRAP_HEX)
    alarm = parse_snmp_trap(data, source_ip="10.0.0.5")
    # sysUpTime.0 and snmpTrapOID.0 are the two conventional leading
    # varbinds -- they shouldn't be duplicated into the human-readable
    # description text (still present in the full varbinds list, just
    # not repeated in the summary).
    assert "1.3.6.1.2.1.1.3.0" not in alarm.description


def _build_v1_trap_packet(enterprise_oid_bytes: bytes, agent_ip: bytes, generic_trap: int, specific_trap: int) -> bytes:
    def tlv(tag, value):
        length = len(value)
        if length < 128:
            return bytes([tag, length]) + value
        raise NotImplementedError("long-form length not needed for this test")

    version = tlv(0x02, b"\x00")  # v1
    community = tlv(0x04, b"public")
    timestamp = tlv(0x43, b"\x00\x00")
    varbind_list = tlv(0x30, b"")  # empty varbind list
    pdu_body = (
        tlv(0x06, enterprise_oid_bytes)
        + tlv(0x40, agent_ip)
        + tlv(0x02, bytes([generic_trap]))
        + tlv(0x02, bytes([specific_trap]))
        + timestamp
        + varbind_list
    )
    pdu = tlv(0xA4, pdu_body)
    message = version + community + pdu
    return tlv(0x30, message)


def test_v1_trap_link_down_parses_as_critical():
    # enterprise OID 1.3.6.1.4.1.9 (Cisco) encoded: 2b 06 01 04 01 09
    packet = _build_v1_trap_packet(
        enterprise_oid_bytes=bytes.fromhex("2b06010401 09".replace(" ", "")),
        agent_ip=bytes([10, 0, 0, 6]), generic_trap=2, specific_trap=0,  # 2 = linkDown
    )
    alarm = parse_snmp_trap(packet, source_ip="10.0.0.6")
    assert alarm is not None
    assert alarm.detail["version"] == "v1"
    assert alarm.detail["trap_name"] == "linkDown"
    assert alarm.detail["agent_addr"] == "10.0.0.6"
    assert alarm.severity == AlarmSeverity.CRITICAL


def test_v1_trap_cold_start_is_not_critical():
    packet = _build_v1_trap_packet(
        enterprise_oid_bytes=bytes.fromhex("2b060104010 9".replace(" ", "")),
        agent_ip=bytes([10, 0, 0, 7]), generic_trap=0, specific_trap=0,  # 0 = coldStart
    )
    alarm = parse_snmp_trap(packet, source_ip="10.0.0.7")
    assert alarm.detail["trap_name"] == "coldStart"
    assert alarm.severity == AlarmSeverity.MEDIUM


def test_malformed_packet_returns_none_not_exception():
    assert parse_snmp_trap(b"\x00\x01\x02garbage", source_ip="10.0.0.9") is None
    assert parse_snmp_trap(b"", source_ip="10.0.0.9") is None


def test_non_trap_snmp_message_returns_none():
    # A well-formed SEQUENCE but not a trap PDU (e.g. a GetResponse, tag 0xA2)
    def tlv(tag, value):
        return bytes([tag, len(value)]) + value
    version = tlv(0x02, b"\x01")
    community = tlv(0x04, b"public")
    get_response_pdu = tlv(0xA2, b"\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x00")
    message = tlv(0x30, version + community + get_response_pdu)
    assert parse_snmp_trap(message, source_ip="10.0.0.9") is None
