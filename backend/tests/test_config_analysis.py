from app.config_analysis import (
    parse_static_routes, parse_nat_rules, longest_prefix_match, find_nat_match,
)
from app.models import Vendor


PALOALTO_CONFIG = """<config>
  <devices><entry name="localhost.localdomain">
    <network>
      <virtual-router><entry name="default">
        <routing-table><ip><static-route>
          <entry name="default"><destination>0.0.0.0/0</destination>
            <nexthop><ip-address>203.0.113.1</ip-address></nexthop>
            <interface>ethernet1/1</interface></entry>
          <entry name="lan"><destination>10.1.0.0/16</destination>
            <nexthop><ip-address>10.0.0.254</ip-address></nexthop>
            <interface>ethernet1/2</interface></entry>
        </static-route></ip></routing-table>
      </entry></virtual-router>
    </network>
    <vsys><entry name="vsys1">
      <rulebase><nat><rules>
        <entry name="outbound-pat">
          <source><member>10.1.0.0/16</member></source>
          <destination><member>any</member></destination>
          <source-translation><dynamic-ip-and-port>
            <interface-address><interface>ethernet1/1</interface></interface-address>
          </dynamic-ip-and-port></source-translation>
        </entry>
        <entry name="dnat-web">
          <source><member>any</member></source>
          <destination><member>203.0.113.1</member></destination>
          <destination-translation><translated-address>10.1.1.50</translated-address></destination-translation>
        </entry>
      </rules></nat></rulebase>
    </entry></vsys>
  </entry></devices>
</config>"""

CISCO_CONFIG = """
hostname edge-router-01
!
ip route 0.0.0.0 0.0.0.0 198.51.100.1
ip route 10.2.0.0 255.255.0.0 10.0.0.254 GigabitEthernet0/1
ip nat inside source static 10.1.1.50 203.0.113.50
ip nat inside source list 10 interface GigabitEthernet0/0 overload
!
"""

FORTIGATE_CONFIG = """
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 192.0.2.1
        set device "wan1"
    next
    edit 2
        set dst 10.3.0.0 255.255.0.0
        set gateway 10.0.0.254
        set device "internal"
    next
end
config firewall vip
    edit "web-vip"
        set extip 203.0.113.10
        set mappedip "10.1.1.50"
        set extintf "wan1"
    next
end
config firewall policy
    edit 1
        set name "outbound-pooled"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "corp-lan"
        set dstaddr "all"
        set action accept
        set nat enable
        set ippool enable
        set poolname "wan1-pool"
    next
    edit 2
        set name "outbound-overload"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "guest-lan"
        set dstaddr "all"
        set action accept
        set nat enable
    next
    edit 3
        set name "no-nat-policy"
        set srcintf "internal"
        set dstintf "dmz"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
    next
end
"""


def test_paloalto_static_route_parsing():
    routes = parse_static_routes(Vendor.PALOALTO, "fw-1", PALOALTO_CONFIG)
    assert len(routes) == 2
    lan_route = next(r for r in routes if r.destination_subnet == "10.1.0.0/16")
    assert lan_route.next_hop == "10.0.0.254"
    assert lan_route.egress_interface == "ethernet1/2"


def test_paloalto_nat_parsing_distinguishes_source_and_destination_nat():
    rules = parse_nat_rules(Vendor.PALOALTO, "fw-1", PALOALTO_CONFIG)
    assert len(rules) == 2
    dnat = next(r for r in rules if r.name == "dnat-web")
    assert dnat.nat_type == "destination"
    assert dnat.translated_address == "10.1.1.50"
    snat = next(r for r in rules if r.name == "outbound-pat")
    assert snat.nat_type == "source"
    assert "interface" in snat.translated_address.lower()


def test_cisco_static_route_parsing_handles_default_and_subnet():
    routes = parse_static_routes(Vendor.CISCO_IOS, "rtr-1", CISCO_CONFIG)
    assert len(routes) == 2
    default = next(r for r in routes if r.destination_subnet == "0.0.0.0/0")
    assert default.next_hop == "198.51.100.1"
    subnet_route = next(r for r in routes if r.destination_subnet == "10.2.0.0/16")
    assert subnet_route.egress_interface == "GigabitEthernet0/1"


def test_cisco_nat_parsing_static_and_overload():
    rules = parse_nat_rules(Vendor.CISCO_IOS, "rtr-1", CISCO_CONFIG)
    static_rule = next(r for r in rules if r.name == "static-inside-source")
    assert static_rule.source == "10.1.1.50"
    assert static_rule.translated_address == "203.0.113.50"
    pat_rule = next(r for r in rules if "pat-via" in r.name)
    assert "GigabitEthernet0/0" in pat_rule.translated_address


def test_fortigate_static_route_parsing():
    routes = parse_static_routes(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    assert len(routes) == 2
    internal = next(r for r in routes if r.destination_subnet == "10.3.0.0/16")
    assert internal.next_hop == "10.0.0.254"
    assert internal.egress_interface == "internal"


def test_fortigate_vip_parsed_as_destination_nat():
    rules = parse_nat_rules(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    vip = next(r for r in rules if r.name == "web-vip")
    assert vip.nat_type == "destination"
    assert vip.destination == "203.0.113.10"
    assert vip.translated_address == "10.1.1.50"


def test_fortigate_policy_nat_with_ip_pool():
    rules = parse_nat_rules(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    pooled = next(r for r in rules if "outbound-pooled" in r.name)
    assert pooled.nat_type == "source"
    assert pooled.source == "corp-lan"
    assert "wan1-pool" in pooled.translated_address


def test_fortigate_policy_nat_plain_overload_not_fabricated():
    # No IP pool configured -- FortiOS's default overload behavior
    # translates to the egress interface's own address, which isn't
    # visible in the config text itself. Must say so honestly, not
    # guess a specific IP.
    rules = parse_nat_rules(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    overload = next(r for r in rules if "outbound-overload" in r.name)
    assert overload.nat_type == "source"
    assert overload.source == "guest-lan"
    assert "overload" in overload.translated_address.lower()
    assert "wan1-pool" not in overload.translated_address


def test_fortigate_policy_without_nat_enable_produces_no_rule():
    rules = parse_nat_rules(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    assert not any("no-nat-policy" in r.name for r in rules)


def test_fortigate_find_nat_match_vip_matches_on_exact_destination():
    rules = parse_nat_rules(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    match = find_nat_match(rules, "1.2.3.4", "203.0.113.10")
    assert match is not None
    assert match.name == "web-vip"


def test_fortigate_find_nat_match_does_not_falsely_match_named_address_objects():
    # "corp-lan"/"guest-lan" are named FortiOS address objects --
    # their actual subnet definitions aren't visible in this config
    # text, so an arbitrary source IP correctly does NOT match them
    # (no false positive from treating an unresolved name as a wildcard).
    rules = parse_nat_rules(Vendor.FORTIGATE, "fw-2", FORTIGATE_CONFIG)
    match = find_nat_match(rules, "10.5.5.5", "1.1.1.1")
    assert match is None


def test_longest_prefix_match_picks_most_specific_route():
    routes = parse_static_routes(Vendor.PALOALTO, "fw-1", PALOALTO_CONFIG)
    match = longest_prefix_match(routes, "10.1.5.20")
    assert match.destination_subnet == "10.1.0.0/16"

    default_match = longest_prefix_match(routes, "8.8.8.8")
    assert default_match.destination_subnet == "0.0.0.0/0"


def test_longest_prefix_match_returns_none_for_invalid_ip():
    routes = parse_static_routes(Vendor.CISCO_IOS, "rtr-1", CISCO_CONFIG)
    assert longest_prefix_match(routes, "not-an-ip") is None


def test_find_nat_match_respects_source_and_destination():
    rules = parse_nat_rules(Vendor.PALOALTO, "fw-1", PALOALTO_CONFIG)
    match = find_nat_match(rules, "10.1.1.5", "8.8.8.8")
    assert match.name == "outbound-pat"

    dnat_match = find_nat_match(rules, "1.2.3.4", "203.0.113.1")
    assert dnat_match.name == "dnat-web"


def test_find_nat_match_returns_none_when_nothing_applies():
    rules = parse_nat_rules(Vendor.CISCO_IOS, "rtr-1", CISCO_CONFIG)
    assert find_nat_match(rules, "192.168.99.99", "1.1.1.1") is None


ARISTA_CONFIG = """
hostname arista-core-1
!
ip route 0.0.0.0/0 203.0.113.1 Ethernet1
ip route 10.2.0.0/16 10.0.0.254 Ethernet2
!
"""

JUNIPER_SET_CONFIG = """
set system host-name edge-router-1
set routing-options static route 0.0.0.0/0 next-hop 203.0.113.1
set routing-options static route 10.2.0.0/16 next-hop 10.0.0.254
"""

EXTREME_CONFIG = """
configure snmp sysName "core-switch-1"
configure iproute add 0.0.0.0/0 203.0.113.1
configure iproute add 10.2.0.0/16 10.0.0.254
"""


def test_arista_static_route_parsing():
    routes = parse_static_routes(Vendor.ARISTA_EOS, "rt-1", ARISTA_CONFIG)
    assert len(routes) == 2
    default = next(r for r in routes if r.destination_subnet == "0.0.0.0/0")
    assert default.next_hop == "203.0.113.1"
    assert default.egress_interface == "Ethernet1"


def test_juniper_static_route_parsing_flat_set_format():
    routes = parse_static_routes(Vendor.JUNIPER_JUNOS, "rt-1", JUNIPER_SET_CONFIG)
    assert len(routes) == 2
    default = next(r for r in routes if r.destination_subnet == "0.0.0.0/0")
    assert default.next_hop == "203.0.113.1"


def test_extreme_static_route_parsing():
    routes = parse_static_routes(Vendor.EXTREME_EXOS, "sw-1", EXTREME_CONFIG)
    assert len(routes) == 2
    subnet = next(r for r in routes if r.destination_subnet == "10.2.0.0/16")
    assert subnet.next_hop == "10.0.0.254"


def test_new_vendors_longest_prefix_match_works_too():
    routes = parse_static_routes(Vendor.ARISTA_EOS, "rt-1", ARISTA_CONFIG)
    match = longest_prefix_match(routes, "10.2.5.20")
    assert match.destination_subnet == "10.2.0.0/16"
