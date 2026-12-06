"""Regression for generated Windows TUN DNS configs, not a packet/no-leak test.

The real supervisor and managed profile read temporary, synthetic files. No
Windows credentials, live configuration, network sockets or service are used.
"""
import ctypes
import importlib.util
import json
from pathlib import Path
import subprocess  # Load native bindings before stubbing msvcrt on Unix.
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
UPLINK = {"name": "fixture-uplink", "dns": "192.0.2.53"}
NODE = {"server": "edge.example.invalid", "port": 4443, "auth": "fixture-auth",
        "sni": "edge.example.invalid", "transportPassword": "fixture-transport"}
BRIDGE_KEY = "unused-fixture-key"
BOOT, VIA = "bootstrap", "via-node"


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def base_config():
    # Representative legacy inputs. dns.final is ALREADY protected; checking
    # only it would miss both the explicit direct and inherited lookup paths.
    return {
        "log": {},
        "dns": {"servers": [
            {"type": "udp", "tag": BOOT, "server": "198.51.100.53"},
            {"type": "https", "tag": VIA, "server": "203.0.113.53", "detour": "omhy",
             "tls": {"enabled": True, "server_name": "resolver.example.invalid"}},
        ], "final": VIA},
        "inbounds": [{"type": "mixed", "tag": "apps", "listen": "127.0.0.1", "listen_port": 17888}],
        "outbounds": [
            {"type": "socks", "tag": "omhy", "server": "127.0.0.1", "server_port": 17889},
            {"type": "direct", "tag": "direct", "domain_resolver": {
                "server": BOOT, "strategy": "prefer_ipv4", "disable_cache": True}},
            {"type": "direct", "tag": "node-physical", "domain_resolver": {
                "server": BOOT, "strategy": "ipv4_only"}},
        ],
        "route": {"rules": [], "rule_set": [], "final": "omhy",
                  "default_domain_resolver": {"server": BOOT, "strategy": "prefer_ipv4", "timeout": "2s"}},
    }


def tagged(items, name):
    # Match by role, never by list position, and reject ambiguous output.
    matches = [item for item in items if item.get("tag") == name]
    if len(matches) != 1:
        raise AssertionError(f"expected exactly one {name} role, got {len(matches)}")
    return matches[0]


def resolver_name(value):
    return value["server"] if isinstance(value, dict) else value


class TunDNSPolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        guard = SimpleNamespace(APPDATA_LOCAL=self.root, PROGRAMS=self.root,
                                INSTALLED=self.root / "installed", SHARED=self.root / "machine")
        # Real management.apply reads the temporary installed policy / saved
        # settings. Only the Windows import surface is stubbed.
        with patch.dict(sys.modules, {"msvcrt": sys.modules.get("msvcrt", SimpleNamespace())}):
            self.mg = load_module("sgfg_dns_fixture_management", "management.py")
        with patch.dict(sys.modules, {"guard_client": guard, "_winapi": SimpleNamespace(),
                                      "winreg": SimpleNamespace(), "management": self.mg}), \
                patch.object(ctypes, "WinDLL", Mock(return_value=Mock()), create=True):
            self.sg = load_module("sgfg_dns_fixture_supervisor", "sgfg.py")
        self.sg.ROOT = self.root
        self.sg.PRIVATE = self.root / "user"
        self.overlay = {"inbound": {"type": "tun", "tag": "tun-in", "address": ["198.18.0.1/30"],
                                    "auto_route": True, "strict_route": True},
                        "rules": [{"inbound": ["tun-in"], "port": 53, "action": "hijack-dns"}]}
        (self.root / "tun.json").write_text(json.dumps(self.overlay), encoding="utf-8")

    def generate(self, config, *, tun=True, node=NODE, network=UPLINK):
        (self.root / "sing-box.json").write_text(json.dumps(config), encoding="utf-8")
        with patch.dict(sys.modules, {self.sg.__name__: self.sg}):
            routing, transport = self.sg.make_configs(node, dict(network), tun, BRIDGE_KEY)
        return json.loads(routing), json.loads(transport)

    def assert_roles(self, config):
        self.assertEqual(config["dns"]["final"], VIA)
        self.assertEqual(resolver_name(config["route"]["default_domain_resolver"]), VIA)
        direct = tagged(config["outbounds"], "direct")
        node = tagged(config["outbounds"], "node-physical")
        self.assertEqual(resolver_name(direct.get("domain_resolver") or config["route"]["default_domain_resolver"]), VIA)
        self.assertEqual(resolver_name(node["domain_resolver"]), BOOT)
        bootstrap = tagged(config["dns"]["servers"], BOOT)
        self.assertEqual((bootstrap["type"], bootstrap["server"], bootstrap["bind_interface"]),
                         ("udp", UPLINK["dns"], UPLINK["name"]))
        via = tagged(config["dns"]["servers"], VIA)
        self.assertEqual((via["type"], via["detour"]), ("https", "omhy"))

    def test_legacy_explicit_and_default_are_both_migrated_without_losing_options(self):
        source = base_config()
        result, _ = self.generate(source)
        self.assert_roles(result)
        for before, after in (
            (source["route"]["default_domain_resolver"], result["route"]["default_domain_resolver"]),
            (tagged(source["outbounds"], "direct")["domain_resolver"],
             tagged(result["outbounds"], "direct")["domain_resolver"]),
        ):
            for key, value in before.items():
                if key != "server":
                    self.assertEqual(after[key], value)
        self.assertEqual(tagged(result["outbounds"], "node-physical")["domain_resolver"],
                         tagged(source["outbounds"], "node-physical")["domain_resolver"])

    def test_tag_order_does_not_select_first_server_or_outbound(self):
        for reverse_dns, reverse_out in ((True, False), (False, True), (True, True)):
            with self.subTest(reverse_dns=reverse_dns, reverse_out=reverse_out):
                cfg = base_config()
                if reverse_dns:
                    cfg["dns"]["servers"].reverse()
                if reverse_out:
                    cfg["outbounds"].reverse()
                self.assert_roles(self.generate(cfg)[0])

    def test_string_and_missing_resolver_options_have_safe_defaults(self):
        for old in (BOOT, None):
            with self.subTest(old=old):
                cfg = base_config()
                for owner, key in ((cfg["route"], "default_domain_resolver"),
                                   (tagged(cfg["outbounds"], "direct"), "domain_resolver"),
                                   (tagged(cfg["outbounds"], "node-physical"), "domain_resolver")):
                    if old is None:
                        del owner[key]
                    else:
                        owner[key] = old
                self.assert_roles(self.generate(cfg)[0])

    def test_node_wire_and_managed_policy_are_not_rerouted(self):
        # The explicit direct action must still route DATA direct; it is the
        # name lookup of that direct request, not the data route, we protect.
        policy = {"rules": [
            {"domain": ["blocked.example.invalid"], "action": "reject"},
            {"domain": ["direct.example.invalid"], "outbound": "direct", "action": "route"},
            {"domain_regex": [".+"], "server": VIA, "action": "resolve"},
            {"domain_suffix": [".example.invalid"], "outbound": "omhy", "action": "route"},
        ], "final": "direct"}
        manager = self.sg.guard.SHARED / "manager"
        manager.mkdir(parents=True)
        (manager / "policy.json").write_text(json.dumps({"current": policy}), encoding="utf-8")
        for host in (NODE["server"], "192.0.2.10", "2001:db8::10"):
            with self.subTest(host=host):
                result, transport = self.generate(base_config(), node={**NODE, "server": host})
                self.assert_roles(result)
                route = result["route"]
                self.assertEqual(route["final"], policy["final"])
                self.assertEqual(route["rules"][1:], self.overlay["rules"] + policy["rules"])
                wire, = [r for r in route["rules"] if r.get("outbound") == "node-physical"]
                self.assertEqual(wire, {"inbound": ["node-wire"], "action": "route", "outbound": "node-physical",
                                        "override_address": host, "override_port": NODE["port"], "udp_connect": True})
                listener = tagged(result["inbounds"], "node-wire")
                self.assertEqual((listener["network"], listener["listen"]), ("udp", "127.0.0.1"))
                self.assertEqual(transport["server"], f"127.0.0.1:{listener['listen_port']}")

    def test_tun_build_does_not_mutate_source_or_local_proxy_policy(self):
        cfg = base_config()
        self.generate(cfg)
        self.assertEqual(json.loads((self.root / "sing-box.json").read_bytes()), cfg)
        result, _ = self.generate(cfg, tun=False)
        self.assertEqual(result["route"]["default_domain_resolver"], cfg["route"]["default_domain_resolver"])
        for role in ("direct", "node-physical"):
            self.assertEqual(tagged(result["outbounds"], role)["domain_resolver"],
                             tagged(cfg["outbounds"], role)["domain_resolver"])
        self.assertEqual([r["tag"] for r in result["inbounds"]], ["apps", "node-wire"])
        self.assertNotIn(self.overlay["rules"][0], result["route"]["rules"])

    def test_local_profile_is_not_rejected_by_protected_mode_only_checks(self):
        cfg = base_config()
        tagged(cfg["dns"]["servers"], VIA)["detour"] = "direct"
        result, _ = self.generate(cfg, tun=False)
        self.assertEqual(tagged(result["dns"]["servers"], VIA)["detour"], "direct")

    def test_unprotected_or_recursive_doh_is_rejected_without_fallback(self):
        for label, change in (
            ("unencrypted", {"type": "udp"}), ("physical detour", {"detour": "direct"}),
            ("absent detour", {"detour": None}),
            ("explicit self", {"server": "resolver.example.invalid", "domain_resolver": VIA}),
            ("explicit bootstrap", {"server": "resolver.example.invalid", "domain_resolver": {"server": BOOT}}),
            ("unverified TLS", {"tls": {"enabled": True, "insecure": True}}),
        ):
            with self.subTest(case=label):
                cfg = base_config()
                via = tagged(cfg["dns"]["servers"], VIA)
                via.update(change)
                if change.get("detour", "") is None:
                    del via["detour"]
                with self.assertRaises(ValueError):
                    self.generate(cfg)

    def test_bootstrap_requires_an_independent_resolver_and_interface(self):
        marker = "private-fixture.example.invalid"
        for label, extra, network in (
            ("bootstrap depends on the tunnel", {"domain_resolver": VIA}, UPLINK),
            ("interface absent", {}, {**UPLINK, "name": " "}),
            ("upstream is not an IP", {}, {**UPLINK, "dns": marker}),
        ):
            with self.subTest(case=label):
                cfg = base_config()
                tagged(cfg["dns"]["servers"], BOOT).update(extra)
                with self.assertRaises(ValueError) as caught:
                    self.generate(cfg, network=network)
                self.assertNotIn(marker, str(caught.exception))

    def test_hostname_doh_via_socks5_can_delegate_the_hostname_to_the_node(self):
        cfg = base_config()
        via = tagged(cfg["dns"]["servers"], VIA)
        via["server"] = "resolver.example.invalid"
        result, _ = self.generate(cfg)
        self.assert_roles(result)
        via = tagged(result["dns"]["servers"], VIA)
        self.assertNotIn("domain_resolver", via)
        self.assertEqual(via["server"], "resolver.example.invalid")

    def test_no_rule_can_appoint_bootstrap_or_node_transport_as_application_fallback(self):
        for location, rule in (
            ("dns", {"domain_suffix": ["example.invalid"], "action": "route", "server": BOOT}),
            ("dns", {"domain_suffix": ["example.invalid"], "server": BOOT}),  # implicit route
            ("dns", {"domain_suffix": ["example.invalid"], "action": "evaluate", "server": BOOT, "tag": "probe"}),
            ("route", {"domain_regex": [".+"], "action": "resolve", "server": BOOT}),
            ("route", {"domain": ["direct.example.invalid"], "action": "route", "outbound": "node-physical"}),
        ):
            with self.subTest(location=location, rule=rule):
                cfg = base_config()
                cfg[location]["rules"] = [rule]
                with self.assertRaises(ValueError):
                    self.generate(cfg)

    def test_other_approved_doh_is_preserved_instead_of_forcing_one_tag(self):
        cfg = base_config()
        alternate = dict(tagged(cfg["dns"]["servers"], VIA), tag="other-protected")
        cfg["dns"]["servers"].append(alternate)
        tagged(cfg["outbounds"], "direct")["domain_resolver"]["server"] = alternate["tag"]
        cfg["outbounds"].append({"type": "direct", "tag": "another-app-direct", "domain_resolver": BOOT})
        result, _ = self.generate(cfg)
        self.assertEqual(resolver_name(tagged(result["outbounds"], "direct")["domain_resolver"]), alternate["tag"])
        self.assertEqual(resolver_name(tagged(result["outbounds"], "another-app-direct")["domain_resolver"]), VIA)
        self.assertEqual(resolver_name(result["route"]["default_domain_resolver"]), VIA)

    def test_implicit_direct_keeps_all_options_of_the_approved_route_default(self):
        cfg = base_config()
        name = "site-specific-protected"
        cfg["dns"]["servers"].append(dict(tagged(cfg["dns"]["servers"], VIA), tag=name))
        approved = {"server": name, "strategy": "ipv6_only", "disable_cache": True, "timeout": "1s"}
        cfg["route"]["default_domain_resolver"] = approved
        del tagged(cfg["outbounds"], "direct")["domain_resolver"]
        result, _ = self.generate(cfg)
        default = result["route"]["default_domain_resolver"]
        self.assertEqual(result["dns"]["final"], VIA)
        self.assertEqual(default, approved)
        # In 1.14.7, omitting domain_resolver inherits the entire route default.
        # Replacing it with only dns.final changes split DNS, family and caching.
        self.assertEqual(tagged(result["outbounds"], "direct").get("domain_resolver") or default, approved)

    def test_protected_dns_cannot_dial_an_unrelated_or_recursive_bridge(self):
        for bad in ({"version": "4"}, {"server": "192.0.2.21"}, {"server_port": self.sg.FRONT}):
            with self.subTest(change=bad):
                cfg = base_config()
                tagged(cfg["outbounds"], "omhy").update(bad)
                with self.assertRaises(ValueError):
                    self.generate(cfg)

    def test_absent_ambiguous_or_cleartext_default_is_rejected(self):
        for case in ("duplicate-tag", "absent-final", "physical-final", "missing-protected-server"):
            with self.subTest(case=case):
                cfg = base_config()
                if case == "duplicate-tag":
                    cfg["dns"]["servers"].append(dict(tagged(cfg["dns"]["servers"], BOOT), tag=VIA))
                elif case == "absent-final":
                    del cfg["dns"]["final"]
                elif case == "physical-final":
                    cfg["dns"]["final"] = BOOT
                else:
                    cfg["dns"]["servers"].remove(tagged(cfg["dns"]["servers"], VIA))
                with self.assertRaises(ValueError):
                    self.generate(cfg)

    def test_safe_dns_reject_rule_survives_preparation(self):
        cfg = base_config()
        rules = [{"domain": ["blocked.example.invalid"], "action": "reject"},
                 {"domain_suffix": ["example.invalid"], "action": "route", "server": VIA}]
        cfg["dns"]["rules"] = rules
        self.assertEqual(self.generate(cfg)[0]["dns"]["rules"], rules)


if __name__ == "__main__":
    unittest.main()
