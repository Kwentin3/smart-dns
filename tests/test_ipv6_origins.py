"""Offline contracts for explicit IPv6 origin selection, not native reachability."""
import copy
import ipaddress
import re
import unittest

from tools.catalog import configure
from tools.render import catalog_rules, compile_config, compile_production


class IPv6OriginTests(unittest.TestCase):
    def setUp(self):
        self.names = ["accounts.google.com", "gemini.google.com", "waa-pa.clients6.google.com"]
        self.rules = {"domains": sorted([*self.names, "chatgpt.com"]), "excluded_zones": []}
        self.settings = {
            "doh_host": "dns.example.net", "relay_ipv4": "192.0.2.10", "client_ids": ["a" * 32],
            "own_zones": ["example.net"], "admin_username": "labadmin",
            "admin_password_hash": "$2b$10$kkngSiVN5gx/I5BfjB/TGOJmh1hd1rHbjZlw8R0EbBXsUnS721f56",
            "upstream_dns": ["https://dns.example.org/dns-query"], "bootstrap_dns": ["1.1.1.1"],
            "origin_dns": ["9.9.9.9"], "origin_ipv6_domains": self.names,
            "own_public_ipv6": ["2a13:8a40::1f"],
            "dot": {"server_name": "dns.example.net", "certificate_path": "/certs/fullchain.pem",
                    "private_key_path": "/certs/key.pem"},
        }

    def render(self, **changes):
        return compile_config(self.rules, dict(self.settings, **changes))

    def disabled(self):
        settings = copy.deepcopy(self.settings)
        settings.pop("origin_ipv6_domains")
        return compile_config(self.rules, settings)

    def test_empty_and_absent_feature_produce_identical_complete_artifacts(self):
        absent = self.disabled()
        self.assertEqual(absent, self.render(origin_ipv6_domains=[]))
        self.assertEqual(absent, self.render(origin_ipv6_domains=[], own_public_ipv6=[]))
        self.assertIn("  dns-accept-family ipv4\n", absent["haproxy.cfg"])
        self.assertNotIn("ipv6", absent["compose.lab.json"]["networks"])
        self.assertNotIn("origin_ipv6_domains", absent["snapshot.json"])

    def test_exact_selection_keeps_user_dns_admission_and_other_services_unchanged(self):
        before, after = self.disabled(), self.render()
        self.assertEqual(before["agh-conf/AdGuardHome.yaml"], after["agh-conf/AdGuardHome.yaml"])
        services = after["compose.lab.json"]["services"]
        self.assertEqual(before["compose.lab.json"]["services"]["relay"]["labels"], services["relay"]["labels"])
        for service in ("dns", "edge", "existing-site"):
            self.assertEqual(before["compose.lab.json"]["services"][service], services[service])
        selected = re.findall(r"^  acl ipv6_selected req\.ssl_sni,lower -m str (\S+)$", after["haproxy.cfg"], re.M)
        self.assertEqual(selected, self.names)
        self.assertNotIn("chatgpt.com", selected)

    def test_rejects_invalid_or_own_selection_without_granting_admission(self):
        for names in (None, "gemini.google.com", [None], ["gemini.google.com"] * 2,
                      list(reversed(self.names)), ["*.google.com"], [".google.com"],
                      ["Gemini.google.com"],
                      ["gemini.google.com\n  tcp-request content accept"], ["2a13:8a40::1f"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.render(origin_ipv6_domains=names)
        with self.assertRaises(ValueError):
            compile_config(self.rules, dict(self.settings, own_zones=["google.com"]))
        with self.assertRaises(ValueError):
            self.render(origin_ipv6_domains=["unused.example.net"])
        with self.assertRaises(ValueError):
            self.render(max_policy_entries=1)
        for name in ("google.com", "unknown.google.com"):
            with self.subTest(dormant=name):
                result = self.render(origin_ipv6_domains=[name])
                self.assertEqual(result["snapshot.json"]["active_ipv6_domains"], [])
                self.assertNotIn("ipv6_selected", result["haproxy.cfg"])
                self.assertEqual(self.disabled()["agh-conf/AdGuardHome.yaml"], result["agh-conf/AdGuardHome.yaml"])
                self.assertEqual(self.disabled()["compose.lab.json"]["services"]["relay"]["labels"],
                                 result["compose.lab.json"]["services"]["relay"]["labels"])

    def test_exact_names_may_be_covered_by_admitted_suffix_but_never_its_exclusions(self):
        rules = {"domains": ["chatgpt.com"], "domain_suffixes": ["google.com"], "excluded_zones": []}
        result = compile_config(rules, self.settings)
        self.assertEqual(result["snapshot.json"]["origin_ipv6_domains"], self.names)
        self.assertIn("  acl policy_allowed req.ssl_sni,lower -m end .google.com", result["haproxy.cfg"])
        result = compile_config(dict(rules, excluded_zones=["clients6.google.com"]), self.settings)
        self.assertEqual(result["snapshot.json"]["active_ipv6_domains"], self.names[:2])
        self.assertNotIn("acl ipv6_selected req.ssl_sni,lower -m str waa-pa.clients6.google.com", result["haproxy.cfg"])
        result = compile_config(dict(rules, excluded_domains={"gemini.google.com": "Excluded"}), self.settings)
        self.assertEqual(result["snapshot.json"]["active_ipv6_domains"], [self.names[0], self.names[2]])
        self.assertNotIn("acl ipv6_selected req.ssl_sni,lower -m str gemini.google.com", result["haproxy.cfg"])

    def test_ipv6_selection_cannot_enable_fixed_mode_or_omit_reflection_guard(self):
        fixed = dict(self.settings)
        fixed.pop("origin_dns")
        with self.assertRaises(ValueError):
            compile_config(self.rules, fixed, {name: "1.1.1.1" for name in self.rules["domains"]})
        for addresses in (None, [], "2a13:8a40::1f", [None], ["2a13:8a40::1f"] * 2,
                          ["::1"], ["fc00::1"], ["fe80::1"], ["ff02::1"], ["1.1.1.1"],
                          ["2001::1"], ["2001:db8::1"], ["2002:808:808::1"], ["3fff::1"],
                          ["2a13:8a40:0:0:0:0:0:1f"], ["2a13:8a40::1f\n"]):
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                self.render(own_public_ipv6=addresses)

    def test_emitted_ipv6_guards_reject_missing_private_special_and_own_before_connect(self):
        config = self.render()["haproxy.cfg"]
        found = "  tcp-request content reject if ipv6_selected !{ var(sess.ip6) -m found }"
        global_guard = "  tcp-request content reject if ipv6_selected !{ var(sess.ip6) -m ip 2000::/3 }"
        self.assertIn(found, config)
        self.assertIn(global_guard, config)
        denied = re.findall(r"^  tcp-request content reject if ipv6_selected \{ var\(sess.ip6\) -m ip (\S+) \}$", config, re.M)
        self.assertEqual(set(denied), {"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "2a13:8a40::1f"})
        allowed = ipaddress.ip_network("2000::/3")
        deny_networks = [ipaddress.ip_network(value) for value in denied]
        for value in ("::", "::1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "fc00::1", "fe80::1", "ff02::1",
                      "2001::1", "2001:2::1", "2001:20::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1", "2a13:8a40::1f"):
            address = ipaddress.ip_address(value)
            self.assertTrue(address not in allowed or any(address in network for network in deny_networks), value)
        google = ipaddress.ip_address("2a00:1450:4001:800::200e")
        self.assertTrue(google in allowed and not any(google in network for network in deny_networks))
        set_dst = config.index("  tcp-request content set-dst var(sess.ip6) if ipv6_selected")
        for rule in (found, global_guard, *(f"  tcp-request content reject if ipv6_selected {{ var(sess.ip6) -m ip {network} }}" for network in denied)):
            self.assertLess(config.index(rule), set_dst)
        self.assertLess(config.index("!policy_allowed"), config.index("do-resolve(sess.ip6"))
        self.assertLess(config.index("set-dst-port int(443) if ipv6_selected"), config.index("content accept if ipv6_selected"))
        self.assertLess(config.index("content accept if ipv6_selected"), config.index("do-resolve(sess.ip,origin_dns,ipv4)"))

    def test_generic_ipv4_path_and_dot_sections_remain_identical_and_no_fallback_is_emitted(self):
        before, after = self.disabled()["haproxy.cfg"], self.render()["haproxy.cfg"]
        start = "  tcp-request content set-var(sess.host) req.ssl_sni,lower\n"
        self.assertEqual(before[before.index(start):], after[after.index(start):])
        self.assertIn("  dns-accept-family ipv4,ipv6\n", after)
        self.assertIn("reject unless { var(sess.ip) -m ip 0.0.0.0/0 }", after)
        self.assertIn("  server checked 0.0.0.0:0", after)
        self.assertEqual(after.count("do-resolve(sess.ip6,origin_dns,ipv6)"), 1)
        self.assertNotIn("retry-on", after)
        self.assertEqual(self.disabled()["denied-v4.txt"], self.render()["denied-v4.txt"])
        self.assertEqual(set(self.render()["snapshot.json"]["relay_files_sha256"]), {"haproxy.cfg", "denied-v4.txt"})

    def test_generation_and_snapshot_bind_selection_and_reflection_addresses(self):
        before, after = self.disabled(), self.render()
        snapshot = after["snapshot.json"]
        self.assertNotEqual(before["snapshot.json"]["sha256"], snapshot["sha256"])
        self.assertEqual(snapshot["origin_ipv6_domains"], self.names)
        self.assertEqual(snapshot["active_ipv6_domains"], self.names)
        self.assertEqual(snapshot["origin_mode"], "dynamic-ipv4-selected-ipv6")
        self.assertEqual(snapshot["own_public_ipv6"], ["2a13:8a40::1f"])
        self.assertNotEqual(snapshot["sha256"], self.render(origin_ipv6_domains=["gemini.google.com"])["snapshot.json"]["sha256"])
        self.assertNotEqual(snapshot["sha256"], self.render(own_public_ipv6=["2a13:8a40::2f"])["snapshot.json"]["sha256"])
        self.assertNotEqual(before["snapshot.json"]["relay_files_sha256"], snapshot["relay_files_sha256"])

    def test_native_catalog_off_on_and_exclude_include_keep_infrastructure_and_family_bounds(self):
        catalog = {"revision": 1, "domain_policy": "exact-and-suffix", "excluded_domains": {},
                   "excluded_zones": [], "services": [
                       {"id": "google", "name": "Google", "kind": "service", "enabled": True,
                        "reason": "Approved", "domains": [], "domain_suffixes": ["google.com"]},
                       {"id": "chatgpt", "name": "ChatGPT", "enabled": True, "reason": "Approved",
                        "domains": ["chatgpt.com"]}]}

        def render(value):
            return compile_production(catalog_rules(value, {}), self.settings)

        def infrastructure(result):
            compose = copy.deepcopy(result["compose.production.json"])
            # Router labels carry the changing admitted policy, not infrastructure.
            for service in compose["services"].values():
                service.pop("labels")
            return compose

        enabled = render(catalog)
        off_catalog = configure(catalog, {}, "google", False, "Operator disabled Google")
        disabled = render(off_catalog)
        on_catalog = configure(off_catalog, {}, "google", True, "Operator reenabled Google")
        restored = render(on_catalog)
        excluded_catalog = copy.deepcopy(catalog)
        excluded_catalog["excluded_domains"]["gemini.google.com"] = "Operator excluded Gemini"
        excluded_catalog["revision"] += 1
        excluded = render(excluded_catalog)
        included_catalog = copy.deepcopy(excluded_catalog)
        del included_catalog["excluded_domains"]["gemini.google.com"]
        included_catalog["revision"] += 1
        included = render(included_catalog)
        for result in (enabled, disabled, restored, excluded, included):
            self.assertEqual(infrastructure(result), infrastructure(enabled))
            self.assertIn("  dns-accept-family ipv4,ipv6\n", result["haproxy.cfg"])
            self.assertEqual(result["snapshot.json"]["origin_ipv6_domains"], self.names)
            self.assertEqual(result["snapshot.json"]["own_public_ipv6"], ["2a13:8a40::1f"])
        self.assertEqual(disabled["snapshot.json"]["active_ipv6_domains"], [])
        self.assertNotIn("ipv6_selected", disabled["haproxy.cfg"])
        self.assertNotIn("sess.ip6", disabled["haproxy.cfg"])
        self.assertEqual(restored["snapshot.json"]["active_ipv6_domains"], self.names)
        self.assertEqual(included["snapshot.json"]["active_ipv6_domains"], self.names)
        self.assertEqual(excluded["snapshot.json"]["active_ipv6_domains"], [self.names[0], self.names[2]])
        self.assertNotIn("acl ipv6_selected req.ssl_sni,lower -m str gemini.google.com", excluded["haproxy.cfg"])
        self.assertIn("  acl policy_excluded req.ssl_sni,lower -m str gemini.google.com", excluded["haproxy.cfg"])
        self.assertIn("@@|gemini.google.com|$dnsrewrite", excluded["agh-conf/AdGuardHome.yaml"]["user_rules"])
        self.assertFalse(any("google.com" in rule for rule in disabled["agh-conf/AdGuardHome.yaml"]["user_rules"]))
        self.assertEqual(disabled["snapshot.json"]["wire_scope"]["domain_suffixes"], [])
        self.assertNotEqual(enabled["snapshot.json"]["sha256"], disabled["snapshot.json"]["sha256"])

    def test_only_relay_gets_dedicated_ipv6_network_in_lab_and_production(self):
        for production in (False, True):
            with self.subTest(production=production):
                compiler = compile_production if production else compile_config
                key = "compose.production.json" if production else "compose.lab.json"
                compose = compiler(self.rules, self.settings)[key]
                network = compose["networks"]["ipv6"]
                self.assertEqual(network["name"], "smart-dns_ipv6")
                self.assertIs(network["enable_ipv6"], True)
                self.assertIs(network["enable_ipv4"], False)
                self.assertEqual(network["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv6"], "nat")
                self.assertEqual(network["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"], "true")
                self.assertEqual(network["ipam"]["config"], [{"subnet": "fd7c:8a40:53::/64", "gateway": "fd7c:8a40:53::1"}])
                for name, service in compose["services"].items():
                    self.assertEqual("ipv6" in service.get("networks", []), name == "relay")
                self.assertIn("dns", compose["services"]["relay"]["networks"])
                if production:
                    self.assertEqual(set(compose["services"]), {"dns", "relay"})
                    self.assertEqual(compose["services"]["relay"]["networks"], ["edge", "dns", "ipv6"])
        without_dot = dict(self.settings)
        without_dot.pop("dot")
        compose = compile_config(self.rules, without_dot)["compose.lab.json"]
        self.assertEqual(compose["services"]["relay"]["networks"], ["default", "ipv6"])


if __name__ == "__main__":
    unittest.main()
