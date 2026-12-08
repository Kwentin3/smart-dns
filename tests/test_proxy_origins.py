"""Native GOST configuration and HAProxy routing contracts; no external calls."""
import copy
import hashlib
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from tools import render
from tools.catalog import configure


class ProxyOriginTests(unittest.TestCase):
    def setUp(self):
        self.names = ["accounts.google.com", "gemini.google.com", "waa-pa.clients6.google.com"]
        self.rules = {"domains": sorted([*self.names, "chatgpt.com"]), "excluded_zones": []}
        self.settings = {
            "doh_host": "dns.example.net", "relay_ipv4": "192.0.2.10", "client_ids": ["a" * 32],
            "own_zones": ["example.net"], "admin_username": "labadmin",
            "admin_password_hash": "$2b$10$kkngSiVN5gx/I5BfjB/TGOJmh1hd1rHbjZlw8R0EbBXsUnS721f56",
            "upstream_dns": ["https://dns.example.org/dns-query"], "bootstrap_dns": ["1.1.1.1"],
            "origin_dns": ["9.9.9.9"], "origin_ipv6_domains": self.names,
            "own_public_ipv6": ["2a13:8a40::1f"], "origin_proxy_domains": self.names,
            "origin_proxy": {"host": "proxy.provider.test", "port": 3128, "protocol": "http",
                             "auth_file": "/opt/smart-dns/.local/proxy-auth"},
            "dot": {"server_name": "dns.example.net", "certificate_path": "/certs/fullchain.pem",
                    "private_key_path": "/certs/key.pem"},
        }
        self.image = render.IMAGES["proxy"]

    def compile(self, settings=None, rules=None, production=False):
        compiler = render.compile_production if production else render.compile_config
        return compiler(self.rules if rules is None else rules, self.settings if settings is None else settings)

    def without_proxy(self):
        settings = copy.deepcopy(self.settings)
        settings.pop("origin_proxy_domains")
        settings.pop("origin_proxy")
        return settings

    def test_absent_empty_proxy_is_identical_and_does_not_require_image_or_credentials(self):
        absent = self.compile(self.without_proxy())
        self.assertEqual(absent, self.compile(dict(self.settings, origin_proxy_domains=[])))
        self.assertNotIn("proxy", absent["snapshot.json"]["images"])
        self.assertNotIn("gost.json", absent)
        self.assertNotIn("proxy", absent["compose.lab.json"]["services"])
        with patch.dict(render.IMAGES, clear=True, **{key: value for key, value in render.IMAGES.items() if key != "proxy"}):
            self.assertEqual(absent, self.compile(self.without_proxy()))

    def test_rejects_invalid_selectors_fixed_mode_and_own_names(self):
        for names in (None, "gemini.google.com", [None], ["gemini.google.com"] * 2,
                      self.names[::-1], ["*.google.com"], [".google.com"], ["Gemini.google.com"],
                      ["::1"], ["unused.example.net"], ["gemini.google.com\n  tcp-request content accept"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.compile(dict(self.settings, origin_proxy_domains=names))
        fixed = self.without_proxy()
        fixed.pop("origin_dns")
        fixed.pop("origin_ipv6_domains")
        fixed.update(origin_proxy_domains=self.names, origin_proxy=self.settings["origin_proxy"])
        with self.assertRaises(ValueError):
            render.compile_config(self.rules, fixed, {name: "1.1.1.1" for name in self.rules["domains"]})

    def test_invalid_proxy_metadata_is_rejected_without_reading_secret_files(self):
        proxy = self.settings["origin_proxy"]
        invalid = [None, {}, {**proxy, "username": "must-not-enter-settings"}]
        invalid += [{**proxy, "host": value} for value in (None, "localhost", "::1", "127.0.0.1", "10.0.0.1",
                     "192.0.2.10", "168.63.129.16", "dns.example.net", "provider.test\n", "https://provider.test")]
        invalid += [{**proxy, "port": value} for value in (0, 65536, True, "3128")]
        invalid += [{**proxy, "protocol": value} for value in (None, "socks4", "HTTPS", "http+tls")]
        invalid += [{**proxy, "auth_file": value} for value in (None, "", "relative.auth", "/root/auth",
                     "/opt/.local/../auth", "/opt/.local/auth:rw", "/opt/.local/auth\n", "/opt/.local/$AUTH", "C:\\secret")]
        for value in invalid:
            with self.subTest(proxy=value), self.assertRaises(ValueError):
                self.compile(dict(self.settings, origin_proxy=value))
        with patch.object(Path, "read_text", side_effect=AssertionError("compiler must not read credential files")):
            self.assertIn("gost.json", self.compile())

    def test_proxy_takes_priority_after_admission_and_before_ipv6_or_dynamic_destination(self):
        result = self.compile()
        config = result["haproxy.cfg"]
        selected = re.findall(r"^  acl proxy_selected req\.ssl_sni,lower -m str (\S+)$", config, re.M)
        self.assertEqual(selected, self.names)
        self.assertLess(config.index("!policy_allowed"), config.index("content accept if proxy_selected"))
        self.assertLess(config.index("content accept if proxy_selected"), config.index("do-resolve(sess.ip,origin_dns,ipv4)"))
        self.assertLess(config.index("use_backend origin_proxy if proxy_selected"), config.index("default_backend origin_dynamic"))
        self.assertIn("server connector proxy:9443 resolvers proxy_internal init-addr none", config)
        self.assertIn("resolvers proxy_internal\n  nameserver docker 127.0.0.11:53", config)
        self.assertNotIn("acl ipv6_selected", config)
        self.assertNotIn("socks4", config)
        self.assertEqual(result["snapshot.json"]["origin_ipv6_domains"], self.names)
        self.assertEqual(result["snapshot.json"]["active_ipv6_domains"], [])
        direct = self.compile(self.without_proxy())
        self.assertEqual(direct["snapshot.json"]["active_ipv6_domains"], self.names)
        self.assertEqual(direct["agh-conf/AdGuardHome.yaml"], result["agh-conf/AdGuardHome.yaml"])
        self.assertEqual(direct["compose.lab.json"]["services"]["relay"]["labels"], result["compose.lab.json"]["services"]["relay"]["labels"])
        settings = dict(self.settings, origin_proxy_domains=["gemini.google.com"])
        partial = self.compile(settings)
        self.assertEqual(partial["snapshot.json"]["active_ipv6_domains"], [self.names[0], self.names[2]])
        self.assertIn("acl ipv6_selected req.ssl_sni,lower -m str accounts.google.com", partial["haproxy.cfg"])

    def test_final_native_config_has_exact_service_whitelist_one_chain_and_file_auth_only(self):
        result = self.compile()
        config = result["gost.json"]
        service, = config["services"]
        self.assertEqual(service, {"name": "origin-proxy", "addr": ":9443", "bypass": "selected-origins",
                                 "handler": {"type": "sni", "chain": "upstream"}, "listener": {"type": "tcp"}})
        self.assertEqual(config["bypasses"], [{"name": "selected-origins", "whitelist": True,
                                             "matchers": [name + ":443" for name in self.names]}])
        chain, = config["chains"]
        hop, = chain["hops"]
        node, = hop["nodes"]
        self.assertNotIn("bypass", hop)
        self.assertNotIn("bypass", node)
        self.assertEqual(node["addr"], "proxy.provider.test:3128")
        self.assertEqual(node["connector"], {"type": "http", "auth": {"file": "/run/secrets/proxy-auth"}})
        self.assertEqual(node["dialer"], {"type": "tcp"})
        self.assertEqual(config["log"], {"level": "warn"})
        self.assertNotIn("certFile", json.dumps(config))
        self.assertNotIn("username", json.dumps(config))
        self.assertNotIn("password", json.dumps(config))
        https = self.compile(dict(self.settings, origin_proxy={**self.settings["origin_proxy"], "protocol": "https"}))
        tls_node = https["gost.json"]["chains"][0]["hops"][0]["nodes"][0]
        self.assertEqual(tls_node["dialer"], {"type": "tls", "tls": {"secure": True, "serverName": "proxy.provider.test"}})

    def test_socks5_uses_native_authenticated_connector_without_changing_relay_or_compose(self):
        baseline = self.compile()
        socks = self.compile(dict(self.settings, origin_proxy={**self.settings["origin_proxy"], "protocol": "socks5"}))
        node = socks["gost.json"]["chains"][0]["hops"][0]["nodes"][0]
        self.assertEqual(node["connector"], {"type": "socks5", "auth": {"file": "/run/secrets/proxy-auth"},
                                             "metadata": {"notls": True}})
        self.assertEqual(node["dialer"], {"type": "tcp"})
        self.assertEqual(socks["gost.json"]["services"], baseline["gost.json"]["services"])
        self.assertEqual(socks["gost.json"]["bypasses"], baseline["gost.json"]["bypasses"])
        self.assertEqual(socks["compose.lab.json"], baseline["compose.lab.json"])
        self.assertEqual(socks["haproxy.cfg"].splitlines()[1:], baseline["haproxy.cfg"].splitlines()[1:])
        self.assertEqual(socks["snapshot.json"]["active_ipv6_domains"], [])
        self.assertNotEqual(socks["snapshot.json"]["proxy_files_sha256"], baseline["snapshot.json"]["proxy_files_sha256"])

    def test_relay_wide_proxy_reuses_admission_and_preserves_dns_exclusions_and_topology(self):
        rules = {"domains": ["chatgpt.com", "gemini.google.com"], "domain_suffixes": ["example.org"],
                 "excluded_zones": ["blocked.example.org"], "excluded_domains": {"assets.example.org": "Keep direct"}}
        settings = dict(self.settings, own_zones=["internal.example.org"])
        selected = self.compile(settings, rules)
        all_proxy = self.compile(dict(settings, origin_proxy_all=True), rules)
        self.assertEqual(all_proxy["agh-conf/AdGuardHome.yaml"], selected["agh-conf/AdGuardHome.yaml"])
        self.assertEqual(all_proxy["compose.lab.json"], selected["compose.lab.json"])
        manifest = all_proxy["snapshot.json"]
        self.assertEqual(manifest["active_proxy_domains"], rules["domains"])
        self.assertEqual(manifest["active_proxy_domain_suffixes"], ["example.org"])
        self.assertTrue(manifest["origin_proxy_all"])
        self.assertEqual(manifest["active_ipv6_domains"], [])
        self.assertEqual(all_proxy["gost.json"]["bypasses"][0]["matchers"], ["*:443"])
        hap = all_proxy["haproxy.cfg"]
        accept = hap.index("tcp-request content accept if policy_allowed")
        self.assertLess(hap.index("reject unless { req.ssl_hello_type 1 }"), accept)
        self.assertLess(hap.index("!policy_allowed"), accept)
        self.assertLess(hap.index("policy_excluded"), accept)
        self.assertLess(accept, hap.index("do-resolve(sess.ip,origin_dns,ipv4)"))
        self.assertIn("use_backend origin_proxy if policy_allowed", hap)
        self.assertNotIn("acl proxy_selected", hap)
        self.assertNotIn("acl ipv6_selected", hap)

    def test_relay_wide_proxy_flag_is_strict_opt_in_and_requires_dynamic_proxy_configuration(self):
        self.assertEqual(self.compile(), self.compile(dict(self.settings, origin_proxy_all=False)))
        for value in (None, 0, 1, "true", []):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.compile(dict(self.settings, origin_proxy_all=value))
        without_selector = dict(self.settings, origin_proxy_all=True, origin_proxy_domains=[])
        self.assertIn("gost.json", self.compile(without_selector))
        with self.assertRaises(ValueError):
            self.compile(dict(without_selector, origin_proxy=None))
        fixed = dict(without_selector)
        for key in ("origin_dns", "origin_ipv6_domains"):
            fixed.pop(key)
        with self.assertRaises(ValueError):
            self.compile(fixed)

    def test_relay_wide_connector_stays_unchanged_when_policy_off_or_excluded(self):
        settings = dict(self.settings, origin_proxy_all=True)
        enabled = self.compile(settings)
        off = self.compile(settings, {"domains": [], "excluded_zones": []})
        excluded = self.compile(settings, dict(self.rules, excluded_domains={"gemini.google.com": "Direct"}))
        self.assertEqual(enabled["gost.json"], off["gost.json"])
        self.assertEqual(enabled["gost.json"], excluded["gost.json"])
        self.assertEqual(off["snapshot.json"]["active_proxy_domains"], [])
        self.assertEqual(off["snapshot.json"]["active_proxy_domain_suffixes"], [])
        self.assertNotIn("use_backend origin_proxy", off["haproxy.cfg"])
        self.assertIn("tcp-request content reject", off["haproxy.cfg"])
        self.assertEqual(off["compose.lab.json"]["services"]["proxy"], enabled["compose.lab.json"]["services"]["proxy"])

    def test_generated_file_hash_and_generation_bind_nonsecret_upstream_and_selector(self):
        result = self.compile()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "generation"
            render.write_new(result, output)
            self.assertEqual(result["snapshot.json"]["proxy_files_sha256"],
                             {"gost.json": hashlib.sha256((output / "gost.json").read_bytes()).hexdigest()})
        for key, value in (("host", "other.provider.test"), ("port", 8080),
                           ("protocol", "https"), ("auth_file", "/opt/smart-dns/.local/other-auth")):
            changed = self.compile(dict(self.settings, origin_proxy={**self.settings["origin_proxy"], key: value}))
            self.assertNotEqual(result["snapshot.json"]["sha256"], changed["snapshot.json"]["sha256"])
        self.assertEqual(result["snapshot.json"]["origin_proxy"], self.settings["origin_proxy"])
        self.assertEqual(result["snapshot.json"]["active_proxy_domains"], self.names)
        self.assertNotEqual(result["snapshot.json"]["sha256"], self.compile(self.without_proxy())["snapshot.json"]["sha256"])

    def test_proxy_bridge_and_secret_mounts_are_private_bounded_and_only_relay_and_proxy_join(self):
        for production in (False, True):
            with self.subTest(production=production):
                result = self.compile(production=production)
                compose = result["compose.production.json" if production else "compose.lab.json"]
                self.assertEqual(compose["networks"]["proxy"], {"name": "smart-dns_proxy", "enable_ipv6": False})
                for name, service in compose["services"].items():
                    self.assertEqual("proxy" in service.get("networks", []), name in ("relay", "proxy"))
                proxy = compose["services"]["proxy"]
                self.assertEqual(proxy["image"], self.image)
                self.assertEqual(proxy["command"], ["-C", "/etc/gost/config.json"])
                self.assertEqual(proxy["volumes"], ["./gost.json:/etc/gost/config.json:ro",
                    "/opt/smart-dns/.local/proxy-auth:/run/secrets/proxy-auth:ro"])
                self.assertNotIn("environment", proxy)
                self.assertNotIn("ports", proxy)
                self.assertTrue(proxy["read_only"])
                self.assertEqual(proxy["cap_drop"], ["ALL"])
                self.assertEqual(proxy["mem_limit"], "128m")
                self.assertEqual(proxy["cpus"], 0.25)
                self.assertEqual(proxy["pids_limit"], 64)
                self.assertEqual(proxy["labels"]["traefik.enable"], "false")
                self.assertEqual(proxy["logging"]["options"], {"max-size": "5m", "max-file": "2"})
                if production:
                    self.assertEqual(set(compose["services"]), {"dns", "relay", "proxy"})
                    self.assertEqual(proxy["restart"], "unless-stopped")
        without_dot = copy.deepcopy(self.settings)
        without_dot.pop("dot")
        self.assertIn("resolvers proxy_internal", self.compile(without_dot)["haproxy.cfg"])

    def test_off_on_exclude_include_and_unknown_names_do_not_change_proxy_infrastructure(self):
        catalog = {"revision": 1, "domain_policy": "exact-and-suffix", "excluded_domains": {},
            "excluded_zones": [], "services": [
                {"id": "google", "name": "Google", "enabled": True, "reason": "Approved", "domains": [],
                 "domain_suffixes": ["google.com"]},
                {"id": "chatgpt", "name": "ChatGPT", "enabled": True, "reason": "Approved", "domains": ["chatgpt.com"]}]}
        off = configure(catalog, {}, "google", False, "Disabled")
        on = configure(off, {}, "google", True, "Enabled")
        excluded = copy.deepcopy(catalog)
        excluded["excluded_domains"]["gemini.google.com"] = "Excluded"
        included = copy.deepcopy(excluded)
        del included["excluded_domains"]["gemini.google.com"]
        outputs = [self.compile(rules=render.catalog_rules(value)) for value in (catalog, off, on, excluded, included)]
        for output in outputs:
            self.assertEqual(output["compose.lab.json"]["services"]["proxy"], outputs[0]["compose.lab.json"]["services"]["proxy"])
            self.assertEqual(output["compose.lab.json"]["networks"], outputs[0]["compose.lab.json"]["networks"])
            self.assertEqual(output["gost.json"], outputs[0]["gost.json"])
        self.assertEqual(outputs[1]["snapshot.json"]["active_proxy_domains"], [])
        self.assertNotIn("proxy_selected", outputs[1]["haproxy.cfg"])
        self.assertEqual(outputs[2]["snapshot.json"]["active_proxy_domains"], self.names)
        self.assertEqual(outputs[3]["snapshot.json"]["active_proxy_domains"], [self.names[0], self.names[2]])
        self.assertNotIn("acl proxy_selected req.ssl_sni,lower -m str gemini.google.com", outputs[3]["haproxy.cfg"])
        self.assertEqual(outputs[4]["snapshot.json"]["active_proxy_domains"], self.names)
        dormant = self.compile(dict(self.settings, origin_proxy_domains=["unknown.google.com"]))
        self.assertEqual(dormant["snapshot.json"]["active_proxy_domains"], [])
        self.assertNotIn("proxy_selected", dormant["haproxy.cfg"])


if __name__ == "__main__":
    unittest.main()
