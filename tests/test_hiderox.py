import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import hiderox


def _mock_response(status_code: int = 200, payload=None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    if isinstance(payload, Exception):
        resp.json.side_effect = payload
    else:
        resp.json.return_value = payload
    return resp


class TestParsingAndValidation(unittest.TestCase):
    def test_refang_ioc_handles_defanged_scheme_and_brackets(self):
        self.assertEqual(hiderox.refang_ioc("hxxp://evil[.]com"), "http://evil.com")
        self.assertEqual(
            hiderox.refang_ioc("hxxp[:]//evil[.]com/update.exe"),
            "http://evil.com/update.exe",
        )
        self.assertEqual(
            hiderox.refang_ioc("HXXPS[:]//sub(.)evil[.]com[:]8443[/]a"),
            "https://sub.evil.com:8443/a",
        )
        self.assertEqual(
            hiderox.refang_ioc("hxxp[://]1[.]2[.]3[.]4/bin"),
            "http://1.2.3.4/bin",
        )

    def test_is_public_ipv4_rejects_private_and_multicast(self):
        self.assertTrue(hiderox.is_public_ipv4("8.8.8.8"))
        self.assertFalse(hiderox.is_public_ipv4("10.0.0.1"))
        self.assertFalse(hiderox.is_public_ipv4("192.168.1.1"))
        self.assertFalse(hiderox.is_public_ipv4("127.0.0.1"))
        self.assertFalse(hiderox.is_public_ipv4("100.64.0.1"))
        self.assertFalse(hiderox.is_public_ipv4("224.0.0.1"))
        self.assertFalse(hiderox.is_public_ipv4("999.999.999.999"))

    def test_split_ip_port(self):
        self.assertEqual(hiderox.split_ip_port("1.2.3.4:8080"), ("1.2.3.4", 8080))
        self.assertEqual(hiderox.split_ip_port("999.999.999.999:80"), ("999.999.999.999:80", None))
        self.assertEqual(hiderox.split_ip_port("1.2.3.4:0"), ("1.2.3.4:0", None))
        self.assertEqual(hiderox.split_ip_port("1.2.3.4:70000"), ("1.2.3.4:70000", None))
        self.assertEqual(hiderox.split_ip_port("example.com"), ("example.com", None))

    def test_detect_type(self):
        self.assertEqual(hiderox.detect_type("8.8.8.8"), "ip")
        self.assertEqual(hiderox.detect_type("d41d8cd98f00b204e9800998ecf8427e"), "hash")
        self.assertEqual(hiderox.detect_type("https://example.com/a"), "url")
        self.assertEqual(hiderox.detect_type("http://102.220.160.141:40514/.i"), "url")
        self.assertEqual(hiderox.detect_type("sub.example.co.uk"), "domain")
        self.assertEqual(hiderox.detect_type("xn--bcher-kva.example"), "domain")

        # Invalid inputs should not be misclassified as domains or URLs
        self.assertEqual(hiderox.detect_type("999.999.999.999"), "unknown")
        self.assertEqual(hiderox.detect_type("1.2.3.4:99999"), "unknown")
        self.assertEqual(hiderox.detect_type(".."), "unknown")
        self.assertEqual(hiderox.detect_type("-bad.example.com"), "unknown")
        self.assertEqual(hiderox.detect_type("http://"), "unknown")
        self.assertEqual(hiderox.detect_type("http://evil.com:abc/x"), "unknown")


class TestShodanEnrichment(unittest.TestCase):
    def test_internetdb_fallback_returns_vuln_count_not_port_count(self):
        # Regression: 8.8.8.8 has open ports [53, 443] but 0 vulns -> must return (0, False)
        shodan_403 = _mock_response(403, {"error": "Access denied"})
        internetdb_ok = _mock_response(
            200,
            {
                "ip": "8.8.8.8",
                "ports": [53, 443],
                "hostnames": ["dns.google"],
                "tags": ["http3"],
                "vulns": [],
            },
        )
        with (
            patch.object(hiderox, "SHODAN_KEY", "dummy-key"),
            patch.object(hiderox.SESSION, "get", side_effect=[shodan_403, internetdb_ok]),
        ):
            vulns, is_tor = hiderox.check_shodan("8.8.8.8")
        self.assertEqual(vulns, 0)
        self.assertFalse(is_tor)

    def test_internetdb_fallback_reports_vulns_and_tor_tag_case_insensitively(self):
        internetdb_ok = _mock_response(
            200,
            {
                "ip": "1.2.3.4",
                "ports": [80, 443, 9001],
                "hostnames": ["exit.example.net"],
                "tags": ["Tor"],
                "vulns": ["CVE-2023-44487", "CVE-2025-23419"],
            },
        )
        with (
            patch.object(hiderox, "SHODAN_KEY", None),
            patch.object(hiderox.SESSION, "get", return_value=internetdb_ok),
        ):
            vulns, is_tor = hiderox.check_shodan("1.2.3.4")
        self.assertEqual(vulns, 2)
        self.assertTrue(is_tor)

    def test_shodan_main_api_detects_tor_tag(self):
        shodan_ok = _mock_response(
            200,
            {
                "org": "Example",
                "isp": "Example",
                "country_name": "US",
                "city": "NY",
                "os": None,
                "ports": [9001],
                "hostnames": ["relay.example.net"],
                "tags": ["tor"],
                "vulns": ["CVE-2024-0001"],
            },
        )
        with (
            patch.object(hiderox, "SHODAN_KEY", "dummy-key"),
            patch.object(hiderox.SESSION, "get", return_value=shodan_ok),
        ):
            vulns, is_tor = hiderox.check_shodan("1.2.3.4")
        self.assertEqual(vulns, 1)
        self.assertTrue(is_tor)


class TestVerdictAndBlocklist(unittest.TestCase):
    def setUp(self):
        self.orig_cwd = os.getcwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)

    def tearDown(self):
        os.chdir(self.orig_cwd)
        self.tmp.cleanup()

    def test_threatfox_high_confidence_logs_to_blocked_txt(self):
        verdict = hiderox.show_verdict(
            ioc="1.2.3.4",
            ioc_type="ip",
            vt_mal=0,
            fox_found=95,
            otx_pulses=0,
            abuse_score=0,
            shodan_vulns=0,
            is_tor=False,
        )
        self.assertEqual(verdict, "MALICIOUS")
        blocked = Path("blocked.txt").read_text(encoding="utf-8")
        self.assertIn("| ip | 1.2.3.4 |", blocked)
        self.assertIn("ThreatFox: 95%", blocked)

    def test_botnet_cc_80_is_malicious(self):
        v=hiderox.show_verdict(ioc="47.245.122.2",ioc_type="ip",vt_mal=0,fox_found=80,otx_pulses=0,abuse_score=0,shodan_vulns=0,fox_threat_type="botnet_cc")
        self.assertEqual(v,"MALICIOUS")
        v=hiderox.show_verdict(ioc="example.com",ioc_type="domain",vt_mal=0,fox_found=80,otx_pulses=0,abuse_score=0,shodan_vulns=0,fox_threat_type="payload_delivery")
        self.assertEqual(v,"SUSPICIOUS")

    def test_save_blocked_deduplicates_exact_ioc(self):
        hiderox.save_blocked("1.2.3.4", "ip", 6, 85, 0)
        hiderox.save_blocked("1.2.3.4", "ip", 6, 85, 0)
        lines = Path("blocked.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)

    def test_tor_escalation_and_clean_verdict(self):
        verdict = hiderox.show_verdict(
            ioc="http://66.212.187.209:40514/.i",
            ioc_type="url",
            vt_mal=0,
            fox_found=0,
            otx_pulses=0,
            abuse_score=56,
            shodan_vulns=0,
            is_tor=True,
        )
        self.assertEqual(verdict, "MALICIOUS")

        clean = hiderox.show_verdict(
            ioc="8.8.8.8",
            ioc_type="ip",
            vt_mal=0,
            fox_found=0,
            otx_pulses=0,
            abuse_score=0,
            shodan_vulns=0,
            is_tor=False,
        )
        self.assertEqual(clean, "CLEAN")


class TestApiErrorResilience(unittest.TestCase):
    def test_load_env_parses_quotes_and_export_without_overwriting(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                '# comment\nexport HIDEROX_TEST_A="quoted_val"\nHIDEROX_TEST_B=\'single\'\n',
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"HIDEROX_TEST_B": "existing"}, clear=False):
                os.environ.pop("HIDEROX_TEST_A", None)
                hiderox.load_env(env_file)
                self.assertEqual(os.environ.get("HIDEROX_TEST_A"), "quoted_val")
                self.assertEqual(os.environ.get("HIDEROX_TEST_B"), "existing")

    def test_null_or_malformed_json_does_not_crash(self):
        with (
            patch.object(hiderox, "VT_KEY", "k"),
            patch.object(hiderox.SESSION, "get", return_value=_mock_response(200, {"data": None})),
        ):
            self.assertEqual(hiderox.check_vt("8.8.8.8", "ip"), 0)

        with (
            patch.object(hiderox, "OTX_KEY", "k"),
            patch.object(hiderox.SESSION, "get", return_value=_mock_response(200, {"pulse_info": None})),
        ):
            self.assertEqual(hiderox.check_otx("8.8.8.8", "ip"), 0)

        with (
            patch.object(hiderox, "THREATFOX_KEY", "k"),
            patch.object(
                hiderox.SESSION,
                "post",
                return_value=_mock_response(200, {"query_status": "ok", "data": "unexpected string"}),
            ),
        ):
            self.assertEqual(hiderox.check_threatfox("8.8.8.8"), (0, ""))

        with (
            patch.object(hiderox, "ABUSE_KEY", "k"),
            patch.object(hiderox.SESSION, "get", return_value=_mock_response(200, {"data": None})),
        ):
            self.assertEqual(hiderox.check_abuse("8.8.8.8"), 0)


if __name__ == "__main__":
    unittest.main()
