import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "..", "examples"))

from cert_watch import cli, render  # noqa: E402
from cert_watch.check import FAIL, OK, WARN, evaluate, weak_cipher  # noqa: E402
from cert_watch.probe import Probe  # noqa: E402

DAY = 86400
NOW = 1_800_000_000.0


def probe(**kw) -> Probe:
    base = dict(host="example.test", port=443, not_after=NOW + 90 * DAY, protocol="TLSv1.3",
                cipher="TLS_AES_256_GCM_SHA384", subject="example.test", issuer="Some CA")
    base.update(kw)
    return Probe(**base)


class EvaluateTests(unittest.TestCase):
    def test_healthy_host_is_ok(self):
        r = evaluate(probe(), NOW)
        self.assertEqual(r.status, OK)
        self.assertEqual(r.days_left, 90)
        self.assertEqual(r.problems, [])

    def test_warns_inside_the_warning_window(self):
        r = evaluate(probe(not_after=NOW + 20 * DAY + 100), NOW)
        self.assertEqual((r.status, r.days_left), (WARN, 20))

    def test_fails_inside_the_failure_window(self):
        r = evaluate(probe(not_after=NOW + 3 * DAY + 100), NOW)
        self.assertEqual((r.status, r.days_left), (FAIL, 3))

    def test_boundaries_use_whole_days(self):
        # 29 days 23 hours left is 29 days: warns. Exactly 30 days is fine.
        self.assertEqual(evaluate(probe(not_after=NOW + 30 * DAY - 3600), NOW).status, WARN)
        self.assertEqual(evaluate(probe(not_after=NOW + 30 * DAY), NOW).status, OK)
        self.assertEqual(evaluate(probe(not_after=NOW + 7 * DAY - 3600), NOW).status, FAIL)
        self.assertEqual(evaluate(probe(not_after=NOW + 7 * DAY), NOW).status, WARN)

    def test_thresholds_are_configurable(self):
        r = evaluate(probe(not_after=NOW + 50 * DAY), NOW, warn_days=60, fail_days=45)
        self.assertEqual(r.status, WARN)

    def test_expired_certificate_reports_how_long_ago(self):
        r = evaluate(probe(not_after=NOW - 2 * DAY - 10), NOW)
        self.assertEqual(r.status, FAIL)
        self.assertEqual(r.days_left, -3)  # floor of -2.0001
        self.assertIn("expired 3 day(s) ago", r.problems[0])

    def test_refused_certificate_fails_with_the_reason(self):
        r = evaluate(probe(not_after=None, verify_error="self-signed certificate"), NOW)
        self.assertEqual(r.status, FAIL)
        self.assertIn("self-signed certificate", r.problems[0])
        self.assertIsNone(r.days_left)

    def test_unreachable_host_fails(self):
        r = evaluate(Probe("down.test", 443, error="connection refused"), NOW)
        self.assertEqual(r.status, FAIL)
        self.assertIn("cannot connect (connection refused)", r.problems[0])

    def test_old_protocol_accepted_fails(self):
        r = evaluate(probe(legacy_protocols=["TLSv1", "TLSv1.1"]), NOW)
        self.assertEqual(r.status, FAIL)
        self.assertEqual(len(r.problems), 2)

    def test_untested_legacy_versions_do_not_fail(self):
        r = evaluate(probe(legacy_untested=["TLSv1", "TLSv1.1"]), NOW)
        self.assertEqual(r.status, OK)

    def test_weak_cipher_fails(self):
        for cipher in ("ECDHE-RSA-RC4-SHA", "DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA", "ADH-AES128-SHA", "NULL-SHA"):
            self.assertTrue(weak_cipher(cipher), cipher)
        self.assertFalse(weak_cipher("ECDHE-RSA-AES128-GCM-SHA256"))
        self.assertFalse(weak_cipher("TLS_CHACHA20_POLY1305_SHA256"))
        self.assertEqual(evaluate(probe(cipher="ECDHE-RSA-RC4-SHA"), NOW).status, FAIL)

    def test_negotiated_old_protocol_fails(self):
        self.assertEqual(evaluate(probe(protocol="TLSv1.1"), NOW).status, FAIL)

    def test_warning_never_hides_a_failure(self):
        r = evaluate(probe(not_after=NOW + 20 * DAY, legacy_protocols=["TLSv1"]), NOW)
        self.assertEqual(r.status, FAIL)
        self.assertEqual(len(r.problems), 2)


class TargetTests(unittest.TestCase):
    def test_parse_forms(self):
        self.assertEqual(cli.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(cli.parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(cli.parse_target("[::1]:9443"), ("::1", 9443))
        self.assertEqual(cli.parse_target("[::1]"), ("::1", 443))
        self.assertEqual(cli.parse_target("2001:db8::1"), ("2001:db8::1", 443))

    def test_bad_targets(self):
        for bad in ("host:abc", "host:0", "host:70000", ":443", "[]:443"):
            with self.assertRaises(ValueError, msg=bad):
                cli.parse_target(bad)

    def test_hosts_file_skips_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "hosts.txt")
            with open(path, "w") as fh:
                fh.write("# production\n\na.example.test\nb.example.test:8443  # api\n   \n")
            self.assertEqual(cli.read_targets(["c.example.test"], path),
                             [("c.example.test", 443), ("a.example.test", 443), ("b.example.test", 8443)])


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.results = [
            evaluate(probe(host="ok.test"), NOW),
            evaluate(probe(host="soon.test", not_after=NOW + 10 * DAY), NOW),
            evaluate(Probe("down.test", 443, error="timed out"), NOW),
        ]

    def test_text_summary_counts(self):
        text = render.to_text(self.results)
        self.assertIn("3 host(s): 1 ok, 1 warn, 1 fail", text)
        self.assertIn("soon.test:443  warn: certificate expires in 10 day(s)", text)

    def test_markdown_rows(self):
        md = render.to_markdown(self.results).splitlines()
        self.assertEqual(len(md), 5)
        self.assertIn("`down.test:443`", md[4])

    def test_json_round_trip(self):
        data = json.loads(render.to_json(self.results))
        self.assertEqual([d["status"] for d in data], [OK, WARN, FAIL])
        self.assertIsNone(data[2]["days_left"])


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliArgumentTests(unittest.TestCase):
    def test_needs_a_host(self):
        code, _, err = run_cli()
        self.assertEqual(code, 64)
        self.assertIn("at least one host", err)

    def test_bad_port_is_a_usage_error(self):
        code, _, err = run_cli("host:99999")
        self.assertEqual(code, 64)
        self.assertIn("bad port", err)

    def test_missing_file_is_a_usage_error(self):
        code, _, _ = run_cli("-f", "/nonexistent/hosts.txt")
        self.assertEqual(code, 64)

    def test_fail_days_cannot_exceed_warn_days(self):
        code, _, err = run_cli("x.test", "--warn-days", "5", "--fail-days", "10")
        self.assertEqual(code, 64)
        self.assertIn("--fail-days", err)

    def test_unreachable_host_exits_2(self):
        code, out, _ = run_cli("127.0.0.1:1", "--no-legacy-check", "--timeout", "1")
        self.assertEqual(code, 2)
        self.assertIn("cannot connect", out)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command line tool")
class LiveTests(unittest.TestCase):
    """Real handshakes against local servers whose certificates come from a throwaway CA."""

    @classmethod
    def setUpClass(cls):
        import demo_servers
        import pki
        cls.dir = tempfile.mkdtemp()
        cls.ca = pki.make_ca(cls.dir)
        key = lambda n: os.path.join(cls.dir, n + ".key")  # noqa: E731
        cls.good = demo_servers.TLSServer(pki.make_leaf(cls.dir, "good", days=200), key("good"))
        cls.soon = demo_servers.TLSServer(pki.make_leaf(cls.dir, "soon", days=12), key("soon"))
        cls.expired = demo_servers.TLSServer(pki.make_leaf(cls.dir, "expired", expired_days_ago=5), key("expired"))
        cls.wrong = demo_servers.TLSServer(
            pki.make_leaf(cls.dir, "wrong", cn="other.test", san="DNS:other.test"), key("wrong"))

    @classmethod
    def tearDownClass(cls):
        for s in (cls.good, cls.soon, cls.expired, cls.wrong):
            s.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def run_one(self, server, *extra):
        code, out, _ = run_cli("--ca-file", self.ca, "--format", "json", "--no-legacy-check",
                               f"127.0.0.1:{server.port}", *extra)
        return code, json.loads(out)[0]

    def test_valid_certificate(self):
        code, r = self.run_one(self.good)
        self.assertEqual((code, r["status"]), (0, OK))
        self.assertIn(r["days_left"], (198, 199))
        self.assertEqual(r["issuer"], "cert-watch demo CA")

    def test_expiring_certificate_warns_and_strict_fails_the_run(self):
        code, r = self.run_one(self.soon)
        self.assertEqual((code, r["status"], r["days_left"]), (0, WARN, 11))
        code, _ = self.run_one(self.soon, "--strict")
        self.assertEqual(code, 2)

    def test_expired_certificate(self):
        code, r = self.run_one(self.expired)
        self.assertEqual((code, r["status"]), (2, FAIL))
        self.assertIn("expired", r["problems"][0])

    def test_wrong_name(self):
        code, r = self.run_one(self.wrong)
        self.assertEqual((code, r["status"]), (2, FAIL))
        self.assertIn("mismatch", r["problems"][0])

    def test_unknown_ca_is_refused(self):
        code, out, _ = run_cli("--format", "json", "--no-legacy-check", f"127.0.0.1:{self.good.port}")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)[0]["status"], FAIL)


if __name__ == "__main__":
    unittest.main()
