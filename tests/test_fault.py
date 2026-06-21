import contextlib
import io
import json
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

from fault import archive, redact
from fault.archive import Capture, FaultError
from fault.capture import check_host, clean_addresses, clean_dns, clean_routes, dns_servers, gateways, parse, summarize_ping
from fault.cli import main
from fault.compare import compare
from fault.report import diagnose, problems
from fault.watch import classify, watch

FIXTURES = Path(__file__).parent / "fixtures"
KEY = bytes(32)


def load(name):
    sections = json.loads((FIXTURES / f"{name}.json").read_text())
    return Capture({"format_version": 1, "redacted": False}, {k: {"data": v} for k, v in sections.items()})


class ParseTest(unittest.TestCase):
    def test_missing_dns_servers(self):
        for record in ({"servers": None}, {}):
            with self.subTest(record=record):
                self.assertEqual(clean_dns([record]), [{"servers": []}])

    def test_single_object_becomes_list(self):
        self.assertEqual(parse('{"a":1}'), {"data": [{"a": 1}]})

    def test_empty_and_garbage(self):
        self.assertEqual(parse(""), {"data": []})
        self.assertIn("error", parse("WARNING: x"))

    def test_noise_is_dropped(self):
        routes = [{"prefix": p} for p in ("0.0.0.0/0", "224.0.0.0/4", "192.168.1.20/32", "fe80::/64")]
        self.assertEqual(clean_routes(routes), [{"prefix": "0.0.0.0/0"}])
        addresses = [{"address": "127.0.0.1"}, {"address": "fe80::1%4"}, {"address": "10.0.0.2"}]
        self.assertEqual(clean_addresses(addresses), [{"address": "10.0.0.2"}])

    def test_dns_servers(self):
        joined = [{"servers": "192.168.1.1 fe80::1 fe80::1 fec0:0:0:ffff::1"}, {"servers": ""}]
        self.assertEqual(clean_dns(joined), [{"servers": ["192.168.1.1", "fe80::1"]}, {"servers": []}])

    def test_only_servers_on_the_way_out(self):
        routes = [{"alias": "Wi-Fi", "prefix": "0.0.0.0/0"}]
        dns = [
            {"alias": "Wi-Fi", "servers": ["192.168.1.1", "fe80::1"]},
            {"alias": "vEthernet", "servers": ["10.0.0.1"]},
        ]
        self.assertEqual(dns_servers(routes, dns), ["192.168.1.1"])

    def test_gateways(self):
        self.assertEqual(gateways(load("working").sections["routes"]["data"]), ["192.168.1.1"])

    def test_host_cannot_break_out_of_script(self):
        with self.assertRaises(ValueError):
            check_host("x');Remove-Item y;('")


class RedactTest(unittest.TestCase):
    def test_no_identity_survives(self):
        text = json.dumps(redact.redact(load("working"), KEY).sections)
        for secret in ("192.168.1", "02-00-5E", "Example Office"):
            self.assertNotIn(secret, text)

    def test_same_address_same_token_across_fields(self):
        sections = redact.redact(load("working"), KEY).sections
        gateway = sections["routes"]["data"][0]["next_hop"]
        self.assertEqual(sections["dns"]["data"][0]["servers"], [gateway])
        self.assertEqual(sections["probes"]["data"][0]["target"], gateway)

    def test_custom_adapter_name_and_target(self):
        self.assertTrue(redact.alias(KEY, "Acme VPN").startswith("if-"))
        self.assertEqual(redact.alias(KEY, "Ethernet 2"), "Ethernet 2")
        self.assertEqual(redact.alias(KEY, "WiFi"), "WiFi")
        self.assertNotIn("acme", redact.target(KEY, "vpn.acme.test:443"))

    def test_idempotent(self):
        once = redact.redact(load("working"), KEY)
        self.assertEqual(redact.redact(once, KEY), once)


class CompareTest(unittest.TestCase):
    def test_no_changes(self):
        self.assertEqual(compare(load("working"), load("working")), ([], []))

    def test_broken(self):
        changes, skipped = compare(load("working"), load("broken"))
        self.assertEqual(skipped, [])
        self.assertEqual(changes[0]["section"], "probes")
        self.assertIn(("-", "routes"), {(c["op"], c["section"]) for c in changes})
        self.assertNotIn("speed", json.dumps(changes))

    def test_failed_query_is_not_a_removal(self):
        new = load("working")
        new.sections["routes"] = {"error": "timeout"}
        self.assertEqual(compare(load("working"), new), ([], ["routes"]))

    def test_problems(self):
        self.assertEqual(problems(load("working")), [])
        found = problems(redact.redact(load("broken"), KEY))
        self.assertIn("Wi-Fi: self-assigned address, DHCP gave no lease", found)
        self.assertIn("no default route", found)


def with_probes(ok_ping, ok_dns, ok_tcp):
    capture = load("working")
    for probe, ok in zip(capture.sections["probes"]["data"], (ok_ping, ok_dns, ok_tcp)):
        probe["ok"] = ok
    return redact.redact(capture, KEY)


class DiagnoseTest(unittest.TestCase):
    def test_no_address(self):
        self.assertIn("did not get an address", diagnose(redact.redact(load("broken"), KEY)))

    def test_not_connected(self):
        capture = load("broken")
        capture.sections["adapters"]["data"][0]["status"] = "Disconnected"
        self.assertIn("not connected", diagnose(capture))

    def test_router_unreachable(self):
        self.assertIn("cannot reach the router", diagnose(with_probes(False, False, False)))

    def test_router_that_ignores_ping_is_not_blamed(self):
        self.assertEqual(diagnose(with_probes(False, True, True)), "Something failed, but fault cannot tell the cause. See the details below.")

    def test_dns(self):
        self.assertIn("(DNS)", diagnose(with_probes(True, False, True)))

    def test_cached_answer_does_not_hide_dead_servers(self):
        capture = with_probes(True, True, True)
        probes = capture.sections["probes"]["data"]
        probes.append({"kind": "dns-server", "target": "ip-private-00000000", "ok": False, "status": "ERROR_TIMEOUT"})
        self.assertIn("(DNS)", diagnose(capture))
        probes.append({**probes[-1], "ok": True, "status": "Success"})
        self.assertIn("one of your DNS servers", diagnose(capture))

    def test_loss_and_small_mtu(self):
        lossy = summarize_ping("ping", "192.168.1.1", [2] * 8 + [-1] * 2)
        self.assertEqual((lossy["status"], lossy["received"], lossy["avg_ms"]), ("Lossy", 8, 2))
        self.assertEqual(summarize_ping("ping", "h", [2] * 9 + [-1])["status"], "Success")
        self.assertFalse(summarize_ping("ping", "h", [-1] * 10)["ok"])
        capture = with_probes(True, True, True)
        capture.sections["probes"]["data"].append(lossy)
        self.assertIn("losing data to your router", diagnose(capture))
        capture.sections["probes"]["data"][-1] = {"kind": "mtu", "target": "1.1.1.1", "ok": False, "status": "1280"}
        self.assertIn("MTU", diagnose(capture))

    def test_proxy_is_redacted(self):
        capture = Capture({}, {"proxy": {"data": [{"proxy": "proxy.acme.test:8080", "pac_url": "http://acme.test/p.pac"}]}})
        self.assertNotIn("acme", json.dumps(redact.redact(capture, KEY).sections))

    def test_local_port_does_not_prove_internet(self):
        capture = with_probes(True, False, True)
        capture.sections["probes"]["data"][2]["target"] = "ip-private-00000000:443"
        self.assertNotIn("(DNS)", diagnose(capture))

    def test_healthy_and_missing(self):
        self.assertEqual(diagnose(load("working")), "No fault found by these tests.")
        self.assertIn("missing", diagnose(Capture({}, {})))


class WatchTest(unittest.TestCase):
    def run_watch(self, states):
        lines, ticks, remaining = [], iter(range(0, 1000, 5)), list(states)
        stop = threading.Event()

        def sample():
            state = remaining.pop(0)
            if not remaining:
                stop.set()
            return state

        drops = watch(lines.append, stop=stop, interval=0, sample=sample, clock=lambda: next(ticks))
        return drops, [line[21:] for line in lines]

    def test_one_drop_with_changing_cause(self):
        drops, lines = self.run_watch(["up", "up", "router", "unknown", "internet", "up"])
        self.assertEqual(drops, 1)
        self.assertEqual(lines[2], "internet lost, router not answering")
        self.assertEqual(lines[3], "internet lost, router still answering")
        self.assertTrue(lines[4].startswith("internet back after"))
        self.assertIn("1 drop(s)", lines[-1])

    def test_still_down_when_stopped(self):
        drops, lines = self.run_watch(["up", "no-network"])
        self.assertEqual(drops, 1)
        self.assertNotIn(" 0 s without", lines[-1])

    def test_classify(self):
        self.assertEqual(classify("TimedOut", True), "up")
        self.assertEqual(classify("no-route", False), "no-network")
        self.assertEqual(classify("Success", False), "internet")
        self.assertEqual(classify("TimedOut", False), "router")
        self.assertEqual(classify(None, False), "unknown")


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "a.fault"

    def test_round_trip_and_no_overwrite(self):
        capture = load("working")
        archive.write(self.path, capture)
        self.assertEqual(archive.read(self.path), capture)
        with self.assertRaises(FaultError):
            archive.write(self.path, capture)

    def test_newer_format_rejected(self):
        archive.write(self.path, Capture({"format_version": 2}, {}))
        with self.assertRaisesRegex(FaultError, "newer"):
            archive.read(self.path)

    def test_not_a_fault_file(self):
        with zipfile.ZipFile(self.path, "w") as file:
            file.writestr("other.txt", "x")
        with self.assertRaises(FaultError):
            archive.read(self.path)

    def test_cli_compare_exit_codes(self):
        other = self.path.with_name("b.fault")
        archive.write(self.path, redact.redact(load("working"), KEY))
        archive.write(other, redact.redact(load("broken"), KEY))
        with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())):
            self.assertEqual(main(["compare", str(self.path), str(self.path)]), 0)
            self.assertEqual(main(["compare", str(self.path), str(other)]), 1)


if __name__ == "__main__":
    unittest.main()
