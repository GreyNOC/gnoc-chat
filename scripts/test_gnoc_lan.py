"""Tests for gnoc_lan.py: LAN device discovery, classification, risk and hardening.

No test opens a socket, probes a real host or writes defender state: every discovery source is fed in.
"""
import struct
import sys
import unittest
from unittest import mock

HERE = __file__.rsplit("/", 1)[0]
sys.path.insert(0, HERE)
import gnoc_lan as L  # noqa: E402


def _dns_name(name):
    return L._dns_name(name)


def _rr(name, rtype, rdata):
    return _dns_name(name) + struct.pack("!HHIH", rtype, 1, 120, len(rdata)) + rdata


def _mdns_packet(*rrs):
    return struct.pack("!6H", 0, 0x8400, 0, len(rrs), 0, 0) + b"".join(rrs)


class Vendor(unittest.TestCase):
    def test_known_prefix_and_randomized(self):
        self.assertEqual(L.vendor("00:12:fb:aa:bb:cc"), "Samsung Electronics")
        # locally administered bit: a phone/laptop privacy address, not a vendor
        self.assertEqual(L.vendor("da:a1:19:00:00:01"), "randomized MAC")

    def test_unknown_and_malformed(self):
        self.assertEqual(L.vendor(""), "")
        self.assertEqual(L.vendor("not-a-mac"), "")
        self.assertEqual(L.vendor("02:00:00:00:00:00"), "randomized MAC")


class Classify(unittest.TestCase):
    def test_samsung_tv_from_evidence(self):
        got = L.classify("Samsung Electronics", "living-room-tv", {"model": "Samsung TV"},
                         {}, {}, [8001, 8002])
        self.assertEqual(got["kind"], "tv")
        self.assertEqual(got["confidence"], "high")
        self.assertIn("Samsung TV", got["label"])

    def test_camera_from_upnp_and_port(self):
        got = L.classify("Hikvision", "front-door", {"st": ["urn:schemas-upnp-org:device:DigitalSecurityCamera:2"]},
                         {}, {}, [554])
        self.assertEqual(got["kind"], "camera")
        self.assertEqual(got["confidence"], "high")

    def test_printer_from_hostname_and_ports(self):
        got = L.classify("HP", "office-printer", {}, {}, {}, [631, 9100])
        self.assertEqual(got["kind"], "printer")

    def test_nas_from_vendor_and_smb(self):
        got = L.classify("Synology", "diskstation", {}, {}, {}, [445, 2049])
        self.assertEqual(got["kind"], "nas")

    def test_router_from_igd(self):
        got = L.classify("Netgear", "", {"st": ["urn:schemas-upnp-org:device:InternetGatewayDevice:1"]},
                         {}, {}, [80])
        self.assertEqual(got["kind"], "router")

    def test_mdns_streamer(self):
        got = L.classify("Google", "chromecast-abc", {}, {},
                         {"services": ["_googlecast._tcp.local"]}, [8009])
        self.assertEqual(got["kind"], "streaming")
        self.assertEqual(got["confidence"], "high")

    def test_unknown_stays_unknown(self):
        got = L.classify("", "", {}, {}, {}, [])
        self.assertEqual(got["kind"], "unknown")
        self.assertEqual(got["label"], "unknown device")


class Ssdp(unittest.TestCase):
    def test_parse_response_uses_location_and_headers(self):
        text = ("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.5:1234/desc.xml\r\n"
                "ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:x::urn\r\n"
                "SERVER: Linux UPnP/1.0\r\n\r\n")
        got = L.parse_ssdp(text, "10.0.0.9")
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["ip"], "192.168.1.5")
        self.assertEqual(got[0]["st"], "urn:schemas-upnp-org:device:MediaRenderer:1")
        self.assertIn("UPnP", got[0]["server"])

    def test_non_200_and_garbage_ignored(self):
        self.assertEqual(L.parse_ssdp("HTTP/1.1 404 Not Found\r\nST: x\r\n\r\n"), [])
        self.assertEqual(L.parse_ssdp("not http"), [])

    def test_description_xml(self):
        xml = ('<?xml version="1.0"?><root><device><friendlyName>Living Room TV</friendlyName>'
               "<manufacturer>Samsung</manufacturer><modelName>Q80</modelName></device></root>")
        got = L.parse_description(xml)
        self.assertEqual(got["friendly"], "Living Room TV")
        self.assertEqual(got["manufacturer"], "Samsung")
        self.assertEqual(got["model"], "Q80")

    def test_doctype_is_refused(self):
        self.assertEqual(L.parse_description("<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x/>"), {})


class Mdns(unittest.TestCase):
    def test_query_is_well_formed(self):
        q = L.build_mdns_query(["_googlecast._tcp.local"])
        self.assertEqual(len(q) % 4, 0)
        self.assertIn(b"_googlecast", q)
        self.assertTrue(q.endswith(b"\x00\x00\x0c\x00\x01"))

    def test_parse_ptr_srv_a(self):
        pkt = _mdns_packet(
            _rr("_googlecast._tcp.local", 12, _dns_name("Living Room TV._googlecast._tcp.local")),
            _rr("Living Room TV._googlecast._tcp.local", 33,
                struct.pack("!HHH", 0, 0, 8009) + _dns_name("chromecast-abc.local")),
            _rr("chromecast-abc.local", 1, bytes([192, 168, 1, 9])),
        )
        records = L.parse_mdns_packet(pkt)
        self.assertEqual(len(records), 3)
        devices = L.mdns_devices([records])
        self.assertEqual(devices[0]["ip"], "192.168.1.9")
        self.assertEqual(devices[0]["name"], "Living Room TV")
        self.assertEqual(devices[0]["services"], ["_googlecast._tcp.local"])

    def test_compression_pointer(self):
        # name at offset 12: a label then a pointer back to itself is a loop and must be rejected
        bad = struct.pack("!6H", 0, 0, 0, 1, 0, 0) + b"\x03abc\xc0\x0c" + b"\x00\x0c\x00\x01"
        self.assertEqual(L.parse_mdns_packet(bad), [])

    def test_malformed_never_raises(self):
        for data in (b"", b"\x00", b"\x00" * 12, b"\xff" * 40):
            self.assertEqual(L.parse_mdns_packet(data), [])


class Merge(unittest.TestCase):
    def test_sources_merge_into_one_device(self):
        neighbors = [{"ip": "192.168.1.9", "mac": "00:12:fb:aa:bb:cc", "dev": "wlan0"}]
        hosts = [{"ip": "192.168.1.9", "name": "living-room-tv"}, {"ip": "192.168.1.10"}]
        ssdp = [{"ip": "192.168.1.9", "st": "urn:schemas-upnp-org:device:MediaRenderer:1",
                 "model": "Samsung TV", "server": "Linux"}]
        mdns = [{"ip": "192.168.1.9", "name": "Living Room TV",
                 "services": ["_airplay._tcp.local"]}]
        seen = {}

        def probe(ip, deep):
            seen[ip] = deep
            return [8001, 8002] if ip == "192.168.1.9" else []

        rows = L.build_inventory(neighbors, hosts, ssdp, mdns, deep=True, probe=probe)
        self.assertEqual(len(rows), 2)
        tv = rows[0]
        self.assertEqual(tv["ip"], "192.168.1.9")
        self.assertEqual(tv["mac"], "00:12:fb:aa:bb:cc")
        self.assertEqual(tv["hostname"], "living-room-tv")
        self.assertEqual(tv["kind"], "tv")
        self.assertEqual(tv["ports"], [8001, 8002])
        self.assertEqual(seen["192.168.1.9"], True)
        self.assertTrue(any(r["slug"] == "tv-control" for r in tv["risk"]))

    def test_host_cap(self):
        hosts = [{"ip": f"10.0.0.{i}"} for i in range(1, 30)]
        rows = L.build_inventory(hosts=hosts, max_hosts=5)
        self.assertEqual(len(rows), 5)

    def test_probe_failure_is_not_a_verdict(self):
        def probe(ip, deep):
            raise OSError("no route")
        rows = L.build_inventory([{"ip": "10.0.0.5", "mac": "00:12:fb:aa:bb:cc"}], probe=probe)
        self.assertEqual(rows[0]["ports"], [])
        self.assertEqual(rows[0]["kind"], "tv")   # still identified from the vendor


class RisksAndFindings(unittest.TestCase):
    def test_camera_telnet_is_critical(self):
        risks = L.device_risks({"ip": "10.0.0.7", "kind": "camera", "label": "Cam",
                                "ports": [23, 554], "vendor": "Hikvision", "ssdp": {}, "http": {}})
        self.assertEqual(risks[0]["sev"], "crit")
        self.assertEqual(risks[0]["slug"], "telnet")

    def test_tv_control_api_is_warned(self):
        risks = L.device_risks({"ip": "10.0.0.8", "kind": "tv", "label": "TV",
                                "ports": [8001], "vendor": "Samsung", "ssdp": {}, "http": {}})
        self.assertEqual([r["slug"] for r in risks], ["tv-control"])

    def test_upnp_igd_is_warned(self):
        risks = L.device_risks({"ip": "10.0.0.1", "kind": "router", "label": "Router",
                                "ports": [], "vendor": "Netgear",
                                "ssdp": {"st": ["urn:schemas-upnp-org:device:InternetGatewayDevice:1"]},
                                "http": {}})
        self.assertEqual([r["slug"] for r in risks], ["upnp-igd"])

    def test_findings_shape_and_action_safety(self):
        rows = [{"ip": "10.0.0.7", "mac": "00:12:fb:aa:bb:cc", "kind": "camera", "label": "Cam",
                 "ports": [23], "vendor": "Hikvision", "ssdp": {}, "http": {},
                 "risk": L.device_risks({"ip": "10.0.0.7", "kind": "camera", "label": "Cam",
                                         "ports": [23], "vendor": "Hikvision", "ssdp": {}, "http": {}})}]
        got = L.findings(rows)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["id"], "lan:10.0.0.7:telnet")
        self.assertEqual(got[0]["sev"], "crit")
        self.assertEqual(got[0]["area"], "lan")
        self.assertIsNone(got[0]["act"])     # a device risk never auto-acts


class Hardening(unittest.TestCase):
    def test_camera_steps_are_router_first(self):
        steps = L.harden_steps("camera")
        text = "\n".join(steps).lower()
        self.assertIn("block the camera's internet access", text)
        self.assertIn("isolated vlan", text)
        self.assertIn("default admin password", text)

    def test_tv_mentions_remote_control(self):
        text = "\n".join(L.harden_steps("tv")).lower()
        self.assertIn("remote control", text)
        self.assertIn("upnp", text)

    def test_plan_counts_devices(self):
        text = L.harden_plan([{"kind": "camera"}, {"kind": "tv"}, {"kind": "unknown"}])
        self.assertIn("Cameras (1)", text)
        self.assertIn("TVs/streamers (1)", text)
        self.assertIn("Unidentified devices (1)", text)

    def test_render_groups_and_shows_worst_risk(self):
        rec = {"ip": "10.0.0.7", "mac": "00:12:fb:aa:bb:cc", "vendor": "Hikvision",
               "kind": "camera", "confidence": "high", "label": "Front Camera", "ports": [23],
               "ssdp": {}, "http": {}, "mdns": {}, "risk": []}
        rec["risk"] = L.device_risks(rec)
        text = L.render([rec], ["one note"])
        self.assertIn("CAMERAS", text)
        self.assertIn("[crit]", text)
        self.assertIn("one note", text)
        self.assertIn("HOW TO SECURE THIS NETWORK", text)

    def test_render_passive_is_two_lines_per_device(self):
        text = L.render_passive([{"ip": "10.0.0.7", "mac": "00:12:fb:aa:bb:cc"}])
        self.assertIn("Samsung Electronics", text)
        self.assertIn("TV", text)
        self.assertIn("defend(action=devices)", text)


class Lookup(unittest.TestCase):
    rows = [{"ip": "10.0.0.7", "mac": "00:12:fb:aa:bb:cc", "hostname": "front-door",
             "label": "Hikvision camera", "vendor": "Hikvision", "kind": "camera", "ports": [],
             "ssdp": {}, "http": {}, "mdns": {}, "risk": [],
             "confidence": "high"}]

    def test_find_by_ip_mac_and_label(self):
        self.assertIs(L.find(self.rows, "10.0.0.7"), self.rows[0])
        self.assertIs(L.find(self.rows, "00-12-fb-aa-bb-cc"), self.rows[0])
        self.assertIs(L.find(self.rows, "front"), self.rows[0])
        self.assertIsNone(L.find(self.rows, "10.0.0.99"))

    def test_render_one_includes_checklist(self):
        text = L.render_one(self.rows[0], harden=True)
        self.assertIn("10.0.0.7", text)
        self.assertIn("HOW TO SECURE IT", text)
        self.assertIn("isolated VLAN", text)


class ProbeGuards(unittest.TestCase):
    def test_public_and_loopback_are_refused_without_a_socket(self):
        with mock.patch.object(L.D, "tcp_probe") as probe:
            self.assertEqual(L._probe_host("8.8.8.8", True), ([], {}))
            self.assertEqual(L._probe_host("127.0.0.1", True), ([], {}))
            probe.assert_not_called()

    def test_http_identity_refuses_public(self):
        with mock.patch.object(L, "_http_get") as get:
            self.assertEqual(L.http_identity("8.8.8.8", 80), {})
            get.assert_not_called()


class Orchestration(unittest.TestCase):
    def test_inventory_uses_nmap_ssdp_mdns_and_probes(self):
        with mock.patch.object(L, "_nmap_hosts", return_value=([{"ip": "10.0.0.7"}], ["10.0.0.0/24"])), \
                mock.patch.object(L.D, "neighbors", return_value=[]), \
                mock.patch.object(L.D, "default_routes", return_value=[]), \
                mock.patch.object(L.D, "target", return_value=None), \
                mock.patch.object(L, "ssdp_discover", return_value=[]), \
                mock.patch.object(L, "mdns_discover", return_value=[]), \
                mock.patch.object(L, "_probe_host", return_value=([23], {})):
            rows, notes = L.inventory(seconds=1)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["kind"], "iot")
        self.assertTrue(rows[0]["risk"])
        self.assertEqual(notes, [])

    def test_inventory_adds_the_gateway_even_when_host_discovery_is_empty(self):
        with mock.patch.object(L, "_nmap_hosts", return_value=([], ["10.0.0.0/24"])), \
                mock.patch.object(L.D, "neighbors", return_value=[]), \
                mock.patch.object(L.D, "own_addrs", return_value=set()), \
                mock.patch.object(L.D, "default_routes", return_value=[{"gateway": "10.0.0.1"}]), \
                mock.patch.object(L.D, "target", return_value=None), \
                mock.patch.object(L, "arp_sweep", return_value=[]), \
                mock.patch.object(L, "ssdp_discover", return_value=[]), \
                mock.patch.object(L, "mdns_discover", return_value=[]), \
                mock.patch.object(L, "_probe_host", return_value=([], {})):
            rows, notes = L.inventory(seconds=1)
        self.assertEqual([r["ip"] for r in rows], ["10.0.0.1"])

    def test_render_uses_target_label_when_remote(self):
        with mock.patch.object(L.D, "target", return_value="alice@10.0.0.5"), \
                mock.patch.object(L.D, "hostname", return_value="ignored"):
            text = L.render([])
        self.assertIn("alice@10.0.0.5", text)


class NetworkReport(unittest.TestCase):
    def test_scope_report_includes_the_passive_device_table(self):
        import gnoc_defender as G
        scope = {"host": "testbox", "links": [], "routes": [], "wifi": [], "dns": [], "subnets": [],
                 "gateways": [], "neighbors": [{"ip": "10.0.0.7", "mac": "00:12:fb:aa:bb:cc"}]}
        with mock.patch.object(G, "effective_scope", return_value=scope), \
                mock.patch.object(G, "load_baseline", return_value={}):
            text = G.network_report({"subnets": []})
        self.assertIn("LAN DEVICES", text)
        self.assertIn("Samsung Electronics", text)


class ToolSurface(unittest.TestCase):
    def _rec(self):
        rec = {"ip": "10.0.0.7", "mac": "00:12:fb:aa:bb:cc", "vendor": "Hikvision",
               "kind": "camera", "confidence": "high", "label": "Front Camera", "ports": [23],
               "ssdp": {}, "http": {}, "mdns": {}, "risk": []}
        rec["risk"] = L.device_risks(rec)
        return rec

    def test_lan_devices_show_and_harden_read_state_only(self):
        from gnoc_tools import defend as T
        st = {"lan_devices": [self._rec()], "lan_at": "2026-12-10 20:00"}
        self.assertIn("10.0.0.7", T._lan_devices(st, op="show", target="10.0.0.7"))
        self.assertIn("HOW TO SECURE IT", T._lan_devices(st, op="harden", target="10.0.0.7"))
        self.assertIn("HOW TO SECURE A TV", T._lan_devices(st, op="harden", target="tv"))
        self.assertIn("LAST LAN DEVICE INVENTORY", T._lan_devices(st, op="list"))
        self.assertIn("no LAN device inventory", T._lan_devices({}, op="list"))

    def test_lan_devices_scan_stores_the_inventory_and_alerts(self):
        from gnoc_tools import defend as T
        rows = [self._rec()]
        with mock.patch.object(L, "report", return_value=("INVENTORY TEXT", rows, [])), \
                mock.patch("gnoc_defender.publish",
                           return_value=([{"id": "A-20261210-001"}], {}, None, False)) as publish:
            st = {}
            out = T._lan_devices(st, op="scan", seconds=1, dest=None, prof={})
        self.assertEqual(st["lan_devices"], rows)
        self.assertIn("INVENTORY TEXT", out)
        self.assertIn("device risk alert", out)
        self.assertEqual(publish.call_count, 1)


if __name__ == "__main__":
    unittest.main()
