"""Checks the privacy-label rubric against the ConferenceIE 2026 paper (§4.2)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "iot_inspector"))

import privacy_scoring as ps  # noqa: E402

STATS = dict(flow_count=100, remote_flows=95, local_flows=5, upload_bytes=500_000,
             unique_domains=["a.com"], unique_countries=["Germany"], tracker_domains=[],
             first_flow_ts=1_000_000.0, last_flow_ts=1_000_000.0 + 10 * 3600)

GOOD = dict(data_types=["Environmental"], collection_freq="On-demand", granularity="Coarse",
            access_ctrl="Granular permissions", purpose=["Functional"], third_party=["None"],
            jurisdictions=["EU"], cloud_routing="No", encryption_transit="Yes",
            local_storage="Yes", remote_storage="No", retention="Session only",
            stored_exposure="Encrypted at rest", storage_jurisdiction=["EU"],
            user_access_data="Yes", user_stop_transfer="Yes", user_delete="Yes",
            transparency_reports="Yes", legal_commitments=["None"], certifications=["None"])


class TestRubric(unittest.TestCase):
    def test_grade_table(self):
        for score, g in [(0, "A"), (1, "A"), (2, "B"), (3, "B"), (5, "C"), (6, "D"),
                         (8, "D"), (11, "E"), (14, "F"), (15, "G"), (40, "G")]:
            self.assertEqual(ps.penalty_to_grade(score), g, score)

    def test_average_rounds_half_up(self):
        self.assertEqual(ps.avg_grade("C", "D"), "D")
        self.assertEqual(ps.avg_grade("A", "B", "C", "D"), "C")

    def test_defaults_are_conservative_and_flagged(self):
        g = ps.grade_device(STATS, {})
        self.assertEqual(g["scores"]["storage"], 1 + 3 + 2 + 2)          # D
        self.assertEqual(g["scores"]["control"], 3 + 3 + 3 + 3 + 1)      # F
        self.assertTrue(g["missing"])

    def test_good_fields_add_nothing_to_traffic_disclosure(self):
        g = ps.grade_device(STATS, GOOD)
        self.assertEqual(g["scores"]["disclosure"], g["traffic_only"]["disclosure_score"])
        self.assertEqual(g["traffic_only"]["disclosure_score"], 3)  # 95 % remote
        self.assertEqual(g["scores"]["storage"], 0)
        self.assertEqual(g["scores"]["control"], 0)
        self.assertFalse(g["missing"])

    def test_sensitive_amplification(self):
        f = ps.merged_fields(STATS, {**GOOD, "data_types": ["Audio"], "encryption_transit": "No",
                                     "remote_storage": "Yes", "user_delete": "No"})
        manual, _ = ps.score_disclosure_manual(STATS, f)
        self.assertEqual(manual, (2 + 2) + 10)        # B1 remote+per-type, B4 sensitive
        self.assertEqual(ps.score_storage(f)[0], 5)   # C2 sensitive
        self.assertEqual(ps.score_control(f)[0], 6)   # D3 'No' doubled

    def test_retention_and_legacy_labels(self):
        f = ps.merged_fields(STATS, {**GOOD, "retention": "10+ years"})
        self.assertEqual(f["retention"], "3+ years")
        self.assertEqual(ps.score_storage(f)[0], 5)

    def test_legal_bonus_capped(self):
        f = ps.merged_fields(STATS, {**GOOD, "transparency_reports": "No",
                                     "user_access_data": "No",
                                     "legal_commitments": ["GDPR", "CCPA"],
                                     "certifications": ["ISO 27001", "SOC 2"]})
        self.assertEqual(ps.score_control(f)[0], 2 + 3 - 3)

    def test_on_demand_cross_check(self):
        busy = {**STATS, "flow_count": 1000}   # 100 connections/hour over 10 h
        s, reasons = ps.score_awareness(busy, ps.merged_fields(busy, GOOD))
        self.assertTrue(any("A1-X" in r for r in reasons))
        self.assertEqual(s, 1 + 2)   # >500 connections, contradiction

    def test_unnamed_ips_count_as_destinations(self):
        tuya = {**STATS, "unique_domains": [],
                "remote_ips": {"3.64.85.28": "", "52.28.1.1": "", "3.66.1.1": "", "18.1.1.1": "",
                               "1.2.3.4": "a1.tuyaeu.com"}}
        s, reasons = ps.score_awareness(tuya, ps.merged_fields(tuya, GOOD))
        self.assertEqual(ps.unnamed_ips(tuya), ["18.1.1.1", "3.64.85.28", "3.66.1.1", "52.28.1.1"])
        self.assertIn("4 distinct destinations contacted (0 domains + 4 unnamed IPs) (+1)", reasons)
        self.assertEqual(s, 1)

    def test_measured_encryption(self):
        self.assertEqual(ps.measured_encryption(STATS), "Unknown")      # no port data
        tls = {**STATS, "port_bytes": {"tcp/8886": 900, "tcp/443": 100}}
        self.assertEqual(ps.measured_encryption(tls), "Yes")
        mixed = {**STATS, "port_bytes": {"tcp/443": 700, "tcp/80": 300}}
        self.assertEqual(ps.measured_encryption(mixed), "Partially")
        self.assertEqual(ps.encryption_breakdown(mixed)["plaintext_ports"], ["tcp/80"])
        self.assertEqual(ps.measured_encryption({**STATS, "port_bytes": {"tcp/1883": 9, "tcp/443": 1}}), "No")
        # Measured value is the B4 default; a contradicting declaration is noted, not penalised.
        self.assertEqual(ps.merged_fields(mixed, {})["encryption_transit"], "Partially")
        s, r = ps.score_disclosure_manual(mixed, ps.merged_fields(mixed, GOOD))
        self.assertTrue(any(x.startswith("[B4-X] Declared 'Yes' but traffic measures 'Partially'") for x in r))

    def test_hidden_share(self):
        self.assertIsNone(ps.hidden_share(STATS))
        self.assertEqual(ps.hidden_share({**STATS, "remote_ips": {"a": "", "b": "x.com", "c": "", "d": ""}}), 0.75)

    def test_grade_convergence(self):
        snaps = [dict(ts=h * 3600, overall=g) for h, g in enumerate("DDCDCCCC")]
        c = ps.grade_convergence(snaps)
        self.assertEqual((c["final"], c["changes"], c["hours_to_stable"], c["stable_for_hours"]),
                         ("C", 3, 4.0, 3.0))

    def test_override(self):
        g = ps.grade_device(STATS, {**GOOD, "overrides": {"storage": "G"}})
        self.assertEqual(g["computed"]["storage"], "A")
        self.assertEqual(g["final"]["storage"], "G")


class TestFlowMerge(unittest.TestCase):
    def test_connections_and_countries(self):
        import privacy_labels_page as plp
        dev, gw, lan = "aa", "gw", "bb"

        def row(ts, src, dst, sip, dip, sport, dport, host=None):
            return dict(timestamp=ts, src_mac_address=src, dest_mac_address=dst,
                        src_ip_address=sip, dest_ip_address=dip, src_port=sport,
                        dest_port=dport, protocol="tcp", byte_count=100,
                        src_hostname=None if src == dev else host,
                        dest_hostname=host if src == dev else None)

        rows = [
            row(0, dev, gw, "192.168.1.5", "3.3.3.3", 5000, 443, "x.tuya.com"),
            row(1, gw, dev, "3.3.3.3", "192.168.1.5", 443, 5000, "x.tuya.com"),  # same conn
            row(100, dev, gw, "192.168.1.5", "3.3.3.3", 5000, 443, "x.tuya.com"),  # idle > 60 s
            row(101, dev, lan, "192.168.1.5", "192.168.1.6", 6000, 80),          # local
        ]
        empty = dict(flow_count=0, remote_flows=0, local_flows=0, upload_bytes=0,
                     download_bytes=0, unique_countries=[], unique_domains=[],
                     tracker_domains=[], open_flows={}, first_flow_ts=0.0, last_flow_ts=0.0)
        out = plp.merge_flow_rows(empty, rows, dev, {dev, gw, lan}, 150,
                                  country_of=lambda ip: "Germany", is_tracker=lambda h: False)
        self.assertEqual((out["flow_count"], out["remote_flows"], out["local_flows"]), (3, 2, 1))
        self.assertEqual((out["upload_bytes"], out["download_bytes"]), (300, 100))
        self.assertEqual(out["unique_countries"], ["Germany"])
        self.assertEqual(out["unique_domains"], ["x.tuya.com"])
        self.assertEqual(out["last_flow_ts"], 150)
        self.assertEqual(len(out["open_flows"]), 2)   # pairs seen within 60 s of 150

        # A second merge continues the open connection instead of recounting it.
        out2 = plp.merge_flow_rows(out, [row(160, dev, gw, "192.168.1.5", "3.3.3.3", 5000, 443,
                                             "x.tuya.com")],
                                   dev, {dev, gw, lan}, 300,
                                   country_of=lambda ip: "Germany", is_tracker=lambda h: False)
        self.assertEqual(out2["flow_count"], 3)

    def test_remote_ips_named_later(self):
        import privacy_labels_page as plp
        row = lambda ts, host: dict(timestamp=ts, src_mac_address="aa", dest_mac_address="gw",
                                    src_ip_address="192.168.1.5", dest_ip_address="3.3.3.3",
                                    src_port=1, dest_port=8886, protocol="tcp", byte_count=1,
                                    src_hostname=None, dest_hostname=host)
        empty = dict(flow_count=0, remote_flows=0, local_flows=0, upload_bytes=0,
                     download_bytes=0, unique_countries=[], unique_domains=[],
                     tracker_domains=[], open_flows={}, first_flow_ts=0.0, last_flow_ts=0.0)
        kw = dict(country_of=lambda ip: "", is_tracker=lambda h: False)
        out = plp.merge_flow_rows(empty, [row(0, None)], "aa", {"aa", "gw"}, 10, **kw)
        self.assertEqual(out["remote_ips"], {"3.3.3.3": ""})
        out = plp.merge_flow_rows(out, [row(20, "m1.tuyaeu.com"), row(30, None)], "aa", {"aa", "gw"}, 40, **kw)
        self.assertEqual(out["remote_ips"], {"3.3.3.3": "m1.tuyaeu.com"})   # a later name sticks
        self.assertEqual(out["port_bytes"], {"tcp/8886": 3})

    def test_record_dns_query(self):
        import sqlite3, threading
        import scapy.all as sc
        import libinspector.global_state as gs
        import privacy_labels_page as plp
        conn = sqlite3.connect(":memory:", check_same_thread=False)
        conn.row_factory = sqlite3.Row
        gs.db_conn_and_lock, gs.host_mac_addr = (conn, threading.Lock()), "ho:st"
        plp._SCHEMA_CREATED = False
        q = lambda src, dst: sc.Ether(src=src) / sc.IP(dst=dst) / sc.UDP(dport=53) / sc.DNS(qd=sc.DNSQR(qname="x.com"))
        for p in (q("nest", "8.8.8.8"), q("nest", "8.8.8.8"), q("nest", "192.168.137.1"),
                  q("ho:st", "8.8.8.8"),                                   # forwarded copy: ignored
                  sc.Ether(src="nest") / sc.IP(dst="8.8.8.8") / sc.UDP(sport=53, dport=5000) / sc.DNS(qr=1)):
            plp.record_dns_query(p)
        ev = plp.dns_evidence("nest", {"remote_ips": {"8.8.4.4": ""}})
        self.assertEqual(ev["resolvers"], {"8.8.8.8": 2, "192.168.137.1": 1})
        self.assertEqual(ev["public"], {"8.8.8.8": 2})
        self.assertEqual((ev["encrypted_dns"], ev["n_public_resolvers"]), (["8.8.4.4"], 2))

    def test_ptr_provider(self):
        import privacy_labels_page as plp
        self.assertEqual(plp.ptr_provider("ec2-3-64-85-28.eu-central-1.compute.amazonaws.com"),
                         "amazonaws.com")
        self.assertEqual(plp.ptr_provider("server-1.cache.bbc.co.uk."), "bbc.co.uk")
        self.assertEqual(plp.ptr_provider("fra16s56-in-f14.1e100.net"), "1e100.net")


if __name__ == "__main__":
    unittest.main()
