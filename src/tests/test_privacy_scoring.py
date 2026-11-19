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


if __name__ == "__main__":
    unittest.main()
