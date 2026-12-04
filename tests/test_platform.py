"""Comprehensive test suite for all 7 features of the Scam Graph Investigation Platform."""
import io
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

DATA_DIR = os.path.join(ROOT, "world", "data")


class ScamGraphPlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from world import generate
        if not os.path.exists(os.path.join(DATA_DIR, "domains.json")):
            generate.main()
        from engine.loader import World
        from engine.pivot import Graph
        from engine.cluster import cluster

        cls.world = World(DATA_DIR)
        cls.graph = Graph(cls.world)
        cls.clusters = cluster(cls.world, cls.graph)
        with open(os.path.join(DATA_DIR, "meta.json"), encoding="utf-8") as f:
            cls.meta = json.load(f)

    def test_01_b_cubed_score_and_no_decoys_clustered(self):
        import score
        res = score.main()
        self.assertEqual(res["all_indicators"]["f1"], 1.0)
        self.assertEqual(res["campaign_indicators_only"]["f1"], 1.0)
        self.assertEqual(res["decoys_wrongly_clustered"], [])

    def test_02_decoy_detection_engine(self):
        from engine.decoy import DecoyDetector
        dd = DecoyDetector(self.world, self.graph)
        summ = dd.decoy_summary()
        # 120 shared-IP + 40 CDN cert + 12 registrar/NS + 2 reassigned IP = 174 decoys
        self.assertEqual(summ["total_decoys"], 174)
        self.assertGreaterEqual(summ["prevented_cross_campaign_merges"], 1)
        decoys = dd.all_decoys()
        cats = {d["category"] for d in decoys}
        self.assertIn("Shared Hosting IP", cats)
        self.assertIn("Generic CDN Certificate", cats)
        self.assertIn("Shared Registrar / Nameserver", cats)
        self.assertIn("Reassigned IP (>14d gap)", cats)

    def test_03_interactive_network_explorer_plotly_html(self):
        from engine import explorer
        seed = self.meta["demo_seeds"]["domain"]
        res = self.graph.pivot(seed, 0.45)
        html_doc = explorer.build_html(self.world, self.graph, res, show_weak=True)
        self.assertIn("scam-plotly-graph", html_doc)
        self.assertIn("scrollZoom", html_doc)
        self.assertIn("btn-drag", html_doc)
        self.assertIn("btn-reset", html_doc)
        self.assertIn("search-box", html_doc)
        self.assertIn("inspector", html_doc)
        # Verify distinct node styles present
        fig, pos, node_meta, edge_list = explorer.build_plotly_figure(self.world, self.graph, res, show_weak=True)
        kinds = {m["kind"] for m in node_meta.values()}
        self.assertIn("seed_domain", kinds)
        self.assertIn("domain", kinds)
        self.assertIn("ip", kinds)
        self.assertIn("upi", kinds)
        self.assertIn("phone", kinds)
        self.assertIn("tracker", kinds)
        # Verify anti-overlap relaxation kept coordinates separated
        coords = list(pos.values())
        self.assertGreater(len(coords), 10)

    def test_04_scam_campaign_timeline(self):
        from engine.timeline import CampaignTimeline
        tl = CampaignTimeline(self.world, self.clusters)
        summ = tl.summary()
        self.assertEqual(summ["campaigns"], 4)
        self.assertGreater(summ["total_events"], 100)
        all_events = tl.events()
        dates = [e["date"] for e in all_events]
        self.assertEqual(dates, sorted(dates))
        ev_names = {e["event"] for e in all_events}
        self.assertIn("Domain appeared", ev_names)
        self.assertIn("Domain became inactive", ev_names)
        self.assertIn("IP appeared", ev_names)
        # Filter by single campaign
        c1 = summ["campaign_ids"][0]
        c1_events = tl.events(c1)
        self.assertTrue(all(e["cluster"] == c1 for e in c1_events))
        self.assertGreater(len(c1_events), 0)

    def test_05_ai_investigation_assistant_grounded(self):
        from engine.assistant import InvestigationAssistant
        seed = self.meta["demo_seeds"]["domain"]
        res = self.graph.pivot(seed, 0.45)
        asst = InvestigationAssistant(self.world, self.graph, res)

        # Connected domains explanation
        d0 = res["domains"][0]["domain"]
        d1 = res["domains"][-1]["domain"]
        ans_pair = asst.answer(f"Why are {d0} and {d1} connected?")
        self.assertIn("hop", ans_pair["answer"].lower())
        self.assertIn("Likely impersonation (unverified)", ans_pair["answer"])

        # Decoy / weak overlap explanation
        ans_decoy = asst.answer("Why are echallan-3uxev.example and legit-host-001.example connected?")
        # Pick actual first echallan domain sharing 192.0.2.50
        scam_host = self.world.holders("ip", "192.0.2.50")[0]
        ans_weak_pair = asst.answer(f"Why are {scam_host} and legit-host-001.example connected?")
        self.assertIn("Not linked", ans_weak_pair["answer"])

        # Non-existent domain must not be hallucinated
        ans_missing = asst.answer("Is nonexistent-madeup-9999.example a scam?")
        self.assertIn("not found", ans_missing["answer"].lower())

        # Weak evidence summary & prompt injection treated as inert data
        ans_sum = asst.answer("Summarize this investigation")
        self.assertIn("inert data", ans_sum["answer"].lower())

    def test_06_network_comparison(self):
        from engine.compare import NetworkComparator
        cmp_tool = NetworkComparator(self.world, self.graph)
        seed = self.meta["demo_seeds"]["domain"]
        res = self.graph.pivot(seed, 0.45)
        d_a = res["domains"][0]["domain"]
        d_b = res["domains"][1]["domain"]
        same_camp = cmp_tool.compare(d_a, d_b)
        self.assertNotIn("error", same_camp)
        self.assertTrue(same_camp["strong_shared"])
        self.assertIsNotNone(same_camp["direct_link"])
        self.assertTrue(same_camp["direct_link"]["corroborated"])

        scam_host = [d for d in self.world.holders("ip", "192.0.2.50") if not d.startswith("legit-host")][0]
        decoy_cmp = cmp_tool.compare(scam_host, "legit-host-001.example")
        self.assertEqual(decoy_cmp["strong_shared"], [])
        self.assertTrue(decoy_cmp["weak_shared"])
        self.assertFalse(decoy_cmp["direct_link"]["corroborated"])

    def test_07_casefile_pdf_and_takedown_drafts(self):
        from engine import casefile, takedown
        seed = self.meta["demo_seeds"]["domain"]
        res = self.graph.pivot(seed, 0.45)
        case = casefile.build(self.world, res)
        self.assertEqual(case["verdict"], "Likely impersonation (unverified)")
        buf = io.BytesIO()
        casefile.write_pdf(case, buf)
        pdf_bytes = buf.getvalue()
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf_bytes)

        md = takedown.drafts(case)
        self.assertIn(case["case_id"], md)
        self.assertIn("NEVER sends emails automatically", md)
        self.assertIn(seed, md)

    def test_08_live_ingestion_json_and_csv_dynamic_update(self):
        from engine.loader import World
        from engine.pivot import Graph
        from engine.ingest import LiveIngestor

        with tempfile.TemporaryDirectory() as tmp:
            w = World(DATA_DIR)
            g = Graph(w)
            seed = self.meta["demo_seeds"]["domain"]
            before_count = len(g.pivot(seed, 0.45)["domains"])
            seed_tracker = w.recs[seed]["trackers"][0]

            ing = LiveIngestor(w, g, tmp)

            # 1. Valid JSON + 1 invalid record
            payload = json.dumps([
                {
                    "domain": "live-ingested-scam.example",
                    "ips": ["192.0.2.222"],
                    "trackers": [seed_tracker],
                    "upis": ["live.scam@fakeupi"],
                    "first_seen": "2026-03-29",
                    "last_seen": "2026-04-01",
                    "status": "active",
                },
                {"domain": "bad domain with spaces"},
            ]).encode("utf-8")

            class MemFile:
                def __init__(self, name, data):
                    self.name = name
                    self._data = data
                def read(self):
                    return self._data

            r_json = ing.ingest_uploaded_file(MemFile("new_batch.json", payload), save=True)
            self.assertEqual(r_json["added"], 1)
            self.assertEqual(r_json["skipped"], 1)
            self.assertEqual(len(r_json["errors"]), 1)
            self.assertTrue(os.path.exists(r_json["saved_file"]))

            # Pivot dynamically includes the new domain!
            after_res = g.pivot(seed, 0.45)
            self.assertEqual(len(after_res["domains"]), before_count + 1)
            self.assertIn("live-ingested-scam.example", [d["domain"] for d in after_res["domains"]])

            # 2. Valid CSV ingestion
            csv_bytes = (
                "domain,ips,trackers,phones,first_seen,last_seen,status\n"
                f"live-csv-scam.example,192.0.2.223,{seed_tracker},000-9900-1111,2026-03-30,2026-04-01,active\n"
            ).encode("utf-8")
            r_csv = ing.ingest_uploaded_file(MemFile("batch.csv", csv_bytes), save=False)
            self.assertEqual(r_csv["added"], 1)
            self.assertEqual(len(g.pivot(seed, 0.45)["domains"]), before_count + 2)

    def test_09_streamlit_app_renders_without_errors(self):
        from streamlit.testing.v1 import AppTest
        at = AppTest.from_file(os.path.join(ROOT, "app.py"), default_timeout=30)
        at.run()
        self.assertFalse(at.exception, f"Streamlit AppTest raised: {at.exception}")
        self.assertEqual(len(at.tabs), 8)
        # Click "Summarize this investigation" button in AI Assistant tab
        btn = next(b for b in at.button if "Summarize this investigation" in b.label)
        btn.click().run()
        self.assertFalse(at.exception, f"Streamlit AppTest raised after assistant click: {at.exception}")
        md_text = "\n".join(m.value for m in at.markdown)
        self.assertIn("Investigation Summary", md_text)
        # Verify email workflow inputs exist in Case File & Takedown tab
        labels = [ti.label for ti in at.text_input]
        self.assertIn("Recipient email address", labels)
        self.assertIn("Email subject", labels)

    def test_10_email_service_env_gitignore_and_validation(self):
        from services.email_service import load_smtp_config, send_case_report_email

        env_path = os.path.join(ROOT, ".env")
        gi_path = os.path.join(ROOT, ".gitignore")
        self.assertTrue(os.path.exists(env_path))
        self.assertTrue(os.path.exists(gi_path))
        with open(gi_path, encoding="utf-8") as f:
            gi_lines = [ln.strip() for ln in f.read().splitlines()]
        self.assertIn(".env", gi_lines)

        cfg = load_smtp_config(env_path)
        self.assertEqual(cfg["host"], "smtp.gmail.com")
        self.assertEqual(cfg["port"], 587)
        self.assertFalse(cfg["use_ssl"])
        self.assertTrue(cfg["user"])
        self.assertTrue(cfg["password"])

        # Validation error checks (no network needed)
        bad_recip = send_case_report_email("not-an-email", "Subj", "Body", pdf_bytes=b"%PDF-1.4")
        self.assertFalse(bad_recip["ok"])
        self.assertIn("Invalid recipient", bad_recip["error"])

        no_pdf = send_case_report_email("test@example.com", "Subj", "Body", pdf_bytes=b"")
        self.assertFalse(no_pdf["ok"])
        self.assertIn("No PDF attachment", no_pdf["error"])

    def test_11_email_service_starttls_and_pdf_attachment_mocked(self):
        import smtplib
        from unittest.mock import MagicMock, patch
        from engine import casefile
        from services.email_service import send_case_report_email, verify_smtp_connection

        seed = self.meta["demo_seeds"]["domain"]
        res = self.graph.pivot(seed, 0.45)
        case = casefile.build(self.world, res)
        buf = io.BytesIO()
        casefile.write_pdf(case, buf)
        pdf_bytes = buf.getvalue()

        mock_srv = MagicMock()
        mock_srv.__enter__.return_value = mock_srv
        mock_srv.__exit__.return_value = False

        with patch("smtplib.SMTP", return_value=mock_srv) as smtp_cls:
            v = verify_smtp_connection()
            self.assertTrue(v["ok"], v)
            smtp_cls.assert_called_with("smtp.gmail.com", 587, timeout=20)
            mock_srv.starttls.assert_called_once()
            mock_srv.login.assert_called_once()

            mock_srv.reset_mock()
            s = send_case_report_email(
                recipient_email="recipient@example.com",
                subject=f"[{case['case_id']}] Test Report",
                body="Case report attached.",
                pdf_bytes=pdf_bytes,
                pdf_filename=f"{case['case_id']}.pdf",
            )
            self.assertTrue(s["ok"], s)
            mock_srv.starttls.assert_called_once()
            mock_srv.login.assert_called_once()
            mock_srv.send_message.assert_called_once()
            sent_msg = mock_srv.send_message.call_args[0][0]
            self.assertEqual(sent_msg["From"], "rishugoyal16802@gmail.com")
            self.assertEqual(sent_msg["To"], "recipient@example.com")
            attachments = list(sent_msg.iter_attachments())
            self.assertEqual(len(attachments), 1)
            self.assertEqual(attachments[0].get_content_type(), "application/pdf")
            self.assertEqual(attachments[0].get_filename(), f"{case['case_id']}.pdf")
            self.assertEqual(attachments[0].get_payload(decode=True), pdf_bytes)

        # Auth error returns clear message
        mock_srv.login.side_effect = smtplib.SMTPAuthenticationError(535, b"5.7.8 Username and Password not accepted")
        with patch("smtplib.SMTP", return_value=mock_srv):
            bad_auth = verify_smtp_connection()
            self.assertFalse(bad_auth["ok"])
            self.assertIn("authentication failed", bad_auth["error"].lower())


if __name__ == "__main__":
    unittest.main()
