import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import meta_capi_audit as m  # noqa: E402

FIX = os.path.join(ROOT, "fixtures")
HASH_A = "a1b2c3d4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f809"


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return m.parse_text(fh.read())


def codes(report, severity=None):
    return {f["code"] for f in report["findings"] if severity is None or f["severity"] == severity}


def run_cli(*args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "meta_capi_audit.py"), *args],
                          capture_output=True, text=True, cwd=ROOT)


class CleanFixtureTests(unittest.TestCase):
    def test_clean_fixture_has_no_errors_or_warnings(self):
        r = m.audit(load("clean_paired_events.json"), ["AED", "SAR"])
        self.assertEqual(r["summary"]["errors"], 0, r["findings"])
        self.assertEqual(r["summary"]["warnings"], 0, r["findings"])

    def test_clean_fixture_pairs_both_events(self):
        r = m.audit(load("clean_paired_events.json"))
        self.assertEqual(r["deduplication"]["paired"], 2)
        self.assertEqual(r["events"], {"total": 4, "pixel": 2, "capi": 2})

    def test_coverage_counts(self):
        r = m.audit(load("clean_paired_events.json"))
        cov = r["capi_parameter_coverage"]
        self.assertEqual(cov["em"]["events_with_parameter"], 2)
        self.assertEqual(cov["fbc"]["events_with_parameter"], 1)


class ProblemFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = m.audit(load("problem_events.json"), ["AED"])
        cls.codes = codes(cls.r)

    def test_dedup_event_id_mismatch_for_same_order(self):
        self.assertIn("DEDUP_EVENT_ID_MISMATCH", self.codes)

    def test_missing_event_id(self):
        self.assertIn("EVENT_ID_MISSING", self.codes)

    def test_placeholder_event_id(self):
        self.assertIn("EVENT_ID_PLACEHOLDER", self.codes)

    def test_event_name_case(self):
        self.assertIn("EVENT_NAME_CASE", self.codes)

    def test_plaintext_email(self):
        self.assertIn("EMAIL_PLAINTEXT", self.codes)
        self.assertIn("PII_NOT_HASHED", self.codes)

    def test_missing_action_source(self):
        self.assertIn("ACTION_SOURCE_MISSING", self.codes)

    def test_milliseconds_event_time(self):
        self.assertIn("EVENT_TIME_MILLISECONDS", self.codes)

    def test_duplicate_in_channel_and_order_twice(self):
        self.assertIn("DUPLICATE_EVENT_IN_CHANNEL", self.codes)
        self.assertIn("PURCHASE_ORDER_SENT_TWICE", self.codes)

    def test_purchase_value_and_currency(self):
        for c in ("PURCHASE_VALUE_ZERO", "PURCHASE_CURRENCY_CASE", "PURCHASE_CURRENCY_MISSING",
                  "PURCHASE_CURRENCY_UNEXPECTED", "PAIR_VALUE_MISMATCH", "PAIR_CURRENCY_MISMATCH",
                  "PAIR_CONTENT_IDS_MISMATCH"):
            self.assertIn(c, self.codes)

    def test_utm_hygiene(self):
        for c in ("UTM_KEY_CASE", "UTM_DUPLICATE_KEY", "UTM_SPACES", "UTM_MEDIUM_MISSING", "URL_NOT_HTTPS"):
            self.assertIn(c, self.codes)

    def test_low_emq_coverage(self):
        self.assertIn("EMQ_NO_EMAIL_OR_PHONE", self.codes)
        self.assertIn("EMQ_LOW_COVERAGE", self.codes)


class InputShapeTests(unittest.TestCase):
    def test_capi_request_body(self):
        evs = m.parse_text(json.dumps({"data": [{"event_name": "Lead", "event_id": "lead-001"}]}))
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].channel, "capi")

    def test_array_with_channel_field(self):
        evs = m.parse_text(json.dumps([
            {"channel": "browser", "event_name": "Lead", "event_id": "lead-001"},
            {"channel": "server", "event_name": "Lead", "event_id": "lead-001"},
        ]))
        self.assertEqual([e.channel for e in evs], ["pixel", "capi"])
        self.assertEqual(m.audit(evs)["deduplication"]["paired"], 1)

    def test_json_lines(self):
        text = '{"channel": "pixel", "event_name": "Purchase", "event_id": "p-123456"}\n' \
               '{"channel": "capi", "event_name": "Purchase", "event_id": "p-123456"}\n'
        evs = m.parse_text(text)
        self.assertEqual(len(evs), 2)

    def test_pixel_eventid_camel_case(self):
        evs = m.load_events({"pixel": [{"event": "Purchase", "eventID": "abc-123456"}], "capi": []})
        self.assertEqual(evs[0].event_id, "abc-123456")
        self.assertEqual(evs[0].name, "Purchase")

    def test_invalid_json_raises(self):
        with self.assertRaises(ValueError):
            m.parse_text("{not json")


class PairingTests(unittest.TestCase):
    def test_name_mismatch_same_id(self):
        evs = m.load_events({
            "pixel": [{"event_name": "Purchase", "event_id": "shared-1", "custom_data": {"value": 10, "currency": "AED"}}],
            "capi": [{"event_name": "purchase", "event_id": "shared-1", "action_source": "website", "event_time": 1798301100,
                      "custom_data": {"value": 10, "currency": "AED"}}],
        })
        self.assertIn("DEDUP_NAME_MISMATCH", codes(m.audit(evs)))

    def test_pixel_only_conversion_warns(self):
        evs = m.load_events({
            "pixel": [{"event_name": "AddToCart", "event_id": "atc-000001"}],
            "capi": [{"event_name": "PageView", "event_id": "pv-0000001", "action_source": "website", "event_time": 1}],
        })
        self.assertIn("PIXEL_EVENT_WITHOUT_SERVER", codes(m.audit(evs), "warning"))

    def test_single_channel_input_is_info(self):
        evs = m.load_events({"data": [{"event_name": "Purchase", "event_id": "p-000001", "action_source": "website",
                                       "event_time": 1798301100, "user_data": {"em": [HASH_A]},
                                       "custom_data": {"value": 5, "currency": "AED"}}]})
        self.assertIn("SINGLE_CHANNEL_INPUT", codes(m.audit(evs), "info"))

    def test_outside_48h_window(self):
        evs = m.load_events({
            "pixel": [{"event_name": "Lead", "event_id": "lead-777777", "event_time": 1798301100}],
            "capi": [{"event_name": "Lead", "event_id": "lead-777777", "event_time": 1798301100 + 49 * 3600,
                      "action_source": "website"}],
        })
        self.assertIn("DEDUP_OUTSIDE_WINDOW", codes(m.audit(evs)))

    def test_hash_helper(self):
        import hashlib
        self.assertEqual(m.sha256_normalised("  User@Example.AE "),
                         hashlib.sha256(b"user@example.ae").hexdigest())
        self.assertEqual(m.sha256_normalised("+971 50 123 4567", "ph"),
                         hashlib.sha256(b"971501234567").hexdigest())


class CliTests(unittest.TestCase):
    def test_cli_clean_exit_zero(self):
        p = run_cli("fixtures/clean_paired_events.json", "--currencies", "AED,SAR")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("2 paired", p.stdout)

    def test_cli_problem_exit_one_json(self):
        p = run_cli("fixtures/problem_events.json", "--json")
        self.assertEqual(p.returncode, 1)
        data = json.loads(p.stdout)
        self.assertGreater(data["summary"]["errors"], 0)

    def test_cli_separate_pixel_and_capi_files(self):
        with open(os.path.join(FIX, "clean_paired_events.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "pixel.json"), os.path.join(d, "capi.json")
            with open(a, "w") as fh:
                json.dump(data["pixel"], fh)
            with open(b, "w") as fh:
                json.dump({"data": data["capi"]}, fh)
            p = run_cli("--pixel", a, "--capi", b, "--json")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(json.loads(p.stdout)["deduplication"]["paired"], 2)

    def test_cli_missing_file_exit_two(self):
        p = run_cli("fixtures/does-not-exist.json")
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
