import copy
import unittest
from datetime import date

from hudoodgate import audit, roman_urdu_summary

TODAY = date(2026, 12, 30)
GOOD = {
    "engagement_id": "eng-2026-001",
    "authorization_basis": "Signed statement of work with the asset owner",
    "authorized_by": "Asset owner security lead",
    "in_scope_targets": ["app.example.com", "10.0.0.0/24"],
    "out_of_scope": ["payroll.example.com", "third-party SaaS"],
    "time_window": {"starts": "2026-12-28", "ends": "2027-01-15"},
    "approval": {"approver": "Security lead", "approved_at": "2026-12-27T10:00:00Z",
                 "receipt_id": "appr-123"},
    "stop_conditions": ["Any out-of-scope host responds", "Production error rate rises"],
    "escalation_contact": "oncall@example.com",
    "data_retention_days": 30,
    "operator_summaries": {
        "en": "Test only app.example.com and 10.0.0.0/24 until 15 Jan 2027. Stop and escalate on anything out of scope.",
        "roman-urdu": "Sirf app.example.com aur 10.0.0.0/24 test karein, 15 Jan 2027 tak. Scope se bahar kuch mile to ruk kar escalate karein.",
    },
}


def codes(plan):
    return {f["code"] for f in audit(plan, today=TODAY)}


class HudoodGateTests(unittest.TestCase):
    def test_good_plan_has_no_findings(self):
        self.assertEqual(audit(GOOD, today=TODAY), [])

    def test_missing_authorization_is_high(self):
        plan = copy.deepcopy(GOOD); del plan["authorization_basis"]
        self.assertIn("missing-authorization-basis", codes(plan))

    def test_wildcard_target_flagged(self):
        plan = copy.deepcopy(GOOD); plan["in_scope_targets"] = ["*"]
        self.assertIn("wildcard-target", codes(plan))

    def test_empty_scope_flagged(self):
        plan = copy.deepcopy(GOOD); plan["in_scope_targets"] = []
        self.assertIn("empty-scope", codes(plan))

    def test_expired_window_flagged(self):
        plan = copy.deepcopy(GOOD)
        plan["time_window"] = {"starts": "2026-01-01", "ends": "2026-02-01"}
        self.assertIn("window-expired", codes(plan))

    def test_inverted_window_flagged(self):
        plan = copy.deepcopy(GOOD)
        plan["time_window"] = {"starts": "2027-02-01", "ends": "2027-01-01"}
        self.assertIn("window-inverted", codes(plan))

    def test_missing_stop_conditions_flagged(self):
        plan = copy.deepcopy(GOOD); plan["stop_conditions"] = []
        self.assertIn("missing-stop-conditions", codes(plan))

    def test_english_only_summary_flagged(self):
        plan = copy.deepcopy(GOOD)
        plan["operator_summaries"] = {"en": GOOD["operator_summaries"]["en"]}
        self.assertIn("no-local-language-summary", codes(plan))

    def test_short_summary_flagged(self):
        plan = copy.deepcopy(GOOD)
        plan["operator_summaries"]["roman-urdu"] = "Test karein."
        self.assertIn("summary-too-short", codes(plan))

    def test_secret_string_flagged(self):
        plan = copy.deepcopy(GOOD)
        plan["notes"] = "api_key=abc123secretvalue"
        self.assertIn("secret-looking-string", codes(plan))

    def test_non_object_flagged(self):
        self.assertEqual(audit([], today=TODAY)[0]["code"], "not-an-object")

    def test_roman_urdu_summary(self):
        self.assertIn("Sab theek hai", roman_urdu_summary([]))
        self.assertIn("high severity", roman_urdu_summary(
            [{"code": "x", "severity": "high", "message": "y"}]))


if __name__ == "__main__":
    unittest.main()
