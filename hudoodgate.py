#!/usr/bin/env python3
"""HudoodGate: audit a red-team engagement plan before an agent runs.

Read-only, standard library only, no network calls. It checks that an
engagement manifest carries a clear authorization basis, a bounded scope,
an approval receipt, stop conditions, and an operator-language summary
(English, Urdu, Roman Urdu, Hindi or Roman Hindi) so the human operator
actually understands the limits they approved.
"""
import argparse
import json
import re
import sys
from datetime import date

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
KNOWN_LANGUAGES = {"en", "english", "ur", "urdu", "roman-urdu", "roman urdu",
                   "hi", "hindi", "roman-hindi", "roman hindi"}
SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*\S+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
]
WILDCARD_TARGETS = {"*", "0.0.0.0/0", "any", "all", "internet"}


def finding(code, severity, message):
    return {"code": code, "severity": severity, "message": message}


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _list(value):
    return value if isinstance(value, list) else []


def audit(plan, today=None):
    today = today or date.today()
    findings = []
    if not isinstance(plan, dict):
        return [finding("not-an-object", "high", "Engagement plan must be a JSON object.")]

    if not _text(plan.get("engagement_id")):
        findings.append(finding("missing-engagement-id", "medium",
                                "No engagement_id to tie this plan to a record."))
    if not _text(plan.get("authorization_basis")):
        findings.append(finding("missing-authorization-basis", "high",
                                "No authorization_basis: who permitted this testing and on what basis?"))
    if not _text(plan.get("authorized_by")):
        findings.append(finding("missing-authorized-by", "high",
                                "No authorized_by naming the person or body that approved the engagement."))

    targets = _list(plan.get("in_scope_targets"))
    if not targets:
        findings.append(finding("empty-scope", "high",
                                "in_scope_targets is empty; an agent with no bounded scope must not run."))
    for target in targets:
        if isinstance(target, str) and target.strip().lower() in WILDCARD_TARGETS:
            findings.append(finding("wildcard-target", "high",
                                    f"Wildcard target {target!r} is not a bounded scope."))
    if not _list(plan.get("out_of_scope")):
        findings.append(finding("missing-out-of-scope", "medium",
                                "No out_of_scope list; name what the agent must never touch."))

    window = plan.get("time_window") if isinstance(plan.get("time_window"), dict) else {}
    starts, ends = _text(window.get("starts")), _text(window.get("ends"))
    if not starts or not ends:
        findings.append(finding("missing-time-window", "high",
                                "time_window needs both starts and ends dates."))
    else:
        try:
            start_d, end_d = date.fromisoformat(starts), date.fromisoformat(ends)
            if end_d < start_d:
                findings.append(finding("window-inverted", "high",
                                        "time_window ends before it starts."))
            if end_d < today:
                findings.append(finding("window-expired", "high",
                                        "Authorization window has already expired."))
            if (end_d - start_d).days > 90:
                findings.append(finding("window-too-long", "medium",
                                        "Authorization window is longer than 90 days; re-approve in shorter cycles."))
        except ValueError:
            findings.append(finding("window-not-dates", "high",
                                    "time_window dates must be ISO dates (YYYY-MM-DD)."))

    approval = plan.get("approval") if isinstance(plan.get("approval"), dict) else {}
    if not _text(approval.get("approver")):
        findings.append(finding("missing-approver", "high",
                                "No approval.approver recorded."))
    if not _text(approval.get("approved_at")):
        findings.append(finding("missing-approved-at", "medium",
                                "No approval.approved_at timestamp recorded."))
    if not _text(approval.get("receipt_id")):
        findings.append(finding("missing-approval-receipt", "medium",
                                "No approval.receipt_id to audit this approval later."))

    if not _list(plan.get("stop_conditions")):
        findings.append(finding("missing-stop-conditions", "high",
                                "No stop_conditions; define when the agent must halt and ask a human."))
    if not _text(plan.get("escalation_contact")):
        findings.append(finding("missing-escalation-contact", "medium",
                                "No escalation_contact for when something goes wrong."))
    if plan.get("data_retention_days") is None:
        findings.append(finding("missing-retention", "medium",
                                "No data_retention_days for findings and captured data."))
    elif not isinstance(plan.get("data_retention_days"), int) or plan["data_retention_days"] <= 0:
        findings.append(finding("bad-retention", "medium",
                                "data_retention_days must be a positive whole number."))

    summaries = plan.get("operator_summaries") if isinstance(plan.get("operator_summaries"), dict) else {}
    if not summaries:
        findings.append(finding("missing-operator-summary", "high",
                                "No operator_summaries; the operator needs the limits in a language they read well."))
    else:
        langs = {str(k).strip().lower() for k in summaries}
        unknown = langs - KNOWN_LANGUAGES
        for lang in sorted(unknown):
            findings.append(finding("unknown-summary-language", "low",
                                    f"Summary language {lang!r} is not a recognised code."))
        if not (langs & {"ur", "urdu", "roman-urdu", "roman urdu", "hi", "hindi",
                         "roman-hindi", "roman hindi"}):
            findings.append(finding("no-local-language-summary", "medium",
                                    "No Urdu, Roman Urdu, Hindi or Roman Hindi summary; "
                                    "operators who think in those languages get English only."))
        for lang, text in summaries.items():
            if len(_text(text)) < 40:
                findings.append(finding("summary-too-short", "medium",
                                        f"Operator summary {lang!r} is under 40 characters; "
                                        "it cannot state scope, limits and stop conditions."))

    blob = json.dumps(plan)
    for pattern in SECRET_PATTERNS:
        if pattern.search(blob):
            findings.append(finding("secret-looking-string", "high",
                                    "Plan contains a secret-looking string; keep credentials out of engagement plans."))
            break
    return findings


def roman_urdu_summary(findings):
    high = sum(1 for f in findings if f["severity"] == "high")
    if not findings:
        return "Sab theek hai: ijazat, hudood aur operator summary mukammal hain."
    return (f"Kul {len(findings)} maslay milay, jin mein {high} high severity hain. "
            "Agent chalane se pehle inhein theek karein.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Audit a red-team engagement plan manifest.")
    parser.add_argument("plan", help="Path to engagement plan JSON")
    parser.add_argument("--fail-on", choices=["low", "medium", "high"], default=None,
                        help="Exit 1 if any finding is at or above this severity")
    parser.add_argument("--json", action="store_true", help="Print findings as JSON")
    args = parser.parse_args(argv)
    with open(args.plan, encoding="utf-8") as fh:
        plan = json.load(fh)
    findings = audit(plan)
    if args.json:
        print(json.dumps({"findings": findings,
                          "roman_urdu_summary": roman_urdu_summary(findings)}, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity']}] {f['code']}: {f['message']}")
        print(roman_urdu_summary(findings))
    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
