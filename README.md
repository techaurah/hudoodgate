# HudoodGate

A read-only auditor for red-team engagement plans, built by [TechAura](https://techaurah.com).

Autonomous security agents are only as safe as the engagement plan a human approved. HudoodGate (hudood means boundaries) checks that plan before an agent runs: is there a named authorization basis, a bounded scope, an approval receipt, stop conditions, and an operator summary in a language the operator actually reads well, including Urdu, Roman Urdu, Hindi and Roman Hindi alongside English?

It is original TechAura code, standard library Python only, no network calls, and it never touches a target. It audits the paperwork, not the network.

## Usage

```bash
python hudoodgate.py examples/good-plan.json --fail-on high
python hudoodgate.py examples/risky-plan.json --json
```

Exit code is 1 when `--fail-on` is set and a finding at or above that severity exists, so it drops straight into CI as a preflight gate.

## What it checks

- Authorization basis and who authorized the engagement
- Bounded in-scope targets, wildcard targets rejected, out-of-scope list present
- Time window present, valid, not expired, not inverted, not longer than 90 days
- Approval approver, timestamp and receipt id
- Stop conditions and an escalation contact
- Data retention period for findings
- Operator summaries present, long enough to state the limits, with at least one Urdu, Roman Urdu, Hindi or Roman Hindi summary so local-language operators are not left with English only
- Secret-looking strings kept out of the plan

Every run ends with a Roman Urdu summary line.

## Why

Trending autonomous red-team agents already enforce rules of engagement in code, and some already offer Hindi as a response language. Urdu and Roman Urdu are still missing in that space. An operator who thinks in Roman Urdu should be able to read the exact limits they approved, in their own words, before an agent starts. HudoodGate is a small, honest step in that direction: check the plan, in the operator language, before anything runs.

## Tests

```bash
python -m unittest -v
```

CI runs on Ubuntu and Windows with Python 3.10 and 3.12.

## Licence

MIT. See [LICENSE](LICENSE).
