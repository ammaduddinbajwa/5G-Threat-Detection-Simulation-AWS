"""Validate rule parsing and independently labelled synthetic case outcomes."""
import argparse
import importlib.metadata
import json
from pathlib import Path
import platform
from detect import ROOT, load_rules, read_jsonl, alerts_for_event
from enrich import enrich

def run():
    rules = load_rules()
    assets = json.loads((ROOT / 'fixtures/assets.json').read_text())
    watchlist = json.loads((ROOT / 'fixtures/local_watchlist.json').read_text())
    cases = list(read_jsonl(ROOT / 'fixtures/cases.jsonl'))
    rows, alerts, issues = [], [], []
    seen=set()
    for case in cases:
        if case['case_id'] in seen:
            raise ValueError('Duplicate fixture case ID')
        seen.add(case['case_id'])
        matches = alerts_for_event(case['event'], rules)  # No labels passed to detector.
        actual = sorted(a['rule_id'] for a in matches)
        expected = sorted(case['expected_rule_ids'])
        passed = actual == expected
        if not passed:
            issues.append(case['case_id'])
        rows.append(dict(case_id=case['case_id'], scenario_kind=case['scenario_kind'], expected=expected, actual=actual, passed=passed))
        alerts.extend(enrich(a, assets, watchlist) for a in matches)
    summary = {
        'validation_scope': 'pySigma parse + offline AST evaluation on synthetic cases; not live SIEM validation',
        'rule_count': len(rules), 'fixture_cases': len(cases), 'rule_event_comparisons': len(rules)*len(cases),
        'case_expectations_passed': sum(r['passed'] for r in rows), 'case_expectations_failed': len(issues),
        'matched_alerts': len(alerts),
        'benign_matching_cases': sum(c['scenario_kind']=='benign_matching_context' and bool(c['expected_rule_ids']) for c in cases),
        'python': platform.python_version(), 'pysigma': importlib.metadata.version('pysigma'),
        'results': rows,
    }
    return summary, alerts

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write-evidence', action='store_true')
    args=parser.parse_args()
    summary, alerts=run()
    if args.write_evidence:
        evidence=ROOT/'evidence';evidence.mkdir(exist_ok=True)
        (evidence/'validation.json').write_text(json.dumps(summary,indent=2)+'\n')
        (evidence/'enriched_alerts.jsonl').write_text(''.join(json.dumps(a,sort_keys=True)+'\n' for a in alerts))
    print(json.dumps({k:v for k,v in summary.items() if k!='results'},indent=2))
    return 1 if summary['case_expectations_failed'] else 0

if __name__=='__main__':
    raise SystemExit(main())
