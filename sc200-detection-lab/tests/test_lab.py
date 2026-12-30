import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from detect import load_rules,matches,read_jsonl,expression,alerts_for_event
from enrich import ip_scope,enrich
from validate import run

class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules=load_rules()
        cls.cases=list(read_jsonl(ROOT/'fixtures/cases.jsonl'))
    def test_rules_parse_and_metadata(self):
        self.assertEqual(len(self.rules),5)
        for rule in self.rules:
            self.assertTrue(rule.id)
            self.assertEqual(rule.logsource.product,'windows')
            self.assertEqual(rule.logsource.category,'process_creation')
            self.assertTrue(rule.falsepositives)
            self.assertTrue(any(str(tag).startswith('attack.t') for tag in rule.tags))
    def test_all_labelled_cases(self):
        for case in self.cases:
            with self.subTest(case=case['case_id']):
                actual=sorted(a['rule_id'] for a in alerts_for_event(case['event'],self.rules))
                self.assertEqual(actual,sorted(case['expected_rule_ids']))
    def test_benign_matching_contexts_not_hidden(self):
        contexts=[c for c in self.cases if c['scenario_kind']=='benign_matching_context']
        self.assertEqual(len(contexts),5)
        for case in contexts:self.assertEqual(len(alerts_for_event(case['event'],self.rules)),1)
    def test_wrong_logsource_does_not_match(self):
        event={**self.cases[0]['event'],'_logsource':{'product':'linux','category':'process_creation'}}
        self.assertEqual(alerts_for_event(event,self.rules),[])
    def test_missing_source_does_not_match(self):
        event=dict(self.cases[0]['event']);event.pop('_logsource')
        self.assertEqual(alerts_for_event(event,self.rules),[])
    def test_label_changes_do_not_change_detection(self):
        case=self.cases[0]
        baseline=alerts_for_event(case['event'],self.rules)
        wrapper={**case,'expected_rule_ids':[],'scenario_kind':'negative_benign'}
        self.assertEqual(alerts_for_event(wrapper['event'],self.rules),baseline)
    def test_null_command_does_not_match(self):
        self.assertEqual(alerts_for_event({**self.cases[0]['event'],'CommandLine':None},self.rules),[])
    def test_nonstring_command_does_not_match(self):
        self.assertEqual(alerts_for_event({**self.cases[0]['event'],'CommandLine':['powershell -enc test']},self.rules),[])
    def test_unsupported_node_fails_loudly(self):
        with self.assertRaisesRegex(ValueError,'Unsupported'):expression(object(),{})
    def test_known_blindspot_renamed_binary(self):
        case=next(c for c in self.cases if c['rule_key']=='powershell_encoded')
        self.assertEqual(alerts_for_event({**case['event'],'Image':r'C:\Lab\renamed.exe'},self.rules),[])
    def test_command_is_never_executed(self):
        case=next(c for c in self.cases if c['rule_key']=='powershell_encoded')
        event={**case['event'],'CommandLine':'powershell.exe -enc $(arbitrary-untrusted-text)'}
        with patch('subprocess.run',side_effect=AssertionError('No execution allowed')):
            self.assertEqual(len(alerts_for_event(event,self.rules)),1)
    def test_summary_is_honest(self):
        summary,alerts=run()
        self.assertEqual(summary['fixture_cases'],30)
        self.assertEqual(summary['rule_event_comparisons'],150)
        self.assertEqual(summary['case_expectations_failed'],0)
        self.assertEqual(len(alerts),15)
        self.assertEqual(summary['benign_matching_cases'],5)

class EnrichmentTests(unittest.TestCase):
    def test_ip_scope(self):
        samples={'203.0.113.10':'documentation','2001:db8::1':'documentation','10.0.0.1':'private','127.0.0.1':'loopback','fe80::1':'link_local','not-an-ip':'invalid'}
        for address,expected in samples.items():self.assertEqual(ip_scope(address),expected)
    def test_unknown_asset_is_not_invented(self):
        result=enrich({'level':'medium','event':{'Computer':'unknown'}},{},{})
        self.assertEqual(result['enrichment']['asset']['owner'],'unknown')
        self.assertEqual(result['enrichment']['verdict'],'requires_analyst_review')
    def test_asset_case_insensitive_and_priority(self):
        result=enrich({'level':'low','event':{'Computer':'lab-srv01'}},{'LAB-SRV01':{'criticality':'high'}},{})
        self.assertEqual(result['enrichment']['triage_priority'],'high')
    def test_watchlist_not_reputation(self):
        result=enrich({'level':'medium','event':{'Computer':'x','AnalystSourceIp':'203.0.113.10'}},{},{'203.0.113.10':{'label':'fixture'}})
        self.assertEqual(result['enrichment']['ip']['scope'],'documentation')
        self.assertEqual(result['enrichment']['ip']['local_watchlist']['label'],'fixture')
        self.assertFalse(result['enrichment']['network_lookups_performed'])
        self.assertEqual(result['enrichment']['verdict'],'requires_analyst_review')
    def test_input_unchanged(self):
        data={'level':'medium','event':{'Computer':'x'}};before=json.dumps(data,sort_keys=True)
        enrich(data,{},{})
        self.assertEqual(json.dumps(data,sort_keys=True),before)
    def test_bad_alert(self):
        with self.assertRaises(ValueError):enrich({'event':[]},{},{})
    def test_cli_malformed_json_exit_code(self):
        with tempfile.TemporaryDirectory() as temp:
            bad=Path(temp)/'bad.jsonl';bad.write_text('{invalid json}\n')
            result=subprocess.run([sys.executable,str(ROOT/'scripts/enrich.py'),str(bad),'--assets',str(ROOT/'fixtures/assets.json'),'--watchlist',str(ROOT/'fixtures/local_watchlist.json')],capture_output=True,text=True)
            self.assertEqual(result.returncode,2)
            self.assertIn('Enrichment error',result.stderr)
    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as temp:
            result=subprocess.run([sys.executable,str(ROOT/'scripts/detect.py'),str(ROOT/'fixtures/events.jsonl')],capture_output=True,text=True,check=True)
            path=Path(temp)/'alerts.jsonl';path.write_text(result.stdout)
            output=subprocess.run([sys.executable,str(ROOT/'scripts/enrich.py'),str(path),'--assets',str(ROOT/'fixtures/assets.json'),'--watchlist',str(ROOT/'fixtures/local_watchlist.json')],capture_output=True,text=True,check=True)
            alerts=[json.loads(line) for line in output.stdout.splitlines()]
            self.assertEqual(len(alerts),15)
            self.assertTrue(all('enrichment' in a for a in alerts))

if __name__=='__main__':unittest.main()
