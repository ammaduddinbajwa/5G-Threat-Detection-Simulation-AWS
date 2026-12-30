"""Evaluate this lab's parsed Sigma conditions against normalised process events.

This deliberately small offline evaluator is NOT a SIEM backend. Unsupported
nodes/types raise errors rather than silently producing a detection result.
"""
import argparse
import json
from pathlib import Path
import re
import sys
from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionOR, ConditionNOT, ConditionFieldEqualsValueExpression
from sigma.types import SigmaString, SpecialChars

ROOT = Path(__file__).resolve().parents[1]

def load_rules(directory=ROOT / 'rules'):
    rules = []
    for path in sorted(Path(directory).glob('*.yml')):
        collection = SigmaCollection.from_yaml(path.read_text(encoding='utf-8'))
        if collection.errors:
            raise ValueError(f'Sigma parsing failed: {path.name}')
        rules.extend(collection.rules)
    if not rules:
        raise ValueError('No Sigma rules found')
    ids = [str(rule.id) for rule in rules]
    if len(set(ids)) != len(ids):
        raise ValueError('Duplicate Sigma rule IDs')
    return rules

def expression(node, event):
    if isinstance(node, ConditionAND):
        return all(expression(arg, event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(expression(arg, event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not expression(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        if not isinstance(node.value, SigmaString):
            raise ValueError('Unsupported Sigma value type in offline evaluator')
        value = event.get(node.field)
        if not isinstance(value, str):
            return False
        pattern = []
        for part in node.value.s:
            if isinstance(part, str):
                pattern.append(re.escape(part))
            elif part == SpecialChars.WILDCARD_MULTI:
                pattern.append('.*')
            elif part == SpecialChars.WILDCARD_SINGLE:
                pattern.append('.')
            else:
                raise ValueError('Unsupported Sigma string component')
        return re.fullmatch(''.join(pattern), value, re.IGNORECASE | re.DOTALL) is not None
    raise ValueError(f'Unsupported Sigma condition node: {type(node).__name__}')

def matches(rule, event):
    # The log source gate is separate from the rule condition, just as a SIEM
    # pipeline must select the right source before applying a process rule.
    source = event.get('_logsource', {})
    if not isinstance(source, dict):
        return False
    if source.get('product') != rule.logsource.product or source.get('category') != rule.logsource.category:
        return False
    return any(expression(condition.parsed, event) for condition in rule.detection.parsed_condition)

def alerts_for_event(event, rules):
    return [dict(rule_id=str(rule.id), title=rule.title, level=rule.level.name.lower(),
                 attack=[str(tag) for tag in rule.tags if str(tag).startswith('attack.t')],
                 event=event) for rule in rules if matches(rule, event)]

def read_jsonl(path):
    with Path(path).open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError(f'Line {number}: expected JSON object')
                yield value

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('events', type=Path, help='Normalised event JSONL (not labelled case wrappers)')
    parser.add_argument('--rules', type=Path, default=ROOT / 'rules')
    args = parser.parse_args()
    try:
        rules = load_rules(args.rules)
        for event in read_jsonl(args.events):
            for alert in alerts_for_event(event, rules):
                print(json.dumps(alert, sort_keys=True))
    except (ValueError, OSError, TypeError) as exc:
        print(f'Detection error: {exc}', file=sys.stderr)
        return 2
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
