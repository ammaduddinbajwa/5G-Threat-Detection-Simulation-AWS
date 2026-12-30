"""Offline alert enrichment: asset context, IP scope and fixture watchlist.

No network requests, DNS, geolocation, blocking actions or reputation claims.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import sys

DOCUMENTATION = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32')]

def ip_scope(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return 'invalid'
    if any(address.version == n.version and address in n for n in DOCUMENTATION):
        return 'documentation'
    for label in ('loopback', 'link_local', 'multicast', 'unspecified', 'reserved', 'private', 'global'):
        if getattr(address, 'is_' + label):
            return label
    return 'other'

def enrich(alert, assets, watchlist):
    if not isinstance(alert, dict) or not isinstance(alert.get('event'), dict):
        raise ValueError('Alert must contain an event object')
    event = alert['event']
    host = event.get('Computer', '')
    if not isinstance(host, str):
        raise ValueError('Computer must be a string')
    asset = next((v for k, v in assets.items() if k.casefold() == host.casefold()), None)
    address = event.get('AnalystSourceIp')
    if address is not None and not isinstance(address, str):
        raise ValueError('AnalystSourceIp must be a string')
    priority = 'high' if alert.get('level') in ('high', 'critical') else 'normal'
    if asset and asset.get('criticality') == 'high':
        priority = 'high'
    return {**alert, 'enrichment': {
        'asset': asset or {'owner': 'unknown', 'criticality': 'unknown', 'role': 'unknown'},
        'ip': None if address is None else {'value': address, 'scope': ip_scope(address), 'local_watchlist': watchlist.get(address)},
        'triage_priority': priority,
        'verdict': 'requires_analyst_review',
        'network_lookups_performed': False,
    }}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('alerts', type=Path)
    parser.add_argument('--assets', type=Path, required=True)
    parser.add_argument('--watchlist', type=Path, required=True)
    args = parser.parse_args()
    try:
        assets = json.loads(args.assets.read_text(encoding='utf-8'))
        watchlist = json.loads(args.watchlist.read_text(encoding='utf-8'))
        if not isinstance(assets, dict) or not isinstance(watchlist, dict):
            raise ValueError('Lookup files must contain JSON objects')
        with args.alerts.open(encoding='utf-8') as stream:
            for line in stream:
                if line.strip():
                    print(json.dumps(enrich(json.loads(line), assets, watchlist), sort_keys=True))
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        print(f'Enrichment error: {exc}', file=sys.stderr)
        return 2
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
