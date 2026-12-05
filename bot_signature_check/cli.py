from __future__ import annotations
import argparse
import json
import math
import re
import sys
from .checker import InputError, check
FOOTER = 'not verified offline: signature value, key directory, key ownership'
def integer(value: str) -> int:
    if not re.fullmatch(r'-?[0-9]+', value): raise argparse.ArgumentTypeError('must be a base-10 integer')
    try:
        return int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None
def reject_constant(value: str) -> None:
    raise InputError('invalid JSON constant')
def parse_finite_float(value: str) -> float:
    num = float(value)
    if not math.isfinite(num):
        raise InputError('non-finite JSON number')
    return num

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--now', required=True, type=integer)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--print-base', action='store_true')
    parser.add_argument('files', nargs='+')
    args = parser.parse_args(argv)
    records = []
    try:
        for path in args.files:
            with open(path, encoding='utf-8') as f:
                try:
                    data = json.load(f, parse_constant=reject_constant, parse_float=parse_finite_float)
                except ValueError as e:
                    raise InputError(f'invalid JSON: {e}') from None
            if isinstance(data, dict): entries = [(path, data)]
            elif isinstance(data, list) and data:
                entries = [(path + ('#' + x['name'] if isinstance(x, dict) and isinstance(x.get('name'), str) and x['name'] else f'[{i}]'), x) for i, x in enumerate(data)]
            else: raise InputError('top-level JSON must be an object or non-empty array')
            records.extend(check(entry, args.now, source) for source, entry in entries)
    except (OSError, UnicodeError, json.JSONDecodeError, InputError, RecursionError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 2
    code = int(any(f['severity'] == 'error' for r in records for f in r['findings']))
    if args.json:
        if not args.print_base:
            for r in records:
                for sig in r['signatures']: del sig['base']
        print(json.dumps(dict(now=args.now, records=records, exit_code=code, footer=FOOTER)))
    else:
        for r in records:
            for f in r['findings']:
                label = f"[{f['label']}] " if f['label'] is not None else ''
                print(f"{r['source']} {f['check_id']} {f['severity']}: {label}{f['message']}")
            for sig in r['signatures']:
                print(f"signature-base {sig['label']} sha256={sig['sha256']}")
                if args.print_base:
                    print(f"--- signature-base {sig['label']} begin ---\n{sig['base']}\n--- signature-base {sig['label']} end ---")
        print(FOOTER)
    return code
