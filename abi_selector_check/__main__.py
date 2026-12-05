"""Command line interface for ABI checks."""
import argparse
import json
import sys

from .core import InputError, evaluate

LIMIT = 1 << 20


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InputError('duplicate key ' + key)
        result[key] = value
    return result


def _constant(name):
    raise InputError('non-standard JSON constant ' + name)


def parse_json_bytes(raw: bytes):
    if len(raw) > LIMIT:
        raise InputError('file is larger than 1 MiB')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_object, parse_constant=_constant)
    except InputError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InputError(f'cannot read JSON ({type(exc).__name__})') from exc


def _read(path):
    try:
        with open(path, 'rb') as stream:
            raw = stream.read(LIMIT + 1)
    except OSError as exc:
        raise InputError(f'cannot read file ({type(exc).__name__})') from exc
    return parse_json_bytes(raw)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Check Solidity ABI selectors and event topics.')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--impl')
    parser.add_argument('files', nargs='+', metavar='ABI.json')
    args = parser.parse_args(argv)
    results = []
    path = args.impl
    try:
        impl = _read(path) if path else None
        impl_result = evaluate(impl) if path else None
        for path in args.files:
            document = _read(path)
            findings, rows = evaluate(document, impl)
            results.append((path, findings, rows))
        if args.impl:
            results.append((args.impl, *impl_result))
    except InputError as exc:
        print(f'{path}: input error: {exc}', file=sys.stderr)
        return 2
    status = int(any(severity == 'error' for _, findings, _ in results for _, severity, _ in findings))
    if args.json:
        output = {'exit': status, 'files': [
            {'file': path, 'findings': [{'check': check, 'severity': severity, 'message': message} for check, severity, message in findings],
             'rows': [{'kind': kind, 'signature': signature, 'selector': selector} for kind, signature, selector in rows]}
            for path, findings, rows in results]}
        print(json.dumps(output, sort_keys=True, indent=2))
    else:
        for path, findings, _ in results:
            for check, severity, message in findings:
                print(f'{path} {check} {severity}: {message}')
        print('file\tkind\tsignature\tselector')
        for path, _, rows in results:
            for kind, signature, selector in rows:
                print(f'{path}\t{kind}\t{signature}\t{selector}')
    return status


if __name__ == '__main__':
    sys.exit(main())
