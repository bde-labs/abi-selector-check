"""Validate ABI documents and report selector findings without I/O."""
import hashlib
import json
import re

from .keccak import keccak256


class InputError(ValueError):
    """The input is not a supported ABI document."""


TYPE = re.compile(r'([a-z][a-z0-9]{0,15})((?:\[(?:0|[1-9][0-9]{0,5})?\]){0,8})\Z')
NAME = re.compile(r'[A-Za-z_$][A-Za-z0-9_$]{0,63}\Z')
ITEM_KEYS = {'type', 'name', 'inputs', 'outputs', 'stateMutability', 'anonymous', 'constant', 'payable'}
PARAM_KEYS = {'name', 'type', 'components', 'indexed', 'internalType'}
ALIASES = {'uint': 'uint256', 'int': 'int256', 'fixed': 'fixed128x18', 'ufixed': 'ufixed128x18'}


def _valid_base(base):
    if base in {'address', 'bool', 'string', 'bytes', 'function'}:
        return True
    match = re.fullmatch(r'(u?int)([1-9][0-9]*)', base)
    if match:
        n = int(match[2])
        return 8 <= n <= 256 and n % 8 == 0
    match = re.fullmatch(r'bytes([1-9][0-9]*)', base)
    if match:
        return 1 <= int(match[1]) <= 32
    match = re.fullmatch(r'u?fixed([1-9][0-9]*)x([1-9][0-9]*)', base)
    if match:
        m, n = int(match[1]), int(match[2])
        return 8 <= m <= 256 and m % 8 == 0 and 1 <= n <= 80
    return False


def _parameter(param, place, event_input, depth, findings):
    if not isinstance(param, dict) or set(param) - PARAM_KEYS or not isinstance(param.get('type'), str):
        raise InputError('invalid parameter')
    for key in ('name', 'internalType'):
        if key in param and not isinstance(param[key], str):
            raise InputError('invalid parameter ' + key)
    if 'indexed' in param and (not event_input or not isinstance(param['indexed'], bool)):
        raise InputError('invalid indexed')
    typ = param['type']
    match = TYPE.fullmatch(typ)
    if 'components' in param and (not match or match[1] != 'tuple' or not isinstance(param['components'], list)):
        raise InputError('invalid components')
    if not match:
        shown = json.dumps(typ[:40] + ('...' if len(typ) > 40 else ''))
        findings.append(('bad-type', 'error', f'{place}: type {shown} does not exist'))
        return None
    base, suffix = match.groups()
    if base == 'tuple':
        if depth >= 8:
            raise InputError('tuple nesting is too deep')
        components = param.get('components', [])
        if not components:
            findings.append(('bad-type', 'error', f'{place}: type {typ} has no components'))
            return None
        parts = [_parameter(p, f'{place}.{i}', False, depth + 1, findings) for i, p in enumerate(components, 1)]
        return None if any(p is None for p in parts) else '(' + ','.join(parts) + ')' + suffix
    if base in ALIASES:
        canonical = ALIASES[base]
        findings.append(('noncanonical-type', 'warning', f'{place}: {base} is hashed as {canonical}'))
        return canonical + suffix
    if not _valid_base(base):
        findings.append(('bad-type', 'error', f'{place}: type {typ} does not exist'))
        return None
    return typ


def _analyze(document):
    if isinstance(document, list):
        abi, stated = document, {}
    elif isinstance(document, dict) and not set(document) - {'abi', 'stated'} and 'abi' in document:
        abi, stated = document['abi'], document.get('stated', {})
    else:
        raise InputError('invalid document')
    if not isinstance(abi, list) or not isinstance(stated, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in stated.items()):
        raise InputError('invalid abi or stated')
    findings, items, seen = [], [], set()
    for item in abi:
        if not isinstance(item, dict) or set(item) - ITEM_KEYS:
            raise InputError('invalid item')
        kind = item.get('type')
        if not isinstance(kind, str) or kind not in {'function', 'event', 'error', 'constructor', 'fallback', 'receive'}:
            raise InputError('invalid item type')
        named = kind in {'function', 'event', 'error'}
        if named:
            name = item.get('name')
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise InputError('invalid name')
        else:
            name = kind
            if 'name' in item or 'outputs' in item or (kind in {'fallback', 'receive'} and 'inputs' in item):
                raise InputError('invalid special item')
        if 'stateMutability' in item and item['stateMutability'] not in ('pure', 'view', 'nonpayable', 'payable'):
            raise InputError('invalid stateMutability')
        for key in ('constant', 'payable', 'anonymous'):
            if key in item and (not isinstance(item[key], bool) or (key == 'anonymous' and kind != 'event')):
                raise InputError('invalid ' + key)
        inputs, outputs = item.get('inputs', []), item.get('outputs', [])
        if not isinstance(inputs, list) or not isinstance(outputs, list) or any(not isinstance(o, dict) for o in outputs):
            raise InputError('invalid inputs or outputs')
        types = [_parameter(p, f'{name} input {i}', kind == 'event', 0, findings) for i, p in enumerate(inputs, 1)]
        if not named:
            continue
        signature = None if any(t is None for t in types) else name + '(' + ','.join(types) + ')'
        anonymous = item.get('anonymous', False)
        indexed_flags = tuple(p.get('indexed', False) for p in inputs)
        if signature is None:
            identity = None
        elif kind == 'event':
            identity = (kind, signature, anonymous, indexed_flags)
        else:
            identity = (kind, signature)
        if identity is not None and identity in seen:
            continue
        if identity is not None:
            seen.add(identity)
        selector = None if signature is None else ('-' if anonymous else '0x' + keccak256(signature.encode()).hex()[:64 if kind == 'event' else 8])
        items.append({'kind': kind, 'name': name, 'signature': signature, 'selector': selector,
                      'anonymous': anonymous, 'indexed': sum(indexed_flags), 'stated': []})
    for key, value in stated.items():
        matches = [item for item in items if (item['signature'] == key if '(' in key else item['name'] == key)]
        if not matches:
            raise InputError('stated key does not identify one item')
        if len(matches) > 1:
            same_event = (
                matches[0]['kind'] == 'event'
                and matches[0]['signature'] is not None
                and all(m['kind'] == 'event' and m['signature'] == matches[0]['signature'] for m in matches)
            )
            if not same_event:
                raise InputError('stated key does not identify one item')
            eligible = [m for m in matches if not m['anonymous']]
            if not eligible:
                raise InputError('anonymous event has no topic')
            item = eligible[0]
        else:
            item = matches[0]
            if item['anonymous']:
                raise InputError('anonymous event has no topic')
        digits = 64 if item['kind'] == 'event' else 8
        if not re.fullmatch(r'0x[0-9a-fA-F]{%d}' % digits, value):
            raise InputError('invalid stated selector')
        if item['signature'] is not None:
            item['stated'].append(value.lower())
    return findings, items


def evaluate(document, impl_document=None):
    findings, items = _analyze(document)
    impl_items = _analyze(impl_document)[1] if impl_document is not None else []
    rows = [(i['kind'], i['signature'], i['selector']) for i in items if i['signature'] is not None]
    valid = [i for i in items if i['signature'] is not None]
    for item in valid:
        kind, sig, computed = item['kind'], item['signature'], item['selector']
        for stated in item['stated']:
            if stated != computed:
                hint = ''
                sha = '0x' + hashlib.sha3_256(sig.encode()).hexdigest()[:len(stated)-2]
                if stated == sha:
                    hint = ' (this is the NIST SHA3-256 value, not Keccak-256)'
                findings.append(('event-topic-mismatch' if kind == 'event' else 'selector-mismatch', 'error', f'{kind} {sig}: stated {stated}, computed {computed}{hint}'))
    selectors = {}
    for item in valid:
        if item['kind'] in ('function', 'error'):
            selectors.setdefault(item['selector'], []).append(item)
    for sel, group in sorted(selectors.items()):
        if len(group) > 1:
            labels = sorted(i['kind'] + ' ' + i['signature'] for i in group)
            severity = 'error' if any(sum(i['kind'] == kind for i in group) > 1 for kind in ('function', 'error')) else 'warning'
            findings.append(('selector-collision', severity, f'{sel} is shared by {", ".join(labels)}'))
    for item in valid:
        if item['kind'] == 'error':
            sel = item['selector']
            reserved = {'0x00000000', '0xffffffff'}
            if sel in reserved:
                findings.append(('reserved-selector', 'error', f"error {item['signature']}: computed selector {sel} is reserved"))
            else:
                for stated in item['stated']:
                    if stated in reserved:
                        findings.append(('reserved-selector', 'error', f"error {item['signature']}: stated selector {stated} is reserved"))
                        break
    builtins = {'0x08c379a0': 'Error(string)', '0x4e487b71': 'Panic(uint256)'}
    for item in valid:
        if item['kind'] == 'error' and item['selector'] in builtins:
            findings.append(('builtin-clash', 'error', f"error {item['signature']}: selector {item['selector']} is the built-in {builtins[item['selector']]}"))
    for item in valid:
        if item['kind'] != 'function':
            continue
        for other in impl_items:
            if other['kind'] != 'function' or other['selector'] is None or other['selector'] != item['selector']:
                continue
            prefix = f"function {item['signature']} ({item['selector']})"
            if item['signature'] == other['signature']:
                findings.append(('shadowed', 'info', prefix + ' is also in the implementation'))
            else:
                findings.append(('proxy-clash', 'error', prefix + ' clashes with implementation function ' + other['signature']))
    for item in valid:
        if item['kind'] != 'event':
            continue
        sig = item['signature']
        if item['anonymous']:
            findings.append(('anonymous', 'info', f'event {sig} is anonymous and has no topic0'))
        limit = 4 if item['anonymous'] else 3
        if item['indexed'] > limit:
            findings.append(('too-many-indexed', 'warning', f"event {sig} has {item['indexed']} indexed inputs; the limit is {limit}"))
    return findings, rows
