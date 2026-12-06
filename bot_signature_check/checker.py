from __future__ import annotations

import base64
import re
from . import sf
from .base import build, params, string_param
from .uri import authority, normalize_url


def is_canonical_keyid(value: str | None) -> bool:
    if value is None or not re.fullmatch(r'[A-Za-z0-9_-]{43}', value):
        return False
    try:
        decoded = base64.urlsafe_b64decode(value + '=')
    except (ValueError, UnicodeError):
        return False
    return len(decoded) == 32 and base64.urlsafe_b64encode(decoded).rstrip(b'=').decode('ascii') == value


class InputError(ValueError):
    pass


def validate(record: object) -> tuple[dict, dict[str, str]]:
    if not isinstance(record, dict): raise InputError('request must be an object')
    for key in ('scheme', 'host', 'method', 'path', 'headers'):
        if key not in record: raise InputError('missing ' + key)
    if not isinstance(record['scheme'], str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9+.-]*', record['scheme']): raise InputError('invalid scheme')
    if not isinstance(record['host'], str): raise InputError('invalid host')
    try: authority(record['host'], record['scheme'])
    except ValueError: raise InputError('invalid host') from None
    if not isinstance(record['method'], str) or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+\-.^_`|~]+", record['method']): raise InputError('invalid method')
    if not isinstance(record['path'], str) or any(ord(c) < 0x21 or ord(c) > 0x7E or c in '?#' for c in record['path']): raise InputError('invalid path')
    if record.get('query') is not None and (not isinstance(record['query'], str) or any(ord(c) < 0x21 or ord(c) > 0x7E or c == '#' for c in record['query'])): raise InputError('invalid query')
    if 'name' in record and not isinstance(record['name'], str): raise InputError('invalid name')
    expected = record.get('expect_base_sha256')
    def digest(v: object) -> bool: return isinstance(v, str) and re.fullmatch(r'[0-9a-fA-F]{64}', v) is not None
    if expected is not None and not (digest(expected) or (isinstance(expected, dict) and all(isinstance(k, str) and digest(v) for k, v in expected.items()))): raise InputError('invalid expected digest')
    if not isinstance(record['headers'], dict): raise InputError('invalid headers')
    combined: dict[str, list[str]] = {}
    for k, v in record['headers'].items():
        if not isinstance(k, str) or not isinstance(v, list) or any(not isinstance(x, str) for x in v): raise InputError('invalid header')
        combined.setdefault(k.lower(), []).extend(re.sub(r'\r\n[ \t]+', ' ', x).strip(' \t') for x in v)
    return record, {k: ', '.join(v) for k, v in combined.items()}


def check(record: object, now: int, source: str = '') -> dict:
    record, headers = validate(record)
    findings = []
    signatures = []
    def add(check_id: str, severity: str, message: str, label: str | None = None) -> None:
        findings.append(dict(check_id=check_id, severity=severity, label=label, message=message))
    def parse(name: str) -> sf.Dictionary | None:
        if name not in headers: return None
        try: return sf.parse_dictionary(headers[name])
        except sf.ParseError as e: raise InputError('invalid ' + name + ': ' + str(e)) from None
    inputs = parse('signature-input')
    sigs = parse('signature')
    agent = None
    legacy = False
    if 'signature-agent' in headers:
        raw = headers['signature-agent'].strip(' \t')
        try:
            legacy = raw.startswith('"')
            agent = sf.parse_item(raw) if legacy else sf.parse_dictionary(raw)
            if legacy and agent.kind != 'string': raise sf.ParseError('expected string')
        except sf.ParseError as e: raise InputError('invalid signature-agent: ' + str(e)) from None
    if inputs is not None:
        for _, obj in inputs.occurrences:
            if not isinstance(obj, sf.Inner) or any(x.kind != 'string' for x in obj.items): raise InputError('invalid signature-input structure')
    if sigs is not None:
        for _, obj in sigs.occurrences:
            if not isinstance(obj, sf.Item) or obj.kind != 'bytes' or obj.params: raise InputError('invalid signature structure')
    if inputs is None or not inputs.members: add('profile', 'error', 'missing Signature-Input')
    if inputs and inputs.duplicates: add('profile', 'error', 'duplicate Signature-Input dictionary key')
    if sigs and sigs.duplicates: add('profile', 'error', 'duplicate Signature dictionary key')
    if isinstance(agent, sf.Dictionary) and agent.duplicates: add('signature-agent', 'error', 'duplicate dictionary key')
    members = inputs.members if inputs else {}
    sig_members = sigs.members if sigs else {}
    for label in members:
        if label not in sig_members:
            add('profile', 'error', 'missing Signature entry', label)
    for label in sig_members:
        if label not in members:
            add('profile', 'error', 'missing Signature-Input entry', label)
    active = []
    for label, inner in members.items():
        if inner.duplicates or any(item.duplicates for item in inner.items): add('profile', 'error', 'duplicate parameter', label)
        tag = string_param(inner, 'tag')
        if tag is not None and tag != 'web-bot-auth':
            add('profile', 'info', 'not a Web Bot Auth signature, skipped', label); continue
        active.append((label, inner))
        if tag is None: add('profile', 'error', 'missing or invalid tag parameter', label)
        components = inner.items
        plain = [x.value for x in components if not x.params]
        if not any(x in plain for x in ('@authority', '@target-uri')): add('profile', 'error', 'missing authority or target URI', label)
        if '@authority' in plain and not any(x.value in ('@method', '@path', '@query', '@query-param', '@target-uri', '@scheme', 'content-digest') for x in components):
            add('profile', 'warning', 'covers only @authority, so the signature is reusable for any method, path and body on that authority until it expires', label)
        p = params(inner)
        created, expires = p.get('created'), p.get('expires')
        for name in ('created', 'expires'):
            if name not in p or p[name].kind != 'integer': add('profile', 'error', 'missing or invalid ' + name, label)
        keyid = string_param(inner, 'keyid')
        if not is_canonical_keyid(keyid): add('profile', 'error', 'missing or invalid keyid', label)
        nonce = p.get('nonce')
        if nonce is not None and nonce.kind != 'string':
            add('profile', 'error', 'invalid nonce parameter', label)
        alg = p.get('alg')
        if alg is not None:
            if alg.kind != 'string' or not alg.value:
                add('profile', 'error', 'invalid alg parameter', label)
            elif alg.value.lower() == 'hmac' or alg.value.lower().startswith('hmac-'):
                add('profile', 'error', 'prohibited HMAC algorithm', label)
        if created and expires and created.kind == expires.kind == 'integer':
            if expires.value <= created.value: add('profile', 'error', 'expires must be after created', label)
            if expires.value - created.value > 86400: add('profile', 'warning', 'validity exceeds 24 hours', label)
            if now > expires.value: add('time', 'error', 'expired', label)
            if now < created.value: add('time', 'error', 'not yet valid', label)
            if created.value <= now <= expires.value: add('time', 'info', f'valid, {expires.value - now} seconds remaining', label)
        ids = {sf.serialize(x) for x in components}
        for x in components:
            if x.value != 'signature' or string_param(x, 'key') is None: continue
            target = string_param(x, 'key')
            if target == label or target not in members: add('profile', 'error', 'invalid inner signature', label); continue
            if not any(y.value == 'signature-input' and string_param(y, 'key') == target for y in components): add('profile', 'error', 'missing covered signature-input', label)
            if any(sf.serialize(y) not in ids for y in members[target].items): add('profile', 'error', 'missing inner covered component', label)
    if active:
        if agent is None: add('signature-agent', 'error', 'missing Signature-Agent')
        elif legacy:
            add('signature-agent', 'warning', 'legacy form, signers must send the dictionary form')
            if agent.params: add('signature-agent', 'error', 'legacy member has parameters')
            try:
                url, query = normalize_url(agent.value)
                if query: add('signature-agent', 'warning', 'identifier query discarded')
                add('signature-agent', 'info', url)
            except ValueError: add('signature-agent', 'error', 'invalid identifier')
            for label, inner in active:
                if not any(x.value == 'signature-agent' and not x.params for x in inner.items): add('signature-agent', 'error', 'missing covered signature-agent', label)
        else:
            valid = {}
            for key, member in agent.members.items():
                if member.params: add('signature-agent', 'error', 'member has parameters', key); continue
                if not isinstance(member, sf.Item) or member.kind != 'string': add('signature-agent', 'error', 'member is not a string', key); continue
                try:
                    url, query = normalize_url(member.value)
                    valid[key] = url
                    if query: add('signature-agent', 'warning', 'identifier query discarded', key)
                    add('signature-agent', 'info', url, key)
                except ValueError: add('signature-agent', 'error', 'invalid identifier', key)
            if len(set(valid.values())) < len(valid): add('signature-agent', 'warning', 'duplicate normalized identifier')
            for label, inner in active:
                own = False
                for x in inner.items:
                    if x.value != 'signature-agent': continue
                    key = string_param(x, 'key')
                    if key is None: add('signature-agent', 'error', 'bare signature-agent in dictionary form', label)
                    elif key == label and len(x.params) == 1: own = True
                if not own or label not in valid: add('signature-agent', 'error', 'missing valid covered agent for label', label)
    for label, inner in active:
        try:
            base, sha = build(record, headers, inner)
            signatures.append(dict(label=label, sha256=sha, byte_length=len(base.encode('utf-8')), base=base))
        except (ValueError, UnicodeError) as e: add('signature-base', 'error', str(e), label)
    expected = record.get('expect_base_sha256')
    if isinstance(expected, str):
        if not signatures or any(x['sha256'].lower() != expected.lower() for x in signatures): add('signature-base', 'error', 'expected digest mismatch')
    elif isinstance(expected, dict):
        for label, digest in expected.items():
            if not any(x['label'] == label and x['sha256'].lower() == digest.lower() for x in signatures): add('signature-base', 'error', 'expected digest mismatch or missing base', label)
    return dict(source=source, findings=findings, signatures=signatures)
