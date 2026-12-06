from __future__ import annotations

import hashlib
import re
from . import sf
from .uri import authority


def params(item: sf.Item | sf.Inner) -> dict[str, sf.Item]:
    return dict(item.params)


def string_param(item: sf.Item | sf.Inner, key: str) -> str | None:
    value = params(item).get(key)
    return value.value if value is not None and value.kind == 'string' else None


def raw_query(record: dict) -> str:
    query = record.get('query') or ''
    return query[1:] if query.startswith('?') else query


# WHATWG URL application/x-www-form-urlencoded percent-encode set, as used by
# RFC 9421 section 2.2.8: only ASCII alphanumerics and *-._ stay literal.
FORM_SAFE_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789*-._")


def percent_bytes(value: str, *, plus_as_space: bool = False) -> bytes:
    result = bytearray()
    i = 0
    while i < len(value):
        if value[i] == '%':
            if not re.fullmatch(r'[0-9A-Fa-f]{2}', value[i + 1:i + 3]):
                raise ValueError('invalid query escape')
            result.append(int(value[i + 1:i + 3], 16)); i += 3
        elif plus_as_space and value[i] == '+':
            result.append(0x20); i += 1
        else:
            result.extend(value[i].encode('utf-8')); i += 1
    return bytes(result)


def canonical_percent_encode(raw: bytes) -> str:
    return ''.join(chr(b) if b in FORM_SAFE_BYTES else f'%{b:02X}' for b in raw)


def build(record: dict, headers: dict[str, str], inner: sf.Inner) -> tuple[str, str]:
    lines = []
    seen = set()
    for component in inner.items:
        ident = sf.serialize(component)
        if ident in seen:
            raise ValueError('duplicate covered component')
        seen.add(ident)
        name = component.value
        p = params(component)
        if component.duplicates:
            raise ValueError('duplicate component parameter')
        if name.startswith('@'):
            if name == '@query-param':
                if len(component.params) != 1 or string_param(component, 'name') is None:
                    raise ValueError('invalid query-param parameters')
                wanted = percent_bytes(string_param(component, 'name')).decode('utf-8')
                values = []
                for segment in raw_query(record).split('&'):
                    if not segment: continue
                    key, sep, value = segment.partition('=')
                    decoded_key = percent_bytes(key, plus_as_space=True).decode('utf-8', errors='replace')
                    decoded_value = percent_bytes(value, plus_as_space=True).decode('utf-8', errors='replace')
                    if decoded_key == wanted:
                        values.append(canonical_percent_encode(decoded_value.encode('utf-8')))
                if len(values) != 1:
                    raise ValueError('query parameter must occur exactly once')
                value = values[0]
            else:
                if p:
                    raise ValueError('unsupported derived component parameters')
                scheme = record['scheme'].lower()
                host = authority(record['host'], scheme)
                path = record['path'] or '/'
                query = raw_query(record)
                values = {'@authority': host, '@method': record['method'], '@scheme': scheme,
                          '@path': path, '@query': '?' + query,
                          '@target-uri': scheme + '://' + host + path + (('?' + query) if record.get('query') is not None else '')}
                if name not in values:
                    raise ValueError('unsupported derived component')
                value = values[name]
                if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
                    raise ValueError('invalid derived component value for ' + name)
        else:
            if not re.fullmatch(r"[a-z0-9!#$%&'*+\-.^_`|~]+", name):
                raise ValueError('invalid header component')
            if p and (len(component.params) != 1 or string_param(component, 'key') is None):
                raise ValueError('unsupported header component parameters')
            if name not in headers:
                raise ValueError('missing covered header ' + name)
            value = headers[name]
            if any(ch != '\t' and not (0x20 <= ord(ch) <= 0x7E) for ch in value):
                raise ValueError('invalid covered header value for ' + name)
            if p:
                try:
                    dictionary = sf.parse_dictionary(value)
                    key = string_param(component, 'key')
                    if key not in dictionary.members:
                        raise ValueError('missing dictionary key')
                    value = sf.serialize(dictionary.members[key])
                except sf.ParseError:
                    raise ValueError('invalid covered dictionary') from None
        lines.append(ident + ': ' + value)
    lines.append('"@signature-params": ' + sf.serialize(inner))
    base = '\n'.join(lines)
    return base, hashlib.sha256(base.encode('utf-8')).hexdigest()
