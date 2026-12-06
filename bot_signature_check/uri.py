from __future__ import annotations

import ipaddress
import re


def authority(value: str, scheme: str) -> str:
    if not value or any(ord(c) < 33 or ord(c) > 126 or c in '@/ ?#' for c in value):
        raise ValueError('invalid authority')
    if value.startswith('['):
        end = value.find(']')
        if end < 0:
            raise ValueError('invalid IPv6')
        try:
            ipaddress.IPv6Address(value[1:end])
        except ValueError:
            raise ValueError('invalid IPv6') from None
        host, rest = value[:end + 1].lower(), value[end + 1:]
    else:
        host, sep, port = value.partition(':')
        if not host or not re.fullmatch(r"[A-Za-z0-9._~!$&'()*+,;=%-]+", host) or re.search(r'%(?![0-9A-Fa-f]{2})', host):
            raise ValueError('invalid host')
        rest = sep + port
        host = host.lower()
    if rest:
        if not re.fullmatch(r':[0-9]+', rest) or not 1 <= int(rest[1:]) <= 65535:
            raise ValueError('invalid port')
        if (scheme.lower(), int(rest[1:])) in (('https', 443), ('http', 80)):
            rest = ''
    return host + rest


def normalize_url(url: str) -> tuple[str, bool]:
    if not isinstance(url, str) or any(ord(c) < 33 or ord(c) > 126 for c in url) or '#' in url:
        raise ValueError('invalid URL')
    match = re.fullmatch(r'(?i:https)://([^/?]+)([^?]*)(?:\?(.*))?', url)
    if not match:
        raise ValueError('invalid URL')
    host, path, query = match.groups()
    if not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/\-]|%[0-9A-Fa-f]{2})*", path) or not re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?\-]|%[0-9A-Fa-f]{2})*", query or ''):
        raise ValueError('invalid URL character')
    # RFC 3986 allows leading zeroes in a port; strip them, but reject port 0.
    port_match = re.search(r':([0-9]*)\Z', host)
    if port_match:
        digits = port_match.group(1).lstrip('0')
        if not digits:
            raise ValueError('invalid port')
        host = host[:port_match.start()] + ':' + digits
    host = authority(host, 'https')
    if not host.startswith('['):
        hostname, sep, port = host.partition(':')
        def replace_host(m: re.Match[str]) -> str:
            c = chr(int(m.group()[1:], 16))
            return c.lower() if re.fullmatch(r'[A-Za-z0-9._~-]', c) else m.group().upper()
        host = re.sub(r'%[0-9A-Fa-f]{2}', replace_host, hostname) + sep + port
    for part in (path, query or ''):
        if re.search(r'%(?![0-9A-Fa-f]{2})', part):
            raise ValueError('invalid escape')
    def replace(m: re.Match[str]) -> str:
        c = chr(int(m.group()[1:], 16))
        return c if re.fullmatch(r'[A-Za-z0-9._~-]', c) else m.group().upper()
    path = re.sub(r'%[0-9A-Fa-f]{2}', replace, path)
    # RFC 3986 remove_dot_segments, preserving empty path segments.
    inp, out = path, ''
    while inp:
        if inp.startswith('../'): inp = inp[3:]
        elif inp.startswith('./'): inp = inp[2:]
        elif inp.startswith('/./'): inp = inp[2:]
        elif inp == '/.': inp = '/'
        elif inp.startswith('/../'):
            inp = inp[3:]; out = out.rsplit('/', 1)[0]
        elif inp == '/..':
            inp = '/'; out = out.rsplit('/', 1)[0]
        elif inp in ('.', '..'): inp = ''
        else:
            m = re.match(r'/?[^/]*', inp)
            segment = m.group()
            out += segment
            inp = inp[len(segment):]
    return 'https://' + host + (out or '/'), query is not None
