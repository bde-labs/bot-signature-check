from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field


class ParseError(ValueError):
    pass


@dataclass
class Item:
    kind: str
    value: object
    params: list[tuple[str, Item]] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)


@dataclass
class Inner:
    items: list[Item]
    params: list[tuple[str, Item]] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)


@dataclass
class Dictionary:
    members: dict[str, Item | Inner]
    duplicates: list[str]
    occurrences: list[tuple[str, Item | Inner]] = field(default_factory=list)


class Parser:
    def __init__(self, text: str):
        self.text = text
        self.pos = 0

    def peek(self) -> str:
        return self.text[self.pos:self.pos + 1]

    def take(self, pattern: str) -> str:
        match = re.match(pattern, self.text[self.pos:], re.ASCII)
        if not match:
            raise ParseError('invalid structured field')
        self.pos += len(match.group())
        return match.group()

    def bare(self) -> Item:
        c = self.peek()
        if c == '"':
            self.pos += 1
            value = ''
            while True:
                c = self.peek()
                if not c:
                    raise ParseError('unterminated string')
                self.pos += 1
                if c == '"':
                    return Item('string', value)
                if c == '\\':
                    c = self.peek()
                    if c not in ('"', '\\'):
                        raise ParseError('invalid escape')
                    self.pos += 1
                if not 32 <= ord(c) <= 126:
                    raise ParseError('invalid string character')
                value += c
        if c == ':':
            self.pos += 1
            end = self.text.find(':', self.pos)
            if end < 0:
                raise ParseError('unterminated bytes')
            raw = self.text[self.pos:end]
            self.pos = end + 1
            try:
                decoded = base64.b64decode(raw, validate=True)
            except (ValueError, UnicodeError):
                raise ParseError('invalid bytes') from None
            if base64.b64encode(decoded).decode('ascii') != raw:
                raise ParseError('noncanonical bytes')
            return Item('bytes', decoded)
        if c == '?':
            self.pos += 1
            v = self.take(r'[01]')
            return Item('boolean', v == '1')
        if c and (c.isdigit() or c == '-'):
            raw = self.take(r'-?[0-9]+(?:\.[0-9]+)?')
            if '.' in raw:
                if not re.fullmatch(r'-?[0-9]{1,12}\.[0-9]{1,3}', raw):
                    raise ParseError('invalid decimal')
                return Item('decimal', raw)
            if not re.fullmatch(r'-?[0-9]{1,15}', raw):
                raise ParseError('invalid integer')
            return Item('integer', int(raw))
        return Item('token', self.take(r"[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*"))

    def params(self, obj: Item | Inner) -> None:
        seen = set()
        while self.peek() == ';':
            self.pos += 1
            while self.peek() == ' ':
                self.pos += 1
            key = self.take(r'[a-z*][a-z0-9_.*-]*')
            if key in seen:
                obj.duplicates.append(key)
            seen.add(key)
            value = Item('boolean', True)
            if self.peek() == '=':
                self.pos += 1
                value = self.bare()
            obj.params.append((key, value))

    def item(self) -> Item:
        obj = self.bare()
        self.params(obj)
        return obj

    def member(self) -> Item | Inner:
        if self.peek() != '(':
            return self.item()
        self.pos += 1
        items = []
        while self.peek() == ' ':
            self.pos += 1
        while self.peek() != ')':
            if not self.peek():
                raise ParseError('unterminated inner list')
            items.append(self.item())
            if self.peek() == ')':
                break
            if self.peek() != ' ':
                raise ParseError('invalid inner list separator')
            while self.peek() == ' ':
                self.pos += 1
        self.pos += 1
        obj = Inner(items)
        self.params(obj)
        return obj

    def dictionary(self) -> Dictionary:
        members = {}
        duplicates = []
        occurrences = []
        while self.peek() in (' ', '\t'):
            self.pos += 1
        if not self.peek():
            return Dictionary(members, duplicates, occurrences)
        while True:
            key = self.take(r'[a-z*][a-z0-9_.*-]*')
            if self.peek() == '=':
                self.pos += 1
                value = self.member()
            else:
                value = Item('boolean', True)
                self.params(value)
            if key in members:
                duplicates.append(key)
            occurrences.append((key, value))
            members[key] = value
            while self.peek() in (' ', '\t'):
                self.pos += 1
            if not self.peek():
                return Dictionary(members, duplicates, occurrences)
            if self.peek() != ',':
                raise ParseError('trailing structured field data')
            self.pos += 1
            while self.peek() in (' ', '\t'):
                self.pos += 1
            if not self.peek():
                raise ParseError('trailing comma')


def parse_dictionary(text: str) -> Dictionary:
    return Parser(text).dictionary()


def parse_item(text: str) -> Item:
    p = Parser(text)
    obj = p.item()
    if p.pos != len(text):
        raise ParseError('trailing item data')
    return obj


def serialize(obj: Item | Inner) -> str:
    if isinstance(obj, Inner):
        result = '(' + ' '.join(serialize(x) for x in obj.items) + ')'
    elif obj.kind == 'string':
        result = '"' + str(obj.value).replace('\\', '\\\\').replace('"', '\\"') + '"'
    elif obj.kind == 'boolean':
        result = '?1' if obj.value else '?0'
    elif obj.kind == 'decimal':
        whole, fraction = str(obj.value).split('.')
        negative = whole.startswith('-')
        whole = str(abs(int(whole)))
        if negative and (int(whole) != 0 or int(fraction) != 0):
            whole = '-' + whole
        fraction = fraction.rstrip('0') or '0'
        result = whole + '.' + fraction
    elif obj.kind == 'bytes':
        result = ':' + base64.b64encode(obj.value).decode('ascii') + ':'
    else:
        result = str(obj.value)
    for key, value in dict(obj.params).items():
        result += ';' + key
        if value.kind != 'boolean' or value.value is not True:
            result += '=' + serialize(value)
    return result
