"""Bounded credential redaction for n8n JSON execution archives.

Two streaming passes: discover labelled credential values, including name/value
records and URLs, then redact known values everywhere (also in map keys). Never
log data from this module. This is a conservative filter, not an arbitrary
secret detector; opaque encodings without labels cannot be reliably recognised.
"""
from __future__ import annotations

import json
import base64
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, quote_plus, unquote_plus

import ijson

REDACTION_VERSION = 1
MARK = '[REDACTED]'
MAX_DEPTH = 256
MAX_SECRETS = 1024
MAX_SECRET_BYTES = 1024 * 1024
MAX_VALUE_CHARS = 32 * 1024 * 1024
MASKED = {MARK, '[redacted]', '<redacted>', '***', '******', 'null', 'undefined', 'none', 'redacted', 'bearer', 'basic'}
LABELS = {'key', 'name', 'parameter', 'param', 'field', 'setting', 'configkey', 'header', 'headername', 'parametername', 'credentialname'}
VALUES = {'value', 'val', 'data', 'configvalue', 'parametervalue', 'headervalue', 'defaultvalue', 'secretvalue'}
SENSITIVE = {'authorization', 'proxyauthorization', 'apikey', 'xapikey', 'xn8napikey', 'token', 'accesstoken', 'refreshtoken', 'idtoken', 'authtoken', 'bearertoken', 'password', 'passwd', 'secret', 'clientsecret', 'privatekey', 'signingkey', 'credentialsecret', 'cookie', 'setcookie', 'accesskey', 'accesskeyid', 'secretaccesskey', 'sessiontoken', 'xauthtoken', 'xfinnhubtoken', 'finnhubtoken'}
# Match explicit credentials in unstructured logs, URL queries, and JSON strings.
# Generic 'key'/'code' are only treated as sensitive in URLs with credential query names.
CRED_LABEL = r'(?:x[-_ ]?finnhub[-_ ]?token|finnhub[-_ ]?token|x[-_ ]?auth[-_ ]?token|authorization|proxy[-_ ]?authorization|(?:[\w.-]+[-_ ]+)?api[-_ ]?key|x[-_ ]?api[-_ ]?key|x[-_ ]?n8n[-_ ]?api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|id[-_ ]?token|auth[-_ ]?token|bearer[-_ ]?token|token|password|passwd|client[-_ ]?secret|private[-_ ]?key|secret[-_ ]?access[-_ ]?key|session[-_ ]?token|secret)'
TEXT_VALUE = re.compile(r'(?i)(?<![\w.-])(' + CRED_LABEL + r')["\']?\s*[:=]\s*(?:["\']([^"\'\r\n]+)["\']|((?:(?:Bearer|Basic)\s+)?[^\s&,;<>"\'{}\[\]]+))')
QUERY_VALUE = re.compile(r'(?i)([?&](?:' + CRED_LABEL + r'|key|auth|signature|sig)=)([^&#\s"\'<>]+)')
BEARER = re.compile(r'(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/%=-]{4,})')
USERINFO = re.compile(r'(?i)\b(?:https?|ftp)://[^\s/@:]+:([^\s/@]+)@')


class RedactionError(Exception):
    """Credential content cannot be safely transformed; caller must not upload."""


def norm(value):
    return re.sub(r'[^a-z0-9]', '', str(value).lower())


def sensitive(value):
    n = norm(value)
    return n in SENSITIVE or (str(value).lower().startswith(('x-', 'x_')) and re.fullmatch(r'x[a-z0-9]+token', n) is not None) or (re.fullmatch(r'[A-Za-z0-9_.-]+', str(value)) is not None and n.endswith(('apikey', 'accesstoken', 'refreshtoken', 'authtoken', 'clientsecret', 'privatekey', 'password', 'secretaccesskey'))) or (re.fullmatch(r'[A-Z0-9]+(?:[ _-][A-Z0-9]+)+', str(value)) is not None and n.endswith(('apikey', 'accesstoken', 'clientsecret', 'password')))


def text_values(value):
    for m in TEXT_VALUE.finditer(value):
        yield m.group(2) or m.group(3)
    for m in QUERY_VALUE.finditer(value):
        yield m.group(2)
        yield unquote_plus(m.group(2))
    for m in BEARER.finditer(value):
        yield m.group(1)
    for m in USERINFO.finditer(value):
        yield m.group(1)
        yield unquote_plus(m.group(1))


class Inventory:
    def __init__(self):
        self.secrets = set()
        self.numeric = set()
        self.bytes = 0
        self.found = False

    def add(self, event, value):
        if value is None or value == '' or (event == 'string' and (value in MASKED or value.strip().lower() in MASKED)):
            return
        self.found = True
        if event != 'string':
            if event != 'number' or len(str(value)) < 4:
                raise RedactionError('non-string credential is ambiguous')
            self.numeric.add((event, str(value)))
            # Numeric config values can also be echoed in textual payloads.
            value = str(value)
        # Never try to identify an arbitrary substring from a one-character
        # secret; fail closed instead of creating a misleading partial archive.
        if len(value) < 4:
            raise RedactionError('credential is too short to identify echoes safely')
        if len(value) > MAX_SECRET_BYTES:
            raise RedactionError('credential exceeds bounded inventory')
        variants = {value, quote(value, safe=''), quote_plus(value, safe=''),
                    json.dumps(value, ensure_ascii=True)[1:-1]}
        if len(value) >= 8:
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                encoded = encode(value.encode('utf-8')).decode('ascii')
                variants.update((encoded, encoded.rstrip('=')))
        variants.update(re.sub(r'%[0-9A-F]{2}', lambda m: m.group().lower(), v) for v in tuple(variants))
        # If labelled as an Authorization header, capture the bare token too.
        for m in BEARER.finditer(value):
            variants.add(m.group(1))
        for v in variants:
            if v in self.secrets:
                continue
            self.bytes += len(v.encode('utf-8'))
            self.secrets.add(v)
            if self.bytes > MAX_SECRET_BYTES or len(self.secrets) > MAX_SECRETS:
                raise RedactionError('credential inventory limit exceeded')

    def scan_text(self, value):
        if len(value) > MAX_VALUE_CHARS:
            raise RedactionError('oversized scalar cannot be redacted safely')
        # Every unstructured pattern has a delimiter; avoid regex scanning
        # large opaque scalar values which cannot contain a labelled secret.
        if not any(delimiter in value for delimiter in (':', '=', ' ')):
            return
        for candidate in text_values(value):
            if candidate != MARK and candidate:
                self.add('string', candidate)


@dataclass
class Frame:
    kind: str
    direct: bool
    parent_field: str = ''
    key: str = ''
    labelled: bool = False
    captured: list = field(default_factory=list)
    captured_bytes: int = 0
    overflow: bool = False
    first: bool = True
    seen_keys: set = field(default_factory=set)

    def capture(self, event, value):
        if value is None or value == '' or value == MARK or self.overflow:
            return
        size = len(str(value).encode('utf-8'))
        self.captured_bytes += size
        if self.captured_bytes > MAX_SECRET_BYTES or len(self.captured) >= MAX_SECRETS:
            self.overflow = True
            self.captured.clear()
        else:
            self.captured.append((event, value))


def events(path: Path):
    with path.open('rb') as f:
        yield from ijson.basic_parse(f)


def inventory(path):
    inv = Inventory()
    stack = []
    for event, val in events(path):
        if event == 'map_key':
            inv.scan_text(val)
            stack[-1].key = val
            continue
        parent = stack[-1] if stack else None
        key = parent.key if parent and parent.kind == 'map' else ''
        direct = bool(parent and (parent.direct or sensitive(key)))
        if event in ('start_map', 'start_array'):
            if len(stack) >= MAX_DEPTH:
                raise RedactionError('JSON nesting exceeds redaction bound')
            stack.append(Frame(event[6:], direct, key))
        elif event in ('end_map', 'end_array'):
            node = stack.pop()
            if node.labelled:
                if node.overflow:
                    raise RedactionError('labelled credential exceeds bounded inventory')
                for e, value in node.captured:
                    inv.add(e, value)
        else:
            if event == 'string':
                inv.scan_text(val)
                if parent and norm(key) in LABELS and sensitive(val):
                    parent.labelled = True
            if direct:
                inv.add(event, val)
            # Capture only possible value fields; do not materialize arbitrary
            # maps. Order-independent, including values nested before labels.
            for i, frame in enumerate(stack):
                if frame.kind != 'map':
                    continue
                branch = stack[i + 1].parent_field if i + 1 < len(stack) else key
                if norm(branch) in VALUES:
                    frame.capture(event, val)
            if parent and parent.labelled and parent.overflow:
                raise RedactionError('labelled credential exceeds bounded inventory')
    if stack:
        raise RedactionError('unclosed JSON')
    return inv


def redact_file(source: Path, destination: Path, remaining: int) -> int:
    """Return number of rewritten values/keys. If zero, preserve exact original.

    Output is an independent bounded temp path; caller must validate original
    and result identity, hash the resulting bytes and atomically replace spool.
    No destination remains after failure. Inventory/values never escape.
    """
    try:
        inv = inventory(source)
        if not inv.found:
            return 0
        # Protect overlaps: match longest values first; replace only once per
        # input string so the marker itself cannot be reprocessed.
        pattern = re.compile('|'.join(re.escape(v) for v in sorted(inv.secrets, key=lambda x: (-len(x), x)))) if inv.secrets else None
        changes = 0
        def scrub(value):
            nonlocal changes
            if value == MARK:
                return value
            result = pattern.sub(MARK, value) if pattern else value
            if result != value:
                changes += 1
            return result
        stack = []
        written = 0
        with os.fdopen(os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
            def emit(value):
                nonlocal written
                b = value.encode('utf-8')
                written += len(b)
                if written > remaining:
                    raise RedactionError('redacted archive exceeds spool budget')
                f.write(b)
            def start_value():
                if stack and stack[-1].kind == 'array':
                    if not stack[-1].first:
                        emit(',')
                    stack[-1].first = False
            for event, val in events(source):
                if event == 'map_key':
                    p = stack[-1]
                    key = scrub(val)
                    # Changed dynamic keys may collide; reject rather than
                    # lose a field. Track only a bounded set of keys per map.
                    if key in p.seen_keys:
                        raise RedactionError('duplicate or redacted map key collision')
                    if len(p.seen_keys) >= 100000:
                        raise RedactionError('map key inventory exceeds bound')
                    p.seen_keys.add(key)
                    if not p.first:
                        emit(',')
                    p.first = False
                    p.key = val
                    emit(json.dumps(key, ensure_ascii=False) + ':')
                    continue
                parent = stack[-1] if stack else None
                key = parent.key if parent and parent.kind == 'map' else ''
                direct = bool(parent and (parent.direct or sensitive(key)))
                if event in ('start_map', 'start_array'):
                    start_value()
                    emit('{' if event == 'start_map' else '[')
                    stack.append(Frame(event[6:], direct, key))
                elif event in ('end_map', 'end_array'):
                    stack.pop()
                    emit('}' if event == 'end_map' else ']')
                else:
                    start_value()
                    if val is not None and val != '' and not (event == 'string' and val.strip().lower() in MASKED) and direct:
                        changes += 1
                        emit(json.dumps(MARK))
                    elif event == 'string':
                        emit(json.dumps(scrub(val), ensure_ascii=False))
                    elif (event, str(val)) in inv.numeric:
                        changes += 1
                        emit(json.dumps(MARK))
                    elif event == 'number':
                        emit(str(val))
                    else:
                        emit(json.dumps(val))
            f.flush()
            os.fsync(f.fileno())
        # Validate transformed JSON and rerun the detector; known secrets are
        # also checked across decoded strings and keys (no raw file grep).
        for event, val in events(destination):
            if event in ('string', 'map_key') and val != MARK and pattern and pattern.search(val):
                raise RedactionError('redaction verification failed')
        if inventory(destination).found:
            raise RedactionError('credential pattern remains after redaction')
        if changes == 0:
            raise RedactionError('identified credential was not redacted')
        return changes
    except Exception:
        destination.unlink(missing_ok=True)
        raise
