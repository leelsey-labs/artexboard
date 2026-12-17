# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""CWE and OWASP ids and report categories. ARTEX's vulnclass is free text, so classify() only suggests them until a
person confirms them at triage. The rules and categories are the built-in ones below unless
DATA_DIR/classification.json replaces them."""

import json
import re
import unicodedata
from pathlib import Path

from django.conf import settings

MAX_RULES = 500
MAX_CATEGORIES = 100
MAX_KEYWORDS = 50
MAX_KEYWORD_CHARS = 200
UNCATEGORISED = 'Uncategorised'  # the group for findings with no category
MAX_FILE_BYTES = 1 << 20
_CATEGORY = re.compile(r"^\w[\w .,&/()'+-]{0,79}\Z")

_CWE = re.compile(r'^CWE-[1-9][0-9]{0,4}\Z')
_OWASP = re.compile(r'^(A(0[1-9]|10):2021|API([1-9]|10):2023)\Z')


def valid_cwe(id):
    """Accepts ids such as CWE-89."""
    return isinstance(id, str) and bool(_CWE.match(id))


def valid_owasp(id):
    """Accepts OWASP Top 10 2021 (A03:2021) and API Security Top 10 2023 (API1:2023) ids."""
    return isinstance(id, str) and bool(_OWASP.match(id))


# Tried in order; specific rules come first.
_RULES = (
    (('nosql injection', 'nosqli'), ('CWE-943',), ('A03:2021',)),
    (('sql injection', 'sqli'), ('CWE-89',), ('A03:2021',)),
    (('command injection', 'os command', 'rce', 'remote code execution'), ('CWE-78',), ('A03:2021',)),
    (('template injection', 'ssti'), ('CWE-1336',), ('A03:2021',)),
    (('cross site scripting', 'xss'), ('CWE-79',), ('A03:2021',)),
    (('server side request forgery', 'ssrf'), ('CWE-918',), ('A10:2021', 'API7:2023')),
    (('xml external entity', 'xxe'), ('CWE-611',), ('A05:2021',)),
    (('path traversal', 'directory traversal', 'lfi', 'local file inclusion'), ('CWE-22',), ('A01:2021',)),
    (('idor', 'bola', 'insecure direct object', 'object level authorization'), ('CWE-639',),
     ('A01:2021', 'API1:2023')),
    (('bfla', 'function level authorization'), ('CWE-285',), ('A01:2021', 'API5:2023')),
    (('mass assignment', 'bopla', 'property level authorization'), ('CWE-915',), ('A08:2021', 'API3:2023')),
    (('privilege escalation',), ('CWE-269',), ('A01:2021',)),
    (('broken access control', 'access control', 'authorization bypass', 'authz'), ('CWE-285',), ('A01:2021',)),
    (('jwt', 'signature verification'), ('CWE-347',), ('A02:2021', 'API2:2023')),
    (('authentication bypass', 'auth bypass', 'broken authentication'), ('CWE-287',), ('A07:2021', 'API2:2023')),
    (('default credentials', 'weak password', 'weak credentials'), ('CWE-521',), ('A07:2021',)),
    (('brute force', 'credential stuffing'), ('CWE-307',), ('A07:2021',)),
    (('csrf', 'cross site request forgery'), ('CWE-352',), ('A01:2021',)),
    (('open redirect',), ('CWE-601',), ('A01:2021',)),
    (('file upload', 'unrestricted upload'), ('CWE-434',), ('A04:2021',)),
    (('deserialization', 'deserialisation'), ('CWE-502',), ('A08:2021',)),
    (('race condition',), ('CWE-362',), ('A04:2021',)),
    (('request smuggling',), ('CWE-444',), ('A05:2021',)),
    (('cors',), ('CWE-942',), ('A05:2021',)),
    (('rate limit', 'resource consumption'), ('CWE-770',), ('A04:2021', 'API4:2023')),
    (('known vulnerability', 'outdated', 'vulnerable component', 'cve'), ('CWE-1104',), ('A06:2021',)),
    (('information disclosure', 'information leak', 'sensitive data exposure', 'data exposure'), ('CWE-200',),
     ('A01:2021',)),
    (('misconfiguration', 'security header'), ('CWE-16',), ('A05:2021',)),
)


# OWASP Top 10 2021 names, the built-in categories; a built-in rule's category is that of its first OWASP id.
_OWASP_NAMES = {
    'A01:2021': 'Broken access control', 'A02:2021': 'Cryptographic failures', 'A03:2021': 'Injection',
    'A04:2021': 'Insecure design', 'A05:2021': 'Security misconfiguration',
    'A06:2021': 'Vulnerable and outdated components', 'A07:2021': 'Identification and authentication failures',
    'A08:2021': 'Software and data integrity failures', 'A09:2021': 'Security logging and monitoring failures',
    'A10:2021': 'Server-side request forgery',
}


def builtin():
    """The built-in rules and categories, in the form classification.json takes."""
    return {
        'categories': list(_OWASP_NAMES.values()),
        'rules': [{'keywords': list(k), 'cwe': list(c), 'owasp': list(o), 'category': _OWASP_NAMES[o[0]]}
                  for k, c, o in _RULES],
    }


def _ids(value, check, label, where):
    if not isinstance(value, list) or not all(isinstance(x, str) and check(x) for x in value):
        raise ValueError(f'{where}: {label} must be a list of ids such as '
                         + ('CWE-89' if label == 'cwe' else 'A03:2021'))
    return list(dict.fromkeys(value))


def validate(data):
    """The classification with keywords normalised; raises ValueError naming what is wrong."""
    if not isinstance(data, dict) or set(data) != {'categories', 'rules'}:
        raise ValueError('want exactly {"categories": [...], "rules": [...]}')
    cats = data['categories']
    if not isinstance(cats, list) or len(cats) > MAX_CATEGORIES:
        raise ValueError(f'categories must be a list of at most {MAX_CATEGORIES} names')
    for c in cats:
        if not isinstance(c, str) or not _CATEGORY.match(c) or c != c.strip():
            raise ValueError(f'category {c!r} must be 1 to 80 letters, digits, spaces and . , & / ( ) \' + -, '
                             'starting with a letter or digit')
    if any(c.casefold() == UNCATEGORISED.casefold() for c in cats):
        raise ValueError(f'{UNCATEGORISED!r} is the group for findings with no category; choose another name')
    if len(set(cats)) != len(cats):
        raise ValueError('categories must not repeat')
    rules = data['rules']
    if not isinstance(rules, list) or len(rules) > MAX_RULES:
        raise ValueError(f'rules must be a list of at most {MAX_RULES} rules')
    out = []
    for n, r in enumerate(rules, 1):
        where = f'rule {n}'
        if not isinstance(r, dict) or not set(r) <= {'keywords', 'cwe', 'owasp', 'category'} or 'keywords' not in r:
            raise ValueError(f'{where}: want keywords and any of cwe, owasp, category')
        kws = r['keywords']
        if (not isinstance(kws, list) or not 0 < len(kws) <= MAX_KEYWORDS
                or not all(isinstance(k, str) and len(k) <= MAX_KEYWORD_CHARS for k in kws)):
            raise ValueError(f'{where}: keywords must be a list of 1 to {MAX_KEYWORDS} phrases of at most '
                             f'{MAX_KEYWORD_CHARS} characters')
        norm = [' '.join(words(k)) for k in kws]
        if not all(norm):
            raise ValueError(f'{where}: a keyword has no letters or digits')
        rule = {'keywords': list(dict.fromkeys(norm)), 'cwe': _ids(r.get('cwe', []), valid_cwe, 'cwe', where),
                'owasp': _ids(r.get('owasp', []), valid_owasp, 'owasp', where), 'category': r.get('category', '')}
        if not isinstance(rule['category'], str):
            raise ValueError(f'{where}: category must be a string')
        if rule['category'] and rule['category'] not in cats:
            raise ValueError(f'{where}: category {rule["category"]!r} is not in categories')
        if not (rule['cwe'] or rule['owasp'] or rule['category']):
            raise ValueError(f'{where}: give at least one of cwe, owasp, category')
        out.append(rule)
    return {'categories': list(cats), 'rules': out}


def path():
    return Path(settings.DATA_DIR) / 'classification.json'


_cache = {}


def active():
    """The classification in use: classification.json if it exists, else the built-in one. A file that cannot be
    used raises ValueError rather than silently falling back."""
    p = path()
    try:
        st = p.stat()
    except FileNotFoundError:
        return builtin()
    key = (str(p), st.st_ino, st.st_mtime_ns, st.st_size, st.st_ctime_ns)
    if _cache.get('key') != key:
        if st.st_size > MAX_FILE_BYTES:
            raise ValueError(f'{p.name} exceeds {MAX_FILE_BYTES} bytes')
        try:
            data = validate(json.loads(p.read_bytes()))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f'{p.name} is not valid JSON: {exc}') from None
        _cache.update(key=key, data=data)
    return _cache['data']


def suggest(vulnclass, data=None):
    """Suggested (cwe, owasp, category) for a free-text vulnerability class; the first matching rule wins."""
    data = data or active()
    text = ' ' + ' '.join(words(vulnclass)) + ' '
    for r in data['rules']:
        if any(f' {k} ' in text for k in r['keywords']):
            return list(r['cwe']), list(r['owasp']), r['category']
    return [], [], ''


def classify(vulnclass):
    """Suggested (cwe, owasp) id lists; empty lists when nothing matches."""
    cwe, owasp, _ = suggest(vulnclass)
    return cwe, owasp


def _word_char(ch):
    return ch.isalpha() or unicodedata.category(ch) == 'Nd'


def words(s):
    """s lowercased and split on every run of characters that are not letters or digits."""
    out, cur = [], []
    for ch in (s or '').lower():
        if _word_char(ch):
            cur.append(ch)
        elif cur:
            out.append(''.join(cur))
            cur = []
    if cur:
        out.append(''.join(cur))
    return out
