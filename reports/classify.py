# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""CWE and OWASP ids. ARTEX's vulnclass is free text, so classify() only suggests ids until a person confirms them
at triage."""

import re
import unicodedata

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


def classify(vulnclass):
    """Suggested (cwe, owasp) id lists for a free-text vulnerability class; empty lists when nothing matches."""
    text = ' ' + ' '.join(words(vulnclass)) + ' '
    for keywords, cwe, owasp in _RULES:
        if any(f' {k} ' in text for k in keywords):
            return list(cwe), list(owasp)
    return [], []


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
