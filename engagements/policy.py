# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Whether a run may start under its engagement, and whether a running one has left its window. ARTEX knows
nothing of engagements: the board refuses what falls outside one before a task is created."""

import ipaddress
import re
import urllib.parse

from django.utils import timezone

from core.text import has_control

from .models import Engagement

KINDS = ('domain', 'host', 'ip', 'cidr')
_NAME = re.compile(r'^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,62}[a-z0-9_])?)*$')
# ARTEX scope rows and intercept-rule kinds the board can check against an engagement.
DOMAIN_SCOPE = ('root_domain', 'subdomain')
DOMAIN_RULES = ('exact_domain', 'domain_suffix')


class OutOfBounds(ValueError):
    """The run falls outside its engagement."""


def validate_rows(rows, name):
    if not isinstance(rows, list):
        raise ValueError(f'{name} must be a list')
    for i, r in enumerate(rows):
        if not isinstance(r, dict) or set(r) - {'kind', 'value', 'note'} or r.get('kind') not in KINDS:
            raise ValueError(f'{name}[{i}] must be {{"kind": one of {", ".join(KINDS)}, "value": ..., "note": ...}}')
        value = r.get('value')
        if not isinstance(value, str) or has_control(value):
            raise ValueError(f'{name}[{i}].value must be text')
        try:
            _row(r)
        except ValueError:
            raise ValueError(f'{name}[{i}].value {value!r} is not a valid {r["kind"]}') from None


def _row(r):
    kind, value = r['kind'], r['value'].strip().lower().rstrip('.')
    if kind in ('domain', 'host'):
        if not _NAME.match(value):
            raise ValueError(value)
        return kind, value
    if kind == 'ip':
        return kind, ipaddress.ip_address(value)
    return kind, ipaddress.ip_network(value, strict=False)


def _addr(host):
    try:
        return ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        return None


def _covers(row, host):
    """Whether one row covers a host name or address."""
    kind, value = _row(row)
    host = host.strip().lower().rstrip('.')
    addr = _addr(host)
    if kind == 'domain':
        return addr is None and (host == value or host.endswith('.' + value))
    if kind == 'host':
        return host == value
    if addr is None:
        return False
    return addr == value if kind == 'ip' else addr in value


def _covers_net(row, net):
    kind, value = _row(row)
    if kind == 'cidr':
        return net.version == value.version and net.subnet_of(value)
    return kind == 'ip' and net.num_addresses == 1 and net.network_address == value


def allows_host(e, host):
    return any(_covers(r, host) for r in e.scope) and not any(_covers(r, host) for r in e.exclusions)


def _allows_domain(e, domain):
    """A whole domain: in scope by a domain row, and with no exclusion inside it (an excluded subdomain would be
    reachable through it)."""
    domain = domain.strip().lower().rstrip('.')
    if not any(_row(r)[0] == 'domain' and _covers(r, domain) for r in e.scope):
        return False
    return not any(_row(r)[0] in ('domain', 'host') and (_covers(r, domain) or _covers(
        {'kind': 'domain', 'value': domain}, r['value'])) for r in e.exclusions)


def _allows_net(e, value):
    net = ipaddress.ip_network(value, strict=False)
    if not any(_covers_net(r, net) for r in e.scope):
        return False
    return not any(_row(r)[0] in ('ip', 'cidr') and (net.overlaps(_row(r)[1]) if _row(r)[0] == 'cidr'
                                                     else _row(r)[1] in net) for r in e.exclusions)


def window_problem(e, now=None):
    """Why runs may not go on under e now, or ''."""
    now = now or timezone.now()
    if e.closed:
        return f'engagement {e.slug} is closed'
    if not e.starts_at or not e.ends_at:
        return f'engagement {e.slug} has no authorised window'
    if now < e.starts_at:
        return f'the authorised window of engagement {e.slug} has not started'
    if now >= e.ends_at:
        return f'the authorised window of engagement {e.slug} has ended'
    return ''


def _scope_host(value):
    """The domain a scope row reaches as ARTEX will use it, or '' when it is not a plain host name. ARTEX splits
    off anything after a colon as a port without checking it, so a value with a colon or brackets could be stored
    as a different host than the one checked here; those are refused. A leading *. reaches the domain itself, as
    ARTEX's egress grants strip it."""
    host = value.strip().lower().rstrip('.')
    host = host[2:] if host.startswith('*.') else host
    return host if _NAME.match(host) else ''


def _widest_root(value):
    """The widest domain ARTEX may store for a root_domain row. ARTEX keeps the registrable domain (eTLD+1) of
    what it is given, which is never wider than the last two labels; checking those keeps the row inside the
    engagement without a public suffix list. A row under a multi-label suffix such as co.uk is therefore refused:
    use subdomain for it."""
    host = _scope_host(value)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        return '.'.join(host.split('.')[-2:])


def check(slug, base_url, hosts, scope_rows, rules, now=None):
    """Raise OutOfBounds unless a run with these targets, ARTEX scope rows and intercept rules may start now."""
    e = Engagement.objects.filter(slug=slug).first()
    if e is None:
        raise OutOfBounds(f'no engagement {slug!r}: add it under Engagements, with its window, scope and '
                          'authorisation, before running against it')
    if problem := window_problem(e, now):
        raise OutOfBounds(problem)
    if not e.authorisation_sha256:
        raise OutOfBounds(f'engagement {e.slug} has no signed authorisation on file')
    if not e.scope:
        raise OutOfBounds(f'engagement {e.slug} has no scope')
    targets = [urllib.parse.urlsplit(base_url).hostname or '', *hosts]
    for h in targets:
        if not allows_host(e, h):
            raise OutOfBounds(f'{h} is outside the scope of engagement {e.slug}')
    for s in scope_rows:
        kind, value = s.get('kind'), str(s.get('value') or '')
        if kind in DOMAIN_SCOPE and not _scope_host(value):
            raise OutOfBounds(f'scope row {kind} {value} is not a plain host name: use letters, digits, hyphens and '
                              'dots, with no port, brackets or wildcard inside')
        if kind == 'root_domain':
            ok = _allows_domain(e, _widest_root(value))
        elif kind in DOMAIN_SCOPE:
            ok = _allows_domain(e, _scope_host(value))
        elif kind in ('ip', 'cidr'):
            try:
                ok = _allows_net(e, value)
            except ValueError:
                ok = False
        else:
            raise OutOfBounds(f'a {kind} scope row cannot be checked against engagement {e.slug}; use root_domain, '
                              'subdomain, ip or cidr')
        if not ok:
            raise OutOfBounds(f'scope row {kind} {value} reaches outside engagement {e.slug}')
    for r in rules:
        if r.get('action') != 'allow' or r.get('enabled') is False:
            continue
        kind, pattern = r.get('kind'), str(r.get('pattern') or '')
        if kind in DOMAIN_RULES:
            ok = _allows_domain(e, pattern) if kind == 'domain_suffix' else allows_host(e, pattern)
        elif kind in ('exact_ip', 'cidr'):
            try:
                ok = _allows_net(e, pattern)
            except ValueError:
                ok = False
        elif kind == 'exact_url':
            # a browser reads a backslash as a slash, so the host Python finds need not be the one a tool reaches
            ok = not re.search(r'[\\\s]', pattern) and allows_host(e, urllib.parse.urlsplit(pattern).hostname or '')
        else:
            ok = False
        if not ok:
            raise OutOfBounds(f'allow rule {kind} {pattern} reaches outside engagement {e.slug}')
    return e


def check_run(run, now=None):
    req = run.request or {}
    return check(run.engagement, run.base_url, run.hosts, run.scope, req.get('intercept_rules') or [], now)


def covering(kind, value, now=None):
    """The open, authorised engagement whose scope covers this target, or None. kind is host, domain, ip or
    cidr."""
    if kind in ('host', 'domain'):
        # as ARTEX stores it: a value such as evil.com/x.example.test is kept as evil.com
        value = _scope_host(value)
        if not value:
            return None
    for e in Engagement.objects.filter(closed=False).exclude(authorisation_sha256=''):
        if window_problem(e, now) or not e.scope:
            continue
        try:
            if (kind == 'host' and allows_host(e, value)) or (kind == 'domain' and _allows_domain(e, value)) or \
                    (kind in ('ip', 'cidr') and _allows_net(e, value)):
                return e
        except ValueError:
            continue
    return None
