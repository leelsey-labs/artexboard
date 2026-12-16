# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Check profile validation and rendering into an ARTEX createTask request plus operator-approved scope rows."""

import re
import urllib.parse

from django.template import Context, Engine, TemplateSyntaxError

from artex import client as artex
from core.text import has_control

from .models import ENGAGEMENT, RUN_KEY

MIN_GOAL_BYTES = 80  # ARTEX rejects shorter goals (server/goal_gate.go)
MAX_LLM_PROFILES = 8
TARGETLESS = '[targetless]'
HOST = re.compile(r'^[A-Za-z0-9.\-:\[\]]{1,253}$')
ENGAGEMENT_RE = re.compile(ENGAGEMENT)


class _Missing(str):
    """string_if_invalid that turns a reference to an unset field into an error."""

    def __contains__(self, item):
        return True

    def __mod__(self, var):
        raise ValueError(f'the template refers to {getattr(var, 'var', var)!r}, which this run does not have')


_engine = Engine(autoescape=False, string_if_invalid=_Missing('%s'), builtins=[], libraries={})


def _parse(name, text):
    try:
        return _engine.from_string(text or '')
    except TemplateSyntaxError as exc:
        raise ValueError(f'{name}: {exc}') from None


def _render(name, text, data):
    try:
        return _parse(name, text).render(Context(data, autoescape=False)).strip()
    except ValueError as exc:
        raise ValueError(f'render {name}: {exc}') from None


def valid_engagement(value):
    return bool(ENGAGEMENT_RE.match(value or ''))


def validate_profile(p):
    """Everything that does not depend on the target. Raises ValueError."""
    if p.turbo:
        raise ValueError('turbo must be off: ARTEX auto-approves with turbo on')
    if not p.target_gate:
        raise ValueError('target gate must be on: new hosts must wait for operator approval')
    if not p.timeout_seconds or p.timeout_seconds <= 0:
        raise ValueError('timeout seconds must be > 0 (0 means no limit in ARTEX)')
    if p.task_mode and p.task_mode not in artex.TASK_MODES:
        raise ValueError(f'task mode {p.task_mode!r} is not one of {artex.TASK_MODES}')
    if p.coverage_profile and p.coverage_profile not in artex.COVERAGE_PROFILES:
        raise ValueError(f'coverage profile {p.coverage_profile!r} is not one of {artex.COVERAGE_PROFILES}')
    if not isinstance(p.coverage_risk_classes, list) or not all(isinstance(c, str) for c in p.coverage_risk_classes):
        raise ValueError('coverage risk classes must be a list of strings')
    if not (p.goal_template or '').strip():
        raise ValueError('a goal template is required')
    names = p.llm_profiles
    if not isinstance(names, list) or not all(isinstance(n, str) and n.strip() and not has_control(n) for n in names):
        raise ValueError('LLM profiles must be a list of ARTEX profile names')
    if len(set(names)) != len(names) or len(names) > MAX_LLM_PROFILES:
        raise ValueError(f'LLM profiles must name at most {MAX_LLM_PROFILES} profiles, each once')
    templates = {'goal_template': p.goal_template, 'description_template': p.description_template}
    if not isinstance(p.intercept_rules, list):
        raise ValueError('intercept rules must be a list')
    for i, r in enumerate(p.intercept_rules):
        if not isinstance(r, dict) or set(r) - {'enabled', 'action', 'kind', 'pattern', 'note'}:
            raise ValueError(f'intercept_rules[{i}] must have only enabled, action, kind, pattern and note')
        if r.get('action') and r['action'] not in artex.RULE_ACTIONS:
            raise ValueError(f'intercept_rules[{i}].action {r["action"]!r} is not one of {artex.RULE_ACTIONS}')
        if r.get('kind') not in artex.RULE_KINDS:
            raise ValueError(f'intercept_rules[{i}].kind {r.get("kind")!r} is not one of {artex.RULE_KINDS}')
        if not isinstance(r.get('enabled', True), bool):
            raise ValueError(f'intercept_rules[{i}].enabled must be true or false')
        templates[f'intercept_rules[{i}].pattern'] = r.get('pattern') or ''
    if not isinstance(p.scope, list):
        raise ValueError('scope must be a list')
    for i, s in enumerate(p.scope):
        if not isinstance(s, dict) or set(s) - {'kind', 'value', 'reason'}:
            raise ValueError(f'scope[{i}] must have only kind, value and reason')
        if s.get('kind') not in artex.SCOPE_KINDS:
            raise ValueError(f'scope[{i}].kind {s.get("kind")!r} is not one of {artex.SCOPE_KINDS}')
        templates[f'scope[{i}].value'] = s.get('value') or ''
    for name, text in templates.items():
        _parse(name, text)


def target_data(base_url, hosts=(), root_domain='', engagement=''):
    """Validate the target; expose only the fields that are set."""
    if not base_url or any(ch.isspace() for ch in base_url) or has_control(base_url):
        raise ValueError('target: base URL must not contain whitespace or control characters')
    u = urllib.parse.urlsplit(base_url)
    if u.scheme not in ('http', 'https') or not u.hostname or u.username or u.password:
        raise ValueError(f'target: base URL {base_url!r} must be http(s) with a host and no credentials')
    hosts = list(hosts) or [u.hostname]
    for h in hosts:
        if not HOST.match(h):
            raise ValueError(f'target: invalid host {h!r}')
    data = {'base_url': base_url, 'hosts': hosts}
    if root_domain:
        if not HOST.match(root_domain):
            raise ValueError(f'target: invalid root domain {root_domain!r}')
        data['root_domain'] = root_domain
    if engagement:
        if not valid_engagement(engagement):
            raise ValueError(f'target: invalid engagement id {engagement!r}')
        data['engagement_id'] = engagement
    return data


def _check_goal(goal, data):
    """Mirror ARTEX's goal gate so a bad profile fails before the task is created; [targetless] goals skip it."""
    if TARGETLESS in goal:
        return
    if len(goal.encode()) < MIN_GOAL_BYTES:
        raise ValueError(f'rendered goal is {len(goal.encode())} bytes; ARTEX requires at least {MIN_GOAL_BYTES}')
    if data['base_url'] in goal or any(h in goal for h in data['hosts']):
        return
    raise ValueError('rendered goal does not name the target base URL or any target host')


def render(p, run_key, base_url, hosts=(), root_domain='', engagement=''):
    """(hosts, request, scope rows) for one run. Raises ValueError."""
    validate_profile(p)
    if not RUN_KEY.match(run_key or ''):
        raise ValueError(f'run key {run_key!r} must match {RUN_KEY.pattern}')
    data = target_data(base_url, hosts, root_domain, engagement)
    data.update(run_key=run_key, profile_id=p.slug, profile_version=p.version)
    goal = _render('goal_template', p.goal_template, data)
    _check_goal(goal, data)
    desc = f'artexboard check {p.slug} v{p.version} (run {run_key})'
    if p.description_template:
        desc = _render('description_template', p.description_template, data)
    req = {
        'name': f'board:{p.slug}@v{p.version}:{run_key}', 'description': desc, 'goal': goal,
        'timeout_seconds': p.timeout_seconds, 'turbo': False, 'target_gate': True,
    }
    if p.plan_quiet_mode is not None:
        req['plan_quiet_mode'] = p.plan_quiet_mode
    if p.task_mode:
        req['task_mode'] = p.task_mode
    if p.coverage_profile:
        req['coverage_profile'] = p.coverage_profile
    if p.coverage_risk_classes:
        req['coverage_risk_classes'] = list(p.coverage_risk_classes)
    rules = []
    for i, r in enumerate(p.intercept_rules):
        pattern = _render(f'intercept_rules[{i}].pattern', r.get('pattern') or '', data)
        if not pattern:
            raise ValueError(f'intercept_rules[{i}].pattern rendered empty')
        rule = {'enabled': r.get('enabled', True), 'action': r.get('action') or 'block', 'kind': r['kind'],
                'pattern': pattern}
        if r.get('note'):
            rule['note'] = r['note']
        rules.append(rule)
    if rules:
        req['intercept_rules'] = rules
    scope = []
    for i, s in enumerate(p.scope):
        value = _render(f'scope[{i}].value', s.get('value') or '', data)
        if not value:
            raise ValueError(f'scope[{i}].value rendered empty')
        scope.append({'kind': s['kind'], 'value': value,
                      'reason': s.get('reason') or f'artexboard {p.slug} v{p.version} run {run_key}'})
    artex.check_task_safety(req)
    return data['hosts'], req, scope
