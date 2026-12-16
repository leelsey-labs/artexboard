# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""The board's view in the Prometheus text format; ARTEX has no metrics endpoint of its own.

Run counts, pending approvals, open questions and guard violations are read from the database on every scrape.
The version gate, the last loop iteration and failed syncs exist only in the daemon process, which is not the web
process, so the daemon reports them through record_tick and sync_failed into DATA_DIR/daemon-state.json. The sync
error counter restarts from zero with the daemon, which Prometheus treats as a counter reset."""

import json
import os
import tempfile
import threading
import time

from django.conf import settings
from django.db.models import Count
from django.http import Http404, HttpResponse

from runs.models import Run

STATE_FILE = 'daemon-state.json'
LOOPBACK = ('127.0.0.1', '::1')
CONTENT_TYPE = 'text/plain; version=0.0.4; charset=utf-8'
# A proxy on the same host makes every client look local; requests it forwarded are not treated as loopback.
_PROXY_HEADERS = ('HTTP_X_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_X_REAL_IP')

_lock = threading.Lock()
_state = {'gate_ok': False, 'last_tick': 0, 'sync_errors': 0}


def _path():
    return settings.DATA_DIR / STATE_FILE


def _write():
    path = _path()
    fd, tmp = tempfile.mkstemp(prefix='.daemon-state-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(_state, f)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def record_tick(gate_ok, now=None):
    """Called by the daemon after each loop iteration."""
    with _lock:
        _state['gate_ok'] = bool(gate_ok)
        _state['last_tick'] = int(now.timestamp() if now is not None else time.time())
        _write()


def sync_failed():
    """Called by the daemon when a run sync fails."""
    with _lock:
        _state['sync_errors'] += 1
        _write()


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else 0


def _daemon_state():
    try:
        with open(_path()) as f:
            raw = json.load(f)
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    return raw.get('gate_ok') is True, _int(raw.get('last_tick')), _int(raw.get('sync_errors'))


def render():
    """The exposition text."""
    out = ['# HELP artex_board_runs Runs by board state.', '# TYPE artex_board_runs gauge']
    for row in Run.objects.values('state').annotate(n=Count('id')).order_by('state'):
        out.append(f'artex_board_runs{{state={json.dumps(row["state"])}}} {row["n"]}')
    pending = questions = guard_issues = 0
    for live in Run.objects.filter(state=Run.State.ACTIVE).values_list('live', flat=True):
        if not isinstance(live, dict):
            continue
        pending += _int(live.get('pending_approvals'))
        questions += _int(live.get('open_questions'))
        if live.get('guards_ok') is not True and live.get('synced_at'):
            guard_issues += 1
    gate_ok, last_tick, sync_errors = _daemon_state()

    def gauge(name, help_text, value):
        out.extend((f'# HELP {name} {help_text}', f'# TYPE {name} gauge', f'{name} {value}'))

    gauge('artex_board_pending_approvals', 'Approvals waiting for a person across active runs.', pending)
    gauge('artex_board_open_questions', 'ask_operator questions waiting across active runs.', questions)
    gauge('artex_board_guard_violations', 'Active runs whose task has turbo on or the target gate off.', guard_issues)
    gauge('artex_board_version_gate_ok', '1 when the ARTEX version is allowed and writes are enabled.', int(gate_ok))
    gauge('artex_board_last_tick_timestamp_seconds', 'Unix time of the last loop iteration.', last_tick)
    out.extend(('# HELP artex_board_sync_errors_total Failed run syncs.',
                '# TYPE artex_board_sync_errors_total counter', f'artex_board_sync_errors_total {sync_errors}'))
    return '\n'.join(out) + '\n'


def _loopback(request):
    if any(request.META.get(h) for h in _PROXY_HEADERS):
        return False
    return request.META.get('REMOTE_ADDR') in LOOPBACK


def allowed(request):
    if _loopback(request):
        return True
    user = request.user
    return user.is_authenticated and user.is_active and user.is_staff and user.has_perm('runs.view_run')


def metrics_view(request):
    """Loopback clients and staff with runs.view_run only; everyone else gets 404 so the endpoint stays hidden."""
    if request.method != 'GET' or not allowed(request):
        raise Http404
    return HttpResponse(render(), content_type=CONTENT_TYPE)


def daemon_state():
    """(gate_ok, last_tick, sync_errors) as the daemon last recorded them."""
    return _daemon_state()
