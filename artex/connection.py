# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Where the board finds ARTEX. Once an address is saved in the admin, the board uses only what it keeps there: the
address and allowed versions in its database, and the password in a file only the board's user can read. Until then
it uses the ARTEXBOARD_ARTEX_* environment variables. The two are never mixed, so a password only goes to the address
it was saved for. Changes are audited, and the password and setup token never reach the audit log; they skip the
version gate, which itself needs a working connection."""

import contextlib
import fcntl
import json
import os
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path

from django.conf import settings

from audit.log import Log
from core.text import line

from . import contract
from .client import APIError, ArtexError, Client, parse_origin, valid_id
from .models import Connection

BOARD, ENVIRONMENT = 'board', 'environment'
MIN_PASSWORD, MAX_PASSWORD_BYTES = 12, 72  # ARTEX's own limits
MAX_SECRET_FILE = 4096
STATUS_TIMEOUT = 10


@dataclass(frozen=True)
class Conf:
    source: str
    url: str
    password: str = field(repr=False)
    allowed: tuple


def _row():
    return Connection.objects.filter(pk=1).first()


def in_use():
    """(source, address) of the connection in use, without touching the password."""
    row = _row()
    return (BOARD, row.url) if row and row.url else (ENVIRONMENT, settings.ARTEX_URL)


def current():
    row = _row()
    if row and row.url:
        return Conf(BOARD, row.url, stored_password(row.url), tuple(row.allowed_versions or ()))
    return Conf(ENVIRONMENT, settings.ARTEX_URL, settings.ARTEX_PASSWORD, tuple(settings.ARTEX_ALLOWED_VERSIONS))


# password file

def _read_secret():
    """The saved {url, password}, or None when there is no file."""
    try:
        fd = os.open(settings.ARTEX_SECRET_FILE, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ArtexError(f'ARTEX password file: {exc.strerror}') from None
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077 or st.st_uid != os.getuid():
            raise ArtexError("ARTEX password file: must be a regular file only the board's user can read (mode 600)")
        data = f.read(MAX_SECRET_FILE + 1)
    try:
        d = json.loads(data) if len(data) <= MAX_SECRET_FILE else None
    except ValueError:
        d = None
    if not isinstance(d, dict) or not isinstance(d.get('url'), str) or not isinstance(d.get('password'), str):
        raise ArtexError('ARTEX password file: unreadable; save the password again')
    return d


def stored_password(url):
    """The saved password if it was saved for this address, else ''."""
    d = _read_secret()
    return d['password'] if d and d['url'] == url else ''


def _saved_quietly(url):
    """stored_password, with an unusable file counting as none: for writes that replace it."""
    try:
        return stored_password(url)
    except ArtexError:
        return ''


def _write_password(url, password):
    path = Path(settings.ARTEX_SECRET_FILE)
    tmp = path.with_name(path.name + '.tmp')
    try:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump({'url': url, 'password': password}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                tmp.unlink()
            raise
    except OSError as exc:
        raise ArtexError(f'ARTEX password file: could not save it ({exc.strerror})') from None


def _restore(url, before):
    if before:
        _write_password(url, before)
        return
    with contextlib.suppress(FileNotFoundError):
        Path(settings.ARTEX_SECRET_FILE).unlink()


@contextlib.contextmanager
def _locked():
    """One change to the password at a time, across the board's processes."""
    path = Path(settings.ARTEX_SECRET_FILE)
    try:
        fd = os.open(path.with_name(path.name + '.lock'), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise ArtexError(f'ARTEX password file: could not lock it ({exc.strerror})') from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


# changes

def valid_password(pw):
    if len(pw) < MIN_PASSWORD or len(pw.encode()) > MAX_PASSWORD_BYTES:
        raise ArtexError(f'the ARTEX password must be {MIN_PASSWORD} characters to {MAX_PASSWORD_BYTES} bytes')
    if any(ord(c) < 32 or ord(c) == 127 for c in pw):
        raise ArtexError('the ARTEX password must not contain control characters')
    return pw


def _without(fn, *hidden):
    """fn, with any error that quotes a secret re-raised without it, so the audit log never records one."""
    def call():
        try:
            return fn()
        except ArtexError as exc:
            msg = str(exc)
            for s in hidden:
                if s:
                    msg = msg.replace(s, '[secret]')
            if msg != str(exc):
                raise ArtexError(msg) from None
            raise
    return call


def _board_url():
    source, url = in_use()
    if source != BOARD:
        raise ArtexError('save the ARTEX address here first; until then the board uses the environment')
    return url


def _client(url, password='', timeout=None):
    origin = parse_origin(url, settings.ARTEX_ALLOW_INSECURE_HTTP)
    return Client(origin, password, timeout=timeout) if timeout else Client(origin, password)


def set_address(actor, url, password=''):
    """Save the address, checking a password given with it by signing in. A saved password stays tied to the
    address it was saved for, and allowed versions are cleared for a new address: it may be another ARTEX."""
    origin = parse_origin((url or '').strip(), settings.ARTEX_ALLOW_INSECURE_HTTP)
    if password:
        valid_password(password)
    row = _row()
    same = row is not None and row.url == origin
    detail = {'url': origin, 'password': 'entered' if password else ('saved' if _saved_quietly(origin) else 'none')}
    if row and not same and row.allowed_versions:
        detail['allowed_versions'] = 'cleared'

    def apply():
        if password:
            _client(origin, password).health()
        with _locked():
            Connection.objects.update_or_create(pk=1, defaults={
                'url': origin, 'updated_by': actor,
                'allowed_versions': row.allowed_versions if same else []})
            if password:
                _write_password(origin, password)

    Log(actor).do('artex.connection.address', origin, detail, _without(apply, password))
    return origin


def _took(url, password):
    """After a failed setup: 'yes' when ARTEX has this password, 'no' when it surely has not, else 'unknown'."""
    c = _client(url, password)
    try:
        if not c.auth_status():
            return 'no'
        c.health()  # signs in with it
        return 'yes'
    except APIError as exc:
        return 'no' if exc.status == 401 else 'unknown'
    except ArtexError:
        return 'unknown'


def initialise(actor, setup_token, password=''):
    """Set the password of an ARTEX that has none, with the setup token from its log. Without a password the board
    makes one that only it knows. It is saved before it is sent, and removed only when ARTEX surely did not take
    it, so a lost or failed reply cannot lock the board out."""
    url = _board_url()
    token = (setup_token or '').strip()
    if not token or len(token) > 200 or any(ord(c) < 33 or ord(c) == 127 for c in token):
        raise ArtexError('enter the setup token from the ARTEX log')
    generated = not password
    password = valid_password(password or secrets.token_urlsafe(32))

    def apply():
        with _locked():
            client = _client(url, password)
            if client.auth_status():
                raise ArtexError('ARTEX already has a password: save it here instead')
            before = _saved_quietly(url)
            _write_password(url, password)
            try:
                client.initialise(token)
            except ArtexError as exc:
                took = _took(url, password)
                if took == 'yes':
                    return
                if took == 'no':
                    _restore(url, before)
                    raise
                raise ArtexError(f'{exc}. The board kept the password it sent, in case ARTEX took it: reload this '
                                 'page to see whether ARTEX has a password now') from None

    Log(actor).do('artex.connection.init', url, {'password': 'generated' if generated else 'entered'},
                  _without(apply, password, token))


def set_password(actor, password):
    """Save the password of an ARTEX that has one, after signing in with it."""
    url = _board_url()
    valid_password(password)

    def apply():
        _client(url, password).health()
        with _locked():
            _write_password(url, password)

    Log(actor).do('artex.connection.password', url, None, _without(apply, password))


def allow_version(actor):
    """Allow writes against the version ARTEX reports now, once its responses match the board's spec."""
    url = _board_url()
    client = Client.from_settings()
    version = line(str(client.health().get('version') or ''), 64)
    if not version:
        raise ArtexError('ARTEX reported no version')

    def apply():
        # One of its tasks, if any, so the task endpoints are checked too.
        ids = [str(t.get('id')) for t in client.list_tasks() if isinstance(t, dict)]
        task = next((i for i in ids if valid_id(i)), '')
        failed = [c.name for c in contract.check(client, task) if not c.ok]
        if failed:
            raise ArtexError(f'{len(failed)} endpoint(s) do not match the spec ({", ".join(failed)}); run manage.py '
                             f'contract to review them before allowing {version}')
        row = _row()
        if row.url != url:
            raise ArtexError('the ARTEX address changed meanwhile; try again')
        if version not in row.allowed_versions:
            row.allowed_versions = [*row.allowed_versions, version]
        row.updated_by = actor
        row.save()

    Log(actor).do('artex.version.allow', version, {'url': url}, apply)
    return version


def remove_version(actor, version):
    _board_url()
    row = _row()
    if version not in row.allowed_versions:
        raise ArtexError(f'version {line(version, 64)} is not allowed')

    def apply():
        row.allowed_versions = [v for v in row.allowed_versions if v != version]
        row.updated_by = actor
        row.save()

    Log(actor).do('artex.version.remove', version, None, apply)


# status

def status():
    """What the admin page shows: the connection in use and what ARTEX says about it now. Never raises."""
    row = _row()
    board = bool(row and row.url)
    out = {'source': BOARD if board else ENVIRONMENT, 'url': row.url if board else settings.ARTEX_URL,
           'allowed': list(row.allowed_versions or []) if board else list(settings.ARTEX_ALLOWED_VERSIONS),
           'password': False, 'saved_for': '', 'checked': False, 'reachable': False, 'initialised': None,
           'signed_in': None,
           'version': '', 'error': ''}
    try:
        password = stored_password(out['url']) if board else settings.ARTEX_PASSWORD
        if board and not password:
            d = _read_secret()
            out['saved_for'] = d['url'] if d else ''
    except ArtexError as exc:
        out['error'] = line(str(exc), 300)
        return out
    out['password'] = bool(password)
    if not out['url']:
        return out
    out['checked'] = True
    try:
        c = _client(out['url'], password, timeout=STATUS_TIMEOUT)
        out['initialised'] = c.auth_status()
        out['reachable'] = True
        if password and out['initialised']:
            out['version'] = line(str(c.health().get('version') or ''), 64)
            out['signed_in'] = True
    except APIError as exc:
        if out['reachable'] and exc.status == 401:
            out['signed_in'] = False
        out['error'] = line(str(exc), 300)
    except ArtexError as exc:
        out['error'] = line(str(exc), 300)
    return out
