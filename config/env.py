# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import os

from django.core.exceptions import ImproperlyConfigured

# An empty value counts as not set.
TRUE = {'1', 'true', 'yes', 'on'}
FALSE = {'0', 'false', 'no', 'off'}


def load_env_file(path):
    """Read KEY=VALUE lines into os.environ; variables already set win."""
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except FileNotFoundError:
        return
    for number, line in enumerate(lines, start=1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        key = key.removeprefix('export ').strip()
        if not sep or not key.isidentifier():
            raise ImproperlyConfigured(f'{path.name} line {number}: expected KEY=VALUE.')
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
            value = value[1:-1]
        os.environ.setdefault(key, value)


def env_str(name, default=''):
    return os.environ.get(name, '').strip() or default


def env_required(name):
    value = os.environ.get(name, '')
    if not value:
        raise ImproperlyConfigured(f'Set {name} in the environment or in .env (see .env.example).')
    return value


def env_bool(name, default=False):
    value = os.environ.get(name, '').strip().lower()
    if not value:
        return default
    if value in TRUE:
        return True
    if value in FALSE:
        return False
    raise ImproperlyConfigured(f'{name} must be true or false.')


def env_int(name, default):
    value = os.environ.get(name, '').strip()
    if not value:
        return default
    try:
        return int(value)
    except ValueError:
        raise ImproperlyConfigured(f'{name} must be a whole number.') from None


def env_list(name, default=()):
    value = os.environ.get(name, '').strip()
    if not value:
        return list(default)
    return [item.strip() for item in value.split(',') if item.strip()]
