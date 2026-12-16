# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Time-based one-time passwords (RFC 6238: HMAC-SHA1, six digits, 30-second steps, as every authenticator app
expects) and single-use recovery codes."""

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse

DIGITS = 6
STEP = 30
DRIFT = 1  # steps either side of now, for clock skew
ISSUER = 'artexboard'
RECOVERY_COUNT = 10
RECOVERY_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'  # no 0/o or 1/l/i to misread
RECOVERY_LENGTH = 16  # about 79 bits, so a plain SHA-256 digest is safe to store


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii')


def code_at(secret, step):
    mac = hmac.new(base64.b32decode(secret), struct.pack('>Q', step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    return str((int.from_bytes(mac[offset:offset + 4]) & 0x7FFFFFFF) % 10 ** DIGITS).zfill(DIGITS)


def digits(raw):
    """A typed code without spaces, or '' when it is not six digits."""
    s = ''.join((raw or '').split())
    return s if len(s) == DIGITS and s.isascii() and s.isdigit() else ''


def match(secret, raw, after=0, now=None):
    """The time step the code belongs to, or None. Steps at or before `after` were used already."""
    code = digits(raw)
    if not code:
        return None
    current = int((time.time() if now is None else now) // STEP)
    found = None
    for step in range(current - DRIFT, current + DRIFT + 1):
        if step > after and hmac.compare_digest(code_at(secret, step), code):
            found = step
    return found


def uri(secret, account):
    label = urllib.parse.quote(f'{ISSUER}:{account}', safe=':@')
    query = urllib.parse.urlencode({'secret': secret, 'issuer': ISSUER, 'algorithm': 'SHA1', 'digits': DIGITS,
                                    'period': STEP})
    return f'otpauth://totp/{label}?{query}'


def grouped(secret):
    return ' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))


def new_recovery_codes():
    return ['-'.join(''.join(secrets.choice(RECOVERY_ALPHABET) for _ in range(4)) for _ in range(4))
            for _ in range(RECOVERY_COUNT)]


def recovery_digest(raw):
    """SHA-256 of a recovery code as typed, ignoring case, spaces and dashes; '' when it cannot be one."""
    s = ''.join(ch for ch in (raw or '').lower() if ch.isascii() and ch.isalnum())
    return hashlib.sha256(s.encode()).hexdigest() if len(s) == RECOVERY_LENGTH else ''
