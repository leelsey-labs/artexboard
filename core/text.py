# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""Inert display of untrusted text: everything that came from ARTEX is target-influenced."""

import unicodedata


def _unsafe(ch):
    return unicodedata.category(ch) in ('Cc', 'Cf', 'Cs')


def clean(s):
    """Replace control and format characters (ANSI escapes, bidi overrides) with U+FFFD, keeping line breaks and
    tabs."""
    return ''.join(ch if ch in '\n\t' or not _unsafe(ch) else '�' for ch in s or '')


def line(s, limit=0):
    """One safe line: control and format characters, line breaks included, become '·', capped at limit."""
    s = ''.join('·' if _unsafe(ch) else ch for ch in s or '')
    if limit > 0 and len(s) > limit:
        s = s[:limit] + '…'
    return s


def has_control(s, allow=''):
    return any(_unsafe(ch) and ch not in allow for ch in s)
