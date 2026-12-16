# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""CVSS v3.1 base scores. Temporal and environmental metrics are refused: the board records base scores only."""

import math

_WEIGHTS = {
    'AV': {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2},
    'AC': {'L': 0.77, 'H': 0.44},
    'PR': {'N': 0.85, 'L': 0.62, 'H': 0.27},
    'UI': {'N': 0.85, 'R': 0.62},
    'S': {'U': 0, 'C': 0},
    'C': {'H': 0.56, 'L': 0.22, 'N': 0},
    'I': {'H': 0.56, 'L': 0.22, 'N': 0},
    'A': {'H': 0.56, 'L': 0.22, 'N': 0},
}
_ORDER = ('AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A')
_PREFIX = 'CVSS:3.1/'


class CVSSError(ValueError):
    pass


def cvss_score(vector):
    """Base score of a vector such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H."""
    if not isinstance(vector, str) or not vector.startswith(_PREFIX):
        raise CVSSError('cvss: vector must start with CVSS:3.1/')
    m = {}
    for part in vector[len(_PREFIX):].split('/'):
        k, sep, v = part.partition(':')
        if not sep or k not in _WEIGHTS:
            raise CVSSError(f'cvss: unknown or non-base metric {part!r}')
        if k in m:
            raise CVSSError(f'cvss: metric {k} given twice')
        if v not in _WEIGHTS[k]:
            raise CVSSError(f'cvss: invalid value {v!r} for {k}')
        m[k] = v
    for k in _ORDER:
        if k not in m:
            raise CVSSError(f'cvss: metric {k} is missing')
    changed = m['S'] == 'C'
    pr = _WEIGHTS['PR'][m['PR']]
    if changed:
        pr = {'L': 0.68, 'H': 0.5}.get(m['PR'], pr)
    iss = 1 - (1 - _WEIGHTS['C'][m['C']]) * (1 - _WEIGHTS['I'][m['I']]) * (1 - _WEIGHTS['A'][m['A']])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploit = 8.22 * _WEIGHTS['AV'][m['AV']] * _WEIGHTS['AC'][m['AC']] * pr * _WEIGHTS['UI'][m['UI']]
    if changed:
        return _round_up(min(1.08 * (impact + exploit), 10))
    return _round_up(min(impact + exploit, 10))


def _round_up(x):
    # CVSS v3.1 Roundup (specification, Appendix A); Go's math.Round rounds half away from zero.
    i = int(math.floor(x * 100000 + 0.5))
    if i % 10000 == 0:
        return i / 100000
    return (i // 10000 + 1) / 10


def cvss_rating(score):
    if score == 0:
        return 'none'
    if score < 4:
        return 'low'
    if score < 7:
        return 'medium'
    if score < 9:
        return 'high'
    return 'critical'
