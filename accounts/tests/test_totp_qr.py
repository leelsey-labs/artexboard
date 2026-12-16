# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

import base64
import re

from django.test import SimpleTestCase

from accounts import qr, totp


class TOTPTests(SimpleTestCase):
    SECRET = base64.b32encode(b'12345678901234567890').decode()

    def test_rfc6238_vectors(self):
        # RFC 6238 appendix B (SHA-1), last six of the eight digits.
        for t, expected in ((59, '287082'), (1111111109, '081804'), (1234567890, '005924'), (2000000000, '279037')):
            self.assertEqual(totp.code_at(self.SECRET, t // 30), expected)

    def test_match_allows_one_step_of_drift_and_never_a_used_step(self):
        now = 1234567890
        step = now // 30
        self.assertEqual(totp.match(self.SECRET, totp.code_at(self.SECRET, step - 1), now=now), step - 1)
        self.assertIsNone(totp.match(self.SECRET, totp.code_at(self.SECRET, step - 2), now=now))
        self.assertIsNone(totp.match(self.SECRET, totp.code_at(self.SECRET, step), after=step, now=now))
        self.assertEqual(totp.match(self.SECRET, '005 924', now=now), step)
        self.assertIsNone(totp.match(self.SECRET, '٠٠٥٩٢٤', now=now))

    def test_recovery_codes_are_distinct_and_typed_loosely(self):
        codes = totp.new_recovery_codes()
        self.assertEqual(len(set(codes)), totp.RECOVERY_COUNT)
        self.assertRegex(codes[0], r'^[a-z2-9]{4}(-[a-z2-9]{4}){3}$')
        self.assertEqual(totp.recovery_digest(codes[0]), totp.recovery_digest(codes[0].upper().replace('-', ' ')))
        self.assertEqual(totp.recovery_digest('short'), '')

    def test_uri_names_the_account(self):
        uri = totp.uri(self.SECRET, 'op@example.test')
        self.assertTrue(uri.startswith('otpauth://totp/artexboard:op@example.test?secret='))


class QRTests(SimpleTestCase):
    def test_block_table_matches_the_symbol_size(self):
        for version, (ecc, groups) in qr.BLOCKS.items():
            raw = (16 * version + 128) * version + 64
            if version >= 2:
                n = version // 7 + 2
                raw -= (25 * n - 10) * n - 55
                if version >= 7:
                    raw -= 36
            self.assertEqual(sum(c * (s + ecc) for c, s in groups), raw // 8, version)

    def test_structure_and_format_bits(self):
        for text in ('x', 'otpauth://totp/artexboard:operator?secret=' + 'A' * 32, 'y' * 300):
            rows = qr.matrix(text)
            n = len(rows)
            self.assertEqual((n - 17) % 4, 0)
            for x, y in ((0, 0), (n - 7, 0), (0, n - 7)):
                self.assertTrue(all(rows[y][x + i] for i in range(7)))
                self.assertFalse(rows[y + 1][x + 1])
            self.assertEqual([rows[6][i] for i in range(8, n - 8)], [i % 2 == 0 for i in range(8, n - 8)])
            bits = 0
            for i, (x, y) in enumerate([(8, i) for i in range(6)] + [(8, 7), (8, 8), (7, 8)]
                                       + [(14 - i, 8) for i in range(9, 15)]):
                bits |= rows[y][x] << i
            self.assertEqual((bits ^ 0x5412) >> 13, qr.LEVEL_M)

    def test_svg_is_numbers_only(self):
        svg = qr.svg('otpauth://totp/artexboard:<script>?secret=A')
        self.assertNotIn('<script', svg)
        self.assertRegex(re.search(r' d="([^"]*)"', svg).group(1), r'^[Mhvz0-9 -]+$')

    def test_too_long(self):
        with self.assertRaises(ValueError):
            qr.matrix('z' * 700)
