# SPDX-FileCopyrightText: 2026 Leelsey
# SPDX-License-Identifier: MIT

"""QR codes (ISO/IEC 18004) in byte mode at error correction level M, versions 1 to 20: enough for an otpauth
URI. Drawn as one SVG path, so the page needs no script and no image source."""

# Level M: (error correction codewords per block, ((blocks, data codewords per block), ...)).
BLOCKS = {
    1: (10, ((1, 16),)), 2: (16, ((1, 28),)), 3: (26, ((1, 44),)), 4: (18, ((2, 32),)), 5: (24, ((2, 43),)),
    6: (16, ((4, 27),)), 7: (18, ((4, 31),)), 8: (22, ((2, 38), (2, 39))), 9: (22, ((3, 36), (2, 37))),
    10: (26, ((4, 43), (1, 44))), 11: (30, ((1, 50), (4, 51))), 12: (22, ((6, 36), (2, 37))),
    13: (22, ((8, 37), (1, 38))), 14: (24, ((4, 40), (5, 41))), 15: (24, ((5, 41), (5, 42))),
    16: (28, ((7, 45), (3, 46))), 17: (28, ((10, 46), (1, 47))), 18: (26, ((9, 43), (4, 44))),
    19: (26, ((3, 44), (11, 45))), 20: (26, ((3, 41), (13, 42))),
}
LEVEL_M = 0b00
MASKS = (
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)

# GF(256) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1.
EXP, LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    EXP[_i], LOG[_x] = _x, _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    EXP[_i] = EXP[_i - 255]


def _mul(a, b):
    return EXP[LOG[a] + LOG[b]] if a and b else 0


def _ecc(data, n):
    """Reed-Solomon remainder: n error correction codewords for one block."""
    gen = [1]
    for i in range(n):
        gen = [c ^ _mul(p, EXP[i]) for c, p in zip(gen + [0], [0] + gen)]
    rem = [0] * n
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(n):
            rem[i] ^= _mul(gen[i + 1], factor)
    return rem


def _capacity(version):
    return sum(count * size for count, size in BLOCKS[version][1])


def _version(length):
    for version in BLOCKS:
        if 4 + (8 if version < 10 else 16) + 8 * length <= 8 * _capacity(version):
            return version
    raise ValueError('qr: text too long')


def _codewords(data, version):
    capacity = _capacity(version)
    bits = []

    def put(value, length):
        bits.extend((value >> i) & 1 for i in reversed(range(length)))

    put(0b0100, 4)
    put(len(data), 8 if version < 10 else 16)
    for byte in data:
        put(byte, 8)
    put(0, min(4, 8 * capacity - len(bits)))
    bits.extend([0] * (-len(bits) % 8))
    out = [int(''.join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    out += [(0xEC, 0x11)[i % 2] for i in range(capacity - len(out))]

    ecc_len, groups = BLOCKS[version]
    blocks, pos = [], 0
    for count, size in groups:
        for _ in range(count):
            blocks.append(out[pos:pos + size])
            pos += size
    eccs = [_ecc(b, ecc_len) for b in blocks]
    result = [b[i] for i in range(max(map(len, blocks))) for b in blocks if i < len(b)]
    return result + [e[i] for i in range(ecc_len) for e in eccs]


def _alignment(version):
    if version == 1:
        return []
    size = 17 + 4 * version
    count = version // 7 + 2
    step = (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    return [6] + sorted(size - 7 - i * step for i in range(count - 1))


class _Matrix:
    def __init__(self, version):
        self.version = version
        self.size = n = 17 + 4 * version
        self.dark = [[False] * n for _ in range(n)]
        self.fixed = [[False] * n for _ in range(n)]
        for i in range(n):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    if 0 <= cx + dx < n and 0 <= cy + dy < n:
                        self.set(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
        centres = _alignment(version)
        last = len(centres) - 1
        for i, cx in enumerate(centres):
            for j, cy in enumerate(centres):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0)
        if version >= 7:
            rem = version
            for _ in range(12):
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
            bits = version << 12 | rem
            for i in range(18):
                a, b, on = n - 11 + i % 3, i // 3, (bits >> i) & 1 == 1
                self.set(a, b, on)
                self.set(b, a, on)

    def set(self, x, y, on):
        self.dark[y][x] = on
        self.fixed[y][x] = True

    def format_bits(self, mask):
        n = self.size
        data = LEVEL_M << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412

        def bit(i):
            return (bits >> i) & 1 == 1

        for i in range(6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(8):
            self.set(n - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, n - 15 + i, bit(i))
        self.set(8, n - 8, True)

    def place(self, codewords):
        n, i, total = self.size, 0, len(codewords) * 8
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            upward = (right + 1) & 2 == 0
            for vert in range(n):
                y = n - 1 - vert if upward else vert
                for x in (right, right - 1):
                    if not self.fixed[y][x] and i < total:
                        self.dark[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply(self, mask):
        test = MASKS[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fixed[y][x] and test(x, y):
                    self.dark[y][x] = not self.dark[y][x]


def _penalty(rows):
    n = len(rows)
    cols = [list(c) for c in zip(*rows)]
    score = 0
    for line in rows + cols:
        run = 1
        for a, b in zip(line, line[1:]):
            if a == b:
                run += 1
            else:
                score += run - 2 if run >= 5 else 0
                run = 1
        score += run - 2 if run >= 5 else 0
        text = ''.join('1' if v else '0' for v in line)
        score += 40 * (text.count('10111010000') + text.count('00001011101'))
    for y in range(n - 1):
        for x in range(n - 1):
            if rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1]:
                score += 3
    dark = sum(map(sum, rows))
    score += 10 * (abs(dark * 20 - n * n * 10) // (n * n))
    return score


def matrix(text):
    """Rows of booleans, True for a dark module."""
    data = text.encode('utf-8')
    version = _version(len(data))
    m = _Matrix(version)
    m.place(_codewords(data, version))
    best = None
    for mask in range(len(MASKS)):
        m.apply(mask)
        m.format_bits(mask)
        score = _penalty(m.dark)
        if best is None or score < best[0]:
            best = (score, mask)
        m.apply(mask)
    m.apply(best[1])
    m.format_bits(best[1])
    return m.dark


def svg(text, border=4):
    """The code as SVG markup made only of numbers, so it is safe to embed."""
    rows = matrix(text)
    path = ''.join(f'M{x + border} {y + border}h1v1h-1z' for y, row in enumerate(rows)
                   for x, on in enumerate(row) if on)
    dim = len(rows) + 2 * border
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" class="ab-qr" role="img" '
            f'aria-label="QR code for your authenticator app" shape-rendering="crispEdges">'
            f'<rect width="{dim}" height="{dim}" fill="#fff"/><path d="{path}" fill="#000"/></svg>')
