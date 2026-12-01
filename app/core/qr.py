"""Minimal, pure-Python ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level L).

Supports Versions 1 through 10 (up to 271 UTF-8 bytes), covering every standard
``otpauth://totp/...`` URI completely offline with zero third-party packages.
"""
from __future__ import annotations

import html

# (version, total_codewords, ec_per_block, group1_count, group1_data, group2_count, group2_data, alignment_centers)
_VERSION_SPECS = (
    (1, 26, 7, 1, 19, 0, 0, ()),
    (2, 44, 10, 1, 34, 0, 0, (6, 18)),
    (3, 70, 15, 1, 55, 0, 0, (6, 22)),
    (4, 100, 20, 1, 80, 0, 0, (6, 26)),
    (5, 134, 26, 1, 108, 0, 0, (6, 30)),
    (6, 172, 18, 2, 68, 0, 0, (6, 34)),
    (7, 196, 20, 2, 78, 0, 0, (6, 22, 38)),
    (8, 242, 24, 2, 97, 0, 0, (6, 24, 42)),
    (9, 292, 30, 2, 116, 0, 0, (6, 26, 46)),
    (10, 346, 18, 2, 68, 2, 69, (6, 28, 50)),
)

# GF(256) with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        root = _GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, root)
        poly = nxt
    return poly


def _rs_remainder(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator(ec_len)
    buf = list(data) + [0] * ec_len
    for i in range(len(data)):
        factor = buf[i]
        if factor:
            for j in range(1, len(gen)):
                buf[i + j] ^= _gf_mul(gen[j], factor)
    return buf[len(data):]


def _select_spec(byte_len: int):
    for spec in _VERSION_SPECS:
        ver, _, _, g1_cnt, g1_len, g2_cnt, g2_len, _ = spec
        data_codewords = g1_cnt * g1_len + g2_cnt * g2_len
        count_bits = 16 if ver >= 10 else 8
        total_bits_needed = 4 + count_bits + byte_len * 8
        if total_bits_needed <= data_codewords * 8:
            return spec
    raise ValueError('URI exceeds maximum supported QR capacity (271 bytes).')


def _encode_data_bits(payload: bytes, spec) -> list[int]:
    ver, _, _, g1_cnt, g1_len, g2_cnt, g2_len, _ = spec
    data_cap = g1_cnt * g1_len + g2_cnt * g2_len
    cap_bits = data_cap * 8
    bits: list[int] = []

    def _append_bits(val: int, width: int) -> None:
        for shift in range(width - 1, -1, -1):
            bits.append((val >> shift) & 1)

    _append_bits(0b0100, 4)  # Byte mode
    _append_bits(len(payload), 16 if ver >= 10 else 8)
    for b in payload:
        _append_bits(b, 8)

    # Terminator (up to 4 zero bits)
    term = min(4, cap_bits - len(bits))
    bits.extend([0] * term)
    while len(bits) % 8 != 0:
        bits.append(0)

    pad_bytes = (0xEC, 0x11)
    pad_idx = 0
    while len(bits) < cap_bits:
        _append_bits(pad_bytes[pad_idx % 2], 8)
        pad_idx += 1

    codewords = []
    for i in range(0, len(bits), 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        codewords.append(val)
    return codewords


def _interleave_codewords(data_cw: list[int], spec) -> list[int]:
    _, _, ec_len, g1_cnt, g1_len, g2_cnt, g2_len, _ = spec
    blocks: list[list[int]] = []
    ecs: list[list[int]] = []
    pos = 0
    for _ in range(g1_cnt):
        blk = data_cw[pos:pos + g1_len]
        blocks.append(blk)
        ecs.append(_rs_remainder(blk, ec_len))
        pos += g1_len
    for _ in range(g2_cnt):
        blk = data_cw[pos:pos + g2_len]
        blocks.append(blk)
        ecs.append(_rs_remainder(blk, ec_len))
        pos += g2_len

    out: list[int] = []
    max_data_len = max(len(b) for b in blocks)
    for i in range(max_data_len):
        for blk in blocks:
            if i < len(blk):
                out.append(blk[i])
    for i in range(ec_len):
        for ec in ecs:
            out.append(ec[i])

    bits: list[int] = []
    for byte in out:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def _bch_format(mask_id: int) -> int:
    # ECC L = 01 -> 5-bit data = (0b01 << 3) | mask_id
    data = (0b01 << 3) | mask_id
    rem = data << 10
    for shift in range(4, -1, -1):
        if rem & (1 << (shift + 10)):
            rem ^= 0x537 << shift
    return ((data << 10) | rem) ^ 0x5412


def _bch_version(version: int) -> int:
    rem = version << 12
    for shift in range(5, -1, -1):
        if rem & (1 << (shift + 12)):
            rem ^= 0x1F25 << shift
    return (version << 12) | rem


def _build_base_matrix(spec):
    ver, _, _, _, _, _, _, align_centers = spec
    size = ver * 4 + 17
    grid: list[list[int | None]] = [[None] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def _set_func(r: int, c: int, val: int) -> None:
        if 0 <= r < size and 0 <= c < size:
            grid[r][c] = val
            reserved[r][c] = True

    def _place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                if dr in (-1, 7) or dc in (-1, 7):
                    _set_func(r, c, 0)
                elif dr in (0, 6) or dc in (0, 6) or (2 <= dr <= 4 and 2 <= dc <= 4):
                    _set_func(r, c, 1)
                else:
                    _set_func(r, c, 0)

    _place_finder(0, 0)
    _place_finder(0, size - 7)
    _place_finder(size - 7, 0)

    # Alignment patterns
    for ar in align_centers:
        for ac in align_centers:
            if (ar <= 8 and ac <= 8) or (ar <= 8 and ac >= size - 8) or (ar >= size - 8 and ac <= 8):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    val = 1 if (abs(dr) == 2 or abs(dc) == 2 or (dr == 0 and dc == 0)) else 0
                    _set_func(ar + dr, ac + dc, val)

    # Timing patterns
    for i in range(8, size - 8):
        bit = 1 if i % 2 == 0 else 0
        if not reserved[6][i]:
            _set_func(6, i, bit)
        if not reserved[i][6]:
            _set_func(i, 6, bit)

    # Dark module + reserve format areas
    _set_func(4 * ver + 9, 8, 1)
    for i in range(9):
        if i != 6:
            reserved[8][i] = True
            reserved[i][8] = True
    for i in range(8):
        reserved[8][size - 1 - i] = True
        reserved[size - 1 - i][8] = True

    # Reserve version information (Versions 7+)
    if ver >= 7:
        for r in range(6):
            for c in range(3):
                reserved[r][size - 11 + c] = True
                reserved[size - 11 + c][r] = True

    return grid, reserved, size


def _place_bits(grid, reserved, size: int, bits: list[int]) -> None:
    idx = 0
    up = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for row in rows:
            for c in (col, col - 1):
                if not reserved[row][c]:
                    grid[row][c] = bits[idx] if idx < len(bits) else 0
                    idx += 1
        up = not up
        col -= 2


def _apply_format_and_version(mat, version: int, mask_id: int) -> None:
    size = len(mat)
    fmt = _bch_format(mask_id)
    for i in range(15):
        bit = (fmt >> i) & 1
        if i < 6:
            mat[i][8] = bit
        elif i < 8:
            mat[i + 1][8] = bit
        else:
            mat[size - 15 + i][8] = bit

        if i < 8:
            mat[8][size - 1 - i] = bit
        elif i < 9:
            mat[8][7] = bit
        else:
            mat[8][14 - i] = bit

    if version >= 7:
        vbits = _bch_version(version)
        for i in range(18):
            bit = (vbits >> i) & 1
            r = i // 3
            c = size - 11 + (i % 3)
            mat[r][c] = bit
            mat[c][r] = bit


def _mask_cond(mask_id: int, r: int, c: int) -> bool:
    if mask_id == 0:
        return (r + c) % 2 == 0
    if mask_id == 1:
        return r % 2 == 0
    if mask_id == 2:
        return c % 3 == 0
    if mask_id == 3:
        return (r + c) % 3 == 0
    if mask_id == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask_id == 5:
        return ((r * c) % 2 + (r * c) % 3) == 0
    if mask_id == 6:
        return (((r * c) % 2 + (r * c) % 3) % 2) == 0
    return (((r + c) % 2 + (r * c) % 3) % 2) == 0


def _penalty(mat: list[list[int]]) -> int:
    size = len(mat)
    score = 0
    # Rule 1: 5+ same color modules in row/column
    for r in range(size):
        run = 1
        for c in range(1, size):
            if mat[r][c] == mat[r][c - 1]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    for c in range(size):
        run = 1
        for r in range(1, size):
            if mat[r][c] == mat[r - 1][c]:
                run += 1
            else:
                if run >= 5:
                    score += 3 + (run - 5)
                run = 1
        if run >= 5:
            score += 3 + (run - 5)
    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = mat[r][c]
            if mat[r][c + 1] == v and mat[r + 1][c] == v and mat[r + 1][c + 1] == v:
                score += 3
    # Rule 4: balance
    dark = sum(sum(row) for row in mat)
    pct = (dark * 100) // (size * size)
    score += (min(abs(pct - 50) // 5, 10)) * 10
    return score


def encode_qr_matrix(text: str) -> list[list[int]]:
    """Encode ``text`` into a 2D QR module matrix (1=dark, 0=light)."""
    payload = text.encode('utf-8')
    spec = _select_spec(len(payload))
    ver = spec[0]
    data_cw = _encode_data_bits(payload, spec)
    bits = _interleave_codewords(data_cw, spec)
    base_grid, reserved, size = _build_base_matrix(spec)
    _place_bits(base_grid, reserved, size, bits)

    best_mat = None
    best_score = None
    for mask_id in range(8):
        cand = [
            [
                ((base_grid[r][c] or 0) ^ (1 if (not reserved[r][c] and _mask_cond(mask_id, r, c)) else 0))
                for c in range(size)
            ]
            for r in range(size)
        ]
        _apply_format_and_version(cand, ver, mask_id)
        sc = _penalty(cand)
        if best_score is None or sc < best_score:
            best_score = sc
            best_mat = cand
    return best_mat  # type: ignore[return-value]


def qr_svg(text: str, *, box_px: int = 4, quiet_modules: int = 4, label: str = 'Authenticator QR Code') -> str:
    """Return an offline, CSP-safe SVG QR code for ``text``."""
    matrix = encode_qr_matrix(text)
    n = len(matrix)
    total = n + quiet_modules * 2
    rects = []
    for r, row in enumerate(matrix):
        for c, val in enumerate(row):
            if val:
                rects.append(f'<rect x="{c + quiet_modules}" y="{r + quiet_modules}" width="1" height="1"/>')
    px_size = total * box_px
    safe_label = html.escape(label, quote=True)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'width="{px_size}" height="{px_size}" role="img" aria-label="{safe_label}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>'
        f'<g fill="#0f172a">{"".join(rects)}</g>'
        f'</svg>'
    )
