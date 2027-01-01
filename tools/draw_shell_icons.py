#!/usr/bin/env python3
"""draw_shell_icons.py -- the pictures ExShell has for icons Windows 2000's shell32.dll lacks.

Programs and drivers for Windows XP name icons of its shell32.dll by number. Windows 2000's
has fewer: for the others user32 finds ExWrapper's own picture under the same number in
ExShell.dll (modules/exuser/exuser_shellicons.c, modules/exshell/exshell.rc). The pictures are
ExWrapper's own, drawn by this script; none is a copy of Microsoft's.

    299  a portable media player: what Windows Media Player's device folder and the INF of
         Microsoft's driver for such players ask for

Usage: python3 tools/draw_shell_icons.py          writes modules/exshell/portableplayer.ico
(needs the Python Imaging Library; the build uses the file that is there).

An icon file holds 48, 32 and 16 pixels, each with 256 colours and with Windows' 16. Windows
2000 draws no icon with an alpha channel: a pixel is there or not, so the outline is drawn dark.
"""
import os
import struct
import sys

from PIL import Image, ImageDraw

SCALE = 16                                  # drawn that much larger, then made small
WINDOWS_16 = [(0, 0, 0), (128, 0, 0), (0, 128, 0), (128, 128, 0), (0, 0, 128), (128, 0, 128), (0, 128, 128),
              (192, 192, 192), (128, 128, 128), (255, 0, 0), (0, 255, 0), (255, 255, 0), (0, 0, 255),
              (255, 0, 255), (0, 255, 255), (255, 255, 255)]


def vertical_blend(draw, box, top, bottom, radius):
    """A rounded box whose colour goes from top to bottom; drawn line by line through a mask."""
    left, upper, right, lower = (int(v) for v in box)
    mask = Image.new("L", (right - left, lower - upper), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, right - left - 1, lower - upper - 1), radius=int(radius), fill=255)
    strip = Image.new("RGBA", mask.size)
    lines = ImageDraw.Draw(strip)
    for y in range(mask.size[1]):
        part = y / max(1, mask.size[1] - 1)
        lines.line((0, y, mask.size[0], y), fill=tuple(round(a + (b - a) * part) for a, b in zip(top, bottom)) + (255,))
    draw._image.paste(strip, (left, upper), mask)


def portable_player(size):
    """The player: a blue body, a display with bars that go with the music, keys below it, the cord of its earphones."""
    unit = size * SCALE / 48.0
    picture = Image.new("RGBA", (size * SCALE, size * SCALE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(picture)
    line = max(1.25, 48 / size) * unit      # never thinner than one pixel of the finished picture

    def box(*values):
        return tuple(v * unit for v in values)

    # the cord: out of the body's top, down on its right, two earphones
    cord = (58, 62, 72, 255)
    draw.arc(box(22, 2, 42, 22), 180, 0, fill=cord, width=int(line))
    draw.line(box(41.3, 11, 41.3, 33), fill=cord, width=int(line))
    for x, y in ((36.6, 30), (41.4, 35)):
        draw.ellipse(box(x, y, x + 6.4, y + 6.4), fill=(40, 44, 54, 255))
        if size > 16:
            draw.ellipse(box(x + 1.8, y + 1.8, x + 4.6, y + 4.6), fill=(150, 156, 170, 255))

    # the body, rounder at its lower end, with a dark outline
    edge = max(1.0, 48 / size) * unit
    draw.rounded_rectangle(box(4, 7, 32, 46), radius=9 * unit, fill=(18, 30, 62, 255))
    vertical_blend(draw, (4 * unit + edge, 7 * unit + edge, 32 * unit - edge, 46 * unit - edge), (118, 160, 220), (38, 66, 132), 8 * unit)

    # the display and its bars
    draw.rounded_rectangle(box(8, 13, 28, 26), radius=1.5 * unit, fill=(16, 26, 40, 255))
    vertical_blend(draw, box(9, 14, 27.2, 25.2), (222, 238, 200), (176, 206, 158), 0)
    bars = (4, 8, 6, 9, 5) if size > 16 else (6, 9, 5)
    width = (17.0 if size > 16 else 15.0) / len(bars)
    for number, height in enumerate(bars):
        left = 9.9 + number * width
        draw.rectangle(box(left, 24.4 - height, left + width * 0.62, 24.4), fill=(34, 62, 52, 255))

    # the keys: three in a row, a long one below
    key = (232, 236, 244, 255)
    for x in (8.6, 15.8, 23.0) if size > 16 else ():
        draw.ellipse(box(x, 29.4, x + 4.6, 34.0), fill=(20, 34, 72, 255))
        draw.ellipse(box(x + 0.9, 30.3, x + 3.7, 33.1), fill=key)
    draw.rounded_rectangle(box(11, 36.4, 25, 40.6) if size > 16 else box(10, 31, 26, 36), radius=2 * unit, fill=key)
    return picture.resize((size, size), Image.LANCZOS)


def icon_image(picture, colours):
    """One image of an icon file: BITMAPINFOHEADER of twice the height, palette, pixels, mask."""
    size = picture.size[0]
    opaque = [[picture.getpixel((x, y))[3] >= 128 for x in range(size)] for y in range(size)]
    flat = Image.new("RGB", picture.size, (0, 0, 0))
    for y in range(size):
        for x in range(size):
            red, green, blue, alpha = picture.getpixel((x, y))
            if opaque[y][x]:                # without the half-seen pixels' mixture with nothing
                flat.putpixel((x, y), (red, green, blue))
    if colours == 16:
        palette = WINDOWS_16

        def index(pixel):
            return min(range(16), key=lambda i: sum((a - b) ** 2 for a, b in zip(palette[i], pixel)))
        indices = [[index(flat.getpixel((x, y))) if opaque[y][x] else 0 for x in range(size)] for y in range(size)]
        bits = 4
    else:
        reduced = flat.quantize(colors=255, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        found = reduced.getpalette()[:255 * 3]
        palette = [(0, 0, 0)] + [tuple(found[i:i + 3]) for i in range(0, len(found), 3)]
        palette += [(0, 0, 0)] * (256 - len(palette))
        indices = [[reduced.getpixel((x, y)) + 1 if opaque[y][x] else 0 for x in range(size)] for y in range(size)]
        bits = 8
    pixels = bytearray()
    mask = bytearray()
    for y in reversed(range(size)):
        if bits == 8:
            row = bytes(indices[y])
        else:
            row = bytes(indices[y][x] << 4 | indices[y][x + 1] for x in range(0, size, 2))
        pixels += row + b"\0" * (-len(row) % 4)
        row = bytes(sum((0 if opaque[y][x + bit] else 0x80 >> bit) for bit in range(8)) for x in range(0, size, 8))
        mask += row + b"\0" * (-len(row) % 4)
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, bits, 0, len(pixels) + len(mask), 0, 0, 0, 0)
    return header + b"".join(bytes((b, g, r, 0)) for r, g, b in palette) + bytes(pixels) + bytes(mask)


def write_icon(path, draw):
    images = [(size, colours, icon_image(draw(size), colours)) for colours in (16, 256) for size in (48, 32, 16)]
    offset = 6 + 16 * len(images)
    directory = struct.pack("<HHH", 0, 1, len(images))
    for size, colours, data in images:
        directory += struct.pack("<BBBBHHII", size, size, colours & 0xFF, 0, 1, 4 if colours == 16 else 8, len(data), offset)
        offset += len(data)
    with open(path, "wb") as file:
        file.write(directory + b"".join(data for _, _, data in images))
    print("%s: %d bytes" % (path, offset))


if __name__ == "__main__":
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    write_icon(os.path.join(root, "modules", "exshell", "portableplayer.ico"), portable_player)
    if len(sys.argv) > 1:                   # a look at it: the pictures side by side, enlarged, as PNG
        sheet = Image.new("RGB", (48 * 8 + 32 * 8 + 16 * 8 + 40, 48 * 8), (255, 255, 255))
        x = 0
        for size in (48, 32, 16):
            big = portable_player(size).resize((size * 8, size * 8), Image.NEAREST)
            sheet.paste(big, (x, 0), big)
            x += size * 8 + 20
        sheet.save(sys.argv[1])
