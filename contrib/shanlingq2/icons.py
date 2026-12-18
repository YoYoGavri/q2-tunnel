"""The app's icons, drawn here so the build needs nothing but Python: a tunnel's mouth, an arch over a
road. Flat, one colour, as Q2 Pod's new screens are.

  bar-on.png, bar-off.png   the status bar's, white on clear, as tall as stock's Wi-Fi bars (14x16 with
                            ink on rows 3-13): opaque while the tunnel works away from home, 40% while not
  icon.png, icon-40.png     Settings -> Network's row, 52 and 40 px: the arch on a dark disc, cut round as
                            the other rows' icons are
  icon-minimal.png,         the same on Minimal's grey disc
  icon-40-minimal.png

usage: python3 icons.py OUT_DIR"""
import pathlib, struct, sys, zlib

SS = 4  # samples per pixel, each way


def arch(x, y):
    """Whether (x, y), in a unit box, is ink: an arch with its opening, standing on the box's floor."""
    def inside(cx, cy, r, left, right, floor):
        if left <= x <= right and cy <= y <= floor:
            return True
        return y < cy and (x - cx) ** 2 + (y - cy) ** 2 <= r * r
    outer = inside(0.5, 0.5, 0.45, 0.05, 0.95, 1.0)
    hole = inside(0.5, 0.62, 0.21, 0.29, 0.71, 1.0)
    return outer and not hole


def draw(w, h, pixel):
    """An RGBA image: pixel(x, y) gives (r, g, b, a) for a point in pixel units, averaged over samples."""
    rows = []
    for py in range(h):
        row = bytearray()
        for px in range(w):
            acc = [0, 0, 0, 0]
            for sy in range(SS):
                for sx in range(SS):
                    r, g, b, a = pixel(px + (sx + 0.5) / SS, py + (sy + 0.5) / SS)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            n = SS * SS
            alpha = acc[3] / n
            if alpha:
                row += bytes(round(acc[i] / acc[3]) for i in range(3)) + bytes([round(alpha)])
            else:
                row += b'\0\0\0\0'
        rows.append(row)
    return w, h, rows


def png(path, image):
    w, h, rows = image
    raw = b''.join(b'\0' + bytes(r) for r in rows)

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    data = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))
    pathlib.Path(path).write_bytes(data)


def bar(alpha):
    """The status bar's: the arch in a 12x11 box on rows 3-13 of a 14x16 image."""
    def pixel(x, y):
        u, v = (x - 1) / 12, (y - 3) / 11
        ink = 0 <= u <= 1 and 0 <= v <= 1 and arch(u, v)
        return (255, 255, 255, alpha if ink else 0)
    return draw(14, 16, pixel)


def row_icon(size, disc):
    """A row's: the arch, white, centred on a disc of colour disc, in a size x size image."""
    def pixel(x, y):
        c = size / 2
        if (x - c) ** 2 + (y - c) ** 2 > c * c:
            return (0, 0, 0, 0)
        box = size * 0.58
        u, v = (x - (c - box / 2)) / box, (y - (c - box / 2) - size * 0.02) / box
        if 0 <= u <= 1 and 0 <= v <= 1 and arch(u, v):
            return (255, 255, 255, 255)
        return disc + (255,)
    return draw(size, size, pixel)


DARK = (0x2b, 0x3a, 0x4a)  # the app's tile
GREY = (0x8e, 0x8e, 0x93)  # Minimal's discs


def main():
    out = pathlib.Path(sys.argv[1])
    png(out / 'bar-on.png', bar(255))
    png(out / 'bar-off.png', bar(102))
    for size, name in ((52, 'icon.png'), (40, 'icon-40.png')):
        png(out / name, row_icon(size, DARK))
        png(out / name.replace('.png', '-minimal.png'), row_icon(size, GREY))


if __name__ == '__main__':
    main()
