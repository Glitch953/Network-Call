"""Regenerates assets/icon.png, assets/icon.ico and assets/banner.png.

Needs Pillow (pip install pillow). Only used by maintainers; the generated
files are committed, so users never need to run this.
"""

import os

from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(__file__), "..", "assets")
S = 4  # supersampling for smooth edges

BG_TOP, BG_BOTTOM = (16, 28, 46), (8, 14, 26)
TEAL = (64, 214, 200)
TEAL_DARK = (28, 120, 118)
CELL = (34, 52, 78)
CELL_HOT = (255, 176, 59)


def icon(size=512):

    n = size * S
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))

    # rounded gradient background
    grad = Image.new("RGBA", (n, n))
    px = grad.load()
    for y in range(n):
        t = y / n
        color = tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOTTOM)) + (255,)
        for x in range(n):
            px[x, y] = color
    mask = Image.new("L", (n, n), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, n - 1, n - 1), n // 5, fill=255)
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)

    # grid of "packets": 5 x 5 cells, a few highlighted
    margin, gap = int(n * 0.14), int(n * 0.022)
    cells = 5
    cell = (n - 2 * margin - gap * (cells - 1)) // cells
    hot = {(1, 3), (3, 1), (2, 4), (4, 2)}
    for row in range(cells):
        for col in range(cells):
            x = margin + col * (cell + gap)
            y = margin + row * (cell + gap)
            d.rounded_rectangle((x, y, x + cell, y + cell), cell // 6,
                                fill=CELL_HOT if (row, col) in hot else CELL)

    # magnifying lens over the lower-right
    cx, cy, r = int(n * 0.55), int(n * 0.55), int(n * 0.25)
    ring = int(n * 0.045)
    handle_end = (int(n * 0.86), int(n * 0.86))
    start = (cx + int(r * 0.72), cy + int(r * 0.72))
    d.line((start, handle_end), fill=TEAL_DARK, width=int(n * 0.075))
    d.line((start, handle_end), fill=TEAL, width=int(n * 0.05))
    # dim the grid under the lens, then draw the ring
    lens = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    ld = ImageDraw.Draw(lens)
    ld.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(10, 18, 32, 215))
    img = Image.alpha_composite(img, lens)
    d = ImageDraw.Draw(img)
    d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=TEAL, width=ring)

    # tiny packet bars inside the lens
    bar_h, gap_b = int(n * 0.035), int(n * 0.03)
    widths = (0.26, 0.34, 0.2)
    top = cy - (3 * bar_h + 2 * gap_b) // 2
    for i, w in enumerate(widths):
        w = int(n * w)
        y = top + i * (bar_h + gap_b)
        d.rounded_rectangle((cx - w // 2, y, cx + w // 2, y + bar_h), bar_h // 2,
                            fill=CELL_HOT if i == 1 else TEAL)

    return img.resize((size, size), Image.LANCZOS)


def banner(w=1280, h=640):

    img = Image.new("RGBA", (w, h), BG_BOTTOM + (255,))
    d = ImageDraw.Draw(img)
    for y in range(h):
        t = y / h
        d.line((0, y, w, y), fill=tuple(int(a + (b - a) * t)
                                        for a, b in zip(BG_TOP, BG_BOTTOM)) + (255,))

    mark = icon(300)
    img.alpha_composite(mark, (110, (h - 300) // 2))

    bold = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
    mono = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
    title = ImageFont.truetype(bold, 96)
    sub = ImageFont.truetype(bold, 36)
    small = ImageFont.truetype(mono, 28)

    x = 460
    d.text((x, 190), "Network", font=title, fill=(235, 240, 247))
    off = d.textlength("Network", font=title)
    d.text((x + off, 190), "-Call", font=title, fill=TEAL)
    d.text((x, 325), "Network forensics for PCAP files", font=sub,
           fill=(170, 182, 200))
    d.text((x, 395), "timeline  |  evidence  |  detection", font=small,
           fill=CELL_HOT)
    d.text((x, 470), "Windows  -  Linux  -  Kali", font=small,
           fill=(110, 124, 146))

    return img.convert("RGB")


if __name__ == "__main__":

    os.makedirs(OUT, exist_ok=True)

    big = icon(512)
    big.save(os.path.join(OUT, "icon.png"))
    big.save(os.path.join(OUT, "icon.ico"),
             sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64),
                    (128, 128), (256, 256)])
    banner().save(os.path.join(OUT, "banner.png"))
    print("icons written to", os.path.abspath(OUT))
