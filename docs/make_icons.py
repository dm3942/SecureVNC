# SecureVNC icons: a quartered shield (green, blue, orange, purple) with a
# grey and white rim, after the reference image, plus a green tick.
# Writes .ico files (16..256 px) and the About-dialog logo bitmaps.
import math, os, sys
from PIL import Image, ImageDraw, ImageFont, ImageFilter

OUT = os.path.dirname(os.path.abspath(__file__))
SS = 1024  # drawing size; every icon size is scaled down from it

GREEN = (46, 160, 67)
BLUE = (31, 111, 235)
ORANGE = (240, 136, 62)
PURPLE = (137, 87, 229)
TICK = (26, 127, 55)
RIM_DARK = (96, 102, 112)
RIM_LIGHT = (255, 255, 255)
GOLD = (245, 190, 40)


def shield_points(cx, top, w, h, steps=60):
    """Outline of a heater shield: gently curved top, straight sides, pointed bottom."""
    left, right = cx - w / 2, cx + w / 2
    pts = []
    # Top edge: slight upward bulge in the middle.
    for i in range(steps + 1):
        t = i / steps
        x = left + (right - left) * t
        y = top + 0.06 * h * (1 - math.sin(math.pi * t))
        pts.append((x, y))
    # Right side down to where it starts to curve in.
    side = top + 0.50 * h
    pts.append((right, side))
    # Curve to the bottom point.
    bottom = top + h
    for i in range(1, steps + 1):
        t = i / steps
        x = right - (w / 2) * (1 - math.cos(t * math.pi / 2)) ** 0.9
        y = side + (bottom - side) * math.sin(t * math.pi / 2)
        pts.append((x, y))
    for i in range(steps - 1, -1, -1):
        t = i / steps
        x = left + (w / 2) * (1 - math.cos(t * math.pi / 2)) ** 0.9
        y = side + (bottom - side) * math.sin(t * math.pi / 2)
        pts.append((x, y))
    pts.append((left, side))
    return pts


def scaled(points, cx, cy, k):
    return [(cx + (x - cx) * k, cy + (y - cy) * k) for x, y in points]


def draw_shield(state):
    img = Image.new('RGBA', (SS, SS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    cx, top, w, h = SS * 0.44, SS * 0.04, SS * 0.78, SS * 0.90
    outer = shield_points(cx, top, w, h)
    ccx, ccy = cx, top + h * 0.5
    colors = [GREEN, BLUE, ORANGE, PURPLE]
    rim = RIM_DARK
    if state == 'disabled':
        colors = [(150, 150, 150), (120, 120, 120), (170, 170, 170), (135, 135, 135)]
    if state == 'connected':
        rim = GOLD
    d.polygon(outer, fill=rim)
    d.polygon(scaled(outer, ccx, ccy, 0.90), fill=RIM_LIGHT)
    inner = scaled(outer, ccx, ccy, 0.80)
    # Quarters: draw the inner shield four times through masks.
    mask = Image.new('L', (SS, SS), 0)
    ImageDraw.Draw(mask).polygon(inner, fill=255)
    split_y = top + h * 0.47
    quads = Image.new('RGBA', (SS, SS), (0, 0, 0, 0))
    q = ImageDraw.Draw(quads)
    q.rectangle([0, 0, cx, split_y], fill=colors[0])
    q.rectangle([cx, 0, SS, split_y], fill=colors[1])
    q.rectangle([0, split_y, cx, SS], fill=colors[2])
    q.rectangle([cx, split_y, SS, SS], fill=colors[3])
    # Soft highlight on the upper half, like the reference's sheen.
    shine = Image.new('RGBA', (SS, SS), (255, 255, 255, 0))
    ImageDraw.Draw(shine).rectangle([0, 0, SS, split_y], fill=(255, 255, 255, 38))
    quads.alpha_composite(shine)
    img.paste(quads, (0, 0), mask)
    # Thin white cross between the quarters.
    line = SS * 0.022
    cross = Image.new('RGBA', (SS, SS), (0, 0, 0, 0))
    c = ImageDraw.Draw(cross)
    c.rectangle([cx - line / 2, 0, cx + line / 2, SS], fill=(255, 255, 255, 230))
    c.rectangle([0, split_y - line / 2, SS, split_y + line / 2], fill=(255, 255, 255, 230))
    img.paste(cross, (0, 0), Image.composite(cross.split()[3], Image.new('L', (SS, SS), 0), mask))
    return img


def draw_tick(img, state):
    """Bold green tick at the lower right, with a white outline for contrast."""
    d = ImageDraw.Draw(img)
    pts = [(SS * 0.50, SS * 0.71), (SS * 0.65, SS * 0.86), (SS * 0.89, SS * 0.53)]
    color = TICK if state != 'disabled' else (110, 110, 110)
    for width, fill in ((SS * 0.19, (255, 255, 255)), (SS * 0.115, color)):
        d.line(pts, fill=fill, width=int(width), joint='curve')
        r = width / 2
        for x, y in (pts[0], pts[-1]):
            d.ellipse([x - r, y - r, x + r, y + r], fill=fill)
    return img


def render(state):
    img = draw_shield(state)
    return draw_tick(img, state)


def downscale(img, size):
    small = img.resize((size, size), Image.LANCZOS)
    if size <= 32:
        small = small.filter(ImageFilter.UnsharpMask(radius=0.6, percent=60, threshold=0))
    return small


def save_ico(img, path, sizes=(16, 20, 24, 32, 40, 48, 64, 256)):
    frames = [downscale(img, s) for s in sizes]
    frames[-1].save(path, format='ICO', sizes=[(s, s) for s in sizes], append_images=frames[:-1])


def save_logo(img, path, size, with_text):
    bg = (240, 240, 240)
    canvas = Image.new('RGB', (size, size), bg)
    if with_text:
        mark = downscale(img, int(size * 0.70))
        canvas.paste(mark, ((size - mark.width) // 2, 2), mark)
        d = ImageDraw.Draw(canvas)
        try:
            font = ImageFont.truetype('segoeuib.ttf', int(size * 0.16))
        except OSError:
            font = ImageFont.load_default()
        text = 'SecureVNC'
        tw = d.textlength(text, font=font)
        d.text(((size - tw) / 2, size * 0.76), text, fill=(36, 41, 47), font=font)
    else:
        mark = downscale(img, size - 4)
        canvas.paste(mark, (2, 2), mark)
    canvas.save(path, format='BMP')


if __name__ == '__main__':
    shapes = {s: render(s) for s in ('idle', 'connected', 'disabled')}
    for s, img in shapes.items():
        save_ico(img, os.path.join(OUT, s + '.ico'))
    save_ico(shapes['idle'], os.path.join(OUT, 'app.ico'))
    save_logo(shapes['idle'], os.path.join(OUT, 'securevnc.bmp'), 90, True)
    save_logo(shapes['idle'], os.path.join(OUT, 'securevnc48.bmp'), 48, False)
    # Preview: each state at 16, 24, 32, 48, 64 and 128 px on light and dark.
    sizes = (16, 24, 32, 48, 64, 128)
    sheet = Image.new('RGBA', (sum(sizes) + 20 * len(sizes) + 20, 3 * 2 * 150), (0, 0, 0, 0))
    y = 0
    for s, img in shapes.items():
        for bg in ((246, 246, 246, 255), (32, 32, 36, 255)):
            row = Image.new('RGBA', (sheet.width, 150), bg)
            x = 10
            for size in sizes:
                icon = downscale(img, size)
                row.alpha_composite(icon, (x, (150 - size) // 2))
                x += size + 20
            sheet.alpha_composite(row, (0, y))
            y += 150
    sheet.save(os.path.join(OUT, 'preview.png'))
    print('written')
