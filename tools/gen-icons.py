"""Gera os ícones do EZguard (escudo esmeralda/ciano com check)."""
import cairocffi as cairo, io, sys, os
from PIL import Image

def shield(ctx, s, inset=0.0):
    # escudo: topo reto com cantos arredondados, laterais curvas até a ponta embaixo
    l, r, t, b = s*(0.14+inset), s*(0.86-inset), s*(0.10+inset), s*(0.93-inset*1.25)
    cx = s/2; rad = s*0.08
    ctx.move_to(l+rad, t)
    ctx.line_to(r-rad, t)
    ctx.curve_to(r, t, r, t, r, t+rad)
    ctx.line_to(r, s*0.47)
    ctx.curve_to(r, s*0.70, cx+s*0.16, s*0.84, cx, b)
    ctx.curve_to(cx-s*0.16, s*0.84, l, s*0.70, l, s*0.47)
    ctx.line_to(l, t+rad)
    ctx.curve_to(l, t, l, t, l+rad, t)
    ctx.close_path()

def render(s):
    surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, s, s)
    c = cairo.Context(surf)
    # brilho atrás
    g = cairo.RadialGradient(s/2, s*0.5, s*0.05, s/2, s*0.5, s*0.55)
    g.add_color_stop_rgba(0, 0.13, 0.83, 0.93, 0.35); g.add_color_stop_rgba(1, 0.13, 0.83, 0.93, 0)
    c.set_source(g); c.paint()
    # escudo externo com degradê
    shield(c, s)
    lg = cairo.LinearGradient(0, 0, s, s)
    lg.add_color_stop_rgb(0, 0.20, 0.95, 0.65)   # esmeralda
    lg.add_color_stop_rgb(0.55, 0.13, 0.83, 0.93) # ciano
    lg.add_color_stop_rgb(1, 0.25, 0.45, 0.98)    # azul
    c.set_source(lg); c.fill()
    # escudo interno escuro (vidro)
    shield(c, s, inset=0.07)
    ig = cairo.LinearGradient(0, s*0.15, 0, s*0.9)
    ig.add_color_stop_rgb(0, 0.04, 0.10, 0.14); ig.add_color_stop_rgb(1, 0.02, 0.05, 0.08)
    c.set_source(ig); c.fill()
    # reflexo
    shield(c, s, inset=0.07); c.clip()
    c.move_to(0, 0); c.line_to(s, 0); c.line_to(s, s*0.25); c.line_to(0, s*0.48); c.close_path()
    c.set_source_rgba(1, 1, 1, 0.06); c.fill(); c.reset_clip()
    # check
    c.set_line_cap(cairo.LINE_CAP_ROUND); c.set_line_join(cairo.LINE_JOIN_ROUND)
    c.set_line_width(s*0.085)
    c.move_to(s*0.33, s*0.50); c.line_to(s*0.46, s*0.63); c.line_to(s*0.69, s*0.37)
    cg = cairo.LinearGradient(s*0.3, s*0.6, s*0.7, s*0.35)
    cg.add_color_stop_rgb(0, 0.20, 0.95, 0.65); cg.add_color_stop_rgb(1, 0.13, 0.83, 0.93)
    c.set_source(cg); c.stroke()
    buf = io.BytesIO(); surf.write_to_png(buf); buf.seek(0)
    return Image.open(buf).convert("RGBA")

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
big = render(1024)
for name, size in [("32x32.png", 32), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
    big.resize((size, size), Image.LANCZOS).save(os.path.join(out, name))
big.resize((256, 256), Image.LANCZOS).save(os.path.join(out, "icon.ico"), sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
big.resize((256, 256), Image.LANCZOS).save(os.path.join(sys.argv[2], "logo.png"))
print("ok")
