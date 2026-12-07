#!/usr/bin/env python3
# Craft a crisp 16x16 "two computers" LAN icon matching the user's reference
# (front monitor large w/ cyan screen, back monitor smaller dark), and emit
# animation frames by recoloring the screens. Renders PNG previews; later emits
# 32bpp icon DIBs + C arrays for CreateIconFromResourceEx.
from PIL import Image

# palette
T=(0,0,0,0)                 # transparent
K=(0,0,0,255)               # black outline
D=(64,64,64,255)            # dark body / shadow
G=(140,140,140,255)         # monitor body
L=(200,200,200,255)         # light highlight
Wc=(240,240,240,255)        # white
# screen placeholders: 's' front screen, 't' back screen (filled per frame)
# base map: letters -> color; 's'/'t' are screen pixels filled later
MAP={'.':T,'K':K,'D':D,'G':G,'L':L,'W':Wc}

# 16x16 grid. s=front screen (cyan/dark), t=back screen. G/L/D = gray CRT body.
GRID=[
 "................",
 "..........KKKKK.",
 ".........KGtttGK",
 ".........KGtttGK",
 "...KKKKKKKGtttGK",
 "..KGGGGGGGKGGGK.",
 "..KGssssGGKKKK..",
 "..KGssssGGK.....",
 "..KGssssGGK.....",
 "..KGssssGGK.....",
 "..KGGGGGGGK.....",
 "..KKKKKKKKK.....",
 "....KKGKK.......",
 "...KGGGGGK......",
 "..KLLLLLLLK.....",
 "...KKKKKKK......",
]

def render(front, back):
    im=Image.new('RGBA',(16,16),T)
    px=im.load()
    for y,row in enumerate(GRID):
        for x,ch in enumerate(row):
            if ch=='s': c=front
            elif ch=='t': c=back
            else: c=MAP.get(ch,T)
            px[x,y]=c
    return im

CYAN=(64,224,224,255)   # lit screen
DARK=(16,32,48,255)     # off screen (dark navy)
# frames for animation (classic TX/RX flash): both-dark idle, front-lit, back-lit, both-lit
frames={
  'idle':   render(DARK, DARK),
  'front':  render(CYAN, DARK),
  'back':   render(DARK, CYAN),
  'both':   render(CYAN, CYAN),
}
# preview sheet
sheet=Image.new('RGBA',(16*6*4+40,16*6+30),(40,40,40,255))
x=8
from PIL import ImageDraw
d=ImageDraw.Draw(sheet)
for name,img in frames.items():
    big=img.resize((16*6,16*6),Image.NEAREST)
    sheet.paste(big,(x,8),big); d.text((x+20,16*6+10),name,fill=(255,255,120,255)); x+=16*6+8
sheet.convert('RGB').save('/home/claude/vm/craft_preview.png')
for n,img in frames.items(): img.save('/home/claude/vm/craft_%s.png'%n)
print("rendered frames:", list(frames))
