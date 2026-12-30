"""The six-second question and terminal count-in. All times are track times."""
from bisect import bisect_right
from functools import lru_cache
from math import cos, exp, pi, sin
from pathlib import Path
import random

import numpy as np
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

CREAM = (253, 252, 238)
ACID = (221, 255, 87)
ICE = (92, 250, 236)
INK = (7, 9, 11)
FONT = Path("/System/Library/Fonts/Avenir Next.ttc")


def _ease(x):
    x = min(1.0, max(0.0, x))
    return x * x * (3 - 2*x)


@lru_cache(maxsize=12)
def _letters(line, width, weight=8):
    # Fit optically tight tracking while retaining Avenir's pair kerning.
    size = max(100, int(width * 4 / len(line)))
    face = ImageFont.truetype(str(FONT), size, index=weight)
    box = Image.new("L", (round(face.getlength(line) + size), 2 * size))
    draw = ImageDraw.Draw(box)
    tracking = .027 if weight == 0 else .017
    for i, ch in enumerate(line):
        x = face.getlength(line[:i+1]) - face.getlength(ch) - tracking * i * size
        draw.text((round(x + size/4), 0), ch, 255, font=face)
    box = box.crop(box.getbbox())
    return box.resize((width, round(box.height*width/box.width)), Image.Resampling.LANCZOS)


@lru_cache(maxsize=3)
def _answer(width):
    # A folded-in italic strip. Rotate once before the displacement passes.
    width *= 2
    letters = _letters('Check it out.', round(width*.86), 9)
    pad = round(.032 * width)
    plate = Image.new("RGBA", (width, letters.height + pad*2), ICE+(255,))
    plate.paste(INK+(255,), ((width-letters.width)//2, pad), letters)
    plate = plate.rotate(5.5, expand=True, resample=Image.Resampling.BICUBIC)
    return plate.resize((plate.width//2,plate.height//2),Image.Resampling.LANCZOS)


@lru_cache(maxsize=2)
def _grain(w, h):
    rng = np.random.default_rng(1201)
    tile = rng.integers(0, 6, size=(h+128,w+128), dtype=np.uint8)
    return Image.fromarray(tile)


def _field(w, h, t, hit, bass, noise):
    # Phase-shifted filaments run in opposite directions around the question.
    # Draw thin low-contrast traces into the black. Brighter crests run along them.
    xx = np.linspace(-.03, 1.03, 170)
    j = np.arange(45)[:, None] / 44
    angle = xx[None,:] * 6.0 + t*.7 + j*.85
    xx = (xx * w).round().astype(np.int32)
    img = Image.new("RGB", (w, h), (4, 7, 11))
    d = ImageDraw.Draw(img)
    for k in (0, 1):
        y = .12 + .145 * j + (.14 + .075*bass) * np.sin(angle+k*1.2)
        y += .12*np.sin(angle*1.45 + .45*j - t*1.6) + .085*np.sin(angle*1.96 - t*1.2)
        width = max(1, w//1850)
        if k: y = 1-y
        for i, yy in enumerate(np.rint(h*y).astype(np.int32)):
            fade = (.5-.5*cos(i/44*pi)) * (.7 + .28*bass + .35*hit)
            col = (int(4+16*fade),int(7+48*fade),int(11+51*fade))
            d.line(list(zip(xx.tolist(), yy.tolist())), col, width)
        peak = (t*.36 + .2 + k*.5) % 1.1
        for frac in (.04,.28,.77,.99):
            a = int((peak+frac)%1 * len(xx))
            b = min(a + round(2+4*hit), len(xx))
            i = round(44*frac)
            d.line(list(zip(xx[a:b].tolist(), (h*y[i,a:b]).round().astype(int).tolist())),
                   (40,90,85), max(1, width))
    x,y = noise.randrange(128),noise.randrange(128)
    return ImageChops.add(img, _grain(w,h).crop((x,y,x+w,y+h)).convert("RGB"))


@lru_cache(maxsize=4)
def _edge(line, width):
    mask = _letters(line, width, 8 if line == 'boring OS?' else 0)
    return ImageChops.subtract(mask,mask.filter(ImageFilter.MinFilter(3)))


def _slices(img, x, y, mask, color, glitch, impact, randomizer):
    """Keep the shape's true edge, but index its horizontal strips independently."""
    x, y = round(x), round(y)
    w,h = mask.size
    shift = max(1, round(w*(.001+glitch*.023)))
    for delta, tint in [(-shift, (223, 47, 93)), (shift, (38, 207, 226))]:
        img.paste(tint, (x+delta,y), mask)
    img.paste(color,(x,y),mask)
    # Pull the letterforms themselves across the frame so trails retain counters.
    for j in range(round(17*glitch)):
        a = randomizer.randrange(h)
        bh = min(h-a, max(1, round(h*randomizer.uniform(.01,.09)*glitch)))
        dx = round(w * randomizer.uniform(-1,1) * (.009+.235*glitch))
        if not dx: continue
        src = mask.crop((0,a,w,a+bh))
        if j%4==0 and glitch > .12:
            img.paste(INK,(x,y+a,x+w,y+a+bh))
        tint = (color, ICE, ACID, (255,84,117))[j%4]
        img.paste(tint,(x+dx,y+a),src)
    if impact > .5:
        for k in range(2):
            a = randomizer.randrange(h)
            crop = mask.crop((0,a,w,min(a+2,h)))
            bound = crop.getbbox()
            if bound:
                edge = x + (bound[0] if k else bound[2])
                length = round(w * .115 * impact)
                ImageDraw.Draw(img).line((edge,y+a,edge+(-length if k else length),y+a),
                                       ICE if k else color, max(1,h//95))


def _question(t, timing, w, h):
    frame = round(t*timing["fps"])
    noise = random.Random(3245 + frame)
    energy = timing.get("energy") or ()
    bass, _, _, transient = energy[min(frame,len(energy)-1)] if energy else (.35,.3,.5,.1)
    start = timing["load"] * .575
    # Snap to an onset when one falls near the answer cue.
    hits = timing.get("hits") or ()
    start = min((a for a in hits if abs(a-start)<.095), key=lambda a:abs(a-start), default=start)
    beat = max((exp(-abs(t-a)*22) for a in hits if -.0167<=t-a<.11), default=0)
    early = exp(-t*10)
    answer = _ease((t-start+.16)/.16)
    glitch = min(1.0,.05 + .42*beat + .15*transient + .9*early + .72*exp(-abs(t-start)*14))
    cutoff = timing['load'] - t
    end = 1 - _ease((cutoff-.10)/.58)
    glitch = (1-end)*glitch + end*.14
    field = _field(w,h,t,glitch,bass,noise)
    # Land at full height at the very first frame. Release the top of the frame
    # for the diagonal response. A slow push holds between impacts.
    lift = _ease((t-start+.26)/.24)
    zoom = .97 + .045*t/start + .16*early + .025*beat + .012*bass - .055*lift
    top = _letters("Still using the same",round(w*.687),0)
    large = _letters("boring OS?",round(w*.822))
    center = h*(.50 - .094*lift)
    gap = h*.024
    block_h = zoom*(top.height+large.height)+gap
    top_y = center-block_h/2
    # On the rising syllables, let pressure waves carry the edges of both
    # lines out of the frame. The answer lands after the final release.
    dt = min((t-onset for onset in hits if .28 <= onset < 3.2 and onset <= t), default=1.)
    if dt < .54:
        for k,(letters,word) in enumerate(((top,'Still using the same'),(large,'boring OS?'))):
            edge = _edge(word,letters.width)
            for n in range(1,5):
                phase = min(1.,max(0.,dt/.54-.065*n))
                if phase<=0: continue
                value = sin(phase*pi)**.8 * (1-.14*n)
                color = tuple(round(v * value) for v in ((78,148,162) if not k else (145,157,67)))
                dw = round(letters.width*zoom*(1+.18*phase))
                dh = round(letters.height*zoom*(1+.11*phase))
                offset = round(h * (.013 + phase**.74*.31))
                y = round(top_y + (zoom*top.height+gap+offset if k else -offset))
                field.paste(color,((w-dw)//2,y),edge.resize((dw,dh),Image.Resampling.BILINEAR))
    for k,(letters,color) in enumerate(((top,CREAM),(large,ACID))):
        size = (round(letters.width*zoom),round(letters.height*zoom))
        mask = letters.resize(size,Image.Resampling.BILINEAR)
        y = top_y + (zoom*top.height+gap if k else 0)
        x = (w-mask.width)*.5 + w*glitch*.008*noise.uniform(-1,1)
        _slices(field,x,y,mask,color,glitch,beat,noise)
    if answer:
        plate = _answer(round(w*.432))
        x = round((w-plate.width)/2+w*(1-answer)*.52)
        y = round(center+block_h*.5+h*.043+(1-answer)*h*.064)
        field.paste(plate,(x,y),plate)
    # Occasional packet loss in the scanout. Never flash the whole field.
    if glitch>.23:
        for _ in range(int(2+glitch*6)):
            y = noise.randint(round(h*.12),round(h*.84))
            dist = round(w*glitch*noise.uniform(-.084,.084))
            band = field.crop((0,y,w,y+max(1,round(h*.031*noise.random()*glitch))))
            field.paste(band,(dist,y))
    # As the vocal decays, collapse the image to a single CRT phosphor streak.
    if end:
        height = max(1,round(h*(1-end**2.1)))
        width = max(1,round(w*(1-_ease((end-.93)/.07))))
        target = Image.new("RGB",(w,h))
        if width>1:
            target.paste(field.resize((width,height),Image.Resampling.BILINEAR),
                         ((w-width)//2,(h-height)//2))
            if end>.7:
                length = round(width*.45*_ease((end-.7)/.20))
                ImageDraw.Draw(target).line((w//2-length,h//2,w//2+length,h//2),ICE,max(1,h//500))
        return target
    return field


# Each row is a five-bit word. Include the real descender of the lowercase g.
_BITMAP = {
    'L': [16,16,16,16,16,16,31],
    'o': [0,0,14,17,17,17,14],
    'a': [0,0,14,1,15,17,15],
    'd': [1,1,15,17,17,17,15],
    'i': [4,0,12,4,4,4,14],
    'n': [0,0,30,17,17,17,17],
    'g': [0,0,15,17,17,17,15,1,14],
    '.': [0,0,0,0,0,6,6],
}


@lru_cache(maxsize=3)
def _loader(w):
    cell = max(1,round(w*.0048))
    tiles = [(6*i+x,y) for i,c in enumerate('Loading...') for y,bits in enumerate(_BITMAP[c])
             for x in range(5) if (bits >> (4-x)) & 1]
    pad = cell*6
    img = Image.new('L', ((max(x for x,y in tiles)+1)*cell+pad*2, 9*cell+pad*2))
    d = ImageDraw.Draw(img)
    for x,y in tiles:
        x,y = pad+x*cell,pad+y*cell
        d.rectangle((x,y,x+cell-1,y+cell-1),255)
    bloom = img.filter(ImageFilter.GaussianBlur(cell*1.5))
    core = ImageChops.add(img,bloom)
    phosphor = Image.merge('RGB', (core.point(lambda x:x*.85),core,
                                    core.point(lambda x:x*.88)))
    for y in range(0,phosphor.height,max(2,cell//3)):
        band = phosphor.crop((0,y,phosphor.width,y+1)).point(lambda x:x*.84)
        phosphor.paste(band,(0,y))
    return phosphor


def _loading(t, timing, w, h):
    out = Image.new('RGB',(w,h))
    frame = round(t * timing['fps'])
    pulses = [round(p * timing['fps']) for p in timing['pulses']]
    i = bisect_right(pulses,frame)-1
    if i<0: return out
    now = pulses[i]
    gap = (pulses[i+1] if i+1<len(pulses) else round(timing['drop']*timing['fps'])) - now
    phase = (frame - now + .5) / max(1, gap)
    # Above the video Nyquist limit alternate bright and dim on consecutive
    # pulses, rather than aliasing a faster blink to a slower beat.
    if gap < 2:
        first = next((j for j in range(i+1) if j+1 < len(pulses) and pulses[j+1] - pulses[j] < 2), i)
        level = 1 if (i-first)%2==0 else .09
    else:
        level = 1-.98*_ease((phase-.46)/.16)
    if level>.03:
        layer = _loader(w)
        if level<1: layer = layer.point(lambda x:x*level)
        out.paste(layer,((w-layer.width)//2,(h-layer.height)//2))
    return out


def render(t, timing, width, height):
    """Render any intro frame without relying on sequential playback."""
    if t+.5/timing['fps'] < timing['load']:
        return _question(t,timing,width,height)
    return _loading(t,timing,width,height)
