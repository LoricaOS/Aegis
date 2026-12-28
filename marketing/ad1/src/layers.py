"""Blocking for Lumen. Design in 1280x800 desktop points, project into a 1920x1080 camera."""
from pathlib import Path
import math
import subprocess
import numpy as np
from PIL import Image, ImageDraw, ImageFont
from player import animate_player

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'build'
PROMPTS=('Find my sunset photos.', 'Turn this into a world I can fly through.')
PLAYER=tuple('tunes-'+str(sec) for sec in range(69,75))
NAMES=('afterglow','desktop','installed-greeter','settings','tabs','calculator-action',
       'applications','filtered','thumbnail','image','workspace','shutter','lantern','dawn','ridge')+PLAYER+('type',)
# Focus onset in beats, insertion x, vertical midpoint in source pixels.
FOCUS={'installed-greeter':(41,182,367.5), 'applications':(88,642,141.5),
       'filtered':(92.1,663,141.5), 'workspace':(108,703,234)}
def blink(seconds):
    # 15 frames visible, then 15 hidden. Reset the phase on focus or input.
    return int(round(max(0,seconds)*30))%30 < 15

TX={n:i for i,n in enumerate(NAMES)}
LIMIT=16
FRAME=(0,0,1280,800)
PANEL=(10,5,1270,29)
DOCK=(412,710,868,790)
FILES=(319,113,961,625)
WINDOWS={'settings':(207,53,1073,682),'calculator-action':(439,83,841,650),'tabs':FILES,
         'applications':(226,88,1054,656),'filtered':(226,88,1054,420),
         'shutter':(323,190,957,550),'lantern':(319,127,961,611)}

def save_textures(launch):
    """Unmodified RGB from QA frames. Extra layers hold playback states and the assistant glyphs."""
    mask=Image.new('RGBA',(1280,800))
    pen=ImageDraw.Draw(mask)
    def text(y,word,size,face=5):
        font=ImageFont.truetype('/System/Library/Fonts/Avenir Next.ttc',size,index=face)
        pen.text((0,y),word,font=font,anchor='lm',fill='white')
        return font.getlength(word)
    f=ImageFont.truetype('/System/Library/Fonts/Avenir Next.ttc',49,index=5)
    widths=[]
    for i,q in enumerate(PROMPTS):
        text(48+i*96,q,49)
        widths.append([f.getlength(q[:j]) for j in range(len(q)+1)])
        assert widths[-1][-1] < 970, 'Prompt overlaps microphone'
    text(240,'Ask Lyra…',49)
    label='LYRA   /   LOCAL' if launch else 'LYRA   /   CONCEPT'
    label_font=ImageFont.truetype('/System/Library/Fonts/Avenir Next.ttc',33,index=2)
    pen.text((640,336),label,font=label_font,anchor='mm',fill='white')
    text(432,'Listening…',49)
    text(528,'3 matches',34,2)
    text(624,'Building scene…',34,2)
    with open(BUILD/'ui.rgba','wb') as out:
        for name in NAMES:
            if name=='type':
                data=mask.tobytes()
            elif name in PLAYER:
                with Image.open(ROOT/'captures/shutter.png') as image:
                    data=animate_player(image,int(name.split('-')[1])).convert('RGBA').tobytes()
            else:
                source=ROOT/'captures'/(name+'.png')
                if name=='ridge':
                    data=subprocess.check_output(['ffmpeg','-v','error','-i',str(source),'-vf',
                        'scale=1280:800:flags=lanczos','-pix_fmt','rgba','-f','rawvideo','-'])
                else:
                    with Image.open(source) as image:
                        assert image.size==(1280,800)
                        data=image.convert('RGBA').tobytes()
            assert len(data)==1280*800*4
            out.write(data)
    return widths

def ease(x):
    t=min(1.,max(0.,x));return t*t*(3-2*t)

class Stack:
    def __init__(self,block,s,period):
        self.period=period
        self.block=block;self.s=s;self.n=0

    def camera(self,x=960,y=540,scale=1.27,yaw=0,pitch=0,roll=0,opacity=1,type_alpha=1,shade=.66):
        self.s[11]=0,opacity,type_alpha,shade
        self.s[12]=x,y,2300,scale
        # Compose local rotations around the shared pivot. Positive z is toward the viewer.
        a,b,c=map(math.radians,[yaw,pitch,roll])
        A,B,C=map(math.cos,[a,b,c]);i,j,k=map(math.sin,[a,b,c])
        self.rot=np.array([[C,-k,0],[k,C,0],[0,0,1]])@np.array([[1,0,0],[0,B,-j],[0,j,B]])@np.array([[A,0,i],[0,1,0],[-i,0,A]])
        self.scale=scale
        self.s[13,:3]=self.rot[:,0]
        self.s[14,:3]=self.rot[:,1]

    def add(self,name,rect=FRAME,z=0,dx=0,dy=0,k=1,r=12,a=1,thick=5,glow=0,shade=1):
        if a<=0 or k<=0:return
        x,y,x1,y1=rect
        w,h=x1-x,y1-y
        assert self.n<LIMIT and x>=0 and y>=0 and x1<=1280 and y1<=800
        # Offsets and rotations are resolved in camera space before ray intersection.
        pos=self.rot@np.array([x+w*.5-640+dx,y+h*.5-400+dy,z])*self.scale
        dst=self.block[self.n]
        dst[0]=*pos,TX[name]
        dst[1]=x,y,w,h
        dst[2]=k*self.scale,r,min(1.,a),thick
        x=y=0.
        if name in FOCUS:
            focus,x,y=FOCUS[name]
            b=float(self.s[0,1])
            # A negative x suppresses the caret but keeps its source location.
            if name=='filtered':
                x=650 if b<92.32 else 658 if b<92.58 else 663
                focus=92.58
            if not blink((b-focus)*self.period):x=-x
        dst[3]=glow,shade,x,y
        self.n+=1
        self.s[11,0]=self.n

    def chrome(self,z,source='desktop',a=1,dock=DOCK):
        self.add('workspace' if self.s[0,1]>=104 else 'desktop',PANEL,z=z,r=11,a=a,thick=3)
        self.add(source,dock,z=z+1,r=23,a=a,thick=6)

def direct(s,block,widths,period):
    u=Stack(block,s,period)
    beat=float(s[0,1])
    s[11,2]=1
    def ramp(start,end):return ease((beat-start)/(end-start))
    def gate(a,b,d=.6):return ramp(a,a+d)*(1-ramp(b-d,b))
    if 24<=beat<30:
        # First clean look. The real menu bar and dock arrive on different beats.
        e=ramp(24,25.6);out=ramp(29.28,30)
        u.camera(scale=1.28+.052*ramp(25,29.4)-.38*(1-e)-.2*out,yaw=29*(1-e)-18*out-3*ramp(25,29.4),pitch=9*(1-e),opacity=gate(24,30),type_alpha=1-ease((beat-24)/.6))
        u.add('afterglow',r=22,thick=10)
        u.add('desktop',PANEL,z=9+130*(1-e),dy=-100*(1-e),r=10,a=e)
        d=ramp(24.75,26.2)
        u.add('desktop',DOCK,z=6+200*(1-d),dy=118*(1-d),r=24,a=d)
    elif 41<=beat<48:
        a=gate(41,48,.8); q=ramp(41,43)
        u.camera(scale=1.22+.075*ramp(42,48),yaw=-17*(1-q)+4*ramp(43,48),pitch=-7*(1-q),opacity=a,type_alpha=1-ramp(41,41.65))
        u.add('installed-greeter',r=22,thick=12)
    elif 76<=beat<96:
        # Hero breakdown. Fan the window stack apart along the desktop normal,
        # then orbit back through the front view. The launcher opens on Alt+Space.
        enter=ramp(76,78.5); spread=ramp(78,80.55)*(1-ramp(85.35,88.2))
        orbit=ramp(80.52,85.48)
        show=ramp(86.55,88.2)
        opening=ramp(88,89.3)
        q=ramp(90.3,92.08)
        search=float(beat>=92.1)
        gone=ramp(95.4,96)
        scale=1.16-.399*spread-.29*(1-enter)+.135*show+.09*q+.06*ramp(92.1,95.6)-.20*gone
        u.camera(x=960+246*spread+126*(1-enter),y=540-10*spread,scale=scale,
            yaw=-(1-enter)*32+spread*(45-8*orbit)-6*opening-7*q+gone*29,
            pitch=(11-6*orbit)*spread+12*(1-enter)-q*3,roll=(-5+6.3*orbit)*spread+5*(1-enter),
            opacity=gate(76,96),type_alpha=(1-ramp(84.72,85.62)) if beat<88 else 1,shade=.79)
        u.add('afterglow',r=22,thick=13,shade=1-.60*opening)
        u.add('desktop',PANEL,z=14+102*spread,dy=-27*spread,r=11,a=1-opening)
        for i,(name,y,k) in enumerate([('settings',-55,1),('tabs',25,1.04),('calculator-action',37,.86)]):
            stage=ramp(77+i*.58,78.4+i*.58)*(1-ramp(86.76-i*.38,87.55-i*.38))
            u.add(name,WINDOWS[name],z=28+i*28+spread*(145+256*i),dx=spread*(i-1)*84,dy=y*spread+(1-stage)*100,
                  k=k*(.61+.39*stage),a=stage,thick=8,glow=.26*spread)
        # The search box stays fixed as the results window changes height.
        zoom=.73+.26*opening+.12*q
        offset=25*(1-opening)+106*ramp(90.3,93.4)
        u.add('applications',WINDOWS['applications'],z=70+48*q,dy=offset,
              k=zoom,a=opening*(1-search),r=19)
        u.add('filtered',WINDOWS['filtered'],z=118,dy=offset-118*(zoom-1),k=zoom,a=search,r=19)
        u.add('desktop',DOCK,z=14+spread*360,dy=spread*24,k=1+spread*.26,r=24,a=1-opening)
    elif 96<=beat<104:
        view=ramp(96,97.5); preview=ramp(99.4,99.85)
        u.camera(x=1285-260*ramp(100,102),scale=1.13+.24*view+.23*preview,
            yaw=19-15*view-7*preview,pitch=-4*view,opacity=gate(96,104),type_alpha=1-ramp(99.5,100.5))
        u.add('afterglow',shade=.34)
        u.chrome(10,a=1-view)
        for name,alpha in [('thumbnail',1-preview),('image',preview)]:
            u.add(name,FILES,z=74+53*view,dy=31,k=1.03+.09*view,a=alpha,thick=8)
    elif 104<=beat<112:
        u.camera(scale=1.23+.057*ramp(107,111),yaw=9*(1-ramp(104,107))-6*(1-ramp(110,111.8)),opacity=gate(104,112,.41),type_alpha=1-ramp(109.7,110.4))
        u.add('afterglow',shade=.76)
        u.chrome(14,'workspace')
        for side in (0,1):
            t=ramp(104+4*side,105.2+4*side)
            u.add('workspace',(640*side,30,640*(1+side),700),z=15+155*(1-t),
                  dx=(-1 if not side else 1)*540*(1-t),r=8,a=t,shade=.65+.35*ramp(109.75,110.5))
    elif 119.5<=beat<128:
        f=ramp(119.5,122);sh=ramp(122.9,123.36)
        drift=ramp(121,127.8)
        u.camera(scale=1.17+.124*f+.067*drift,yaw=-24+28*f-7*drift,roll=-5*(1-f),opacity=gate(119.5,128),type_alpha=1-ramp(119.5,120.4))
        u.add('afterglow',shade=.85)
        u.chrome(12,'shutter',dock=(376,710,904,790))
        u.add('tunes-'+str(int(s[0,0])),WINDOWS['shutter'],z=108+120*(1-f),k=1.19-.12*f)
        u.add('tunes-71',(998,15,1265,184),z=140+180*(1-sh),dx=-43,dy=45,k=1.04+.22*(1-sh),a=sh,r=3,glow=.4)
    elif 134<=beat<140:
        v=ramp(134,136);push=ramp(135,139.76)
        u.camera(scale=1.17+.26*push,yaw=21-26*v,pitch=-6+9*push,opacity=gate(134,140,.56),type_alpha=1-ramp(134,134.6))
        u.add('afterglow',shade=.69)
        u.chrome(12,'lantern',dock=(376,710,904,790),a=1-push)
        u.add('lantern',WINDOWS['lantern'],z=77+94*push,dy=30,k=1.09+.11*push,thick=7)
    elif 173.5<=beat<192.38:
        a=ramp(173.5,174.09)*(1-ramp(192,192.38))
        show=ramp(173.5,175.5)
        ready=ramp(179.84,181.24);selection=ramp(181.89,182.89);expand=ramp(188.95,191.64)
        u.camera(scale=1.28+.05*ramp(176,188)+.25*expand-.28*(1-show),yaw=-19*(1-show),pitch=11*(1-show),opacity=a,
                 type_alpha=1-ramp(173.5,174.22),shade=.8*(1-expand))
        u.add('afterglow',shade=1-.66*ready)
        u.chrome(4,a=1-expand)
        for i,name in enumerate(['dawn','afterglow','ridge']):
            f=ramp(179.8+.31*i,180.86+.31*i)
            is_last=i==2
            zoom=expand if is_last else 0
            fade=1 if is_last else (1-selection*.57)*(1-expand)
            u.add(name,z=(115+17*i+130*(1-f))*(1-zoom),dx=390*(i-1)*(1-zoom),
                  dy=(41+100*(1-f)-29*selection*is_last)*(1-zoom),k=(.257+.034*selection*is_last)*(1-zoom)+zoom,
                  r=35*(1-zoom),a=f*fade,glow=selection*(1-zoom)*is_last)
        # The first prompt arrives by key, the transcript arrives by word.
        for i,(start,end) in enumerate([(176,179.22),(184,187.06)]):
            phrase=PROMPTS[i]
            ends=([j for j in range(1,len(phrase)+1) if j==len(phrase) or phrase[j]==' ']
                  if i else list(range(1,len(phrase)+1)))
            weights=[1+.35*math.sin(j*2.1)+(.67 if phrase[j-1]==' ' else 0) for j in ends]
            elapsed=0.;last=183 if i else 174.73;prefix=0
            for j,w in zip(ends,weights):
                elapsed+=w
                at=start+(end-start)*(elapsed-weights[0])/(sum(weights)-weights[0])
                if beat < at:break
                last=at;prefix=j
            u.s[13+i,3]=widths[i][prefix]
            if i==int(beat>=183):
                u.s[12,3]=float(blink((beat-last)*period))
    elif 240<=beat<244:
        # Recall the starting image as a single floating print.
        fly=ramp(240,240.76);leave=ramp(243.35,244)
        u.camera(scale=1.15+.1*ramp(240,244)+.56*leave,yaw=28*(1-fly)-13*ramp(240,244),
                 roll=-8+14*ramp(240,244),opacity=fly*(1-leave),shade=.06)
        u.add('ridge',k=.82,r=17,thick=9,glow=.35,shade=.64)
    elif 244<=beat<248:
        u.s[14,3]=widths[1][-1]
        u.s[12,3]=float(blink((beat-244.42)*period))
    return u.n

def animate(score,launch,period):
    widths=save_textures(launch)
    layers=np.zeros((len(score),LIMIT,4,4),np.float32)
    for block,s in zip(layers,score):
        direct(s,block,widths,period)
    layers.tofile(BUILD/'ui.bin')
    print('Desktop frames:',np.count_nonzero(score[:,11,0]))
