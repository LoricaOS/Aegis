"""Type masters and camera negative. Cuts are in quarter notes from the first synth attack."""
import json, math, bisect, sys
from pathlib import Path
from functools import lru_cache
from layers import PROMPTS, animate
import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'build'
data=json.loads((ROOT/'timing.json').read_text())
launch='--launch' in sys.argv
B=60/data['bpm']
START=data['beats'][1]-B
W,H=1920,1080
FONT='/System/Library/Fonts/'
@lru_cache(maxsize=96)
def font(f,size):
    if f=='l':return ImageFont.truetype(FONT+'Supplemental/Georgia Bold Italic.ttf',size)
    name,i={'h':('Avenir Next',8),'i':('Avenir Next',9),'b':('Avenir Next',0),
            'm':('Avenir Next',5),'n':('Avenir Next Condensed',8),'c':('Menlo',1)}[f]
    return ImageFont.truetype(FONT+name+'.ttc',size,index=i)

def lettering(s,style,size,width):
    if s=='@':
        p=Image.open(OUT/'wordmark.png').getchannel('A')
        return p.resize((width,round(width*p.height/p.width)),Image.Resampling.LANCZOS)
    tracking={'l':-.056,'h':-.031,'i':-.028,'b':-.031,'m':-.020,'n':-.016,'c':.075}[style]
    f=font(style,size)
    advances=[f.getlength(s[:j+1])-f.getlength(letter)+tracking*size*j for j,letter in enumerate(s)]
    canvas=Image.new('L',(round(advances[-1])+3*size,2*size))
    pen=ImageDraw.Draw(canvas)
    for x,c in zip(advances,s):pen.text((round(x)+size,0),c,255,font=f)
    img=canvas.crop(canvas.getbbox())
    if img.width>width:
        img=img.resize((width,round(img.height*width/img.width)),Image.Resampling.LANCZOS)
    return img

# Four independently animated glyph mattes per cue. The last channel is for supporting copy.
cards=[]
def card(beat,style,lines,*,dim=.62,enter=0,color=0,anchor=.5):
    pic=Image.new
    timings=[0.]*4
    planes=[pic('L',(W,H)) for _ in range(4)]
    for i,(word,face,sz,x,y,maxw,wait) in enumerate(lines):
        if not word:continue
        im=lettering(word,face,sz,maxw)
        left=round(x-im.width*(.5 if anchor==.5 or i==3 else anchor))
        top=round(y-im.height/2)
        if min(left,top,W-left-im.width,H-top-im.height)<30:raise ValueError((word,left,top,im.size))
        planes[i].paste(im,(left,top))
        if style==11 and i<2:
            computer=('BEELINK EQR6   /   RYZEN 7 6800H','BEELINK MINI S12 PRO   /   N100')[i]
            line=lettering(computer,'c',43,1500)
            planes[i].paste(line,((W-line.width)//2,y-154))
        timings[i]=wait*B
    idx=len(cards)
    if lines:
        (OUT/f'type{idx:02}.bin').write_bytes(Image.merge('RGBA',planes).tobytes())
    cards.append((beat,idx if lines else -1,style,dim,enter,color,timings,anchor,' / '.join(x[0] for x in lines)))
z=('', 'm',0,0,0,0,0)
def note(s):return (s,'m',41,960,954,1640,.66)
def small(s,y=262,wait=0):return (s,'c',47,960,y,1520,wait)
def center(s,y=540,sz=240,wait=0,face='h',width=1670):return(s,face,sz,960,y,width,wait)
def left(s,y,sz,wait=0,face='h',width=1560):return(s,face,sz,132,y,width,wait)
def brand(beat,closing=False):
    card(beat,6,[center('@',427 if closing else 451,100,0,width=1250),
        center('v2',644 if closing else 664,97,1.3,'i'),
        center('The OS for AI-driven creation.' if closing else 'Built for AI-driven creation.',805 if closing else 842,81,3,'b'),
        ('github.com/LoricaOS','m',41,960,954,1640,5) if closing else z],dim=.46 if closing else .41,enter=5,color=3)
# 0. Nature takes the first eight beats uncaptioned.
card(0,0,[],dim=0)
brand(8)
card(16,1,[center('A whole desktop.',335,150),center('41.3 MiB*',589,317,2),
           z,note('*LoricaOS v2 Stride preview. Size of the live ISO.')],dim=.68,enter=1,color=0)
card(30,3,[center('POWER ON.',540,365,0,'n')],dim=.99,enter=2)
card(32,2,[center('2.19 s*',448,388),center('to the sign-in screen.',729,117,3.78,'b'),
           z,note('*Median of three unencrypted UEFI boots in QEMU.')],dim=.84,enter=3,color=1)
card(48,8,[center('Files   Terminal   Editor',360,136),center('Settings   Calculator',538,136,1,'i'),
           center('System Monitor',710,136,2)],dim=.8,enter=1,color=1)
card(53,4,[left('Six apps open.',300,165),left('Under 160 MiB',506,195,1.6,'i'),
           left('of RAM in use.*',700,151,2.4),note('*Total system memory. Stride live desktop in QEMU.')],anchor=0,dim=.79,enter=4)
card(62,0,[],dim=0)
card(64,3,[center('AEGIS',524,591,0,'n')],dim=1,enter=2)
card(68,1,[center('Our own kernel.',421,217),center('Built from scratch.',636,169,2,'i')],dim=.71,enter=1,color=1)
card(76,0,[],dim=0)
card(80,4,[left('Lumen',450,181,0,'h',546),left('Your desktop.',613,84,.95,'b',526)],anchor=0,dim=.88,enter=5,color=3)
card(88,9,[('ALT + SPACE','c',40,960,909,700,0),center('Find an app. Or an open window.',989,59,.65,'b')],dim=.15,enter=0,color=1)
card(96,4,[left('Hit Space.',415,129,0,'h',560),left('Preview a',550,105,.85,'i',557),left('photo.',669,113,1.2,'h',560)],anchor=0,dim=.73,enter=5,color=1)
card(104,9,[('ALT + 1','c',48,1380,354,570,0),('Tile left.','i',153,1380,538,662,0)],dim=.6,enter=1)
card(108,9,[('ALT + 2','c',48,530,354,570,0),('Tile right.','i',149,530,538,662,0)],dim=.6,enter=4)
card(112,4,[left('Play a track.',335,153),left('Grab a screenshot.',534,162,3,'i'),left('Keep listening.',738,155,6)],anchor=0,dim=.78,enter=0,color=2)
card(124,0,[],dim=0)
card(128,2,[small('LANTERN',269),center('The web.',486,285,0),center('Powered by WebKit.',734,124,2.5,'b')],dim=.76,enter=5,color=1)
if launch:
    card(140,3,[center('GPU',435,545,0,'n'),center('Our own drivers.',821,113,.58,'i')],dim=1,enter=2,color=1)
    card(144,10,[
        center('NVIDIA GeForce RTX',246,116,0,'b'),
        center('5060 Ti   ·   5070   ·   5070 Ti',487,176,.60,'n',1610),
        center('5080   ·   5090',704,190,1.38,'n'),
        note('GPU acceleration   /   Planned launch lineup')],dim=.87,enter=1,color=1)
    card(152,11,[
        center('AMD Radeon 680M',372,143,0,'h',1550),
        center('Intel UHD Graphics',712,145,1.17,'h',1590),
        z,note('GPU acceleration   /   Planned launch lineup')],dim=.86,enter=4,color=1)
else:
    card(140,3,[center('GPU',535,676,0,'n')],dim=1,enter=2)
    card(144,1,[center('GPU acceleration.',414,192),center('Our own driver.',666,178,2,'i')],dim=.81,enter=3,color=1)
    card(152,5,[center('GeForce',396,173),center('RTX 5070',642,281,1,'i')],dim=.8,enter=1)
card(160,0,[],dim=0)
card(164,12,[small('MEET' if launch else 'INTRODUCING THE CONCEPT',179),
             center('Lyra',510,445,.63,'l',1090),
             center('Your creative agent, powered by LFG.' if launch else 'An LFG-powered creative agent.',902,76,2.8,'b')],dim=.81,enter=5,color=1)
card(176,0,[],dim=0)
card(184,0,[],dim=0)
# Follow the sun through the edit. Let the mesh develop for a full two bars.
card(192,0,[],dim=0)
card(200,2,[small('LYRA   /   LOCAL AI MODEL' if launch else 'LYRA   /   MODEL CONCEPT',190),
            center('35B',441,391,.2),center('parameters.',708,130,.84,'i'),
            center('Fine-tuned to help you work and build on LoricaOS.',898,66,1.6,'b')],dim=.84,enter=3,color=1)
card(208,3,[center('OFFLINE.',522,519,0,'n',1500)],dim=1,enter=2)
card(212,4,[left('12 GB',345,310),left('of VRAM.',607,188,.82,'i'),
            left('Runs right on your PC.' if launch else 'Our local inference target.',798,104,1.7,'b'),
            note('Local model at Q4 on RTX 5070 with system RAM.' if launch else '35B inference test at Q4 on RTX 5070 with system RAM.')],dim=.83,anchor=0,enter=1,color=1)
card(222,0,[],dim=0)
card(224,2,[small('INFERENCE SPEED' if launch else 'OUR NEXT SPEED TARGET',204),center('1:1*',502,462,.4),center('with Linux.',790,135,1.2,'i'),
            note('*Projected Q4 inference speed on matched hardware.' if launch else '*Q4 inference on matched hardware. Performance goal.')],dim=.87,enter=3,color=0)
if launch:
    card(232,1,[center('Want another model?',397,144),center('Connect Lyra to OpenAI.',634,146,1.15,'i'),
                z,note('Optional online mode. Bring your own API key.')],dim=.87,enter=4,color=1)
else:
    card(232,1,[center('Your tools.',401,195),center('Your choice.',646,208,1.15,'i')],dim=.78,enter=4,color=1)
card(240,5,[center('One photo.',534,246,0,'i')],dim=.65,enter=1,color=2)
card(244,5,[center('One prompt.',469,238,0,'i')],dim=.65,enter=4,color=2)
card(248,1,[center('A world',416,236),center('of your own.',679,218,1.4,'i')],dim=.66,enter=5)
brand(256,True)

def sat(x):return max(0.,min(1.,x))
def river(z):return 5*math.sin(z*.048)+6*math.sin(z*.019-1.3)
def tween(a,b,k):return [x+(y-x)*k for x,y in zip(a,b)]
def pos(z,h,off=0):return [river(z)+off,h,z]
def camera(section,t):
    a=math.sin(t*math.pi);r=0
    def fly(z1,z2,h1,h2,lead,lift,fov,drift,tilt):
        z=z1+(z2-z1)*t
        return (pos(z,h1+(h2-h1)*t,drift*math.cos(t*math.pi)),pos(z+lead,lift),fov,a*tilt)
    def move(p1,p2,q,qq,fov=.47,roll=.0):return (tween(p1,p2,t),tween(q,qq,t),fov,roll*math.sin(t*math.pi))
    if section==0:return fly(-39,7,1.36,7.2,43,10.8,.49,2,.035)
    if section==1:return move([12,23,9],[-8,32,53],[1,0,45],[3,2,95],.49,-.14)
    if section==2:return fly(52,132,2.5,4.1,23,5.3,.568,1.6,.135)
    if section==3:return move([-4,7,135],[15,18,173],[18,5,175],[31,13,207],.50,-.04)
    if section==4:return move([1,45,98],[3,65,168],[2,0,102],[0,0,199],.48,.44)
    if section==5:return move([10,6,30],[1,4,55],[-20,7,69],[-27,9,92],.46,.051)
    if section==6:return fly(20,86,27,6,29,8,.56,4,-.216)
    if section==7:return move([9,24,112],[23,36,141],[-24,9,149],[-20,16,180],.52,.094)
    if section==8:return fly(-18,46,3.3,16,38,16,.54,-4,.104)
    if section==9:return move([1997,3,-52],[2000,5.5,68],[2001,8,-13],[2001,11,109],.56,.093)
    if section==10:return fly(149,179,1.3,5.4,48,11,.434,-2,.02)
    if section==11:return move([-3,6,171],[5,15,189],[-2,10,220],[0,17,240],.453,-.016)
    if section==12:return fly(-39,54,1.48,10,43,10.8,.49,2.,.123)
    if section==13:return move([2025,43,116],[2010,38,141],[2000,17,127],[2000,17,127],.55,.12)
    if section==14:return move([2004,5,-26],[1998,6,78],[1997,11,11],[2000,11,118],.565,-.115)
    if section==15:return fly(50,140,9,3.8,36,6.85,.544,1,.125)
    return move([1,6,13],[2,22,30],[5,10,70],[1,10,83],.44,-.025)
# Azimuth, elevation, night and sunset mix. Each shot has its own palette.
light=[
 (.14,.27,.0,.32),(-.53,.21,0,.75),(.13,.23,.5,.13),(-.18,.22,.02,.01),
 (.5,.30,.89,.26),(-.56,.29,.03,.18),(.25,.46,0,.5),(-.54,.15,.68,.96),
 (.42,.34,.91,.26),(-.16,.22,.99,.33),(.02,.24,.06,.89),(.19,.32,.12,.97),
 (.45,.32,.17,.98),(2.8,.26,.93,.58),(.23,.26,.98,.46),(.25,.33,.99,.15),(.20,.25,.12,.55)]
def build():
    score=np.zeros((data['frames'],16,4),np.float32)
    prevBeat=[a[0] for a in cards]
    for f in range(len(score)):
        s=score[f]
        time=f/30
        beat=max(0.,(time-START+.5/30)/B)
        si=min(16,int(beat//16));k=sat((beat-si*16)/(16 if si<16 else 20))
        j=bisect.bisect_right(prevBeat,beat)-1
        begin,idx,mode,dim,enter,color,timings,anchor,_=cards[j]
        end=prevBeat[j+1] if j+1<len(cards) else 277
        age=(beat-begin)*B
        tail=(end-beat)*B
        lastbeat=(beat%1)*B
        accent=math.exp(-lastbeat*13)
        bar=math.exp(-(beat%4)*5)
        heavy=si in (2,4,6,8,9,12,13,14,15)
        shift=0.042*math.sin(math.pi*k*2) if heavy else 0.
        p,q,v,r=camera(si,k-shift)
        sun=list(light[si])
        if si==0:sun[1]=.205+.166*k
        if si==10:sun[1]=.36-.13*k;sun[2]=.06+.91*sat(4*k)
        if si==12:sun[0]=.461-.27*k;sun[1]=.274-.083*k;sun[2]=.17+.57*k*k
        if si==15:sun[2]=1-k*.62
        if si==16:sun[1]=.20+k*.17
        if si==11:sun[0]=.04+.27*k
        low,mid,high,transient=data['energy'][f]
        s[0]=time,beat,k,idx
        s[1]=low,mid,high,transient
        speed=(.59 if heavy else .12)
        v*=1.+speed*(.036*accent+.075*bar+.044*low)
        s[2]=*p,v
        s[3]=*q,r
        s[4]=sun
        edge=min(age,tail)
        # The acceleration at the edit is symmetric so the cut lands on the beat.
        streak=sat(1-edge/.27)**2*(.85 if heavy else .29)
        if si==12 and age<.5:streak=0 # Hold the photo's sun in place across the cut.
        if si==0 and j==0:streak=sat(1-age/.71)**3
        s[5]=bar*speed,streak,transient*(.16 if heavy else .04),sat((time-148.58)/1.68)
        s[6]=age,tail,mode,1
        s[7]=dim,enter,color,1
        s[8]=timings
        s[9]=anchor,.5,accent,si
        s[10]=int(heavy),bar,transient,int(launch)
    animate(score,launch,B)
    score.tofile(OUT/'timeline.bin')
    (OUT/('launch-cues.txt' if launch else 'cue-sheet.txt')).write_text('\n'.join(f'{START+b*B:7.3f}   {w}' for b,*_,w in cards)+'\n')
    with (OUT/('launch-cues.txt' if launch else 'cue-sheet.txt')).open('a') as cues:
        cues.write('\nLumen camera and assistant\n')
        for b,label in [(24,'Afterglow'),(41,'Greeter'),(76,'Lumen • layer orbit'),(88,'Applications'),
                        (96,'Files • photo preview'),(104,'Files and Editor • tile'),(119.5,'Tunes • shutter'),
                        (134,'Lantern • Wikipedia'),(176,PROMPTS[0]),(184,PROMPTS[1]),
                        (192,'Ridge • wireframe to valley'),(240,'Ridge • print'),
                        (244,'Lyra • request reprise')]:
            cues.write(f'{START+b*B:7.3f}   {label}\n')
        if launch:
            cues.write('\nHardware lineup • launch concept only\n')
            cues.write('GeForce RTX 5060 Ti, RTX 5070, RTX 5070 Ti, RTX 5080, RTX 5090\n')
            cues.write('Beelink EQR6 / Radeon 680M and Beelink Mini S12 Pro / N100 UHD Graphics\n')
    print(f'{len(cards)} cuts, {len(score)} frames')
if __name__=='__main__':build()
