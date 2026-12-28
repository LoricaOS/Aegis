"""Leave the Light On. Editorial, type plates, rigid-body transforms and the audio clock."""
from pathlib import Path
import json
from math import cos, sin, pi, floor
import wave

import numpy as np
from PIL import Image, ImageDraw, ImageFont
from wordmark import render

BUILD = Path("build")
FPS = 30
W, H, S = 1920, 1080, 2
white = (255, 249, 235)
amber = (255, 188, 118)
sea = (132, 232, 231)
fonts = {
    "sans": ("Avenir Next.ttc", 5), "heavy": ("Avenir Next.ttc", 2),
    "book": ("NewYork.ttf",0), "italic": ("NewYorkItalic.ttf",0),
    "mono": ("Menlo.ttc",0),
}
steps = [0,4.8,9.6,14.4,19.2,24,28.8,33.6,38.4,43.2,48,52.8,57.6,62.4,72]

def font(name, size):
    path, i = fonts[name]
    return ImageFont.truetype("/System/Library/Fonts/"+path, int(size*S), index=i)

def title_list():
    # A row specifies its baseline, typeface, size, copy and color.
    return [
      (134, [
        (437,"book",83,"We’re building LoricaOS",white),
        (545,"book",83,"for the newest",white),
        (671,"italic",112,"consumer PCs first.",amber)]),
      (135, [
        (410,"book",84,"A few older ones",white),
        (513,"book",84,"made the cut.",white),
        (672,"italic",96,"Because I own them.",amber)]),
      (132, [
        (410,"book",85,"Why start there?",white),
        (543,"sans",53,"Every generation adds drivers",white),
        (615,"sans",53,"to write, machines to test",white),
        (687,"sans",53,"and years of upkeep.",white)]),
      (133, [
        (368,"sans",52,"We’re putting that time into",white),
        (612,"italic",249,"Lyra.",amber),
        (741,"sans",52,"Our vision for local AI.",white)]),
      (960, []),
      (960, [(134,"book",74,"Three agents work in parallel.",white),
             (201,"sans",44,"Each has its own context window.",white)]),
      (136, [
        (405,"book",81,"Lyra reviews each",white),
        (509,"book",81,"result as it arrives.",amber),
        (650,"sans",48,"Then it clears the tool history",white),
        (715,"sans",48,"from its own context.",white)]),
      (960, [
        (477,"book",85,"Together, they can take in more.",white),
        (601,"italic",96,"Lyra’s own window stays the same.",amber)]),
      (960, []),
      (128, [
        (407,"book",83,"Keeping up is",white),
        (525,"italic",111,"the hard part.",amber),
        (668,"sans",49,"They all need fast inference",white),
        (736,"sans",49,"on a single PC.",white)]),
      (131, [
        (346,"heavy",38,"MY QWEN4 TESTS    /    LINUX    /    RTX 5070",sea),
        (478,"book",83,"Four or more agents",white),
        (580,"book",83,"can slow to a crawl",white),
        (707,"italic",74,"near 256K tokens each.",amber)]),
      (128, [
        (400,"book",76,"We’re tackling this",white),
        (510,"italic",106,"on Linux first.",amber),
        (648,"sans",50,"Then we’ll bring what works",white),
        (716,"sans",50,"home to LoricaOS.",white)]),
      (960, []),
      (960, [(726,"italic",64,"Leave the light on.",amber)]),
    ]

def make_type():
    wordmark = render()
    positions = []
    copy = []
    for num, (x, rows) in enumerate(title_list()):
        img=Image.new("RGBA",(W*S,H*S))
        d=ImageDraw.Draw(img)
        lines=[]
        def line(x,y,face,sz,s,col,center=False):
            f=font(face,sz)
            pos=(round(x*S),round(y*S))
            align="ms" if center else "ls"
            l,b,r,e=d.textbbox(pos,s,anchor=align,font=f)
            assert l>64*S and r<(W-64)*S,(num,s,l/S,r/S)
            d.text(pos,s,font=f,anchor=align,fill=col,stroke_width=int(face in {"book","italic"}))
            lines.append(s)
        for row in rows:line(x,*row,center=x==960)
        if num==4:
            # Branded input, with an empty text region reserved for the caret.
            line(960,363,"italic",98,"Lyra",white,True)
            d.rounded_rectangle((308*S,447*S,1612*S,633*S),93*S,fill=(11,22,43,232),outline=(243,233,221,155),width=2*S)
            for xx,yy,r in ((403,540,35),(439,515,13),(376,570,9)):
                star=[]
                for i in range(128):
                    a=i*pi/64
                    star.append(((xx+r*cos(a)**3)*S,(yy+r*sin(a)**3)*S))
                d.polygon(star,fill=amber)
            text="Give these boats a way home."
            line(483,561,"sans",63,text,white)
            f=font("sans",63)
            positions=[(482+f.getlength(text[:i])/S+1)/W for i in range(len(text)+1)]
            assert positions[-1]<.78
            # Voice input affordance
            d.rounded_rectangle((1497*S,506*S,1523*S,549*S),13*S,outline=white,width=4*S)
            d.arc((1484*S,513*S,1536*S,562*S),0,180,fill=white,width=4*S)
            d.line((1510*S,560*S,1510*S,573*S),fill=white,width=4*S)
            d.line((1497*S,573*S,1523*S,573*S),fill=white,width=4*S)
            line(960,740,"heavy",29,"WORKFLOW CONCEPT",sea,True)
        if num==5:
            for j,text in enumerate(["Shape the sea","Build the island","Rig the light"]):
                line(320+640*j,877,"heavy",31,f"AGENT  0{j+1}",sea,True)
                line(320+640*j,960,"italic",63,text,white,True)
        if num==6:
            for j,label in enumerate(["Sea","Island","Light"]):
                line(1082,402+155*j,"heavy",38,label,white)
        if num==13:
            w=890*S
            mark=wordmark.resize((w,round(w*wordmark.height/wordmark.width)),Image.Resampling.LANCZOS)
            img.alpha_composite(mark,((W*S-w)//2,501*S-mark.height//2))
            lines.insert(0,"LoricaOS")
        img=img.resize((W,H), Image.Resampling.LANCZOS)
        (BUILD/f"type{num:02}.bin").write_bytes(img.tobytes())
        copy.append({"start":steps[num],"end":steps[num+1],"copy":lines})
    Path("cuts.json").write_text(json.dumps(copy,indent=2,ensure_ascii=False)+"\n")
    return positions

def music():
    with wave.open("Leave-the-Light-On.wav") as w:
        assert (w.getnchannels(),w.getframerate(),w.getsampwidth(),w.getnframes())==(2,48000,2,3456000)
        y=np.frombuffer(w.readframes(w.getnframes()),"<i2").reshape(-1,2).mean(axis=1)
    # Three short attack measurements per video frame, then peak-hold decay.
    hop=480
    freq=np.abs(np.fft.rfft(y.reshape(-1,hop)*np.hanning(hop)))**.65
    onset=np.maximum(0,np.diff(freq,axis=0,prepend=0))
    time=np.arange(FPS*72)/FPS
    def band(s):
        a=onset[:,s].sum(axis=1)
        a=np.clip(a/np.percentile(a,99.6),0,1)
        envelope=np.interp(time,np.arange(len(a))*.01,a)
        for i,t in enumerate(time):
            j=round(t*100)
            envelope[i]=a[max(0,j-1):j+2].max()
            if i:envelope[i]=max(.79*envelope[i-1],envelope[i])
        return envelope
    return np.stack([band(slice(0,3)),band(slice(24,200))],axis=1)

def smooth(x):
    x=min(max(0,x),1)
    return x*x*(3-2*x)

def unit(v):
    return v/np.linalg.norm(v)

def hull(t,j):
    # Match the four world-space swells in light.metal. Keep the folded keel in the water.
    x=-4.6+[0,3.1,-2.35,1.02,6.42][j]+.29*sin(t*.35+j)
    z=-14.81+(min(t,63)-61.5)*.62+[0,-3.44,-5.36,-8.47,-8.92][j]
    yaw=.131*sin(.35*t+j)
    wave=np.array([[.91,.42,-1.44,.057],[-.75,1.62,-1.71,.028],[2.36,1.54,1.91,.013],[.22,4.34,-2.44,.0065]])
    theta=wave[:,:3]@np.array([x,z,t])
    y=np.sin(theta)@wave[:,3]
    dx,dz=(np.cos(theta)*wave[:,3])@wave[:,:2]
    up=unit(np.array([-dx,1.,-dz]))
    right=unit(np.cross(up,[sin(yaw),0,cos(yaw)]))
    forward=np.cross(right,up)
    return np.array([[x,y,z], right, up, forward])

def frame(t,vu,positions):
    i=np.searchsorted(steps,t,side="right")-1
    age=t-steps[i]
    p=age/(steps[i+1]-steps[i])
    a=np.zeros((32,4),dtype="<f4")
    a[0]=t,age,p,i
    a[1]=*vu,i,t/.6
    for j in range(5):a[11+4*j:15+4*j,:3]=hull(t,j)
    root=a[11,:3].copy()
    root[1]=.0
    def shot(origin,target,lens,offset=0,k=2):
        a[k]=*origin,lens
        a[k+1]=*target,offset
    roll=0
    day=.024+.075*smooth(t/36)+.76*smooth((t-38.4)/2.55)+.14*smooth((t-47)/10)
    sa=.325
    elev=.146
    if i==0:
        shot(root+[-4.61+.54*p,1.14-.39*p,-2.31+.38*p],root+[0,.44,0],.341,-.879)
        sa=1.15
        elev=.106
    elif i==1:
        shot(root+[-6.17+p,12.7-p*1.7,-5.17],root+[.56,.23,-2.14],.511,-.78)
        roll=-.24+.19*p
    elif i==2:
        shot([21-6*p,4+5*p,-38+p*5],[0,9,0],.354,-.916)
        sa=-.478
    elif i==3:
        ang=.39+p*.97
        shot([sin(ang)*8.7,17.52+p*1.67,-cos(ang)*8.7],[0,18,0],.324,-.836)
        sa=-.48
    elif i==4:
        shot(root+[0,1.43,-5.4+p*1.8],root+[0,1.73,.3],.48)
        sa=-.21
    elif i==5:
        shot([-13+7*p,8,-36],[0,8.5,0],.65)
        shot(root+[-1.05+.52*p,.52,-3.6],root+[0,.4,0],.59,0,7)
        shot([3.3+p,16.9+1.9*p,-4.6],[0,18.14,0],.53,0,9)
        sa=-.29
    elif i==6:
        shot(root+[-2.6+2*p,10.2+3*p,-3.9],root+[.94,.01,-3.88],.514,-.91)
        roll=.24-.123*p
    elif i==7:
        shot([-11.5,2.1,-79+5*p],[0,9,0],.354)
    elif i==8:
        shot([-10+18*p,4.18+p*7.52,-42+13*p],[0,10.82,0],.405)
        sa=-.249
        elev=.078
        day=.75+.25*smooth(p)
    elif i==9:
        shot(root+[-3.42+1.1*p,2.1-p*.94,-3.8],root+[.08,.68,-.65],.38,-.91)
        sa=.15
    elif i==10:
        shot([-22+8*p,19.89+3.25*p,-8-10*p],[0,11.8,0],.538,-.94)
        sa=.157
    elif i==11:
        shot([-18+10*p,2.14+2.92*p,-32+2*p],[0,9,0],.461,-.9)
        sa=.178
    elif i==12:
        shot(root+[-3.46+1.62*p,1.2-.49*p,-2.62],root+[.02,.511+.047*p,.08],.375)
        sa=.874
        elev=.166
    elif i==13:
        shot([15+3*p,12+p*3.3,-65-p*4],[0,7,0],.388)
        sa=.09
    a[4]=sin(sa)*cos(elev),sin(elev),cos(sa)*cos(elev),day
    fade=1-smooth((t-steps[i+1]+.33)/.33)
    brightness=(.5+.4*smooth((t-13)/4))*(1-smooth((t-32)/1.5)) if t<38.4 else 1.
    opacity=[.79,.78,.81,.83,.63,.97,.812,.78,0,.89,.97,.92,0,.851][i]
    cursor=positions[min(len(positions)-1,max(0,int((age-.52)*11.1)))]
    a[5]=fade,brightness,opacity,cursor
    a[6]=roll,0,i in (4,6,7,13),0
    assert np.isfinite(a).all()
    return a

if __name__=="__main__":
    BUILD.mkdir(exist_ok=True)
    positions=make_type()
    with (BUILD/"timeline.bin").open("wb") as out:
        for f,meters in enumerate(music()):out.write(frame(f/FPS,meters,positions).tobytes())
