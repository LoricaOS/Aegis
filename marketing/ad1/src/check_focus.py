"""Check the existing frame and layer buffers without rebuilding or rendering."""
import json
import numpy as np
from layers import BUILD, ROOT, PROMPTS, TX

timing=json.loads((ROOT/'timing.json').read_text())
n=timing['frames']
score=np.fromfile(BUILD/'timeline.bin','<f4').reshape(n,16,4)
layers=np.fromfile(BUILD/'ui.bin','<f4').reshape(n,16,4,4)
beat=score[:,0,1].astype(float)
active=np.arange(16)<score[:,11,0,None]
texture=layers[:,:,0,3]
left,top,w,h=np.moveaxis(layers[:,:,1],-1,0)
x,y=np.moveaxis(layers[:,:,3,2:],-1,0)

def check(ok,label):
    bad=np.flatnonzero(~np.asarray(ok))
    if bad.size:raise ValueError(f'{label} at frame {bad[0]}')

def phase(start):
    elapsed=np.maximum(0,beat-start)*60/timing['bpm']
    return np.rint(elapsed*30)%30<15

check(score[:,0,0]==(np.arange(n)/30).astype('f4'),'Frame clock')
check(score[:,11,0]==active.sum(1),'Layer count')
check((~active | (layers[:,:,2,2]>0)).all(1),'Transparent layer')
clock=np.arange(n)/30+.5/30
beats=np.maximum(0,(clock-timing['beats'][1])*timing['bpm']/60+1)
check(np.isclose(beat,beats,rtol=0,atol=.00002),'Beat clock')
# Only the right-hand editor tile contains the caret. Its dock and menu use
# the same texture but their cropped rectangles exclude the insertion point.
query=np.select([beat<92.32,beat<92.58],[650,658],663)
focused=np.zeros_like(active)
for name,start,end,reset,cx,cy in [
        ('installed-greeter',41,48,41,182,367.5),
        ('applications',88,92.1,88,642,141.5),
        ('filtered',92.1,96,92.58,query,141.5),
        ('workspace',108,112,108,703,234)]:
    source=active & (texture==TX[name])
    focused|=source
    px=np.asarray(cx).reshape(-1,1)
    visible=source & (left<=px-1) & (px+1<=left+w) & (top<cy) & (cy<top+h)
    expected=(beat>start)&(beat<end)
    check(visible.sum(1)==expected,name+' crop')
    signed=np.where(phase(reset),cx,-cx)
    check((~visible | ((x==signed[:,None]) & (y==cy))).all(1),name+' caret')
    if set(signed[expected]>0)!={False,True}:raise ValueError(name+' never blinked')
check((~active | focused | ((x==0)&(y==0))).all(1),'Unexpected caret')

cursor=score[:,12,3]
for row,start,onset,done,end,count in [
        (13,174.73,176,179.22,183,len(PROMPTS[0])),
        (14,183,184,187.06,192,len(PROMPTS[1].split()))]:
    span=score[:,row,3]
    shown=(beat>=start)&(beat<end)
    typing=(beat>=onset)&(beat<done)
    steps=np.diff(span,prepend=0)
    check(~shown | ((span>=0)&(span<970)&(steps>=0)),'Assistant text width')
    check(~shown | (cursor==np.where(typing,True,phase(np.where(beat<onset,start,done)))),
          'Assistant blink or input')
    changes=np.flatnonzero(shown & (steps>0))
    if len(changes)!=count or changes[0]!=beat.searchsorted(onset) or changes[-1]!=beat.searchsorted(done):
        raise ValueError(f'Expected {count} input steps starting at beat {onset}')
reprise=(beat>=244)&(beat<248)
voice=score[:,14,3]
check(~reprise | ((cursor==phase(244.42))&(voice==voice[beat.searchsorted(188)])),'Assistant reprise')

states=[TX[f'tunes-{sec}'] for sec in range(69,75)]
player=active & np.isin(texture,states)
live=player & (left==323)
still=player & (left==998)
check(live.sum(1)==((beat>=119.5)&(beat<128)),'Tunes window')
check(still.sum(1)==((beat>122.9)&(beat<128)),'Screenshot inset')
frame,slot=np.where(live)
if not np.array_equal(texture[frame,slot],np.take(states,frame//30-69)):
    raise ValueError('Tunes clock drifted')
check((~still | (texture==TX['tunes-71'])).all(1),'Screenshot changed')
print(f'Checked {n} frames, four desktop carets, assistant typing, voice, reprise and Tunes playback.')

def check_encoded(movie):
    """Project the caret centers into the export and compare on/off luma."""
    import subprocess
    samples={}
    for lo,hi in [(42.85,46.5),(89.5,91.96),(92.72,95.34),(109.79,111.4),
                  (180.01,182.53),(187.13,188.95),(244.67,247.39)]:
        for on in [True,False]:
            candidates=[]
            for f in np.flatnonzero((beat>lo)&(beat<hi)):
                u=score[f]
                if lo<160:
                    for point,rect,shape,finish in layers[f]:
                        px,py=abs(finish[2:])
                        if not (px and rect[0]<px<rect[0]+rect[2] and rect[1]<py<rect[1]+rect[3]):continue
                        if (finish[2]>0)!=on:continue
                        du,dv=(np.array([px,py])-rect[:2]-.5*rect[2:])*shape[0]
                        pos=point[:3]+du*u[13,:3]+dv*u[14,:3]
                        screen=pos[:2]*u[12,2]/(u[12,2]-pos[2])+u[12,:2]
                        candidates.append((f,*screen))
                elif bool(cursor[f])==on:
                    width=u[13 if lo<183 else 14,3]
                    px=960+(-537+.975*(width+5))*(1.17 if lo>240 else 1)
                    candidates.append((f,px,766 if lo>240 else 200))
            f,px,py=candidates[len(candidates)//2]
            samples[f]=(lo,on,int(px),int(py))
    select='+'.join(f'eq(n\\,{f})' for f in sorted(samples))
    raw=subprocess.check_output(['ffmpeg','-v','error','-i',movie,'-an','-vf','select='+select,
        '-fps_mode','passthrough','-f','rawvideo','-pix_fmt','gray','-'])
    levels={}
    for image,f in zip(np.frombuffer(raw,'u1').reshape(len(samples),1080,1920),sorted(samples)):
        lo,on,px,py=samples[f]
        levels[lo,on]=image[py-6:py+6,px-1:px+2].mean(axis=0).max()
    for lo,on in levels:
        if on and levels[lo,True]<levels[lo,False]+60:
            raise ValueError(f'No visible blink near beat {lo}')
    print(f'Checked {len(samples)//2} cursor pairs in {movie}')

if __name__=='__main__':
    import sys
    for movie in sys.argv[1:]:check_encoded(movie)
