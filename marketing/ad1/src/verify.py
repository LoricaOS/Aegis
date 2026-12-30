"""Validate decoded timing, picture transitions and stereo track alignment."""
import json, sys, subprocess
from pathlib import Path
import numpy as np

video, song = sys.argv[1:]
t=json.loads((Path(__file__).resolve().parents[1]/'timing.json').read_text())
def check(ok,msg):
    if not ok: raise ValueError(msg)
def get(*args):
    return subprocess.check_output(args)
info=json.loads(get('ffprobe','-v','error','-show_streams','-of','json',video))['streams']
v,a=info
check((v['width'],v['height'],v['pix_fmt'],v['avg_frame_rate'])==(1920,1080,'yuv420p','30/1'), 'Wrong master format')
check(int(v['nb_frames'])==t['frames'],'Missing video frames')
check(a['channels']==2 and int(a['sample_rate'])==44100,'Stereo format')
check(abs(float(a['duration'])-t['duration'])<.032,'Missing music')
check(abs(float(v['duration'])-t['duration'])<.03334,'Wrong video length')
check(abs(float(v['start_time'])-float(a['start_time']))<.001,'Offset')
def audio(file):
    raw=get('ffmpeg','-loglevel','error','-i',file,'-vn','-ac','1','-ar','11025','-f','f32le','-')
    return np.frombuffer(raw,dtype='<f4')
source,mix=map(audio,[song,video])
for start in [0,5.9,48,91,123,145]:
    i=round(start*11025)
    x,y=(p[i:i+44100] for p in (source,mix))
    corr=np.corrcoef(x,y)[0,1]
    check(corr>.97,f'Music misaligned at {start:.2f}s, correlation {corr:.4f}')
    print(f'Audio alignment at {start:5.1f}s   {corr:.5f}')
raw=get('ffmpeg','-v','error','-xerror','-i',video,'-an','-vf','scale=96:54:flags=area,format=gray','-f','rawvideo','-')
f=np.frombuffer(raw,'u1').reshape(-1,54,96)
check(len(f)==t['frames'],'Decode did not finish')
l=f.mean(axis=(1,2))
drop=round(t['drop']*t['fps'])
check(l[180:drop].max()<12 and l[180:drop].std()>.04,'Loader check')
check(l[drop]>22,'World missed its cue')
check(l[drop:-55].min()>1,'Unexpected black frame')
check(l[-1]<.8,'Final fade')
print(f'Validated {len(f)} frames. First world at {drop}. Video {v["duration"]} s, audio {a["duration"]} s.')
