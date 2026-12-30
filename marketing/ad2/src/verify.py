"""Check stream, sync, picture changes and the workflow in the encoded short."""
import json
import subprocess
import sys
from pathlib import Path
import numpy as np

def check(test,msg):
    if not test:
        raise ValueError(msg)

def run(*args):
    return subprocess.check_output(args)

movie,sound=sys.argv[1:]
v,a=json.loads(run("ffprobe","-v","error","-show_streams","-of","json",movie))["streams"]
check((v["width"],v["height"],v["avg_frame_rate"],v["pix_fmt"],v["color_space"])==
      (1920,1080,"30/1","yuv420p","bt709"),"Unexpected master format")
check(int(v["nb_frames"])==2160 and a["channels"]==2 and a["sample_rate"]=="48000","Track format")
for stream in (v,a):
    check(abs(float(stream["start_time"]))<.001 and abs(float(stream["duration"])-72)<.001,"Track offset or length")

def audio(path):
    raw=run("ffmpeg","-v","error","-xerror","-i",path,"-vn","-ac","1","-ar","24000","-f","f32le","-")
    return np.frombuffer(raw,"<f4")

source,mix=map(audio,(sound,movie))
for i in range(0,68,4):
    x,y=(p[24000*i:24000*(i+4)] for p in (source,mix))
    corr=np.corrcoef(x,y)[0,1]
    check(corr>.975,f"Audio drift at {i} s, correlation {corr:.4f}")
print("Aligned stereo score in 17 windows through the last chime")
raw=run("ffmpeg","-v","error","-xerror","-i",movie,"-an","-vf",
        "scale=192:108:flags=area,format=gray","-f","rawvideo","-")
f=np.frombuffer(raw,"u1").reshape(-1,108,192).astype(float)
check(len(f)==2160,"Decode failure")
l=f.mean(axis=(1,2))
check(l[15:2070].min()>3 and l[-1]<1 and l[0]<1,"Blank picture or missing fades")
check(l[1152]-l[1151]>55,"Dawn missed the downbeat")
cuts=json.loads(Path("cuts.json").read_text())
for c in cuts:
    i=round(30*c["start"])
    if i:
        change=np.mean(abs(f[i]-f[i-1]))
        check(change>3,f"Missing cut at frame {i}")
    check(np.mean(abs(f[i+30]-f[i+111]))>1.,f"Frozen plate at frame {i}")
# The text grows across the middle, leaving the microphone in place.
def count(t,x,y,w,h):
    return (f[round(t*30),y:y+h,x:x+w]>91).sum()
typed=[count(t,48,49,95,10) for t in (19.8,21,22.8)]
check(typed[0]<typed[1]<typed[2],"Missing prompt")
check(min(count(t,147,49,8,10) for t in (19.8,21,22.8))>=3,"Missing microphone")
check(count(67,50,35,92,26)>260,"Missing wordmark")
print(f"Passed {len(f)} frames, {len(cuts)} shots, typed request, microphone and end title.")
