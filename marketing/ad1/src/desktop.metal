// Perspective stage for the original Lumen captures. The camera is off-axis
// on the split compositions. Each plane has a lit bevel and its own Z distance.
struct Layer {
    float4 point;   // world center, texture array index
    float4 crop;    // QA framebuffer pixels
    float4 shape;   // local scale, corner radius, opacity, slab thickness
    float4 finish;  // luminous rim, exposure, signed caret x (+ visible), caret y
};
float roundBox(float2 p,float2 h,float r){
    float2 delta=abs(p)-h+r;
    return length(max(delta,0.f))+min(max(delta.x,delta.y),0.f)-r;
}
float cover(float d){return 1-smoothstep(-.8f,.8f,d);}
float3 stackScene(float2 pixel,float3 bg,constant Frame& u,constant Layer* layers,
                  texture2d_array<float> art){
    float4 camera=u.spare[1];
    float3 right=u.spare[2].xyz,down=u.spare[3].xyz;
    float3 normal=cross(right,down);
    float3 eye=float3(0,0,camera.z);
    float3 raydir=float3(pixel-camera.xy,-camera.z);
    float denom=dot(raydir,normal);
    float2 projected=float2(dot(raydir,right),dot(raydir,down))/denom;
    float3 color=mix(bg,float3(.017,.025,.075),u.spare[0].w);
    float3 light=float3(.46,.93,1.);
    float b=u.clock.y;
    for(int i=0;i<int(u.spare[0].x);i++){
        Layer L=layers[i];
        float t=dot(L.point.xyz-eye,normal)/denom;
        float3 hit=eye+t*raydir-L.point.xyz;
        float2 q=float2(dot(hit,right),dot(hit,down));
        float s=L.shape.x,r=L.shape.y*s;
        float2 halfSize=.5*s*L.crop.zw;
        if(any(abs(q)>halfSize+float2(136)))continue;
        float dist=roundBox(q,halfSize,r);
        float a=L.shape.z;
        // The silhouette on the receiver gets softer as its caster lifts.
        float elevation=max(0.f,dot(normal,L.point.xyz));
        float softness=13.+min(42.f,elevation*.135);
        float shade=roundBox(q-float2(-.27,.70)*softness,halfSize,r);
        color*=1.-a*.52*exp(-max(0.f,shade)/softness);
        float2 edge=projected*(L.shape.w*s);
        float base=roundBox(q-edge,halfSize,r);
        float bevel=min(min(base,dist),roundBox(q-.5*edge,halfSize,r));
        float3 rim=mix(float3(.045,.059,.154),float3(.50,.60,.83),.46+.43*cos((q.y+q.x*.34)*.008));
        color=mix(color,rim,cover(bevel)*a);
        if(L.finish.x>0){
            color+=float3(.47,1.,.91)*a*L.finish.x*exp(-abs(dist)*.066);
        }
        if(dist>1)continue;
        float2 coord=clamp(q/s+.5*L.crop.zw,float2(.5),L.crop.zw-.5)+L.crop.xy;
        float2 texel=float2(1./1280,1./800);
        float2 uv=coord*texel;
        uint slice=uint(L.point.w);
        float3 face=art.sample(smp,uv,slice).rgb;
        // A four-tap footprint prevents shimmer in the receding window titles.
        if(s<1.08f || abs(normal.x)>.35){
            float2 dx=float2(.27*max(1.f,t/s),0)*texel;
            float2 dy=float2(0,.25*max(1.f,t/s))*texel;
            face=.25*(art.sample(smp,uv+dx+dy,slice).rgb+art.sample(smp,uv+dx-dy,slice).rgb+
                      art.sample(smp,uv-dx+dy,slice).rgb+art.sample(smp,uv-dx-dy,slice).rgb);
        }
        // Blink in the window's own coordinates so the caret follows the orbit.
        if(L.finish.z!=0.f){
            float2 caret=float2(abs(L.finish.z),L.finish.w);
            float2 d=coord-caret;
            float h=caret.y==234.f?11.f:9.5f;
            bool query=caret.y==141.5f && caret.x>642;
            if(query && coord.x>caret.x-1 && coord.x<665 && abs(d.y)<11){
                // Draw only the completed prefix of the captured query.
                face=art.sample(smp,float2(668,coord.y)*texel,slice).rgb;
            }
            if(!query && abs(d.x)<2 && abs(d.y)<h+1){
                face=art.sample(smp,float2(caret.x-2.5,coord.y)*texel,slice).rgb;
            }
            float coverage=saturate(1.5-abs(d.x))*saturate(h+.5-abs(d.y));
            if(L.finish.z>0)face=mix(face,float3(.694,.698,.973),coverage);
        }
        float shine=clamp(abs(normal.x)+abs(normal.y),0.f,1.f);
        float x=(q.x+q.y*.42)/halfSize.x;
        float g=exp(-abs(x-fract(.46*u.clock.x)*4+2)*4.5);
        face=face*L.finish.y+shine*(.014+.092*g)*float3(.8,.87,1.);
        float3 edgeLight=mix(light,float3(.78,.63,1),saturate(x+.5));
        float line=smoothstep(-2.f,-.1f,dist);
        face=mix(face,edgeLight,line*(.11+.58*shine+L.finish.x));
        color=mix(color,face,a*cover(dist));
    }
    if(b>=88&&b<96)color=mix(color,float3(.018,.022,.054),.97*smoothstep(769.,938.,pixel.y));
    if(b>=104&&b<112){
        float side=b<108?1.:-1.;
        color*=1-.57*smoothstep(-90.f,125.f,side*(pixel.x-960.f))*(1-smoothstep(109.75f,110.4f,b));
    }
    if(b>=119.5&&b<128)color=mix(color,float3(1),.4*exp(-abs(b-123.f)*11));
    return mix(bg,color,u.spare[0].y);
}

float maskrow(texture2d_array<float> f,float2 pt,int row){
    if(pt.x<0||pt.x>=1280||abs(pt.y)>=47)return 0;
    return f.sample(smp,(pt+float2(0,48+row*96))/float2(1280,800),f.get_array_size()-1).a;
}
// A study for the top-of-screen assistant. First type a request, then
// illuminate the microphone for the voice follow-up. No added audio.
float3 ask(float2 px,float3 base,constant Frame& u,texture2d_array<float> art){
    float b=u.clock.y;
    bool reprise=b>=244;
    float on=reprise?smoothstep(244.12,244.61,b)*(1-smoothstep(247.52,248.,b)):
        smoothstep(174.45,175.4,b)*(1-smoothstep(189.05,190.17,b));
    if(on<.001)return base;
    float2 p=reprise?(px-float2(960,766+(1-on)*90))/1.17:px-float2(960,201-(1-on)*78);
    float3 color=base,white=float3(.987,.984,1),iris=float3(.768,.743,1.);
    float listen=smoothstep(182.84,183.25,b)*(1-smoothstep(186.72,187.46,b));
    float echo=listen*(.27+.43*u.bands.x+.50*u.bands.w);
    float w=582.f;
    float d=roundBox(p,float2(w,64),43);
    float shadow=roundBox(p-float2(0,13),float2(w,64),43);
    color*=1-.63*exp(-max(shadow,0.f)*.028);
    float3 glass=mix(float3(.119,.15,.248),float3(.033,.045,.123),saturate(p.y/145+.45));
    float3 glow=mix(iris,cool,saturate(.4+sin(.008*p.x+u.clock.x*3.4)*.45));
    color+=glow*(.20+.37*echo)*exp(-abs(d)*.039);
    color=mix(color,glow,cover(d));
    color=mix(color,glass+.049*base,cover(d+2));
    // Quiet descriptor stays separate from the requested single input control.
    if(!reprise){
        float2 label=(p+float2(0,97))/.86+float2(640,0);
        color=mix(color,float3(.017,.023,.05),maskrow(art,label-float2(0,1.8),3)*.64);
        color=mix(color,white,maskrow(art,label,3));
        color+=lyraStars((p+float2(u.tint.w>.5?132.:159.,97))/19.,u.clock.x);
    }
    float2 local=(p+float2(w-45,1))/.975;
    bool next=b>=183;
    float span=next?u.spare[3].w:u.spare[2].w;
    float opacity=next?1.:1.-smoothstep(182.55,183.,b);
    if(span<.01){
        color=mix(color,white,.67*maskrow(art,local-float2(9,0),next?4:2));
    }else{
        float text=maskrow(art,local,next?1:0)*(1-smoothstep(span-.5,span+.5,local.x));
        color=mix(color,white,text*opacity);
    }
    float cursor=cover(roundBox(local-float2(span>0?span+5:1,0),float2(1.7,25),1.5));
    color=mix(color,iris,cursor*opacity*u.spare[1].w);
    float2 v=p-float2(w-68,0);
    float r=length(v);
    float pulse=exp(-abs(r-49-echo*25)*.3)*listen;
    color+=cool*(.58*pulse+.32*echo*exp(-abs(r-50.)*.08));
    color=mix(color,mix(iris,cool,listen),cover(r-47-3*echo));
    // Capsule, U, stem and base are analytic paths at the output scale.
    float capsule=roundBox(v+float2(0,8),float2(8.8,16),8.7);
    float arc=abs(length(v-float2(0,0))-16.)-2.05;
    arc=max(arc,-v.y);
    float rails=roundBox(float2(abs(v.x)-16,v.y+3),float2(2.05,4.6),1.9);
    float stem=roundBox(v-float2(0,20),float2(2,5),2);
    float foot=roundBox(v-float2(0,24),float2(9,1.84),1.84);
    float icon=min(min(capsule,arc),min(rails,min(stem,foot)));
    color=mix(color,float3(.025,.031,.083),cover(icon));
    if(reprise)return mix(base,color,on);
    float matches=smoothstep(179.75,180.29,b)*(1-smoothstep(187.7,188.36,b));
    color=mix(color,white,matches*maskrow(art,(px-float2(887,355))/.88,5));
    float build=smoothstep(187.72,188.38,b);
    color=mix(color,white,build*maskrow(art,(px-float2(846,355))/.88,6));
    return mix(base,color,on);
}
