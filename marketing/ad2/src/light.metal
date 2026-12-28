#include <metal_stdlib>
#include <metal_raytracing>
using namespace metal;
using namespace raytracing;
typedef primitive_acceleration_structure AS;
struct Frame {
    float4 clock; // time, age, phase, plate
    float4 pulse; // low transient, top transient, section, beat
    float4 eye, aim, light; // camera and sun
    float4 edit; // fade in/out, light, scrim, cursor
    float4 ink;  // roll, screen offset, alternate stage, typography cue
    float4 side[4];
    float4 transforms[20]; // five local frames, origin and three axes
    float4 size;
};
struct Surface { float4 normal, color; };
struct Hit { float t; int id; float3 n; float3 albedo; };
constant float3 gold=float3(1,.44,.122);
constant float3 lamp=float3(0,18,0);
constant float3 north=float3(0,1,0);
float2 rot(float2 p,float t){return float2(cos(t)*p.x-sin(t)*p.y,sin(t)*p.x+cos(t)*p.y);}
float hash(float2 p){
    float3 v=fract(p.xyx*float3(.1031,.1030,.0973));
    v+=dot(v,v.yzx+33.33);
    return fract((v.x+v.y)*v.z);
}
float noise(float2 p){
    float2 k=floor(p), f=fract(p);f=f*f*(3-2*f);
    return mix(mix(hash(k),hash(k+float2(1,0)),f.x),
               mix(hash(k+float2(0,1)),hash(k+1),f.x),f.y);
}
float octave(float2 p){
    float a=.53, sum=0;
    for(int i=0;i<5;i++){sum+=a*noise(p);p=rot(p*2.08,.75)+19.7;a*=.49;}
    return sum;
}
float3 haze(float3 d,constant Frame& u) {
    float sun=pow(saturate(dot(d,u.light.xyz)),4.0f);
    return mix(float3(.072,.215,.36)+float3(.21,.164,.11)*sun,
               float3(.57,.267,.286)+float3(1,.355,.086)*.91*sun,u.light.w);
}
float3 sky(float3 d,constant Frame& u,bool detail){
    float day=u.light.w,t=u.clock.x;
    float h=max(0.f,d.y);
    float3 sun=u.light.xyz;
    float sep=length(d-sun);
    float3 color=mix(haze(d,u),mix(float3(.032,.064,.17),float3(.152,.177,.407),day),1-exp(-h*5.1f));
    float3 zenith=mix(float3(.003,.006,.038),float3(.016,.095,.226),day);
    color=mix(color,zenith,smoothstep(.08,.82,h));
    if(h>.008f){
        float2 coord=d.xz/(h+.09);
        float2 c=rot(coord,.6)*float2(.57,1.54)+float2(t*.017,1.2);
        float field=octave(c);
        float density=smoothstep(.433,.716,field)*smoothstep(.0,.18,h);
        float3 cloud=mix(float3(.077,.109,.218),float3(.067,.05,.139),field);
        cloud=mix(cloud,mix(float3(1,.57,.39),float3(.38,.246,.41),smoothstep(.47,.75,field)),day);
        cloud+=day*gold*exp(-sep*2.5f)*1.68;
        color=mix(color,cloud,density*.87);
        if(detail && day<.99){
            float2 st=d.xy/(abs(d.z)+.61)*183;
            float star=hash(floor(st)+62);
            float dist=length(fract(st)-.5);
            float sparkle=exp(-dist*14.f)*smoothstep(.902,1.,star)*smoothstep(.018,.18,h);
            color+=float3(.68,.88,1.07)*sparkle*(1.-day)*(1+.46*sin(t*1.9+750*star)+u.pulse.y);
            float polaris=octave(coord*.89+float2(t*.011,1.1));
            color+=float3(.013,.14,.149)*pow(polaris,2.2f)*(1-day)*smoothstep(0.,.46,h);
        }
    }
    float3 disk=mix(float3(.46,.93,1.55),float3(1,.55,.235),day);
    color+=disk*(exp(-sep*6.2f)*(.31+day*1.6)+exp(-sep*29.f)*(.59+day*1.9));
    color+=disk*(1.-smoothstep(.036,.0375,sep))*(2.2+day*3.5);
    if(detail && h<.174f){
        // Marine layers, from the furthest low peaks to inky crags along the coast.
        float2 path=normalize(d.xz)*5.08;
        for(int j=0;j<3;j++){
            float f=octave(path*1.73+float(j)*45.f);
            float ridge=(f-.30f-.042f*j)*(.281f-.043f*j);
            float silhouette=smoothstep(.0,.0018,ridge-h)*smoothstep(.001,.014,h);
            float3 mountains=mix(float3(.023,.038,.117),float3(.088,.145,.32),day);
            mountains=mix(mountains,haze(d,u),.34+.59*exp(-h*35.f)-.1*j);
            color=mix(color,mountains,silhouette*.88f);
        }
    }
    return color;
}
float3 swell(float2 p,float t) {
    float4 a=float4(dot(p,float2(.91,.42)),dot(p,float2(-.75,1.62)),dot(p,float2(2.36,1.54)),dot(p,float2(.22,4.34)));
    a+=t*float4(-1.44,-1.71,1.91,-2.44);
    float4 h=float4(.057,.028,.013,.0065);
    float4 v=h*cos(a);
    return float3(dot(h,sin(a)),dot(v,float4(.91,-.75,2.36,.22)),dot(v,float4(.42,1.62,1.54,4.34)));
}
float3 oceanNormal(float2 p,float t,float dist,float2 slope){
    float2 q=rot(p,.23)*float2(1.54,5.5)+float2(t*.41,-t*.77);
    float value=noise(q),x=noise(q+float2(.09,0)),y=noise(q+float2(0,.09));
    slope+=float2(x-value,y-value)*float2(.159,.37);
    float2 w=rot(p,-.4)*float2(3.9,13.8)+float2(-t*.51,-t*.96);
    float z=noise(w);
    slope+=(float2(noise(w+float2(.12,0)),noise(w+float2(0,.12)))-z)*float2(.074,.19)*exp(-dist*.042f);
    return normalize(float3(-slope.x,1,-slope.y));
}
Hit nearest(float3 ro,float3 rd,float maxdist,AS coast,device const Surface* faces,
            AS origami,device const Surface* paper,constant Frame& u) {
    intersector<triangle_data> q;q.assume_geometry_type(geometry_type::triangle);
    Hit h={maxdist,-1,float3(0),float3(0)};
    auto hit=q.intersect(ray(ro,rd,.002,maxdist),coast);
    if(hit.type!=intersection_type::none){
        Surface f=faces[hit.primitive_id]; h={hit.distance,int(f.normal.w),f.normal.xyz,f.color.xyz};
    }
    for(int i=0;i<5;i++){
        constant float4* tr=&u.transforms[i*4];
        float3 delta=ro-tr[0].xyz;
        float k=clamp(-dot(delta,rd),.0f,h.t);
        float3 closest=delta+rd*k;
        if(dot(closest,closest)>1.91f) continue;
        float3x3 mat=float3x3(tr[1].xyz,tr[2].xyz,tr[3].xyz);
        auto r=q.intersect(ray(delta*mat,rd*mat,.0003,h.t),origami);
        if(r.type!=intersection_type::none){
            Surface f=paper[r.primitive_id];h={r.distance,int(f.normal.w),mat*f.normal.xyz,f.color.xyz};
        }
    }
    if(dot(h.n,rd)>0)h.n=-h.n;
    return h;
}
float3 objectColor(float3 origin,float3 d,Hit h,float path,AS coast,constant Frame&u,bool full){
    float t=u.clock.x,day=u.light.w;
    float3 p=origin+d*h.t, n=h.n, sun=u.light.xyz, c=h.albedo;
    float side=saturate(dot(n,sun)), skylight=.54+.46*n.y;
    if(full&&side>.002&&h.id!=3){
        intersector<triangle_data> test;
        test.assume_geometry_type(geometry_type::triangle);test.accept_any_intersection(true);
        auto shadow=test.intersect(ray(p+n*.004,sun,.004f,70.f),coast);
        if(shadow.type!=intersection_type::none) side*=.045;
    }
    float3 L=mix(float3(.22,.62,1.29),float3(2.88,1.65,.76),day);
    float3 skyAmbient=mix(float3(.111,.2,.448),float3(.28,.424,.645),day)*(.26+.72*skylight);
    float3 bounce=mix(float3(.025,.106,.124),float3(.174,.062,.057),day)*(1.-skylight);
    float3 tungsten=lamp-p;
    float rim=pow(1.-saturate(dot(n,-d)),3.f);
    float3 light=skyAmbient+side*L+bounce+gold*(.18+.76*u.edit.y)*(1.5+dot(n,normalize(tungsten)))*exp(-length(tungsten)*.46f);
    float3 col=c*light+rim*(.023+.08*day)*L;
    if(h.id==1) col+=L*c*.11;
    if(h.id==4) col+=L*(.016+1.4*pow(saturate(dot(reflect(d,n),sun)),49.f));
    if(h.id==2) col+=c*(2.05-.8*day);
    if(h.id==3) {
        float bars=.83+.17*sin(52*p.y+sin(p.y*9.1)*2.);
        col=c*(2.65*bars*(.091+1.65*u.edit.y)*(1.1-abs(p.y-18.)*.55));
    }
    if(h.id>=5){
        float3 edge=mix(float3(.87,.462,.285),float3(1,.646,.281),day);
        col+=c*(.24+edge*(.42+.13*side))*(.54+.46*n.y);
        col+=c*.1*(noise((p.xy+p.zy*1.08)*491.)-.5);
        col*=.71+.29*smoothstep(-.038,.16,p.y);
    }
    return mix(col,haze(d,u),1-exp(-max(path+h.t-3.f,.0f)*(.0041f-.003*day)));
}
float3 beacon(float3 o,float3 d,float distance,constant Frame&u) {
    float t=u.clock.x;
    float3 v=lamp-o;
    float r=length(v), near=dot(v,d);
    if(near<=0.f||near>distance+1.7f) return 0;
    float3 to=v/r;
    float l=length(d-to), strength=u.edit.y;
    float phi=(t-38.4f)*.806f-.22;
    float3 axis=float3(sin(phi),-.057,-cos(phi));
    float face=dot(normalize((o-lamp).xz),normalize(axis.xz));
    float glance=pow(saturate(face),22.f);
    float rad=max(.009f,1.14f/r);
    float halo=(.27+.56*strength)*exp(-l/(rad*2.43f))+.23*exp(-l*9.f);
    float3 planeNormal=normalize(cross(axis,to));
    float widening=.01+.128*l;
    float wedge=exp(-pow(abs(dot(d,planeNormal))/widening,2.1f));
    float sweep=wedge*smoothstep(-.002,.025,dot(d-to,axis))*(1.-smoothstep(.0,.69,l));
    float flare=exp(-abs(d.y-to.y)*154.f)*exp(-l*5.f);
    return float3(1,.504,.197)*(halo+strength*(sweep*(.35+.7*glance)+glance*(1.8*flare+1.27*exp(-l*4.5f))));
}
float3 sceneColor(float3 o,float3 d,constant Frame& u,AS shore,device const Surface* faces,AS craft,device const Surface* paper){
    float t=u.clock.x,day=u.light.w;
    float sea=600;
    if(d.y<-.0009f){
        sea=-o.y/d.y;
        if(sea<110){
            // Fixed-point solve close to camera, blend toward the mean at the horizon.
            float w=smoothstep(.032,.19,-d.y);
            for(int j=0;j<3;j++) sea=(w*swell(o.xz+d.xz*sea,t).x-o.y)/d.y;
        }
    }
    Hit hit=nearest(o,d,min(sea,500.f),shore,faces,craft,paper,u);
    float3 color;
    if(hit.id!=-1){
        color=objectColor(o,d,hit,0,shore,u,true);
    } else if(sea>420){
        color=sky(d,u,true);
    } else {
        float3 p=o+d*sea;
        float3 w=swell(p.xz,t);
        float3 n=oceanNormal(p.xz,t,sea,w.yz),ref=reflect(d,n);
        ref.y=max(.009f,ref.y);
        ref=normalize(ref);
        Hit reflected=nearest(p+n*.004f,ref,170.f,shore,faces,craft,paper,u);
        float3 refl=reflected.id<0 ? sky(ref,u,false) : objectColor(p,ref,reflected,sea,shore,u,false);
        float fres=pow(1.-saturate(dot(-d,n)),3.85f);
        float3 deep=mix(float3(.002,.038,.082),float3(.013,.16,.211),day);
        float crest=saturate(.49+4.47*w.x+1.75*dot(n,u.light.xyz));
        deep+=mix(float3(.004,.049,.101),float3(.019,.158,.123),day)*crest;
        float3 to=lamp-p;
        float l=length(to);
        float goldPath=pow(saturate(dot(ref,normalize(to))),185.f);
        float foam=0,ao=0;
        for(int i=0;i<5;i++) {
            float2 rel=p.xz-u.transforms[i*4].xz;
            if(dot(rel,rel)>85.f)continue;
            float x=dot(rel,u.transforms[i*4+1].xz),z=dot(rel,u.transforms[i*4+3].xz);
            float lateral=abs(x);
            float edge=length(float2(x*3.74,z*.947));
            ao+=exp(-edge*edge*1.85f);
            float wake=abs(lateral-(.20-.239*z));
            foam+=exp(-abs(edge-.9f)*13.f)+exp(-wake*10.f)*(1.-smoothstep(-.62,.56,z))*exp(.353f*z);
        }
        float coast=length(p.xz);
        foam+=exp(-abs(coast-10.2)*.81f)*(.3+.31*sin(coast*4.1-t*1.8));
        float fleck=noise(p.xz*float2(10,21)+t*.7);
        color=mix(deep,refl,.145+.765*fres);
        color*=1.-.66*saturate(ao);
        color+=float3(.22,.88,1.23)*foam*(.056+.76*smoothstep(.42,.91,fleck))*(.94+.33*u.pulse.y);
        color+=gold*(goldPath+.45*pow(saturate(dot(ref,normalize(to))),34.f))*u.edit.y*exp(-l*.032f);
        color+=float3(1,.656,.31)*day*pow(saturate(dot(ref,u.light.xyz)),493.f)*3.56;
        color=mix(color,haze(d,u),1-exp(-sea*(.0035+.001*day)));
    }
    return color+beacon(o,d,hit.t,u);
}
kernel void traceScene(constant Frame& u [[buffer(0)]],primitive_acceleration_structure coast [[buffer(1)]],
                       device const Surface* faces [[buffer(2)]],AS craft [[buffer(3)]],device const Surface* paper [[buffer(4)]],
                       texture2d<half,access::write> tex [[texture(0)]],uint2 gid [[thread_position_in_grid]]){
    float2 uv=(float2(gid)+.5)/u.size.zw;
    float4 eye=u.eye, aim=u.aim;
    float2 coord=(uv-.5)*float2(3.5555556,-2);
    if(u.clock.w==5.){
        int lane=min(int(uv.x*3),2);coord.x=(fract(uv.x*3)-.5)*1.185185;
        if(lane!=1){eye=u.side[lane];aim=u.side[lane+1];}
    }
    coord.x+=aim.w;
    float3 forward=normalize(aim.xyz-eye.xyz);
    float3 right=normalize(cross(north,forward)), up=cross(forward,right);
    coord=rot(coord,u.ink.x);
    float3 d=normalize(forward+eye.w*(right*coord.x+up*coord.y));
    float3 rgb=sceneColor(eye.xyz,d,u,coast,faces,craft,paper);
    tex.write(half4(half3(max(rgb,float3(0))),1),gid);
}
// The tool traces collapse into three retained results, then arrive at Lyra.
float star(float2 p,float r){
    float2 k=sqrt(abs(p/r));
    return 1-smoothstep(.945f,1.045f,k.x+k.y);
}
float gap(float2 p,float2 a,float2 b){
    float2 ab=b-a;
    return length(p-a-ab*saturate(dot(p-a,ab)/dot(ab,ab)));
}
float3 history(float2 px,float age,float beat){
    float3 c=0;
    float2 target=float2(1720,545);
    float gain=0;
    for(int k=0;k<3;k++){
        float v=age-k*.72;
        float2 centre=float2(1275,387+155*k);
        float2 a=px-centre;
        float3 tint=k==0?float3(.29,.81,.89):k==1?float3(.9,.68,.98):float3(1.,.64,.25);
        float done=smoothstep(1.11,1.87,v);
        float2 endpoint=centre+float2(228,0);
        float d=gap(px,endpoint,target);
        c+=tint*(1.-smoothstep(.45,1.9,d))*(.18+.29*done);
        if(abs(a.y)<52 && a.x>0&&a.x<221){
            float idx=floor(a.x/6.2);
            float h=(.13+.84*hash(float2(idx,k+5)))*(.73+.27*sin(idx+age*11))*(27.+beat*12.);
            float active=smoothstep(-.67,0.,v-idx*.029);
            float erase=smoothstep(1.13,1.33,v-idx*.012);
            float bar=(1.-smoothstep(h-2,h,abs(a.y)))*(1.-smoothstep(.9,2.4,abs(fmod(a.x,6.2)-3.1)));
            c+=tint*bar*(.27+.72*active)*(1-erase);
        }
        float2 P=mix(endpoint,target,done);
        float r=length(px-P);
        float alpha=smoothstep(.62,.985,v);
        c+=tint*(star(px-P,17.f)+.42*exp(-r*.064f))*alpha*(1.-done);
        float2 here=a-float2(10,0);
        float check=min(gap(here,float2(-10,0),float2(-3,8)),gap(here,float2(-3,8),float2(14,-11)));
        c+=tint*(1-smoothstep(1.1,2.7,check))*done;
        gain+=exp(-abs(v-1.87)*4.5);
    }
    float2 q=px-target;
    c+=float3(1,.81,.58)*(star(q,36+gain*19)+star(q-float2(30,-24),13)+star(q+float2(29,-20),9)+(.34+gain*.64)*exp(-length(q)/38.f));
    return c;
}
// Tiny reflected points lend the earlier bells and final answer the same visual accent.
float3 stars(float2 uv,float seconds,float strike,float energy) {
    float spark=0;
    for(int i=0;i<3;i++) {
        float z=float(i);
        float2 cell=uv*float2(23.,13.)+float2(z*1.43,-z*1.23)+float2(-seconds*.033,seconds*.10)*(1.+z*.27);
        float2 seed=floor(cell);
        float v=hash(seed*3.76+z*3.62);
        float2 point=.2+.6*float2(hash(seed+.03+z),hash(seed+39.72+z));
        float2 delta=(fract(cell)-point)*83.;
        float blink=pow(.5+.5*sin(v*321.+seconds*(1.42+z*.56)),5.f);
        float intensity=blink*smoothstep(.93,.996,v)*(.48+.28*strike+.58*energy);
        spark+=intensity*(star(delta,3.+4.*energy)+.42*exp(-.32*length(delta)));
    }
    return float3(.64,.93,1.)*spark;
}
float3 answer(float2 uv,float age) {
    float2 p=uv*float2(1920.,1080.);
    float3 c=0;
    for(int i=0;i<6;i++){
        float k=float(i);
        float x=678.+k*114.;
        float y=292.-74.*sin(k*3.14159/5.);
        float t=age-(i==5?4.50f:2.40+.36*k);
        float2 q=p-float2(x,y);
        float a=smoothstep(-.04,.13,t)*(1.-smoothstep(.9,3.22,t));
        float e=exp(-abs(t-.1)*2.9);
        float starSize=6.+e*21.;
        float f=star(q,starSize)+.32*exp(-length(q)*.062)*(.33+e);
        if(i>0) {
            float2 prev=float2(x-114,292.-74.*sin((k-1.)*3.14159/5.));
            float pen=smoothstep(-.23,.0,t);
            float d=gap(p,prev,mix(prev,float2(x,y),.002+.998*pen));
            c+=float3(.93,.53,.31)*.46*(1.-smoothstep(.25,1.85,d))*pen*(1-smoothstep(1.,2.73,t));
        }
        c+=float3(1,.648,.304)*a*f;
    }
    return c;
}
float3 aces(float3 x) {return saturate((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14));}
constexpr sampler ss(coord::normalized,address::clamp_to_edge,filter::linear);
kernel void develop(constant Frame& u [[buffer(0)]],device uchar4* out [[buffer(1)]],
    texture2d<half,access::sample> tex [[texture(0)]],texture2d<float,access::sample> letters [[texture(1)]],
    uint2 id [[thread_position_in_grid]]){
    float2 uv=(float2(id)+.5)/u.size.xy;
    float2 cen=(uv-.5)*float2(1.77778,1);
    float t=u.clock.x, age=u.clock.y;
    int seq=int(u.clock.w);
    float2 sub=(u.size.z>u.size.x?.5f:0.f)/u.size.zw;
    float3 c=float3(tex.sample(ss,uv-sub).rgb+tex.sample(ss,uv+sub).rgb+
                    tex.sample(ss,uv-sub*float2(-1,1)).rgb+tex.sample(ss,uv+sub*float2(-1,1)).rgb)*.25f;
    float3 glow=0;
    for(int i=0;i<16;i++){
        float a=float(i)*2.4;
        float2 p=uv+float2(.5625*cos(a),sin(a))*(.0017+.033*pow(float(i)/15.f,1.66f));
        float3 col=float3(tex.sample(ss,p).rgb);
        glow+=max(col-.89f,0.f);
    }
    c+=glow*.011;
    c*=1.-.41*saturate(dot(cen,cen));
    c*=mix(.742,.84,u.light.w);
    c=pow(aces(c),float3(.455));
    float3 dark=float3(.006,.017,.052);
    float scrim=(1-smoothstep(.26,.72,uv.x))*.9+.044;
    if(u.ink.y>0.)scrim=(1-smoothstep(.18,.82,1.-uv.x))*.84+.13;
    if(seq==5){
        scrim=.15+.79*smoothstep(.40,.90,uv.y)+.65*(1-smoothstep(.1,.36,uv.y));
        if(abs(abs(uv.x-.5)-.1666667)<.0017)c=dark;
    } else if(u.ink.z>0.)scrim=1.;
    float grey=dot(c,float3(.299,.587,.114));
    c=mix(float3(grey),c,1.18);
    c=max(float3(.0),1.081*c-.046);
    c=mix(c,dark,saturate(scrim*u.edit.z));
    if(seq==6)c+=history(uv*float2(1920,1080),age,u.pulse.y)*smoothstep(.025,.44,age)*u.edit.x;
    if(seq==0||seq==2||seq==3||seq==7||seq==8||seq==13) {
        c+=stars(uv,t,u.pulse.x,u.pulse.y)*(.65+.35*smoothstep(.32,.74,uv.x));
    }
    if(seq==8) c+=float3(.97,.78,.59)*exp(-age*6.5f)*.385;
    if(seq==13)c+=answer(uv,age);
    // Optical diffusion and very fine, temporally varying print grain.
    float a=saturate(age/.55);float rise=(1-a)*(1-a)*(1-a);
    float2 st=uv-float2(0,rise*.018);
    float4 type=letters.sample(ss,st);
    float visibility=smoothstep(.0,.35,age)*u.edit.x;
    if(seq==0&&uv.y>.534)visibility*=smoothstep(1.04,1.53,age);
    if(seq==3&&uv.y>.60)visibility*=smoothstep(1.19,1.71,age);
    if(seq==6&&uv.x<.52&&uv.y>.54)visibility*=smoothstep(1.24,1.61,age);
    if(seq==7&&uv.y>.478)visibility*=smoothstep(.87,1.27,age);
    if(seq==13&&uv.y>.607)visibility*=smoothstep(2.35,3.22,age);
    if(seq==1&&uv.y>.52)visibility*=smoothstep(1.93,2.32,age);
    if(seq==4&&st.y>.445&&st.y<.558&&st.x>.248&&st.x<.756){
        if(abs(uv.x-u.edit.w)<.001 && abs(uv.y-.5)<.039 && (age<3.25||fract(age*1.25)<.53)){
            type=float4(1,.60,.31,1);
        }else if(uv.x>u.edit.w)type=float4(.043,.086,.169,.91);
    }
    if(seq==5&&uv.y>.65)visibility*=smoothstep(.1,.53,age-.3*floor(uv.x*3));
    if(seq==5&&uv.y>.737&&uv.y<.752){
        // Each pane records work independently, then forwards one result.
        float j=floor(uv.x*3), x=fract(uv.x*3.);
        float done=saturate((age-.25*j-.35)/(3.14-.14*j));
        float scale=1-smoothstep(1.,2.3,abs(uv.y-.744)*1080.);
        float y=abs(uv.y-.744)*1080.;
        float head=.23+.54*done;
        float3 hue=j<1?float3(.26,.86,.96):j<2?float3(.87,.63,.95):float3(1.,.621,.191);
        if(x>.23 && x<.77)c+=hue*scale*visibility*(x<head?.7:.17);
        c+=hue*visibility*exp(-length(float2((x-head)*640.,y))*.27);
    }
    c=mix(c,type.rgb,type.a*visibility);
    c+=.019*(hash(float2(id)+floor(t*30)*.196)-.5);
    c*=smoothstep(0.,.42,t)*(1-smoothstep(68.3,71.34,t));
    out[id.y*uint(u.size.x)+id.x]=uchar4(uchar3(saturate(c.bgr)*255+.5),255);
}
