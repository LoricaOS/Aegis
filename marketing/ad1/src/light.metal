#include <metal_stdlib>
#include <metal_raytracing>
using namespace metal;
using namespace raytracing;
struct Frame {
    float4 clock;     // seconds, beat, relative section progress, plate number
    float4 bands;     // drums, mids, air, attack
    float4 position;  // camera, half height at z=1
    float4 look;      // target, roll
    float4 light;     // horizontal sun angle, elevation, night, warmth
    float4 edit;      // impact, streak, flash, fade to black
    float4 caption;   // age, remaining, typography treatment, opacity
    float4 extras;    // scrim, entrance, accent, text scale
    float4 timings;   // reveal times
    float4 composition; // text origin x,y / time since hit / section
    float4 tint;
    float4 spare[4];
    float4 size;
};
struct Surface { float4 normal;float4 color; };
constant float3 haze=float3(.60,.68,.95);
constant float3 amber=float3(1,.344,.13);
constant float3 cool=float3(.057,.986,.91);
float hash21(float2 p){
    float3 q=fract(p.xyx*float3(.1031,.1030,.0973));
    q+=dot(q,q.yzx+33.33);
    return fract((q.x+q.y)*q.z);
}
float noise2(float2 p){
    float2 i=floor(p),f=fract(p); f=f*f*(3-2*f);
    return mix(mix(hash21(i),hash21(i+float2(1,0)),f.x),mix(hash21(i+float2(0,1)),hash21(i+1),f.x),f.y);
}
float2 spin(float2 v,float a){return float2(cos(a)*v.x-sin(a)*v.y,sin(a)*v.x+cos(a)*v.y);}
float3 atmosphere(float3 rd,float3 sun,constant Frame& u){
    float t=u.clock.x,night=u.light.z,warm=u.light.w;
    float mu=max(0.f,dot(rd,sun)),dh=max(.0f,rd.y);
    float3 day=mix(float3(1.25,.577,.242),float3(.015,.115,.48),1-exp(-dh*4.2));
    day=mix(day,mix(float3(1,.245,.18),float3(.123,.064,.42),1-exp(-dh*3.5)),warm*.81);
    float3 blue=mix(float3(.203,.127,.434),float3(.003,.009,.075),1-exp(-dh*6));
    float3 sky=mix(day,blue,night);
    float3 sunlight=mix(float3(1,.56,.21),float3(.277,.73,1.),night);
    sky+=sunlight*(.36*pow(mu,5.f)+.49*pow(mu,42.f)+.45*pow(mu,173.f));
    if(rd.y>.008){
        float2 xy=rd.xz/(rd.y+.058);
        float2 cl=xy*float2(.68,1.42)+float2(t*.031,0);
        float base=.54*noise2(cl)+.265*noise2(cl*2.61+5)+.13*noise2(cl*5.5)+.065*noise2(cl*14);
        float clouds=smoothstep(.525,.665,base)*smoothstep(.016,.11,dh);
        float3 cloud=mix(float3(.72,.65,.86)+float3(1,.56,.29)*pow(mu,6.f),float3(.099,.094,.30),night);
        sky=mix(sky,cloud,.365*clouds);
        // Magnetic curtains shaped by the high band.
        float2 uv=rd.xy/(abs(rd.z)+.37);
        float x=uv.x;
        float wav=.18+.11*sin(x*5+t*.35)+.037*sin(x*13-t*.4)+.092*noise2(float2(x*4,t*.28));
        float v=uv.y-wav;
        float curtain=exp(-abs(v)*8)*smoothstep(-.095,.0,v)*(.56+.44*noise2(float2(x*170-t*1.7,t*.8)));
        sky+=mix(float3(.22,.21,1.1),float3(.038,1.,.796),.5+.5*sin(7*x+t*.6))*night*curtain*(.7+u.bands.y);
        float2 s=uv*360;
        float star=hash21(floor(s)),rr=length(fract(s)-.5);
        sky+=night*(star>.987f?1:0)*exp(-rr*11)*(.65+.35*sin(star*31240+t*3))*5.f;
    }
    float angular=length(rd-sun);
    float disc=.091+.052*night+.002*u.bands.x;
    float ring=exp(-abs(angular-disc*1.18f)*890.f);
    sky+=sunlight*ring*.46;
    sky=mix(sky,mix(float3(3.9,2.6,1.24),float3(.95,1.7,2.22),night)*(1.2+.18*rd.y),
        1-smoothstep(disc-.0012,disc+.0012,angular));
    return sky;
}
float3 surfaceLight(float3 p,float3 rd,Surface m,float dist, float3 sun,constant Frame&u,primitive_acceleration_structure scene,bool full){
    float3 n=m.normal.xyz;
    if(dot(n,rd)>0)n=-n;
    float t=u.clock.x,night=u.light.z,warm=u.light.w;
    float3 c=m.color.rgb;
    float ll=max(0.f,dot(n,sun));
    float shadow=1;
    if(full&&ll>.004f&&m.normal.w!=3&&dist<145){
        intersector<triangle_data> test;
        test.assume_geometry_type(geometry_type::triangle);test.accept_any_intersection(true);
        auto s=test.intersect(ray(p+n*.014,sun,.013f,205.f),scene);
        if(s.type!=intersection_type::none)shadow=.045;
    }
    float3 light=mix(float3(1.8,1.325,.80),float3(1.97,.84,.346),warm);
    light=mix(light,float3(.178,.376,.74),night);
    float3 skyBounce=mix(float3(.237,.427,.713),float3(.09,.13,.41),night);
    float3 edge=mix(float3(1.,.48,.12),float3(.05,.92,1),night);
    float3 rgb=c*(ll*light*shadow+skyBounce*(.41+.59*n.y)+float3(.068,.032,.088)*(1-.48*n.y));
    if(m.normal.w==1)rgb+=c*(.32*max(0.f,dot(-n,sun))+.048)*shadow;
    if(m.normal.w==2)rgb+=c*(.29+night);
    float fres=pow(saturate(1+dot(rd,n)),3.f);
    rgb+=edge*.21*fres*max(0.f,dot(rd,sun))*shadow;
    float sweep=cos(p.z*.44f-t*4.8f);
    if(m.normal.w==3)rgb=(mix(c,cool,night*.53f)*(.85+2.6*pow(max(0.f,sweep),7.f)))*(2.2+u.bands.x*3.3);
    if(night>.01){
        float h=sin(p.y*.45+p.z*.13+t*.48);
        rgb+=night*float3(.18,.022,.36)*(.5+.5*h)*(.5+.5*n.y);
        if(m.normal.w==1)rgb+=night*c*float3(.1,.27,.6f)*max(0.f,h);
    }
    // Layered aerial perspective and warm forward scattering.
    float3 fog=mix(mix(float3(.169,.31,.722),float3(.704,.22,.28),warm),float3(.063,.068,.27),night);
    fog+=edge*pow(max(0.f,dot(sun,rd)),8.f)*.32;
    float strength=.0065f+.004f*exp(-max(p.y,0.f)*.195f);
    float f=1-exp(-strength*max(dist-4,0.f)*.66f);
    return mix(rgb,fog,min(.93f,f));
}
// Draw the real triangle intersections before exposing their materials.
// The sun in Ridge is the origin of a wave that travels across the valley.
float3 developMesh(float3 lit,float3 rd,float3 sun,float2 bary,float dist,constant Frame& u){
    float phase=u.clock.y-192.f;
    float radius=length(rd-sun);
    float front=.076+.175*phase+.037*sin(phase*1.5708);
    float d=radius-front;
    float3 edge=float3(bary,1-bary.x-bary.y);
    float nearest=min(min(edge.x,edge.y),edge.z);
    float line=1-smoothstep(.01,.046,nearest);
    float node=1-smoothstep(.008,.057,1-max(max(edge.x,edge.y),edge.z));
    float3 ink=mix(float3(.016,.017,.105),float3(.112,.062,.33),saturate(rd.y+.24));
    float3 filament=mix(float3(.06,1.12,1.42),float3(.92,.34,1.33),saturate(rd.x+.34));
    float3 mesh=ink+filament*(line*.71+node*.88)*exp(-dist*.016)+lit*.098;
    float3 result=mix(lit,mesh,smoothstep(-.066,.078,d));
    float flare=exp(-abs(d)*98)+.19*exp(-abs(d)*18);
    return result+float3(.75,.96,1.32)*flare*(1.1+u.bands.x);
}
float3 sampleWorld(float3 ro,float3 rd,float3 sun,constant Frame&u,primitive_acceleration_structure scene,device const Surface *faces){
    intersector<triangle_data> query;
    query.assume_geometry_type(geometry_type::triangle);
    float sea=(rd.y<-.0001)?-ro.y/rd.y:10000.f;
    auto hit=query.intersect(ray(ro,rd,.07f,min(sea,900.f)),scene);
    bool building=u.clock.y>=192.f && u.clock.y<198.f;
    if(hit.type!=intersection_type::none){
        float3 lit=surfaceLight(ro+rd*hit.distance,rd,faces[hit.primitive_id],hit.distance,sun,u,scene,true);
        return building ? developMesh(lit,rd,sun,hit.triangle_barycentric_coord,hit.distance,u) : lit;
    }
    if(sea>400){
        float3 sky=atmosphere(rd,sun,u);
        if(building){
            float phase=u.clock.y-192.f;
            float d=length(rd-sun)-(.076+.175*phase+.037*sin(phase*1.5708));
            sky=mix(sky,sky*float3(.42,.49,1.4),.78*smoothstep(-.06,.07,d));
            sky+=float3(.29,.6,1.24)*exp(-abs(d)*156.f);
        }
        return sky;
    }
    float3 p=ro+rd*sea;
    float t=u.clock.x,night=u.light.z;
    float2 cell=p.xz*float2(1.29,3.55);
    float2 k=floor(cell);
    if(fract(cell.x)+fract(cell.y)>1.)k+=.53;
    float2 perturb=float2(hash21(k),hash21(k-34.1))-.5;
    perturb=perturb*(.029+.012*sin(k.x*2+.9*t+hash21(k)*6));
    perturb+=float2(.008*sin(p.z*2.3-p.x+.86*t),.016*cos(p.z*2.1+p.x*.68-t*1.74));
    float3 n=normalize(float3(perturb.x,1,perturb.y));
    float3 refl=reflect(rd,n);
    auto r=query.intersect(ray(p+float3(0,.013,0),refl,.02f,540.f),scene);
    float3 reflection=r.type==intersection_type::none?atmosphere(refl,sun,u):
        surfaceLight(p+refl*r.distance,refl,faces[r.primitive_id],sea+r.distance,sun,u,scene,false);
    float3 lake=mix(float3(.004,.265,.304),float3(.008,.038,.15),night)*(.7+hash21(k)*.24);
    float fr=.21+.78*pow(saturate(1-dot(n,-rd)),2.6f);
    float glint=pow(saturate(dot(sun,refl)),340.f);
    float3 water=mix(lake,reflection,fr)+glint*mix(float3(.89,.51,.17),float3(.15,.56,1.),night);
    if(building){
        float2 cellUV=fract(p.xz*.59);
        if(cellUV.x+cellUV.y>1)cellUV=1-cellUV;
        return developMesh(water,rd,sun,cellUV,sea,u);
    }
    return water;
}
kernel void traceScene(uint2 id [[thread_position_in_grid]],constant Frame& u [[buffer(0)]],
    primitive_acceleration_structure scene [[buffer(1)]],device const Surface *faces [[buffer(2)]],
    texture2d<half,access::write> frame [[texture(0)]]){
    float2 uv=(float2(id)+.5f)/u.size.zw;
    float2 q=(uv-.5)*float2(3.55555556,-2);
    q=spin(q,u.look.w);
    float3 ro=u.position.xyz,fwd=normalize(u.look.xyz-ro),right=normalize(cross(float3(0,1,0),fwd)),up=cross(fwd,right);
    float3 rd=normalize(fwd+u.position.w*(q.x*right+q.y*up));
    float3 sun=normalize(float3(sin(u.light.x),u.light.y,cos(u.light.x)));
    float3 c=sampleWorld(ro,rd,sun,u,scene,faces);
    float s=dot(rd,sun);
    c+=pow(saturate(s),48.f)*mix(float3(.10,.044,.011),float3(.015,.035,.13),u.light.z);
    frame.write(half4(half3(c),1),id);
}
constant sampler smp(coord::normalized,address::clamp_to_edge,filter::linear);
constant sampler clearSampler(coord::normalized,address::clamp_to_zero,filter::linear);
float3 aces(float3 x){return saturate((x*(2.51*x+.03))/(x*(2.43*x+.59)+.14));}
// Motion design is evaluated in screen space after the rays. Four masks
// let the copy move with independent timetables and remain at print resolution.
float3 palette(int n){
    if(n==1)return float3(.32,1.,.933);
    if(n==2)return float3(1,.556,.356);
    if(n==3)return float3(1,.801,.583);
    return float3(.862,1,.22);
}
float mote(float2 uv,float t,float count,float seed){
    float2 g=uv*float2(1.778,1)*count;
    g+=float2(sin(t*.3+seed)*.4,t*.2);
    float2 h=floor(g);
    float k=hash21(h+seed);
    float2 local=fract(g)-.5-.32*float2(sin(23*k+t*.37),cos(154*k+t*.58));
    return smoothstep(.82,1.,k)*exp(-length(local)*42)*(.47+.45*sin(t*1.5+k*142));
}
float3 plateRGB(texture2d<half> p,float2 uv){return float3(p.sample(smp,uv).rgb);}
float glyph(texture2d<float> f,float2 uv,int n){return f.sample(clearSampler,uv)[n];}
float3 grade(float3 c){
    c=pow(aces(c*.75),float3(.52));
    return saturate(mix(float3(dot(c,float3(.26,.62,.12))),c,1.32));
}
// A little asymmetric constellation. Repeat it in the Lumen prompt header.
float star4(float2 uv){
    float2 p=sqrt(abs(uv));
    return 1-smoothstep(.90,1.05,p.x+p.y);
}
float3 lyraStars(float2 p,float t){
    float key=.96+.13*sin(t*3.8);
    float flash=star4(p/(float2(.68,1)*key));
    flash+=star4((p-float2(-.8,.10))/.36);
    flash+=star4((p-float2(.54,-.63))/.25);
    return flash*float3(.98,.98,1)+float3(.27,.17,.72)*exp(-2.5*length(p));
}
float3 lyraOrbit(float2 p,float age,constant Frame& u){
    float energy=u.bands.x;
    float3 color=0;
    for(int n=0;n<3;n++){
        float phi=float(n)*2.0944;
        float angle=.217+.078*sin(.81*age+phi);
        float2 axis=float2(.666+.021*cos(age+phi),.19+.03*sin(.78*age+phi)+.023*energy);
        float2 local=spin(p,angle)/axis;
        float radius=length(local);
        float phase=atan2(local.y,local.x)*.159155;
        float time=age*(.32-.035*n)+n*.3333;
        float ahead=fract(time-phase);
        float d=abs(radius-1)*length(axis*normalize(local.yx+1e-6));
        float3 hue=mix(float3(.69,.43,1),float3(.156,.98,1),.5+.5*cos(phi+phase*6.283+age));
        float fade=mix(.12,.95,pow(1-ahead,3.f));
        float wire=.78*exp(-d*635.)+.21*exp(-d*91.);
        float2 toHead=(local-float2(cos(time*6.283),sin(time*6.283)))*axis;
        float comet=exp(-length(toHead)*198.)*2+.4*exp(-length(toHead)*48.);
        color+=hue*(wire*fade+comet);
    }
    return color+lyraStars((p-float2(.365,-.198))/.059,age);
}
// LUMEN_COMPOSITOR
kernel void develop(uint2 id [[thread_position_in_grid]],constant Frame& u [[buffer(0)]],
    device uchar4 *out [[buffer(1)]],constant Layer *layers [[buffer(2)]],
    texture2d_array<float> art [[texture(2)]],texture2d<half> plate [[texture(0)]],texture2d<float> type [[texture(1)]]){
    float2 uv=(float2(id)+.5f)/u.size.xy, q=uv-.5;
    float t=u.clock.x,beat=u.clock.y,bass=u.bands.x,impact=u.edit.x,streak=u.edit.y;
    int style=int(u.caption.z),entry=int(u.extras.y),seq=int(u.composition.w);
    float age=u.caption.x,tail=u.caption.y;
    float2 aspect=float2(1.77777778,1);
    float3 accent=palette(int(u.extras.z)),paper=float3(1,.991,.953),ink=float3(.014,.024,.055);
    float heavy=u.tint.x;
    float warp=streak*.89+impact*.13+u.edit.z*.24;
    float glitch=(style==3?.66:.16)*streak+heavy*u.bands.w*.016;
    float g=hash21(float2(floor(t*30),floor(uv.y*53)))-.5;
    float2 p=uv+q*dot(q,q)*warp*.39+float2(g*glitch,0);
    float aberration=.00095+.027*warp;
    // Prism tunnels collapse on drum impacts.
    if(heavy>.5&&streak>.008){
        float2 x=q*aspect;
        float a=atan2(x.y,x.x);
        float folded=abs(fract((a+.17*t)/1.0471976+.5)-.5)*1.0471976;
        float2 glass=length(x)*float2(cos(folded),sin(folded))/aspect;
        p=mix(p,.50+spin(glass,1.73*t),saturate(streak*1.34));
    }
    if(seq==6&&style==5) {
        float k=smoothstep(.0,.4,age);
        p.x=mix(p.x,abs(2*p.x-1),k*.84);
    }
    if(style==7&&age<.29) {
        float coarse=exp2(floor(6.+age*21.));
        p=floor(p*coarse)/coarse;
    }
    float3 c=plateRGB(plate,p);
    float3 bloom=float3(0);
    float3 blur=0;
    for(int j=0;j<12;j++){
        float th=2.39996f*j;
        float2 off=float2(cos(th),sin(th))/aspect*(.001+.0024*j);
        float3 sampleColor=plateRGB(plate,p+off-q*(warp*.032*j));
        bloom+=max(sampleColor-.68f,0.f)*min(.24f,.50f/(float(j)+1));
        blur+=sampleColor;
    }
    c=mix(c,blur/12.,saturate(warp*.87f));
    c.r=mix(c.r,plateRGB(plate,p+q*aberration).r,.58);
    c.b=mix(c.b,plateRGB(plate,p-q*aberration).b,.58);
    c+=bloom*(.41+.21*bass+.14*impact);
    c*=1+u.edit.z+impact*.18;
    c=grade(c);
    // Narrow lens streaks and fireflies, above the water.
    float3 sparkle=mix(float3(1,.65,.19),float3(.12,1,.87),u.light.z);
    float dots=mote(uv,t,9,54)+mote(uv,t*1.87,22,335);
    c+=sparkle*(1+u.bands.z)*dots*1.4;
    c*=1-.87*dot(q,q);
    float3 original=c;
    float dim=u.extras.x;
    float middle=1-smoothstep(.16,.80,length(q*float2(.97,1.42)));
    float fog=dim*middle;
    if(style==4){
        fog=dim*max(.09f,(1-smoothstep(.42,1.1,uv.x))*(.92-.49*abs(q.y)));
    }else if(style==3){
        fog=.986;
    }else if(style==2){
        fog+=dim*.12;
    }else if(style==5){
        fog=max(.32f,.87*dim);
    }else if(style==6){
        fog=dim*(.34+1.3*middle);
    }
    float shown=smoothstep(.0,.18,age)*(1-smoothstep(-.21f,0.f,-tail));
    if(style!=3)fog*=.28+.72*shown;
    c=mix(c,ink,saturate(fog));
    // Vertical scan of the new frame as a cut hits, matched to the downbeat.
    if(heavy>.5&&age<.36){
        float scan=saturate(.019-abs(uv.y-age*3.33))*27;
        c+=scan*palette(1)*.34;
    }
    if(style==5 && seq==6){
        bool left=beat<108;
        float split=.5+(left?1:-1)*.33*exp(-age*11);
        if((uv.x<split)!=left)c=mix(original,ink,.06);
        if(abs(uv.x-split)<.0017)c=accent;
    }
    if(seq==2&&style==2){
        // A clock hand sweeps exactly once in the measured boot time.
        float2 v=q*aspect;
        float pct=saturate(age/2.19);
        float theta=fract(.5+atan2(v.x,v.y)*.159154943);
        float r=length(v);
        float band=smoothstep(.385,.398,r)*(1-smoothstep(.416,.422,r));
        float line=1-smoothstep(.0005,.0018,abs(r-.433));
        float tick=band*step(.72,fract(theta*120));
        c+=accent*(.24*tick+line*.43)*(.32+.68*step(theta,pct));
        float2 sweep=float2(sin(6.2831853*pct),-cos(6.2831853*pct));
        c+=accent*exp(-110*length(v-sweep*.433))*2.75;
        c+=accent*(line*.3+band*.18)*exp(-abs(age-2.19)*9);
    }
    if(seq==7&&style==4){
        float stamp=beat-115;
        float2 edge=abs(q)-float2(.454,.391);
        float corners=min(abs(edge.x),abs(edge.y));
        float top=max(edge.x,edge.y);
        float marks=(1-smoothstep(.0008,.002,corners))*step(top,.001)*step(-.03,min(edge.x,edge.y));
        c+=paper*marks*(.35+.22*impact)*smoothstep(-.7,.0,stamp);
        c=mix(c,paper,.39*exp(-abs(stamp)*14));
    }
    if(style==8) {
        float2 local=uv;
        local.x=fract(uv.x-.23*t);
        local.y=fract(uv.y+.28);
        c+=accent*glyph(type,local,0)*.088;
        c+=paper*glyph(type,1-local,0)*.045;
    }
    if(style==2&&seq==14){
        float2 x=q*aspect;
        float angle=atan2(x.y,x.x);
        float radius=length(x);
        float h=hash21(float2(floor(angle*116),52.));
        float l=abs(fract(2.45*radius+h*4-t*1.5)-.5);
        c+=accent*.75*smoothstep(.41,.83,radius)*smoothstep(.76,.97,h)*(1-smoothstep(.032,.3,l))*(.33+impact+.44*bass);
    }
    if(style==2 && age>1){
        float gx=fract(uv.x*40),gy=fract(uv.y*22.5);
        c+=smoothstep(.973,1.,gx)*smoothstep(.95,1.,gy)*.32*accent;
    }
    if(style==3){
        float2 z=uv;
        z.y=fract(uv.y*3.0-.15*t);
        float wire=glyph(type,z,0);
        float inset=glyph(type,z+float2(.0014,0),0);
        c+=accent*.31*abs(wire-inset);
        c+=accent*.065*(1-smoothstep(.001,.003,abs(fract(uv.y*8+t*.62)-.5)));
    }
    if(style==12){
        float fade=smoothstep(.22,1.27,age)*(1.-smoothstep(4.33,5.08,age));
        float2 field=q*aspect;
        c=mix(c,float3(.036,.036,.112),.44*fade*exp(-2.*length(field)));
        c+=lyraOrbit(field,age,u)*fade;
    }
    if(style==10||style==11){
        float x=abs(q.x);
        float stripe=1.-smoothstep(.0007,.002,abs(uv.y-(style==11?.465:.324)));
        float grow=smoothstep(.03,.54,age);
        c+=stripe*accent*smoothstep(.0,.06,.374*grow-x)*(.36+.38*impact);
        float head=abs(x-.374*grow);
        c+=accent*.51*exp(-146.f*head-171.f*abs(uv.y-(style==11?.465:.324)));
    }
    if(u.spare[0].x>0){
        float2 pixel=uv*float2(1920,1080);
        c=stackScene(pixel,c,u,layers,art);
        if(beat>=173.5&&beat<192)c=ask(pixel,c,u,art);
    }
    if(beat>=244 && beat<248)c=ask(uv*float2(1920,1080),c,u,art);
    if(beat>=191.35 && beat<193.2){
        float2 delta=(uv-float2(.698,.425))*aspect;
        float hit=exp(-4.7f*abs(beat-192.06));
        c+=float3(1,.795,.553)*hit*(2.5*exp(-length(delta)*5.)+.64*exp(-abs(delta.y)*144.-abs(delta.x)*2.4));
    }
    for(int i=0;i<4;i++){
        if(style==0||u.spare[0].z<.001)break;
        float elapsed=age-u.timings[i];
        if(elapsed<0)continue;
        float delay=(entry==0||entry==5?.105:.039)*((entry==4?1-uv.x:uv.x));
        float progress=saturate((elapsed-delay)/(i==3?.19:entry==5?.58:.31));
        float miss=pow(1-progress,3.f);
        float exit=pow(1-saturate(tail/(entry==5?.45f:.21f)),2.f);
        if(i==3){miss=1-smoothstep(0,.29,elapsed);exit=saturate(1-tail/.21);}
        if(progress<=0)continue;
        float dir=i==1?-1:1;
        float2 a=float2(style==4?.07f:.5f,.5f);
        float2 st=uv;
        float scale=1.f;
        if(i!=3){
            scale+=.0065*sin(.93*age+i*.2)+.013*impact+.012*u.bands.x;
            if(style==3)scale+=.053*age;
            if(style==7)scale=1;
            if(entry==5){scale+=.17*miss+.041*exit;st.y+=.096*miss-.043*exit;}
            if(entry==0){st.y-=miss*.145;st.x+=.033*dir*miss;}
            if(entry==1||entry==4){
                st.x+=(entry==1?1:-1)*(.64*miss-.17*exit);st.y-=.033*miss;
                st.x+=q.y*.33*miss;
            }
            if(entry==2){scale+=1.4*miss+.13*exit;}
            if(entry==3){scale-=.64*miss;scale+=.26*exit;}
            if(style==4)st.y+=.009*cos(age*.84);
            if(style==6&&i==0)scale+=.009*age;
            st=a+(st-a)/scale;
            st.x+=g*glitch*(.4f+miss)*.58;
        }
        float alpha=(1-miss)*(1-exit)*u.spare[0].z;
        float3 col=(i==1)?accent:paper;
        if((style==2||style==7)&&i==0)col=accent;
        if(style==2&&i==1)col=paper;
        if(style==6&&i==1)col=accent;
        if(style==12 && i==1){
            float2 p=st-.5;
            float angle=p.x+.36*p.y;
            float3 frost=mix(float3(.53,.966,1.),float3(.86,.704,1.),smoothstep(-.18,.15,angle));
            float flare=exp(-31*abs(angle-fract(.351*elapsed)*1.17+.535));
            col=mix(frost,paper,1-smoothstep(-.142,.142,p.y+.056*sin(angle*14.+t)));
            col+=float3(.68,.87,1.)*flare;
        }
        if(style==11&&i<2)col=(st.y<(i==0?.26:.57))?accent:paper;
        if(style==10&&i==0)col=accent;
        if(style==10&&i>0&&i<3){
            float mark=1.-smoothstep(.03,.20,abs(st.x-.5*(beat-146.-2*(i-1))));
            col=mix(paper,accent,mark);
        }
        float mask=glyph(type,st,i);
        if(i==3){
            if(u.timings.w>0.001){
                float shade=smoothstep(.70,.888,uv.y);
                c=mix(c,ink,shade*.77*alpha);
            }
            c=mix(c,paper,mask*alpha);
            continue;
        }
        if(style==8){col=i==1?accent:paper;}
        float sh=glyph(type,st-float2(.0012,.0045),i);
        c=mix(c,ink,.54*sh*alpha);
        if(style==3||style==5||entry==3){
            float off=.016*miss+.004*impact+.009*exit;
            float2 h=float2(.00075+off,0);
            float2 v=h.yx*1.78;
            float edge=max(max(glyph(type,st+h,i),glyph(type,st-h,i)),max(glyph(type,st+v,i),glyph(type,st-v,i)));
            c=mix(c,style==3?paper:accent,saturate(edge-mask)*alpha*(style==3?.96:.5));
            float yshift=.048+.04*(1-progress)+.005*impact;
            float ghost=glyph(type,st+float2(0,yshift*dir),i);
            c=mix(c,accent,ghost*(1-mask)*(.25*miss+.33*impact+.12*exit)*u.spare[0].z);
        }
        if(style==3&&i==0)col=saturate(original*1.35+accent*.15);
        if(seq==2&&i==0){
            float burn=1-smoothstep(.0,.049,abs(uv.x-age/2.19));
            col=mix(paper,accent,smoothstep(-.05,.05,age/2.19-uv.x));
            col+=burn*.73;
        }
        if(style==1 && i==1 && seq!=10){
            float brush=1-smoothstep(.004,.032,abs(q.x+q.y*.61-fract(.35*elapsed)*1.97+.86));
            col=mix(col,paper,.67*brush);
        }
        if(style==7&&i>0){
            float caret=saturate((elapsed+.12)*.51);
            alpha*=1-smoothstep(caret,caret+.001,uv.x);
            if(caret<.89&&abs(uv.x-caret)<.0017&&mask+glyph(type,st+float2(.003,0),i)>.01)c=accent;
        }
        if(style==5&&seq==6&&i==1){
            float2 extra=st;
            extra.y+=.26;
            c+=accent*glyph(type,extra,i)*alpha*.108;
            extra.y-=.52;
            c+=paper*glyph(type,extra,i)*alpha*.108;
        }
        // Split RGB only on an impact. Text sits still between phrases.
        float2 delta=float2((.010*miss+.012*exit+.003*impact+glitch*.24)*dir,0);
        if(abs(delta.x)>.0003){
            c=mix(c,float3(.94,.084,.25),alpha*saturate(glyph(type,st+delta,i)-mask)*.93);
            c=mix(c,cool,alpha*saturate(glyph(type,st-delta,i)-mask)*.87);
        }
        c=mix(c,col,saturate(mask*alpha));
    }
    c+=.015*(hash21(float2(id)+floor(t*30.f)*.184)-.5);
    if(seq==16){float end=smoothstep(145.f,149.6f,t);c=mix(c,ink,end*.41);}
    c*=1-u.edit.w*u.edit.w*(3-2*u.edit.w);
    out[id.y*uint(u.size.x)+id.x]=uchar4(uchar3(saturate(c.bgr)*255+.5),255);
}
