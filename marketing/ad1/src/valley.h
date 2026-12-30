// World units are metres. Build one deterministic triangle soup, including the foliage.
#include <algorithm>
#include <cmath>
#include <vector>
#include <cstdint>
using std::vector;
struct P{float x,y,z;
 P operator+(P b)const{return{x+b.x,y+b.y,z+b.z};}
 P operator-(P b)const{return{x-b.x,y-b.y,z-b.z};}
 P operator*(float k)const{return{x*k,y*k,z*k};}
};
static inline P norm(P p){return p*(1/std::sqrt(p.x*p.x+p.y*p.y+p.z*p.z+1.e-15f));}
static inline P crossv(P a,P b){return{a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};}
static inline P mixv(P a,P b,float k){return a+(b-a)*k;}
struct Face {float x,y,z,m,r,g,b,v;};
static vector<P> pts;
static vector<Face> faces;
static unsigned seed=328719;
static float randu(){seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;return(seed%16777216)*(1.f/16777216);}
static float rn(){return randu()*2-1;}
static void tri(P a,P b,P c,P col,int m=0,float val=0){
    P n=norm(crossv(b-a,c-a));
    pts.push_back(a);pts.push_back(b);pts.push_back(c);
    faces.push_back({n.x,n.y,n.z,float(m),col.x,col.y,col.z,val});
}
static void quad(P a,P b,P c,P d,P col,int m=0){tri(a,b,c,col,m);tri(a,c,d,col,m);}
static P circle(float r,float y,float t){return{r*cosf(t),y,r*sinf(t)};}
static constexpr float pi2=6.2831853f;
static void frustum(P pos,float r0,float r1,float h,int sides,float phase,P color,int mat=0,float irregular=0){
    P base[20],top[20];
    for(int i=0;i<sides;i++){
        float theta=phase+pi2*i/sides;
        base[i]=pos+circle(r0*(1+rn()*irregular),rn()*irregular*h*.23f,theta);
        top[i]=pos+circle(r1*(1+rn()*irregular),h+rn()*r1*irregular,theta+.18f);
    }
    for(int i=0;i<sides;i++){
        int j=(i+1)%sides;
        tri(base[i],top[i],base[j],color*(.89f+.18f*randu()),mat);
        if(r1>.001f){tri(base[j],top[i],top[j],color,mat);tri(top[i],pos+P{0,h+r1*.26f,0},top[j],color*1.13f,mat);}
        tri(base[i],base[j],pos,color*.61f,mat);
    }
}
static float river(float z){return 5*sinf(z*.048f)+6*sinf(z*.019f-1.3f);}
static float widthAt(float z){return 14.f+5.3f*cosf(.055f*z)+3*sinf(.1f*z)+9*expf(-.00056f*(z-151)*(z-151));}
static float hgt(float x,float z){
    float d=std::abs(x-river(z))-widthAt(z);
    float n=.6f*sinf(z*.089f+x*.172f)+.45f*cosf(z*.19f-x*.099f)+.24f*sinf(z*.44f+x*.18f);
    float rock=.55f+.44f*cosf(.06f*x+.04f*z)+.16f*cosf(.137f*x-.08f*z);
    return std::max(-5.f,.175f*d+n*std::min(3.f,1.f+fabsf(d)*.07f)+std::max(d-12.f,0.f)*rock*.57f);
}
static void fir(P p,float h,float season){
    float ph=randu()*pi2;
    frustum(p-P{0,h*.09f,0},h*.026f,h*.012f,h*.72f,4,ph,{.22,.10,.08});
    P c=mixv({.012f,.091f,.110f},{.025f,.35f,.231f},randu());
    if(season>.74f)c=mixv({.38f,.060f,.075f},{1.f,.46f,.07f},randu());
    for(int t=0;t<3;t++){
        frustum(p+P{0,h*(.15f+.215f*t),0},h*(.188f-.034f*t),0,h*(.455f-.016f*t),6,ph+.43f*t,c*(.65f+.32f*t),1,.23f);
    }
}
static void flower(P p,float h){
    P d{rn()*.07f,h,0},b{.035f,0,.018f}; P t=p+d;
    tri(p-b*.5f,p+b*.5f,t,{.28,.60,.115},1);
    P col=randu()<.46?P{1,.18,.32}:P{1,.70,.099};
    frustum(t,h*.095f,h*.155f,h*.24f,4,0,col,2,.4f);
}
static void arch(P p,float r,float thick,float tilt,int sides,P color,int mat){
    auto corner=[&](int i,int j){ float t=pi2*i/sides+tilt,a=pi2*j/6;
        float d=r+thick*cosf(a);return p+P{d*cosf(t),d*sinf(t),thick*sinf(a)};};
    for(int i=0;i<sides;++i)for(int j=0;j<6;j++)
        quad(corner(i,j),corner(i+1,j),corner(i+1,j+1),corner(i,j+1),color,mat);
}
static void landscape(){
    seed=689145;pts.reserve(3400000);faces.reserve(1100000);
    // Deliberately non-uniform ridges, with a lower pass for the rising sun.
    for(int layer=0;layer<5;++layer){
        float rr=175+82*layer;
        const int N=248,M=16;
        P a[N][M+1];
        for(int i=0;i<N;++i){
            float t=pi2*i/N;
            float ridge=rr*(.25f+.185f*sinf(8*t+layer*12)+.13f*sinf(19*t-5*layer)+.055f*rn()+.076f*cosf(36*t));
            ridge=std::max(12.f,ridge+layer*17);
            for(int j=0;j<=M;j++){
                float y=float(j)/M;
                float d=rr-(1-y)*(.50f*rr)+rn()*.032f*rr;
                float xx=sinf(t+rn()*.011f)*d;
                float z=68.f+cosf(t+rn()*.011f)*d;
                float pass=std::min(1.f,.20f+2.4f*fabsf(sinf(t-.11f*layer)));
                float height=-13.f+ridge*y*pass+rn()*6*y;
                if(z>0)height=height*std::clamp(std::max((fabsf(xx)-40.f)/52.f,(z-196.f)/93.f),0.f,1.f)-std::max(0.f,1.f-std::max((fabsf(xx)-40.f)/52.f,(z-196.f)/93.f))*12.f;
                a[i][j]={xx,height,z};
            }
        }
        auto peak=[&](P p,P q,P r){
            float snow=std::clamp(((p.y+q.y+r.y)/3.f-39.f-16.f*layer+rn()*8.f)*.18f,0.f,1.f);
            P c=mixv({.125,.173,.256},{.94,.98,1},snow);
            tri(p,q,r,c*(.74f+randu()*.4f),0);
        };
        for(int i=0;i<N;i++) for(int j=0;j<M;j++){int k=(i+1)%N;
            peak(a[i][j],a[k][j],a[k][j+1]);peak(a[i][j],a[k][j+1],a[i][j+1]);
        }
    }
    // Banks with a narrow gold shoreline, meadows and rock outcrops.
    const int nx=204,nz=336;
    vector<P> grid(nx*nz);
    for(int i=0;i<nx;i++)for(int j=0;j<nz;j++){
        float x=(i-nx/2+rn()*.41f)*1.05f,z=(j+rn()*.39f)*1.12f-86;
        grid[i*nz+j]=P{x,hgt(x,z)+rn()*.125f,z};
    }
    auto land=[](P a,P b,P c){
        P p=(a+b+c)*(1.f/3);
        float slope=fabsf(norm(crossv(a-b,a-c)).y);
        P col=mixv({.033,.245,.163},{.455,.695,.133},.45f+.22f*sinf(.13f*p.z-.21f*p.x)+.22f*randu());
        if(p.y<.36f)col={.78f,.52f,.266f};
        if(slope<.71f || p.y>13+5*rn())col={.185f,.207f,.29f};
        tri(a,b,c,col*(.78f+.38f*randu()),0);
    };
    for(int i=0;i<nx-1;i++)for(int j=0;j<nz-1;j++){
        int k=i*nz+j;land(grid[k],grid[k+1],grid[k+nz]);land(grid[k+nz],grid[k+1],grid[k+nz+1]);
    }
    for(int i=0;i<13200;i++){
        float z=randu()*298-58,x=river(z)+(rn()<0?-1:1)*(widthAt(z)+randu()*65-6);
        float y=hgt(x,z),field=.44f+.26f*sinf(x*.19f+z*.11f)+.25f*cosf(z*.26f);
        float factor=randu();
        if(y<-.95)continue;
        if(randu()<.26f||y<.29f){
            float s=.18f+powf(factor,4)*2.4f;
            frustum({x,y-s*.58f,z},s,s*.59f,s*(.73f+randu()*.49f),5,randu()*2,{.23f,.281f,.333f},0,.45f);
        }else if(y>.32f&&randu()<field){
            float h=1.6f+factor*factor*7.3f;
            fir({x,y-.42f,z},h,.39f*rn()+field*.55f+.21f*sinf(.045f*z));
        }
    }
    for(int i=0;i<12000;i++){
        float z=randu()*186-32,x=river(z)+(rn()<0?-1:1)*(widthAt(z)+randu()*11-2);
        float y=hgt(x,z);
        if(y>.4f&&y<4.5f && sinf(.45f*z+.25f*x)>-.13) flower({x,y-.19f,z},.23f+randu()*.44f);
    }
    // Floating basalt gardens above the lake, with luminous seams.
    for(int i=0;i<76;i++){
        float z=randu()*205+16,x=(rn()<0?-1:1)*(15+randu()*70),y=16+randu()*51;
        if(hgt(x,z)+15>y)continue;
        float s=.8f+powf(randu(),2.5f)*6;
        if(fabsf(x)<26 && s>3)continue;
        frustum({x,y-s*1.75f,z},.03f,s,1.75f*s,7,rn(),{.097,.117,.246},0,.33f);
        frustum({x,y,z},s,s*.89f,.31f*s,7,rn(),{.095,.52,.24},1,.16f);
        for(int t=0;t<4;t++)fir({x+rn()*s*.52f,y+.27f*s,z+rn()*s*.49f},s*(.65f+randu()*.77f),.8f);
    }
    for(int i=0;i<4;i++){
        float z=93+i*12.f,r=10.8f-i*1.35f;
        P p{river(z),r*.68f,z};
        arch(p,r,.37f,.15f*i,24,{.048,.071,.123},0);
        arch(p-P{0,0,.31f},r-.11f,.086f,.15f*i,24,{1,.84,.35},3);
    }
    for(int i=0;i<52;i++){
        float z=71+i*1.58f;
        for(float side:{-1.f,1.f}){
            float x=river(z)+(7.f+randu()*3.8f)*side,h=.8f+powf(randu(),2.f)*7.f;
            frustum({x,-.8f,z},.44f,.36f,h+.8f,6,0,{.041,.079,.18},0);
            frustum({x,h,z},.37f,.37f,.16f,6,0,{.1,1,.78},3);
        }
    }
}
