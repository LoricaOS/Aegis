#pragma once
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
