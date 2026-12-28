#pragma once
#include "mesh.h"

// A boat folded from a sheet of ruled exercise paper. Y=0 is its waterline.
namespace paper {
constexpr P cream{.98f,.916f,.795f}, rule{.245f,.51f,.67f}, margin{.85f,.20f,.15f};
constexpr P pen{.89f,.038f,.021f};

static float dotp(P a,P b) { return a.x*b.x+a.y*b.y+a.z*b.z; }

// Split the actual paper at each printed line to keep the ink flush even
// when viewed edge-on. Use the same rule axis on either side of a crease.
static void ruled(P a,P b,P c,P color,P axis,float phase,P across={},float red=-1) {
    float lo=std::min({dotp(axis,a),dotp(axis,b),dotp(axis,c)});
    float hi=std::max({dotp(axis,a),dotp(axis,b),dotp(axis,c)});
    constexpr float step=.092f,weight=.0042f;
    auto clip=[](const P *p,int count,P *q,P direction,float level) {
        int n=0;
        for(int i=0;i<count;++i) {
            P x=p[i], y=p[(i+1)%count];
            float dx=dotp(x,direction)-level, dy=dotp(y,direction)-level;
            if(dx>=0)q[n++]=x;
            if((dx<0&&dy>0)||(dx>0&&dy<0))q[n++]=mixv(x,y,dx/(dx-dy));
        }
        return n;
    };
    auto fill=[](P *p,int n,P col,int mat) {
        for(int i=2;i<n;++i)tri(p[0],p[i-1],p[i],col,mat);
    };
    P source[]={a,b,c};
    auto strip=[&](float low,float high,P ink,int mat) {
        P tmp[8],p[8],q[8];
        int n=clip(source,3,tmp,axis,low);
        n=clip(tmp,n,p,axis*(-1),-high);
        if(red<0){fill(p,n,ink,mat);return;}
        fill(q,clip(p,n,q,across*(-1),-red),ink,mat);
        fill(q,clip(p,n,q,across,red+.0065f),ink,mat);
        n=clip(p,n,tmp,across,red);
        fill(q,clip(tmp,n,q,across*(-1),-red-.0065f),margin,6);
    };
    for(float line=phase+step*floorf((lo-phase)/step);line<=hi;line+=step) {
        strip(line,line+weight,rule,6);
        strip(line+weight,line+step,color,5);
    }
}

// An uneven felt-tip outline and little crayon strokes. Map every point
// to the plane of the fold, just above its surface, including the tips.
static void heart(P tip,P low,P end,float side) {
    P n=norm(crossv(low-tip,end-tip));
    auto page=[&](P h) {
        float y=.523f+h.y*.098f,z=-.16f+side*h.x*.098f;
        return P{tip.x+(n.y*(tip.y-y)+n.z*(tip.z-z))/n.x+side*.0006f,y,z};
    };
    auto stroke=[&](P a,P b,float ra,float rb) {
        P t=norm({a.y-b.y,b.x-a.x,0});
        quad(page(a+t*ra),page(a-t*ra),page(b-t*rb),page(b+t*rb),pen,6);
    };
    auto curve=[&](P a,P b,P c,P d,float w) {
        P old=a;
        for(int i=1;i<=10;++i) {
            float t=i*.1f, u=1.f-t;
            P p=a*(u*u*u)+b*(3*u*u*t)+c*(3*u*t*t)+d*(t*t*t);
            stroke(mixv(old,p,-.22f),mixv(old,p,1.24f),w,w*(.95f+.14f*sinf(i)));
            old=p;
        }
    };
    P dip{-.04f,.32f,0},point{.16f,-.78f,0};
    curve(dip,{-.48f,1.18f,0},{-1.36f,.43f,0},{-.48f,-.27f,0},.083f);
    curve({-.48f,-.27f,0},{-.22f,-.51f,0},{.04f,-.60f,0},point,.078f);
    curve({.12f,-.87f,0},{.29f,-.44f,0},{1.16f,.22f,0},{.57f,.69f,0},.092f);
    curve({.57f,.69f,0},{.30f,.93f,0},{.08f,.65f,0},{-.063f,.235f,0},.079f);
    const float h[][4]={
        {-.65f,.16f,-.38f,.56f},{-.54f,.019f,-.23f,.45f},{-.42f,-.10f,-.14f,.37f},
        {-.33f,-.25f,.00f,.27f},{-.22f,-.33f,.41f,.66f},{-.10f,-.44f,.57f,.57f},
        {.015f,-.49f,.62f,.39f},{.134f,-.57f,.59f,.14f}
    };
    for(auto &l:h)stroke({l[0],l[1],0},{l[2],l[3],0},.070f,.055f);
}
} // namespace paper

static void boat() {
    using namespace paper;
    P tip{0,.90f,0};
    for(float s:{-1.f,1.f}) for(float f:{-1.f,1.f}) {
        P a{0,.467f,f*1.20f}, b{0,-.076f,f*.562f};
        P c{s*.356f,.272f,0}, d{s*.191f,-.076f,0};
        P ai{0,.458f,f*1.175f}, bi{0,-.063f,f*.556f};
        P ci{s*.343f,.275f,0}, di{s*.182f,-.063f,0};
        P tangent=norm(a-c), axis=norm(crossv(tangent,crossv(b-c,tangent)));
        float origin=dotp(axis,c)+.059f;
        float line=f<0?dotp(tangent,c)+.873f:-1;
        ruled(c,a,b,cream,axis,origin,tangent,line);
        ruled(c,b,d,cream*.87f,axis,origin);
        tri(d,b,{0,d.y,0},cream*.67f,5);
        tri(ci,bi,ai,cream*.79f,5);
        tri(ci,di,bi,cream*.71f,5);
        tri(di,{0,di.y,0},bi,cream*.56f,5);

        // Return fold at the gunwale, split at the exposed page edge.
        P lip=mixv(a,ai,.42f)+P{0,.003f,0}, mid=mixv(c,ci,.42f)+P{0,.002f,0};
        quad(a,c,mid,lip,cream*1.08f,5);
        quad(lip,mid,ci,ai,cream*.68f,5);
        P inner=mixv(ci,ai,.08f)+P{-s*.022f,-.012f,0};
        P bend=mixv(ci,bi,.82f)+P{-s*.018f,.015f,0};
        P corner=mixv(ai,bi,.14f)+P{0,.016f,-f*.007f};
        ruled(inner,bend,corner,cream*.88f,norm({s*.36f,-1,f*.21f}),.042f);
        quad(inner,corner,ai,mixv(ci,ai,.08f),cream*.74f,5);

        // The diamond from the hat fold opens into a shallow central peak.
        P foot{s*.152f,-.046f,0}, end{0,.181f,f*.817f};
        P slope=norm({0,-1,f*.25f});
        ruled(tip,foot,end,cream*(f<0?1.f:.93f),slope,.012f);
        P edge=mixv(foot,end,.956f)+P{.002f*s,.001f,0};
        tri(tip,end,edge,cream*.70f,5);
        tri(foot-P{.042f*s,0,0},edge,tip,cream*.84f,5);
        if(f<0)heart(tip,foot,end,s);
    }
}
