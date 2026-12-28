#pragma once
#include "mesh.h"

// Beacon Island. The mean waterline is zero and the light sits at y=18.
// Material IDs match the film's Metal shader.
namespace coast {
constexpr P up{0,1,0}, ivory{.94f,.825f,.64f}, red{.83f,.066f,.024f};
constexpr P iron{.026f,.066f,.095f}, copper{.083f,.218f,.22f}, gold{.87f,.443f,.102f};
constexpr P shale{.136f,.157f,.202f}, oak{.34f,.169f,.069f}, glow{1.f,.46f,.132f};
constexpr float front=-pi2*.25f;
static P east(float t){return circle(1,0,t);}
static P tangent(float t){return {-sinf(t),0,cosf(t)};}

static void block(P c,P i,P j,P k,P col,int m=0){
    const P a=c-i-j-k,b=c+i-j-k,d=c-i+j-k,e=c-i-j+k;
    const P f=c+i-j+k,g=c+i+j+k,h=c-i+j+k,r=c+i+j-k;
    quad(a,b,r,d,col,m); quad(e,h,g,f,col,m);
    quad(a,e,f,b,col,m); quad(d,r,g,h,col,m);
    quad(a,d,h,e,col,m); quad(b,f,g,r,col,m);
}
static void spar(P a,P b,float r,P col,int m=4,int sides=6,float taper=1){
    const P axis=norm(b-a),u=norm(crossv(axis,fabsf(axis.y)>.92f?P{0,0,1}:up))*r,v=crossv(axis,u);
    P p=u;
    for(int i=1;i<=sides;i++){
        const float t=pi2*i/sides;
        const P q=i==sides?u:u*cosf(t)+v*sinf(t);
        quad(a+p,a+q,b+q*taper,b+p*taper,col,m);
        tri(a,a+q,a+p,col,m); tri(b,b+p*taper,b+q*taper,col,m);
        p=q;
    }
}
static void turn(float y,float r,float yy,float rr,P col,int m=0,int n=48){
    for(int i=0;i<n;i++){
        const float t=(i+.5f)*pi2/n,s=(i+1.5f)*pi2/n;
        const P a=circle(r,y,t),b=circle(r,y,s),c=circle(rr,yy,s),d=circle(rr,yy,t);
        if(r>0)tri(a,d,b,col,m);
        if(rr>0)tri(b,d,c,col,m);
    }
}
static void ring(float y,float r,float h,P col,int m=4,int n=48){
    turn(y-h,r-h,y-h,r+h,col,m,n);turn(y-h,r+h,y+h,r+h,col,m,n);
    turn(y+h,r+h,y+h,r-h,col,m,n);turn(y+h,r-h,y-h,r-h,col,m,n);
}
static float radius(float y){return 2.14f-(y-4.7f)*.081f;}

static void lighthouse(){
    // Footings, masonry courses and bevel at the high water end of the tower.
    turn(3.8f,2.46f,4.85f,2.43f,shale);
    turn(4.85f,2.43f,4.99f,2.23f,ivory*.78f);
    turn(4.99f,2.23f,5.23f,2.19f,iron,4);
    turn(5.23f,2.19f,5.32f,radius(5.32f),copper,4);
    // Fine changes in the wash follow vertical strips of salt streaking.
    constexpr int n=64;
    float wear[n];
    for(float &a:wear)a=randu();
    for(int j=0;j<32;j++){
        float h=5.32f+j*.3125f,H=h+.3125f;
        P paint=j>=10 && j<21?red:ivory;
        for(int i=0;i<n;i++){
            float a=(i+.5f)*pi2/n,b=(i+1.5f)*pi2/n;
            float salt=(.028f+.059f*powf(fabsf(j-15.5f)/15.5f,3))*wear[i];
            P col=paint*(1.f-salt-.022f*randu());
            quad(circle(radius(h),h,a),circle(radius(H),H,a),
                 circle(radius(H),H,b),circle(radius(h),h,b),col);
        }
    }
    // A red planked door, deep jambs, brass handle and transom light.
    for(int i=-4;i<=4;i++)
        block({.099f*i,5.87f,-2.106f},{.048f,0,0},up*.894f,{0,0,.081f},red*(.53f+.1f*randu()));
    for(int i:{-1,1})
        block({.51f*i,5.87f,-2.11f},{.065f,0,0},up*.917f,{0,0,.163f},iron,4);
    for(float y:{5.01f,6.43f,6.81f})
        block({0,y,-2.119f},{.57f,0,0},up*.05f,{0,0,.158f},iron,4);
    block({0,6.62f,-2.192f},{.41f,0,0},up*.148f,{0,0,.024f},glow,2);
    for(int i=-1;i<=1;i++)
        block({i*.21f,6.62f,-2.226f},{.012f,0,0},up*.15f,{0,0,.014f},iron,4);
    spar({.31f,5.84f,-2.225f},{.31f,6.12f,-2.225f},.035f,gold);
    for(float y:{5.84f,6.12f})spar({.31f,y,-2.171f},{.31f,y,-2.226f},.024f,gold);
    for(int i=0;i<3;i++)
        block({0,4.90f-i*.14f,-2.5f-i*.305f},{.72f,0,0},up*.079f,{0,0,.169f},ivory*.74f);
    // Brass portholes line a spiral staircase.
    for(int i=0;i<8;i++){
        const float h=7.66f+.968f*i,a=front+.33f+i*(pi2/3+.061f);
        const P d=east(a),u=tangent(a),c=d*radius(h)+up*h;
        spar(c-d*.052f,c+d*.074f,.338f,iron,4,24);
        spar(c+d*.074f,c+d*.104f,.298f,gold,4,24);
        spar(c+d*.104f,c+d*.119f,.242f,glow,2,24);
        for(P k:{u,up})spar(c+d*.129f-k*.24f,c+d*.129f+k*.24f,.015f,iron);
        for(int j=0;j<8;j++){
            const float t=pi2*j/8;
            const P p=c+d*.103f+(u*cosf(t)+up*sinf(t))*.272f;
            spar(p,p+d*.014f,.014f,iron);
        }
    }
    // Gallery held on swept iron brackets.
    turn(15.3f,1.33f,15.5f,1.54f,ivory);
    ring(15.31f,1.303f,.061f,iron);
    turn(15.5f,1.54f,15.825f,1.64f,ivory*.87f);
    ring(15.51f,1.521f,.027f,gold);
    for(int i=0;i<16;i++){
        const P u=east(i*pi2/16),v=tangent(i*pi2/16);
        spar(u*1.27f+up*15.01f,u*2.066f+up*15.864f,.065f,iron,4,6,1.64f);
        block(u*1.347f+up*15.07f,v*.1f,up*.17f,u*.068f,iron,4);
    }
    turn(15.814f,1.56f,15.88f,2.146f,iron,4);
    turn(15.88f,2.146f,16.12f,2.20f,iron,4);
    turn(16.12f,2.20f,16.12f,0,copper,4);
    ring(15.925f,2.144f,.034f,gold);
    ring(16.087f,2.192f,.041f,iron);
    for(int i=0;i<32;i++){
        const P d=east(i*pi2/32);
        spar(d*2.095f+up*16.1f,d*2.095f+up*16.89f,i%2?.015f:.028f,iron);
        if(i%2==0)spar(d*2.095f+up*16.112f,d*2.095f+up*16.216f,.055f,copper);
    }
    ring(16.488f,2.095f,.017f,iron,4,64);
    ring(16.89f,2.095f,.033f,gold,4,64);
    turn(16.114f,1.463f,16.294f,1.43f,iron,4);
    turn(16.294f,1.43f,16.905f,1.304f,red);
    turn(16.905f,1.304f,17.05f,1.227f,iron,4);
    ring(16.959f,1.324f,.061f,iron);
    ring(17.026f,1.304f,.028f,gold);

    // The prism is centred exactly on the beam origin. Paired diagonal
    // glazing bars leave the central Fresnel lens visible between panes.
    constexpr int panes=14;
    turn(17.04f,1.211f,18.96f,1.211f,glow,3,panes);
    for(int i=0;i<panes;i++){
        const float t=(i+.5f)*pi2/panes,s=(i+1.5f)*pi2/panes;
        P a=east(t)*1.229f,b=east(s)*1.229f;
        spar(a+up*16.964f,a+up*18.99f,.041f,iron,4,8);
        spar(a+up*17.012f,a+up*17.123f,.067f,gold,4,8);
        spar(a+up*18.877f,a+up*19.003f,.067f,gold,4,8);
        for(int side:{-1,1})
            spar(a+up*(18.f+side*.94f),b+up*18.f,.011f,copper);
    }
    for(float y:{17.36f,18.64f})ring(y,1.222f,.01f,gold,4,panes);
    turn(18.95f,1.21f,19.015f,1.556f,iron,4);
    turn(19.015f,1.556f,19.13f,1.598f,copper,4);
    ring(18.963f,1.258f,.036f,gold);
    ring(19.118f,1.59f,.035f,iron);
    // Seamed copper roof, stepped crown and a gilded arrow.
    float rr[]={1.612f,1.3f,.91f,.42f,.19f},hh[]={19.135f,19.27f,19.531f,19.714f,19.758f};
    for(int i=0;i<4;i++){
        turn(hh[i],rr[i],hh[i+1],rr[i+1],copper*(1.f+.06f*i),4,32);
        for(int j=0;j<16;j++){
            const P d=east((j+.25f)*pi2/16);
            spar(d*rr[i]+up*hh[i],d*rr[i+1]+up*hh[i+1],.018f,iron,4,5);
        }
    }
    turn(19.72f,.225f,19.907f,.108f,iron,4,16);
    ring(19.873f,.131f,.039f,gold,4,16);
    spar(up*19.89f,up*21.256f,.031f,iron);
    for(float y:{20.001f,20.359f,21.20f}){
        turn(y-.109f,.024f,y,.111f,gold,4,12);turn(y,.111f,y+.11f,.024f,gold,4,12);
    }
    const P d=east(-.28f),p=up*20.811f;
    spar(p-d*.941f,p+d*.84f,.022f,gold);
    tri(p+d*.618f+up*.151f,p+d*.618f-up*.151f,p+d*1.037f,gold,4);
    for(int s:{-1,1})
        quad(p-d*.974f,p-d*.49f,p-d*.733f+up*(s*.18f),p-d*1.16f+up*(s*.18f),gold,4);
}

// The ground and plants share a height field. The low south promontory
// leaves a clear run for the keeper's stairs down to the dock.
static float shore(float a){
    float f=std::clamp((-sinf(a)-.54f)*3.9f,0.f,1.f);
    float r=9.56f+.69f*sinf(a*3)+.33f*sinf(a*11+2)+.27f*sinf(17*a);
    return r+(8.54f-r)*f;
}
static float hill(float x,float z){
    float k=std::clamp((fabsf(x)+.44f*z-1.4f)/4.f,0.f,1.f);
    return 4.51f+k*(.42f*cosf(x*.79f-z*.23f)+.16f*sinf(1.42f*z-x*.13f)+.07f*cosf(x*3.1f+z*2.5f));
}
static P turf(float a,float f){
    P p=east(a)*(shore(a)*f);
    p.y=hill(p.x,p.z);return p;
}
static void rock(P c,float r,float h,P col){
    // Tilted, fractured columns with a steep cleave on the summit.
    const int n=5+int(randu()*3);
    P toe[8],rim[8],top[8];
    float t=pi2*randu();
    P lean=east(t)*(r*.44f);
    for(int i=0;i<n;i++){
        P d=east(t+pi2*(i+.15f*rn())/n)*(r*(1.f+.19f*rn()));
        toe[i]=c+d-up*(.5f+randu());
        rim[i]=c+d*.89f+lean+up*(h*(.76f+.12f*rn()));
        top[i]=c+d*(.46f+.21f*rn())+lean+up*(h*(.94f+.085f*rn()));
    }
    for(int i=0;i<n;i++){
        int j=(i+1)%n;
        P stone=col*(.86f+.29f*randu());
        quad(toe[i],rim[i],rim[j],toe[j],stone);
        quad(rim[i],top[i],top[j],rim[j],stone*1.2f);
        tri(top[i],c+lean+up*(h*1.04f),top[j],stone*1.42f);
    }
}
static void headland(){
    constexpr int slices=112,bands=22;
    P field[slices][bands+1];
    for(int i=0;i<slices;i++)
        for(int j=0;j<=bands;j++)
            field[i][j]=turf(pi2*(i+.29f*rn())/slices,(j+(j>0 && j<bands?.29f*rn():0))/bands);
    for(int i=0;i<slices;i++){
        const int q=(i+1)%slices;
        for(int j=1;j<=bands;j++){
            P a=field[i][j-1],b=field[i][j],c=field[q][j],d=field[q][j-1];
            P sward=mixv({.084f,.222f,.085f},{.43f,.521f,.10f},.52f+.3f*cosf(c.x*.64f+c.z*.82f)+.16f*rn());
            tri(a,b,c,sward,1);
            if(j>1)tri(a,c,d,sward*.95f,1);
        }
        P a=field[i][bands],b=field[q][bands];
        for(int j=1;j<=5;j++){
            P c=field[q][bands]*(1+j*.010f)-up*(j*1.15f);
            P d=field[i][bands]*(1+j*.010f)-up*(j*1.15f);
            quad(a,b,c,d,shale*(.72f+.32f*randu()));
            a=d;b=c;
        }
    }
    // Basalt outcrops and scree. The front rocks taper toward the sea.
    for(int i=0;i<420;i++){
        const float t=i*2.39996f,s=randu();
        const bool stairs=sinf(t)<-.75f;
        const float r=.24f+.68f*randu();
        float d=stairs?-.41f+2.f*s:2.43f*s;
        float h=stairs?.68f+.63f*rn():4.93f-4.02f*s+.65f*rn();
        P col=mixv({.048f,.069f,.122f},{.233f,.235f,.262f},randu());
        rock(east(t)*(shore(t)+d),r,h,col);
    }
    for(int i=0;i<140;i++){
        const float t=randu()*pi2;
        rock(east(t)*(11.14f+randu()*2.65f),.17f+randu()*.47f,.08f+.71f*randu(),shale*.68f);
    }
    // Bent sea oats. Daisies, golden asters and thrift gather in patches.
    for(int i=0;i<7700;i++){
        const float t=randu()*pi2,f=sqrtf(.0625f+.93f*randu());
        P p=turf(t,f);
        if(p.z<0 && (fabsf(p.x+(.72f*p.z+2.4f))<1.f || (p.x>2.4f && p.z>-3.9f)))continue;
        p.y-=.038f;
        const float patch=.5f+.5f*sinf(2.36f*p.z+.91f*p.x)*sinf(1.91f*p.x-p.z);
        const float h=.091f+(.38f*patch+.08f)*randu();
        const P col=mixv({.09f,.264f,.095f},{.61f,.61f,.127f},.61f*patch+.36f*randu());
        for(int j=-1;j<=1;j++){
            P b=p+P{.046f*j,0,.02f*rn()},w=east(t+j)*.031f;
            tri(b-w,b+w,b+P{-.42f+.36f*j,.71f+.51f*randu(),.19f*rn()}*h,col,1);
        }
        if(patch>.58f && randu()<.082f){
            const P c=p+P{-.097f,h+.144f,.017f*rn()};
            P flower=patch>.86f?P{1,.095f,.23f}:randu()<.5f?P{1,.61f,.033f}:ivory;
            tri(p-P{.01f,0,0},p+P{.01f,0,0},c,col,1);
            for(int j=0;j<5;j++)
                tri(c,c+circle(.065f,.028f,j*1.257f),c+circle(.065f,.028f,j*1.257f+.89f),flower,1);
        }
    }
}

static void pine(P p,float h){
    const P bend={-.44f,.84f,.083f};
    P a=p;
    for(int i=1;i<=8;i++){
        float f=i*.125f;
        const P b=p+P{bend.x*f*f+.04f*sinf(f*9),bend.y*f,bend.z*f}*h;
        spar(a,b,h*(.042f-.004f*i),oak*.51f,0,7,.81f);
        a=b;
        if(i<3)continue;
        for(int j=0;j<5;j++){
            P dir=east(j*1.257f+1.12f*i+.24f*rn());
            P tip=b+(dir*(.34f-.21f*f)+P{-.155f,.06f*randu(),0})*h;
            spar(b,tip,.013f*h,oak*.53f,0,5,.16f);
            for(int k=0;k<4;k++){
                const P c=tip+east(k*1.57f)*(.059f*h);
                P green=mixv({.014f,.103f,.108f},{.194f,.403f,.142f},(.4f+.37f*randu())*f);
                frustum(c,.106f*h,.042f*h,(.074f+.09f*randu())*h,6,rn(),green,1,.39f);
            }
        }
    }
}

static void stairs(){
    // The outer wall continues down to bedrock below every riser.
    constexpr int n=26;
    auto step=[](int i){
        const float f=i/float(n),a=front-.484f+1.014f*f;
        return circle(10.25f-1.65f*f+.19f*sinf(pi2*f),.79f+3.75f*f,a);
    };
    P last{},old{};
    for(int i=0;i<=n;i++){
        const float theta=front-.484f+i*(1.014f/n);
        P p=step(i),u=east(theta),v=tangent(theta),q=p+u*.494f;
        block(p-up*.106f,v*.249f,up*.106f,u*.586f,mixv(shale,ivory,.24f+.11f*randu()));
        block(p-up*(.57f*p.y)-u*1.19f,v*.227f,up*(.57f*p.y-.151f),u*1.627f,shale*(1+.18f*rn()));
        if(!(i%2)){
            spar(q-up*.11f,q+up*.88f,.039f,oak,0);
            spar(q+up*.846f,q+up*.899f,.046f,gold);
            if(i){
                for(float h:{.43f,.801f}){
                    P sag=mixv(last,q,.5f)+up*(h-.061f);
                    spar(last+up*h,sag,.015f,iron);
                    spar(sag,q+up*h,.015f,iron);
                }
            }
            last=q;
        }
    }
    for(int i=0;i<13;i++){
        float f=i/12.f;
        P p=mixv(step(n),{0,4.51f,-3.1f},f)+P{.29f*sinf(f*3.14f),.035f,0};
        block(p-up*.05f,east(.69f)*.531f,up*.063f,tangent(.69f)*.288f,mixv(shale,ivory,.27f+.11f*rn()));
        if(i)for(int s:{-1,1})spar(old+east(.69f)*(.59f*s),p+east(.69f)*(.59f*s),.057f,shale,0,6);
        old=p;
    }
    P p=step(0)+P{0,-.068f,-.12f};
    for(int i=0;i<23;i++)
        block(p-P{0,0,.164f*i},{.925f,0,0},up*.055f,{0,0,.077f},oak*(.81f+.36f*randu()));
    for(int s:{-1,1})for(int k=0;k<4;k++){
        P q=p+P{.85f*s,0,-.11f-k*1.10f};
        spar(q-up*1.89f,q+up*.424f,.102f,oak*.68f,0,9);
        spar(q+up*.31f,q+up*.403f,.114f,ivory,0,9);
    }
}

static void cottage(){
    P c={5.29f,4.89f,-.7f},x={1,0,0},z={0,0,1};
    block(c-up*.654f,x*1.66f,up*.734f,z*1.96f,shale);
    block(c+up*.942f,x*1.56f,up*.88f,z*1.84f,ivory);
    for(int s:{-1,1}){
        P f=c+z*(s*1.84f);
        tri(f+P{-1.56f,1.822f,0},f+P{1.56f,1.822f,0},f+up*3.066f,ivory);
        P r=c+x*(.9f*s)+up*2.37f;
        P u={.9f*s,-.692f,0},v={.073f*s,.095f,0};
        block(r,u,v,z*2.15f,red*.61f);
        for(int j=-7;j<=7;j++)
            spar(r+v-u+z*(j*.297f),r+v+u+z*(j*.297f),.029f,red*.79f,0);
        for(int j:{-1,1}){
            block(r+z*(j*2.129f),u,v*1.15f,z*.042f,ivory);
            block(c+x*(s*1.511f)+z*(j*1.794f)+up*.95f,x*.077f,up*.93f,z*.077f,iron);
        }
        // Pairs of divided lights along the approach.
        for(P d:{x*float(s),z}){
            P right=crossv(d,up);
            P b=c+d*(d.z?1.85f:1.575f)+up*1.051f;
            for(int j:{-1,1}){
                if(s<0 && d.z)continue;
                P w=b+right*(j*.875f);
                block(w,right*.409f,up*.562f,d*.038f,iron);
                block(w+d*.048f,right*.332f,up*.464f,d*.024f,glow,2);
                block(w+d*.075f,right*.019f,up*.472f,d*.016f,iron);
                block(w+d*.075f,right*.358f,up*.02f,d*.016f,iron);
                block(w-up*.544f,right*.466f,up*.043f,d*.155f,ivory);
            }
        }
    }
    spar(c+up*3.125f-z*2.18f,c+up*3.125f+z*2.18f,.112f,red,0,8);
    block(c+P{.88f,2.729f,.611f},x*.216f,up*.896f,z*.283f,ivory*.89f);
    block(c+P{.88f,3.581f,.611f},x*.292f,up*.109f,z*.326f,red*.6f);
    for(float j:{.48f,.763f})spar(c+P{.88f,3.65f,j},c+P{.88f,3.96f,j},.119f,iron,4,9);
    const P door=c-z*1.91f;
    block(door+up*.97f,x*.44f,up*.911f,z*.08f,copper);
    block(door+up*1.33f,x*.279f,up*.299f,z*.097f,glow,2);
    for(float s:{-1.f,1.f}){
        const P w=door+x*(.995f*s)+up*1.081f;
        block(w,x*.33f,up*.434f,z*.071f,iron);
        block(w,x*.271f,up*.36f,z*.084f,glow,2);
        block(w,x*.021f,up*.39f,z*.098f,iron);
        block(w,x*.31f,up*.021f,z*.098f,iron);
    }
    for(int j=0;j<4;j++)
        block(door-z*(.211f+j*.278f)-up*(.031f+j*.123f),x*.628f,up*.094f,z*.153f,shale);
    // A sagging line of warm lights leads back to the tower.
    for(int j=0;j<=12;j++){
        float f=j/12.f;
        P a=mixv({1.56f,7.67f,-1.21f},{3.74f,6.87f,-2.64f},f);
        a.y-=1.57f*f*(1-f);
        if(j<12){
            float g=(j+1)/12.f;
            P b=mixv({1.56f,7.67f,-1.21f},{3.74f,6.87f,-2.64f},g);
            b.y-=1.57f*g*(1-g);
            spar(a,b,.009f,iron,4,4);
        }
        if(j%2)spar(a,a-up*.117f,.047f,glow,2,6,.604f);
    }
}
} // namespace coast
static void island(){
    const unsigned saved=seed;
    seed=273461;
    coast::lighthouse();
    coast::cottage();
    coast::headland();
    coast::stairs();
    coast::pine({-5.2f,4.08f,-1.22f},4.71f);
    coast::pine({-6.79f,3.97f,.32f},3.49f);
    coast::pine({-4.72f,3.96f,.61f},3.17f);
    seed=saved;
}
