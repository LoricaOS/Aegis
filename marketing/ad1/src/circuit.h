// Silicon estuary. Local z follows the channel to the raised package.
// valley.h supplies P, tri(), quad(), and the scene's common vertex storage.
static void circuit(){
    const unsigned saved=seed;
    seed=0x150bb75d;
    const P black{.034,.028,.086},glass{.079,.064,.21},metal{.265,.27,.49};
    const P copper{.89,.37,.18},aqua{.016,.91,1},violet{.53,.10,.92};
    const P gold{1,.38,.085},ice{.30,.72,1};
    auto pt=[](float x,float y,float z){return P{2000+x,y,z};};

    // Boxes are specified by bottom center and full dimensions.
    auto box=[&](float x,float y,float z,float w,float h,float d,P c,int m=0){
        P a=pt(x-w*.5f,y,z-d*.5f),u{w,0,0},v{0,h,0},r{0,0,d};
        P b=a+u+v+r;
        quad(a,a+v,a+v+u,a+u,c,m);
        quad(a,a+r,a+r+v,a+v,c,m);
        quad(a,a+u,a+u+r,a+r,c,m);
        quad(b,b-u,b-u-v,b-v,c,m);
        quad(b,b-v,b-v-r,b-r,c,m);
        quad(b,b-r,b-r-u,b-u,c,m);
    };
    auto plate=[&](float y,float radius,float bevel,float h,P c,int m=0){
        float a=radius,b=radius-bevel;
        P rim[]={{-b,0,-a},{b,0,-a},{a,0,-b},{a,0,b},
                 {b,0,a},{-b,0,a},{-a,0,b},{-a,0,-b}};
        P o=pt(0,y,127),up{0,h,0};
        for(int i=0;i<8;i++){
            P p=o+rim[i],q=o+rim[(i+1)%8];
            quad(p,p+up,q+up,q,c*(i%2?1.33f:1.f),m);
            tri(o+up,q+up,p+up,c,m);
            tri(o,p,q,c,m);
        }
    };
    // Raised and recessed light strips. Flat ribbons also work on vertical walls.
    auto line=[](P a,P b,P width,P c,int m=3){
        P r=width*.5f;
        quad(a-r,a+r,b+r,b-r,c,m);
    };
    auto trail=[&](P a,P b,float width,P c,int m=3){
        line(a,b,norm(crossv(b-a,{0,1,0}))*width,c,m);
    };

    // The waterfront follows two exposed power rails. Beyond the film gates
    // the buildings fan out to leave a square basin for the chip.
    for(float s:{-1.f,1.f}){
        box(s*69,-2,55,108,3.3f,300,glass);
        box(s*12,-2,-1,6,4,190,black);
        box(s*9.35f,1.83f,-1,1.45f,.59f,190,metal);
        box(s*8.58f,2.14f,-1,.12f,.13f,190,aqua,3);
        box(s*8.95f,.58f,-1,.19f,.12f,190,violet,3);
        for(int j=0;j<40;j++){
            float z=-92+4.7f*j;
            box(s*9.06f,-1,z,.65f,2.94f,1.04f,glass);
            box(s*8.71f,.28f,z,.09f,1.49f,.16f,j%4?ice:gold,3);
            box(s*11,2,z,.98f,.33f,2.7f,metal);
            box(s*11,2.34f,z,.59f,.16f,1.9f,copper);
            if(j%3==0){
                box(s*10,2.34f,z,.24f,2.18f,.24f,black);
                box(s*10,4.52f,z,.22f,.57f,.22f,ice,3);
            }
        }
        for(int j=0;j<16;j++)for(int i=0;i<5;i++){
            float x=11.92f+i*.54f,z=-94+j*11.6f;
            P a=pt(s*x,2.025f,z),b=a+P{0,0,5.7f+i*.45f};
            P d=b+P{s*1.64f,0,1.64f},e=pt(d.x-2000,d.y,z+10.6f);
            P c=i==1?gold:i==3?violet:aqua;
            trail(a,b,.105f,c);trail(b,d,.105f,c);trail(d,e,.105f,c);
            box(e.x-2000,2,e.z,.35f,.09f,.35f,c,3);
        }
        // Backlit glass towers. A dark floor band interrupts each curtain
        // wall, and a few windows per floor are lit in groups.
        for(int row=0;row<7;row++)for(int j=0;j<25;j++){
            float z=-87+12.5f*j+rn()*1.3f;
            float x=20.4f+row*12.6f+rn();
            if(z>75 && z<171 && x<49)continue;
            if(randu()<.15f)continue;
            float w=6+randu()*4.2f,d=5+randu()*4.7f;
            float h=6+row*3.2f+powf(randu(),2.3f)*(19+5*row);
            if(row==0&&z>63)h*=.52f;
            if(row>3&&randu()<.13f)h+=27;
            P wall=mixv(black,glass,.22f+randu()*.78f);
            P light=randu()<.65f?aqua:(randu()<.6f?violet:gold);
            box(s*x,1,z,w,h,d,wall);
            box(s*x,h+1,z,w+.21f,.4f,d+.21f,metal);
            box(s*x,h+1.4f,z,w*.66f,.95f,d*.73f,wall);
            if(randu()<.32f){
                box(s*x,h+2.35f,z,.14f,h*.22f,.14f,metal);
                box(s*x,h*1.22f+2.35f,z,.25f,.46f,.25f,light,3);
            }
            // Local axes along the canal-facing and front-facing facades.
            for(int f=0;f<2;f++){
                P u=f?P{s,0,0}:P{0,0,1};
                P o=f?pt(s*x,1,z-d*.5f-.024f):pt(s*(x-w*.5f-.024f),1,z);
                P up{0,1,0};
                float a=(f?w:d)*.5f;
                line(o-u*(a-.32f),o+up*h-u*(a-.32f),u*.39f,metal,0);
                line(o+up*(h-.45f)-u*a,o+up*(h-.45f)+u*a,up*.14f,light);
                if((row+j+f)%3==0)
                    line(o+u*(a-.39f),o+up*(h-.9f)+u*(a-.39f),u*.14f,light);
                for(float y=2;y<h-1.4f;y+=row<3?1.28f:2.f){
                    if(randu()<.33f)continue;
                    P p=o+up*y;
                    int n=row<3?6:4;
                    float cell=(2*a-1.7f)/n;
                    for(int k=0;k<n;k++){
                        if(randu()<.47f)continue;
                        P v=p+u*(.85f-a+k*cell);
                        line(v,v+u*(cell*.76f),up*(.19f+.17f*randu()),
                             (randu()<.22f?gold:ice)*(.24f+.9f*randu()),2);
                    }
                }
            }
        }
    }

    // Trussed data bridges, decreasing in pitch towards the main die.
    for(float z:{-28.f,11.f,37.f,52.f,60.f}){
        float h=18.2f-0.052f*z;
        box(0,h,z,52,1.04f,2.42f,black);
        box(0,h+1.04f,z,51,.27f,2.74f,metal);
        for(float s:{-1.f,1.f}){
            box(0,h-.06f,z+s*1.17f,50,.19f,.14f,aqua,3);
            box(s*12,1.92f,z,1.05f,h-1.89f,2.2f,glass);
            box(s*11.43f,2.13f,z,.14f,h-2.13f,.28f,ice,3);
            line(pt(s*11.6f,h-6,z-1),pt(s*5.56f,h,z-1),{s*.36f,.36f,0},metal,0);
            line(pt(s*11.6f,h-6.46f,z-1),pt(s*5.11f,h,z-1),{s*.11f,.11f,0},violet);
        }
        for(int i=-9;i<=9;i++)box(1.55f*i,h-.14f,z,.82f,.15f,1.68f,i%3?glass:gold,i%3?0:3);
    }
    // Beyond the chip, three deep concentric portal rings. Segmented
    // inner raceways pick up the sweep of the reflected music.
    for(int i=0;i<3;i++){
        float r=32.f+4.4f*i;
        P p=pt(0,16,158+i*5);
        arch(p,r,1.54f,0,56,metal,0);
        arch(p-P{0,0,1.31f},r-.76f,.26f,0,56,i==1?violet:aqua,3);
        for(int j=0;j<56;j++){
            auto arc=[&](float a,float d){
                a*=pi2/56;
                return p+P{cosf(a)*d,sinf(a)*d,-1.56f};
            };
            quad(arc(j,r),arc(j+.68f,r),arc(j+.68f,r+.78f),arc(j,r+.78f),j%4?glass:gold,j%4?0:3);
        }
    }

    // Laminated package and heat sink. Each of the four exposed buses
    // fans out from a closely spaced comb of gold contacts.
    plate(-1,32,6,2.6f,black);
    plate(1.6f,31,6,.24f,aqua,3);
    plate(1.84f,31,6,1.4f,glass);
    plate(3.24f,23.4f,4,1.85f,metal);
    plate(5.09f,22.85f,4,.42f,violet,3);
    plate(5.51f,22.65f,4,2.84f,black);
    plate(8.35f,21.9f,4,.26f,aqua,3);
    plate(8.61f,21.5f,4,1.66f,metal);
    plate(10.27f,19,3,4.95f,black);
    plate(15.22f,18.8f,3,.38f,ice,3);
    plate(15.6f,18.8f,3,.93f,glass);
    plate(16.53f,16,2.31f,.64f,metal);
    plate(17.17f,14.8f,1.8f,.41f,aqua,3);
    plate(17.58f,14.62f,1.8f,.37f,black);
    for(float s:{-1.f,1.f})for(int j=0;j<2;j++){
        auto pin=[&](float x,float y,float z,float w,float h,float d,P c,int m=0){
            box(j?s*z:x,y,127+(j?x:s*z),j?d:w,h,j?w:d,c,m);
        };
        auto pos=[&](float x,float z){return pt(j?s*z:x,3.282f,127+(j?x:s*z));};
        for(int k=-19;k<=19;k++){
            float x=.8f*k;
            pin(x,10.18f,19.64f,.36f,4.41f,1.84f,k%3?metal:copper);
            pin(x,14.59f,19.64f,.36f,.09f,1.84f,k%6?copper:gold,k%6?0:3);
            pin(x,5.61f,22.94f,.41f,1.86f,.64f,copper);
            pin(x,3.24f,23.92f,.39f,1.06f,1.18f,copper);
            P c=k%6?k%3?aqua:violet:gold;
            P a=pos(x,24.41f),b=pos(x,27.2f-.078f*std::abs(k));
            P d=pos(x*1.16f,27.2f+.05f*std::abs(k));
            P e=pos(x*1.16f,29.84f);
            trail(a,b,.185f,c);
            if(k)trail(b,d,.185f,c);
            trail(d,e,.185f,c);
            pin(x*1.16f,3.24f,30,.42f,.09f,.52f,c,3);
        }
        for(int k=-10;k<=10;k++){
            float x=k*1.48f;
            pin(x,16.53f,17.15f,1.1f,.43f,1.21f,black);
            pin(x,16.96f,17.15f,.78f,.08f,.77f,k%4?metal:gold,k%4?0:3);
        }
    }
    // Sixteen die tiles, each built of memory banks, logic blocks and vias.
    for(int i=0;i<4;i++)for(int j=0;j<4;j++){
        float x=(i-1.5f)*6.7f,z=127+(j-1.5f)*6.7f;
        box(x,17.94f,z,6.24f,.42f,6.24f,mixv(glass,metal,.33f));
        box(x,18.36f,z,5.89f,.17f,5.89f,black);
        box(x,18.53f,z,5.54f,.08f,.14f,aqua,3);
        for(float s:{-1.f,1.f}){
            box(x-.89f,18.53f,z+s*1.47f,3.55f,.24f,2.25f,glass);
            for(int k=-3;k<=3;k++)
                box(x-.89f+.443f*k,18.77f,z+s*1.47f,.27f,.05f,1.9f,
                    k%3?metal:violet,k%3?0:3);
            for(int k=-1;k<=1;k++)
                box(x+1.87f,18.53f,z+s*(1.47f+k*.78f),1.52f,.25f,.6f,
                    k?copper:ice,k?0:3);
        }
    }
    seed=saved;
}
