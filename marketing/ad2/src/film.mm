#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <cstdio>
#include <fstream>
#include <chrono>
#include "island.h"
#include "boat.h"

struct Uniform { float a[32][4]; };
static void ok(bool b,const char* m){if(!b){fprintf(stderr,"%s\n",m);exit(1);}}
static void complete(id<MTLCommandBuffer> b){
 [b waitUntilCompleted];
 if(b.status!=MTLCommandBufferStatusCompleted){NSLog(@"GPU command %@",b.error);exit(1);}
}
static id<MTLComputePipelineState> shader(id<MTLDevice> d, id<MTLLibrary> lib,NSString* name){
 NSError *err=nil;
 id<MTLComputePipelineState> p=[d newComputePipelineStateWithFunction:[lib newFunctionWithName:name] error:&err];
 if(!p){NSLog(@"%@",err);exit(1);}return p;
}
static void dispatch(id<MTLComputeCommandEncoder> e,id<MTLComputePipelineState> p,int w,int h){
 [e setComputePipelineState:p];[e dispatchThreads:MTLSizeMake(w,h,1) threadsPerThreadgroup:MTLSizeMake(16,8,1)];[e endEncoding];
}
static id<MTLTexture> texture(id<MTLDevice>d,int w,int h,bool type=false){
 auto desc=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:type?MTLPixelFormatRGBA8Unorm:MTLPixelFormatRGBA16Float width:w height:h mipmapped:NO];
 desc.usage=type?MTLTextureUsageShaderRead:MTLTextureUsageShaderRead|MTLTextureUsageShaderWrite;
 desc.storageMode=type?MTLStorageModeShared:MTLStorageModePrivate;
 return [d newTextureWithDescriptor:desc];
}
int main(int argc,char**argv){@autoreleasepool{
 ok(argc>=6,"Usage: film width renderWidth first stop step [frame ...]");
 int w=atoi(argv[1]),h=w*9/16,ww=atoi(argv[2]),hh=ww*9/16;
 ok(w>0&&ww>0&&w%16==0&&ww%16==0&&ww>=w&&atoi(argv[5])>0,"width must be a multiple of 16");
 vector<int> frames;
 if(argc>6)for(int i=6;i<argc;i++) frames.push_back(atoi(argv[i]));
 else for(int i=atoi(argv[3]);i<atoi(argv[4]);i+=atoi(argv[5]))frames.push_back(i);
 id<MTLDevice>d=MTLCreateSystemDefaultDevice();
 ok(d&&d.supportsRaytracing,"Need access to a ray-tracing Metal GPU.");
 auto q=[d newCommandQueue];
 NSError *err=nil;
 NSString *code=[NSString stringWithContentsOfFile:@"src/light.metal" encoding:NSUTF8StringEncoding error:&err];
 ok(code!=nil,"Missing light.metal");
 id<MTLLibrary>lib=[d newLibraryWithSource:code options:nil error:&err];
 if(!lib){NSLog(@"%@",err);return 1;}
 auto trace=shader(d,lib,@"traceScene"),post=shader(d,lib,@"develop");
 id<MTLAccelerationStructure> objects[2];
 id<MTLBuffer> surfaces[2];
 for(int j=0;j<2;j++) {
 pts.clear();faces.clear();
 if(j==0) island();else boat();
 fprintf(stderr,"%s: %zu triangles.\n",j?"Boat":"Island",faces.size());
 auto positions=[d newBufferWithBytes:pts.data() length:sizeof(P)*pts.size() options:MTLResourceStorageModeShared];
 auto surface=[d newBufferWithBytes:faces.data() length:sizeof(Face)*faces.size() options:MTLResourceStorageModeShared];
 auto tri=[MTLAccelerationStructureTriangleGeometryDescriptor descriptor];
 tri.vertexBuffer=positions;tri.vertexStride=sizeof(P);tri.vertexFormat=MTLAttributeFormatFloat3;tri.triangleCount=faces.size();tri.opaque=YES;
 auto desc=[MTLPrimitiveAccelerationStructureDescriptor descriptor];desc.geometryDescriptors=@[tri];
 auto sizes=[d accelerationStructureSizesWithDescriptor:desc];
 auto bvh=[d newAccelerationStructureWithSize:sizes.accelerationStructureSize];
 auto scratch=[d newBufferWithLength:sizes.buildScratchBufferSize options:MTLResourceStorageModePrivate];
 auto build=[q commandBuffer];auto ae=[build accelerationStructureCommandEncoder];
 [ae buildAccelerationStructure:bvh descriptor:desc scratchBuffer:scratch scratchBufferOffset:0];[ae endEncoding];[build commit];complete(build);
 objects[j]=bvh;surfaces[j]=surface;
 }
 std::ifstream params("build/timeline.bin",std::ios::binary);
 ok(params.good(),"Run src/score.py first.");
 id<MTLTexture> plate[3],letters=nil;
 id<MTLBuffer> readout[3];id<MTLCommandBuffer> work[3]={nil,nil,nil};
 const size_t bytes=w*h*4;
 for(int i=0;i<3;i++){plate[i]=texture(d,ww,hh);readout[i]=[d newBufferWithLength:bytes options:MTLResourceStorageModeShared];}
 int previous=-999;auto start=std::chrono::steady_clock::now();
 for(int idx=0;idx<int(frames.size())+3;idx++){@autoreleasepool{
    int s=idx%3;
    if(work[s]){
        complete(work[s]);if(fwrite(readout[s].contents,1,bytes,stdout)!=bytes)return 3;
        if((idx-3)%180==0||idx==int(frames.size())+2){
            double elapsed=std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
            fprintf(stderr,"Frame %d  %d/%zu   %.1f fps   %.2fs\n",frames[idx-3],idx-2,frames.size(),(idx-2)/elapsed,elapsed);
        }
    }
    if(idx>=int(frames.size()))continue;
    int f=frames[idx]; Uniform u={};params.seekg(sizeof(u)*f);params.read((char*)&u,sizeof u);ok(params.good(),"Bad frame index");
    u.a[31][0]=w;u.a[31][1]=h;u.a[31][2]=ww;u.a[31][3]=hh;
    int idnum=int(u.a[0][3]);
    if(idnum!=previous){
        previous=idnum;letters=texture(d,1920,1080,true);
        vector<uint8_t> rgba(1920*1080*4,0);
        if(idnum>=0){char path[80];snprintf(path,sizeof(path),"build/type%02d.bin",idnum);
            std::ifstream file(path,std::ios::binary);file.read((char*)rgba.data(),rgba.size());ok(file.good(),path);}
        [letters replaceRegion:MTLRegionMake2D(0,0,1920,1080) mipmapLevel:0 withBytes:rgba.data() bytesPerRow:1920*4];
    }
    auto cb=[q commandBuffer];auto e=[cb computeCommandEncoder];
    [e setBytes:&u length:sizeof(u) atIndex:0];[e setAccelerationStructure:objects[0] atBufferIndex:1];
    [e setBuffer:surfaces[0] offset:0 atIndex:2];
    [e setAccelerationStructure:objects[1] atBufferIndex:3];
    [e setBuffer:surfaces[1] offset:0 atIndex:4];[e setTexture:plate[s] atIndex:0];
    dispatch(e,trace,ww,hh);
    auto out=[cb computeCommandEncoder];
    [out setBytes:&u length:sizeof(u) atIndex:0];[out setBuffer:readout[s] offset:0 atIndex:1];
    [out setTexture:plate[s] atIndex:0];[out setTexture:letters atIndex:1];
    dispatch(out,post,w,h);[cb commit];work[s]=cb;
 }}
 return 0;
}}
