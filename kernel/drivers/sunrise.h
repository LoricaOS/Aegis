/* Early graphical boot, before a filesystem, timers or floating point.
 * The sky uses a 640 x 400 coordinate system with the light at 69% of the
 * width. Two actual boot events move the sun. Never wait for a frame. */
#ifndef AEGIS_SUNRISE_H
#define AEGIS_SUNRISE_H
#include <stdint.h>

static uint32_t
sky_mix(uint32_t a, uint32_t b, unsigned t)
{
    unsigned u = 256 - t;
    return ((((a & 0xff00ff)*u + (b & 0xff00ff)*t) >> 8) & 0xff00ff) |
           ((((a & 0x00ff00)*u + (b & 0x00ff00)*t) >> 8) & 0x00ff00);
}

/* Ridge elevations at regular intervals, from distant to near shore. */
static const uint16_t sky_ridges[][33] = {
    {149,155,166,143,161,151,169,188,174,192,181,203,214,195,218,203,211,
     220,209,222,217,229,238,225,213,221,200,193,206,177,163,182,148},
    {176,166,179,193,177,188,208,193,216,205,218,222,215,231,225,236,227,
     217,232,240,237,245,241,232,241,223,214,224,212,199,192,200,185},
    {199,206,194,213,205,214,232,221,228,237,231,246,242,236,246,241,251,
     244,250,261,263,263,263,263,249,246,237,234,244,225,211,219,201},
    {229,216,232,230,243,236,247,242,256,255,263,263,263,263,263,263,263,
     263,263,263,263,263,263,263,263,263,263,263,253,240,248,233,221}
};

static void
sunrise_paint(uint32_t *dst, unsigned width, unsigned height, unsigned pitch, int risen)
{
    const uint32_t cold[] = {0x050925,0x142258,0x454382,0xcf7988};
    const uint32_t warm[] = {0x0a1033,0x263575,0x8a669a,0xffac86};
    const uint32_t rock[] = {0x675491,0x423d7a,0x25285c,0x111639};
    const uint32_t rim[]  = {0xf09ca0,0xad74a1,0x625191,0x3e3672};
    const uint32_t *sky = risen ? warm : cold;
    /* Bound the cost on high-DPI displays. Compute in pairs at 2x, etc. */
    unsigned step = height / 400;
    if (!step) step = 1;
    unsigned dx = (640u << 16) / width;
    int aspect = width * 160 / height;
    if (aspect > 512) aspect = 512;
    if (aspect < 128) aspect = 128;
    int sun = risen ? 210 : 244;
    for (unsigned py = 0; py < height; py += step) {
        uint32_t *row = dst + (uint64_t)py*pitch;
        int y = py * 400 / height;
        int water = y > 260;
        int v = water ? 520-y : y;
        int band = v / 90;
        uint32_t base = sky_mix(sky[band],sky[band+1],(v%90)*256/90);
        uint32_t seed = (y+1)*2654435761u;
        int ripple = water ? ((int)(seed >> 27)-16)*(y-240)/140 : 0;
        for (unsigned px = 0; px < width; px += step) {
            int x = (px*dx) >> 16;
            int sx = (x-442)*aspect/256 + ripple, sy = v-sun;
            int d = sx*sx + sy*sy;
            uint32_t color = base;
            /* A cool veil above the warm light. */
            int arc = v - 103 + (x-112)*(x-112)/1600;
            if (arc > -32 && arc < 32) {
                int w = 32 - (arc < 0 ? -arc : arc);
                color = sky_mix(color,0x54bdff,(w*w >> 4) + (arc == 0 ? 30 : 0));
            }
            int edge = arc - 20 + x/12;
            if (edge > -15 && edge < 15)
                color = sky_mix(color,0x54d4fa,(15-(edge < 0 ? -edge : edge))*2);
            if (d < 40000) {
                unsigned glow = (40000-d)*256/40000;
                color = sky_mix(color,0xff9482,(glow*glow >> 9));
            }
            if (d < 6400) {
                unsigned glow = (6400-d)/25;
                color = sky_mix(color,0xffdfac,glow*glow >> 8);
            }
            if (d < 1089) color = 0xfff6d9;
            if (v < 144 && d > 11000) {
                unsigned star = ((x+1)*131071u ^ seed)*2246822519u;
                if ((star >> 23) == 0)
                    color = sky_mix(color,0xfff6ea,(star >> 16 & 127) + (risen ? 26 : 74));
            }
            int rx = x + (water ? ripple/2 : 0);
            if (rx < 0) rx = 0;
            if (rx > 639) rx = 639;
            if (v >= 140) {
                for (int i = 3; i >= 0; i--) {
                    const uint16_t *r = sky_ridges[i] + rx/20;
                    int slope = r[1]-r[0];
                    int h = r[0] + slope*(rx%20)/20 + ((rx*7 ^ rx/3) & (i < 2 ? 1 : 3));
                    if (v < h) continue;
                    /* Slanted, sun-facing facets taper towards the lake. */
                    int face = (rx + (v-h)/3)/20;
                    if (face < 32) slope = sky_ridges[i][face+1]-sky_ridges[i][face];
                    int light = 42-(v-h);
                    if (light < 0 || (rx < 442 ? slope < 0 : slope > 0)) light = 0;
                    color = sky_mix(rock[i],rim[i],light * (risen ? 4 : 3));
                    if (d < 14400 && i < 2)
                        color = sky_mix(color,0xffac94,(14400-d)/96);
                    break;
                }
            }
            if (water) {
                int fade = 80 + (y-260) + (seed >> 27);
                color = sky_mix(color,0x060d2c,fade);
            }
            for (unsigned k = 0; k < step && px+k < width; k++) row[px+k] = color;
        }
        for (unsigned k = 1; k < step && py+k < height; k++)
            __builtin_memcpy(row + k*pitch,row,width*sizeof(*row));
    }
}
#endif
