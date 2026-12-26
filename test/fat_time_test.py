#!/usr/bin/env python3
"""Check the FAT root's DOS timestamps against the host UTC calendar."""

from c_source import ROOT, run_host_c


run_host_c(r'''
#include <assert.h>
#include <stdint.h>
#include <time.h>
#include "fat_disk.h"
static void check(time_t seconds)
{
    const struct tm *t = gmtime(&seconds);
    assert(t);
    uint16_t date = ((t->tm_year - 80) << 9) | ((t->tm_mon + 1) << 5) | t->tm_mday;
    uint16_t time = (t->tm_hour << 11) | (t->tm_min << 5) | (t->tm_sec / 2);
    uint32_t expected = seconds > UINT32_MAX ? UINT32_MAX : (uint32_t)seconds;
    assert(fat_time_unix(date, time, 0) == expected);
}

int main(void)
{
    /* First and last two-second ticks of every DOS date, 1980 through 2107. */
    for (time_t day = 315532800; day < 4354819200LL; day += 86400) {
        check(day);
        check(day + 86398);
    }
    check(4294967294LL); /* 2106-02-07 06:28:14 */
    check(4294967296LL); /* first DOS tick beyond the 32-bit inode field */
    return 0;
}
''', "-I", ROOT / "kernel/fs")
print("FAT timestamp checks: ok")
