#!/usr/bin/env python3
"""Enumerate both Hyper-V automatic pools and check the guest build identity."""

from c_source import ROOT, run_host_c


program = r'''
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "kernel/drivers/hv_kvp.c"

static vmbus_channel_t channel;
void printk(const char *fmt, ...) { (void)fmt; }
int vmbus_connected(void) { return 1; }
vmbus_channel_t *vmbus_find_channel(const vmbus_guid_t *id) {
    (void)id;
    return &channel;
}
int vmbus_open(vmbus_channel_t *ch, uint32_t pages) {
    assert(ch == &channel && pages);
    return 0;
}

static void field(const uint8_t *s, uint32_t bytes, uint32_t capacity) {
    assert(bytes >= 2 && bytes <= capacity && bytes % 2 == 0);
    for (uint32_t i = 0; i < bytes; i += 2) {
        assert(s[i+1] == 0 && (s[i] == 0) == (i + 2 == bytes));
        if (s[i]) putchar(s[i]);
    }
}

void hv_ic_poll_buf(vmbus_channel_t *ch, hv_ic_body_fn body, uint8_t *buf, uint32_t len) {
    kvp_enum_t *m = (kvp_enum_t *)buf;
    assert(ch == &channel && len >= sizeof(*m));
    for (unsigned pool = 2; pool <= 3; pool++) {
        for (unsigned i = 0; i <= 7; i++) {
            memset(m, 0xff, sizeof(*m));
            m->operation = 3;
            m->pool = pool;
            m->index = i;
            int status = body(ICMSGTYPE_KVPEXCHANGE, buf, sizeof(*m));
            if (i == 7) {
                assert((uint32_t)status == HV_E_FAIL);
                break;
            }
            assert(status == 0 && m->data.value_type == REG_SZ);
            field(m->data.key, m->data.key_size, sizeof(m->data.key));
            putchar('=');
            field(m->data.value, m->data.value_size, sizeof(m->data.value));
            putchar('\n');
        }
    }
}

int main(void) {
    hv_kvp_init();
    hv_kvp_poll();
    return 0;
}
'''

for release, major, minor in (("2.0.0-alpha.2", "2", "0"), ("12.34.5", "12", "34"),
                              (None, "", "")):
    flags = [f'-DAEGIS_VERSION="{release}"'] if release else []
    result = run_host_c(program, "-I", ROOT, "-I", ROOT / "kernel/core", *flags)
    version = release or "untracked"
    expected = ["OSName=Aegis", f"OSMajorVersion={major}", f"OSMinorVersion={minor}",
                f"OSBuildNumber={version}", f"OSVersion={version}", "OSVendor=Aegis",
                "ProcessorArchitecture=x86_64"]
    assert result.splitlines() == expected * 2, (version, result)

print("Hyper-V KVP guest build identity: ok")
