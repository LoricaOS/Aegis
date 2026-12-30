#ifndef IWL_AX200_H
#define IWL_AX200_H

/* iwl_ax200 — Intel Wi-Fi 6 AX200 (8086:2723) driver.
 * Probe, initialize and passively scan; never join without an explicit request. */
void iwl_ax200_init(void);

/* ── WiFi control surface (used by sys_netcfg, driven by the network manager) ── */
#include <stdint.h>

/* ABI struct copied out to userspace by sys_netcfg WiFi ops. Keep in sync with
 * the mirror in lumen-netman. */
typedef struct {
    char    ssid[33];
    uint8_t channel;
    uint8_t sec;         /* 0 = open, 1 = secured (Privacy/RSN) */
    uint8_t connected;   /* 1 = this is the currently-associated network */
    uint8_t association; /* nonzero while connected; formerly zero padding */
} wifi_net_pub_t;
_Static_assert(sizeof(wifi_net_pub_t) == 37, "sys_netcfg(2) ABI");

int iwl_wifi_present(void);                          /* initialized AX200, not carrier */
int iwl_wifi_list(wifi_net_pub_t *out, int max);     /* snapshot of last completed scan */

/* Process context only. All three operations return -1 if unavailable, -5 if
 * the radio is busy, -3 on a driver/firmware failure. Rescan returns the new
 * count, or -5 while associated (no background scans). Connect returns 0 on
 * association, -2 for an unknown SSID, -4 for invalid passphrase length.
 * A prepared station can currently only rejoin its original BSSID/channel. */
int iwl_wifi_connect(const char *ssid,const char *pass,uint8_t pass_len);
int iwl_wifi_rescan(void);

/* NET_ADMIN mutation at the syscall boundary, like connect. Stop local data
 * traffic and clear association; -6 means the association changed. Pass the
 * tag returned by list, or zero to retry cleanup while down. On -3 the link is
 * still locally down; firmware cleanup is retried before the next operation.
 * Does not unregister eth0, affect a wired adapter, change IP configuration,
 * or imply that the AP has acknowledged our departure. */
int iwl_wifi_disconnect(uint8_t association);

#endif /* IWL_AX200_H */
