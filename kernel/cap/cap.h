#ifndef CAP_H
#define CAP_H

#include <stdint.h>

/* cap_slot_t — one entry in a per-process capability table.
 * kind == CAP_KIND_NULL means the slot is empty.
 * Laid out as #[repr(C)] in Rust; size = 8 bytes. */
typedef struct {
    uint32_t kind;    /* CAP_KIND_* */
    uint32_t rights;  /* CAP_RIGHTS_* bitfield */
} cap_slot_t;

#define CAP_TABLE_SIZE   64u

/* Capability kinds */
#define CAP_KIND_NULL      0u   /* empty slot */
#define CAP_KIND_VFS_OPEN  1u   /* permission to call sys_open */
#define CAP_KIND_VFS_WRITE 2u   /* permission to call sys_write */
#define CAP_KIND_VFS_READ  3u   /* permission to call sys_read */
#define CAP_KIND_AUTH      4u   /* may open /etc/shadow for reading */
#define CAP_KIND_CAP_GRANT 5u   /* may delegate caps to child processes (reserved) */
#define CAP_KIND_SETUID    6u   /* may call sys_setuid / sys_setgid */
#define CAP_KIND_NET_SOCKET 7u   /* may call sys_socket / socket syscalls */
#define CAP_KIND_NET_ADMIN  8u   /* may call sys_netcfg (set IP/mask/gw) */
#define CAP_KIND_THREAD_CREATE 9u /* may call clone(CLONE_VM) */
#define CAP_KIND_PROC_READ  10u  /* may read /proc/[other-pid] */
#define CAP_KIND_DISK_ADMIN 11u  /* may perform raw block device I/O */
#define CAP_KIND_FB         12u  /* may map framebuffer into userspace */
#define CAP_KIND_CAP_DELEGATE 13u  /* may restrict caps on spawn via cap_mask */
#define CAP_KIND_CAP_QUERY    14u  /* may introspect any process's capability set */
#define CAP_KIND_IPC          15u  /* may create AF_UNIX sockets and memfd objects */
#define CAP_KIND_POWER        16u  /* may call sys_reboot (shutdown/reboot) */
#define CAP_KIND_INSTALL      17u  /* may mutate /apps and /etc/aegis (herald package manager) */
#define CAP_KIND_NET_LISTEN   18u  /* may bind/listen on a privileged TCP port (<1024) */
#define CAP_KIND_ADMIN_AUTH   19u  /* may call sys_admin_session to ELEVATE a session to an admin
                                    * session (sudo-style). Held ONLY by /bin/login, which verifies
                                    * the separate admin credential first (reusing its libauth/crypt
                                    * machinery, like login + CAP_KIND_AUTH). The shell delegates to
                                    * login -elevate; no shell holds this cap. */
#define CAP_KIND_MOUNT        20u  /* may call sys_mount / sys_umount (attach a
                                    * filesystem into the /mnt tree). A distinct,
                                    * least-authority cap: mounting a tmpfs must
                                    * not require raw-disk (DISK_ADMIN) rights. */
#define CAP_KIND_IPC_BIND     21u  /* may claim a named AF_UNIX service endpoint */
#define CAP_KIND_AUDIO_CONTROL 22u /* may mutate global audio volume/playback */
#define CAP_KIND_TIME         23u  /* may set the global realtime clock */
#define CAP_KIND_VOLUME       24u  /* published data mounts only, never raw media */

/* sys_admin_session (517) legacy selectors. Unknown values fail with EINVAL.
 * Do not extend 517 with a SELF selector: older kernels treat EVERY nonzero
 * selector as PARENT. A new caller must never elevate a parent by accident. */
#define AEGIS_ADMIN_SESSION_DROP   0u
#define AEGIS_ADMIN_SESSION_PARENT 1u

/* sys_admin_self (521), no arguments. Old kernels return ENOSYS, without
 * changing authority. SELF is credential issuance, not session delegation:
 * requires live ADMIN_AUTH WRITE, authenticated binding 0/0 AND uid/gid 0/0,
 * no persistent cap ceiling, no authority transaction and no live sibling
 * in the thread group. Trusted login checks the credential/operation allowlist
 * and execs in the SAME process; independent children gain no session state. */
#define AEGIS_SYS_ADMIN_SELF       521u

/* CAP_KIND_MAX — highest DEFINED capability kind. Used to reject undefined kinds
 * (e.g. the sys_spawn cap_mask delegation path) without hardcoding a specific
 * kind that goes stale when a new one is added. MUST be bumped whenever a
 * CAP_KIND_* above is added — a stale bound silently makes the newest cap
 * undelegatable (exactly the bug that left NET_LISTEN undelegatable when the
 * check still read `> CAP_KIND_INSTALL`). Also add a name to cap_policy.c's
 * table (the _Static_assert there lists every kind 1..MAX). */
#define CAP_KIND_MAX          CAP_KIND_VOLUME

/* Compile-time invariants for the cap-kind space (T4 cap-enum guards). These
 * turn the prose contract above into build errors:
 *   - CAP_KIND_NULL must be 0: empty-slot detection (slot.kind == 0) relies on
 *     it throughout cap.c / cap_policy.c.
 *   - CAP_KIND_MAX must stay within the cap table so a kind value is always a
 *     sane, addressable identifier and the delegation range check is bounded.
 * The companion coverage assert lives in cap_policy.c (cap_name_to_kind): it
 * forces the policy-name table to list every kind 1..CAP_KIND_MAX, so adding a
 * CAP_KIND_* without bumping CAP_KIND_MAX — or without giving it a policy name —
 * fails the build instead of silently mis-granting at runtime. */
_Static_assert(CAP_KIND_NULL == 0u,
               "CAP_KIND_NULL must be 0 — empty-slot detection depends on it");
_Static_assert(CAP_KIND_MAX < CAP_TABLE_SIZE,
               "CAP_KIND_MAX must stay below CAP_TABLE_SIZE");

/* Policy tiers — controls when caps from /etc/aegis/caps.d/ are granted.
 * NOTE: CAP_KIND_INSTALL and CAP_KIND_DISK_ADMIN are special-cased in
 * cap_apply_policy — even at ADMIN tier they are granted only for an ADMIN
 * SESSION (proc->admin_session, set by the sudo-style stsh `admin` flow /
 * `login -elevate`), not mere login. DISK_ADMIN (raw whole-disk I/O) is gated
 * because it bypasses every fs-layer defense. See cap_apply_policy(). */
#define CAP_TIER_SERVICE  1u  /* granted unconditionally at exec */
#define CAP_TIER_ADMIN    2u  /* granted only if proc->authenticated */
#define CAP_TIER_FIRSTBOOT 3u /* granted ONLY while the system is unconfigured
                               * (g_first_boot) — the first-boot exception. Lets
                               * the "Configure LoricaOS" setup program hold
                               * INSTALL+AUTH to write the /etc/aegis tree
                               * (admin credential, autologin, the configured
                               * marker) before any admin session can exist. The
                               * marker it writes flips g_first_boot off next
                               * boot, so the grant is one-shot and self-closing.
                               * Only the configure binary declares this tier. */

/* g_first_boot — set at boot (kernel_main, after ext2 mount) when the
 * first-boot marker /etc/aegis/configured is absent; drives CAP_TIER_FIRSTBOOT.
 * Once the marker exists, subsequent boots leave this 0 and the exception is
 * gone. Defined in cap_policy.c. */
extern int g_first_boot;

/* Maximum caps per policy entry and max policy entries */
#define CAP_POLICY_MAX_CAPS    16u
#define CAP_POLICY_MAX_ENTRIES 64u   /* must exceed the caps.d file count (was 32; the
                                      * desktop rootfs ships ~40 → the tail was silently
                                      * dropped, so netman/editor/… lost their caps) */

/* One capability in a policy entry */
typedef struct {
    uint32_t kind;    /* CAP_KIND_* */
    uint32_t rights;  /* CAP_RIGHTS_* */
    uint32_t tier;    /* CAP_TIER_SERVICE or CAP_TIER_ADMIN */
} cap_policy_cap_t;

/* A single policy entry — maps a binary basename to its caps */
typedef struct {
    char             name[64];  /* binary basename, e.g. "httpd" */
    cap_policy_cap_t caps[CAP_POLICY_MAX_CAPS];
    uint32_t         count;     /* number of valid caps[] entries */
} cap_policy_entry_t;

/* Load all policy files from /etc/aegis/caps.d/ at boot.
 * Must be called after vfs_init() + console_init(). */
void cap_policy_load(void);

/* Detect the first-boot state (presence of /etc/aegis/configured) and set
 * g_first_boot. Call once at boot after the root fs is mounted. */
void cap_policy_detect_first_boot(void);

/* Look up the policy for a binary by full exe_path.
 * Extracts basename (everything after last '/') and compares.
 * Copies a stable entry to out (optional). Returns 1 if found, 0 otherwise. */
int cap_policy_lookup(const char *exe_path, cap_policy_entry_t *out);

/* True iff the first-boot exception is live (g_first_boot) AND this binary's
 * policy declares a firstboot-tier cap — i.e. this exec is the anchored setup
 * program running on an unconfigured system. The caller grants it an
 * admin_session so it can seed the account DB (/etc/passwd, /etc/group) and the
 * /etc/aegis tree, which are otherwise admin_session-gated and there is no admin
 * to elevate yet. Bounded: g_first_boot is one-shot (the marker the setup writes
 * flips it off), and only caps.d/configure declares the firstboot tier. */
int cap_policy_is_firstboot(const char *exe_path);

/* cap_apply_policy — reset `caps` (CAP_TABLE_SIZE slots) and grant the baseline
 * caps plus the per-binary policy caps for `path` (SERVICE-tier always,
 * ADMIN-tier only when `authenticated`, EXCEPT CAP_KIND_INSTALL and
 * CAP_KIND_DISK_ADMIN which require `admin_session` — the sudo-style elevated
 * session). The single source of truth
 * used by execve, sys_spawn, and proc_spawn. */
void cap_apply_policy(cap_slot_t *caps, const char *path, int authenticated,
                      int admin_session);

/* Returns 1 if `path` is under the install-protected trees
 * (/apps/ or /etc/aegis/), else 0. */
int cap_path_is_protected(const char *path);

/* A spawn cap_mask installs an exec-persistent attenuation ceiling. The
 * compact ceiling is indexed by CAP_KIND_* and stores the maximum rights that
 * future policy derivations may retain for each kind. */
void cap_ceiling_from_table(uint32_t ceiling[CAP_KIND_MAX + 1u],
                            const cap_slot_t *caps);
void cap_apply_ceiling(cap_slot_t *caps,
                       const uint32_t ceiling[CAP_KIND_MAX + 1u]);

/* cap_anchor_audit — boot-time check that every trusted-for-granting anchor is
 * also install-protected (anchor ⊆ protected). WARNs (never panics) on drift.
 * MUST be called after ext2 mount + ext2_anchors_reload() so the protected
 * inode set is populated. */
void cap_anchor_audit(void);

/* Capability rights (bitfield) */
#define CAP_RIGHTS_READ   (1u << 0)
#define CAP_RIGHTS_WRITE  (1u << 1)
#define CAP_RIGHTS_EXEC   (1u << 2)

/* ENOCAP — Aegis-internal name for "no matching capability found".
 * Aliased to EPERM (1) so cap-gate denials reach userspace as a real POSIX
 * errno (musl has no strerror for the old 130). Defined without the 'u' suffix
 * so that -ENOCAP is an unambiguous signed expression; callers test `>= 0` /
 * `!= 0`, never equality to a specific value. Single-sourced in aegis_errno.h. */
#include "../include/aegis_errno.h"

/* cap_init — initialize the capability subsystem.
 * Prints [CAP] OK line. Called from kernel_main before sched_init. */
void cap_init(void);

/* cap_grant — write (kind, rights) into the first empty slot of table[0..n).
 * Returns the slot index on success.
 * Returns -ENOCAP if all slots are occupied. */
int cap_grant(cap_slot_t *table, uint32_t n, uint32_t kind, uint32_t rights);

/* cap_check — return 0 if table[0..n) contains a slot with matching kind
 * and at least the requested rights; return -ENOCAP otherwise. */
int cap_check(const cap_slot_t *table, uint32_t n, uint32_t kind, uint32_t rights);

#endif /* CAP_H */
