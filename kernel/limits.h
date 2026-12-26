#ifndef AEGIS_LIMITS_H
#define AEGIS_LIMITS_H

/* Shared kernel limits. When resizing static pools, check the image and
 * BSS budget in tools/linker.ld. The assertions in proc.c and pipe.c
 * also constrain the size of a PCB and a pipe respectively. */

/* Fork, clone and spawn check the global process count. Fork and clone
 * also count the parent's direct children, including unreaped zombies
 * and excluding the parent's own threads. See sys_process.c. */
#define AEGIS_MAX_PROCESSES   512
#define AEGIS_MAX_CHILDREN_PER_PROC 128

/* Descriptor tables are allocated separately from the PCB. */
#define AEGIS_PROC_MAX_FDS    256

/* TCP and Unix socket rings are allocated separately. The per-socket
 * SCM_RIGHTS queue and sendmsg scratch arrays both scale with the
 * maximum number of descriptors passed in one message. */
#define AEGIS_TCP_MAX_CONNS   128
#define AEGIS_SOCK_TABLE_SIZE 128
#define AEGIS_UNIX_SOCK_MAX   128
#define AEGIS_UNIX_PASSED_FD_MAX  32

/* Global futex waiter pool. */
#define AEGIS_FUTEX_MAX_WAIT  256

#define AEGIS_PAGE_SIZE       4096UL

/* Shared by CPU discovery and per-CPU tables. */
#ifdef CONFIG_MAX_CPUS
#define AEGIS_MAX_CPUS        CONFIG_MAX_CPUS
#else
#define AEGIS_MAX_CPUS        1024
#endif

#define AEGIS_STACK_PAGES     4
#define AEGIS_STACK_SIZE      (AEGIS_STACK_PAGES * AEGIS_PAGE_SIZE)

/* Init, exec and spawn eagerly map a 1 MiB user stack. Smaller stacks
 * overflowed in recursive parsing and nested shell pipelines during
 * self-hosted builds. */
#define AEGIS_USER_STACK_TOP    0x7FFFFFFF000ULL
#define AEGIS_USER_STACK_PAGES  256ULL
#define AEGIS_USER_STACK_BASE   (AEGIS_USER_STACK_TOP - AEGIS_USER_STACK_PAGES * AEGIS_PAGE_SIZE)

#endif /* AEGIS_LIMITS_H */
