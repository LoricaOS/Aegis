# Shared AArch64 build. The including Makefile chooses its boot sources,
# kernel name, linker script, build directory and default goal.

CC      = aarch64-linux-gnu-gcc
LD      = aarch64-linux-gnu-ld
NM      = aarch64-linux-gnu-nm
OBJCOPY = aarch64-linux-gnu-objcopy

include tools/version.mk

GCC_INCLUDE := $(shell $(CC) -print-file-name=include)
CFLAGS = \
    -ffreestanding -nostdlib -nostdinc \
    -isystem $(GCC_INCLUDE) \
    -march=armv8-a \
    -mgeneral-regs-only \
    -mno-outline-atomics \
    -fno-pie -fno-pic \
    -fno-stack-protector \
    -fno-omit-frame-pointer \
    -O2 -fno-strict-aliasing \
    -g \
    -Wall -Wextra -Werror \
    -DAEGIS_VERSION=\"$(AEGIS_VERSION)\" \
    -Ikernel/arch/arm64 -Ikernel/core -Ikernel/cap -Ikernel/mm \
    -Ikernel/sched -Ikernel/proc -Ikernel/syscall -Ikernel/fs \
    -Ikernel/tty -Ikernel/signal -Ikernel/drivers -Ikernel/net \
    $(BOOT_CFLAGS) $(EXTRA_CFLAGS)

LDFLAGS = -T $(LINKER_SCRIPT) -nostdlib

# Use the same Kconfig selection as x86 for both the Make source filters
# and the C preprocessor. BUILD can point at a separate ARM object tree.
AUTOCONF_H  := build/generated/autoconf.h
AUTOCONF_MK := build/auto.conf
CFLAGS += -include $(AUTOCONF_H)
ifneq ($(filter-out clean distclean %config version,$(or $(MAKECMDGOALS),all)),)
include $(AUTOCONF_MK)
endif

$(AUTOCONF_MK): $(wildcard .config) Kconfig
	@$(MAKE) --no-print-directory -f Makefile BUILD=build syncconfig

$(AUTOCONF_H): $(AUTOCONF_MK)
	@test -f $@ || $(MAKE) --no-print-directory -f Makefile BUILD=build syncconfig

ARCH_SRCS += \
    kernel/arch/arm64/arch.c \
    kernel/arch/arm64/arch_mm.c \
    kernel/arch/arm64/vmm.c \
    kernel/arch/arm64/traps.c \
    kernel/arch/arm64/gic.c \
    kernel/arch/arm64/gic_v2.c \
    kernel/arch/arm64/timer.c \
    kernel/arch/arm64/uart_pl011.c \
    kernel/arch/arm64/poll_sources.c \
    kernel/arch/arm64/pcie.c \
    kernel/arch/arm64/fdt.c \
    kernel/arch/arm64/smp.c \
    kernel/arch/arm64/stubs.c

ARCH_ASMS += \
    kernel/drivers/horizon.S \
    kernel/arch/arm64/vectors.S \
    kernel/arch/arm64/ctx_switch.S \
    kernel/arch/arm64/proc_enter.S \
    kernel/arch/arm64/uaccess.S \
    kernel/arch/arm64/ap_boot.S

SHARED_SRCS += \
    kernel/core/printk.c kernel/core/random.c kernel/core/wall_clock.c \
    kernel/core/poll.c kernel/core/ksym.c kernel/core/trace.c \
    kernel/core/lockrank.c kernel/cap/cap.c kernel/cap/cap_policy.c \
    kernel/mm/pmm.c kernel/mm/kva.c kernel/mm/kva_test.c kernel/mm/vma.c \
    kernel/lib/va_freelist.c kernel/lib/string.c \
    kernel/sched/sched.c kernel/sched/waitq.c \
    kernel/signal/signal.c \
    kernel/tty/tty.c kernel/tty/pty.c \
    kernel/fs/fd_table.c kernel/fs/vfs.c kernel/fs/dev_table.c \
    kernel/fs/console.c kernel/fs/kbd_vfs.c kernel/fs/pipe.c \
    kernel/fs/blkdev.c kernel/fs/gpt.c kernel/fs/cryptroot.c kernel/fs/cryptroot_crypto.c \
    kernel/fs/ext2.c kernel/fs/ext2_cache.c kernel/fs/ext2_dir.c \
    kernel/fs/ext2_vfs.c kernel/fs/ext2_ops.c kernel/fs/disk_mount.c kernel/fs/fat_volume.c \
    kernel/fs/ext4.c kernel/fs/journal.c kernel/fs/exfat.c \
    kernel/fs/ramfs.c kernel/fs/procfs.c \
    kernel/fs/memfd.c kernel/fs/eventfd.c \
    kernel/fs/mount.c \
    kernel/drivers/fb.c kernel/drivers/ramdisk.c \
    kernel/drivers/virtio_core.c kernel/drivers/virtio_pci.c \
    kernel/drivers/virtio_mmio.c kernel/drivers/virtqueue.c \
    kernel/drivers/virtio_blk.c kernel/drivers/virtio_input.c \
    kernel/drivers/virtio_gpu.c kernel/drivers/virtio_net.c kernel/drivers/virtio_rng.c \
    kernel/drivers/usb_mouse.c \
    kernel/drivers/xhci.c kernel/drivers/usb_hid.c \
    kernel/net/netdev.c kernel/net/eth.c kernel/net/ip.c kernel/net/ipv6.c \
    kernel/net/udp.c kernel/net/tcp.c kernel/net/socket.c \
    kernel/net/unix_socket.c kernel/net/epoll.c \
    kernel/syscall/syscall.c kernel/syscall/sys_io.c \
    kernel/syscall/sys_memory.c kernel/syscall/sys_process.c \
    kernel/syscall/sys_exec.c kernel/syscall/sys_identity.c \
    kernel/syscall/sys_hostname.c kernel/syscall/sys_adminconf.c \
    kernel/syscall/sys_cap.c kernel/syscall/sys_time.c \
    kernel/syscall/sys_file.c kernel/syscall/sys_dir.c \
    kernel/syscall/sys_mount.c \
    kernel/syscall/sys_meta.c kernel/syscall/sys_signal.c \
    kernel/syscall/sys_socket.c kernel/syscall/sys_poll.c \
    kernel/syscall/sys_random.c \
    kernel/syscall/sys_disk.c kernel/syscall/futex.c \
    kernel/syscall/fd_waitq.c kernel/syscall/uaccess_check.c \
    kernel/proc/proc.c kernel/proc/elf.c \
    kernel/arch/arm64/main.c

ifeq ($(CONFIG_KERNEL_TESTS),y)
SHARED_SRCS += kernel/fs/poll_test.c
endif

# Keep the filters and the fallback implementations in sync for both
# entry paths. Core code still calls some hooks when a driver is off.
# Networking: the stack, the socket syscall, and every NIC (useless without it).
ifneq ($(CONFIG_NET),y)
SHARED_SRCS := $(filter-out \
    kernel/net/netdev.c kernel/net/eth.c kernel/net/ip.c kernel/net/ipv6.c kernel/net/udp.c \
    kernel/net/tcp.c kernel/net/socket.c kernel/net/unix_socket.c \
    kernel/syscall/sys_socket.c kernel/drivers/virtio_net.c, $(SHARED_SRCS))
SHARED_SRCS += kernel/net/net_stub.c
endif

# VirtIO transport + per-device knobs; virtio_stub.c covers whatever is dropped.
SHARED_SRCS += kernel/drivers/virtio_stub.c
SHARED_SRCS := $(filter-out \
    $(if $(CONFIG_VIRTIO),,kernel/drivers/virtio_core.c kernel/drivers/virtio_pci.c \
                           kernel/drivers/virtio_mmio.c kernel/drivers/virtqueue.c) \
    $(if $(CONFIG_VIRTIO_BLK),,kernel/drivers/virtio_blk.c) \
    $(if $(CONFIG_VIRTIO_GPU),,kernel/drivers/virtio_gpu.c) \
    $(if $(CONFIG_VIRTIO_INPUT),,kernel/drivers/virtio_input.c) \
    $(if $(CONFIG_VIRTIO_RNG),,kernel/drivers/virtio_rng.c) \
    $(if $(CONFIG_VIRTIO_NET),,kernel/drivers/virtio_net.c) \
    , $(SHARED_SRCS))

# Exactly one backend provides g_rootfs — ext2, else FAT, else nullfs.
ifneq ($(CONFIG_FS_EXT2),y)
SHARED_SRCS := $(filter-out kernel/fs/ext2.c kernel/fs/ext2_cache.c \
    kernel/fs/ext2_dir.c kernel/fs/ext2_vfs.c kernel/fs/ext2_ops.c kernel/fs/disk_mount.c \
    kernel/fs/fat_volume.c kernel/fs/ext4.c kernel/fs/journal.c kernel/fs/exfat.c, $(SHARED_SRCS))
ifeq ($(CONFIG_FS_FAT),y)
SHARED_SRCS += kernel/fs/fat.c
else
SHARED_SRCS += kernel/fs/nullfs.c
endif
endif

# USB / xHCI.
ifneq ($(CONFIG_USB),y)
SHARED_SRCS := $(filter-out kernel/drivers/xhci.c kernel/drivers/usb_hid.c \
    kernel/drivers/usb_mouse.c, $(SHARED_SRCS))
# usb_stub.c supplies g_mouse_waiters / mouse_poll / mouse_has_data, which the
# mouse VFS node references unconditionally — same role virtio_stub/net_stub
# play for their subsystems.
SHARED_SRCS += kernel/drivers/usb_stub.c
endif

# UBSAN=1 — Undefined Behavior Sanitizer (aarch64). Same curated check set and
# rationale as the x86 Makefile: high-signal arithmetic/indexing UB only, not the
# full -fsanitize=undefined (whose alignment/object-size checks are kernel noise).
# The runtime (ubsan.c) is built WITHOUT the sanitizer via a
# dedicated rule below; ubsan_test.c stays instrumented for the `ubsantest` cmdline.
ifeq ($(UBSAN),1)
UBSAN_CHECKS = shift,signed-integer-overflow,integer-divide-by-zero,bounds,unreachable,vla-bound,nonnull-attribute,returns-nonnull-attribute,pointer-overflow
UBSAN_CFLAGS = -fsanitize=$(UBSAN_CHECKS) -fsanitize-recover=undefined
CFLAGS      += $(UBSAN_CFLAGS) -DUBSAN=1
SHARED_SRCS += kernel/mm/ubsan.c kernel/mm/ubsan_test.c
endif

C_OBJS   = $(patsubst kernel/%.c,$(BUILD)/%.o,$(ARCH_SRCS) $(SHARED_SRCS))
ASM_OBJS = $(patsubst kernel/%.S,$(BUILD)/%.o,$(ARCH_ASMS))
ALL_OBJS = $(ASM_OBJS) $(C_OBJS)

include tools/kernel-link.mk
-include $(ALL_OBJS:.o=.d)

$(BUILD)/%.o: kernel/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

# The UBSAN runtime must not instrument itself (its report path touches memory;
# self-instrumentation risks recursion — guarded, but not instrumenting is cleaner).
$(BUILD)/mm/ubsan.o: kernel/mm/ubsan.c
	@mkdir -p $(dir $@)
	$(CC) $(filter-out $(UBSAN_CFLAGS),$(CFLAGS)) -MMD -MP -c $< -o $@

$(BUILD)/drivers/horizon.o: $(wildcard assets/horizon/compiled/*.bin)

$(BUILD)/%.o: kernel/%.S
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

.PHONY: clean
clean:
	rm -rf $(BUILD)
