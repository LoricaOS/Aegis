# Freestanding guest programs use the kernel cross toolchain and native ABI.
# Keep them independent of the host ISA, C library and kernel compile flags.
MKE2FS ?= mke2fs
USER_CFLAGS = -ffreestanding -nostdlib -static -fno-pie -no-pie \
              -fno-stack-protector -O2 $(TEST_ARCH_FLAGS)
TEST_PROGRAMS := $(BUILD)/test-init $(BUILD)/test-exectgt
GUEST_PROGRAMS := $(TEST_PROGRAMS) $(BUILD)/test-runtime $(BUILD)/test-file_fault_guest

-include $(addsuffix .d,$(GUEST_PROGRAMS))
$(GUEST_PROGRAMS): $(BUILD)/test-%: test/%.c tools/test-rootfs.mk $(firstword $(MAKEFILE_LIST)) $(BUILD_FLAGS)
	@mkdir -p $(@D)
	$(CC) $(USER_CFLAGS) -MMD -MP -MF $@.d -MT $@ -e _start -o $@ $<

# Populate ext2 at creation time. A failed copy or image build leaves the
# previous disk untouched. The virtio-blk test uses the same files on 16 MiB.
$(BUILD)/test-rootfs.img $(BUILD)/runtime-rootfs.img: TEST_LABEL = aegis-test
$(BUILD)/test-rootfs.img $(BUILD)/runtime-rootfs.img: TEST_BLOCKS = 1024
$(BUILD)/vblk-test.img: TEST_LABEL = aegis-vblk
$(BUILD)/vblk-test.img: TEST_BLOCKS = 4096
$(BUILD)/test-rootfs.img $(BUILD)/vblk-test.img: $(TEST_PROGRAMS) test/exectest.caps
$(BUILD)/runtime-rootfs.img: $(BUILD)/test-runtime $(BUILD)/test-exectgt test/runtime.caps
$(BUILD)/test-rootfs.img $(BUILD)/vblk-test.img $(BUILD)/runtime-rootfs.img: tools/test-rootfs.mk
	@set -eu; tmp=$$(mktemp -d "$@.XXXXXXXX"); trap 'rm -rf "$$tmp"' EXIT; \
	    mkdir -p "$$tmp/root/bin" "$$tmp/root/sbin" "$$tmp/root/apps" "$$tmp/root/etc/aegis/caps.d"; \
	    cp $(filter $(BUILD)/test-init $(BUILD)/test-runtime,$^) "$$tmp/root/bin/vigil"; \
	    cp $(BUILD)/test-exectgt "$$tmp/root/bin/exectest"; \
	    cp $(filter %.caps,$^) "$$tmp/root/etc/aegis/caps.d/exectest"; \
	    $(MKE2FS) -q -F -t ext2 -b 4096 -L $(TEST_LABEL) -d "$$tmp/root" \
	        "$$tmp/disk.img" $(TEST_BLOCKS); \
	    mv "$$tmp/disk.img" "$@"
