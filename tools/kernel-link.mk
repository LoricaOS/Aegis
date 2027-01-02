# The object list exceeds stsh's command-line limit on self-hosted builds.
# GNU make 4 writes it directly. GNU make 3 on macOS has no file function.
BUILD_FLAGS := $(BUILD)/.build-flags
OBJECT_LIST := $(BUILD)/objs.rsp
.PHONY: FORCE
FORCE:
$(BUILD):
	@mkdir -p $@

# Refresh only when the content changes. This also handles a removed
# PRERELEASE, a change in the set of objects, or switching off a sanitizer.
$(OBJECT_LIST) $(BUILD_FLAGS): FORCE | $(BUILD)
ifeq ($(filter 3.%,$(MAKE_VERSION)),)
	$(file >$@.tmp,$(contents))
else
	@echo '$(contents)' > $@.tmp
endif
	@if diff $@.tmp $@ >/dev/null 2>&1; then rm -f $@.tmp; else mv $@.tmp $@; fi
$(OBJECT_LIST): contents = $(ALL_OBJS)
$(BUILD_FLAGS): contents = $(CC) $(CFLAGS) $(AS) $(ASFLAGS) $(LD) $(LDFLAGS) $(NM) $(OBJCOPY)

$(ALL_OBJS): $(VERSION_INPUTS) $(AUTOCONF_H) $(BUILD_FLAGS)

# The linker scripts place .text before the generated read-only table, so
# function addresses from the first pass stay valid in the final kernel.
$(KERNEL_ELF): $(ALL_OBJS) $(OBJECT_LIST) $(LINKER_SCRIPT) tools/kernel-link.mk tools/gen-ksyms.sh kernel/core/ksym.h
	$(LD) $(LDFLAGS) -o $@.tmp @$(OBJECT_LIST)
	NM=$(NM) $(SHELL) tools/gen-ksyms.sh $@.tmp > $(BUILD)/ksyms.c
	$(CC) $(CFLAGS) -c $(BUILD)/ksyms.c -o $(BUILD)/ksyms.o
	$(LD) $(LDFLAGS) -o $@ @$(OBJECT_LIST) $(BUILD)/ksyms.o
	@rm -f $@.tmp
