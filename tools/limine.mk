# Both architectures use the same pinned release. Fetch once even if several
# ISO targets need a missing file in a parallel build.
LIMINE_DIR = tools/limine
LIMINE_STAMP := $(LIMINE_DIR)/.fetched
LIMINE_BOOT := $(addprefix $(LIMINE_DIR)/,limine-uefi-cd.bin $(LIMINE_BIOS_FILES))
LIMINE_EFI := $(addprefix $(LIMINE_DIR)/,$(LIMINE_EFI_FILES))
LIMINE_HOST := $(addprefix $(LIMINE_DIR)/,$(LIMINE_HOST_FILES))
LIMINE_INPUTS := $(LIMINE_BOOT) $(LIMINE_EFI) $(LIMINE_HOST)

ifneq ($(filter-out $(wildcard $(LIMINE_INPUTS)),$(LIMINE_INPUTS)),)
$(LIMINE_STAMP): FORCE
endif
$(LIMINE_STAMP): tools/fetch-limine.sh $(LIMINE_DIR)/VERSION
	sh tools/fetch-limine.sh
	@touch $@
$(LIMINE_INPUTS): | $(LIMINE_STAMP)

# A new fetch replaces the entire set. Local edits to a single staged file
# also invalidate its consumers without fetching again.
LIMINE_MEDIA := $(LIMINE_STAMP) $(LIMINE_BOOT) $(LIMINE_EFI) tools/limine.mk
