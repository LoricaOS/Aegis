# Explicit diagnostic ELF, installed only into the disposable mounted RAM copy.
.PHONY: suite-layout
suite-layout: $(USER_DIR)/suite_layout.h
$(USER_DIR)/suite.o: test/apple_suite_user.c kernel/cap/cap.h
	mkdir -p $(USER_DIR)
	aarch64-linux-gnu-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -ffreestanding -nostdlib -fno-pie -fno-stack-protector -mgeneral-regs-only $(if $(filter 1,$(APPLE_RUNTIME)),-DAPPLE_RUNTIME_CHECKPOINT=1) $(if $(filter 1,$(APPLE_SHELL)),-DAPPLE_SHELL_CHECKPOINT=1) -c $< -o $@
$(USER_DIR)/runtime_spin.o: test/apple_runtime_spin.S
	mkdir -p $(USER_DIR)
	aarch64-linux-gnu-gcc -c $< -o $@
$(USER_DIR)/shell.o: test/apple_shell_user.c kernel/tty/tty.h
	mkdir -p $(USER_DIR)
	aarch64-linux-gnu-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -ffreestanding -nostdlib -fno-pie -fno-stack-protector -mgeneral-regs-only $(if $(filter 1,$(APPLE_INTERACTIVE)),-DAPPLE_INTERACTIVE_CHECKPOINT=1) -c $< -o $@
$(USER_DIR)/suite.elf: $(USER_DIR)/suite.o $(if $(filter 1,$(APPLE_RUNTIME)),$(USER_DIR)/runtime_spin.o) $(if $(filter 1,$(APPLE_SHELL)),$(USER_DIR)/shell.o)
	aarch64-linux-gnu-ld -static -e _start -Ttext=0x400000 $^ -o $@
$(USER_DIR)/suite_layout.h: $(USER_DIR)/suite.elf
	printf '#define APPLE_SUITE_ELF_PATH "$(USER_DIR)/suite.elf"\n' > $@
