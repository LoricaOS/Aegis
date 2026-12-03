#include "startup.h"
#include "arch.h"
#include "vmm.h"
#include "random.h"

int
proc_initial_stack(uint64_t root, const elf_load_result_t *elf,
                   const elf_load_result_t *interp,
                   uint64_t base, uint64_t top, uint64_t *sp_out)
{
    if (!root || !elf || !sp_out || base >= top || top > USER_ADDR_MAX ||
        (top & 15) || top - base < 512 || !elf->phdr_count || elf->phdr_count > 64)
        return -1;
    static const char name[] = "-init";
    uint64_t name_va = top - sizeof(name), random_va = name_va - 16;
    uint64_t sp = proc_stack_pointer((random_va & ~7ULL) - 30 * 8);
    if (sp < base) return -1;
    for (uint64_t va = sp & ~4095ULL; va < top; va += 4096) {
        uint64_t pte = vmm_pte_of_user_raw(root, va);
        if ((pte & (VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE)) !=
            (VMM_FLAG_PRESENT | VMM_FLAG_USER | VMM_FLAG_WRITABLE)) return -1;
    }
    uint8_t bytes[16];
    if (random_get_bytes(bytes, sizeof(bytes))) return -1;
    uint64_t words[] = {
        1, name_va, 0, 0, /* argc, argv[0], argv NULL, empty envp */
        3, elf->phdr_va, 4, 56, 5, elf->phdr_count, 6, 4096,
        7, interp ? interp->base : 0, 9, elf->entry,
        11, 0, 12, 0, 13, 0, 14, 0, 23, 0, /* uid/euid/gid/egid/secure */
        25, random_va, 0, 0,
    };
    _Static_assert(sizeof(words) == 30 * 8, "initial auxv size changed");
    vmm_write_user_bytes(root, name_va, name, sizeof(name));
    vmm_write_user_bytes(root, random_va, bytes, sizeof(bytes));
    vmm_write_user_bytes(root, sp, words, sizeof(words));
    volatile uint8_t *wipe = bytes;
    for (unsigned i = 0; i < sizeof(bytes); i++) wipe[i] = 0;
    *sp_out = sp;
    return 0;
}
