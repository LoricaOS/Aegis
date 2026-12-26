/*
 * pcie_brcmstb.c — Broadcom STB PCIe root-complex driver (BCM2712 / Pi 5).
 *
 * The generic ECAM enumerator skips the Pi 5. For the optional pcie1
 * storage path, Aegis resets and trains the link, configures the bridge
 * and address windows, and registers the endpoint for the NVMe driver.
 * On pcie2 the firmware has already trained the link to RP1. The separate
 * pcie_rp1_map_window() path sets up access to RP1 regardless of storage.
 *
 * Reference drivers:
 *   - U-Boot's drivers/pci/pcie_brcmstb.c: the fullest real bare-metal-
 *     style bring-up sequence (reset -> SerDes -> PLL -> link-up poll) --
 *     this file's primary template, since like U-Boot, Aegis is the
 *     first owner and can't assume a prior stage trained the link.
 *   - Linux's drivers/pci/controller/pcie-brcmstb.c: register-offset
 *     ground truth (cross-checked every constant against this).
 *   - Zephyr's drivers/pcie/controller/pcie_brcmstb.c: setup for polled I/O.
 *   - Linux's drivers/reset/reset-brcmstb.c + reset-brcmstb-rescal.c:
 *     register layout for the two small reset controllers gating this
 *     root complex (no reset *framework* here, just their raw registers).
 */
#include "pcie.h"
#include "printk.h"
#include "kva.h"
#include "fdt.h"
#include <stdint.h>
#include <stddef.h>

/* This board's three brcm,bcm2712-pcie nodes, in DTB order (confirmed via
 * the real upstream bcm2712.dtsi/bcm2712-rpi-5-b.dts, not guessed):
 *   node_index 0 = pcie0 @ phys 0x10_00100000, x1, unused on this board
 *   node_index 1 = pcie1 @ phys 0x10_00110000, x1, THE NVME M.2 SLOT
 *   node_index 2 = pcie2 @ phys 0x10_00120000, x4, RP1
 */
#define PCIE_BRCMSTB_COMPAT   "brcm,bcm2712-pcie"
#define PCIE1_NODE_INDEX      1

/* --- Register offsets (BCM2712, cross-checked against all 3 reference
 * drivers' bcm2712/bcm7712 constants) --- */
#define PCIE_RC_CFG_VENDOR_SPECIFIC_REG1        0x0188
#define  VENDOR_REG1_ENDIAN_MODE_BAR2_MASK      0xc
#define PCIE_RC_CFG_PRIV1_ID_VAL3                0x043c
#define  ID_VAL3_CLASS_CODE_MASK                0xffffffUL
#define  BCM2712_CLASS_CODE                     0x060400UL /* PCI bridge */
#define PCIE_RC_DL_MDIO_ADDR                    0x1100
#define PCIE_RC_DL_MDIO_WR_DATA                 0x1104
#define  MDIO_DATA_DONE_MASK                    0x80000000UL
#define PCIE_RC_PL_PHY_CTL_15                   0x184c
#define  PHY_CTL_15_PM_CLK_PERIOD_MASK          0xff

#define PCIE_MISC_MISC_CTRL                     0x4008
#define  MISC_CTRL_SCB0_SIZE_MASK               0xf8000000UL
#define  MISC_CTRL_SCB0_SIZE_LSB                27
#define  MISC_CTRL_MAX_BURST_SIZE_MASK          0x300000UL
#define  MISC_CTRL_MAX_BURST_SIZE_128_2712      0x100000UL
#define  MISC_CTRL_RCB_MPS_MODE_MASK            0x400UL
#define  MISC_CTRL_SCB_ACCESS_EN_MASK           0x1000UL
#define  MISC_CTRL_CFG_READ_UR_MODE_MASK        0x2000UL
#define PCIE_MISC_RC_BAR1_CONFIG_LO              0x402c
#define PCIE_MISC_RC_BAR1_CONFIG_HI              0x4030
#define  RC_BAR_CONFIG_LO_SIZE_MASK              0x1f
#define PCIE_MISC_RC_BAR3_CONFIG_LO              0x403c
#define PCIE_MISC_UBUS_BAR1_CONFIG_REMAP         0x40ac
#define PCIE_MISC_UBUS_BAR1_CONFIG_REMAP_HI      0x40b0
#define  UBUS_BAR_CONFIG_REMAP_ENABLE_MASK        0x1UL
#define  UBUS_BAR_CONFIG_REMAP_LO_MASK             0xfffff000UL
#define  UBUS_BAR_CONFIG_REMAP_HI_MASK              0xffUL
#define PCIE_MISC_PCIE_CTRL                      0x4064
#define  PCIE_CTRL_PCIE_PERSTB_MASK               0x4UL
#define PCIE_MISC_PCIE_STATUS                    0x4068
#define  STATUS_PCIE_PHYLINKUP_MASK               0x10UL
#define  STATUS_PCIE_DL_ACTIVE_MASK                0x20UL
#define  STATUS_PCIE_PORT_MASK                     0x80UL
#define PCIE_MISC_UBUS_CTRL                      0x40a4
#define  UBUS_CTRL_REPLY_ERR_DIS_MASK              0x2000UL
#define  UBUS_CTRL_REPLY_DECERR_DIS_MASK          0x80000UL
#define PCIE_MISC_UBUS_TIMEOUT                   0x40a8
#define PCIE_MISC_RC_CONFIG_RETRY_TIMEOUT        0x405c
#define PCIE_MISC_AXI_READ_ERROR_DATA             0x4170
#define PCIE_MISC_HARD_DEBUG                     0x4304   /* bcm7712/bcm2712 table */
#define  HARD_DEBUG_SERDES_IDDQ_MASK              0x08000000UL
#define PCIE_EXT_CFG_DATA                        0x8000
#define PCIE_EXT_CFG_INDEX                       0x9000

/* Outbound (CPU -> PCIe) memory window registers (win 0 base; other wins
 * strided per the macros below). Offsets/masks cross-checked identical
 * across the Linux and Zephyr reference drivers. */
#define PCIE_MEM_WIN0_LO(w)          (0x400c + (w) * 8)
#define PCIE_MEM_WIN0_HI(w)          (0x4010 + (w) * 8)
#define PCIE_MEM_WIN0_BASE_LIMIT(w)  (0x4070 + (w) * 4)
#define  MEM_WIN0_BASE_LIMIT_BASE_MASK   0xfff0UL      /* base MB, bits 15:4  */
#define  MEM_WIN0_BASE_LIMIT_BASE_LSB    4
#define  MEM_WIN0_BASE_LIMIT_LIMIT_MASK  0xfff00000UL  /* limit MB, bits 31:20 */
#define  MEM_WIN0_BASE_LIMIT_LIMIT_LSB   20
#define PCIE_MEM_WIN0_BASE_HI(w)     (0x4080 + (w) * 8)
#define  MEM_WIN0_BASE_HI_BASE_MASK      0xffUL
#define PCIE_MEM_WIN0_LIMIT_HI(w)    (0x4084 + (w) * 8)
#define  MEM_WIN0_LIMIT_HI_LIMIT_MASK    0xffUL
#define  MEM_WIN0_HIGH_ADDR_SHIFT        12

/* Both pcie_rescal and bcm_reset live under the real DTB's `soc@107c000000`
 * node (compatible "simple-bus"), whose `ranges = <0x0 0x10 0x0
 * 0x80000000>` maps child address 0 to real CPU-physical 0x10_00000000 --
 * their own `reg` properties (0x119500, 0x1504318) are CHILD addresses,
 * not final physical ones. Missing this translation was this driver's
 * first real bug: rescal_deassert() timed out on the first hardware flash
 * because these two were pointed at the wrong (untranslated, and on this
 * board almost certainly unmapped/unrelated) physical addresses. The
 * pcie0/1/2 nodes themselves need no such fix -- they're 2-cell-addressed
 * children of the root node directly, already carrying the real 0x10_...
 * address in their own reg property (confirmed: this offset already
 * matched real hardware, since bring-up got as far as attempting
 * rescal). */
#define SOC_BUS_BASE             0x1000000000UL

/* bcm_reset (brcm,brcmstb-reset): bit-per-line, banked every 32 bits.
 * pcie1's bridge reset is bit 43 (bank 1, bit 11) -- confirmed via the
 * real DTB (`resets = <&pcie_rescal>, <&bcm_reset 43>` on the pcie1 node)
 * and Linux's drivers/reset/reset-brcmstb.c register layout. */
#define BCM_RESET_PHYS           (SOC_BUS_BASE + 0x1504318UL)
#define BCM_RESET_BANK_SIZE      0x18UL
#define BCM_RESET_SET            0x00UL
#define BCM_RESET_CLEAR          0x04UL
#define PCIE1_BRIDGE_RESET_ID    43
#define PCIE0_BRIDGE_RESET_ID    42   /* unused slot, but shares rescal below */
#define PCIE2_BRIDGE_RESET_ID    44   /* RP1 (x4) -- shares rescal below */

/* pcie_rescal (brcm,bcm7216-pcie-sata-rescal): single shared "kick and
 * poll" reset, id-less (#reset-cells = 0) -- confirmed via the real DTB
 * and Linux's drivers/reset/reset-brcmstb-rescal.c. */
#define RESCAL_PHYS              (SOC_BUS_BASE + 0x119500UL)
#define RESCAL_START             0x0UL
#define  RESCAL_START_BIT        0x1UL
#define RESCAL_STATUS            0x8UL
#define  RESCAL_STATUS_BIT       0x1UL

static volatile uint8_t *s_base;   /* KVA of pcie1's own 0x9310-byte BAR */
static volatile uint8_t *s_rescal;
static volatile uint8_t *s_bcm_reset;

static inline uint32_t r32(uint32_t off) { return *(volatile uint32_t *)(s_base + off); }
static inline void w32(uint32_t off, uint32_t v) { *(volatile uint32_t *)(s_base + off) = v; }

/* Real, calibrated delay off the ARM generic timer (CNTPCT_EL0/CNTFRQ_EL0)
 * -- always available regardless of GIC/timer_init state, unlike an
 * uncalibrated instruction-count busy loop (which this file's first
 * real-hardware flash showed gives an unreliable, likely far-too-short
 * "10us" in practice: rescal's poll loop reported "timed out" despite
 * every reference driver treating this as a routine ~100us-1ms wait). */
static void
busy_wait_us(uint32_t us)
{
    uint64_t freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    uint64_t start;
    __asm__ volatile("mrs %0, cntpct_el0" : "=r"(start));
    uint64_t target = start + (freq / 1000000UL) * us;
    uint64_t now;
    do {
        __asm__ volatile("mrs %0, cntpct_el0" : "=r"(now));
    } while (now < target);
}

static int
rescal_deassert(void)
{
    /* "Kick and poll" -- not a level-held reset: set START, wait for
     * STATUS to report done, then clear START. Matches Linux's
     * reset-brcmstb-rescal.c exactly (its only real operation, called
     * "reset" there, not assert/deassert). */
    volatile uint32_t *start  = (volatile uint32_t *)(s_rescal + RESCAL_START);
    volatile uint32_t *status = (volatile uint32_t *)(s_rescal + RESCAL_STATUS);

    /* DIAGNOSTIC (temporary): two prior real-hardware flashes both timed
     * out here (one before, one after fixing the soc-bus address
     * translation) with byte-identical output -- meaning neither attempt
     * actually told us WHERE it failed. Raw readbacks before touching the
     * sequence again, per advisor guidance, rather than guessing a third
     * time. */
    /* MMIO reads hoisted out of the pr_dbg arguments — see rp1.c. */
    uint32_t rescal_start_before  = *start;
    uint32_t rescal_status_before = *status;
    pr_dbg("[PCIE-BRCM] diag: rescal START(before)=0x%x STATUS(before)=0x%x\n",
           (unsigned)rescal_start_before, (unsigned)rescal_status_before);
    (void)rescal_start_before; (void)rescal_status_before;

    *start = *start | RESCAL_START_BIT;
    uint32_t start_after = *start;
    pr_dbg("[PCIE-BRCM] diag: rescal START(after-write)=0x%x\n", (unsigned)start_after);
    if (!(start_after & RESCAL_START_BIT))
        return -1;

    /* DIAGNOSTIC (temporary): 1ms (matching Linux/U-Boot's own budget)
     * consistently times out on real hardware. Extended to ~200ms with
     * periodic readouts to discriminate "genuinely needs more time than
     * upstream assumes" (STATUS would visibly move) from "never changes
     * no matter how long we wait" (a real precondition/config gap, likely
     * something firmware normally handles that this from-scratch native
     * path doesn't yet). */
    for (int i = 0; i < 2000; i++) {
        uint32_t s = *status;
        if (s & RESCAL_STATUS_BIT)
            break;
        if (i == 0 || i == 100 || i == 500 || i == 1000 || i == 1999)
            pr_dbg("[PCIE-BRCM] diag: rescal poll i=%d STATUS=0x%x\n", i, (unsigned)s);
        busy_wait_us(100);
    }
    uint32_t status_final = *status;
    pr_dbg("[PCIE-BRCM] diag: rescal STATUS(final)=0x%x\n", (unsigned)status_final);
    if (!(status_final & RESCAL_STATUS_BIT))
        return -1;

    *start = *start & ~RESCAL_START_BIT;
    return 0;
}

static void
bridge_reset_set_id(uint32_t reset_id, int assert)
{
    uint32_t bank = reset_id >> 5;
    uint32_t bit  = 1UL << (reset_id & 0x1f);
    uint32_t off  = (uint32_t)(bank * BCM_RESET_BANK_SIZE) +
                    (assert ? BCM_RESET_SET : BCM_RESET_CLEAR);
    *(volatile uint32_t *)(s_bcm_reset + off) = bit;
}

static void
bridge_reset_set(int assert)
{
    bridge_reset_set_id(PCIE1_BRIDGE_RESET_ID, assert);
}

static void
mdio_write(uint8_t port, uint8_t regad, uint16_t wrdata)
{
    uint32_t addr_pkt = ((uint32_t)0 << 20) | ((uint32_t)port << 16) | regad; /* cmd=write=0 */
    w32(PCIE_RC_DL_MDIO_ADDR, addr_pkt);
    r32(PCIE_RC_DL_MDIO_ADDR); /* per reference drivers: read-back before the data write */
    w32(PCIE_RC_DL_MDIO_WR_DATA, MDIO_DATA_DONE_MASK | wrdata);
    for (int i = 0; i < 20; i++) {
        if (!(r32(PCIE_RC_DL_MDIO_WR_DATA) & MDIO_DATA_DONE_MASK))
            return;
        busy_wait_us(10);
    }
}

/* BCM2712-only: allow a 54MHz (xosc) refclk source. Identical register
 * sequence in all three reference drivers -- opaque PHY tuning values,
 * not derivable from first principles, so ported verbatim. */
static void
munge_pll(void)
{
    static const uint8_t  regs[] = {0x16, 0x17, 0x18, 0x19, 0x1b, 0x1c, 0x1e};
    static const uint16_t vals[] = {0x50b9, 0xbda1, 0x0094, 0x97b4, 0x5030, 0x5030, 0x0007};

    mdio_write(0, 0x1f, 0x1600); /* SET_ADDR_OFFSET */
    for (unsigned i = 0; i < sizeof(regs); i++)
        mdio_write(0, regs[i], vals[i]);
    busy_wait_us(150);
}

static int
link_up(void)
{
    uint32_t v = r32(PCIE_MISC_PCIE_STATUS);
    return (v & STATUS_PCIE_DL_ACTIVE_MASK) && (v & STATUS_PCIE_PHYLINKUP_MASK);
}

static int
rc_mode(void)
{
    return (r32(PCIE_MISC_PCIE_STATUS) & STATUS_PCIE_PORT_MASK) != 0;
}

/* PCIE_MISC_RC_BARx_CONFIG_LO's SIZE field is a non-linear encoding, not a
 * raw byte count -- ported from brcm_pcie_encode_ibar_size (all 3
 * reference drivers agree on this table). size must be a power of two. */
static uint32_t
encode_ibar_size(uint64_t size)
{
    uint32_t log2 = 63 - __builtin_clzll(size);
    if (log2 >= 12 && log2 <= 15)
        return (log2 - 12) + 0x1c;     /* 4KB..32KB */
    if (log2 >= 16 && log2 <= 36)
        return log2 - 15;              /* 64KB..64GB */
    return 0;
}

/* The inbound DMA window lets the downstream device reach system RAM.
 * Program it before releasing PERST# as in Linux and U-Boot. Omitting
 * this step left the link down on Pi 5 even with an NVMe module present.
 * On BCM2712 the BAR holds the raw PCIe bus address and a separate UBUS
 * remap pair supplies the CPU physical address (U-Boot's is_2712 branch).
 * Earlier chips store an offset in the BAR without a UBUS remap.
 * Values are pcie1's own dma-ranges (real DTB): PCI bus addr
 * 0x10_00000000, CPU addr 0x0, size 64GB (the tiny 4KB MIP1 MSI window in
 * the same dma-ranges property is skipped -- not needed without MSI). */
static void
set_inbound_window(void)
{
    const uint64_t bar_pci  = 0x1000000000UL;
    const uint64_t bar_cpu  = 0x0UL;
    const uint64_t bar_size = 0x1000000000UL; /* 64GB */

    uint32_t tmp = (uint32_t)(bar_pci & 0xFFFFFFFFUL);
    tmp &= ~RC_BAR_CONFIG_LO_SIZE_MASK;
    tmp |= encode_ibar_size(bar_size) & RC_BAR_CONFIG_LO_SIZE_MASK;
    w32(PCIE_MISC_RC_BAR1_CONFIG_LO, tmp);
    w32(PCIE_MISC_RC_BAR1_CONFIG_HI, (uint32_t)(bar_pci >> 32));

    tmp = (uint32_t)(bar_cpu & 0xFFFFFFFFUL) & UBUS_BAR_CONFIG_REMAP_LO_MASK;
    tmp |= UBUS_BAR_CONFIG_REMAP_ENABLE_MASK;
    w32(PCIE_MISC_UBUS_BAR1_CONFIG_REMAP, tmp);
    w32(PCIE_MISC_UBUS_BAR1_CONFIG_REMAP_HI, (uint32_t)(bar_cpu >> 32) & UBUS_BAR_CONFIG_REMAP_HI_MASK);
}

/* --- Config space: bus 0 is the RC's own bridge function, reachable
 * directly at s_base+offset. Bus 1 (the single downstream device this
 * root complex's x1 link can ever carry) goes through the indirect
 * EXT_CFG_INDEX/DATA window, and only after the bridge's own Primary/
 * Secondary/Subordinate Bus Number register (offset 0x18, standard PCI
 * type-1 header, not Broadcom-specific) has been programmed -- otherwise
 * the RC has no idea bus 1 exists yet. */
static uint32_t
cfg_read32(uint8_t bus, uint8_t dev, uint16_t off)
{
    if (bus == 0)
        return r32(off);
    if (!link_up() || dev != 0)
        return 0xFFFFFFFFUL;
    uint32_t idx = ((uint32_t)bus << 20) | ((uint32_t)dev << 15) | (0u << 12);
    w32(PCIE_EXT_CFG_INDEX, idx);
    return r32(PCIE_EXT_CFG_DATA + off);
}

static void
cfg_write32(uint8_t bus, uint8_t dev, uint16_t off, uint32_t val)
{
    if (bus == 0) {
        w32(off, val);
        return;
    }
    if (!link_up() || dev != 0)
        return;
    uint32_t idx = ((uint32_t)bus << 20) | ((uint32_t)dev << 15) | (0u << 12);
    w32(PCIE_EXT_CFG_INDEX, idx);
    w32(PCIE_EXT_CFG_DATA + off, val);
}

static void
program_bridge_bus_numbers(uint8_t primary, uint8_t secondary, uint8_t subordinate)
{
    uint32_t v = (uint32_t)primary | ((uint32_t)secondary << 8) |
                 ((uint32_t)subordinate << 16);
    w32(0x18, v); /* standard type-1 header: Primary/Secondary/Subordinate Bus # */
}

/* set_outbound_window — program CPU-physical [phys, phys+size) to translate
 * to PCIe bus address [pcie_addr, ...) on outbound window `win`. Ported from
 * brcm_pcie_set_outbound_win (Linux/Zephyr/U-Boot, identical logic): the
 * base/limit are expressed in MB, split across a low BASE_LIMIT register and
 * high BASE_HI/LIMIT_HI registers (the high halves are the MB value shifted
 * right by HIGH_ADDR_SHIFT). */
static void
set_outbound_window(uint32_t win, uint64_t phys, uint64_t pcie_addr, uint64_t size)
{
    w32(PCIE_MEM_WIN0_LO(win), (uint32_t)(pcie_addr & 0xFFFFFFFFUL));
    w32(PCIE_MEM_WIN0_HI(win), (uint32_t)(pcie_addr >> 32));

    uint64_t base_mb  = phys / 0x100000UL;
    uint64_t limit_mb = (phys + size - 1) / 0x100000UL;

    uint32_t bl = r32(PCIE_MEM_WIN0_BASE_LIMIT(win));
    bl &= ~(uint32_t)(MEM_WIN0_BASE_LIMIT_BASE_MASK | MEM_WIN0_BASE_LIMIT_LIMIT_MASK);
    bl |= ((uint32_t)base_mb  << MEM_WIN0_BASE_LIMIT_BASE_LSB)  & MEM_WIN0_BASE_LIMIT_BASE_MASK;
    bl |= ((uint32_t)limit_mb << MEM_WIN0_BASE_LIMIT_LIMIT_LSB) & MEM_WIN0_BASE_LIMIT_LIMIT_MASK;
    w32(PCIE_MEM_WIN0_BASE_LIMIT(win), bl);

    uint32_t base_hi = (uint32_t)(base_mb >> MEM_WIN0_HIGH_ADDR_SHIFT) & MEM_WIN0_BASE_HI_BASE_MASK;
    uint32_t bh = r32(PCIE_MEM_WIN0_BASE_HI(win));
    bh = (bh & ~(uint32_t)MEM_WIN0_BASE_HI_BASE_MASK) | base_hi;
    w32(PCIE_MEM_WIN0_BASE_HI(win), bh);

    uint32_t limit_hi = (uint32_t)(limit_mb >> MEM_WIN0_HIGH_ADDR_SHIFT) & MEM_WIN0_LIMIT_HI_LIMIT_MASK;
    uint32_t lh = r32(PCIE_MEM_WIN0_LIMIT_HI(win));
    lh = (lh & ~(uint32_t)MEM_WIN0_LIMIT_HI_LIMIT_MASK) | limit_hi;
    w32(PCIE_MEM_WIN0_LIMIT_HI(win), lh);
}

/* pcie_rp1_map_window — bring up domain 2 (pcie@1000120000) far enough to reach
 * the RP1's register window at CPU-phys 0x1f_00000000. Firmware (pciex4_reset=0)
 * trained the link but left the RC bridge unenumerated for us, so we replicate
 * the *usable-device* half of the NVMe bring-up (skip reset/link-train, which
 * firmware did): present the RC as a PCI-PCI bridge, give it bus numbers so bus1
 * exists, program the outbound window, enumerate the RP1, enable its decode +
 * the bridge's memory-forwarding window. Reuses the exact NVMe helpers by
 * pointing the shared s_base at pcie2's RC for the duration (saved/restored).
 * Returns 1 if the RP1 (1de4:0001) enumerated. */
int
pcie_rp1_map_window(void)
{
    uint64_t base_phys, base_sz;
    if (!fdt_reg_by_compat_nth(PCIE_BRCMSTB_COMPAT, 2, &base_phys, &base_sz)) {
        printk("[PCIE-BRCM] RP1: pcie2 node not found in DTB\n");
        return 0;
    }
    volatile uint8_t *rc2 = (volatile uint8_t *)kva_map_mmio(base_phys, 16);
    if (!rc2) {
        printk("[PCIE-BRCM] RP1: pcie2 RC map failed\n");
        return 0;
    }

    volatile uint8_t *saved = s_base;
    s_base = rc2;                          /* retarget the shared RC helpers */
    int ok = 0;

    uint32_t st = r32(PCIE_MISC_PCIE_STATUS);
    if ((st & STATUS_PCIE_DL_ACTIVE_MASK) && (st & STATUS_PCIE_PHYLINKUP_MASK)) {
        /* Present RC as a PCI-PCI bridge, give it bus numbers, open the window. */
        uint32_t v = r32(PCIE_RC_CFG_PRIV1_ID_VAL3);
        v = (v & ~(uint32_t)ID_VAL3_CLASS_CODE_MASK) | (uint32_t)BCM2712_CLASS_CODE;
        w32(PCIE_RC_CFG_PRIV1_ID_VAL3, v);
        program_bridge_bus_numbers(0, 1, 1);

        uint32_t id = cfg_read32(1, 0, 0x00);
        uint32_t cls = cfg_read32(1, 0, 0x08);   /* hoisted out of pr_dbg args */
        pr_dbg("[PCIE-BRCM] RP1: bus1 id=0x%x class=0x%x\n", id, cls);
        (void)cls;
        if ((id & 0xFFFFu) != 0xFFFFu) {
            uint32_t bar1_raw = cfg_read32(1, 0, 0x14);
            uint64_t bar1 = bar1_raw & ~0xFULL;   /* RP1's 4MB register window */
            uint32_t bar0 = cfg_read32(1, 0, 0x10);   /* hoisted — see rp1.c */
            uint32_t bar2 = cfg_read32(1, 0, 0x18);
            uint32_t bar3 = cfg_read32(1, 0, 0x1c);
            pr_dbg("[PCIE-BRCM] RP1: BAR0=0x%x BAR1=0x%x BAR2=0x%x BAR3=0x%x\n",
                   bar0, bar1_raw, bar2, bar3);
            (void)bar0; (void)bar2; (void)bar3;

            /* Firmware put BAR1 at ~0x80000000, not 0x0 — aim both the outbound
             * window (CPU 0x1f_00000000 -> PCIe bar1, 8MB covers BAR1/2/0) and
             * the bridge's memory-forwarding window at that address (1MB gran:
             * base A[31:20] in bits[15:4], limit A[31:20] in bits[31:20]). */
            set_outbound_window(0, 0x1f00000000UL, bar1, 0x800000UL);
            cfg_write32(1, 0, 0x04, cfg_read32(1, 0, 0x04) | 0x6u);
            uint32_t fwd_base  = (uint32_t)(bar1 >> 20);
            uint32_t fwd_limit = fwd_base + 7;                 /* +8MB */
            cfg_write32(0, 0, 0x20, (fwd_limit << 20) | (fwd_base << 4));
            cfg_write32(0, 0, 0x04, cfg_read32(0, 0, 0x04) | 0x6u);
            pr_dbg("[PCIE-BRCM] RP1: window CPU 0x1f00000000 -> PCIe 0x%lx "
                   "(link 0x%x)\n", bar1, st);
            ok = 1;
        } else {
            printk("[PCIE-BRCM] RP1: no device on bus 1 — bridge routing failed\n");
        }
    } else {
        printk("[PCIE-BRCM] RP1: pcie2 link DOWN (0x%x)\n", st);
    }

    s_base = saved;
    return ok;
}

static void
print_found(uint8_t bus, uint8_t dev)
{
    uint32_t idreg = cfg_read32(bus, dev, 0x00);
    uint16_t vendor = (uint16_t)(idreg & 0xFFFF);
    if (vendor == 0xFFFF)
        return;
    uint16_t device = (uint16_t)(idreg >> 16);
    uint32_t cls = cfg_read32(bus, dev, 0x08);
    pr_dbg("[PCIE-BRCM] found %x:%x class=%x at bus %u dev %u\n",
           (unsigned)vendor, (unsigned)device, (unsigned)(cls >> 24),
           (unsigned)bus, (unsigned)dev);
}

void
pcie_brcmstb_init(void)
{
    uint64_t base_phys, base_sz;
    if (!fdt_reg_by_compat_nth(PCIE_BRCMSTB_COMPAT, PCIE1_NODE_INDEX, &base_phys, &base_sz)) {
        printk("[PCIE-BRCM] skip: pcie1 (NVMe root complex) not found in DTB\n");
        return;
    }
    pr_dbg("[PCIE-BRCM] pcie1 base_phys=0x%lx base_sz=0x%lx\n", base_phys, base_sz);

    /* The 16-page mapping covers the aligned pcie1 register range
     * (0x9310 bytes). RESCAL_PHYS and BCM_RESET_PHYS are unaligned.
     * Map their containing pages and restore the offsets, since
     * vmm_map_page panics on a misaligned physical address. */
    s_base = (volatile uint8_t *)kva_map_mmio(base_phys, 16);
    s_rescal = kva_map_mmio(RESCAL_PHYS & ~0xFFFUL, 1);
    s_bcm_reset = kva_map_mmio(BCM_RESET_PHYS & ~0xFFFUL, 1);
    if (!s_base || !s_rescal || !s_bcm_reset) {
        printk("[PCIE-BRCM] WARN: MMIO map failed\n");
        return;
    }
    s_rescal += RESCAL_PHYS & 0xFFFUL;
    s_bcm_reset += BCM_RESET_PHYS & 0xFFFUL;

#ifdef AEGIS_DEBUG
    /* USB boot may leave pcie1 in a different state from the Linux
     * devmem baseline taken after firmware booted from NVMe. The fixed
     * vendor/device ID at offset 0 and rescal STATUS stayed unchanged
     * across reset sequences, including a full bridge reset. Sample the
     * registers twice, two seconds apart with no writes, to check for
     * a settling delay independent of PERST# and link training. */
    pr_dbg("[PCIE-BRCM] diag: pre-wait  vendorid=0x%x misc_ctrl=0x%x "
           "hard_debug=0x%x pcie_ctrl=0x%x pcie_status=0x%x\n",
           (unsigned)r32(0x00), (unsigned)r32(PCIE_MISC_MISC_CTRL),
           (unsigned)r32(PCIE_MISC_HARD_DEBUG), (unsigned)r32(PCIE_MISC_PCIE_CTRL),
           (unsigned)r32(PCIE_MISC_PCIE_STATUS));
    busy_wait_us(2000000);
    pr_dbg("[PCIE-BRCM] diag: post-wait vendorid=0x%x misc_ctrl=0x%x "
           "hard_debug=0x%x pcie_ctrl=0x%x pcie_status=0x%x\n",
           (unsigned)r32(0x00), (unsigned)r32(PCIE_MISC_MISC_CTRL),
           (unsigned)r32(PCIE_MISC_HARD_DEBUG), (unsigned)r32(PCIE_MISC_PCIE_CTRL),
           (unsigned)r32(PCIE_MISC_PCIE_STATUS));
#endif

    /* All three bridges share RESCAL. Leave the other bridges out of
     * reset while accessing it to avoid a bus timeout. */
    bridge_reset_set_id(PCIE0_BRIDGE_RESET_ID, 0);
    bridge_reset_set_id(PCIE2_BRIDGE_RESET_ID, 0);

    /* 1. Deassert RESCAL before pulsing the pcie1 bridge reset. */
    if (rescal_deassert() != 0) {
        printk("[PCIE-BRCM] WARN: rescal reset timed out (continuing anyway)\n");
    }

    /* 2. Assert then release our own bridge (bcm_reset bit 43) -- U-Boot's
     * single reset pulse, run only after rescal above, not before. */
    bridge_reset_set(1);
    busy_wait_us(100); /* precludes the reset looking like a glitch */
    bridge_reset_set(0);

    /* The BCM2712 root complex should report 0x271214e4 after reset. */
    pr_dbg("[PCIE-BRCM] diag: post-reset pcie1[0x0]=0x%x rescal STATUS=0x%x\n",
           (unsigned)r32(0x00),
           (unsigned)(*(volatile uint32_t *)(s_rescal + RESCAL_STATUS)));

    /* 3. Clear SerDes IDDQ (power-down) now that the bridge is out of reset. */
    w32(PCIE_MISC_HARD_DEBUG, r32(PCIE_MISC_HARD_DEBUG) & ~HARD_DEBUG_SERDES_IDDQ_MASK);
    busy_wait_us(100);

    /* 4. BCM2712-only PHY tuning: 54MHz refclk + L1SS PM clock period fix. */
    munge_pll();
    {
        uint32_t tmp = r32(PCIE_RC_PL_PHY_CTL_15);
        tmp &= ~(uint32_t)PHY_CTL_15_PM_CLK_PERIOD_MASK;
        tmp |= 0x12; /* 18.52ns (1/54MHz), rounded down -- opaque HW constant */
        w32(PCIE_RC_PL_PHY_CTL_15, tmp);
    }

    /* 5. Configure burst size, SCB access and UR on bad config reads.
     * BCM2712 uses a fixed 32GB SCB0 window (encoding 20) as in U-Boot. */
    {
        uint32_t tmp = r32(PCIE_MISC_MISC_CTRL);
        tmp &= ~(MISC_CTRL_MAX_BURST_SIZE_MASK | MISC_CTRL_SCB0_SIZE_MASK);
        tmp |= MISC_CTRL_SCB_ACCESS_EN_MASK | MISC_CTRL_CFG_READ_UR_MODE_MASK |
               MISC_CTRL_RCB_MPS_MODE_MASK | MISC_CTRL_MAX_BURST_SIZE_128_2712;
        tmp |= 20UL << MISC_CTRL_SCB0_SIZE_LSB;
        w32(PCIE_MISC_MISC_CTRL, tmp);
    }

    /* 6. Unanswered MMIO on BCM2712 can stall the bus indefinitely
     * without an exception. Set error responses and timeouts before
     * enumeration so config reads to absent or retrying devices can
     * return 0xFFFFFFFF. */
    {
        uint32_t tmp = r32(PCIE_MISC_UBUS_CTRL);
        tmp |= UBUS_CTRL_REPLY_ERR_DIS_MASK | UBUS_CTRL_REPLY_DECERR_DIS_MASK;
        w32(PCIE_MISC_UBUS_CTRL, tmp);
    }
    w32(PCIE_MISC_AXI_READ_ERROR_DATA, 0xFFFFFFFFUL);
    w32(PCIE_MISC_UBUS_TIMEOUT, 0xB2D0000UL);          /* ~250ms @ 750MHz */
    w32(PCIE_MISC_RC_CONFIG_RETRY_TIMEOUT, 0xABA0000UL); /* ~240ms @ 750MHz */

    /* 7. Disable the PCIe->GISB/SCB inbound windows (BAR1/BAR3) as a clean
     * baseline -- BAR1 gets overwritten with the real inbound DMA window
     * below (step 7b); BAR3 stays disabled (no second DMA region needed). */
    w32(PCIE_MISC_RC_BAR1_CONFIG_LO, r32(PCIE_MISC_RC_BAR1_CONFIG_LO) & ~(uint32_t)RC_BAR_CONFIG_LO_SIZE_MASK);
    w32(PCIE_MISC_RC_BAR3_CONFIG_LO, r32(PCIE_MISC_RC_BAR3_CONFIG_LO) & ~(uint32_t)RC_BAR_CONFIG_LO_SIZE_MASK);

    /* 7b. Program the inbound DMA window before releasing PERST# in
     * step 9. See set_inbound_window() for the link-training dependency. */
    set_inbound_window();

    /* 8. RC's own class code (bridge, 0x060400) + BAR2 endian mode. Both
     * reference drivers set these unconditionally on BCM2712. */
    {
        uint32_t tmp = r32(PCIE_RC_CFG_PRIV1_ID_VAL3);
        tmp &= ~ID_VAL3_CLASS_CODE_MASK;
        tmp |= BCM2712_CLASS_CODE;
        w32(PCIE_RC_CFG_PRIV1_ID_VAL3, tmp);

        tmp = r32(PCIE_RC_CFG_VENDOR_SPECIFIC_REG1);
        tmp &= ~(uint32_t)VENDOR_REG1_ENDIAN_MODE_BAR2_MASK; /* 0 = little-endian */
        w32(PCIE_RC_CFG_VENDOR_SPECIFIC_REG1, tmp);
    }

    /* The shared NVMe driver polls for completions. Leave MSI masked. */

    /* 9. Release PERST# (active-low; BCM2712 moved this into
     * PCIE_MISC_PCIE_CTRL, unlike older SoCs' RGR1_SW_INIT_1 register).
     * PERSTB_MASK=1 means "not held in reset" -- confirmed via U-Boot's
     * own perst_set_2712, which writes !val into this same bit. */
    w32(PCIE_MISC_PCIE_CTRL, r32(PCIE_MISC_PCIE_CTRL) | (uint32_t)PCIE_CTRL_PCIE_PERSTB_MASK);

    /* Per PCIe CEM spec 2.2 / PCIe r5.0 6.6.1: 100ms after PERST# deassert
     * before touching the RC, then poll link-up for up to another 100ms. */
    busy_wait_us(100000);
    int up = 0;
    for (int i = 0; i < 20; i++) {
        if (link_up()) { up = 1; break; }
        busy_wait_us(5000);
    }
    if (!up) {
        printk("[PCIE-BRCM] WARN: link down (no device present, or bring-up bug)\n");
        return;
    }
    if (!rc_mode()) {
        printk("[PCIE-BRCM] WARN: misconfigured -- in EP mode, not RC mode\n");
        return;
    }
    printk("[PCIE-BRCM] OK: link up @ phys 0x%lx\n", base_phys);

    /* Make the RC's own config header report the PCI-PCI-bridge class, so a
     * config read of bus 0 dev 0 looks like a bridge (default is EP mode);
     * matches all 3 reference drivers. */
    {
        uint32_t v = r32(PCIE_RC_CFG_PRIV1_ID_VAL3);
        v = (v & ~(uint32_t)ID_VAL3_CLASS_CODE_MASK) | (uint32_t)BCM2712_CLASS_CODE;
        w32(PCIE_RC_CFG_PRIV1_ID_VAL3, v);
    }

    print_found(0, 0);
    /* Bus 1 has no device tree entry of its own to check against -- give
     * the RC its bridge bus numbers before trying bus 1, or it has no
     * idea that bus exists yet (standard PCI-PCI bridge behavior). */
    program_bridge_bus_numbers(0, 1, 1);
    print_found(1, 0);

    /* --- Make the downstream device actually USABLE (not just visible) ---
     * The device is enumerated but has no CPU-reachable BAR and no memory/
     * bus-master enable yet. Program one outbound MMIO window from the DTB's
     * `ranges` first entry (32-bit non-prefetchable):
     *   <0x02000000 0x00 0x00000000  0x1b 0x00000000  0x00 0xfffffffc>
     *   = PCIe bus 0x0..~4GB  <-  CPU-physical 0x1b_00000000..
     * then assign the device's BAR0 to PCIe bus address 0x0 (window start),
     * enable memory-space + bus-master, and register it so nvme.c's
     * pcie_find_device() picks it up. The device's registers then decode at
     * CPU-physical 0x1b_00000000. */
    {
        const uint64_t win_cpu  = 0x1b00000000UL;
        const uint64_t win_pcie = 0x0UL;
        const uint64_t win_size = 0x100000000UL; /* 4GB (DTB ~0xfffffffc) */
        const uint64_t dev_bar_pcie = 0x0UL;      /* device BAR at window start */

        set_outbound_window(0, win_cpu, win_pcie, win_size);

        uint32_t idreg = cfg_read32(1, 0, 0x00);
        uint16_t vendor = (uint16_t)(idreg & 0xFFFF);
        if (vendor == 0xFFFF) {
            printk("[PCIE-BRCM] no downstream device on bus 1; storage skipped\n");
            return;
        }
        uint32_t clsreg = cfg_read32(1, 0, 0x08);

        /* Assign BAR0 (and BAR1 if it's a 64-bit BAR) to the chosen PCIe bus
         * address. Low 4 bits of a BAR are read-only type indicators; writing
         * the address value leaves them intact. */
        uint32_t bar0 = cfg_read32(1, 0, 0x10);
        int bar_is_64 = ((bar0 & 0x6) == 0x4);   /* bits[2:1]=10 => 64-bit */
        cfg_write32(1, 0, 0x10, (uint32_t)(dev_bar_pcie & 0xFFFFFFFFUL));
        if (bar_is_64)
            cfg_write32(1, 0, 0x14, (uint32_t)(dev_bar_pcie >> 32));

        /* Command register (0x04): Memory Space Enable (bit1) + Bus Master
         * Enable (bit2). */
        uint32_t cmd = cfg_read32(1, 0, 0x04);
        cfg_write32(1, 0, 0x04, cmd | 0x6);

        /* Program the RC bridge's (bus 0) MEMORY-FORWARDING window so it
         * actually forwards CPU->device memory transactions down to bus 1.
         * The outbound window above only handles the CPU<->PCIe *address*
         * translation; the internal PCI-PCI bridge still decides, via its
         * Memory Base/Limit register (type-1 header offset 0x20, 1MB
         * granularity: base=A[31:20] in bits[15:4], limit=A[31:20] in
         * bits[31:20]), whether a PCIe memory transaction on bus 0 gets
         * forwarded to its secondary bus. On real Linux/U-Boot the generic
         * PCI core does this; from-scratch we must. Forward [0, 16MB) --
         * comfortably covers a 16-64KB NVMe BAR sitting at PCIe bus 0x0,
         * and stays well within the 4GB outbound window. */
        cfg_write32(0, 0, 0x20, 0x00F00000UL); /* base MB=0, limit MB=15 */

        /* And enable memory-space + bus-master forwarding on the bridge
         * itself, or it won't pass the transaction through even with the
         * window set. */
        uint32_t bcmd = cfg_read32(0, 0, 0x04);
        cfg_write32(0, 0, 0x04, bcmd | 0x6);

        /* CPU-physical address the device's BAR0 now decodes at. */
        uint64_t bar_cpu = win_cpu + (dev_bar_pcie - win_pcie);

        /* Register into the shared PCIe device table so nvme_init()'s
         * pcie_find_device(0x01,0x08,0x02) finds it, bar[0] = clean CPU-phys
         * base (no flag bits), exactly as the ECAM enumerator would store. */
        pcie_device_t d = {0};
        d.vendor_id  = vendor;
        d.device_id  = (uint16_t)(idreg >> 16);
        d.class_code = (uint8_t)(clsreg >> 24);
        d.subclass   = (uint8_t)(clsreg >> 16);
        d.progif     = (uint8_t)(clsreg >> 8);
        d.bus = 1; d.dev = 0; d.fn = 0;
        d.bar[0] = bar_cpu;
        if (pcie_register_device(&d) == 0)
            pr_dbg("[PCIE-BRCM] registered %x:%x class=%x.%x.%x for driver bind\n",
                   (unsigned)d.vendor_id, (unsigned)d.device_id,
                   (unsigned)d.class_code, (unsigned)d.subclass, (unsigned)d.progif);
    }
}
