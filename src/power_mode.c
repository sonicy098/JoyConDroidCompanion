/*
 * power_mode.c — observational hook for BTM_SetPowerMode.
 *
 * Records the Android Bluetooth power-manager request and its return status.
 * This hook does not modify the pm_id, peer address, parameter structure, or
 * return value. It is intended to establish whether Android requests Sniff
 * mode for the Switch before/around the Switch's own SetTsi negotiation.
 */

#include "shim.h"

#include <string.h>

typedef uint32_t (*btm_set_power_mode_fn_t)(
    uint8_t pm_id,
    const void *remote_bda,
    const void *p_mode);

static btm_set_power_mode_fn_t g_orig_btm_set_power_mode;

static uint16_t read_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t hook_btm_set_power_mode(
    uint8_t pm_id,
    const void *remote_bda,
    const void *p_mode)
{
    uint8_t address[6] = {0};
    uint16_t max = 0;
    uint16_t min = 0;
    uint16_t attempt = 0;
    uint16_t timeout = 0;
    uint8_t mode_raw = 0;
    int have_address = remote_bda != NULL;
    int have_params = p_mode != NULL;

    if (have_address)
        memcpy(address, remote_bda, sizeof(address));

    /*
     * tBTM_PM_PWR_MD layout confirmed from the MTK BTM_SetPowerMode
     * disassembly:
     *   +0x00 max, +0x02 min, +0x04 attempt, +0x06 timeout, +0x08 mode.
     */
    if (have_params) {
        const uint8_t *p = (const uint8_t *)p_mode;
        max = read_u16_le(p + 0x00);
        min = read_u16_le(p + 0x02);
        attempt = read_u16_le(p + 0x04);
        timeout = read_u16_le(p + 0x06);
        mode_raw = p[0x08];
    }

    /* The original function is installed before this trampoline is exposed. */
    if (!g_orig_btm_set_power_mode) {
        LOGE("hook_btm_set_power_mode: original trampoline is null");
        return 0xffffffffu;
    }

    uint32_t status = g_orig_btm_set_power_mode(pm_id, remote_bda, p_mode);

    if (have_address && have_params) {
        LOGI("BTM_SetPowerMode: pm_id=%u peer=%02X:%02X:%02X:%02X:%02X:%02X "
             "max=%u min=%u attempt=%u timeout=%u "
             "mode_raw=0x%02X mode=%u force=%u status=0x%02X",
             (unsigned)pm_id,
             (unsigned)address[0], (unsigned)address[1],
             (unsigned)address[2], (unsigned)address[3],
             (unsigned)address[4], (unsigned)address[5],
             (unsigned)max, (unsigned)min,
             (unsigned)attempt, (unsigned)timeout,
             (unsigned)mode_raw,
             (unsigned)(mode_raw & (uint8_t)~0x10u),
             (unsigned)((mode_raw & 0x10u) != 0),
             (unsigned)(status & 0xffu));
    } else {
        LOGI("BTM_SetPowerMode: pm_id=%u peer_ptr=%p params_ptr=%p status=0x%02X",
             (unsigned)pm_id, remote_bda, p_mode, (unsigned)(status & 0xffu));
    }

    return status;
}

int install_power_mode_hook(uint8_t *fn)
{
    if (!fn) return 0;

    const uint32_t *insn = (const uint32_t *)fn;
    if (!insn_is_frame_prologue(insn[0]) || insn[1] != SCS_SAVE_INSN) {
        LOGE("install_power_mode_hook: unexpected prologue @ %p (%08x %08x)",
             (void *)fn, insn[0], insn[1]);
        return 0;
    }

    if (install_hook(fn, (void *)hook_btm_set_power_mode,
                     (void **)&g_orig_btm_set_power_mode) != 0) {
        LOGE("install_power_mode_hook: failed @ %p", (void *)fn);
        return 0;
    }

    LOGI("install_power_mode_hook: hooked BTM_SetPowerMode @ %p (observational)",
         (void *)fn);
    return 1;
}
