/*
 * role_switch.c — observational hook for BTM_SwitchRoleToCentral.
 *
 * Records each BR/EDR role-management request and the immediate BTM status.
 * This hook does not alter the peer address, role request, or return value.
 */

#include "shim.h"

#include <string.h>

typedef uint32_t (*btm_switch_role_fn_t)(const void *remote_bda);

static btm_switch_role_fn_t g_orig_btm_switch_role_to_central;

static uint32_t hook_btm_switch_role_to_central(const void *remote_bda)
{
    uint8_t address[6] = {0};
    int have_address = remote_bda != NULL;

    if (have_address)
        memcpy(address, remote_bda, sizeof(address));

    if (!g_orig_btm_switch_role_to_central) {
        LOGE("BTM_SwitchRoleToCentral: original trampoline is null");
        return 0xffffffffu;
    }

    if (have_address) {
        LOGI("BTM_SwitchRoleToCentral: request peer=%02X:%02X:%02X:%02X:%02X:%02X",
             (unsigned)address[0], (unsigned)address[1],
             (unsigned)address[2], (unsigned)address[3],
             (unsigned)address[4], (unsigned)address[5]);
    } else {
        LOGI("BTM_SwitchRoleToCentral: request peer_ptr=%p", remote_bda);
    }

    uint32_t status = g_orig_btm_switch_role_to_central(remote_bda);

    LOGI("BTM_SwitchRoleToCentral: result peer=%02X:%02X:%02X:%02X:%02X:%02X status=0x%02X",
         (unsigned)address[0], (unsigned)address[1],
         (unsigned)address[2], (unsigned)address[3],
         (unsigned)address[4], (unsigned)address[5],
         (unsigned)(status & 0xffu));

    return status;
}

int install_role_switch_hook(uint8_t *fn)
{
    if (!fn) return 0;

    const uint32_t *insn = (const uint32_t *)fn;
    if (!insn_is_frame_prologue(insn[0]) || insn[1] != SCS_SAVE_INSN) {
        LOGE("install_role_switch_hook: unexpected prologue @ %p (%08x %08x)",
             (void *)fn, insn[0], insn[1]);
        return 0;
    }

    if (install_hook(fn, (void *)hook_btm_switch_role_to_central,
                     (void **)&g_orig_btm_switch_role_to_central) != 0) {
        LOGE("install_role_switch_hook: failed @ %p", (void *)fn);
        return 0;
    }

    LOGI("install_role_switch_hook: hooked BTM_SwitchRoleToCentral @ %p (observational)",
         (void *)fn);
    return 1;
}
