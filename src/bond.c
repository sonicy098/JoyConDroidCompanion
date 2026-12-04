/*
 * bond.c — Hook 2: btm_set_bond_type_dev
 *
 * Forces BOND_TYPE_PERSISTENT (1) when the stack would otherwise choose
 * BOND_TYPE_TEMPORARY (2) during JustWorks SSP without bonding bits.
 * A temporary bond causes btif_dm_auth_cmpl_evt to skip storing the link
 * key, resulting in an L2CAP Security_Block on the subsequent HID connect.
 *
 * Both the function argument and the pairing_cb.bond_type global are
 * overridden: the argument fixes the BTM device record; the global fixes
 * btif_dm_auth_cmpl_evt's decision to persist the link key.
 *
 * Identified by a LDRB triple accessing three consecutive byte offsets
 * (N, N+1, N+2) from the same base register in tBTA_DM_SP_CFM_REQ
 * (just_works / loc_auth_req / rmt_auth_req — offsets vary by vendor build).
 * The call to btm_set_bond_type_dev is then pinpointed by the STRB that
 * immediately precedes it (writing bond_type into pairing_cb.bond_type).
 * The pairing_cb.bond_type address is decoded from the ADRP+ADD pair that
 * loads it at the same call site.
 *
 * Two extra guards (added 2026-07-27 after a false positive on a Samsung
 * Android-16 "Gabeldorsche" stack, SM-F946B): that device's dispatcher has
 * an unrelated LDRB triple reading a static lookup table, and a nearby STRB
 * that writes to the stack rather than to the ADRP+ADD-decoded address —
 * the old checks alone accepted it anyway, and hooking it would corrupt an
 * unrelated, frequently-called BD_ADDR-keyed record lookup (its 2nd arg is
 * a packed BD_ADDR, not a bond_type). Both guards are structural properties
 * the real call site always has, so they should only reject false matches:
 *  - reg_from_local_adrp: rn0 (the LDRB triple's base register) must be a
 *    genuine struct-pointer argument, not itself loaded from a static
 *    address via a local ADRP in the same window.
 *  - the STRB's base register (where it writes) must be the same register
 *    the ADRP+ADD pair just computed — otherwise the ADRP+ADD we decoded
 *    isn't the one feeding this particular STRB.
 */

#include "shim.h"
#include <stdio.h>

/*
 * LDRB wT,[xN,#imm] unsigned-offset: bits[31:22] = 0011 1001 01.
 * We scan for ANY three consecutive byte-offsets (N, N+1, N+2) from the
 * same base register rather than hard-coding the tBTA_DM_SP_CFM_REQ layout.
 * This makes the scan resilient to vendor struct padding differences.
 */
#define LDRB_ANY_MASK  0xFFC00000u
#define LDRB_ANY_VAL   0x39400000u
#define LDRB_OFF(w)    (((w) >> 10) & 0xFFFu)
#define LDRB_RN(w)     (((w) >>  5) & 0x01Fu)

/* BL label: bits[31:26] = 100101 */
#define BL_INSN_MASK  0xFC000000u
#define BL_INSN_VAL   0x94000000u

/* ADRP: bit31=1, bits[28:24]=10000 */
#define ADRP_MASK  0x9F000000u
#define ADRP_VAL   0x90000000u

/* ADD Xd,Xn,#imm12 (no shift): bits[31:22] = 1001000100 */
#define ADD_IMM_MASK  0xFFC00000u
#define ADD_IMM_VAL   0x91000000u

/* STRB wN,[xM,#imm] (unsigned offset): bits[31:22] = 0011100100 */
#define STRB_MASK  0xFFC00000u
#define STRB_VAL   0x39000000u
#define STRB_RN(w) (((w) >> 5) & 0x01Fu)  /* base register (address written to) */

#define ADRP_RD(w) ((w) & 0x01Fu)

#define BOND_TYPE_PERSISTENT  1u
#define BOND_TYPE_TEMPORARY   2u

static void (*g_orig_stub)(const void *bd_addr, uint32_t bond_type);
static volatile uint8_t *g_pairing_cb_bond_type = NULL;

static void hook_bond(const void *bd_addr, uint32_t bond_type)
{
    LOGI("hook_bond_type: bond_type=%u", bond_type);
    if (bond_type == BOND_TYPE_TEMPORARY) {
        bond_type = BOND_TYPE_PERSISTENT;
        LOGI("hook_bond_type: TEMPORARY -> PERSISTENT");
        if (g_pairing_cb_bond_type) {
            *g_pairing_cb_bond_type = (uint8_t)BOND_TYPE_PERSISTENT;
        } else {
            LOGE("hook_bond_type: pairing_cb.bond_type ptr unknown");
        }
    }
    if (g_orig_stub)
        g_orig_stub(bd_addr, bond_type);
}

/*
 * Decode ADRP+ADD pair at instruction `a` to a runtime pointer.
 *
 * ADRP imm21 = (immhi[18:0] << 2) | immlo[1:0]   from bits [23:5] and [30:29]
 * page_off   = SignExtend(imm21, 21) << 12
 * result     = (PC_of_ADRP & ~0xFFF) + page_off + ADD_imm12
 */
static volatile uint8_t *decode_adrp_add(const uint32_t *a)
{
    uint32_t immlo    = (*a >> 29) & 0x3u;
    uint32_t immhi    = (*a >> 5)  & 0x7FFFFu;
    uint32_t imm21    = (immhi << 2) | immlo;
    int64_t  page_off = (int64_t)((int32_t)(imm21 << 11) >> 11) << 12;
    uintptr_t page    = ((uintptr_t)a & ~(uintptr_t)0xFFFu) + (uintptr_t)page_off;

    uint32_t add_insn = *(a + 1);
    uint32_t imm12    = (add_insn >> 10) & 0xFFFu;
    if (add_insn & (1u << 22)) imm12 <<= 12;  /* LSL #12 shift */

    return (volatile uint8_t *)(page + imm12);
}

/* True if register `rn` is ever the destination of an ADRP within
 * [win_lo, p) — i.e. its value likely comes from a static/global address
 * rather than a genuine function-parameter struct pointer. */
static int reg_from_local_adrp(uint32_t *win_lo, uint32_t *p, uint32_t rn)
{
    for (uint32_t *a = win_lo; a < p; a++) {
        if ((*a & ADRP_MASK) != ADRP_VAL) continue;
        if (ADRP_RD(*a) == rn) return 1;
    }
    return 0;
}

/*
 * True if the function at `fn` stores its second argument (w1, possibly
 * forwarded via MOV Wd,W1) as a byte within its first 32 insns — the
 * bond_type store every verified btm_set_bond_type_dev performs. Rejects
 * call targets with a matching call site but unrelated semantics (e.g. a CFI
 * slot of bta_sys_remove_uuid on Android-9 stacks). A BL clobbers x0–x18,
 * so forwarded caller-saved registers are dropped after one.
 */
#define BOND_STORE_WINDOW 32
static int stores_w1_byte(const uint32_t *fn, const uint32_t *end)
{
    uint32_t fwd = 1u << 1;   /* bitmask of registers holding w1 */
    for (const uint32_t *q = fn; q < fn + BOND_STORE_WINDOW && q < end; q++) {
        uint32_t w = *q;
        if ((w & 0xFFE0FFE0u) == 0x2A0003E0u && (fwd & (1u << ((w >> 16) & 0x1Fu))))
            fwd |= 1u << (w & 0x1Fu);                       /* MOV Wd, W<fwd> */
        else if ((w & STRB_MASK) == STRB_VAL && (fwd & (1u << (w & 0x1Fu))))
            return 1;                                       /* STRB W<fwd>, [..] */
        else if ((w & BL_INSN_MASK) == BL_INSN_VAL)
            fwd &= ~0x7FFFFu;                               /* x0–x18 clobbered */
    }
    return 0;
}

static uint8_t *find_bond_fn(const char *libname)
{
    size_t exec_size = 0;
    uint32_t *exec = (uint32_t *)get_lib_exec_range(libname, &exec_size);
    if (!exec) return NULL;
    uint32_t *end = exec + exec_size / 4;

    for (uint32_t *p = exec; p + 128 < end; p++) {
        if ((*p & LDRB_ANY_MASK) != LDRB_ANY_VAL) continue;

        uint32_t off0 = LDRB_OFF(*p);
        /* just_works follows bd_name[BD_NAME_LEN=248] in tBTA_DM_SP_CFM_REQ,
         * so the offset is always > 248 regardless of vendor struct padding. */
        if (off0 < 248u) continue;
        uint32_t rn0  = LDRB_RN(*p);

        /* Require loads at off0+1 and off0+2 with the same base register. */
        uint32_t *win_lo = (p > exec + 16) ? p - 16 : exec;
        if (reg_from_local_adrp(win_lo, p, rn0)) continue;
        uint32_t *win_hi = (p + 32 < end)  ? p + 32 : end;
        int has_n1 = 0, has_n2 = 0;
        for (uint32_t *q = win_lo; q < win_hi; q++) {
            if ((*q & LDRB_ANY_MASK) != LDRB_ANY_VAL) continue;
            if (LDRB_RN(*q) != rn0) continue;
            uint32_t off = LDRB_OFF(*q);
            if (off == off0 + 1) has_n1 = 1;
            if (off == off0 + 2) has_n2 = 1;
        }
        if (!has_n1 || !has_n2) continue;

        /*
         * Scan forward for the first BL preceded by a STRB within 2 insns.
         * The STRB writes bond_type into pairing_cb.bond_type immediately
         * before calling btm_set_bond_type_dev — this combination is unique
         * and rejects unrelated BLs in the same large dispatcher function.
         */
        for (uint32_t *q = p; q < p + 256 && q < end; q++) {
            if ((*q & BL_INSN_MASK) != BL_INSN_VAL) continue;

            uint32_t *strb_insn = NULL;
            if (q >= p + 1 && ((*(q - 1) & STRB_MASK) == STRB_VAL)) strb_insn = q - 1;
            else if (q >= p + 2 && ((*(q - 2) & STRB_MASK) == STRB_VAL)) strb_insn = q - 2;
            if (!strb_insn) continue;

            int32_t   imm26  = (int32_t)((*q & 0x03FFFFFFu) << 6) >> 6;
            uintptr_t bl_tgt = (uintptr_t)q + (int64_t)imm26 * 4;

            /* Decode ADRP+ADD within 16 insns before this BL, and require its
             * destination register to be the same one the STRB writes into —
             * otherwise this ADRP+ADD isn't the pair feeding that STRB. */
            uint32_t *adrp_lo = (q > p + 16) ? q - 16 : p;
            volatile uint8_t *cand = NULL;
            for (uint32_t *a = adrp_lo; a + 1 < q; a++) {
                if ((*a & ADRP_MASK) != ADRP_VAL) continue;
                if ((*(a + 1) & ADD_IMM_MASK) != ADD_IMM_VAL) continue;
                if (ADRP_RD(*a) != STRB_RN(*strb_insn)) continue;
                /* The STRB may address a field inside the struct
                 * (pairing_cb.bond_type at +imm12), not its base. */
                cand = decode_adrp_add(a) + ((*strb_insn >> 10) & 0xFFFu);
                break;
            }

            /* bond_type_ptr must lie past the exec region (in data/BSS).
             * Pointers into the R-- header or exec itself are false positives;
             * skip this BL and keep scanning rather than returning a bad hook. */
            if (!cand || (uint8_t *)cand < (uint8_t *)exec + exec_size) {
                LOGI("find_bond: bond_type_ptr=%p not in data/BSS, skipping BL@%p",
                     (void *)cand, (void *)q);
                continue;
            }

            if ((uint32_t *)bl_tgt < exec || (uint32_t *)bl_tgt >= end)
                continue;
            /* CFI builds call through a jump-table slot (single B) — hook the
             * real body, never the slot: the 16-byte trampoline would
             * overwrite the neighbouring slots. */
            bl_tgt = (uintptr_t)resolve_cfi_slot((uint32_t *)bl_tgt, exec, end);

            /* btm_set_bond_type_dev is a simple setter — it does not call
             * other functions in its prologue.  Reject BL targets that have
             * another BL within their first 8 instructions (wrapper/bridge). */
            {
                uint32_t *tgt = (uint32_t *)bl_tgt;
                int is_wrapper = 0;
                for (int k = 0; k < 8 && tgt + k < end; k++) {
                    if ((tgt[k] & BL_INSN_MASK) == BL_INSN_VAL) { is_wrapper = 1; break; }
                }
                if (is_wrapper) {
                    LOGI("find_bond: BL target %p looks like a wrapper, skipping",
                         (void *)bl_tgt);
                    continue;
                }
            }
            if (!stores_w1_byte((uint32_t *)bl_tgt, end)) {
                LOGI("find_bond: BL target %p does not store its 2nd arg, skipping",
                     (void *)bl_tgt);
                continue;
            }
            g_pairing_cb_bond_type = cand;
            LOGI("find_bond: btm_set_bond_type_dev=%p  bond_type_ptr=%p",
                (void *)bl_tgt, (void *)cand);
            return (uint8_t *)bl_tgt;
        }
    }

    return NULL;
}

/* Returns 1 if the generic heuristic found and hooked btm_set_bond_type_dev,
 * 0 if it found nothing — callers should fall back to the setter-shape scan
 * (see bond_setter_scan.c) rather than leaving the bond-type bug unpatched. */
int install_bond_hook(const char *libname)
{
    uint8_t *fn = find_bond_fn(libname);
    if (!fn) {
        LOGE("install_bond_hook: btm_set_bond_type_dev not found via generic heuristic");
        return 0;
    }
    if (install_hook(fn, hook_bond, (void **)&g_orig_stub) != 0) {
        LOGE("install_bond_hook: failed to install hook @ %p", (void *)fn);
        return 0;
    }
    return 1;
}


/* ── MTK strategy: exported setter + caller pairing-state discovery ── */

/*
 * MTK exports btm_set_bond_type_dev with this ABI:
 *   bool(const RawAddress&, tBTM_SEC_DEV_REC::tBTM_BOND_TYPE)
 *
 * uint32_t is ABI-compatible with its AArch64 w0 return register.
 */
typedef uint32_t (*mtk_bond_setter_fn_t)(const void *, uint32_t);

static mtk_bond_setter_fn_t g_orig_mtk_bond_stub;
static volatile uint8_t *g_mtk_pairing_bond_type;

static int mtk_addr_has_perm(uintptr_t addr, int write_access)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;

    char line[512];
    unsigned long lo, hi;
    char perms[5];
    int found = 0;

    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%lx-%lx %4s", &lo, &hi, perms) != 3)
            continue;

        if (addr >= (uintptr_t)lo && addr < (uintptr_t)hi &&
            perms[0] == 'r' && (!write_access || perms[1] == 'w')) {
            found = 1;
            break;
        }
    }

    fclose(f);
    return found;
}

static uintptr_t mtk_decode_adrp_page(const uint32_t *p)
{
    uint32_t w = *p;

    int64_t imm21 =
        ((int64_t)((w >> 5) & 0x7ffffu) << 2) |
        ((w >> 29) & 0x3u);

    if (imm21 & (1LL << 20))
        imm21 -= (1LL << 21);

    intptr_t pc_page = (intptr_t)((uintptr_t)p & ~(uintptr_t)0xfff);
    return (uintptr_t)(pc_page + imm21 * 4096);
}

static uintptr_t mtk_decode_bl_target(const uint32_t *p)
{
    uint32_t imm = *p & 0x03ffffffu;
    int32_t imm26 = (int32_t)imm;

    if (imm26 & (1 << 25))
        imm26 -= (1 << 26);

    return (uintptr_t)p + (intptr_t)imm26 * 4;
}

/*
 * Find the PLT stub whose GOT slot currently resolves to `setter`.
 *
 * Expected AArch64 PLT form:
 *   ADRP X16, GOT_page
 *   LDR  X17, [X16, #offset]
 *   ADD  X16, X16, #offset
 *   BR   X17
 */
static uint32_t *mtk_find_setter_plt(
    uint32_t *exec, uint32_t *end, uint8_t *setter)
{
    uint32_t *match = NULL;

    for (uint32_t *p = exec; p + 3 < end; p++) {
        if ((p[0] & 0x9f00001fu) != 0x90000010u)
            continue; /* ADRP X16 */

        if ((p[1] & 0xffc003ffu) != 0xf9400211u)
            continue; /* LDR X17,[X16,#imm] */

        if ((p[2] & 0xffc003ffu) != 0x91000210u)
            continue; /* ADD X16,X16,#imm */

        if (p[3] != 0xd61f0220u)
            continue; /* BR X17 */

        uint32_t ldr_imm = (p[1] >> 10) & 0xfffu;
        uint32_t add_imm = (p[2] >> 10) & 0xfffu;

        if (add_imm != ldr_imm * 8u)
            continue;

        uintptr_t got = mtk_decode_adrp_page(p) +
                        (uintptr_t)ldr_imm * 8u;

        if (!mtk_addr_has_perm(got, 0))
            continue;

        uintptr_t resolved = *(volatile uintptr_t *)got;

        if (resolved != (uintptr_t)setter)
            continue;

        if (match && match != p) {
            LOGE("MTK Bond: multiple PLT entries resolve to setter");
            return NULL;
        }

        match = p;
    }

    return match;
}

/*
 * Discover the pairing-state byte from the caller:
 *
 *   ADRP Xn, state_page
 *   ...
 *   ADD  Xn, Xn, #state_offset
 *   STRB W1, [Xn]
 *   BL   btm_set_bond_type_dev@plt
 *
 * The ADRP is allowed to have an intervening instruction because the
 * observed MTK caller moves X0 between ADRP and ADD.
 */
static volatile uint8_t *mtk_find_pairing_bond_type(
    const char *libname, uint8_t *setter)
{
    size_t exec_size = 0;
    uint32_t *exec = (uint32_t *)get_lib_exec_range(libname, &exec_size);
    if (!exec) return NULL;

    uint32_t *end = (uint32_t *)((uint8_t *)exec + exec_size);

    uint32_t *plt = mtk_find_setter_plt(exec, end, setter);
    if (!plt) {
        LOGE("MTK Bond: setter PLT entry not found");
        return NULL;
    }

    uintptr_t state_match = 0;
    int n_matches = 0;

    for (uint32_t *call = exec + 3; call < end; call++) {
        if ((*call & 0xfc000000u) != 0x94000000u)
            continue; /* BL */

        if (mtk_decode_bl_target(call) != (uintptr_t)plt)
            continue;

        uint32_t *store = call - 1;
        uint32_t *add = call - 2;

        /*
         * STRB W1,[Xn,#0]
         * opcode + Rt fixed; Rn is decoded below.
         */
        if ((*store & 0xffc0001fu) != 0x39000001u)
            continue;

        if (((*store >> 10) & 0xfffu) != 0)
            continue;

        uint32_t base = (*store >> 5) & 0x1fu;

        /*
         * ADD Xn,Xn,#imm12 (or shifted immediate), with Rd=Rn=base.
         */
        if ((*add & 0xffc00000u) != 0x91000000u)
            continue;

        if ((*add & 0x1fu) != base ||
            ((*add >> 5) & 0x1fu) != base)
            continue;

        uint32_t *adrp = NULL;

        /* Search a few instructions backward for ADRP Xbase. */
        for (int back = 3; back <= 8; back++) {
            if (call < exec + back)
                break;

            uint32_t *a = call - back;

            if ((*a & 0x9f00001fu) ==
                (0x90000000u | base)) {
                adrp = a;
                break;
            }
        }

        if (!adrp)
            continue;

        uint32_t add_imm = (*add >> 10) & 0xfffu;
        if (*add & (1u << 22))
            add_imm <<= 12;

        uintptr_t candidate =
            mtk_decode_adrp_page(adrp) + add_imm;

        if (!mtk_addr_has_perm(candidate, 1)) {
            LOGI("MTK Bond: candidate state %p is not writable",
                 (void *)candidate);
            continue;
        }

        if (!state_match) {
            state_match = candidate;
            n_matches = 1;
        } else if (state_match != candidate) {
            LOGE("MTK Bond: ambiguous pairing-state addresses");
            return NULL;
        }
    }

    if (n_matches != 1) {
        LOGE("MTK Bond: pairing-state byte not uniquely identified");
        return NULL;
    }

    LOGI("MTK Bond: pairing-state byte discovered @ %p",
         (void *)state_match);

    return (volatile uint8_t *)state_match;
}

static uint32_t hook_bond_mtk(
    const void *bd_addr, uint32_t bond_type)
{
    if (bond_type == BOND_TYPE_TEMPORARY) {
        LOGI("hook_bond_mtk: TEMPORARY -> PERSISTENT");

        /*
         * The MTK caller stores the incoming type in its global pairing
         * state immediately before calling this setter. Update that byte
         * as well as the setter argument.
         */
        if (g_mtk_pairing_bond_type) {
            *g_mtk_pairing_bond_type =
                (uint8_t)BOND_TYPE_PERSISTENT;
        } else {
            LOGE("hook_bond_mtk: pairing-state pointer unavailable");
        }

        bond_type = BOND_TYPE_PERSISTENT;
    }

    return g_orig_mtk_bond_stub
        ? g_orig_mtk_bond_stub(bd_addr, bond_type)
        : 0;
}

int install_bond_hook_mtk(const char *libname, uint8_t *fn)
{
    if (!fn) return 0;

    if (*(uint32_t *)fn != SCS_SAVE_INSN) {
        LOGE("MTK Bond: exported setter has unexpected prologue @ %p",
             (void *)fn);
        return 0;
    }

    volatile uint8_t *state =
        mtk_find_pairing_bond_type(libname, fn);

    if (!state) {
        LOGE("MTK Bond: refusing partial hook without pairing-state location");
        return 0;
    }

    g_mtk_pairing_bond_type = state;

    if (install_hook(fn, (void *)hook_bond_mtk,
                     (void **)&g_orig_mtk_bond_stub) != 0) {
        g_mtk_pairing_bond_type = NULL;
        LOGE("MTK Bond: failed to install exported setter hook");
        return 0;
    }

    LOGI("MTK Bond: exported setter hooked @ %p", (void *)fn);
    return 1;
}
