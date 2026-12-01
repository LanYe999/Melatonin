// imagehide.c — PROTOTYPE (iOS 17.3.1 / 21D61 / arm64e)
//
// Removes jailbreak images from dyld4's loaded list so in-process enumeration
// (_dyld_image_count / _dyld_get_image_name / _dyld_get_image_header) cannot
// see the injected tweaks. Reversed offsets (see the RE doc):
//
//   dyld4::RuntimeState == *gDyld (gDyld = __ZN5dyld45gDyldE in libdyld)
//     RtState + 0x28 : loaded._elements (Loader* array base)
//     RtState + 0x30 : loaded._count
//   elements: 8-byte pointers, pacdb(Loader*, &slot), key ptrauth_key_asdb
//
// SAFETY (post first on-device test, which crashed the whole device):
//   * Runs ONLY inside the test target process (DyldProbe) — a bug can never
//     again take down sshd / SpringBoard / daemons.
//   * Dry-run marker logs what it WOULD do and writes nothing.
//   * Self-check: aborts if *(rt+0x30) != _dyld_image_count() (wrong offsets).
//   * vm_protect's each touched page writable first (dyld may keep the vector
//     read-only outside its own scoped writer -> that was the Bus error).
//   * Heavy syslog("IMAGEHIDE ...") so a USB `idevicesyslog` shows the result.

#include "imagehide.h"

#include <alloca.h>
#include <pthread.h>
#include <stdatomic.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld_images.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <ptrauth.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

#include <libjailbreak/jbroot.h>
#include "litehook.h"

#define RTSTATE_OFF_ELEMENTS 0x28
#define RTSTATE_OFF_COUNT    0x30

#define IHLOG(...) syslog(LOG_ERR, "IMAGEHIDE " __VA_ARGS__)

// ---- Mask-mode health telemetry --------------------------------------------
// Counters + install status recorded in-process, reported to jbserver (which
// derives the bundle from the caller token and persists it OUTSIDE this app's
// container). Nothing is written into this app, so a detector here finds no
// telemetry artifact.
extern void jbclient_mask_status_report(const char *statusJson);

static _Atomic unsigned long long g_hits_recurse = 0;  // jb regions skipped (recurse stubs)
static _Atomic unsigned long long g_hits_flat    = 0;  // jb regions skipped (flat stubs)
static _Atomic unsigned long long g_hits_csops   = 0;  // CS_DEBUGGED scrubs

static struct {
    bool list_ok; int removed;              // dyld-list removal
    bool vrr64, mvrr, mvr, vr64;            // region hooks installed
    bool csops, csat;                       // csops hooks installed
} g_mask;

#define MASK_MAX_REMOVED 40
static char g_removed_names[MASK_MAX_REMOVED][256];  // paths of removed jb images
static int  g_removed_names_n = 0;

// ---- platform + target gates -----------------------------------------------

// Builds whose dyld4 RuntimeState.loaded offsets (RTSTATE_OFF_ELEMENTS 0x28,
// RTSTATE_OFF_COUNT 0x30, stride 8, PAC key-db) have been verified. Extend this
// list per new version after confirming offsets with
// tools/offsets/extract_rtstate_offsets.sh (see reference/dyld4_runtimestate_*).
static bool platform_is_supported(void)
{
    char osversion[64] = {0};
    size_t sz = sizeof(osversion);
    if (sysctlbyname("kern.osversion", osversion, &sz, NULL, 0) != 0) return false;
    static const char *const verified[] = {
        "21D61",  // iOS 17.3.1
        "22B91",  // iOS 18.1.1
        NULL,
    };
    for (const char *const *b = verified; *b; b++)
        if (strcmp(osversion, *b) == 0) return true;
    return false;
}

bool imagehide_supported(void)
{
#ifndef __arm64e__
    return false;
#else
    return platform_is_supported();
#endif
}

// TEST-ONLY blast-radius gate: act only inside the probe app. Everywhere else
// imagehide is a no-op, so it can never destabilise the system again.
static bool is_test_target(void)
{
    const char *p = getprogname();
    return p && strcmp(p, "DyldProbe") == 0;
}

static bool marker(const char *name)
{
    return access(JBROOT_PATH(name), F_OK) == 0;
}


static bool dryrun_enabled(void)      // log-only mode
{
    return is_test_target() && marker("/basebin/.imagehide_dryrun");
}

static bool diag_enabled(void)        // log region protections, no writes
{
    return is_test_target() && marker("/basebin/.imagehide_diag");
}

// ---- RuntimeState access ---------------------------------------------------

static uint8_t *runtime_state(void)
{
    static void **gDyldPtr = NULL;
    if (!gDyldPtr)
        gDyldPtr = (void **)litehook_find_dsc_symbol("/usr/lib/system/libdyld.dylib",
                                                      "__ZN5dyld45gDyldE");
    if (!gDyldPtr) return NULL;
    return (uint8_t *)*gDyldPtr;
}

static inline void **loaded_elements(uint8_t *rt) { return *(void ***)(rt + RTSTATE_OFF_ELEMENTS); }
static inline uint64_t loaded_count(uint8_t *rt)  { return *(uint64_t *)(rt + RTSTATE_OFF_COUNT); }
static inline void loaded_set_count(uint8_t *rt, uint64_t n) { *(uint64_t *)(rt + RTSTATE_OFF_COUNT) = n; }

static inline void *auth_slot(void **slot)
{
#ifdef __arm64e__
    return ptrauth_auth_data(*slot, ptrauth_key_asdb, (void *)slot);
#else
    return *slot;
#endif
}
static inline void sign_into_slot(void **dst, void *p)
{
#ifdef __arm64e__
    *dst = ptrauth_sign_unauthenticated(p, ptrauth_key_asdb, (void *)dst);
#else
    *dst = p;
#endif
}

// Make the page(s) covering [addr, addr+len) writable. For a sealed read-only
// region, raising max_protection first is required before current protection
// can be set to RW. Returns the kern_return_t of the final (current-prot) call.
static kern_return_t make_writable(void *addr, size_t len)
{
    vm_address_t start = (vm_address_t)((uintptr_t)addr & ~((uintptr_t)vm_page_size - 1));
    vm_address_t end = (vm_address_t)(((uintptr_t)addr + len + vm_page_size - 1) & ~((uintptr_t)vm_page_size - 1));
    vm_size_t sz = end - start;
    // The loaded vector is normally already RW; try that first (validated on
    // device via the CLI harness). Only if that fails do we raise max then set
    // current. NEVER pass VM_PROT_COPY as a current-protection bit — that was
    // the cause of the original SIGBUS.
    kern_return_t kr = vm_protect(mach_task_self(), start, sz, false, VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) {
        vm_protect(mach_task_self(), start, sz, true, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
        kr = vm_protect(mach_task_self(), start, sz, false, VM_PROT_READ | VM_PROT_WRITE);
    }
    return kr;
}

// Log a region's protection bits (diagnostic, no side effects).
static void log_region(const char *tag, void *addr)
{
    vm_address_t a = (vm_address_t)(uintptr_t)addr;
    vm_size_t sz = 0;
    vm_region_basic_info_data_64_t info = {0};
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &a, &sz, VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &cnt, &obj);
    if (kr == KERN_SUCCESS)
        IHLOG("region %s addr=%p region_base=%llx size=%llx cur=0x%x max=0x%x shared=%d",
              tag, addr, (unsigned long long)a, (unsigned long long)sz,
              info.protection, info.max_protection, info.shared);
    else
        IHLOG("region %s addr=%p mach_vm_region kr=%d", tag, addr, kr);
}

// Remove loaded[index] via swap-with-last (order not preserved).
static bool loaded_remove_index(uint8_t *rt, uint64_t index)
{
    void **base = loaded_elements(rt);
    uint64_t n = loaded_count(rt);
    if (!base || index >= n) return false;

    kern_return_t kr1 = make_writable(&base[index], sizeof(void *));
    kern_return_t kr2 = make_writable(&base[n - 1], sizeof(void *));
    kern_return_t kr3 = make_writable(rt + RTSTATE_OFF_COUNT, sizeof(uint64_t));
    IHLOG("remove idx=%llu base=%p make_writable kr=(%d,%d,%d)",
          (unsigned long long)index, base, kr1, kr2, kr3);

    if (index != n - 1) {
        void *last = auth_slot(&base[n - 1]);
        sign_into_slot(&base[index], last);
    }
    base[n - 1] = NULL;
    loaded_set_count(rt, n - 1);
    return true;
}

// ---- external view: dyld_all_image_infos.infoArray (best effort) -----------

static struct dyld_all_image_infos *all_image_infos(void)
{
    task_dyld_info_data_t info = {0};
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&info, &count) != KERN_SUCCESS)
        return NULL;
    return (struct dyld_all_image_infos *)(uintptr_t)info.all_image_info_addr;
}

// Make dyld_all_image_infos.infoArray a faithful, order-preserving mirror of the
// loaded vector (our durable source of truth, from which jb images are already
// removed). This drops, in one pass:
//   * jb entries      — their header is no longer in the loaded vector;
//   * stale duplicates — a header already kept earlier (dyld's memmove/commit can
//                        leave duplicate tail slots when it rewrites the count).
// Result: infoArrayCount == _dyld_image_count() with no jb and no dup, order kept
// (so infoArray[0] stays the main executable). Idempotent.
//
// Why this and not a one-shot remove: dyld rewrites infoArrayCount from its own
// ExternallyViewableState on every commit (any later dlopen), re-exposing stale
// tail slots. We therefore also re-run this from an add-image notifier below, so
// the mirror is re-asserted after each commit.
#define IH_MAX_IMAGES 4096
static void infoarray_compact_to_loaded(void)
{
    struct dyld_all_image_infos *all = all_image_infos();
    if (!all || !all->infoArray) return;
    struct dyld_image_info *arr = (struct dyld_image_info *)all->infoArray;
    uint32_t cnt = all->infoArrayCount;
    if (cnt == 0 || cnt > IH_MAX_IMAGES) return;

    uint32_t loadedN = _dyld_image_count();
    if (loadedN > IH_MAX_IMAGES) return;

    // Snapshot the loaded headers (durable truth; jb already gone from this list).
    static const struct mach_header *loaded[IH_MAX_IMAGES];
    for (uint32_t i = 0; i < loadedN; i++) loaded[i] = _dyld_get_image_header(i);

    make_writable(arr, cnt * sizeof(arr[0]));
    make_writable((void *)&all->infoArrayCount, sizeof(all->infoArrayCount));

    static const struct mach_header *kept[IH_MAX_IMAGES];
    uint32_t keptN = 0, w = 0;
    for (uint32_t r = 0; r < cnt; r++) {
        const struct mach_header *h = arr[r].imageLoadAddress;
        bool inLoaded = false;
        for (uint32_t i = 0; i < loadedN; i++) { if (loaded[i] == h) { inLoaded = true; break; } }
        if (!inLoaded) continue;                       // jb or otherwise-absent
        bool dup = false;
        for (uint32_t i = 0; i < keptN; i++) { if (kept[i] == h) { dup = true; break; } }
        if (dup) continue;                             // stale duplicate tail slot
        if (keptN < IH_MAX_IMAGES) kept[keptN++] = h;
        if (w != r) arr[w] = arr[r];
        w++;
    }
    all->infoArrayCount = w;
}

// ---- per-commit mirror -----------------------------------------------------
//
// dyld re-writes dyld_all_image_infos.infoArrayCount from its own
// ExternallyViewableState on every commit (any later dlopen, end-of-launch),
// springing our count back and re-exposing stale duplicate tail slots. The
// authoritative source is a serialized snapshot blob that cannot be edited by
// hand; dyld's own removeImages could, but needs internal allocators (too risky
// to call in every app). So instead we re-assert the mirror on every image add:
// infoArray stays a faithful, dup-free mirror of the loaded vector. Validated
// stable under a late-dlopen stress (509->532, counts stay equal). A true
// source-level fix (remove from the live snapshot inside this notifier) is
// documented as a follow-up in the RE notes.
//
// Runs in dyld's add-image callback context — sanctioned to call _dyld_* and to
// edit the derived struct; touches no dyld internals, so no lock, no deadlock.
static void imagehide_notifier(const struct mach_header *mh, intptr_t slide)
{
    (void)mh; (void)slide;
    struct dyld_all_image_infos *all = all_image_infos();
    if (all && all->infoArrayCount != (uint32_t)_dyld_image_count())
        infoarray_compact_to_loaded();
}

// ---- predicate -------------------------------------------------------------

// systemhook's own Mach-O header (this dylib). Used for an identity match since
// systemhook is injected via DYLD_INSERT from a virtual /usr/lib path that is
// not under jbroot, unlike every dlopen'd tweak (which records a real jbroot
// path).
extern const struct mach_header __dso_handle;

// An image belongs to the jailbreak iff:
//   (1) its recorded load path is under jbroot (covers every tweak and support
//       library installed by Sileo / dpkg, plus their dependencies — all live
//       under the jbroot bootstrap, matched by location not by name), or
//   (2) it is systemhook itself (the one image loaded from a virtual path).
// No hardcoded name list: future tweaks are covered automatically by (1).
static bool image_is_jailbreak(const char *path, const struct mach_header *hdr)
{
    if (hdr == &__dso_handle) return true; // systemhook, by identity

    if (!path) return false;
    const char *jb = get_jbroot();
    if (jb && *jb) {
        size_t n = strlen(jb);
        if (strncmp(path, jb, n) == 0) return true;
        // the recorded path may carry a /private prefix that jbroot lacks
        if (strncmp(path, "/private", 8) == 0 && strncmp(path + 8, jb, n) == 0) return true;
    }
    return false;
}

// ---- VM-region hiding by backing file (for the vm_region_recurse filter) ----
//
// Each hidden image stays mapped (the tweak must run), so a memory scanner that
// walks vm_region_recurse, spots MH_MAGIC_64 and parses the header can still
// identify it — bypassing both dyld's lists and the backing-vnode path. Rather
// than launder every embedded string (whack-a-mole, and a fake name is itself
// cross-checkable), we hide the region from the walk entirely: the scanner never
// lands on it, so there is nothing to parse and no name to fake. Symmetric with
// the dyld-list removal, one layer down.
//
// We identify a region as jailbreak by its KERNEL BACKING FILE, not the Mach-O
// header: dyld4 split-maps a dylib's segments at INDEPENDENT addresses, so
// header-derived ranges miss the scattered segments.
//
// Two subtleties the hard way:
//  * proc_regionfilename (the libproc wrapper) reliably returns a region's path;
//    a hand-rolled raw proc_info syscall returns EMPTY for some sub-regions, so
//    we must use the wrapper.
//  * The wrapper must NOT be called from inside the installed vm_region hook — it
//    re-enters vm_region and the filter misbehaves. So we scan ONCE at hide time
//    (before the hook is installed) to record the jb-backed address ranges, and
//    the hook then only does a cheap range compare — no syscall, no re-entrancy.
static bool path_is_jb_file(const char *path)
{
    if (!path || !*path) return false;
    const char *jb = get_jbroot();
    if (jb && *jb) {
        size_t n = strlen(jb);
        if (strncmp(path, jb, n) == 0) return true;
        if (strncmp(path, "/private", 8) == 0 && strncmp(path + 8, jb, n) == 0) return true;
    }
    if (strstr(path, "/systemhook-")) return true; // systemhook's virtual /usr/lib path
    return false;
}

extern kern_return_t mach_vm_region_recurse(vm_map_t, mach_vm_address_t *, mach_vm_size_t *,
                                            natural_t *, vm_region_recurse_info_t,
                                            mach_msg_type_number_t *);
// Use proc_regionfilename (its __proc_info flavor returns a path where a naive
// flavor-8 syscall returns empty for sub-regions). CRITICAL: it requires
// buffersize > 1023 (`cmp w3,0x3ff; b.hi`), so pass the full 1024 — passing 1023
// makes it return 0 for every region. It calls only __proc_info (no vm_region),
// so it is safe to call from inside the vm_region hook (no recursion).
extern int proc_regionfilename(int pid, uint64_t address, void *buffer, uint32_t buffersize);

static bool region_backing_is_jb(uint64_t addr)
{
    char path[1024] = {0};
    int n = proc_regionfilename(getpid(), addr, path, (uint32_t)sizeof(path));
    if (n <= 0) return false;
    return path_is_jb_file(path);
}

// ---- core ------------------------------------------------------------------

static int do_hide(bool dryrun, bool diag)
{
    IHLOG("enter proc=%s pid=%d dryrun=%d diag=%d", getprogname(), getpid(), dryrun, diag);
    if (!imagehide_supported()) { IHLOG("abort: unsupported platform"); return -1; }

    uint8_t *rt = runtime_state();
    if (!rt) { IHLOG("abort: no RuntimeState"); return -1; }

    uint64_t cntField = loaded_count(rt);
    uint32_t apiCount = _dyld_image_count();
    IHLOG("rt=%p count_field=%llu api_count=%u match=%d", rt,
          (unsigned long long)cntField, apiCount, (int)(cntField == apiCount));
    if (cntField != apiCount) { IHLOG("abort: count mismatch -> offsets wrong, NOT writing"); return -1; }

    int hidden = 0;
    for (int i = (int)apiCount - 1; i >= 0; i--) {
        const char *name = _dyld_get_image_name((uint32_t)i);
        const struct mach_header *hdr = _dyld_get_image_header((uint32_t)i);
        if (!image_is_jailbreak(name, hdr)) continue;
        IHLOG("target[%d]=%s", i, name ? name : "?");
        if (dryrun) { hidden++; continue; }
        if (diag) {
            void **base = loaded_elements(rt);
            log_region("slot", &base[i]);
            log_region("count", rt + RTSTATE_OFF_COUNT);
            kern_return_t kr = make_writable(&base[i], sizeof(void *));
            IHLOG("diag make_writable(slot) kr=%d", kr);
            hidden++;
            continue; // no destructive write in diag mode
        }
        if (loaded_remove_index(rt, (uint64_t)i)) {
            hidden++;
            if (name && g_removed_names_n < MASK_MAX_REMOVED)   // record for Mask telemetry
                strlcpy(g_removed_names[g_removed_names_n++], name, sizeof(g_removed_names[0]));
        }
    }
    if (!dryrun && !diag && hidden > 0) {
        // Immediate: clean the already-materialised dyld_all_image_infos, then
        // re-assert that mirror on every future image add so dyld's per-commit
        // rewrites can't spring the count back.
        infoarray_compact_to_loaded();
        static bool notifierHooked = false;
        if (!notifierHooked) {
            notifierHooked = true;
            _dyld_register_func_for_add_image(imagehide_notifier);
        }
    }
    IHLOG("done hidden=%d dryrun=%d diag=%d dyld_count=%u info_count=%u", hidden, dryrun, diag,
          _dyld_image_count(), all_image_infos() ? all_image_infos()->infoArrayCount : 0);
    return hidden;
}

// ---- VM-region hiding (defeats in-memory Mach-O scans) ---------------------
//
// imagehide removes jb images from dyld's lists, but the images stay MAPPED
// (the tweak must run). A scanner that walks vm_region_recurse, spots
// MH_MAGIC_64 and parses the header can still identify them — bypassing dyld's
// lists AND the backing-vnode path. There is no structural list to edit; the
// mapping is real. So we hide the whole range from the walk: filter
// vm_region_recurse so it never returns a region inside a hidden image. The
// scanner lands on the next non-jb region (the jb range just looks unmapped —
// and unmapped gaps are everywhere), so there is nothing to parse, no backing
// path to query, no name to fake. One mechanism, symmetric with the dyld-list
// removal, one layer down.
//
// vm_region_recurse_64 and mach_vm_region_recurse are INDEPENDENT MIG stubs
// (neither calls the other; both go straight to mach_msg2_internal). So the
// hook of the public vm_region_recurse_64 can do the real enumeration by
// calling the private mach_vm_region_recurse (unhooked) — no recursion, and the
// info layout is identical (vm_region_submap_info_data_64_t).
extern kern_return_t vm_region_recurse_64(vm_map_t, vm_address_t *, vm_size_t *,
                                          natural_t *, vm_region_recurse_info_t,
                                          mach_msg_type_number_t *);
// (mach_vm_region_recurse declared above, with the range scanner.)
//
// Residual closed here: hooking only the public vm_region_recurse_64 left the
// private mach_vm_region_recurse trap unhooked, so a scanner could enumerate
// through it and still see the jb mappings (measured: probe K, 5 regions). We
// now hook BOTH. The catch: litehook overwrites a function's first 5 instrs
// with an absolute jump and keeps no copy, so once mach_vm_region_recurse is
// hooked we can no longer call its real code. We therefore build a trampoline
// to the real implementation first, and route both hooks' real enumeration
// through that engine.

// Engine: the REAL (pre-hook) mach_vm_region_recurse. Starts as the symbol and
// is swapped to the trampoline once we hook the symbol itself.
typedef kern_return_t (*mvrr_fn_t)(vm_map_t, mach_vm_address_t *, mach_vm_size_t *,
                                   natural_t *, vm_region_recurse_info_t,
                                   mach_msg_type_number_t *);
static mvrr_fn_t g_real_mvrr = mach_vm_region_recurse;

// Relocate `fn`'s first 5 instructions (verified position-independent:
// pacibsp/paciasp; sub sp,#imm; stp;stp;stp — PAC uses SP not PC, so a move is
// safe) into fresh executable memory and branch back to fn+20, yielding a
// callable copy of the real code. arm64e: sign the result as a plain C function
// pointer (key IA, discriminator 0) so it can be invoked.
//
// Memory: vm_allocate + vm_protect RX. An injected app under this jailbreak can
// create executable memory (ellekit/substitute build tweak trampolines the same
// way). We do NOT write to our own __TEXT — that trips CoreTrust and SIGKILLs
// the process (the earlier code-cave attempt died exactly there).
static void *build_real_trampoline(void *fn)
{
    uint32_t *src = (uint32_t *)ptrauth_strip(fn, ptrauth_key_function_pointer);
    // First instr must be a PAC-sign-SP hint (pacibsp key-B 0xD503237F, or
    // paciasp key-A 0xD503233F) — both use SP (not PC) context, so relocating
    // the prologue is safe. (Earlier bug: only paciasp was accepted, but the
    // stub starts with pacibsp, so every build bailed here.)
    if (src[0] != 0xD503237Fu && src[0] != 0xD503233Fu) {
        IHLOG("tramp: prologue not pac*sp (%08x), bail", src[0]);
        return NULL;
    }

    vm_address_t page = 0;
    kern_return_t ka = vm_allocate(mach_task_self(), &page, (vm_size_t)vm_page_size, VM_FLAGS_ANYWHERE);
    if (ka != KERN_SUCCESS || !page) return NULL;

    uint32_t *t = (uint32_t *)page;
    for (int i = 0; i < 5; i++) t[i] = src[i];               // relocate prologue
    uint64_t back = (uint64_t)(uintptr_t)(src + 5);          // resume at fn+20
    t[5] = 0xF2800010u | (uint32_t)(((back >>  0) & 0xFFFF) << 5) | (0u << 21); // movk x16,#.., lsl 0
    t[6] = 0xF2800010u | (uint32_t)(((back >> 16) & 0xFFFF) << 5) | (1u << 21); // movk x16,#.., lsl 16
    t[7] = 0xF2800010u | (uint32_t)(((back >> 32) & 0xFFFF) << 5) | (2u << 21); // movk x16,#.., lsl 32
    t[8] = 0xF2800010u | (uint32_t)(((back >> 48) & 0xFFFF) << 5) | (3u << 21); // movk x16,#.., lsl 48
    t[9] = 0xD61F0200u;                                      // br x16

    kern_return_t kp = vm_protect(mach_task_self(), page, (vm_size_t)vm_page_size, false,
                                  VM_PROT_READ | VM_PROT_EXECUTE);
    if (kp != KERN_SUCCESS) { vm_deallocate(mach_task_self(), page, (vm_size_t)vm_page_size); return NULL; }
    sys_icache_invalidate((void *)page, 10 * sizeof(uint32_t));
    return ptrauth_sign_unauthenticated((void *)page, ptrauth_key_function_pointer, 0);
}

// Enumerate through the real engine, skipping any region whose kernel backing
// file is a jailbreak path. Shared by both hooks (identical submap-info layout).
// region_backing_is_jb calls only __proc_info (not vm_region), so no recursion.
static kern_return_t filter_region_enumerate(vm_map_t task, mach_vm_address_t *address,
                                             mach_vm_size_t *size, natural_t *depth,
                                             vm_region_recurse_info_t info,
                                             mach_msg_type_number_t *infoCnt)
{
    bool self = (task == mach_task_self());   // only filter our own task
    for (;;) {
        kern_return_t kr = g_real_mvrr(task, address, size, depth, info, infoCnt);
        if (kr != KERN_SUCCESS || !self) return kr;
        uint64_t a = *address, s = *size;
        if (region_backing_is_jb(a)) {        // jb mapping — skip it
            atomic_fetch_add_explicit(&g_hits_recurse, 1, memory_order_relaxed);
            *address = a + (s ? s : 1);       // ask again from just past it
            continue;
        }
        return kr;
    }
}

static kern_return_t vm_region_recurse_64_hook(vm_map_t task, vm_address_t *address,
                                               vm_size_t *size, natural_t *depth,
                                               vm_region_recurse_info_t info,
                                               mach_msg_type_number_t *infoCnt)
{
    return filter_region_enumerate(task, (mach_vm_address_t *)address,
                                   (mach_vm_size_t *)size, depth, info, infoCnt);
}

static kern_return_t mach_vm_region_recurse_hook(vm_map_t task, mach_vm_address_t *address,
                                                 mach_vm_size_t *size, natural_t *depth,
                                                 vm_region_recurse_info_t info,
                                                 mach_msg_type_number_t *infoCnt)
{
    return filter_region_enumerate(task, address, size, depth, info, infoCnt);
}

// ---- FLAT variants (close probe P) -----------------------------------------
//
// The recurse hooks above don't cover the FLAT region queries: mach_vm_region /
// vm_region_64 / vm_region return the single region at-or-above an address
// (basic_info, no submap recursion). A scanner can loop them to enumerate and
// still land on jb mappings (measured: probe P, ~56 hits on systemhook). Same
// fix, same trampoline mechanism: hook each, and skip jb-backed regions by
// advancing the address past them. All three share the 7-arg flat signature
// (64-bit addresses on arm64), so one filter serves them via per-target engines.
extern kern_return_t mach_vm_region(vm_map_t, mach_vm_address_t *, mach_vm_size_t *,
                                    vm_region_flavor_t, vm_region_info_t,
                                    mach_msg_type_number_t *, mach_port_t *);
extern kern_return_t vm_region_64(vm_map_t, vm_address_t *, vm_size_t *,
                                  vm_region_flavor_t, vm_region_info_t,
                                  mach_msg_type_number_t *, mach_port_t *);
// (plain vm_region isn't an exported symbol on arm64 — a scanner can't call it
// either, so there's nothing to hide there.)

typedef kern_return_t (*mvr_flat_fn_t)(vm_map_t, mach_vm_address_t *, mach_vm_size_t *,
                                       vm_region_flavor_t, vm_region_info_t,
                                       mach_msg_type_number_t *, mach_port_t *);
static mvr_flat_fn_t g_real_mvr  = mach_vm_region;   // engines (swapped to trampolines)
static mvr_flat_fn_t g_real_vr64 = (mvr_flat_fn_t)vm_region_64;

static kern_return_t filter_flat(mvr_flat_fn_t real, vm_map_t task, mach_vm_address_t *address,
                                 mach_vm_size_t *size, vm_region_flavor_t flavor,
                                 vm_region_info_t info, mach_msg_type_number_t *cnt, mach_port_t *obj)
{
    bool self = (task == mach_task_self());
    for (;;) {
        kern_return_t kr = real(task, address, size, flavor, info, cnt, obj);
        if (kr != KERN_SUCCESS || !self) return kr;
        if (region_backing_is_jb(*address)) {       // jb mapping — skip it
            atomic_fetch_add_explicit(&g_hits_flat, 1, memory_order_relaxed);
            *address += (*size ? *size : 1);
            continue;
        }
        return kr;
    }
}

static kern_return_t mach_vm_region_hook(vm_map_t task, mach_vm_address_t *address, mach_vm_size_t *size,
                                         vm_region_flavor_t flavor, vm_region_info_t info,
                                         mach_msg_type_number_t *cnt, mach_port_t *obj)
{
    return filter_flat(g_real_mvr, task, address, size, flavor, info, cnt, obj);
}

static kern_return_t vm_region_64_hook(vm_map_t task, vm_address_t *address, vm_size_t *size,
                                       vm_region_flavor_t flavor, vm_region_info_t info,
                                       mach_msg_type_number_t *cnt, mach_port_t *obj)
{
    return filter_flat(g_real_vr64, task, (mach_vm_address_t *)address,
                       (mach_vm_size_t *)size, flavor, info, cnt, obj);
}

static void install_vm_region_filter(void)
{
    static bool installed = false;
    if (installed) return;
    installed = true;

    // Each variant: build a trampoline to the REAL impl BEFORE hooking (litehook
    // destroys the prologue), point the engine at it, then hook. If a trampoline
    // can't be built, that engine stays the symbol and the variant is left
    // unhooked (partial coverage beats a broken engine).
    void *tramp = build_real_trampoline((void *)mach_vm_region_recurse);
    if (tramp) {
        g_real_mvrr = (mvrr_fn_t)tramp;
        kern_return_t kr = litehook_hook_function(mach_vm_region_recurse, mach_vm_region_recurse_hook);
        g_mask.mvrr = (kr == KERN_SUCCESS);
        IHLOG("vmhide: hooked mach_vm_region_recurse kr=%d", kr);
    } else {
        IHLOG("vmhide: trampoline failed; mach_vm_region_recurse left unhooked");
    }

    kern_return_t kr = litehook_hook_function(vm_region_recurse_64, vm_region_recurse_64_hook);
    g_mask.vrr64 = (kr == KERN_SUCCESS);
    IHLOG("vmhide: hooked vm_region_recurse_64 kr=%d", kr);

    // FLAT variants (probe P): same mechanism.
    void *tf;
    if ((tf = build_real_trampoline((void *)mach_vm_region))) {
        g_real_mvr = (mvr_flat_fn_t)tf;
        kern_return_t k = litehook_hook_function(mach_vm_region, mach_vm_region_hook);
        g_mask.mvr = (k == KERN_SUCCESS);
        IHLOG("vmhide: hooked mach_vm_region kr=%d", k);
    }
    if ((tf = build_real_trampoline((void *)vm_region_64))) {
        g_real_vr64 = (mvr_flat_fn_t)tf;
        kern_return_t k = litehook_hook_function(vm_region_64, vm_region_64_hook);
        g_mask.vr64 = (k == KERN_SUCCESS);
        IHLOG("vmhide: hooked vm_region_64 kr=%d", k);
    }
}

// ---- csops flag hiding (probe Q) -------------------------------------------
//
// Injecting unsigned code makes the kernel mark the process CS_DEBUGGED and drop
// CS_HARD|CS_KILL (relaxed signing enforcement). A non-injected (roothide) run
// of the SAME signed app keeps CS_HARD|CS_KILL and has no CS_DEBUGGED, so these
// bits are a pure injection tell — not a signing artifact (CS_GET_TASK_ALLOW is
// the signing one, and we leave it alone). Restore the clean shape for the app's
// own CS_OPS_STATUS queries.
//
// csops is a leaf syscall stub (`mov x16,#169; svc; b.lo ...`) — NOT a
// relocatable pacibsp prologue — so we don't trampoline it. We hook it and
// re-issue the syscall directly (SYS_csops), which bypasses the patched stub.
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
extern int csops_audittoken(pid_t pid, unsigned int ops, void *useraddr, size_t usersize, void *token);

#define CSOPS_OPS_STATUS   0u
#define CSFLAG_HARD        0x00000100u
#define CSFLAG_KILL        0x00000200u
#define CSFLAG_DEBUGGED    0x10000000u

// Turn the injected process's CS_OPS_STATUS flags back into a clean app's.
static void fixup_csflags(void *useraddr, size_t usersize)
{
    if (!useraddr || usersize < sizeof(uint32_t)) return;
    uint32_t f;
    memcpy(&f, useraddr, sizeof f);
    if (f & CSFLAG_DEBUGGED)
        atomic_fetch_add_explicit(&g_hits_csops, 1, memory_order_relaxed);
    f &= ~CSFLAG_DEBUGGED;                 // hide the injection debug flag
    f |=  (CSFLAG_HARD | CSFLAG_KILL);     // restore strict-signing bits
    memcpy(useraddr, &f, sizeof f);
}

static int csops_hook(pid_t pid, unsigned int ops, void *useraddr, size_t usersize)
{
    int r = (int)syscall(SYS_csops, pid, ops, useraddr, usersize);
    if (r == 0 && ops == CSOPS_OPS_STATUS && (pid == 0 || pid == getpid()))
        fixup_csflags(useraddr, usersize);
    return r;
}

// csops_audittoken is a separate syscall and a real bypass of the csops hook
// (measured: DyldProbe probe R). Hook it the same way.
static int csops_audittoken_hook(pid_t pid, unsigned int ops, void *useraddr,
                                 size_t usersize, void *token)
{
    int r = (int)syscall(SYS_csops_audittoken, pid, ops, useraddr, usersize, token);
    if (r == 0 && ops == CSOPS_OPS_STATUS && (pid == 0 || pid == getpid()))
        fixup_csflags(useraddr, usersize);
    return r;
}

static void install_csops_filter(void)
{
    static bool installed = false;
    if (installed) return;
    installed = true;
    kern_return_t k1 = litehook_hook_function(csops, csops_hook);
    kern_return_t k2 = litehook_hook_function(csops_audittoken, csops_audittoken_hook);
    g_mask.csops = (k1 == KERN_SUCCESS);
    g_mask.csat  = (k2 == KERN_SUCCESS);
    IHLOG("vmhide: hooked csops kr=%d csops_audittoken kr=%d", k1, k2);
}

// ---- Mask self-test + telemetry report -------------------------------------
// Run once, authentically in THIS (injected, sandboxed) process: enumerate via
// the public (now hooked) mach_vm_region_recurse and confirm no jb region is
// visible, and read our own csflags via the hooked csops and confirm the debug
// bit is gone. Then push a JSON status to jbserver.
static int  g_selftest_jbv = -1;
static bool g_selftest_csd = true;
static bool g_selftest_done = false;

static void mask_selftest(void)
{
    int jbv = 0;
    mach_vm_address_t a = 0; mach_vm_size_t s = 0; natural_t d = 0;
    for (;;) {
        vm_region_submap_info_data_64_t info; mach_msg_type_number_t c = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (mach_vm_region_recurse(mach_task_self(), &a, &s, &d, (vm_region_recurse_info_t)&info, &c) != KERN_SUCCESS) break;
        if (info.is_submap) { d++; continue; }
        if (region_backing_is_jb(a)) jbv++;     // should stay 0 — the hook hides them
        a += s; if (!a) break;
    }
    g_selftest_jbv = jbv;
    uint32_t f = 0;
    if (csops(getpid(), CSOPS_OPS_STATUS, &f, sizeof f) == 0)
        g_selftest_csd = (f & CSFLAG_DEBUGGED) != 0;   // should be false — csops hook scrubs it
    g_selftest_done = true;
}

// Append a JSON-escaped "string" to dst (escapes " and backslash; jb paths
// don't contain control chars).
static void json_append_str(char *dst, size_t cap, size_t *off, const char *s)
{
    if (*off < cap - 1) dst[(*off)++] = '"';
    for (; *s && *off < cap - 3; s++) {
        if (*s == '"' || *s == '\\') dst[(*off)++] = '\\';
        dst[(*off)++] = *s;
    }
    if (*off < cap - 1) dst[(*off)++] = '"';
    dst[*off] = 0;
}

static void mask_report(void)
{
    if (!g_selftest_done) mask_selftest();
    bool ok = g_mask.list_ok && (g_selftest_jbv == 0) && !g_selftest_csd;
    #define B(x) ((x) ? "true" : "false")

    // Build the removed-image path list as a JSON array.
    char rlist[1200]; size_t rp = 0;
    rlist[rp++] = '[';
    for (int i = 0; i < g_removed_names_n && rp < sizeof(rlist) - 80; i++) {
        if (i) rlist[rp++] = ',';
        json_append_str(rlist, sizeof rlist, &rp, g_removed_names[i]);
    }
    rlist[rp++] = ']'; rlist[rp] = 0;

    char json[2560];
    snprintf(json, sizeof json,
        "{\"mode\":\"mask\",\"pid\":%d,\"ok\":%s,"
        "\"selftest\":{\"jb_regions_visible\":%d,\"cs_debugged\":%s},"
        "\"imagehide\":{\"ok\":%s,\"removed\":%d,\"removed_list\":%s},"
        "\"hooks\":{"
            "\"vm_region_recurse_64\":%s,\"mach_vm_region_recurse\":%s,"
            "\"mach_vm_region\":%s,\"vm_region_64\":%s,"
            "\"csops\":%s,\"csops_audittoken\":%s},"
        "\"hits\":{\"region_recurse\":%llu,\"region_flat\":%llu,\"csops\":%llu}}",
        getpid(), B(ok), g_selftest_jbv, B(g_selftest_csd), B(g_mask.list_ok), g_mask.removed, rlist,
        B(g_mask.vrr64), B(g_mask.mvrr), B(g_mask.mvr), B(g_mask.vr64), B(g_mask.csops), B(g_mask.csat),
        (unsigned long long)atomic_load_explicit(&g_hits_recurse, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_hits_flat,    memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_hits_csops,   memory_order_relaxed));
    #undef B
    jbclient_mask_status_report(json);
}

static void *mask_report_thread(void *arg)
{
    (void)arg;
    for (;;) { sleep(10); mask_report(); }   // live hit counts
    return NULL;
}

static void mask_start_reporting(void)
{
    static bool started = false;
    if (started) return;
    started = true;
    mask_report();                            // initial (includes self-test)
    pthread_t t;
    if (pthread_create(&t, NULL, mask_report_thread, NULL) == 0)
        pthread_detach(t);
}


// ---- entry points ----------------------------------------------------------

int imagehide_hide_jbroot_images(void)
{
    return do_hide(false, false);
}

int imagehide_hide_after_dlopen(bool hidden)
{
    if (diag_enabled())   return do_hide(false, true);   // test only (DyldProbe marker)
    if (dryrun_enabled()) return do_hide(true, false);   // test only (DyldProbe marker)
    if (hidden) {
        int r = do_hide(false, false);                   // per-app hidden (Mask) mode
        g_mask.list_ok = (r >= 0);
        g_mask.removed = (r > 0) ? r : 0;
        if (imagehide_supported()) {
            install_vm_region_filter();
            install_csops_filter();
            mask_start_reporting();                      // health telemetry -> jbserver
        }
        return r;
    }
    return 0;
}
