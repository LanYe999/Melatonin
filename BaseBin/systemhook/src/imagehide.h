// imagehide.h — PROTOTYPE
// Per-app image hiding: remove jailbreak images from dyld4's loaded list
// (and best-effort from dyld_all_image_infos.infoArray) so in-process
// enumeration (_dyld_image_count / _dyld_get_image_name / _dyld_get_image_header)
// does not reveal them. Decided per-app via policy; executed at dlopen time.
//
// Platform LOCKED to: iOS 17.3.1 / 21D61 / arm64e (offsets reversed from that dyld).
// Other iOS versions deliberately out of scope for now — see IMAGEHIDE_SUPPORTED().
#ifndef IMAGEHIDE_H
#define IMAGEHIDE_H

#include <stdbool.h>

// Hide every currently-loaded image whose recorded path is under jbroot
// (systemhook / TweakLoader / tweaks / ElleKit, etc.).
// Safe to call repeatedly (idempotent-ish: re-scans each call).
// Returns the number of images hidden this call, or -1 on unsupported/failure.
int imagehide_hide_jbroot_images(void);

// Call right after the tweak-load step. `hidden` is true when this app is in
// "hidden" mode (per-app policy from jbserver) — only then are images actually
// removed. The jbroot:/basebin/.imagehide_dryrun and .imagehide_diag markers
// still force log-only / diagnostic runs in the DyldProbe test target.
// Returns the number of images hidden, or -1 on unsupported/failure.
int imagehide_hide_after_dlopen(bool hidden);

// True only on the exact platform these offsets were reversed for.
bool imagehide_supported(void);

// Build a callable trampoline to the real impl of a function before litehook
// overwrites its prologue (shared by the vm_region hooks and netmask).
void *mask_build_trampoline(void *fn);

#endif
