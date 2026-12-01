# roothide Dopamine 3 — with per-app Mask mode

**English** · [中文](README.zh-CN.md)

A fork of **roothide Dopamine 3** that adds a **per-app 3-state injection/hiding
policy ("Mask" mode)**: for each app you choose whether tweaks inject and whether
the jailbreak is hidden from that app's own introspection.

| Mode | Injects tweaks | Hides jailbreak from the app | Use for |
|---|---|---|---|
| **Normal** | ✅ | ❌ | regular use; you want tweaks, don't care about detection |
| **Mask** | ✅ | ✅ | tweaks *and* stealth in one app (banking / games with JB detection) |
| **RootHide** | ❌ | ✅ (nothing to see) | run the app as a clean environment |

The policy is set in the **RootHide Manager** app and enforced at runtime by
`systemhook` (in-process hiding) and `roothidehooks` (device-level hiding).

> **Attribution.** This is a fork. It is **not** an original jailbreak.
> - Jailbreak core: [**opa334/Dopamine**](https://github.com/opa334/Dopamine) — the original Dopamine.
> - roothide architecture + Dopamine 3: [**roothide/Dopamine**](https://github.com/roothide/Dopamine) (a.k.a. Dopamine2-roothide), by [@roothideDev](https://twitter.com/roothideDev).
> - RootHide Manager app: [**roothide/RootHideManagerApp**](https://github.com/roothide/RootHideManagerApp) — MIT, © RootHide. Bundled here under `RootHideManagerApp/` with the 3-mode UI added.
> - Exploits, patchfinder (XPF), ChOma, ElleKit and all other components retain their original authors and licenses.
>
> Everything in this fork is added **on top of** the upstreams, as additive
> changes, so it keeps merging cleanly from `roothide/Dopamine` (`3.x`).

---

## What this fork adds

- **Mask mode** — the `imagehide` runtime that removes jailbreak images at the
  source from a Mask app's own view (dyld image list, `dyld_all_image_infos`,
  `vm_region`, `csops`), plus Mask-aware `canOpenURL` / LaunchServices hiding.
- **Per-app policy pipeline** — `appmode` config + `mask-status` health telemetry
  over jbserver.
- **RootHide Manager 3-mode UI** — per-app Normal / Mask / RootHide selector and a
  Mask health panel.

**📖 Full design, build and the guide to adapt your own iOS version:
[`docs/mask/README.md`](docs/mask/README.md).** Start there if you are on an iOS
build that isn't verified yet — it documents the dyld4 offset extraction
(`docs/mask/extract_rtstate_offsets.sh`) and how to add your build to the
verified allowlist.

**Verified:** iOS 17.3.1 (21D61) and iOS 18.1.1 (22B91), arm64e (A12+). Other
builds: follow the adaptation guide.

---

## Repository layout

| Path | What |
|---|---|
| `BaseBin/` | jailbreak runtime (systemhook, launchdhook, libjailbreak, roothidehooks, …) — where the Mask runtime lives |
| `Application/` | the Dopamine app (produces the installable `.tipa`) |
| `RootHideManagerApp/` | the per-app config app (3-mode UI), bundled from roothide/RootHideManagerApp |
| `docs/mask/` | Mask feature README, offset tables, and the offset-extraction script |

---

## Build

Prerequisites: a **roothide fork of theos** (`$THEOS`), Xcode, `ldid`.

```bash
# jailbreak (BaseBin + app):
export THEOS=/path/to/theos-roothide
make -j$(sysctl -n hw.logicalcpu) NIGHTLY=1        # -> Application/*.tipa + BaseBin/basebin.tar

# just the runtime (for hot-updating an installed jailbreak):
make -C BaseBin -j$(sysctl -n hw.logicalcpu) OPENSSL=1   # -> BaseBin/basebin.tar

# RootHide Manager app:
make -C RootHideManagerApp package FINALPACKAGE=1  # -> RootHideManagerApp/packages/*.deb
```

> **⚠️ The bundled manager is a prebuilt binary — keep it in sync.**
> On jailbreak the bootstrap installs `Application/Dopamine/Resources/roothideapp.deb`
> (`com.roothide.manager`). Like upstream's `sileo.deb` / `zebra.deb`, it is a
> **committed binary** and is **not** rebuilt automatically from `RootHideManagerApp/`.
> After changing the manager source, regenerate and replace it, then rebuild the tipa:
> ```bash
> make -C RootHideManagerApp package FINALPACKAGE=1
> cp RootHideManagerApp/packages/com.roothide.manager_*_iphoneos-arm64e.deb \
>    Application/Dopamine/Resources/roothideapp.deb
> ```
> Skip this and a fresh jailbreak installs the **stale** manager (old UI).

> **⚠️ Full build must be serial.** Run the full build **without `-j`**
> (`make NIGHTLY=1`): the system `/usr/bin/make` is GNU Make 3.81, and theos'
> parallel compile deadlocks at `exploit_server`. For a parallel build,
> `brew install make` and put GNU Make 4.x on `PATH` (what CI does).

Hot-update the runtime on a jailbroken device (triggers a userspace reboot):
```bash
scp BaseBin/basebin.tar mobile@device:/var/mobile/basebin.tar
ssh mobile@device 'sudo "$(jbroot)/basebin/jbctl" update basebin "$(jbroot)/var/mobile/basebin.tar"'
```

Upstream's GitHub-Actions build path still applies — see [`BUILD.md`](BUILD.md).

---

## Upstream links

- Docs: https://github.com/roothide/Developer
- Support: https://twitter.com/roothideDev · Discord: https://discord.gg/ZvY2Yjw8GA

## License

Follows the upstream licenses (see the upstream repos and each component's own
license). `RootHideManagerApp/` is MIT © RootHide.
