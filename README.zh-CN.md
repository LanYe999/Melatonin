# roothide Dopamine 3 —— 逐 App 伪装(Mask)模式

[English](README.md) · **中文**

在 **roothide Dopamine 3** 之上新增**逐 App 三态注入/隐藏策略(Mask 模式)**:每个 App
单独选择是否注入 tweak、是否对该 App 隐藏越狱痕迹。

| 模式 | 注入 tweak | 对该 App 隐藏越狱 | 用途 |
|---|---|---|---|
| **Normal** | ✅ | ❌ | 普通使用,要 tweak、不在意被检测 |
| **Mask** | ✅ | ✅ | 既要 tweak 又要隐身(带越狱检测的银行/游戏) |
| **RootHide** | ❌ | ✅(天然) | 完全不注入,App 当干净环境跑 |

策略由 **RootHide Manager** app 设定,运行时由 `systemhook`(进程内隐藏)与
`roothidehooks`(设备级隐藏)执行。

> **署名**。这是一个 fork,**不是**原创越狱。
> - 越狱核心:[**opa334/Dopamine**](https://github.com/opa334/Dopamine) —— 原版 Dopamine。
> - roothide 架构 + Dopamine 3:[**roothide/Dopamine**](https://github.com/roothide/Dopamine),作者 [@roothideDev](https://twitter.com/roothideDev)。
> - RootHide Manager app:[**roothide/RootHideManagerApp**](https://github.com/roothide/RootHideManagerApp) —— MIT,© RootHide,并入 `RootHideManagerApp/` 并加了三态 UI。
> - 漏洞、patchfinder(XPF)、ChOma、ElleKit 等组件保留各自原作者与许可。
>
> 本 fork 的所有改动都是**叠加**在上游之上(不改上游文件),因此能持续从
> `roothide/Dopamine`(`3.x`)干净 merge。

---

## 本 fork 新增了什么

- **Mask 模式** —— `imagehide` 运行时从**源头**移除越狱镜像(dyld 镜像列表、
  `dyld_all_image_infos`、`vm_region`、`csops`),外加 Mask 感知的 `canOpenURL` /
  LaunchServices 隐藏。
- **逐 App 策略管线** —— `appmode` 配置 + `mask-status` 健康遥测(经 jbserver)。
- **RootHide Manager 三态 UI** —— 每 App 的 Normal / Mask / RootHide 选择器 + Mask 健康面板。

**📖 完整设计、构建,以及「适配你自己 iOS 版本」的指南:
[`docs/mask/README.md`](docs/mask/README.md)。** 如果你的 iOS build 还没被验证过,从那里开始——
它说明了 dyld4 偏移提取(`docs/mask/extract_rtstate_offsets.sh`)和如何把你的 build 加进白名单。

**已验证**:iOS 17.3.1(21D61)与 iOS 18.1.1(22B91),arm64e(A12+)。其它 build:按适配指南操作。

---

## 仓库结构

| 路径 | 内容 |
|---|---|
| `BaseBin/` | 越狱运行时(systemhook、launchdhook、libjailbreak、roothidehooks…)—— Mask 运行时所在 |
| `Application/` | Dopamine app(产出可安装的 `.tipa`) |
| `RootHideManagerApp/` | 逐 App 配置 app(三态 UI),并入自 roothide/RootHideManagerApp |
| `docs/mask/` | Mask 功能 README、偏移表、偏移提取脚本 |

---

## 构建

前置:**roothide 版 theos**(`$THEOS`)、Xcode、`ldid`。

```bash
# 越狱(BaseBin + app):
export THEOS=/path/to/theos-roothide
make -j$(sysctl -n hw.logicalcpu) NIGHTLY=1        # -> Application/*.tipa + BaseBin/basebin.tar

# 只编运行时(用于热更新已装越狱):
make -C BaseBin -j$(sysctl -n hw.logicalcpu) OPENSSL=1   # -> BaseBin/basebin.tar

# RootHide Manager app:
make -C RootHideManagerApp package FINALPACKAGE=1  # -> RootHideManagerApp/packages/*.deb
```

> **⚠️ 内置 manager 是预编译二进制 —— 改了源码要手动同步。**
> 越狱时 bootstrap 安装 `Application/Dopamine/Resources/roothideapp.deb`
> (`com.roothide.manager`)。它和上游的 `sileo.deb` / `zebra.deb` 一样是**提交进仓库的二进制**,
> **不会**从 `RootHideManagerApp/` 自动重编。改完 manager 源码后,重打并替换,再重编 tipa:
> ```bash
> make -C RootHideManagerApp package FINALPACKAGE=1
> cp RootHideManagerApp/packages/com.roothide.manager_*_iphoneos-arm64e.deb \
>    Application/Dopamine/Resources/roothideapp.deb
> ```
> 不做这步,新越狱装的就是**旧版** manager(老 UI)。

> **⚠️ 完整构建必须串行。** 完整构建**去掉 `-j`**(`make NIGHTLY=1`):系统
> `/usr/bin/make` 是 GNU Make 3.81,theos 并行编译会在 `exploit_server` 死锁。
> 想并行提速就 `brew install make`,把 GNU Make 4.x 放进 `PATH`(CI 的做法)。

热更新运行时(免重越狱,会触发 userspace reboot):
```bash
scp BaseBin/basebin.tar mobile@device:/var/mobile/basebin.tar
ssh mobile@device 'sudo "$(jbroot)/basebin/jbctl" update basebin "$(jbroot)/var/mobile/basebin.tar"'
```

上游的 GitHub-Actions 构建方式仍适用,见 [`BUILD.md`](BUILD.md)。

---

## 上游链接

- 文档:https://github.com/roothide/Developer
- 支持:https://twitter.com/roothideDev · Discord:https://discord.gg/ZvY2Yjw8GA

## 许可

遵循上游各仓库及各组件自身的许可。`RootHideManagerApp/` 为 MIT © RootHide。
