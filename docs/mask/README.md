# Per-App Mask Mode(逐 App 伪装模式)

在 roothide (Dopamine 3.x) 之上新增的**逐 App 三态注入/隐藏策略**。给每个 App 单独设定:

| 模式 | 注入 tweak | 对该 App 隐藏越狱 | 用途 |
|---|---|---|---|
| **Normal** | ✅ | ❌ | 普通越狱使用,要 tweak 功能、不在意被检测 |
| **Mask** | ✅ | ✅ | 既要 tweak 生效,又要对这个 App 隐藏越狱痕迹(银行/游戏等带检测的 App) |
| **RootHide** | ❌ | ✅(天然) | 完全不注入,App 当作干净环境运行 |

配置由 **RootHide Manager app** 写入,运行时由 **systemhook / roothidehooks** 读取执行。

> 本文件及 `docs/mask/` 下的内容是本 fork 相对上游的新增说明,不修改上游任何文件,便于持续 `git merge` 上游更新。

---

## 1. 架构(改动都是"叠加",不动上游行)

三层,各司其职:

### A. 配置与遥测管线(jbserver)
- 存储:`$JBROOT/var/mobile/Library/RootHide/RootHideConfig.plist` 的 `appmode` 字典(bundleId → 0/1/2)。Manager app 直接读写该文件;legacy `appconfig` 黑名单仍兼容(true → RootHide)。
- jbserver 域新增操作(`JBS_ROOTHIDE_APP_MODE_GET` / `MASK_STATUS_REPORT` / `JAILBREAKD_CHECKIN_STATUS`),见 `BaseBin/libjailbreak/src/jbserver_domains.h`、`BaseBin/launchdhook/src/jbserver/jbdomain_roothide.c`。
- 模式判定:`BaseBin/libroothider/src/blacklist.m` 的 `roothide_app_mode()/_path()`。
- 遥测:Mask App 把 imagehide 自检结果写到 `$JBROOT/var/mobile/Library/RootHide/mask-status/<bundle>.json`,Manager app 的健康面板读取显示。

### B. imagehide 运行时(进程内隐藏)—— Mask 的核心
文件:`BaseBin/systemhook/src/imagehide.{c,h}`,由 systemhook 在 Mask App 内注入后、TweakLoader 加载后调用(`BaseBin/systemhook/src/main.c` 的 `should_enable_tweaks()` + `imagehide_hide_after_dlopen()`)。

它从**源头**移除越狱镜像(非只 hook 返回值),覆盖:
- dyld 已加载镜像列表(`_dyld_image_count` / `_dyld_get_image_*`)—— 直接改 dyld4 `RuntimeState.loaded` 向量
- `dyld_all_image_infos.infoArray`(对外 task_info 视图)—— 维持"镜像不变式"
- `vm_region_recurse_64` / `mach_vm_region_recurse` / `mach_vm_region` / `vm_region_64` —— 隐藏越狱内存区
- `csops` / `csops_audittoken` —— 抹掉注入导致的 `CS_DEBUGGED`、补回 `CS_HARD|CS_KILL`

### C. roothidehooks 的 Mask 感知(设备级隐藏)
文件:`BaseBin/roothidehooks/src/lsd.x`。上游只对**黑名单(RootHide 模式)**客户端隐藏 `canOpenURL` / LaunchServices 枚举;本 fork 新增 `shouldHideJbForClient()`(黑名单 **或** Mask 模式),使 Mask App 也享有 lsd 层隐藏(否则 `canOpenURL:"sileo://"` 之类会暴露)。

### D. netmask 运行时(VPN/代理隐藏)
文件:`BaseBin/systemhook/src/netmask.{c,h}`,仅在 Mask 模式下由 `main.c` 调 `netmask_install()` 装载。把"设备正在用 VPN/代理"这一事实对 Mask App 隐藏——**过滤真实数据**(删掉 VPN 相关条目),不伪造列表,保证与路由/socket 视图一致。用 litehook 内联 hook,trampoline 经 `mask_build_trampoline()` 保留原函数。覆盖所有应用层枚举向量:

- `getifaddrs` —— 删除带 IPv4 的隧道类接口(utun/tun/tap/ppp/ipsec)全部节点,保留链表头(lo0)不动,`freeifaddrs` 安全。
- `CFNetworkCopySystemProxySettings` —— 剥掉 `HTTP(S)/SOCKS/PAC` 代理键、`ExcludeSimpleHostnames`,把 `ExceptionsList` 重置为无代理默认值,并剪掉 `__SCOPED__` 里的隧道条目。全部 CF 符号经 `dlsym` 解析(无链接期 CF 依赖,CFNetwork 未加载时自动跳过)。
- `CFNetworkCopyProxiesForURL` —— 任何 URL 一律返回 `kCFProxyTypeNone`。
- `sysctl(PF_ROUTE, NET_RT_IFLIST / NET_RT_IFLIST2)` —— 这是 getifaddrs 的底层来源,按隧道的**内核接口索引**整条删除路由消息。索引不走 `if_nametoindex()`(Apple 用 getifaddrs 实现它,被我们自己的 hook 隐藏后会返回 0),而是直接读真实 getifaddrs 列表里该接口 AF_LINK 节点的 `sdl_index`。
- `sysctl(PF_ROUTE, NET_RT_DUMP)` —— 路由表。fake-ip 类 VPN(Shadowrocket 等)把每域名 /32 路由挂在**物理接口**索引上,按索引删不掉;额外按隐藏网段删:隧道自身 addr/netmask(兜住网关引用)+ 当隧道落在 RFC2544 benchmark 段时的整个 `198.18.0.0/15`(保留段,永不承载真实流量)。
- `ioctl(SIOCGIFCONF)` —— socket 接口列表,删带 AF_INET 的隧道类 ifreq。

> 自检工具见 `/Users/emily/Desktop/testapp/NetProbe`(自签测试 App,逐向量打 ✅/🔴)。已在 Shadowrocket 开启下真机验证:Mask App 在以上全部向量 + `if_nameindex` 都显示 CLEAN。

---

## 2. 构建与部署

```bash
export THEOS=/path/to/theos-roothide         # 需 roothide 版 theos
make -C BaseBin -j$(sysctl -n hw.logicalcpu) OPENSSL=1   # 产出 BaseBin/basebin.tar
# 或完整出 tipa:  make -j... NIGHTLY=1   (产出 Application/*.tipa)
```

热更新(免重越狱,会触发 userspace reboot):
```bash
scp BaseBin/basebin.tar mobile@device:/var/mobile/basebin.tar
ssh mobile@device 'sudo "$(jbroot)/basebin/jbctl" update basebin "$(jbroot)/var/mobile/basebin.tar"'
```
Manager app 单独构建:`make -C /path/to/RootHideManagerApp package FINALPACKAGE=1` → `dpkg -i` 安装。

> ⚠️ **部署铁律:只能用 `jbctl update basebin <tar>`,不要手动替换单个 basebin dylib。** roothide 的 dyld patch 按**路径信任**(`jbctl trustcache add` 信任的是你传入的那个路径,不是最终 basebin 路径);若直接 `cp` 覆盖 `$(jbroot)/basebin/systemhook-*.dylib`,新文件 cdhash 不被信任,之后**每个新进程**(含 SSH 登录 shell、所有 App)启动即被 AMFI `SIGKILL`——设备表面还活着(已运行进程仍映射旧副本)但起不了任何新进程,只能**硬件强制重启→重新越狱**恢复(重越狱会从 app 包重解包 basebin 自愈)。`jbctl update basebin` 走可信 bootstrap,在 userspace reboot 时正确重建 trustcache(含 arm64/arm64e 两个 slice),是唯一安全路径。tar 内 `basebin/systemhook.dylib` 用通用名(无 jbroot hash 后缀),须 `root:wheel 755`。
>
> 打包别忘强制属主(mac 上 tar 默认记录当前用户):`tar -cf basebin.tar --uid 0 --gid 0 --uname root --gname wheel basebin`。

> 构建小贴士:反复 `make -C BaseBin` 若遇到 `.include/bsm/audit.h ... mtime changed` 的 clang 模块缓存报错,清一下 `$(getconf DARWIN_USER_CACHE_DIR)clang/ModuleCache` 再编即可,与本功能无关。

---

## 3. 适配你自己的 iOS 版本 ⭐

imagehide 的"源头移除"依赖 **dyld4 `RuntimeState.loaded` 的两个偏移**。本仓库按"**每个已验证 build 一条白名单**"维护,新版本只需三步:

### 第 1 步:提取该版本的偏移
拿到目标版本的**独立 dyld 二进制**(带 C++ 符号):IPSW 根文件系统里的 `/usr/lib/dyld`,或
```bash
ipsw extract --dyld --dyld-arch arm64e <your>.ipsw -o /tmp/dsc
ipsw dyld extract /tmp/dsc/.../dyld_shared_cache_arm64e /usr/lib/dyld   # 若根 fs 里没有
```
然后跑脚本:
```bash
docs/mask/extract_rtstate_offsets.sh /path/to/that/dyld
```
输出形如:
```
RTSTATE_OFF_ELEMENTS = 0x28      (_elements)
RTSTATE_OFF_COUNT    = 0x30      (_count)
元素步长             = 8 字节
PAC 方案             = key_asdb + 槽地址  [pacdb 已确认]
```
脚本原理:以 `dyld4::RuntimeState::add(Loader*)` 的 `ldp xA,xB,[xBase,#OFF]` 为锚,并用 `_dyld_get_image_header` 的 block 体交叉校验。详见 `docs/mask/dyld4_runtimestate_*.md`(逆向方法论)。

### 第 2 步:登记 build 到白名单
`kern.osversion`(build 号,如 `22B91`)加进 `BaseBin/systemhook/src/imagehide.c` 的 `platform_is_supported()`:
```c
static const char *const verified[] = {
    "21D61",  // iOS 17.3.1
    "22B91",  // iOS 18.1.1
    "你的build",  // iOS x.y.z   ← 新增
    NULL,
};
```
**若偏移和现有值一样**(到目前为止 17.3.1 与 18.1.1 都是 `0x28/0x30`),加一行即可。
**若偏移不同**,把 `RTSTATE_OFF_ELEMENTS` / `RTSTATE_OFF_COUNT` 改成按 build 分支取值(目前是常量,因为尚未遇到变化)。

### 第 3 步:真机验证
设该 App 为 Mask → 启动 → 看
`$JBROOT/var/mobile/Library/RootHide/mask-status/<bundle>.json`:
```json
{"ok":true,"selftest":{"jb_regions_visible":0,"cs_debugged":false},
 "imagehide":{"ok":true,"removed":3}, ...}
```
`ok:true` + `jb_regions_visible:0` 即成功。运行时还会 `syslog` 打 `IMAGEHIDE ...`(用 `idevicesyslog` 经 USB 看,`log stream` 抓不到),关键行:
`IMAGEHIDE rt=... count_field=N api_count=N match=1`(`match=1` = 偏移正确)。

> 自检失败会打 `IMAGEHIDE abort: ...`:`unsupported platform` = build 不在白名单(回第 2 步);`count mismatch -> offsets wrong` = 偏移不对(回第 1 步);`no RuntimeState` = `gDyld` 没找到(该版本 dyld 结构大改,需另行逆向)。

---

## 4. 已验证版本

| iOS | build | 设备/芯片 | 偏移 | 结果 |
|---|---|---|---|---|
| 17.3.1 | 21D61 | iPhone11,x / A12–A13 | 0x28 / 0x30 | ✅ |
| 18.1.1 | 22B91 | iPhone Xr / A12 | 0x28 / 0x30 | ✅(18 的 `gDyld` 在 `__TPRO_CONST`,只读无碍写 `loaded` 向量) |

---

## 5. 覆盖范围与边界

**Mask 覆盖**(进程内 + 设备级的常见检测向量):
- 越狱痕迹:dyld 镜像枚举、`dyld_all_image_infos`、`vm_region` 系、`csops` 签名标志、`canOpenURL` / LaunchServices 已装 App 枚举(经 roothidehooks lsd)。
- VPN/代理(netmask,见 §1.D):`getifaddrs`、`CFNetworkCopySystemProxySettings`、`CFNetworkCopyProxiesForURL`、`sysctl(NET_RT_IFLIST/IFLIST2/DUMP)`、`ioctl(SIOCGIFCONF)`;`if_nameindex` 底层走 sysctl 故一并被覆盖。

**不在本功能范围**:内核层检测、需要专门逆向的新 dyld 结构(`gDyld` 缺失的版本)、`cfprefsd`/`springboard` 的 Mask 扩展(上游与本 fork 均只对黑名单隐藏,如需可同法扩展)。

**netmask 边界**:VPN 探测依赖"隧道接口当前带 IPv4"来定位。`userspace reboot` 后若 VPN 尚未完全重连(隧道在、但接口未分到 IPv4),残留的 fake-ip 路由在该瞬态可能短暂可见;VPN 完全连上后即自愈。netmask 仅 arm64e(与 imagehide 同,依赖 litehook/PAC)。

**arm64e only**:非 PAC 设备 `imagehide_supported()` 返回 false(摘除算法依赖 arm64e 的 `pacdb` 指针签名)。

---

## 6. 许可与致谢

基于 [roothide/Dopamine](https://github.com/roothide/Dopamine)(上游)与 [opa334/Dopamine](https://github.com/opa334/Dopamine)。imagehide 的 dyld4 `RuntimeState` 逆向方法见 `docs/mask/dyld4_runtimestate_17.3.1_arm64e.md`。遵循上游 license。
