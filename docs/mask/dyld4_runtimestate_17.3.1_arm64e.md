# dyld4 `RuntimeState::loaded` 结构与摘除算法
平台:iPhone11,x / **iOS 17.3.1 / 21D61 / arm64e**
样本:`extracted/21D61__iPhone11,2_4_6/usr/lib/dyld`(独立 dyld,带完整 C++ 符号)
目标:在进程内从已加载镜像列表安全摘掉一项,使 `_dyld_image_count` / `_dyld_get_image_name` / `_dyld_get_image_header` 以及 `infoArray` 的派生读取一致地看不到它。

## 1. 关键函数地址(文件偏移,baddr=0)
| 符号 | 地址 |
|---|---|
| `dyld4::APIs::_dyld_image_count()` | `0x534a0` |
| `dyld4::APIs::_dyld_get_image_name(uint)` | `0xc02c`(block 体 `0xcd48`) |
| `dyld4::APIs::_dyld_get_image_header(uint)` | `0xce44`(block 体) |
| `dyld4::RuntimeState::add(Loader const*)` | `0xee04`  ← 注册点 |
| `dyld4::RuntimeState::notifyLoad(span<Loader const*>)` | `0xdb38` |

## 2. 容器布局(`dyld4::RuntimeState` 对象,即 `*gDyld`)
容器类型:`lsl::Vector<dyld4::AuthenticatedValue<dyld4::Loader const*>>`(在 `RuntimeState::add` 里显式可见),作为 RuntimeState 成员 `loaded`。

| RuntimeState 偏移 | 字段 | 说明 |
|---|---|---|
| `+0x20` | Vector 对象基址 | `reserve()` 的 this |
| **`+0x28`** | **`_elements`** | 指向 `Loader*` 数组的基址 |
| **`+0x30`** | **`_count`** | 已加载数(64 位;`_dyld_image_count` 截成 32 位返回) |
| `+0x38` | `_capacity` | 容量(OverflowSafeArray 惯例,待确认) |

- 元素步长 = **8 字节**(`add x8, base, idx, lsl 3`)。
- `gDyld`(符号 `__ZN5dyld45gDyldE`)持有该 RuntimeState/APIs 对象指针;roothide 已用 `litehook_find_dsc_symbol` 定位它。

### 证据(两处读取 + 一处写入完全一致)
```
; _dyld_get_image_header block @ 0xce44
ldr x1,[x0,0x28]   ; x1 = RuntimeState
ldr x9,[x1,0x30]   ; count
ldr x9,[x1,0x28]   ; elements base
add x8,x9,idx,lsl 3; slot = base + idx*8
ldr x16,[x8]; autdb x16,x8   ; 取元素并验签
```

## 3. PAC 签名方式(arm64e 关键)
数组每个槽存的是**地址分散签名**的 `Loader*`:
- 签名:`pacdb(Loader*, &slot)` —— **key = APDBKey(ptrauth_key_asdb,进程相关 Data-B),modifier = 该槽的绝对地址**。
- 验签:`autdb(raw, &slot)`。
- 见 `RuntimeState::add`:`pacdb x16, x8`(x8=真实槽地址)后 `str x16,[x8]`;临时槽先 `pacdb x17,x21` 再 `autdb ... x21` 搬运——证明**换槽必须重签**,不能裸 memmove/memcpy。

## 4. 摘除算法(swap-with-last,最小改动)
隐藏索引 `i` 的镜像(不保序,够用):
```
base  = *(void**)(RtState + 0x28)
count = *(uint64_t*)(RtState + 0x30)
slot_i   = base + i*8
slot_last= base + (count-1)*8
raw_last = *(void**)slot_last
plain    = ptrauth_auth_data(raw_last, ptrauth_key_asdb, slot_last)   // 验签旧槽
resigned = ptrauth_sign_unauthenticated(plain, ptrauth_key_asdb, slot_i) // 重签新槽
*(void**)slot_i = resigned
*(uint64_t*)(RtState + 0x30) = count - 1    // count--
```
成本:**1 次验签 + 1 次重签 + 1 次 count 自减**。`_dyld_image_count`/`name`/`header` 同源一致;`infoArray`(对外 task_info)需另行同步(见下)。

保序版:对 `[i+1, count)` 每个元素做 auth(旧槽)→ sign(前移一槽)→ 写入,再 count--。代价高但保持顺序。

## 5. 注册即摘(最优雅)
`RuntimeState::add` @ `0xee04` 是每个 Loader 追加进 `loaded` 的唯一点。tweak 经 `dlopen` → 最终走到 `add`。在它返回后立刻对"刚加的那项"(即末位,索引 count-1)执行摘除,则是"本来就不在",下游天然一致、无需维护 shadow。
- 挂钩方式:litehook 指令 hook `add`(0xee04),或在现有 dlopen hook 返回后调用摘除。
- 注意:`add` 之后还会更新 `infoArray`(供 `task_info`/调试器),若要同时对外隐身,摘除后需一并修正 `dyld_all_image_infos.infoArray`/`infoArrayCount`。

## 6. 待办/下一步
- [ ] 确认 `+0x38` 为 capacity;确认 Vector `+0x20` 前 8 字节(锁/分配器)。
- [ ] 定位 `infoArray` 同步点(`notifyLoad`/`setInitialImageList`),用于对外面一致隐身。
- [ ] systemhook 自身(DYLD_INSERT 加载)不走 `add` 的 dlopen 路径?需单独验证其是否也进 `loaded`。
- [ ] 为 iOS 16 / 18 各建一份本表(偏移可能不同)。

---

## ✅ 真机验证结果(2026-11-15, iPhone11,6 / 17.3.1 / arm64e)

### item 3 — 进程内枚举隐身(loaded 列表):通过
- 偏移确认:`count_field == _dyld_image_count()`,`match=1`(CLI + systemhook 双证)。
- PAC 换签:`ptrauth_key_asdb` + 槽地址 modifier,三种情形全过(末位 / 中间元素 / index 0)。
- systemhook 真机端到端:DyldProbe 报告 513→509,systemhook/libroothide/roothideinit/ImgProbe **4 个镜像从枚举全消失**,`dladdr` 也查不到,**不崩**,设备健康。

### item 1 — 对外 infoArray 隐身(task_info):通过(含持久性)
- `dyld_all_image_infos.infoArray` + `infoArrayCount` 直接编辑成功:CLI 实测 `infoArrayCount` 94→91,`jb_in_infoArray` 3→0。
- **持久性已实测确认 OK**:原担心 iOS 17 的 `ProcessSnapshot + commit` 会把被隐藏项写回 infoArray。实测:隐藏后 dlopen CoreBluetooth(新增 ~91 个镜像、触发 commit),`jb_in_infoArray` 仍为 0 —— **被隐藏的镜像没有回来**。loaded 列表更是从源头摘除,天然持久。
  - 小观察:大量 image-add 后 `_dyld_image_count` 与 `infoArrayCount` 出现 3 的差值(182 vs 185),非 jbroot 镜像,属 dyld 计数差异,不影响隐身。dlclose/卸载路径未单独测(tweak 一般只加载不卸载,优先级低)。

### 关键教训
- 崩溃真因:旧 `make_writable` 把 `VM_PROT_COPY` 当 current-protection 位 → 破坏映射 → SIGBUS。**正确写法**:直接 `vm_protect(…, set_cur=false, READ|WRITE)`;失败才抬 max 再设 cur;**永不**把 COPY 放进 current-prot。(实测该页本就 `cur=0x3=RW`。)
- **不要热替换 systemhook**:它承载 setuid(setid donor),替换会破坏 sudo。迭代用 CLI harness(`ihcli`)——免重越狱、直接 SSH 跑、崩只崩自己。

### 待办
- **item 2 产品化**:去掉 DyldProbe-only 测试门控,接每-app 策略(jbserver / RootHideConfig.plist)+ 界面开关。
- 判据已兼容 `/private/var` 前缀 + jbroot 前缀 + 关键词,通用 jbroot 镜像都能抓。

---

## infoArrayCount 一致性(探测 C) —— 2026-11-16 深挖 + 定稿

### 问题
真机 app(非 CLI)里,隐藏后 `_dyld_image_count()` 稳定 = N-hidden(我们改了 `_loaded`),
但 `dyld_all_image_infos.infoArrayCount` 会被 dyld 在 **launch 收尾 / 后续 dlopen 的 commit**
里写回它自己的全量计数,并重新暴露尾部**陈旧重复槽**(实测:主程序被列 5 次)。
检测器只要 ①跨读 `_dyld_image_count()` vs `infoArrayCount`,或 ②发现同一镜像在 infoArray 里出现多次,即命中。
> 这正是 §4/§84 "小观察:182 vs 185" 当时被忽略的那条,被探测器 C 升级成了检测信号。

### 对外视图机制(RE 确认,21D61/arm64e 文件偏移,baddr=0)
| 符号 | 地址 |
|---|---|
| `ExternallyViewableState::addImages(Alloc&,Alloc&,span<ImageInfo>)` | `0x81c4` |
| `ExternallyViewableState::addImageInfo(Alloc&,ImageInfo const&)` | `0x32804` |
| `ExternallyViewableState::ensureSnapshot(Alloc&)` | `0x2896c` |
| `ExternallyViewableState::commit(Alloc&,Alloc&)` | `0x1c494` → 转发 `0x1c4dc` |
| `ExternallyViewableState::commit(ProcessSnapshot*,Alloc&,Alloc&)` | `0x1c4dc` |
| `ExternallyViewableState::removeImages(Alloc&,Alloc&,span<mach_header*>&)` | `0x5cee8` |
| `ExternallyViewableState::release(Alloc&)` | `0x1b750` |
| `Atlas::ProcessSnapshot::removeImageAtAddress(uint64_t)` | `0x5dc58` ← **两参,无 allocator** |
| `RuntimeState::notifyDebuggerLoad(span<Loader*>)` | `0x7c90`(用于定位 EVS 偏移) |

**对象布局**:
- `ExternallyViewableState` 是 `RuntimeState` 的成员,偏移 **`+0x168`**
  (从 `notifyDebuggerLoad`:`x19=this=RuntimeState` → `add x0, x19, 0x168` 传给 `addImages` 作 EVS `this`)。
- `EVS + 0x00` = `Atlas::ProcessSnapshot*`(即 `*(RuntimeState+0x168)`)。
- `EVS + 0x10` = `os_unfair_lock`(`removeImages` 开头 `os_unfair_lock_lock(this+0x10)`)。
- `EVS + 0x18` = 持久状态对象(FileManager 等);`ensureSnapshot` 从 `[EVS+0x18]→[+0x130]` 的
  **序列化 span** 反序列化出快照。

**生命周期(关键)**:ProcessSnapshot 是**用时才活**的 ——
`ensureSnapshot` 若 `*(EVS)!=null` 直接复用,否则从序列化 blob 新建;`commit` 序列化完 `release` 掉,
`*(EVS)` 归 null。所以 **commit 之间 `*(EVS)` 基本是 null**(后台轮询抓不到,实测 5s 全 null)。
**真正持久的源头 = `EVS+0x18` 里那段序列化 blob**,不是一个可手改的 Vector。

### 已采用方案(已提交 04f4940,已验证)——"镜像不变式"
- `infoarray_compact_to_loaded()`:把 `dyld_all_image_infos.infoArray` 重写成 `_loaded` 向量的
  **保序去重镜像**(丢 jb、丢重复),`infoArrayCount == _dyld_image_count()`,`infoArray[0]` 仍是主程序。
- 经 `_dyld_register_func_for_add_image` 在**每次镜像加入**时重跑,扛住 dyld 的逐次 commit 重写。
- **鲁棒性实测**:隐藏模式迟加载 6 个系统框架(镜像 509→532、逼出大量 commit),C 仍 532/532 一致,
  无重复;叠加多次 idle 采样 + 重启全过。判定:**稳**。
- 性质:**声明式维护一条不变式("对外视图恒等于 loaded 向量")**,干净、低风险;
  缺点是"每次镜像变化擦一遍",非"一次治根"。

### 替代/后续方案(更治根,暂缓 —— 待后续评估)
1. **notifier 里改"活快照"**(最有希望):ProcessSnapshot 在 **add-image 处理期间是活的**
   (`addImageInfo` 里 `ldr x0,[EVS]` 当活快照用)。故应在 `_dyld_register_func_for_add_image`
   回调里(快照正活、且在 dyld 自身串行化上下文中、**可不取 EVS 锁**)对 jb header 调
   `ProcessSnapshot::removeImageAtAddress(*(EVS), hdr)`;下一次 commit 即把 509 序列化进 blob,
   从此 dyld 自身维持一致 = 真·一次治根。**未实测**(之前错在后台轮询——commit 间快照已死)。
2. **调 `ExternallyViewableState::removeImages`**(dyld 原生 dlclose 逻辑,一次性更新快照+旧表+blob):
   需 2 个 dyld 内部 `lsl::Allocator`(persistent + ephemeral)——需再逆 persistent allocator 在
   RuntimeState 的偏移、自建 ephemeral;**在每个隐藏 app 里跑,传错=堆腐坏**,高风险,不优先。
- arm64e 调用约定:算出的 dyld 内部地址,按 litehook 惯例
  `ptrauth_sign_unauthenticated(addr, ptrauth_key_function_pointer, 0)` 再当函数指针调(litehook.c:176)。

### 教训补充
- `syslog(LOG_ERR,"IMAGEHIDE …")` **不进 unified log**,`log show`/`log stream` 抓不到;
  用 **`idevicesyslog`(USB)** 才能看到 IMAGEHIDE 日志。这是本轮定位 `snap: snapshot null, skip` 的关键。
- 靶场(DyldProbe 9 探测器)可**只重编二进制 + `jbctl trustcache add` 原地替换**验证,免重越狱;
  只有改 systemhook 本身才需重编整包 + 重越狱。

---

## 内存区隐身(探测 D / J) —— 2026-11-16 攻克

### 问题
imagehide 把 jb 从 dyld 列表摘掉后,镜像仍**真实映射**(tweak 要运行)。检测器只要
`vm_region_recurse` 遍历自身内存区 + `proc_regionfilename` 读 backing 路径(探测 D),
或读映射 Mach-O 的 `LC_ID_DYLIB`/`LC_LOAD_DYLIB`/`LC_RPATH`(探测 J),就能认出 jb。
内核支撑的真实映射,没有"结构性删除"可言。

### 走过的弯路(都否掉了)
- **洗白 install name**:改成啥都是可交叉验证的破绽(真库→撞车+依赖错绑;不存在→解析不到;
  空→"Mach-O 却无 backing")。用户一针见血:没有干净的假名。
- **匿名加载(mini-dyld)**:绕过 dlopen 自己映射 tweak,从源头无文件身份。但要自己重造
  dyld 的 ObjC/Swift/initializer/异常登记等全套服务,**兼容性是无底洞**;且 systemhook 自身
  仍是 DYLD_INSERT 加载、躲不掉。研究级重写,否决。
- **vroot 良性路径加载**:让 tweak 从看似 `/usr/lib` 的虚拟真实路径加载,proc_regionfilename
  天然返回干净路径。更贴 RootHide 设计,但要改注入器加载路径 + install name 仍需处理。

### 采用方案:hook 内存区枚举(优雅,已验证)
**不改任何名字,直接让 jb 区从枚举里消失** —— 检测器连 Mach-O 头都扫不到,自然没有
路径/名字要圆谎。与 dyld-list 摘除对称,低一层。

- `litehook_hook_function(vm_region_recurse_64, hook)`(公开 API,检测器用的那个)。
- hook 里调**私有** `mach_vm_region_recurse`(与 `vm_region_recurse_64` 是**各自独立的 MIG
  stub**,互不调用、都直接 `mach_msg2_internal`)做真枚举 → **不递归**,info 结构一致。
- 逐区用 `proc_regionfilename` 查 backing;是 jb 文件(jbroot 前缀 / `/systemhook-`)就
  `*address = a + size; continue`**跳过**,检测器落到下一个非 jb 区(jb 区表现为"未映射空隙",
  地址空间里到处都是,毫不起眼)。

### 关键坑(找了十几版才定位)
1. **`proc_regionfilename` 的 buffersize 必须 > 1023**。反汇编:开头 `cmp w3,0x3ff; b.hi`,
   否则**直接返回 0**。传 `sizeof(buf)-1 = 1023` → 对**每个区**都返回 0(withpath=0),
   整套失效。必须传 **1024**。这一个字节让 0.1.13~0.1.18 全废。
2. **别自己拼 proc_info 裸 syscall**:proc_regionfilename 真正用的 flavor 是 **0x1f(31)**、
   结构 0x410 字节;手写 flavor 8(PIDREGIONPATHINFO)对部分子区返回空路径(分散映射的 __DATA 段漏掉)。
   直接调 `proc_regionfilename` 最稳。
3. **proc_regionfilename 只调 `__proc_info`,不碰 vm_region** → 在 hook 里逐区调**无再入**,安全。
   (曾误判为再入,其实是 1 的 buffersize 问题。)
4. **dyld4 分散映射**:一个 dylib 的段在**不连续**地址,`[header, header+span)` 推不出真实范围;
   必须按 backing 路径逐区认,不能从 Mach-O 头算。

符号地址(libsystem_kernel,从 dsc 抽):
| 符号 | vaddr |
|---|---|
| `_proc_regionfilename` | `0x1cf4ebff8`(`bl __proc_info` @ `0x1cf4ec0a8`,flavor=0x1f) |
| `_vm_region_recurse_64` / `_mach_vm_region_recurse` | 各自独立 MIG stub,均走 `mach_msg2_internal` |

### 残留闭合(2026-11-17,commit 1fc9b03 / 19a7a97 / 867d5f9)
原"残留"——检测器走私有 `mach_vm_region_recurse` 或 flat 变体绕过 `vm_region_recurse_64`——已全部堵上:
- hook **全部可调的 region 入口**:`vm_region_recurse_64`、`mach_vm_region_recurse`(私有直陷阱)、
  flat 的 `mach_vm_region` + `vm_region_64`。(`vm_region` 非 64 在 arm64 不是导出符号,检测方也调不到,无需处理。)
- litehook 是**内联改写函数头、不留原指令**,hook 后无法再调真函数。对每个要隐身的入口**先建跳板**:
  把前 5 条指令(`pacibsp/paciasp; sub sp; stp×3`,全 SP 相对、可搬)搬进 `vm_allocate`+`vm_protect(RX)`
  的新内存、尾部跳回 `fn+20`,arm64e 按 C 函数指针签名。recurse 系共用一个 submap 过滤,flat 系共用一个 basic_info 过滤,
  跳过 backing 为 jb 路径的区。
- **csops 签名标志**(探测 Q):注入会让内核标 `CS_DEBUGGED` 并清掉 `CS_HARD|CS_KILL`。
  同一签名 app 在 roothide 模式(不注入)`csflags=0x22003305`、hidden(注入)`0x32003005`——证明是**注入**痕迹非签名。
  hook `csops` **和** `csops_audittoken`(独立 syscall、是 csops hook 的旁路),自查时抹 `CS_DEBUGGED`、补 `CS_HARD|CS_KILL`。
  csops 是叶子 svc 桩(`mov x16,#169; svc; b.lo`),开头非 pacibsp 且第 3 条是 PC 相对 `b.lo`,**不能搬跳板**——
  hook 里直接 `syscall(SYS_csops/SYS_csops_audittoken)` 打内核绕过被 patch 的桩。

### 本轮三条硬教训
1. **`pacibsp = 0xD503237F`,`paciasp = 0xD503233F`**(别弄反)。跳板的 prologue 守卫起初只认 paciasp,
   而 MIG 桩开头是 pacibsp → 每次都在 src0 检查 bail,害得 mach_vm_region_recurse 连续 3 版静默没 hook 上。
2. **可执行内存走 `vm_allocate`+`vm_protect(RX)`**(注入 app 有此权限,同 ellekit 的 tweak 跳板)。
   **绝不写自己的 __TEXT** —— 把自身已签名的 __TEXT 切可写会触发 CoreTrust、进程被 SIGKILL(码洞方案就是这么崩的)。
   "JIT 不行"是伪命题,一直是第 1 条 pacibsp 常量的锅。
3. **P_TRACED 不是注入痕迹**:实测 `p_flag=0x04004084`(无 `P_TRACED`)。它是 ptrace 标志,DYLD 注入不设;
   注入的签名痕迹是 CS_DEBUGGED,别混。—— 残留要先量再补,别凭猜。

### 实测(iPhone11,6 / 17.3.1,签名安装 + 隐藏模式)
DyldProbe **18 探测全清零(0/18)**:A/B/C(dyld 列表·infoArray·计数)、D/K/P(vm_region recurse_64·直陷阱·flat)、
J(Mach-O install-name)、E/F/G/H/I(dlopen/dlsym/fs/env/fork)、N(已装越狱 app)、O(进程枚举)、
Q/R(csops / csops_audittoken)、S(sysctl P_TRACED)。迟加载压力 + 多次重启稳定,不崩。
（务必用**签名安装**而非 TrollStore 测:TrollStore 的额外特权会让 `allInstalledApplications` 返回沙盒 app 本看不到的列表,假阳性。）
