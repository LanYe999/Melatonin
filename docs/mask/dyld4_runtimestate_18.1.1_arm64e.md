# dyld4 `RuntimeState::loaded` 偏移表 — iOS 18.1.1

平台:**iPhone11,8(A12,iPhone Xr)/ iOS 18.1.1 / 22B91 / arm64e**
样本:`ios img/mnt18/usr/lib/dyld`(独立 dyld,带完整 C++ 符号;内核 `xnu-11215.42.1~1 T8020`)
提取:`docs/mask/extract_rtstate_offsets.sh <dyld>`(本表由脚本生成 + 人工核对)
对照基准:`dyld4_runtimestate_17.3.1_arm64e.md`

## 结论:与 17.3.1 完全一致 ✅

| 字段 | 17.3.1 | **18.1.1** | 说明 |
|---|---|---|---|
| `RTSTATE_OFF_ELEMENTS` | 0x28 | **0x28** | `_elements`,`Loader*` 数组基址 |
| `RTSTATE_OFF_COUNT` | 0x30 | **0x30** | `_count`,64-bit(`_dyld_image_count` 截 32 位返回) |
| 元素步长 | 8 | **8** | `add x8, base, idx, lsl #3` |
| PAC | key_asdb + 槽地址 | **key_asdb + 槽地址** | `pacdb`/`autdb`,modifier=槽绝对地址 |

`imagehide.c` 里 `RTSTATE_OFF_ELEMENTS 0x28` / `RTSTATE_OFF_COUNT 0x30` **无需改动**即适用 18.1.1。
iOS 18 的 "gDyld→gAPIs" 改动没有移动 `loaded` 这几个字段。

## 关键函数地址(文件偏移,baddr=0)

| 符号 | 18.1.1 地址 | 17.3.1 |
|---|---|---|
| `dyld4::APIs::_dyld_image_count()` | `0x1c4a4` | 0x534a0 |
| `dyld4::APIs::_dyld_get_image_header(uint)` | `0x228ac`(block `0x22c08`) | 0xce44 |
| `dyld4::APIs::_dyld_get_image_name(uint)` | `0x229b0`(block `0x22b8c`) | 0xcd48 |
| `dyld4::RuntimeState::add(Loader*)` | `0x125c4` ← 注册点 | 0xee04 |
| `dyld4::ExternallyViewableState::addImages(...)` | `0x1c808` | 0x81c4 |
| `dyld4::Atlas::ProcessSnapshot::removeImageAtAddress(uint64)` | `0x5d480` | 0x5dc58 |

> 这些地址仅供定位 / 若走"注册即摘"或"活快照"方案时用;`imagehide` 现采用的"源头移除 + infoArray 不变式"只依赖上面的 0x28/0x30。

## 证据(反汇编,18.1.1)

`_dyld_get_image_header` block 体 @ `0x22c08`:
```
ldr x1, [x0, #0x28]    ; x0=block上下文 → x1=RuntimeState
ldr w8, [x0, #0x30]    ; 捕获的 index
ldr x9, [x1, #0x30]    ; count   = *(RuntimeState+0x30)
cmp x9, x8 ; b.ls …    ; 越界检查
ldr x9, [x1, #0x28]    ; elements= *(RuntimeState+0x28)
add x8, x9, x8, lsl #3 ; slot = base + idx*8
ldr x16, [x8] ; autdb x16, x8   ; 取元素 + 验签(key-db,modifier=槽地址)
```
`RuntimeState::add` @ `0x125c4`:`ldp x8, x9, [x20, #0x28]`(一次取 elements@0x28+count@0x30)、`pacdb x16, x8`、`str x10, [x20, #0x30]`(count 写回)。

## gDyld 获取路径 ✅

`__ZN5dyld45gDyldE` 仍存在于 **libdyld.dylib**(18.1.1):
```
0x1e68bc000  (private|__TPRO_CONST.__dyld4)  __ZN5dyld45gDyldE  libdyld.dylib
```
`litehook_find_dsc_symbol("/usr/lib/system/libdyld.dylib","__ZN5dyld45gDyldE")` 照旧可用,`*gDyld` 即 RuntimeState/APIs(两者同基址,上面 0x28/0x30 对 `*gDyld` 直接成立)。

## ⚠️ 一处 iOS 18 新观察:TPRO

18.1.1 里 gDyld 所在段是 `__TPRO_CONST`(iOS 18 新增的硬件只读保护)。
- 这是 **gDyld 指针本身**被写保护,`imagehide` 只**读** `*gDyld`,不写它 → 不受影响。
- `imagehide` 真正写的是 RuntimeState 的 `loaded` 向量(`_count` / 槽),走的是既有 `make_writable`/`vm_protect` 路径。
- **待真机核对**:确认 `loaded` 向量页在 18.1.1 上 `make_writable` 仍成功(RE 文档里 `VM_PROT_COPY` 那个崩溃教训依旧适用;若 RuntimeState 对象本身落在 TPRO 页,需额外处理)。按 17.3.1 经验大概率 RW 即可,但以真机为准。

## 复现命令
```
docs/mask/extract_rtstate_offsets.sh "ios img/mnt18/usr/lib/dyld"
```
新版本照此:取该版本独立 dyld(IPSW 根 `/usr/lib/dyld`,或 `ipsw dyld extract <cache> /usr/lib/dyld`),跑脚本,把结果补成本目录下 `dyld4_runtimestate_<ver>_arm64e.md`。
