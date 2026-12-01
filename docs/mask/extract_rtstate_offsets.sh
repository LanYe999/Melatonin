#!/bin/bash
# extract_rtstate_offsets.sh — 从独立 dyld 二进制提取 dyld4 RuntimeState.loaded 偏移
#
# 用途:为 imagehide(Mask 源头移除)每个 iOS 版本建一份偏移表。
# 输入:一个独立 dyld 二进制(带 C++ 符号),arm64e。
#   取法:从 IPSW 的根文件系统 /usr/lib/dyld,或
#         ipsw extract --dyld 后 ipsw dyld extract <cache> /usr/lib/dyld
# 输出:RTSTATE_OFF_ELEMENTS / RTSTATE_OFF_COUNT / 元素步长 / PAC 方案。
#
# 原理(见 reference 的 RE 文档 §1-§2):
#   dyld4::RuntimeState::add(Loader*) 里有
#     ldp xA, xB, [xBase, #OFF]     ; 一次取出 _elements@OFF 和 _count@OFF+8
#     ... pacdb xR, xS              ; 槽按 key-db(ptrauth_key_asdb)+ 槽地址 签名
#     str  xC, [xBase, #OFF+8]      ; count 写回
#   以 add() 为锚最稳;再用 _dyld_get_image_header 的 block 体交叉校验。
# 故意不用 pipefail/set -e:下面大量 `... | head` 会触发上游 SIGPIPE(退出码 141)
set -u

DYLD="${1:-}"
if [[ -z "$DYLD" || ! -f "$DYLD" ]]; then
  echo "用法: $0 <path/to/standalone/dyld>" >&2
  exit 2
fi

OBJDUMP="$(xcrun --find llvm-objdump)"
ARCH=arm64e

say() { printf '%s\n' "$*"; }

# --- 1) 版本串 -------------------------------------------------------------
VER="$(strings -a "$DYLD" | grep -oE 'Darwin Kernel Version[^"]*|xnu-[0-9.~]+' | head -1 || true)"
say "== dyld: $DYLD"
say "== 内核串: ${VER:-未知}"

# --- 2) 以 RuntimeState::add 为锚 ------------------------------------------
ADD_SYM="$(nm -arch "$ARCH" "$DYLD" 2>/dev/null \
  | awk '/RuntimeState3addEPKNS_6LoaderE$/{print $3; exit}')"
if [[ -z "${ADD_SYM:-}" ]]; then
  say "!! 未找到 RuntimeState::add 符号(二进制可能被 strip)"; exit 3
fi

ADD_DIS="$("$OBJDUMP" --arch="$ARCH" -d --disassemble-symbols="$ADD_SYM" "$DYLD" 2>/dev/null)"

# ldp xA, xB, [xBase, #OFF]  → OFF = _elements, OFF+8 = _count
LDP_LINE="$(printf '%s\n' "$ADD_DIS" | grep -E 'ldp\s+x[0-9]+, x[0-9]+, \[x[0-9]+, #0x[0-9a-f]+\]' | head -1 || true)"
OFF_ELEMENTS="$(printf '%s\n' "$LDP_LINE" | grep -oE '#0x[0-9a-f]+' | head -1 | tr -d '#')"

PAC_OK="$(printf '%s\n' "$ADD_DIS" | grep -cE '\bpacdb\b' || true)"

if [[ -z "${OFF_ELEMENTS:-}" ]]; then
  say "!! 未从 add() 解析到 ldp 偏移,改用 get_image_header 交叉校验"
fi

# --- 3) 用 _dyld_get_image_header 的 block 体交叉校验 ----------------------
HDR_SYM="$(nm -arch "$ARCH" "$DYLD" 2>/dev/null \
  | awk '/_dyld_get_image_headerEj_block_invoke$/{print $3; exit}')"
XCHK_ELEM=""; XCHK_COUNT=""; STRIDE=""
if [[ -n "${HDR_SYM:-}" ]]; then
  HDR_DIS="$("$OBJDUMP" --arch="$ARCH" -d --disassemble-symbols="$HDR_SYM" "$DYLD" 2>/dev/null)"
  # 越界检查用的是 count:  ldr xC,[x1,#OFF_COUNT] ; cmp ... ; 元素: ldr xE,[x1,#OFF_ELEM] ; add ...,lsl #3
  XCHK_COUNT="$(printf '%s\n' "$HDR_DIS" | grep -E 'ldr\s+x[0-9]+, \[x1, #0x[0-9a-f]+\]' | sed -n '1p' | grep -oE '#0x[0-9a-f]+' | tr -d '#')"
  XCHK_ELEM="$(printf '%s\n' "$HDR_DIS"  | grep -E 'ldr\s+x[0-9]+, \[x1, #0x[0-9a-f]+\]' | sed -n '2p' | grep -oE '#0x[0-9a-f]+' | tr -d '#')"
  STRIDE="$(printf '%s\n' "$HDR_DIS" | grep -oE 'lsl #[0-9]+' | head -1 | grep -oE '[0-9]+')"
fi

# --- 4) 汇总 ---------------------------------------------------------------
: "${OFF_ELEMENTS:=${XCHK_ELEM:-?}}"
if [[ "$OFF_ELEMENTS" != "?" ]]; then
  OFF_COUNT="$(printf '0x%x' $(( OFF_ELEMENTS + 8 )))"
else
  OFF_COUNT="${XCHK_COUNT:-?}"
fi
STRIDE_BYTES=$(( 1 << ${STRIDE:-3} ))

say ""
say "================= RuntimeState.loaded 偏移 ================="
say "RTSTATE_OFF_ELEMENTS = ${OFF_ELEMENTS}      (_elements, Loader* 数组基址)"
say "RTSTATE_OFF_COUNT    = ${OFF_COUNT}      (_count, 64-bit)"
say "元素步长             = ${STRIDE_BYTES} 字节"
say "PAC 方案             = key_asdb(key-B data) + modifier=槽绝对地址  $( [[ "${PAC_OK:-0}" -gt 0 ]] && echo '[pacdb 已确认]' || echo '[未见 pacdb,请核对]')"
say "交叉校验(get_image_header block): elements=${XCHK_ELEM:-?} count=${XCHK_COUNT:-?}"
say "==========================================================="
