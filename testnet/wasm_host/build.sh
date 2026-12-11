#!/bin/sh
# WAMR + host.c -> wasm_host/wamr_host (hızlı yorumlayıcı, wasm32) ve wasm_host/wamr_host64 (klasik yorumlayıcı, memory64)
# cmake gerekmez; cc/gcc yeterli.   Kullanım: sh build.sh [fast|mem64|all]
set -eu
cd "$(dirname "$0")"
W=../third_party/wamr/core
CC="${CC:-cc}"
case "$(uname -m)" in
  x86_64|amd64)  TARGET=X86_64;  ASM=$W/iwasm/common/arch/invokeNative_em64.s ;;
  aarch64|arm64) TARGET=AARCH64; ASM=$W/iwasm/common/arch/invokeNative_aarch64.s ;;
  *) echo "Desteklenmeyen mimari" >&2; exit 1 ;;
esac

build() {  # $1=çıktı adı  $2=yorumlayıcı kaynağı  $3..=ek tanımlar
  OUT=$1; INTERP=$2; shift 2
  SRCS="host.c
$W/iwasm/common/wasm_application.c $W/iwasm/common/wasm_blocking_op.c $W/iwasm/common/wasm_c_api.c
$W/iwasm/common/wasm_exec_env.c $W/iwasm/common/wasm_loader_common.c $W/iwasm/common/wasm_memory.c
$W/iwasm/common/wasm_native.c $W/iwasm/common/wasm_runtime_common.c
$W/iwasm/interpreter/wasm_loader.c $W/iwasm/interpreter/wasm_runtime.c $W/iwasm/interpreter/$INTERP
$W/shared/utils/*.c $W/shared/mem-alloc/mem_alloc.c $W/shared/mem-alloc/ems/*.c
$W/shared/platform/linux/platform_init.c $W/shared/platform/common/posix/*.c $W/shared/platform/common/libc-util/*.c
$ASM"
  # shellcheck disable=SC2086
  $CC -O3 -std=gnu99 -fPIE -pie -s -o "$OUT" $SRCS "$@" \
    -DBH_PLATFORM_LINUX -DBUILD_TARGET_$TARGET -DBH_MALLOC=wasm_runtime_malloc -DBH_FREE=wasm_runtime_free \
    -DWASM_ENABLE_INTERP=1 -DWASM_ENABLE_AOT=0 -DWASM_ENABLE_JIT=0 \
    -DWASM_ENABLE_LIBC_BUILTIN=0 -DWASM_ENABLE_LIBC_WASI=0 -DWASM_ENABLE_BULK_MEMORY=1 -DWASM_ENABLE_BULK_MEMORY_OPT=1 \
    -DWASM_ENABLE_SIMD=0 -DWASM_ENABLE_REF_TYPES=0 -DWASM_ENABLE_MINI_LOADER=0 -DWASM_ENABLE_MULTI_MODULE=0 \
    -DWASM_ENABLE_SHARED_MEMORY=0 -DWASM_ENABLE_THREAD_MGR=0 -DWASM_ENABLE_LIB_PTHREAD=0 -DWASM_ENABLE_GC=0 \
    -DWASM_DISABLE_HW_BOUND_CHECK=1 -DWASM_HAVE_MREMAP=1 -D_GNU_SOURCE -DWASM_ENABLE_WAMR_COMPILER=0 -DWASM_ENABLE_SPEC_TEST=0 \
    -I$W/iwasm/include -I$W/iwasm/common -I$W/iwasm/interpreter -I$W/iwasm/aot -I$W/shared/platform/common/libc-util \
    -I$W/shared/platform/include -I$W/shared/utils -I$W/shared/mem-alloc -I$W/shared/mem-alloc/ems \
    -I$W/shared/platform/linux -I$W -lm -lpthread
  echo "$OUT derlendi"
}

WHAT="${1:-all}"
if [ "$WHAT" = fast ] || [ "$WHAT" = all ]; then
  build wamr_host wasm_interp_fast.c -DWASM_ENABLE_FAST_INTERP=1 -DWASM_ENABLE_MEMORY64=0 '-DINTERP_NAME="hızlı"'
fi
# memory64 (Wasm 3.0) yalnızca klasik yorumlayıcıda desteklenir (WAMR belgeleri)
if [ "$WHAT" = mem64 ] || [ "$WHAT" = all ]; then
  build wamr_host64 wasm_interp_classic.c -DWASM_ENABLE_FAST_INTERP=0 -DWASM_ENABLE_MEMORY64=1 '-DINTERP_NAME="klasik"'
fi
