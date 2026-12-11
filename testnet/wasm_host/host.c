/* WAMR ile şifre çözme sunucusu (ayrı süreç).
 *
 * stdin : u32be pw_len | u32be mod_len | u64be blob_len | u32be bayraklar | parola | modül (veri bölümsüz kod kısmı) | şifreli veri
 *         bayraklar bit0 = memory64 modülü (ofset/uzunluk argümanları i64)
 * stdout: 1 bayt durum (0 = tamam) ; 0 ise u64be uzunluk + düz veri
 * stderr: ilerleme olayları (satır başına bir olay: ADI arg...), parola/anahtar asla yazılmaz
 *
 * Modül kendi doğrusal belleğinde aşamalı çözer (kdf -> ghash -> verify -> ctr); şifreli veri doğrudan
 * stdin'den modülün belleğine okunur (ek kopya yok). Süreç bitince tüm bellek işletim sistemine döner.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <sys/resource.h>
#include "wasm_export.h"

#ifndef INTERP_NAME
#define INTERP_NAME "fast"
#endif
#define MAX_PW 64
#define CHUNK (4u << 20)                               /* 4 MiB: ilerleme ve okuma adımı */
enum { E_OK = 0, E_INPUT = 2, E_INIT = 3, E_LOAD = 4, E_INST = 5, E_CALL = 6, E_DECRYPT = 7 };

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

/* wasm argüman dizisine i32 veya i64 değer ekler (i64 = iki 32-bit yuva, önce alt yarı) */
static uint32_t put(uint32_t *a, uint32_t k, uint64_t v, int wide) {
    a[k++] = (uint32_t)v;
    if (wide) a[k++] = (uint32_t)(v >> 32);
    return k;
}

static void ev(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); va_end(ap);
    fputc('\n', stderr); fflush(stderr);
}

static int read_all(uint8_t *buf, size_t n) {
    while (n) { size_t r = fread(buf, 1, n, stdin); if (!r) return -1; buf += r; n -= r; }
    return 0;
}

static int die(int code) { fputc(code, stdout); fflush(stdout); return code; }

static int call0(wasm_exec_env_t env, wasm_module_inst_t inst, const char *name, uint32_t *argv, uint32_t argc) {
    wasm_function_inst_t f = wasm_runtime_lookup_function(inst, name);
    if (!f) return -1;
    return wasm_runtime_call_wasm(env, f, argc, argv) ? 0 : -1;
}

int main(void) {
    uint8_t hdr[20];
    if (read_all(hdr, 20)) return die(E_INPUT);
    uint32_t pw_len = be32(hdr), mod_len = be32(hdr + 4), flags = be32(hdr + 16);
    uint64_t blob_len = be64(hdr + 8);
    int wide = flags & 1;                              /* memory64 modülü: ofset/uzunluk i64 */
    if (pw_len == 0 || pw_len > MAX_PW || mod_len < 8 || mod_len > (1u << 24) || blob_len < 44) return die(E_INPUT);
    if (!wide && blob_len > 4160618496ULL) return die(E_INPUT);   /* wasm32 tavanı */
    if (blob_len > (1ULL << 40)) return die(E_INPUT);             /* makul üst sınır (1 TiB) */

    /* Bellek tavanı: şifreli veri + scrypt alanı + yorumlayıcı payı (yükleme sınırı değil, kaçak koruması) */
    struct rlimit rl;
    rl.rlim_cur = rl.rlim_max = (rlim_t)(blob_len + (2ULL << 30));
    setrlimit(RLIMIT_AS, &rl);

    uint8_t pw[MAX_PW];
    if (read_all(pw, pw_len)) return die(E_INPUT);
    uint8_t *mod = malloc(mod_len);
    if (!mod || read_all(mod, mod_len)) return die(E_INPUT);

    RuntimeInitArgs init;
    memset(&init, 0, sizeof init);
    init.mem_alloc_type = Alloc_With_System_Allocator;
    if (!wasm_runtime_full_init(&init)) return die(E_INIT);
    uint32_t vmaj = 0, vmin = 0, vpat = 0;
    wasm_runtime_get_version(&vmaj, &vmin, &vpat);
    ev("V %u %u %u %s", vmaj, vmin, vpat, INTERP_NAME);

    char err[128];
    wasm_module_t m = wasm_runtime_load(mod, mod_len, err, sizeof err);
    if (!m) { fprintf(stderr, "ERR yükleme: %s\n", err); return die(E_LOAD); }
    ev("LOADED %u", mod_len);
    wasm_module_inst_t inst = wasm_runtime_instantiate(m, 64 * 1024, 0, err, sizeof err);
    if (!inst) { fprintf(stderr, "ERR örnekleme: %s\n", err); return die(E_INST); }
    wasm_exec_env_t env = wasm_runtime_create_exec_env(inst, 64 * 1024);
    if (!env) return die(E_INST);

    uint32_t a[4];
    if (call0(env, inst, "pw", a, 0)) return die(E_CALL);
    uint64_t pw_off = a[0];
    if (call0(env, inst, "blob", a, 0)) return die(E_CALL);
    uint64_t blob_off = wide ? ((uint64_t)a[1] << 32 | a[0]) : a[0];
    if (!wasm_runtime_validate_app_addr(inst, pw_off, MAX_PW) ||
        !wasm_runtime_validate_app_addr(inst, blob_off, blob_len)) return die(E_CALL);
    ev("INST %llu %llu", (unsigned long long)blob_off, (unsigned long long)blob_len);
    memcpy(wasm_runtime_addr_app_to_native(inst, pw_off), pw, pw_len);
    memset(pw, 0, sizeof pw);

    /* şifreli veri stdin'den doğrudan modül belleğine */
    uint8_t *blob = wasm_runtime_addr_app_to_native(inst, blob_off);
    for (uint64_t off = 0; off < blob_len; off += CHUNK) {
        uint64_t n = blob_len - off < CHUNK ? blob_len - off : CHUNK;
        if (read_all(blob + off, n)) return die(E_INPUT);
        ev("RECV %llu %llu", (unsigned long long)(off + n), (unsigned long long)blob_len);
    }

    ev("KDF_START");
    a[0] = pw_len;
    if (call0(env, inst, "kdf", a, 1) || (int32_t)a[0] != 0) return die(E_CALL);
    ev("KDF_DONE");

    uint64_t ctlen = blob_len - 44, full = ctlen & ~15ULL;
    for (uint64_t off = 0; off < full; off += CHUNK) {
        uint64_t n = full - off < CHUNK ? full - off : CHUNK;
        uint32_t k = put(a, 0, off, wide); k = put(a, k, n, wide);
        if (call0(env, inst, "ghash", a, k)) return die(E_CALL);
        ev("GHASH %llu %llu", (unsigned long long)(off + n), (unsigned long long)full);
    }
    uint32_t k = put(a, 0, ctlen, wide);
    if (call0(env, inst, "verify", a, k)) return die(E_CALL);
    if ((int32_t)a[0] != 0) { ev("VERIFY fail"); return die(E_DECRYPT); }
    ev("VERIFY ok");

    for (uint64_t off = 0; off < ctlen; off += CHUNK) {
        uint64_t n = ctlen - off < CHUNK ? ctlen - off : CHUNK;
        k = put(a, 0, off, wide); k = put(a, k, n, wide);
        if (call0(env, inst, "ctr", a, k)) return die(E_CALL);
        ev("CTR %llu %llu", (unsigned long long)(off + n), (unsigned long long)ctlen);
    }
    if (call0(env, inst, "wipe", a, 0)) return die(E_CALL);

    uint8_t head[9];
    head[0] = 0;
    for (int i = 0; i < 8; i++) head[1 + i] = (uint8_t)(ctlen >> (56 - 8 * i));
    fwrite(head, 1, 9, stdout);
    fwrite(blob + 28, 1, (size_t)ctlen, stdout);
    fflush(stdout);
    ev("DONE");

    wasm_runtime_destroy_exec_env(env);
    wasm_runtime_deinstantiate(inst);
    wasm_runtime_unload(m);
    wasm_runtime_destroy();
    free(mod);
    return 0;
}
