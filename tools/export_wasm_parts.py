#!/usr/bin/env python3
"""testnet/wasm_decryptor.py'nin derlediği WebAssembly çözücüsünün sabit parçalarını JSON olarak dışa aktarır.

Android uygulaması (ve tarayıcı motoru) modülü bu parçalardan JavaScript ile birleştirir:
  modül = MAGIC + tür + işlev + bellek(blob_len) + dışa aktarım + kod + veri başlığı(blob_len) + şifreli veri
Bellek ve veri başlığı veri uzunluğuna bağlı olduğundan motor onları kendisi üretir; geri kalanı sabittir.
Kullanım: python3 tools/export_wasm_parts.py [çıktı.json]
"""
import base64
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parent.parent
# Python sunucusu depoda testnet/ altında ya da doğrudan kökte olabilir
src = next(d for d in (root / "testnet", root) if (d / "wasm_decryptor.py").exists())
sys.path.insert(0, str(src))

import wasm_decryptor as wd          # noqa: E402
from wasmc import Compiler           # noqa: E402

out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else \
    root / "android/app/src/main/assets/www/codeparts.json"

consts = Compiler(wd.SOURCE).consts
b64 = lambda b: base64.b64encode(b).decode("ascii")

data = {
    "generator": "tools/export_wasm_parts.py",
    "blob": wd.BLOB,                 # şifreli verinin modül belleğindeki ofseti
    "page": wd.PAGE,
    "key": consts["KEY"],            # scrypt çıktısının (32 bayt) bellekteki ofseti
    "pw": consts["PW"],
    "versions": {},
}
for ver in (1, 2, 3):
    b = wd.built(ver)
    data["versions"][str(ver)] = {
        "types": b64(b.types), "funcs": b64(b.funcs), "exports": b64(b.exports), "code": b64(b.code),
        "mem64": b.mem64,
        "n_funcs": b.n_funcs,
        "code_bytes": sum(b.func_sizes.values()),
        "source_lines": b.source_lines,
        "exports_list": b.export_names,
    }

out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
print(f"{out_path} yazıldı ({out_path.stat().st_size} bayt; sürümler: 1, 2, 3)")
