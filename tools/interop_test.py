#!/usr/bin/env python3
"""JS motoru <-> Python (testnet) birlikte çalışabilirlik testi. Gereken: pip install cryptography; node >= 22."""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parent.parent
# Python sunucusu depoda testnet/ altında ya da doğrudan kökte olabilir
src = next(d for d in (root / "testnet", root) if (d / "wasm_decryptor.py").exists())
sys.path.insert(0, str(src))
import wasm_decryptor as wd  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt  # noqa: E402

AAD = b"NFE3"


def make_module(version: int, password: str, inner_name: str, mime: str, data: bytes) -> bytes:
    import struct
    meta = json.dumps({"filename": inner_name, "mime_type": mime, "original_size": len(data)},
                      ensure_ascii=False, separators=(",", ":")).encode()
    inner = b"NFE2" + struct.pack(">I", len(meta)) + meta + data
    inner += b"\0" * (-len(inner) % 65536)
    salt, nonce = os.urandom(16), os.urandom(12)
    pw = password.encode()
    if len(pw) > 64:
        pw = hashlib.sha256(pw).digest()
    key = Scrypt(salt=salt, length=32, n=2 ** 17, r=8, p=1).derive(pw)
    blob = salt + nonce + AESGCM(key).encrypt(nonce, inner, AAD)
    return wd.module_header(len(blob), version) + blob


def decrypt_module(raw: bytes, password: str):
    """WAMR olmadan, saf Python ile çözer (JS çıktısını doğrulamak için)."""
    import struct
    # blob uzunluğu: başlık deterministik; sondan çöz
    for ver in (3, 2):
        hdr_len = len(wd.module_header(len(raw), ver))      # yaklaşık; kesin uzunluğu ara
        for guess in range(len(raw) - hdr_len - 16, len(raw) - hdr_len + 16):
            if guess >= 44 and raw[:len(raw) - guess] == wd.module_header(guess, ver) and len(raw) - guess == len(wd.module_header(guess, ver)):
                blob = raw[len(raw) - guess:]
                pw = password.encode()
                if len(pw) > 64:
                    pw = hashlib.sha256(pw).digest()
                key = Scrypt(salt=blob[:16], length=32, n=2 ** 17, r=8, p=1).derive(pw)
                inner = AESGCM(key).decrypt(blob[16:28], blob[28:], AAD)
                assert inner[:4] == b"NFE2"
                (ml,) = struct.unpack(">I", inner[4:8])
                meta = json.loads(inner[8:8 + ml].decode())
                return ver, meta, inner[8 + ml:8 + ml + meta["original_size"]]
    raise SystemExit("modül başlığı kanonik değil")


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="interop_"))
    fixtures, headers = [], []
    for i, (ver, pw, name, size) in enumerate([(2, "gizli", "foto.jpg", 70001), (3, "pw", "film (1).mp4", 4097), (2, "ç" * 50, "a.txt", 0)]):
        data = bytes((j * 7 + i) & 255 for j in range(size))
        raw = make_module(ver, pw, name, "application/octet-stream", data)
        (tmp / f"py_{i}.wasm").write_bytes(raw)
        (tmp / f"py_{i}.plain").write_bytes(data)
        fixtures.append({"file": f"py_{i}.wasm", "plain": f"py_{i}.plain", "password": pw, "name": name, "version": ver})
    for ver in (1, 2, 3):
        for L in (44, 65600, 3000000):
            headers.append({"version": ver, "blob_len": L, "hex": wd.module_header(L, ver).hex()})
    headers.append({"version": 3, "blob_len": 5 * 2 ** 30, "hex": wd.module_header(5 * 2 ** 30, 3).hex()})   # >4 GiB
    (tmp / "manifest.json").write_text(json.dumps({"fixtures": fixtures, "headers": headers}))
    r = subprocess.run(["node", str(root / "tools/test_engine.js"), str(tmp)])
    if r.returncode != 0:
        sys.exit("JS testleri başarısız")
    print("\nPython ile JS çıktısı doğrulanıyor:")
    for item in json.loads((tmp / "js_out.json").read_text()):
        ver, meta, data = decrypt_module((tmp / item["file"]).read_bytes(), item["password"])
        expected = bytes((i * 31 + 7) & 255 for i in range(item["size"]))
        good = data == expected and meta["filename"] == item["name"] and ver == item["version"]
        print(f"  {'✓' if good else '✗'} {item['file']} (v{ver}, {item['size']} bayt, {item['name']})")
        if not good:
            sys.exit("Python doğrulaması başarısız")
    print("\nBirlikte çalışabilirlik testi BAŞARILI")


if __name__ == "__main__":
    main()
