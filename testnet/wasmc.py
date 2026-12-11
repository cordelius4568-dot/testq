"""Python alt kümesinden WebAssembly ikili koduna küçük bir derleyici.

Harici araç zinciri (clang, emcc, wabt) gerekmez; şifre çözücü modül her çalıştırmada bu derleyiciyle
üretilir. Desteklenen dil (tamamı işaretsiz tam sayı anlamlı):
  * türler: i32, i64 (parametre/dönüş/yerel değişken açıklamaları)
  * deyimler: atama, +=, if/elif/else, while, for i in range(a, b[, adım]), break, continue, return
  * işleçler: + - * // % & | ^ << >> ~ - ve karşılaştırmalar (işaretsiz), and/or/not (kısa devre yok)
  * yerleşikler: ld8/ld32/ld64, st8/st32/st64, rotl, rotr, i64(x), i32(x), memcopy, memzero, trap
"""
import ast

I32, I64 = "i32", "i64"
VT = {I32: 0x7F, I64: 0x7E}


def uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if (n == 0 and not b & 0x40) or (n == -1 and b & 0x40):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _signed(v: int, bits: int) -> int:
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


class CompileError(Exception):
    pass


# işlem kodları
OPS = {
    I32: {"+": 0x6A, "-": 0x6B, "*": 0x6C, "//": 0x6E, "%": 0x70, "&": 0x71, "|": 0x72, "^": 0x73,
          "<<": 0x74, ">>": 0x76, "==": 0x46, "!=": 0x47, "<": 0x49, ">": 0x4B, "<=": 0x4D, ">=": 0x4F},
    I64: {"+": 0x7C, "-": 0x7D, "*": 0x7E, "//": 0x80, "%": 0x82, "&": 0x83, "|": 0x84, "^": 0x85,
          "<<": 0x86, ">>": 0x88, "==": 0x51, "!=": 0x52, "<": 0x54, ">": 0x56, "<=": 0x58, ">=": 0x5A},
}
CMP = {"==", "!=", "<", ">", "<=", ">="}
AST_BIN = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.FloorDiv: "//", ast.Mod: "%", ast.BitAnd: "&",
           ast.BitOr: "|", ast.BitXor: "^", ast.LShift: "<<", ast.RShift: ">>"}
AST_CMP = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.Gt: ">", ast.LtE: "<=", ast.GtE: ">="}


class Func:
    def __init__(self, node):
        self.name = node.name
        self.params = []
        for a in node.args.args:
            self.params.append((a.arg, self._ty(a.annotation)))
        self.ret = self._ty(node.returns) if node.returns is not None else None
        self.node = node
        self.locals = {}          # ad -> (indeks, tür)
        self.local_types = []     # parametre dışı yerellerin türleri
        self.code = bytearray()
        self.labels = []          # iç içe yapılar: ("block"|"loop"|"if", etiket)
        for n, t in self.params:
            self.locals[n] = (len(self.locals), t)

    @staticmethod
    def _ty(ann):
        if isinstance(ann, ast.Name) and ann.id in VT:
            return ann.id
        raise CompileError("tür açıklaması i32/i64 olmalı")


class Compiler:
    def __init__(self, source: str, mem64: bool = False):
        self.mem64 = mem64                      # True: memory64 (Wasm 3.0) -> bellek adresleri i64
        tree = ast.parse(source)
        self.consts = {}
        self.funcs = {}
        self.order = []
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.consts[node.targets[0].id] = self._const(node.value)
            elif isinstance(node, ast.FunctionDef):
                f = Func(node)
                self.funcs[f.name] = f
                self.order.append(f)
            else:
                raise CompileError(f"desteklenmeyen üst düzey deyim: {type(node).__name__}")
        self.index = {f.name: i for i, f in enumerate(self.order)}

    # ---- sabitler
    def _const(self, node):
        if isinstance(node, ast.Constant) and isinstance(node.value, int):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.consts:
            return self.consts[node.id]
        if isinstance(node, ast.BinOp) and type(node.op) in AST_BIN:
            a, b = self._const(node.left), self._const(node.right)
            return {"+": a + b, "-": a - b, "*": a * b, "//": a // b if b else 0, "%": a % b if b else 0,
                    "&": a & b, "|": a | b, "^": a ^ b, "<<": a << b, ">>": a >> b}[AST_BIN[type(node.op)]]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -self._const(node.operand)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
            return ~self._const(node.operand)
        raise CompileError("sabit ifade değil")

    def _is_const(self, node):
        try:
            self._const(node)
            return True
        except (CompileError, KeyError):
            return False

    # ---- tür çıkarımı
    def tyof(self, f: Func, node):
        """-> I32, I64 veya None (türsüz sabit)."""
        if self._is_const(node):
            return None
        if isinstance(node, ast.Name):
            if node.id in f.locals:
                return f.locals[node.id][1]
            raise CompileError(f"bilinmeyen ad: {node.id}")
        if isinstance(node, ast.BinOp):
            a, b = self.tyof(f, node.left), self.tyof(f, node.right)
            return a or b
        if isinstance(node, ast.UnaryOp):
            return self.tyof(f, node.operand) if not isinstance(node.op, ast.Not) else I32
        if isinstance(node, (ast.Compare, ast.BoolOp)):
            return I32
        if isinstance(node, ast.Call):
            name = node.func.id
            if name in ("ld8", "ld32", "rotl", "rotr", "i32"):
                return I32
            if name in ("ld64", "i64"):
                return I64
            if name in self.funcs:
                return self.funcs[name].ret
        raise CompileError(f"tür çıkarılamadı: {ast.dump(node)[:80]}")

    # ---- ifade üretimi
    def expr(self, f: Func, node, want=None):
        c = f.code
        if isinstance(node, ast.Call) and (node.func.id in ("st8", "st32", "st64", "memcopy", "memzero", "trap") or
                                           (node.func.id in self.funcs and not self.funcs[node.func.id].ret)):
            self.call(f, node, want)
            return None
        ty = self.tyof(f, node) or want or I32
        if self._is_const(node):
            v = self._const(node)
            if ty == I32:
                c += b"\x41" + sleb(_signed(v, 32))
            else:
                c += b"\x42" + sleb(_signed(v, 64))
            return ty
        if isinstance(node, ast.Name):
            c += b"\x20" + uleb(f.locals[node.id][0])
            return ty
        if isinstance(node, ast.BinOp):
            op = AST_BIN[type(node.op)]
            t = self.tyof(f, node) or want or I32
            self.expr(f, node.left, t)
            self.expr(f, node.right, t)
            c.append(OPS[t][op])
            return t
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.Not):
                self.expr(f, node.operand, I32)
                c.append(0x45)
                return I32
            t = self.tyof(f, node) or want or I32
            if isinstance(node.op, ast.Invert):
                self.expr(f, node.operand, t)
                c += (b"\x41\x7f\x73" if t == I32 else b"\x42\x7f\x85")
                return t
            if isinstance(node.op, ast.USub):
                c += b"\x41\x00" if t == I32 else b"\x42\x00"
                self.expr(f, node.operand, t)
                c.append(OPS[t]["-"])
                return t
            raise CompileError("tek terimli işleç desteklenmiyor")
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1:
                raise CompileError("zincirleme karşılaştırma yok")
            t = self.tyof(f, node.left) or self.tyof(f, node.comparators[0]) or I32
            self.expr(f, node.left, t)
            self.expr(f, node.comparators[0], t)
            c.append(OPS[t][AST_CMP[type(node.ops[0])]])
            return I32
        if isinstance(node, ast.BoolOp):
            op = 0x71 if isinstance(node.op, ast.And) else 0x72
            self.expr(f, node.values[0], I32)
            for v in node.values[1:]:
                self.expr(f, v, I32)
                c.append(op)
            return I32
        if isinstance(node, ast.Call):
            self.call(f, node, want)
            return ty
        raise CompileError(f"desteklenmeyen ifade: {type(node).__name__}")

    def addr(self, f: Func, node):
        """Bellek adresi/uzunluğu operandı: wasm32'de i32, memory64'te i64 (i32 ifadeler sıfır genişletilir)."""
        if not self.mem64:
            self.expr(f, node, I32)
            return
        t = self.expr(f, node, I64)
        if t == I32:
            f.code.append(0xAD)                                  # i64.extend_i32_u

    def call(self, f: Func, node, want=None):
        c = f.code
        name = node.func.id
        a = node.args
        if name == "ld8":
            self.addr(f, a[0]); c += b"\x2d\x00\x00"
        elif name == "ld32":
            self.addr(f, a[0]); c += b"\x28\x00\x00"
        elif name == "ld64":
            self.addr(f, a[0]); c += b"\x29\x00\x00"
        elif name == "st8":
            self.addr(f, a[0]); self.expr(f, a[1], I32); c += b"\x3a\x00\x00"
        elif name == "st32":
            self.addr(f, a[0]); self.expr(f, a[1], I32); c += b"\x36\x00\x00"
        elif name == "st64":
            self.addr(f, a[0]); self.expr(f, a[1], I64); c += b"\x37\x00\x00"
        elif name in ("rotl", "rotr"):
            self.expr(f, a[0], I32); self.expr(f, a[1], I32); c.append(0x77 if name == "rotl" else 0x78)
        elif name == "i64":
            self.expr(f, a[0], I32); c.append(0xAD)             # i64.extend_i32_u
        elif name == "i32":
            self.expr(f, a[0], I64); c.append(0xA7)             # i32.wrap_i64
        elif name == "memcopy":                                  # (dst, kaynak, bayt)
            for x in a:
                self.addr(f, x)
            c += b"\xfc\x0a\x00\x00"
        elif name == "memzero":                                  # (dst, bayt)
            self.addr(f, a[0]); c += b"\x41\x00"; self.addr(f, a[1]); c += b"\xfc\x0b\x00"
        elif name == "trap":
            c.append(0x00)
        elif name in self.funcs:
            callee = self.funcs[name]
            if len(a) != len(callee.params):
                raise CompileError(f"{name}: yanlış argüman sayısı")
            for x, (_, t) in zip(a, callee.params):
                self.expr(f, x, t)
            c += b"\x10" + uleb(self.index[name])
        else:
            raise CompileError(f"bilinmeyen işlev: {name}")

    # ---- deyimler
    def local(self, f: Func, name, ty):
        if name not in f.locals:
            f.locals[name] = (len(f.locals), ty)
            f.local_types.append(ty)
        return f.locals[name]

    def block(self, f: Func, body):
        for st in body:
            self.stmt(f, st)

    def depth_to(self, f: Func, kind):
        for i, (k, _) in enumerate(reversed(f.labels)):
            if k == kind:
                return i
        raise CompileError(f"{kind} dışında kullanıldı")

    def stmt(self, f: Func, st):
        c = f.code
        if isinstance(st, ast.AnnAssign):
            idx, ty = self.local(f, st.target.id, Func._ty(st.annotation))
            if st.value is not None:
                self.expr(f, st.value, ty)
                c += b"\x21" + uleb(idx)
        elif isinstance(st, ast.Assign):
            t = st.targets[0]
            if not isinstance(t, ast.Name):
                raise CompileError("yalnızca ad ataması")
            ty = f.locals[t.id][1] if t.id in f.locals else (self.tyof(f, st.value) or I32)
            idx, ty = self.local(f, t.id, ty)
            self.expr(f, st.value, ty)
            c += b"\x21" + uleb(idx)
        elif isinstance(st, ast.AugAssign):
            idx, ty = f.locals[st.target.id]
            c += b"\x20" + uleb(idx)
            self.expr(f, st.value, ty)
            c.append(OPS[ty][AST_BIN[type(st.op)]])
            c += b"\x21" + uleb(idx)
        elif isinstance(st, ast.Expr):
            ty = self.tyof(f, st.value) if isinstance(st.value, ast.Call) and (
                st.value.func.id in ("ld8", "ld32", "ld64", "rotl", "rotr", "i32", "i64") or
                (st.value.func.id in self.funcs and self.funcs[st.value.func.id].ret)) else None
            self.expr(f, st.value)
            if ty:
                c.append(0x1A)                                   # drop
        elif isinstance(st, ast.If):
            self.expr(f, st.test, I32)
            c += b"\x04\x40"
            f.labels.append(("if", None))
            self.block(f, st.body)
            if st.orelse:
                c.append(0x05)
                self.block(f, st.orelse)
            f.labels.pop()
            c.append(0x0B)
        elif isinstance(st, ast.While):
            c += b"\x02\x40\x03\x40"                              # block, loop
            f.labels.append(("block", None)); f.labels.append(("loop", None))
            self.expr(f, st.test, I32)
            c += b"\x45\x0d" + uleb(1)                            # eqz, br_if -> block sonu
            self.block(f, st.body)
            c += b"\x0c" + uleb(0)                                # br -> loop başı
            f.labels.pop(); f.labels.pop()
            c += b"\x0b\x0b"
        elif isinstance(st, ast.For):
            # for i in range(a, b[, adım])
            call = st.iter
            if not (isinstance(call, ast.Call) and call.func.id == "range"):
                raise CompileError("yalnızca range döngüsü")
            args = call.args
            lo, hi, step = (args[0], args[1], args[2]) if len(args) == 3 else \
                           (args[0], args[1], None) if len(args) == 2 else (ast.Constant(0), args[0], None)
            ity = self.tyof(f, hi) or self.tyof(f, lo) or I32
            iv = self.local(f, st.target.id, ity)[0]
            hv = self.local(f, f"__hi{len(f.locals)}", ity)[0]
            self.expr(f, lo, ity); c += b"\x21" + uleb(iv)
            self.expr(f, hi, ity); c += b"\x21" + uleb(hv)
            c += b"\x02\x40\x03\x40"
            f.labels.append(("block", None)); f.labels.append(("loop", None))
            c += b"\x20" + uleb(iv) + b"\x20" + uleb(hv) + bytes([OPS[ity][">="]]) + b"\x0d" + uleb(1)
            # 'continue' adım ekleyebilsin diye gövde ayrı bir blok içinde çalışır
            c += b"\x02\x40"
            f.labels.append(("cont", None))
            self.block(f, st.body)
            f.labels.pop()
            c += b"\x0b"
            c += b"\x20" + uleb(iv)
            if step is None:
                c += (b"\x41\x01" if ity == I32 else b"\x42\x01")
            else:
                self.expr(f, step, ity)
            c.append(OPS[ity]["+"]); c += b"\x21" + uleb(iv)
            c += b"\x0c" + uleb(0)
            f.labels.pop(); f.labels.pop()
            c += b"\x0b\x0b"
        elif isinstance(st, ast.Break):
            c += b"\x0c" + uleb(self.depth_to(f, "block"))
        elif isinstance(st, ast.Continue):
            # for içinde: 'cont' bloğunun sonuna; while içinde: döngü başına
            kinds = [k for k, _ in reversed(f.labels)]
            ci = next(i for i, k in enumerate(kinds) if k in ("cont", "loop"))
            c += b"\x0c" + uleb(ci)
        elif isinstance(st, ast.Return):
            if st.value is not None:
                self.expr(f, st.value, f.ret)
            c.append(0x0F)
        elif isinstance(st, ast.Pass):
            pass
        else:
            raise CompileError(f"desteklenmeyen deyim: {type(st).__name__}")

    def compile_func(self, f: Func) -> bytes:
        self.block(f, f.node.body)
        if f.ret:
            f.code.append(0x00)                                   # unreachable: dönüş türü için
        groups = []
        for t in f.local_types:
            if groups and groups[-1][1] == t:
                groups[-1][0] += 1
            else:
                groups.append([1, t])
        loc = uleb(len(groups)) + b"".join(uleb(n) + bytes([VT[t]]) for n, t in groups)
        body = loc + bytes(f.code) + b"\x0b"
        return uleb(len(body)) + body

    # ---- modül bölümleri
    def type_section_parts(self):
        """-> (tür vektörü içeriği, her işlev için tür indeksi)"""
        sigs, idx = [], []
        for f in self.order:
            sig = (tuple(t for _, t in f.params), f.ret)
            if sig not in sigs:
                sigs.append(sig)
            idx.append(sigs.index(sig))
        out = uleb(len(sigs))
        for ps, r in sigs:
            out += b"\x60" + uleb(len(ps)) + bytes(VT[t] for t in ps) + (b"\x01" + bytes([VT[r]]) if r else b"\x00")
        return out, idx

    def sections(self, exports):
        """Tür, işlev, dışa aktarım ve kod bölümlerini döndürür (bellek/veri çağırana ait).

        exports: [(ad, işlev adı)] ; bellek dışa aktarımı çağıranın bellek bölümüyle birlikte eklenir.
        """
        types, tidx = self.type_section_parts()
        funcs = uleb(len(self.order)) + b"".join(uleb(i) for i in tidx)
        code_bodies = [self.compile_func(f) for f in self.order]
        self.func_sizes = {f.name: len(b) for f, b in zip(self.order, code_bodies)}
        code = uleb(len(code_bodies)) + b"".join(code_bodies)
        exp = uleb(len(exports) + 1)
        exp += uleb(6) + b"memory" + b"\x02\x00"
        for name, fn in exports:
            exp += uleb(len(name)) + name.encode() + b"\x00" + uleb(self.index[fn])
        return types, funcs, exp, code
