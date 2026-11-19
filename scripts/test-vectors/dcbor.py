"""Minimal dCBOR (draft-mcnally-deterministic-cbor) encoder plus a CBOR
diagnostic-notation printer. Decoding/validation is deliberately NOT done here:
vectors are validated by an independent dCBOR implementation (bc-dcbor-ts).
"""
import math
import struct
import unicodedata


class Tag:
    def __init__(self, tag, value):
        self.tag, self.value = tag, value


def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, fmt, lim in ((24, ">B", 0xFF), (25, ">H", 0xFFFF), (26, ">I", 0xFFFFFFFF),
                         (27, ">Q", 0xFFFFFFFFFFFFFFFF)):
        if n <= lim:
            return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    raise ValueError("integer out of dCBOR range")


def _float(f):
    if math.isnan(f):
        return b"\xf9\x7e\x00"
    if f == int(f) if math.isfinite(f) else False:
        i = int(f)
        if -(2 ** 63) <= i <= 2 ** 64 - 1:      # numeric reduction
            return enc(i)
    for code, fmt in ((0xF9, ">e"), (0xFA, ">f"), (0xFB, ">d")):
        try:
            b = struct.pack(fmt, f)
        except OverflowError:
            continue
        if struct.unpack(fmt, b)[0] == f:
            return bytes([code]) + b
    raise ValueError(f)


def enc(o) -> bytes:
    if o is False:
        return b"\xf4"
    if o is True:
        return b"\xf5"
    if o is None:
        return b"\xf6"
    if isinstance(o, int):
        return _head(0, o) if o >= 0 else _head(1, -1 - o)
    if isinstance(o, float):
        return _float(o)
    if isinstance(o, (bytes, bytearray)):
        return _head(2, len(o)) + bytes(o)
    if isinstance(o, str):
        if unicodedata.normalize("NFC", o) != o:
            raise ValueError("text must be NFC")
        b = o.encode()
        return _head(3, len(b)) + b
    if isinstance(o, list):
        return _head(4, len(o)) + b"".join(enc(x) for x in o)
    if isinstance(o, dict):
        items = sorted((enc(k), enc(v)) for k, v in o.items())
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate key after reduction")
        return _head(5, len(o)) + b"".join(k + v for k, v in items)
    if isinstance(o, Tag):
        return _head(6, o.tag) + enc(o.value)
    raise TypeError(type(o))


# ------------------------------------------------------------------ diagnostic
# A tiny decoder used only for pretty-printing our own output.

def _dec(b, i):
    ib = b[i]; major, ai = ib >> 5, ib & 31; i += 1
    if major == 7:
        if ai == 20: return False, i
        if ai == 21: return True, i
        if ai == 22: return None, i
        fmt = {25: ">e", 26: ">f", 27: ">d"}[ai]; n = struct.calcsize(fmt)
        return struct.unpack(fmt, b[i:i + n])[0], i + n
    if ai < 24: n = ai
    else:
        size = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        n = int.from_bytes(b[i:i + size], "big"); i += size
    if major == 0: return n, i
    if major == 1: return -1 - n, i
    if major == 2: return bytes(b[i:i + n]), i + n
    if major == 3: return b[i:i + n].decode(), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = _dec(b, i); out.append(v)
        return out, i
    if major == 5:
        out = []
        for _ in range(n):
            k, i = _dec(b, i); v, i = _dec(b, i); out.append((k, v))
        return ("map", out), i
    if major == 6:
        v, i = _dec(b, i)
        return Tag(n, v), i


def decode(b):
    v, i = _dec(b, 0)
    assert i == len(b)
    return v


def _is_cbor_map_bytes(v):
    try:
        d = decode(v)
        return isinstance(d, tuple) and d[0] == "map" and enc_from_decoded(d) == v
    except Exception:
        return False


def enc_from_decoded(d):
    if isinstance(d, tuple) and d[0] == "map":
        return _head(5, len(d[1])) + b"".join(enc_from_decoded(k) + enc_from_decoded(v) for k, v in d[1])
    if isinstance(d, list):
        return _head(4, len(d)) + b"".join(enc_from_decoded(x) for x in d)
    if isinstance(d, Tag):
        return _head(6, d.tag) + enc_from_decoded(d.value)
    return enc(d)


def diag(d, indent=0, embed=(), printable_bstr=False):
    """Diagnostic notation. Byte strings that hold a CBOR map are shown as
    << ... >> (embedded CBOR); `printable_bstr` shows ASCII bstrs as '...'."""
    pad = "  " * indent
    if isinstance(d, tuple) and d[0] == "map":
        if not d[1]:
            return "{}"
        parts = [f"{pad}  {diag(k, indent + 1)}: {diag(v, indent + 1, embed, printable_bstr)}"
                 for k, v in d[1]]
        return "{\n" + ",\n".join(parts) + f"\n{pad}}}"
    if isinstance(d, list):
        if not d:
            return "[]"
        parts = [f"{pad}  {diag(x, indent + 1, embed, printable_bstr)}" for x in d]
        return "[\n" + ",\n".join(parts) + f"\n{pad}]"
    if isinstance(d, Tag):
        return f"{d.tag}({diag(d.value, indent, embed, printable_bstr)})"
    if isinstance(d, bytes):
        if d and _is_cbor_map_bytes(d):
            return "<< " + diag(decode(d), indent, embed, printable_bstr) + " >>"
        if d and all(0x20 <= c < 0x7F and c != 0x27 for c in d) and (printable_bstr or d.startswith(b"did:")):
            return "'" + d.decode() + "'"
        return "h'" + d.hex() + "'"
    if isinstance(d, str):
        return '"' + d.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if d is None: return "null"
    if d is True: return "true"
    if d is False: return "false"
    return repr(d)
