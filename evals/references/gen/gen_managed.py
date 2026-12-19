#!/usr/bin/env python3
"""Deterministic fixture generator for the fathom managed pack
(fathom-evals/1.1, suite "managed").

Emits, under the output directory (default: the repo's
evals/references/files/), the fixture trees:

  managed-pes/            Mini.dll  - hand-crafted minimal ECMA-335 PE
                                    (BSJB root, #~/#Strings/#Blob/#GUID/#US)
                          Mini-truncated.dll - Mini.dll cut to 200 B
                          Native.dll - minimal PE32 with no CLI header
                          notes.txt  - plain text (wrong-format target)
  packed-il2cpp/          GameAssembly.dll + global-metadata.dat +
                          startup-metadata.dat: a complete synthetic
                          instance of the MHY packed IL2CPP format,
                          forward-encoded exactly as the fathom module's
                          own synthetic-fixture unit test builds it
                          (crates/fathom-managed/src/packed_il2cpp.rs,
                          build_fixture): 2 images, 2 types, 3 methods,
                          2 assemblies, 2 pairs.
  packed-il2cpp-corrupt/  same instance with one byte flipped in image
                          record 0's assembly-index dword (startup file
                          offset 12) -> image_assembly_identity refusal.
  packed-il2cpp-bad-magic/ same instance with global byte 0 = 'X'
                          -> MHY-magic refusal.
  packed-il2cpp-truncated/ same dll/startup, global blob cut to 1024 B
                          -> descriptor self-validation refusal.

Every byte is a pinned constant: no timestamps, no randomness.
Regenerating reproduces the MANIFEST hashes byte for byte.
"""
import os
import struct
import sys

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF


def u32(v):
    return v & M32


def p32(buf, off, value):
    buf[off:off + 4] = struct.pack("<I", value & M32)


def p16(buf, off, value):
    buf[off:off + 2] = struct.pack("<H", value & 0xFFFF)


# ---------------------------------------------------------------- packed IL2CPP
# Constants are the format class's reader-code constants, mirrored from
# crates/fathom-managed/src/packed_il2cpp.rs (M5 record constants).
GLOBAL_BASE = 0x198
DESCRIPTOR_DWORDS = 105

STR_OFF_XOR = 0x092D6F59
METHOD_OFF_XOR = 0x69B120D1
METHOD_BYTES_XOR = 0x7089194E
TYPE_BYTES_XOR = 0x78D08CD0
FIELD_BYTES_XOR = 0x1C74B694
IMAGE_BYTES_XOR = 0x76D7E0F8
ASM_COUNT_ADD = 0xAC968A65
IMAGE_OFF_ADD = 0xD45659FB
ASM_A_OFF_XOR = 0x28F4ED11
ASM_B_OFF_ADD = 0xE452AFD8
PAIR_OFF_ADD = 0xC7D79062
PAIR_BYTES_ADD = 0xFB176C95

STR_SEED_XOR = 0x41AE49AC3A6C68A0
STR_SEED_A = 0xE7CDE259D9200326
STR_SEED_B = 0x4B09DFA124FC93D0
STR_WORD_STEP = 0x703E7322025DBE7C

IMG_IDX_MUL = 0x62C3
IMG_T1_XOR = 0x1F31AC2C
IMG_T2_MUL = 0x4FB2EF13
IMG_K_MUL = 0x3CDCFC86
IMG_K2_ADD = 0x7EDE2505
IMG_NAME_ADD = 0x1378035D
IMG_TYPE_START_ADD = 0x7FF873D7
IMG_TYPE_COUNT_ADD = 0x7BC3BAAD
IMG_ASM_XOR = 0x423CA72D
IMG_F1C_ADD = 0x970A4FB6
IMG_F3C_ADD = 0x679203F0
IMG_F40_ADD = 0x36147D3A
IMG_F28_XOR = 0x22720F1D

ASM_A_MUL = 0x0A3749D90550
ASM_A_ADD = 0x7F572D95
ASM_A_XOR = 0x6FCD0D9D
ASM_A_IMG_ADD = 0xE43724B6
ASM_A_F0_XOR = 0x5166CA6A
ASM_A_F0_ADD = 0x42177B2D
ASM_A_F8_ADD = 0x1678F2E7
ASM_A_FC_XOR1 = 0x2A0AB1F9
ASM_A_FC_XOR2 = 0x3AB3A0A5

ASM_B_MUL = 0x02A124251D50
ASM_B_XOR = 0x5887CFAD
ASM_B_KMUL = 0x3A86E8A6


def image_key(index):
    t1 = ((index * IMG_IDX_MUL) & M64) ^ IMG_T1_XOR
    t2 = (t1 * IMG_T2_MUL) & M64
    return (((t2 >> 12) & M32) * IMG_K_MUL) & M32


def encode_string(global_buf, str_base, offset, text):
    data = text.encode()
    seed = STR_SEED_XOR ^ ((STR_SEED_A + STR_SEED_B * offset) & M64)
    for j in range(0, len(data), 8):
        chunk = data[j:j + 8]
        word = bytearray(8)
        word[:len(chunk)] = chunk
        key = (seed + (j // 8) * STR_WORD_STEP) & M64
        cipher = struct.unpack("<Q", bytes(word))[0] ^ key
        at = str_base + offset + j
        global_buf[at:at + 8] = struct.pack("<Q", cipher)
    return (len(data) << 24) | offset


def build_packed():
    """The synthetic instance, byte-identical in construction to the
    Rust module's build_fixture()."""
    str_off = 4096
    method_off = 8192
    glob = bytearray(0x198 + 8192 + 90 + 64)
    glob[0:4] = b"MHY\0"
    str_base = 0x198 + str_off
    id_zero = encode_string(glob, str_base, 0, "Zero.dll")
    id_one = encode_string(glob, str_base, 16, "One.dll")
    id_alpha = encode_string(glob, str_base, 32, "Alpha")
    id_beta = encode_string(glob, str_base, 48, "Beta")
    id_gamma = encode_string(glob, str_base, 64, "GammaLongName")
    mbase = 0x198 + method_off
    methods = [
        (0x11111111, id_alpha, 0, 0x22222222, 0x06000001, bytes(range(1, 11))),
        (0x33333333, id_beta, 1, 0x44444444, 0x06000001, bytes(10)),
        (0x55555555, id_gamma, 1, 0x66666666, 0x06000002, bytes([9] * 10)),
    ]
    for i, (f0, nid, ty, f12, tok, tail) in enumerate(methods):
        off = mbase + i * 30
        p32(glob, off, f0)
        p32(glob, off + 4, nid)
        p32(glob, off + 8, ty)
        p32(glob, off + 12, f12)
        p32(glob, off + 16, tok)
        glob[off + 20:off + 30] = tail

    startup = bytearray(1024)
    image_specs = [
        (id_zero, 0, 1, 0xAAAA0001, 0xBBBB0002, 0xCCCC0003, 0xDDDD0004),
        (id_one, 1, 1, 0xAAAA0011, 0xBBBB0012, 0xCCCC0013, 0xDDDD0014),
    ]
    for i, (nid, ts, tc, f1c, f3c, f40, f28) in enumerate(image_specs):
        k = image_key(i)
        k2 = (k + IMG_K2_ADD) & M32
        off = i * 40
        p32(startup, off, 0xDEADBEEF)
        p32(startup, off + 4, u32(f40 + k - IMG_F40_ADD))
        p32(startup, off + 8, u32(f28 + k2) ^ IMG_F28_XOR)
        p32(startup, off + 12, u32(i + k2) ^ IMG_ASM_XOR)
        p32(startup, off + 16, 0x12345678)
        p32(startup, off + 20, u32(f1c + k - IMG_F1C_ADD))
        p32(startup, off + 24, u32(tc + k - IMG_TYPE_COUNT_ADD))
        p32(startup, off + 28, u32(f3c + k - IMG_F3C_ADD))
        p32(startup, off + 32, u32(ts + k - IMG_TYPE_START_ADD))
        p32(startup, off + 36, u32(nid + k - IMG_NAME_ADD))
    for i in range(2):
        ca = ((((i * ASM_A_MUL) & M64) >> 17) & M32)
        ca = u32(ca + ASM_A_ADD) ^ ASM_A_XOR
        off = 128 + i * 16
        f0 = 0xF0000000 + i
        f8 = 0xF8000000 + i
        fc = 0xFC000000 + i
        p32(startup, off, u32(f0 - ASM_A_F0_ADD + ca) ^ ASM_A_F0_XOR)
        p32(startup, off + 4, u32(i + ca - ASM_A_IMG_ADD))
        p32(startup, off + 8, u32(f8 + ca - ASM_A_F8_ADD))
        p32(startup, off + 12, u32((fc ^ ASM_A_FC_XOR2) + ca) ^ ASM_A_FC_XOR1)
        kb = (((((i * ASM_B_MUL) & M64) >> 10) & M32) ^ ASM_B_XOR)
        kb = (kb * ASM_B_KMUL) & M32
        boff = 256 + i * 44
        for j in range(11):
            stage1 = 0xA5000000 + i * 0x100 + j
            p32(startup, boff + j * 4, stage1 ^ kb)
    p32(startup, 512, 0)
    p32(startup, 516, 111)
    p32(startup, 520, 2)
    p32(startup, 524, 222)

    d = [0] * DESCRIPTOR_DWORDS
    d[0] = 0x0059484D  # 'MHY\0' little-endian
    d[0x108 // 4] = str_off ^ STR_OFF_XOR
    d[0x158 // 4] = method_off ^ METHOD_OFF_XOR
    d[0x48 // 4] = 90 ^ METHOD_BYTES_XOR
    d[0xC4 // 4] = 160 ^ TYPE_BYTES_XOR
    d[0x154 // 4] = 24 ^ FIELD_BYTES_XOR
    d[0x7C // 4] = 80 ^ IMAGE_BYTES_XOR
    d[0x114 // 4] = u32((2 << 4) - ASM_COUNT_ADD)
    d[0xF4 // 4] = u32(0 - IMAGE_OFF_ADD)
    d[0xF0 // 4] = 128 ^ ASM_A_OFF_XOR
    d[0x160 // 4] = u32(256 - ASM_B_OFF_ADD)
    d[0x120 // 4] = u32(512 - PAIR_OFF_ADD)
    d[0x30 // 4] = u32(16 - PAIR_BYTES_ADD)

    dll = bytearray(0x200 + DESCRIPTOR_DWORDS * 4)
    dll[0:2] = b"MZ"
    p32(dll, 0x3C, 0x80)
    dll[0x80:0x84] = b"PE\0\0"
    p16(dll, 0x86, 1)
    p16(dll, 0x94, 0xF0)
    secoff = 0x80 + 24 + 0xF0
    dll[secoff:secoff + 8] = b".data\0\0\0"
    p32(dll, secoff + 8, 0x1000)
    p32(dll, secoff + 12, 0x1000)
    p32(dll, secoff + 16, DESCRIPTOR_DWORDS * 4)
    p32(dll, secoff + 20, 0x200)
    for j, value in enumerate(d):
        p32(dll, 0x200 + j * 4, value)
    return bytes(dll), bytes(glob), bytes(startup)


# ---------------------------------------------------------------- managed PE
class StringHeap:
    def __init__(self):
        self.buf = bytearray(b"\0")
        self.index = {"": 0}

    def add(self, s):
        if s in self.index:
            return self.index[s]
        off = len(self.buf)
        self.buf += s.encode() + b"\0"
        self.index[s] = off
        return off


class BlobHeap:
    def __init__(self):
        self.buf = bytearray(b"\0")
        self.index = {b"": 0}

    def add(self, data):
        if data in self.index:
            return self.index[data]
        off = len(self.buf)
        assert len(data) < 0x80
        self.buf.append(len(data))
        self.buf += data
        self.index[data] = off
        return off


def us_heap(entries):
    heap = bytearray(b"\0")
    for entry in entries:
        # UTF-16LE character bytes, then the terminal flag byte
        payload = bytearray(entry.encode("utf-16-le"))
        payload.append(0)
        assert len(payload) < 0x80
        heap.append(len(payload))
        heap += payload
    return bytes(heap)


def build_tables_stream(strings, blobs):
    """#~ stream for the Mini assembly (see module docstring of the
    generator): Module 1, TypeRef 1, TypeDef 2, Field 2, MethodDef 3,
    Param 2, ModuleRef 1, ImplMap 1, Assembly 1, AssemblyRef 1."""
    sig_field_int = blobs.add(bytes([0x06, 0x08]))
    sig_field_str = blobs.add(bytes([0x06, 0x0E]))
    sig_run = blobs.add(bytes([0x20, 0x01, 0x01, 0x08]))
    sig_jump = blobs.add(bytes([0x20, 0x01, 0x08, 0x08]))
    sig_native = blobs.add(bytes([0x20, 0x00, 0x01, 0x08]))

    out = bytearray()
    rows = []  # (table_id, row_bytes) in ascending table order

    def row(data):
        rows.append(data)

    # Module (0): Generation, Name, Mvid, EncId, EncBaseId
    row(struct.pack("<HHHHH", 0, strings.add("Mini.dll"), 1, 0, 0))
    # TypeRef (1): ResolutionScope coded (ModuleRef row1 -> (1<<2)|1), Name, Namespace
    row(struct.pack("<HHH", (1 << 2) | 1, strings.add("Object"), strings.add("System")))
    # TypeDef (2) x2
    row(struct.pack("<IHHHHH", 0x00000001, strings.add("Widget"), strings.add("Mini.App"),
                    (1 << 2) | 1, 1, 1))
    row(struct.pack("<IHHHHH", 0x00000001, strings.add("Gadget"), strings.add("Mini.App"),
                    0, 2, 3))
    # Field (4) x2
    row(struct.pack("<HHH", 0x0006, strings.add("count"), sig_field_int))
    row(struct.pack("<HHH", 0x0006, strings.add("label"), sig_field_str))
    # MethodDef (6) x3
    row(struct.pack("<IHHHHH", 0x2060, 0, 0x0096, strings.add("Run"), sig_run, 1))
    row(struct.pack("<IHHHHH", 0x2070, 0, 0x0006, strings.add("Jump"), sig_jump, 2))
    row(struct.pack("<IHHHHH", 0, 0x0040, 0x2006, strings.add("NativeCall"), sig_native, 3))
    # Param (8) x2
    row(struct.pack("<HHH", 0, 1, strings.add("speed")))
    row(struct.pack("<HHH", 0, 1, strings.add("height")))
    # ModuleRef (26)
    row(struct.pack("<H", strings.add("mini_native.dll")))
    # ImplMap (28): flags, MemberForwarded coded (MethodDef row3 -> (3<<1)|1),
    # ImportName, Module (ModuleRef row 1)
    row(struct.pack("<HHHH", 0, (3 << 1) | 1, strings.add("mini_native_ping"), 1))
    # Assembly (32)
    row(struct.pack("<IHHHHIHHH", 0x00008004, 1, 2, 3, 4, 0, 0,
                    strings.add("Mini"), 0))
    # AssemblyRef (35)
    row(struct.pack("<HHHHIHHHH", 2, 0, 0, 0, 0, 0,
                    strings.add("mscorlib"), 0, 0))

    counts = [(0, 1), (1, 1), (2, 2), (4, 2), (6, 3), (8, 2),
              (26, 1), (28, 1), (32, 1), (35, 1)]
    valid = 0
    for tid, _ in counts:
        valid |= (1 << tid)
    out += struct.pack("<I", 0)          # reserved
    out += bytes([2, 0])                 # major, minor
    out.append(0)                        # heap sizes: 2-byte indexes
    out.append(1)                        # reserved
    out += struct.pack("<Q", valid)
    out += struct.pack("<Q", 0)          # sorted
    for _, n in counts:
        out += struct.pack("<I", n)
    for data in rows:
        out += data
    return bytes(out)


def build_metadata_root():
    strings = StringHeap()
    blobs = BlobHeap()
    tables = build_tables_stream(strings, blobs)
    guid = bytes(range(16))
    us = us_heap(["Hello", "FATHOM-MANAGED-MARKER"])
    streams = [("#~", tables), ("#Strings", bytes(strings.buf)),
               ("#Blob", bytes(blobs.buf)), ("#GUID", guid), ("#US", us)]
    version = b"v4.0.30319\0\0"
    header_len = 16 + len(version) + 4
    name_fields = []
    for name, _ in streams:
        raw = name.encode() + b"\0"
        raw += b"\0" * ((4 - len(raw) % 4) % 4)
        name_fields.append(raw)
    offset = header_len + sum(8 + len(nf) for nf in name_fields)
    root = bytearray()
    root += b"BSJB" + struct.pack("<HHI", 1, 1, 0)
    root += struct.pack("<I", len(version)) + version
    root += struct.pack("<HH", 0, len(streams))
    for (name, data), nf in zip(streams, name_fields):
        root += struct.pack("<II", offset, len(data)) + nf
        offset += len(data)
    for _, data in streams:
        root += data
    return bytes(root)


def build_pe(cli_rva, payload):
    """Minimal PE32: one .text section at RVA 0x2000 / raw 0x200 holding
    `payload` (the CLI header + metadata, or zeros for a native PE)."""
    raw_size = (len(payload) + 0x1FF) & ~0x1FF
    buf = bytearray(0x200 + raw_size)
    buf[0:2] = b"MZ"
    p32(buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\0\0"
    p16(buf, 0x84, 0x014C)   # machine i386
    p16(buf, 0x86, 1)        # sections
    p16(buf, 0x94, 0xE0)     # optional header size
    p16(buf, 0x96, 0x2102)   # characteristics
    opt = 0x98
    p16(buf, opt, 0x10B)     # PE32 magic
    p32(buf, opt + 28, 0x400000)  # image base
    p32(buf, opt + 32, 0x2000)    # section alignment
    p32(buf, opt + 36, 0x200)     # file alignment
    p32(buf, opt + 56, 0x4000)    # size of image
    p32(buf, opt + 60, 0x200)     # size of headers
    p16(buf, opt + 68, 3)         # subsystem console
    p32(buf, opt + 92, 16)        # number of RVA and sizes
    if cli_rva:
        p32(buf, opt + 96 + 14 * 8, cli_rva)
        p32(buf, opt + 96 + 14 * 8 + 4, 72)
    secoff = opt + 0xE0
    buf[secoff:secoff + 8] = b".text\0\0\0"
    p32(buf, secoff + 8, raw_size)
    p32(buf, secoff + 12, 0x2000)
    p32(buf, secoff + 16, raw_size)
    p32(buf, secoff + 20, 0x200)
    p32(buf, secoff + 36, 0x60000020)
    buf[0x200:0x200 + len(payload)] = payload
    return bytes(buf)


def build_mini_dll():
    metadata = build_metadata_root()
    cli = bytearray(72)
    p32(cli, 0, 72)
    p16(cli, 4, 2)
    p16(cli, 6, 5)
    p32(cli, 8, 0x2000 + 72)         # metadata RVA
    p32(cli, 12, len(metadata))      # metadata size
    p32(cli, 16, 1)                  # flags: ILONLY
    return build_pe(0x2000, bytes(cli) + metadata)


def build_native_dll():
    return build_pe(0, bytes(512))


NOTES = b"plain text, not a PE file at all\n"


def write(out_root, relpath, data):
    path = os.path.join(out_root, relpath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def main():
    out_root = sys.argv[1] if len(sys.argv) > 1 else "."
    # image_key reference vectors from the M5 reference decoder
    assert image_key(0) == 0x146E144E, hex(image_key(0))
    assert image_key(1) == 0x6F42B60A
    assert image_key(2) == 0x9A2F35B0
    assert image_key(999) == 0xB34D099C
    assert image_key(174) == 0xCBAD9944

    mini = build_mini_dll()
    write(out_root, "managed-pes/Mini.dll", mini)
    write(out_root, "managed-pes/Mini-truncated.dll", mini[:200])
    write(out_root, "managed-pes/Native.dll", build_native_dll())
    write(out_root, "managed-pes/notes.txt", NOTES)

    dll, glob, startup = build_packed()
    write(out_root, "packed-il2cpp/GameAssembly.dll", dll)
    write(out_root, "packed-il2cpp/global-metadata.dat", glob)
    write(out_root, "packed-il2cpp/startup-metadata.dat", startup)

    corrupt = bytearray(startup)
    corrupt[12] ^= 0x01
    write(out_root, "packed-il2cpp-corrupt/GameAssembly.dll", dll)
    write(out_root, "packed-il2cpp-corrupt/global-metadata.dat", glob)
    write(out_root, "packed-il2cpp-corrupt/startup-metadata.dat", bytes(corrupt))

    bad = bytearray(glob)
    bad[0] = ord("X")
    write(out_root, "packed-il2cpp-bad-magic/GameAssembly.dll", dll)
    write(out_root, "packed-il2cpp-bad-magic/global-metadata.dat", bytes(bad))
    write(out_root, "packed-il2cpp-bad-magic/startup-metadata.dat", startup)

    write(out_root, "packed-il2cpp-truncated/GameAssembly.dll", dll)
    write(out_root, "packed-il2cpp-truncated/global-metadata.dat", glob[:1024])
    write(out_root, "packed-il2cpp-truncated/startup-metadata.dat", startup)
    print("fixtures written under", out_root)


if __name__ == "__main__":
    main()
