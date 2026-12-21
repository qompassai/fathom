// Estate.Cecil — a bounded, clean-room ECMA-335 metadata reader/writer,
// written from the SPEC.md S2 contract (the estate's Cecil-class assembly
// hosting): read assemblies without loading them, find types/methods,
// decode and re-encode method bodies, append the three reference rows an
// entrypoint injection needs (AssemblyRef, TypeRef, MemberRef), and save
// a patched image whose relocated metadata + new bodies live in an
// overflow extension of the last section, so no original RVA moves except
// the patched methods' own.
//
// Deliberate bounds (named, not silent):
//  - Appends never change an index width or a table row size; if pending
//    appends would cross a heap 64K boundary or a row-count threshold,
//    Save() refuses with a named error instead of corrupting the image.
//  - Tables absent from the original image can be created only for the
//    three append tables; other tables are preserved byte-for-byte.
//  - Method bodies are re-encoded with all branches in long form;
//    exception-handling clauses are remapped by instruction boundary and
//    a clause boundary that is not an instruction boundary is a named
//    error.

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Estate.Cecil
{
    public sealed class CecilException : Exception
    {
        public CecilException(string message) : base(message) { }
    }

    internal static class Bin
    {
        public static ushort U16(byte[] b, int o) { return (ushort)(b[o] | (b[o + 1] << 8)); }
        public static uint U32(byte[] b, int o)
        {
            return (uint)(b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | ((uint)b[o + 3] << 24));
        }
        public static ulong U64(byte[] b, int o) { return U32(b, o) | ((ulong)U32(b, o + 4) << 32); }
        public static void W16(byte[] b, int o, ushort v) { b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); }
        public static void W32(byte[] b, int o, uint v)
        {
            b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); b[o + 2] = (byte)(v >> 16); b[o + 3] = (byte)(v >> 24);
        }
        public static void W64(byte[] b, int o, ulong v) { W32(b, o, (uint)v); W32(b, o + 4, (uint)(v >> 32)); }

        public static uint ReadCompressed(byte[] b, ref int o)
        {
            byte first = b[o++];
            if ((first & 0x80) == 0) return first;
            if ((first & 0xC0) == 0x80) return (uint)(((first & 0x3F) << 8) | b[o++]);
            uint v = (uint)((first & 0x1F) << 24) | ((uint)b[o] << 16) | ((uint)b[o + 1] << 8) | b[o + 2];
            o += 3;
            return v;
        }

        public static void WriteCompressed(List<byte> outp, uint v)
        {
            if (v < 0x80) { outp.Add((byte)v); }
            else if (v < 0x4000) { outp.Add((byte)(0x80 | (v >> 8))); outp.Add((byte)v); }
            else
            {
                outp.Add((byte)(0xC0 | (v >> 24))); outp.Add((byte)(v >> 16));
                outp.Add((byte)(v >> 8)); outp.Add((byte)v);
            }
        }

        public static int CompressedSize(uint v)
        {
            if (v < 0x80) return 1;
            if (v < 0x4000) return 2;
            return 4;
        }
    }

    // ------------------------------------------------------------ PE layer

    internal sealed class Section
    {
        public string Name;
        public uint VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData;
    }

    internal sealed class PeFile
    {
        public byte[] Bytes;
        public List<Section> Sections = new List<Section>();
        public int CliHeaderOffset;       // file offset of the CLI header
        public uint MetadataRva, MetadataSize;
        public int MetadataOffset;        // file offset of the metadata root
        public ushort SectionAlignment;

        public int RvaToOffset(uint rva)
        {
            foreach (var s in Sections)
            {
                uint span = Math.Max(s.VirtualSize, s.SizeOfRawData);
                if (rva >= s.VirtualAddress && rva < s.VirtualAddress + span)
                    return (int)(s.PointerToRawData + (rva - s.VirtualAddress));
            }
            throw new CecilException("RVA 0x" + rva.ToString("X8") + " is not mapped by any section");
        }

        public uint OffsetToRva(int offset)
        {
            foreach (var s in Sections)
            {
                if (offset >= s.PointerToRawData && offset < s.PointerToRawData + s.SizeOfRawData)
                    return (uint)(s.VirtualAddress + (offset - s.PointerToRawData));
            }
            throw new CecilException("file offset 0x" + offset.ToString("X") + " is not inside any section");
        }

        public static PeFile Parse(byte[] bytes)
        {
            var pe = new PeFile { Bytes = bytes };
            if (bytes.Length < 0x40 || Bin.U16(bytes, 0) != 0x5A4D)
                throw new CecilException("not a PE file (missing MZ)");
            int peOff = (int)Bin.U32(bytes, 0x3C);
            if (Bin.U32(bytes, peOff) != 0x4550)
                throw new CecilException("not a PE file (missing PE signature)");
            int coff = peOff + 4;
            int sectionCount = Bin.U16(bytes, coff + 2);
            int optSize = Bin.U16(bytes, coff + 16);
            int opt = coff + 20;
            ushort magic = Bin.U16(bytes, opt);
            int dirs;
            if (magic == 0x20B) dirs = opt + 112;       // PE32+
            else if (magic == 0x10B) dirs = opt + 96;   // PE32 (Unity/mcs output)
            else throw new CecilException("unknown optional-header magic 0x" + magic.ToString("X"));
            pe.SectionAlignment = (ushort)Bin.U32(bytes, opt + 32);
            uint cliRva = Bin.U32(bytes, dirs + 14 * 8);
            if (cliRva == 0) throw new CecilException("no CLI header (not a managed assembly)");
            int secOff = opt + optSize;
            for (int i = 0; i < sectionCount; i++)
            {
                int o = secOff + i * 40;
                var name = new StringBuilder();
                for (int j = 0; j < 8 && bytes[o + j] != 0; j++) name.Append((char)bytes[o + j]);
                pe.Sections.Add(new Section
                {
                    Name = name.ToString(),
                    VirtualSize = Bin.U32(bytes, o + 8),
                    VirtualAddress = Bin.U32(bytes, o + 12),
                    SizeOfRawData = Bin.U32(bytes, o + 16),
                    PointerToRawData = Bin.U32(bytes, o + 20),
                });
            }
            pe.CliHeaderOffset = pe.RvaToOffset(cliRva);
            pe.MetadataRva = Bin.U32(bytes, pe.CliHeaderOffset + 8);
            pe.MetadataSize = Bin.U32(bytes, pe.CliHeaderOffset + 12);
            pe.MetadataOffset = pe.RvaToOffset(pe.MetadataRva);
            return pe;
        }
    }

    // ------------------------------------------------------- metadata core

    internal enum Col : byte
    {
        U2, U4, Str, Guid, Blob,
        Idx,      // simple index into Table
        Coded,    // coded index of kind CodedKind
    }

    internal struct ColDef
    {
        public Col Kind;
        public int Table;      // for Idx
        public int CodedKind;  // for Coded
        public ColDef(Col k) { Kind = k; Table = -1; CodedKind = -1; }
        public ColDef(Col k, int t) { Kind = k; Table = t; CodedKind = t; }
    }

    internal static class Schema
    {
        // Coded index kinds: (tables, tag bits)
        public static readonly int[][] CodedTables = new int[][]
        {
            new[]{2,1,27},                    // 0 TypeDefOrRef
            new[]{4,8,23},                    // 1 HasConstant
            new[]{6,4,1,2,8,9,10,0,14,23,20,17,26,27,32,35,38,39,40,42,44,43}, // 2 HasCustomAttribute
            new[]{4,8},                       // 3 HasFieldMarshal
            new[]{2,6,32},                    // 4 HasDeclSecurity
            new[]{2,1,26,6,27},               // 5 MemberRefParent
            new[]{20,23},                     // 6 HasSemantics
            new[]{6,10},                      // 7 MethodDefOrRef
            new[]{4,6},                       // 8 MemberForwarded
            new[]{38,35,39},                  // 9 Implementation
            new[]{-1,-1,6,10,-1},            // 10 CustomAttributeType
            new[]{0,26,35,1},                 // 11 ResolutionScope
            new[]{2,6},                       // 12 TypeOrMethodDef
        };
        public static readonly int[] CodedBits = { 2, 2, 5, 1, 2, 3, 1, 1, 1, 2, 3, 2, 1 };

        private static ColDef U2() { return new ColDef(Col.U2); }
        private static ColDef U4() { return new ColDef(Col.U4); }
        private static ColDef Str() { return new ColDef(Col.Str); }
        private static ColDef Guid() { return new ColDef(Col.Guid); }
        private static ColDef Blob() { return new ColDef(Col.Blob); }
        private static ColDef Idx(int t) { return new ColDef(Col.Idx, t); }
        private static ColDef Cod(int k) { return new ColDef(Col.Coded, k); }

        /// Column schemas per ECMA-335 II.22, indexed by table id (0..44).
        public static readonly ColDef[][] Tables = BuildTables();

        private static ColDef[][] BuildTables()
        {
            var t = new ColDef[45][];
            t[0] = new[] { U2(), Str(), Guid(), Guid(), Guid() };                                   // Module
            t[1] = new[] { Cod(11), Str(), Str() };                                                  // TypeRef
            t[2] = new[] { U4(), Str(), Str(), Cod(0), Idx(4), Idx(6) };                             // TypeDef
            t[3] = null;
            t[4] = new[] { U2(), Str(), Blob() };                                                    // Field
            t[5] = null;
            t[6] = new[] { U4(), U2(), U2(), Str(), Blob(), Idx(8) };                                // MethodDef
            t[7] = null;
            t[8] = new[] { U2(), U2(), Str() };                                                      // Param
            t[9] = new[] { Idx(2), Cod(0) };                                                         // InterfaceImpl
            t[10] = new[] { Cod(5), Str(), Blob() };                                                 // MemberRef
            t[11] = new[] { U2(), Cod(1), Blob() };                                                  // Constant
            t[12] = new[] { Cod(2), Cod(10), Blob() };                                               // CustomAttribute
            t[13] = new[] { Cod(3), Blob() };                                                        // FieldMarshal
            t[14] = new[] { U2(), Cod(4), Blob() };                                                  // DeclSecurity
            t[15] = new[] { U2(), U4(), Idx(2) };                                                    // ClassLayout
            t[16] = new[] { U4(), Idx(4) };                                                          // FieldLayout
            t[17] = new[] { Blob() };                                                                // StandaloneSig
            t[18] = new[] { Idx(2), Idx(20) };                                                       // EventMap
            t[19] = null;
            t[20] = new[] { U2(), Str(), Cod(0) };                                                   // Event
            t[21] = new[] { Idx(2), Idx(23) };                                                       // PropertyMap
            t[22] = null;
            t[23] = new[] { U2(), Str(), Blob() };                                                   // Property
            t[24] = new[] { U2(), Cod(6), Cod(7) };                                                  // MethodSemantics
            t[25] = new[] { Idx(2), Cod(7), Cod(7) };                                                // MethodImpl
            t[26] = new[] { Str() };                                                                 // ModuleRef
            t[27] = new[] { Blob() };                                                                // TypeSpec
            t[28] = new[] { U2(), U2(), Cod(8), Idx(26) };                                           // ImplMap
            t[29] = new[] { U4(), Idx(4) };                                                          // FieldRVA
            t[30] = new[] { U4(), U4() };                                                            // ENCLog
            t[31] = new[] { U4() };                                                                  // ENCMap
            t[32] = new[] { U4(), U2(), U2(), U2(), U2(), U4(), Blob(), Str(), Str() };              // Assembly
            t[33] = new[] { U4() };                                                                  // AssemblyProcessor
            t[34] = new[] { U4(), U4(), U4() };                                                      // AssemblyOS
            t[35] = new[] { U2(), U2(), U2(), U2(), U4(), Blob(), Str(), Str(), Blob() };             // AssemblyRef
            t[36] = new[] { U4(), Idx(35) };                                                         // AssemblyRefProcessor
            t[37] = new[] { U4(), U4(), Idx(35) };                                                   // AssemblyRefOS
            t[38] = new[] { U4(), Str(), Blob() };                                                   // File
            t[39] = new[] { U4(), U4(), Str(), Str(), Cod(9) };                                      // ExportedType
            t[40] = new[] { U4(), U4(), Str(), Cod(9) };                                             // ManifestResource
            t[41] = new[] { Idx(2), Idx(2) };                                                        // NestedClass
            t[42] = new[] { U2(), U2(), Cod(12), Str(), Blob() };                                    // GenericParam
            t[43] = new[] { Cod(7), Blob() };                                                        // MethodSpec
            t[44] = new[] { Idx(42), Cod(0) };                                                       // GenericParamConstraint
            return t;
        }
    }
}

namespace Estate.Cecil
{
    public sealed class AssemblyDefinition
    {
        internal PeFile Pe;
        internal byte[] Bytes { get { return Pe.Bytes; } }

        // metadata root + streams (offsets relative to metadata root)
        internal int RootOffset;
        internal byte[] VersionString; // includes trailing padding to 4
        internal Dictionary<string, StreamInfo> Streams = new Dictionary<string, StreamInfo>();
        internal sealed class StreamInfo { public int Offset; public int Size; }

        internal int TablesOffset;     // file offset of the #~ header
        internal byte HeapSizes;
        internal ulong ValidMask;
        internal ulong SortedMask;
        internal int[] RowCounts = new int[45];
        internal int[] TableOffsets = new int[45]; // file offsets of each table's rows, -1 absent
        internal int[] RowSizes = new int[45];

        // heap views (file offsets + sizes)
        internal int StringsOff, StringsSize, UsOff, UsSize, GuidOff, GuidLen, BlobOff, BlobLen;

        // pending appends
        internal List<byte> StringsAppend = new List<byte>();
        internal List<byte> UsAppend = new List<byte>();
        internal List<byte> BlobAppend = new List<byte>();
        internal Dictionary<int, List<byte[]>> RowAppends = new Dictionary<int, List<byte[]>>();
        internal sealed class BodyPatch { public int MethodRow; public byte[] Body; }
        internal List<BodyPatch> BodyPatches = new List<BodyPatch>();

        public int StrSize { get { return (HeapSizes & 0x01) != 0 ? 4 : 2; } }
        public int GuidSize { get { return (HeapSizes & 0x02) != 0 ? 4 : 2; } }
        public int BlobSize { get { return (HeapSizes & 0x04) != 0 ? 4 : 2; } }

        public static AssemblyDefinition Read(byte[] bytes)
        {
            var def = new AssemblyDefinition();
            def.Pe = PeFile.Parse(bytes);
            def.ParseMetadata();
            return def;
        }

        public static AssemblyDefinition ReadFile(string path)
        {
            return Read(File.ReadAllBytes(path));
        }

        public int RvaToOffset(uint rva) { return Pe.RvaToOffset(rva); }
        public byte[] RawBytes { get { return Bytes; } }
        public int MetadataFileOffset { get { return Pe.MetadataOffset; } }

        private void ParseMetadata()
        {
            byte[] b = Bytes;
            RootOffset = Pe.MetadataOffset;
            if (Bin.U32(b, RootOffset) != 0x424A5342)
                throw new CecilException("bad metadata root signature");
            int versionLen = (int)Bin.U32(b, RootOffset + 12);
            int vpad = (versionLen + 3) & ~3;
            VersionString = new byte[vpad];
            Array.Copy(b, RootOffset + 16, VersionString, 0, Math.Min(vpad, versionLen + 4));
            int p = RootOffset + 16 + vpad + 2; // skip flags(2) -> streams count at +2
            int streamCount = Bin.U16(b, p);
            p += 2;
            for (int i = 0; i < streamCount; i++)
            {
                int off = (int)Bin.U32(b, p);
                int size = (int)Bin.U32(b, p + 4);
                p += 8;
                var name = new StringBuilder();
                int start = p;
                while (b[p] != 0) { name.Append((char)b[p]); p++; }
                p = start + (((p - start) + 4) & ~3);
                Streams[name.ToString()] = new StreamInfo { Offset = off, Size = size };
            }
            StreamInfo s;
            if (!Streams.TryGetValue("#~", out s) && !Streams.TryGetValue("#-", out s))
                throw new CecilException("no tables stream");
            TablesOffset = RootOffset + s.Offset;
            HeapSizes = b[TablesOffset + 6];
            ValidMask = Bin.U64(b, TablesOffset + 8);
            SortedMask = Bin.U64(b, TablesOffset + 16);
            int q = TablesOffset + 24;
            for (int t = 0; t < 45; t++)
            {
                if ((ValidMask & (1UL << t)) != 0)
                {
                    RowCounts[t] = (int)Bin.U32(b, q);
                    q += 4;
                }
            }
            int rowsStart = q;
            for (int t = 0; t < 45; t++)
            {
                if ((ValidMask & (1UL << t)) != 0 && Schema.Tables[t] != null)
                {
                    RowSizes[t] = ComputeRowSize(t);
                    TableOffsets[t] = rowsStart;
                    rowsStart += RowSizes[t] * RowCounts[t];
                }
                else
                {
                    TableOffsets[t] = -1;
                }
            }
            if (Streams.TryGetValue("#Strings", out s)) { StringsOff = RootOffset + s.Offset; StringsSize = s.Size; }
            if (Streams.TryGetValue("#US", out s)) { UsOff = RootOffset + s.Offset; UsSize = s.Size; }
            if (Streams.TryGetValue("#GUID", out s)) { GuidOff = RootOffset + s.Offset; GuidLen = s.Size; }
            if (Streams.TryGetValue("#Blob", out s)) { BlobOff = RootOffset + s.Offset; BlobLen = s.Size; }
        }

        internal int IndexSizeForTable(int table)
        {
            return RowCounts[table] < 65536 ? 2 : 4;
        }

        internal int CodedSize(int kind)
        {
            int bits = Schema.CodedBits[kind];
            int max = 0;
            foreach (int t in Schema.CodedTables[kind])
                if (t >= 0) max = Math.Max(max, RowCounts[t]);
            return max < (1 << (16 - bits)) ? 2 : 4;
        }

        internal int ColSize(ColDef c)
        {
            switch (c.Kind)
            {
                case Col.U2: return 2;
                case Col.U4: return 4;
                case Col.Str: return StrSize;
                case Col.Guid: return GuidSize;
                case Col.Blob: return BlobSize;
                case Col.Idx: return IndexSizeForTable(c.Table);
                case Col.Coded: return CodedSize(c.CodedKind);
                default: throw new CecilException("bad column kind");
            }
        }

        internal int ComputeRowSize(int table)
        {
            int size = 0;
            foreach (var c in Schema.Tables[table]) size += ColSize(c);
            return size;
        }

        /// Raw column value (1-based row).
        public uint GetColumn(int table, int row, int col)
        {
            if (TableOffsets[table] < 0) throw new CecilException("table " + table + " absent");
            if (row < 1 || row > RowCounts[table]) throw new CecilException("row out of range");
            int off = TableOffsets[table] + (row - 1) * RowSizes[table];
            var cols = Schema.Tables[table];
            for (int i = 0; i < col; i++) off += ColSize(cols[i]);
            int size = ColSize(cols[col]);
            if (size == 2) return Bin.U16(Bytes, off);
            return Bin.U32(Bytes, off);
        }

        internal int RowByteOffset(int table, int row)
        {
            return TableOffsets[table] + (row - 1) * RowSizes[table];
        }

        // ---------------------------------------------------------- heaps

        public string GetString(uint index)
        {
            if (index == 0) return null;
            if (index < (uint)StringsSize)
            {
                int end = StringsOff + (int)index;
                var sb = new StringBuilder();
                while (end < StringsOff + StringsSize && Bytes[end] != 0) { sb.Append((char)Bytes[end]); end++; }
                return sb.ToString();
            }
            int rel = (int)index - StringsSize;
            if (rel < 0 || rel >= StringsAppend.Count) throw new CecilException("string index out of range");
            var sb2 = new StringBuilder();
            int e2 = rel;
            while (e2 < StringsAppend.Count && StringsAppend[e2] != 0) { sb2.Append((char)StringsAppend[e2]); e2++; }
            return sb2.ToString();
        }

        public uint AddString(string s)
        {
            if (string.IsNullOrEmpty(s)) return 0;
            // search original heap
            byte[] needle = Encoding.UTF8.GetBytes(s);
            int found = FindInHeap(Bytes, StringsOff, StringsSize, needle, true);
            if (found >= 0) return (uint)found;
            int f2 = FindInList(StringsAppend, needle, true);
            if (f2 >= 0) return (uint)(StringsSize + f2);
            uint idx = (uint)(StringsSize + StringsAppend.Count);
            StringsAppend.AddRange(needle);
            StringsAppend.Add(0);
            return idx;
        }

        private static int FindInHeap(byte[] heap, int off, int size, byte[] needle, bool nulTerminated)
        {
            // entries are NUL-terminated strings starting at index 1
            int i = 1;
            while (i < size)
            {
                int start = i;
                while (i < size && heap[off + i] != 0) i++;
                int len = i - start;
                if (len == needle.Length)
                {
                    bool eq = true;
                    for (int j = 0; j < len; j++) if (heap[off + start + j] != needle[j]) { eq = false; break; }
                    if (eq) return start;
                }
                i++;
            }
            return -1;
        }

        private static int FindInList(List<byte> heap, byte[] needle, bool nulTerminated)
        {
            int i = heap.Count == 0 ? 1 : 0;
            // appended region continues the heap; entries start wherever the
            // previous ended; we track appends as whole entries from 0.
            i = 0;
            while (i < heap.Count)
            {
                int start = i;
                while (i < heap.Count && heap[i] != 0) i++;
                int len = i - start;
                if (len == needle.Length)
                {
                    bool eq = true;
                    for (int j = 0; j < len; j++) if (heap[start + j] != needle[j]) { eq = false; break; }
                    if (eq) return start;
                }
                i++;
            }
            return -1;
        }

        public byte[] GetBlob(uint index)
        {
            if (index == 0) return new byte[0];
            byte[] src; int baseOff;
            if (index < (uint)BlobLen) { src = Bytes; baseOff = BlobOff; }
            else
            {
                int rel = (int)index - BlobLen;
                if (rel < 0 || rel >= BlobAppend.Count) throw new CecilException("blob index out of range");
                src = BlobAppend.ToArray(); baseOff = -rel; // walk appended region below instead
                int p = rel;
                uint len = Bin.ReadCompressed(BlobAppend.ToArray(), ref p);
                var outa = new byte[len];
                BlobAppend.CopyTo(p, outa, 0, (int)len);
                return outa;
            }
            int q = baseOff + (int)index;
            uint n = Bin.ReadCompressed(src, ref q);
            var outp = new byte[n];
            Array.Copy(src, q, outp, 0, (int)n);
            return outp;
        }

        public uint AddBlob(byte[] data)
        {
            if (data == null || data.Length == 0) return 0;
            // search original heap by walking entries
            int i = 1;
            while (i < BlobLen)
            {
                int p = BlobOff + i;
                uint len = Bin.ReadCompressed(Bytes, ref p);
                if (len == (uint)data.Length)
                {
                    bool eq = true;
                    for (int j = 0; j < data.Length; j++) if (Bytes[p + j] != data[j]) { eq = false; break; }
                    if (eq) return (uint)i;
                }
                i = (p - BlobOff) + (int)len;
            }
            uint idx = (uint)(BlobLen + BlobAppend.Count);
            Bin.WriteCompressed(BlobAppend, (uint)data.Length);
            BlobAppend.AddRange(data);
            return idx;
        }

        public string GetUserString(uint index)
        {
            if (index == 0) return null;
            int q = UsOff + (int)index;
            uint len = Bin.ReadCompressed(Bytes, ref q);
            if (len == 0) return "";
            return Encoding.Unicode.GetString(Bytes, q, (int)len - 1);
        }

        public uint AddUserString(string s)
        {
            if (s == null) return 0;
            // search
            int i = 1;
            while (i < UsSize)
            {
                int p = UsOff + i;
                uint len = Bin.ReadCompressed(Bytes, ref p);
                if (len > 0)
                {
                    string cur = Encoding.Unicode.GetString(Bytes, p, (int)len - 1);
                    if (cur == s) return (uint)i;
                }
                i = (p - UsOff) + (int)len;
            }
            int rel = UsAppend.Count;
            byte[] body = Encoding.Unicode.GetBytes(s);
            var entry = new List<byte>();
            Bin.WriteCompressed(entry, (uint)(body.Length + 1));
            entry.AddRange(body);
            entry.Add(0);
            UsAppend.AddRange(entry);
            return (uint)(UsSize + rel == 0 ? 1 : UsSize + rel);
        }
    }
}

namespace Estate.Cecil
{
    public sealed class TypeDefInfo
    {
        public int Row;
        public string Name, Namespace;
        public uint ExtendsCoded;
        public int FieldStart, MethodStart;
    }

    public sealed class MethodDefInfo
    {
        public int Row;
        public uint Rva;
        public string Name;
        public byte[] Signature;
    }

    public sealed class AttributeInfo
    {
        public string CtorParentTypeName;   // e.g. Estate.Plugins.EstatePluginAttribute
        public string CtorParentNamespace;
        public string CtorName;
        public byte[] CtorSignature;
        public byte[] ValueBlob;
        public int ParentTable, ParentRow;
    }

    public partial class AssemblyQueries
    {
    }

    public static class CecilQueries
    {
        public static List<TypeDefInfo> GetTypes(this AssemblyDefinition def)
        {
            var list = new List<TypeDefInfo>();
            int rows = def.RowCounts[2];
            for (int r = 1; r <= rows; r++)
            {
                var info = new TypeDefInfo
                {
                    Row = r,
                    Name = def.GetString(def.GetColumn(2, r, 1)),
                    Namespace = def.GetString(def.GetColumn(2, r, 2)),
                    ExtendsCoded = def.GetColumn(2, r, 3),
                    FieldStart = (int)def.GetColumn(2, r, 4),
                    MethodStart = (int)def.GetColumn(2, r, 5),
                };
                list.Add(info);
            }
            return list;
        }

        public static TypeDefInfo FindType(this AssemblyDefinition def, string ns, string name)
        {
            foreach (var t in def.GetTypes())
                if (t.Name == name && (t.Namespace ?? "") == (ns ?? "")) return t;
            return null;
        }

        public static List<MethodDefInfo> GetMethods(this AssemblyDefinition def, TypeDefInfo type)
        {
            var list = new List<MethodDefInfo>();
            int start = type.MethodStart;
            int end = def.RowCounts[6] + 1;
            // next type's method start bounds this type's range
            var types = def.GetTypes();
            foreach (var t in types)
                if (t.Row > type.Row) { end = t.MethodStart; break; }
            for (int r = start; r < end; r++)
            {
                list.Add(new MethodDefInfo
                {
                    Row = r,
                    Rva = def.GetColumn(6, r, 0),
                    Name = def.GetString(def.GetColumn(6, r, 3)),
                    Signature = def.GetBlob(def.GetColumn(6, r, 4)),
                });
            }
            return list;
        }

        /// Resolve a TypeDefOrRef coded index to (table, row, name, namespace).
        public static bool ResolveTypeDefOrRef(this AssemblyDefinition def, uint coded,
            out int table, out int row, out string name, out string ns)
        {
            table = Schema.CodedTables[0][(int)(coded & 0x3)];
            row = (int)(coded >> 2);
            name = null; ns = null;
            if (row == 0) return false;
            if (table == 2)
            {
                name = def.GetString(def.GetColumn(2, row, 1));
                ns = def.GetString(def.GetColumn(2, row, 2));
                return true;
            }
            if (table == 1)
            {
                name = def.GetString(def.GetColumn(1, row, 1));
                ns = def.GetString(def.GetColumn(1, row, 2));
                return true;
            }
            return false; // TypeSpec: no plain name
        }

        /// The full name of a type's base type, or null.
        public static string BaseTypeFullName(this AssemblyDefinition def, TypeDefInfo type)
        {
            int table, row; string name, ns;
            if (!def.ResolveTypeDefOrRef(type.ExtendsCoded, out table, out row, out name, out ns))
                return null;
            return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
        }

        /// All custom attributes in the image, with ctor identity resolved.
        public static List<AttributeInfo> GetAttributes(this AssemblyDefinition def)
        {
            var list = new List<AttributeInfo>();
            int rows = def.RowCounts[12];
            for (int r = 1; r <= rows; r++)
            {
                uint parent = def.GetColumn(12, r, 0);
                uint type = def.GetColumn(12, r, 1);
                var info = new AttributeInfo
                {
                    ValueBlob = def.GetBlob(def.GetColumn(12, r, 2)),
                };
                // HasCustomAttribute coded: 5 bits
                int ptag = (int)(parent & 0x1F);
                info.ParentTable = Schema.CodedTables[2][ptag];
                info.ParentRow = (int)(parent >> 5);
                // CustomAttributeType coded: 3 bits; tag 2=MethodDef, 3=MemberRef
                int ttag = (int)(type & 0x7);
                int trow = (int)(type >> 3);
                if (ttag == 3 && trow >= 1 && trow <= def.RowCounts[10])
                {
                    info.CtorName = def.GetString(def.GetColumn(10, trow, 1));
                    info.CtorSignature = def.GetBlob(def.GetColumn(10, trow, 2));
                    uint parentCoded = def.GetColumn(10, trow, 0);
                    // MemberRefParent coded: 3 bits
                    int mtag = (int)(parentCoded & 0x7);
                    int mrow = (int)(parentCoded >> 3);
                    int mtable = Schema.CodedTables[5][mtag];
                    if (mtable == 1 && mrow >= 1)
                    {
                        info.CtorParentTypeName = def.GetString(def.GetColumn(1, mrow, 1));
                        info.CtorParentNamespace = def.GetString(def.GetColumn(1, mrow, 2));
                    }
                    else if (mtable == 2 && mrow >= 1)
                    {
                        info.CtorParentTypeName = def.GetString(def.GetColumn(2, mrow, 1));
                        info.CtorParentNamespace = def.GetString(def.GetColumn(2, mrow, 2));
                    }
                }
                else if (ttag == 2 && trow >= 1 && trow <= def.RowCounts[6])
                {
                    info.CtorName = def.GetString(def.GetColumn(6, trow, 3));
                    info.CtorSignature = def.GetBlob(def.GetColumn(6, trow, 4));
                }
                list.Add(info);
            }
            return list;
        }

        /// Decode the fixed arguments of an attribute value blob for ctors
        /// whose parameters are strings, enums (i4), bools or i4s, per the
        /// ctor signature's parameter element types (subset of ECMA-335
        /// II.23.3: 0x02 bool, 0x08 i4, 0x0E string, 0x55 enum w/ type name).
        public static List<object> DecodeAttributeArgs(this AttributeInfo attr)
        {
            var args = new List<object>();
            byte[] sig = attr.CtorSignature;
            if (sig == null || sig.Length < 2) return args;
            int p = 0;
            Bin.ReadCompressed(sig, ref p); // callconv
            uint count = Bin.ReadCompressed(sig, ref p);
            p++; // return type (void)
            var paramKinds = new List<int>();
            var enumNames = new List<string>();
            for (int i = 0; i < count && p < sig.Length; i++)
            {
                byte et = sig[p];
                if (et == 0x55) // ENUM: compressed type-def-or-ref token follows
                {
                    p++;
                    Bin.ReadCompressed(sig, ref p);
                    paramKinds.Add(0x55);
                }
                else if (et == 0x1D) // SZARRAY
                {
                    p++;
                    paramKinds.Add(0x1D);
                    if (p < sig.Length) p++; // element type (only string arrays decoded)
                }
                else { paramKinds.Add(et); p++; }
            }
            byte[] v = attr.ValueBlob;
            if (v == null || v.Length < 2 || v[0] != 0x01 || v[1] != 0x00)
                throw new CecilException("attribute blob missing 0x0001 prolog");
            int q = 2;
            for (int i = 0; i < paramKinds.Count; i++)
            {
                int kind = paramKinds[i];
                switch (kind)
                {
                    case 0x0E: // string (SerString)
                        if (v[q] == 0xFF) { args.Add(null); q++; }
                        else
                        {
                            uint len = Bin.ReadCompressed(v, ref q);
                            args.Add(Encoding.UTF8.GetString(v, q, (int)len));
                            q += (int)len;
                        }
                        break;
                    case 0x02: args.Add(v[q] != 0); q += 1; break;
                    case 0x08: case 0x55: // i4 / enum
                        args.Add(BitConverter.ToInt32(v, q)); q += 4; break;
                    case 0x1D: // string array
                        uint n = Bin.U32(v, q); q += 4;
                        var arr = new string[n];
                        for (int j = 0; j < n; j++)
                        {
                            if (v[q] == 0xFF) { arr[j] = null; q++; }
                            else
                            {
                                uint len = Bin.ReadCompressed(v, ref q);
                                arr[j] = Encoding.UTF8.GetString(v, q, (int)len);
                                q += (int)len;
                            }
                        }
                        args.Add(arr);
                        break;
                    default:
                        throw new CecilException("unsupported attribute arg kind 0x" + kind.ToString("X2"));
                }
            }
            return args;
        }
    }
}

namespace Estate.Cecil
{
    // ------------------------------------------------------- IL body codec

    public enum Opnd : byte
    {
        None, I1, VarU1, VarU2, I32, I64, R32, R64, BrS, BrL, Switch, Tok,
    }

    public sealed class Instruction
    {
        public int OpCode;          // 0x0000..0x00FF or 0xFE00|xx
        public Opnd OperandKind;
        public long NumValue;       // immediates / var index / token
        public int[] SwitchTargets; // instruction indices
        public int BranchTarget;    // instruction index, for BrS/BrL
        public int OldOffset;
        public int NewOffset;
    }

    public sealed class EhClause
    {
        public int Flags;           // 0=typed, 1=filter, 2=finally, 4=fault
        public int TryStart, TryLength, HandlerStart, HandlerLength;
        public uint ClassToken;
        public int FilterStart;     // when Flags == 1
    }

    public sealed class MethodBody
    {
        public bool InitLocals;
        public int MaxStack;
        public uint LocalSigToken;
        public List<Instruction> Instructions = new List<Instruction>();
        public List<EhClause> EhClauses = new List<EhClause>();
        internal Dictionary<int, int> Tag; // old offset -> instruction index (decode scratch)
    }

    public static class IlCodec
    {
        private static readonly Dictionary<int, Opnd> Table = BuildTable();

        private static Dictionary<int, Opnd> BuildTable()
        {
            var d = new Dictionary<int, Opnd>();
            Action<int, Opnd> set = (op, k) => d[op] = k;
            Action<int, int, Opnd> range = (a, b, k) => { for (int i = a; i <= b; i++) d[i] = k; };
            range(0x00, 0x0D, Opnd.None);
            set(0x0E, Opnd.VarU1); set(0x0F, Opnd.VarU1); set(0x10, Opnd.VarU1);
            set(0x11, Opnd.VarU1); set(0x12, Opnd.VarU1); set(0x13, Opnd.VarU1);
            range(0x14, 0x1E, Opnd.None);
            set(0x1F, Opnd.I1);
            set(0x20, Opnd.I32); set(0x21, Opnd.I64); set(0x22, Opnd.R32); set(0x23, Opnd.R64);
            range(0x25, 0x26, Opnd.None);
            set(0x27, Opnd.Tok); set(0x28, Opnd.Tok); set(0x29, Opnd.Tok);
            set(0x2A, Opnd.None);
            range(0x2B, 0x37, Opnd.BrS);
            range(0x38, 0x44, Opnd.BrL);
            set(0x45, Opnd.Switch);
            range(0x46, 0x6E, Opnd.None);
            set(0x6F, Opnd.Tok); set(0x70, Opnd.Tok); set(0x71, Opnd.Tok);
            set(0x72, Opnd.Tok); set(0x73, Opnd.Tok); set(0x74, Opnd.Tok); set(0x75, Opnd.Tok);
            set(0x76, Opnd.None);
            set(0x79, Opnd.Tok);
            set(0x7A, Opnd.None);
            range(0x7B, 0x81, Opnd.Tok);
            range(0x82, 0x8B, Opnd.Tok); // conv.ovf.*.un family: InlineType operand
            set(0x8C, Opnd.Tok); set(0x8D, Opnd.Tok);
            set(0x8E, Opnd.None);
            set(0x8F, Opnd.Tok);
            range(0x90, 0xA2, Opnd.None);
            set(0xA3, Opnd.Tok); set(0xA4, Opnd.Tok); set(0xA5, Opnd.Tok); // ldelem/stelem/unbox.any
            range(0xA6, 0xC1, Opnd.None);
            set(0xC2, Opnd.Tok);  // refanyval: InlineType
            set(0xC3, Opnd.None); // refanytype: no operand
            set(0xC6, Opnd.Tok);
            set(0xD0, Opnd.Tok);  // ldtoken: InlineTok
            set(0xD3, Opnd.None); // conv.i (proven: UnsafeUtility::ReadArrayElement IL_000b)
            set(0xE0, Opnd.None); // conv.u (proven: NativeArray`1/ReadOnly::get_IsCreated IL_0007)
            // Pinned by the estate IL probe (tools/fixtures/probe.il,
            // assembled with ilasm, byte read back by the decoder):
            set(0xD1, Opnd.None); // conv.u2
            set(0xD2, Opnd.None); // conv.u1
            set(0xD4, Opnd.None); // conv.ovf.i
            set(0xD5, Opnd.None); // conv.ovf.u
            // (conv.ovf.i.un / conv.ovf.u.un are 0x8A / 0x8B, inside the
            // InlineType range above — the probe methods decode clean.)
            // Checked-arithmetic family (0xD9 proven: JobHandle::CompleteAll
            // IL_0009 mul.ovf.un; the rest are its ECMA-335 siblings, and
            // the mscorlib failure histogram showed D6/D8/DA in the wild):
            set(0xD6, Opnd.None); // add.ovf
            set(0xD7, Opnd.None); // add.ovf.un
            set(0xD8, Opnd.None); // mul.ovf
            set(0xD9, Opnd.None); // mul.ovf.un
            set(0xDA, Opnd.None); // sub.ovf
            set(0xDB, Opnd.None); // sub.ovf.un
            set(0xDC, Opnd.None);
            set(0xDD, Opnd.BrL); set(0xDE, Opnd.BrS);
            // 0xFE-prefixed
            set(0xFE00, Opnd.None); set(0xFE01, Opnd.None); set(0xFE02, Opnd.None);
            set(0xFE03, Opnd.None); set(0xFE04, Opnd.None); set(0xFE05, Opnd.None);
            set(0xFE06, Opnd.Tok); set(0xFE07, Opnd.Tok);
            set(0xFE09, Opnd.VarU2); set(0xFE0A, Opnd.VarU2); set(0xFE0B, Opnd.VarU2);
            set(0xFE0C, Opnd.VarU2); set(0xFE0D, Opnd.VarU2); set(0xFE0E, Opnd.VarU2);
            set(0xFE0F, Opnd.None); set(0xFE11, Opnd.I1);   // no. takes a 1-byte flag operand
            set(0xFE12, Opnd.None);                          // readonly. takes none
            set(0xFE13, Opnd.I1);                            // unaligned. takes a 1-byte operand
            set(0xFE14, Opnd.None);                          // volatile. takes none
            set(0xFE15, Opnd.Tok); set(0xFE16, Opnd.Tok);
            set(0xFE17, Opnd.None); set(0xFE18, Opnd.None); set(0xFE19, Opnd.I1);
            set(0xFE1A, Opnd.None); set(0xFE1C, Opnd.Tok); set(0xFE1D, Opnd.None);
            set(0xFE1E, Opnd.None);
            return d;
        }

        public static MethodBody Decode(byte[] image, int bodyOffset)
        {
            var body = new MethodBody();
            byte first = image[bodyOffset];
            int codeStart, codeSize;
            if ((first & 0x3) == 0x2)
            {
                codeSize = first >> 2;
                codeStart = bodyOffset + 1;
                body.MaxStack = 8;
            }
            else if ((first & 0x3) == 0x3)
            {
                ushort flags = Bin.U16(image, bodyOffset);
                int headerSize = (flags >> 12) * 4;
                body.MaxStack = Bin.U16(image, bodyOffset + 2);
                codeSize = (int)Bin.U32(image, bodyOffset + 4);
                body.LocalSigToken = Bin.U32(image, bodyOffset + 8);
                body.InitLocals = (flags & 0x10) != 0;
                codeStart = bodyOffset + headerSize;
                if ((flags & 0x8) != 0)
                {
                    int sect = codeStart + ((codeSize + 3) & ~3);
                    ParseSections(image, sect, body);
                }
            }
            else throw new CecilException("bad method body header 0x" + first.ToString("X2"));

            var offsetToIndex = new Dictionary<int, int>();
            var rawBranches = new List<Tuple<Instruction, int>>(); // insn, target old offset
            var rawSwitches = new List<Tuple<Instruction, int[]>>();
            int p = codeStart;
            int end = codeStart + codeSize;
            while (p < end)
            {
                var ins = new Instruction { OldOffset = p - codeStart };
                offsetToIndex[ins.OldOffset] = body.Instructions.Count;
                int op;
                byte b0 = image[p++];
                if (b0 == 0xFE) { op = 0xFE00 | image[p++]; }
                else op = b0;
                ins.OpCode = op;
                Opnd kind;
                if (!Table.TryGetValue(op, out kind))
                    throw new CecilException("unsupported opcode 0x" + op.ToString("X4") +
                        " at body offset " + ins.OldOffset);
                ins.OperandKind = kind;
                switch (kind)
                {
                    case Opnd.None: break;
                    case Opnd.I1: ins.NumValue = (sbyte)image[p]; p += 1; break;
                    case Opnd.VarU1: ins.NumValue = image[p]; p += 1; break;
                    case Opnd.VarU2: ins.NumValue = Bin.U16(image, p); p += 2; break;
                    case Opnd.I32: ins.NumValue = (int)Bin.U32(image, p); p += 4; break;
                    case Opnd.I64: ins.NumValue = (long)Bin.U64(image, p); p += 8; break;
                    case Opnd.R32: ins.NumValue = BitConverter.ToInt32(BitConverter.GetBytes(BitConverter.ToSingle(image, p)), 0); p += 4; break;
                    case Opnd.R64: ins.NumValue = (long)Bin.U64(image, p); p += 8; break;
                    case Opnd.Tok: ins.NumValue = Bin.U32(image, p); p += 4; break;
                    case Opnd.BrS:
                        {
                            sbyte delta = (sbyte)image[p]; p += 1;
                            rawBranches.Add(Tuple.Create(ins, (p - codeStart) + delta));
                            break;
                        }
                    case Opnd.BrL:
                        {
                            int delta = (int)Bin.U32(image, p); p += 4;
                            rawBranches.Add(Tuple.Create(ins, (p - codeStart) + delta));
                            break;
                        }
                    case Opnd.Switch:
                        {
                            uint n = Bin.U32(image, p); p += 4;
                            int baseOff = p - codeStart + (int)(4 * n);
                            var targets = new int[n];
                            for (int i = 0; i < n; i++) { targets[i] = baseOff + (int)Bin.U32(image, p); p += 4; }
                            rawSwitches.Add(Tuple.Create(ins, targets));
                            break;
                        }
                }
                body.Instructions.Add(ins);
            }
            offsetToIndex[codeSize] = body.Instructions.Count; // end sentinel
            foreach (var rb in rawBranches)
            {
                int idx;
                if (!offsetToIndex.TryGetValue(rb.Item2, out idx))
                    throw new CecilException("branch target " + rb.Item2 + " is not an instruction boundary");
                rb.Item1.BranchTarget = idx;
            }
            foreach (var rs in rawSwitches)
            {
                var idxs = new int[rs.Item2.Length];
                for (int i = 0; i < idxs.Length; i++)
                {
                    int idx;
                    if (!offsetToIndex.TryGetValue(rs.Item2[i], out idx))
                        throw new CecilException("switch target is not an instruction boundary");
                    idxs[i] = idx;
                }
                rs.Item1.SwitchTargets = idxs;
            }
            // remap EH offsets to (startOffset, length) in old-offset space;
            // they already are; boundary checks happen at encode time.
            body.Tag = offsetToIndex;
            return body;
        }

        private static void ParseSections(byte[] image, int sect, MethodBody body)
        {
            byte kind = image[sect];
            if ((kind & 0x3F) != 0x01) return; // not an EH table
            bool fat = (kind & 0x40) != 0;
            if (!fat)
            {
                int size = image[sect + 1];
                int count = (size - 4) / 12;
                int p = sect + 4;
                for (int i = 0; i < count; i++, p += 12)
                {
                    body.EhClauses.Add(new EhClause
                    {
                        Flags = Bin.U16(image, p),
                        TryStart = Bin.U16(image, p + 2),
                        TryLength = image[p + 4],
                        HandlerStart = Bin.U16(image, p + 5),
                        HandlerLength = image[p + 7],
                        ClassToken = Bin.U32(image, p + 8),
                        FilterStart = (int)Bin.U32(image, p + 8),
                    });
                }
            }
            else
            {
                int size = image[sect + 1] | (image[sect + 2] << 8) | (image[sect + 3] << 16);
                int count = (size - 4) / 24;
                int p = sect + 4;
                for (int i = 0; i < count; i++, p += 24)
                {
                    body.EhClauses.Add(new EhClause
                    {
                        Flags = (int)Bin.U32(image, p),
                        TryStart = (int)Bin.U32(image, p + 4),
                        TryLength = (int)Bin.U32(image, p + 8),
                        HandlerStart = (int)Bin.U32(image, p + 12),
                        HandlerLength = (int)Bin.U32(image, p + 16),
                        ClassToken = Bin.U32(image, p + 20),
                        FilterStart = (int)Bin.U32(image, p + 20),
                    });
                }
            }
        }

        private static int LongBranchOf(int op)
        {
            // short branch opcodes 0x2B..0x37 map to 0x38..0x44
            if (op >= 0x2B && op <= 0x37) return op + 0x0D;
            if (op == 0xDE) return 0xDD; // leave.s -> leave
            return op;
        }

        /// EH clause boundaries expressed as instruction indices (with
        /// the past-the-end boundary as Instructions.Count), so tests can
        /// compare exception-handler ranges across a decode/encode cycle
        /// without depending on byte offsets. Filter start is -1 for
        /// non-filter clauses.
        public static int[] EhBoundariesAsIndices(MethodBody body)
        {
            var outp = new List<int>();
            foreach (var c in body.EhClauses)
            {
                outp.Add(IndexOfOld(body, c.TryStart));
                outp.Add(IndexOfOld(body, c.TryStart + c.TryLength));
                outp.Add(IndexOfOld(body, c.HandlerStart));
                outp.Add(IndexOfOld(body, c.HandlerStart + c.HandlerLength));
                outp.Add(c.Flags == 1 ? IndexOfOld(body, c.FilterStart) : -1);
            }
            return outp.ToArray();
        }

        public static int InstructionSize(Instruction ins)
        {
            int opSize = ins.OpCode >= 0xFE00 ? 2 : 1;
            switch (ins.OperandKind)
            {
                case Opnd.None: return opSize;
                case Opnd.I1: case Opnd.VarU1: return opSize + 1;
                case Opnd.VarU2: return opSize + 2;
                case Opnd.I32: case Opnd.R32: case Opnd.Tok: return opSize + 4;
                case Opnd.I64: case Opnd.R64: return opSize + 8;
                case Opnd.BrS: case Opnd.BrL: return opSize + 4; // normalized long
                case Opnd.Switch: return opSize + 4 + 4 * ins.SwitchTargets.Length;
                default: throw new CecilException("bad operand kind");
            }
        }

        public static byte[] Encode(MethodBody body)
        {
            // normalize short branches to long form
            foreach (var ins in body.Instructions)
            {
                if (ins.OperandKind == Opnd.BrS)
                {
                    ins.OpCode = LongBranchOf(ins.OpCode);
                    ins.OperandKind = Opnd.BrL;
                }
            }
            int offset = 0;
            foreach (var ins in body.Instructions)
            {
                ins.NewOffset = offset;
                offset += InstructionSize(ins);
            }
            int codeSize = offset;
            Func<int, int> mapBoundary = idx =>
                idx >= body.Instructions.Count ? codeSize : body.Instructions[idx].NewOffset;

            var code = new List<byte>();
            foreach (var ins in body.Instructions)
            {
                if (ins.OpCode >= 0xFE00) { code.Add(0xFE); code.Add((byte)(ins.OpCode & 0xFF)); }
                else code.Add((byte)ins.OpCode);
                switch (ins.OperandKind)
                {
                    case Opnd.None: break;
                    case Opnd.I1: code.Add((byte)(sbyte)ins.NumValue); break;
                    case Opnd.VarU1: code.Add((byte)ins.NumValue); break;
                    case Opnd.VarU2: { var t = new byte[2]; Bin.W16(t, 0, (ushort)ins.NumValue); code.AddRange(t); break; }
                    case Opnd.I32: case Opnd.R32: case Opnd.Tok:
                        { var t = new byte[4]; Bin.W32(t, 0, (uint)ins.NumValue); code.AddRange(t); break; }
                    case Opnd.I64: case Opnd.R64:
                        { var t = new byte[8]; Bin.W64(t, 0, (ulong)ins.NumValue); code.AddRange(t); break; }
                    case Opnd.BrL:
                        {
                            int target = mapBoundary(ins.BranchTarget);
                            int delta = target - (ins.NewOffset + InstructionSize(ins));
                            var t = new byte[4]; Bin.W32(t, 0, (uint)delta); code.AddRange(t);
                            break;
                        }
                    case Opnd.Switch:
                        {
                            var t = new byte[4]; Bin.W32(t, 0, (uint)ins.SwitchTargets.Length); code.AddRange(t);
                            int baseOff = ins.NewOffset + InstructionSize(ins);
                            foreach (int tgt in ins.SwitchTargets)
                            {
                                int delta = mapBoundary(tgt) - baseOff;
                                var u = new byte[4]; Bin.W32(u, 0, (uint)delta); code.AddRange(u);
                            }
                            break;
                        }
                }
            }

            bool hasEh = body.EhClauses.Count > 0;
            var outp = new List<byte>();
            ushort flags = (ushort)(0x3003 | (hasEh ? 0x8 : 0) | (body.InitLocals ? 0x10 : 0));
            var hdr = new byte[12];
            Bin.W16(hdr, 0, flags);
            Bin.W16(hdr, 2, (ushort)Math.Max(body.MaxStack, 8));
            Bin.W32(hdr, 4, (uint)code.Count);
            Bin.W32(hdr, 8, body.LocalSigToken);
            outp.AddRange(hdr);
            outp.AddRange(code);
            if (hasEh)
            {
                while (outp.Count % 4 != 0) outp.Add(0);
                // fat EH section
                int sectSize = 4 + body.EhClauses.Count * 24;
                outp.Add(0x41);
                outp.Add((byte)sectSize); outp.Add((byte)(sectSize >> 8)); outp.Add((byte)(sectSize >> 16));
                foreach (var c in body.EhClauses)
                {
                    // remap old offsets: find instruction index by old offset
                    int tryStartIdx = IndexOfOld(body, c.TryStart);
                    int tryEndIdx = IndexOfOld(body, c.TryStart + c.TryLength);
                    int hanStartIdx = IndexOfOld(body, c.HandlerStart);
                    int hanEndIdx = IndexOfOld(body, c.HandlerStart + c.HandlerLength);
                    int newTry = mapBoundary(tryStartIdx);
                    int newTryLen = mapBoundary(tryEndIdx) - newTry;
                    int newHan = mapBoundary(hanStartIdx);
                    int newHanLen = mapBoundary(hanEndIdx) - newHan;
                    var t = new byte[24];
                    Bin.W32(t, 0, (uint)c.Flags);
                    Bin.W32(t, 4, (uint)newTry);
                    Bin.W32(t, 8, (uint)newTryLen);
                    Bin.W32(t, 12, (uint)newHan);
                    Bin.W32(t, 16, (uint)newHanLen);
                    if (c.Flags == 1)
                    {
                        int fIdx = IndexOfOld(body, c.FilterStart);
                        Bin.W32(t, 20, (uint)mapBoundary(fIdx));
                    }
                    else Bin.W32(t, 20, c.ClassToken);
                    outp.AddRange(t);
                }
            }
            return outp.ToArray();
        }

        private static int IndexOfOld(MethodBody body, int oldOffset)
        {
            int idx;
            if (!body.Tag.TryGetValue(oldOffset, out idx))
                throw new CecilException("EH boundary " + oldOffset + " is not an instruction boundary");
            return idx;
        }
    }
}

namespace Estate.Cecil
{
    /// Row appends + body injection + save. See the file header for the
    /// overflow-relocation layout and its named bounds.
    public static class CecilPatcher
    {
        public static readonly byte[] StaticVoidSignature = { 0x00, 0x00, 0x01 };

        public static int AppendAssemblyRef(this AssemblyDefinition def, string name)
        {
            for (int r = 1; r <= def.RowCounts[35]; r++)
                if (def.GetString(def.GetColumn(35, r, 6)) == name) return r;
            uint nameIdx = def.AddString(name);
            var row = new List<byte>();
            Action<ushort> w16 = v => { row.Add((byte)v); row.Add((byte)(v >> 8)); };
            Action<uint> wIdx = v =>
            {
                if (def.BlobSize == 4 || def.StrSize == 4) { /* handled by writers below */ }
            };
            _ = wIdx;
            // columns: U2 x4, U4 flags, Blob pubkey, Str name, Str culture, Blob hash
            w16(0); w16(0); w16(0); w16(0);
            row.AddRange(new byte[4]); // flags
            WriteIndex(row, 0, def.BlobSize);
            WriteIndex(row, nameIdx, def.StrSize);
            WriteIndex(row, 0, def.StrSize);
            WriteIndex(row, 0, def.BlobSize);
            return AppendRow(def, 35, row.ToArray());
        }

        public static int AppendTypeRef(this AssemblyDefinition def, int assemblyRefRow, string ns, string name)
        {
            uint scope = (uint)((assemblyRefRow << 2) | 2); // ResolutionScope: AssemblyRef tag 2
            for (int r = 1; r <= def.RowCounts[1]; r++)
            {
                if (def.GetColumn(1, r, 0) == scope &&
                    def.GetString(def.GetColumn(1, r, 1)) == name &&
                    (def.GetString(def.GetColumn(1, r, 2)) ?? "") == (ns ?? "")) return r;
            }
            var row = new List<byte>();
            WriteIndex(row, scope, def.CodedSize(11));
            WriteIndex(row, def.AddString(name), def.StrSize);
            WriteIndex(row, def.AddString(ns ?? ""), def.StrSize);
            return AppendRow(def, 1, row.ToArray());
        }

        public static int AppendMemberRef(this AssemblyDefinition def, int typeRefRow, string name, byte[] signature)
        {
            uint parent = (uint)((typeRefRow << 3) | 1); // MemberRefParent: TypeRef tag 1
            uint sigIdx = def.AddBlob(signature);
            for (int r = 1; r <= def.RowCounts[10]; r++)
            {
                if (def.GetColumn(10, r, 0) == parent &&
                    def.GetString(def.GetColumn(10, r, 1)) == name &&
                    def.GetColumn(10, r, 2) == sigIdx) return r;
            }
            var row = new List<byte>();
            WriteIndex(row, parent, def.CodedSize(5));
            WriteIndex(row, def.AddString(name), def.StrSize);
            WriteIndex(row, sigIdx, def.BlobSize);
            return AppendRow(def, 10, row.ToArray());
        }

        private static void WriteIndex(List<byte> row, uint value, int size)
        {
            if (size == 2) { row.Add((byte)value); row.Add((byte)(value >> 8)); }
            else { row.Add((byte)value); row.Add((byte)(value >> 8)); row.Add((byte)(value >> 16)); row.Add((byte)(value >> 24)); }
        }

        private static int AppendRow(AssemblyDefinition def, int table, byte[] rowBytes)
        {
            int expected = def.ComputeRowSize(table);
            if (rowBytes.Length != expected)
                throw new CecilException("appended row for table " + table + " is " + rowBytes.Length +
                    " bytes, schema says " + expected);
            List<byte[]> list;
            if (!def.RowAppends.TryGetValue(table, out list))
            {
                list = new List<byte[]>();
                def.RowAppends[table] = list;
            }
            list.Add(rowBytes);
            return def.RowCounts[table] + list.Count;
        }

        /// Prepend a `call` to the given MemberRef token at the start of a
        /// method's body. The method's new body is placed by Save().
        public static void InjectCallAtBodyStart(this AssemblyDefinition def, int methodRow, uint memberRefToken)
        {
            uint rva = def.GetColumn(6, methodRow, 0);
            if (rva == 0) throw new CecilException("method row " + methodRow + " has no body");
            int off = def.Pe.RvaToOffset(rva);
            var body = IlCodec.Decode(def.Bytes, off);
            body.Instructions.Insert(0, new Instruction
            {
                OpCode = 0x28, // call
                OperandKind = Opnd.Tok,
                NumValue = memberRefToken,
            });
            // The insert shifts every existing instruction's index by
            // one: branch targets, switch targets and the old-offset ->
            // index map (used to remap EH boundaries at encode time)
            // must all shift with it, or branches and EH ranges land
            // one instruction early. (Proven by the Branchy fixture:
            // without this, the re-encoded finally handler was corrupt.)
            foreach (var ins in body.Instructions)
            {
                if (ins.OperandKind == Opnd.BrS || ins.OperandKind == Opnd.BrL)
                    ins.BranchTarget += 1;
                if (ins.SwitchTargets != null)
                    for (int i = 0; i < ins.SwitchTargets.Length; i++)
                        ins.SwitchTargets[i] += 1;
            }
            if (body.Tag != null)
            {
                var shifted = new Dictionary<int, int>();
                foreach (var kv in body.Tag) shifted[kv.Key] = kv.Value + 1;
                body.Tag = shifted;
            }
            byte[] encoded = IlCodec.Encode(body);
            def.BodyPatches.Add(new AssemblyDefinition.BodyPatch { MethodRow = methodRow, Body = encoded });
        }

        public static byte[] Save(this AssemblyDefinition def)
        {
            byte[] orig = def.Bytes;
            // ---- final counts and safety checks
            var finalCounts = (int[])def.RowCounts.Clone();
            foreach (var kv in def.RowAppends) finalCounts[kv.Key] += kv.Value.Count;
            int stringsSize = def.StringsSize + def.StringsAppend.Count;
            int usSize = def.UsSize + def.UsAppend.Count;
            int blobSize = def.BlobLen + def.BlobAppend.Count;
            byte heapSizes = 0;
            if (stringsSize >= 0x10000) heapSizes |= 0x01;
            if (def.GuidLen >= 0x10000) heapSizes |= 0x02;
            if (blobSize >= 0x10000) heapSizes |= 0x04;
            // GUID heap never grows here; recompute its flag from the original size.
            heapSizes = (byte)((heapSizes & ~0x02) | (def.HeapSizes & 0x02));
            if (heapSizes != def.HeapSizes)
                throw new CecilException("appends would change heap index widths; refusing to save");
            // row sizes with final counts must match originals for present tables
            var savedCounts = (int[])def.RowCounts.Clone();
            Array.Copy(finalCounts, def.RowCounts, 45);
            try
            {
                for (int t = 0; t < 45; t++)
                {
                    if (Schema.Tables[t] == null) continue;
                    int rs = def.ComputeRowSize(t);
                    if (def.TableOffsets[t] >= 0 && rs != def.RowSizes[t])
                        throw new CecilException("appends would change row size of table " + t + "; refusing to save");
                }
            }
            finally
            {
                Array.Copy(savedCounts, def.RowCounts, 45);
            }

            // ---- serialize heaps
            byte[] stringsHeap = Concat(Slice(orig, def.StringsOff, def.StringsSize), def.StringsAppend.ToArray());
            byte[] usHeap = Concat(Slice(orig, def.UsOff, def.UsSize), def.UsAppend.ToArray());
            byte[] guidHeap = Slice(orig, def.GuidOff, def.GuidLen);
            byte[] blobHeap = Concat(Slice(orig, def.BlobOff, def.BlobLen), def.BlobAppend.ToArray());

            // ---- serialize tables stream (RVA fixups applied later)
            var tablesStream = new List<byte>();
            ulong valid = def.ValidMask;
            foreach (var kv in def.RowAppends) valid |= (1UL << kv.Key);
            tablesStream.AddRange(new byte[4]); // reserved
            tablesStream.Add(orig[def.TablesOffset + 4]); // major
            tablesStream.Add(orig[def.TablesOffset + 5]); // minor
            tablesStream.Add(heapSizes);
            tablesStream.Add(1); // reserved
            var validBytes = new byte[8]; Bin.W64(validBytes, 0, valid); tablesStream.AddRange(validBytes);
            var sortedBytes = new byte[8]; Bin.W64(sortedBytes, 0, def.SortedMask & valid); tablesStream.AddRange(sortedBytes);
            for (int t = 0; t < 45; t++)
                if ((valid & (1UL << t)) != 0)
                {
                    var c = new byte[4]; Bin.W32(c, 0, (uint)finalCounts[t]); tablesStream.AddRange(c);
                }
            var tableRegionOffsets = new Dictionary<int, int>();
            for (int t = 0; t < 45; t++)
            {
                if ((valid & (1UL << t)) == 0 || Schema.Tables[t] == null) continue;
                tableRegionOffsets[t] = tablesStream.Count;
                if (def.TableOffsets[t] >= 0)
                    tablesStream.AddRange(Slice(orig, def.TableOffsets[t], def.RowSizes[t] * def.RowCounts[t]));
                List<byte[]> extra;
                if (def.RowAppends.TryGetValue(t, out extra))
                    foreach (var row in extra) tablesStream.AddRange(row);
            }

            // ---- assemble metadata root
            var streamsData = new List<Tuple<string, byte[]>>
            {
                Tuple.Create("#~", tablesStream.ToArray()),
                Tuple.Create("#Strings", stringsHeap),
                Tuple.Create("#US", usHeap),
                Tuple.Create("#GUID", guidHeap),
                Tuple.Create("#Blob", blobHeap),
            };
            // stream header block size
            int headerLen = 16 + def.VersionString.Length + 2 + 2;
            foreach (var sd in streamsData)
            {
                int nl = sd.Item1.Length + 1;
                headerLen += 8 + ((nl + 3) & ~3);
            }
            var meta = new List<byte>();
            var sig = new byte[4]; Bin.W32(sig, 0, 0x424A5342); meta.AddRange(sig);
            meta.AddRange(Slice(orig, def.RootOffset + 4, 8)); // major/minor/reserved
            var vl = new byte[4]; Bin.W32(vl, 0, (uint)Bin.U32(orig, def.RootOffset + 12)); meta.AddRange(vl);
            meta.AddRange(def.VersionString);
            meta.AddRange(new byte[2]); // flags
            var sc = new byte[2]; Bin.W16(sc, 0, (ushort)streamsData.Count); meta.AddRange(sc);
            int dataOff = headerLen;
            var streamOffsets = new Dictionary<string, int>();
            foreach (var sd in streamsData)
            {
                streamOffsets[sd.Item1] = dataOff;
                var oh = new byte[8];
                Bin.W32(oh, 0, (uint)dataOff);
                Bin.W32(oh, 4, (uint)sd.Item2.Length);
                meta.AddRange(oh);
                byte[] nameBytes = Encoding.ASCII.GetBytes(sd.Item1);
                meta.AddRange(nameBytes);
                meta.Add(0);
                while (meta.Count % 4 != 0 && meta.Count < headerLen) meta.Add(0);
                dataOff += (sd.Item2.Length + 3) & ~3;
            }
            foreach (var sd in streamsData)
            {
                while (meta.Count < streamOffsets[sd.Item1]) meta.Add(0);
                meta.AddRange(sd.Item2);
                while (meta.Count % 4 != 0) meta.Add(0);
            }
            // trim trailing pad beyond declared total: keep exact multiple-of-4 length
            byte[] metaBytes = meta.ToArray();

            // ---- overflow layout: [metadata][bodies] in a NEW section
            // appended at the end of the image (".est", code+read).
            //
            // History (two layouts rejected by evidence):
            //  1. Extending the LAST section (.reloc in mcs output):
            //     the file parsed in ikdasm/monodis/this library and
            //     Mono read the relocated metadata (proven by destroying
            //     the original root), but Mono's JIT reported "Method
            //     has zero rva" for every relocated body and CoreCLR
            //     refused the file at load.
            //  2. Extending the HOST (.text) section: worked for the
            //     tiny fixture, but a real assembly's relocated metadata
            //     (megabytes for UnityEngine.CoreModule) overflows the
            //     VA gap before the next section — the preloader's first
            //     in-game save refused with exactly that collision.
            // A fresh section has unbounded VA room after the last
            // section and touches nothing else in the image.
            var pe = def.Pe;
            int fileAlign = (int)Bin.U32(orig, FileAlignmentOffset(orig));
            uint sectAlign = Bin.U32(orig, OptHeaderOffset(orig) + 32);
            if (fileAlign == 0 || sectAlign == 0)
                throw new CecilException("zero FileAlignment/SectionAlignment in source image");
            // section header space: one more 40-byte header must fit
            // before the first section's raw data
            int peOff2 = (int)Bin.U32(orig, 0x3C);
            int coff2 = peOff2 + 4;
            int secTableOff = coff2 + 20 + Bin.U16(orig, coff2 + 16);
            int secTableEnd = secTableOff + pe.Sections.Count * 40;
            uint firstRaw = uint.MaxValue;
            uint lastVaEnd = 0;
            foreach (var s2 in pe.Sections)
            {
                if (s2.PointerToRawData != 0 && s2.PointerToRawData < firstRaw)
                    firstRaw = s2.PointerToRawData;
                uint span = Math.Max(s2.VirtualSize, s2.SizeOfRawData);
                if (s2.VirtualAddress + span > lastVaEnd) lastVaEnd = s2.VirtualAddress + span;
            }
            // Header room for one more section header: real images
            // often leave only a few bytes before the first section's
            // raw data (mcs Dummy: 16). When the slack is short, ALL raw
            // data shifts one FileAlignment block later in the file —
            // RVAs do not move; PointerToRawData fields (sections,
            // debug entries, certificate table) are updated below.
            int hdrShift = 0;
            if (secTableEnd + 40 > firstRaw)
                hdrShift = fileAlign;
            uint overflowRvaBase = AlignUp(lastVaEnd, sectAlign);
            int overflowFileOff = (int)AlignUp((uint)(orig.Length + hdrShift), (uint)fileAlign);
            // bodies after metadata, 4-aligned each
            var bodyFileOffsets = new List<int>();
            int cursor = overflowFileOff + metaBytes.Length;
            foreach (var bp in def.BodyPatches)
            {
                cursor = (cursor + 3) & ~3;
                bodyFileOffsets.Add(cursor);
                cursor += bp.Body.Length;
            }
            int overflowEnd = cursor;
            int overflowLen = overflowEnd - overflowFileOff;

            // ---- patch MethodDef RVAs inside the serialized tables stream
            byte[] tablesBytes = streamsData[0].Item2;
            for (int i = 0; i < def.BodyPatches.Count; i++)
            {
                var bp = def.BodyPatches[i];
                int rowOff = tableRegionOffsets[6] + (bp.MethodRow - 1) * def.RowSizes[6];
                uint bodyRva = overflowRvaBase + (uint)(bodyFileOffsets[i] - overflowFileOff);
                Bin.W32(tablesBytes, rowOff, bodyRva); // RVA is column 0 of MethodDef
            }
            // tables stream changed after meta assembly: re-copy into meta
            Array.Copy(tablesBytes, 0, metaBytes, streamOffsets["#~"], tablesBytes.Length);

            // ---- compose output file: [orig head][shift gap][orig raw][pad][overflow][pad]
            var outp = new List<byte>();
            outp.AddRange(Slice(orig, 0, (int)firstRaw));
            for (int i = 0; i < hdrShift; i++) outp.Add(0);
            outp.AddRange(Slice(orig, (int)firstRaw, orig.Length - (int)firstRaw));
            while (outp.Count < overflowFileOff) outp.Add(0);
            outp.AddRange(metaBytes);
            for (int i = 0; i < def.BodyPatches.Count; i++)
            {
                while (outp.Count < bodyFileOffsets[i]) outp.Add(0);
                outp.AddRange(def.BodyPatches[i].Body);
            }
            uint rawSize = AlignUp((uint)overflowLen, (uint)fileAlign);
            while (outp.Count < overflowFileOff + (int)rawSize) outp.Add(0);
            byte[] result = outp.ToArray();

            // ---- write the new section header + counts
            int newHdr = secTableEnd;
            byte[] nameB = Encoding.ASCII.GetBytes(".est");
            Array.Copy(nameB, 0, result, newHdr, nameB.Length);
            Bin.W32(result, newHdr + 8, (uint)overflowLen);       // VirtualSize
            Bin.W32(result, newHdr + 12, overflowRvaBase);        // VirtualAddress
            Bin.W32(result, newHdr + 16, rawSize);                // SizeOfRawData
            Bin.W32(result, newHdr + 20, (uint)overflowFileOff);  // PointerToRawData
            Bin.W32(result, newHdr + 36, 0x60000020);             // CODE | EXECUTE | READ
            Bin.W16(result, coff2 + 2, (ushort)(pe.Sections.Count + 1)); // NumberOfSections
            int optOff = OptHeaderOffset(orig);
            uint sizeOfImage = AlignUp(overflowRvaBase + (uint)overflowLen, sectAlign);
            Bin.W32(result, optOff + 56, sizeOfImage);
            Bin.W32(result, optOff + 64, 0); // checksum: not verified by Mono; zeroed honestly
            if (hdrShift != 0)
            {
                // every existing section's raw data moved by hdrShift
                for (int i = 0; i < pe.Sections.Count; i++)
                {
                    int hdr = secTableOff + i * 40;
                    uint rp = Bin.U32(result, hdr + 20);
                    if (rp != 0) Bin.W32(result, hdr + 20, rp + (uint)hdrShift);
                }
                // debug directory entries carry raw file pointers
                int ddOff = optOff + (Bin.U16(orig, optOff) == 0x20B ? 112 : 96);
                uint dbgRva = Bin.U32(orig, ddOff + 6 * 8);
                uint dbgSize = Bin.U32(orig, ddOff + 6 * 8 + 4);
                if (dbgRva != 0 && dbgSize >= 28)
                {
                    int dbgOff = def.Pe.RvaToOffset(dbgRva);
                    int dbgOffNew = dbgOff >= (int)firstRaw ? dbgOff + hdrShift : dbgOff;
                    for (int e = 0; e + 28 <= dbgSize; e += 28)
                    {
                        uint ptr = Bin.U32(result, dbgOffNew + e + 24);
                        if (ptr != 0) Bin.W32(result, dbgOffNew + e + 24, ptr + (uint)hdrShift);
                    }
                }
                // attribute certificate table: a file offset, not an RVA
                uint certOff = Bin.U32(orig, ddOff + 4 * 8);
                if (certOff != 0) Bin.W32(result, ddOff + 4 * 8, certOff + (uint)hdrShift);
            }
            // CLI metadata directory -> relocated root (the CLI header
            // itself sits in a shifted section: adjust its file offset)
            int cliOff = def.Pe.CliHeaderOffset >= (int)firstRaw
                ? def.Pe.CliHeaderOffset + hdrShift : def.Pe.CliHeaderOffset;
            Bin.W32(result, cliOff + 8, overflowRvaBase);
            Bin.W32(result, cliOff + 12, (uint)metaBytes.Length);
            return result;
        }

        private static uint AlignUp(uint v, uint a) { return (v + a - 1) / a * a; }

        private static byte[] Slice(byte[] b, int off, int len)
        {
            var outp = new byte[len];
            Array.Copy(b, off, outp, 0, len);
            return outp;
        }

        private static byte[] Concat(byte[] a, byte[] b)
        {
            var outp = new byte[a.Length + b.Length];
            Array.Copy(a, outp, a.Length);
            Array.Copy(b, 0, outp, a.Length, b.Length);
            return outp;
        }

        private static int OptHeaderOffset(byte[] b)
        {
            int peOff = (int)Bin.U32(b, 0x3C);
            return peOff + 4 + 20;
        }

        private static int FileAlignmentOffset(byte[] b) { return OptHeaderOffset(b) + 36; }

        private static int FindSectionHeader(byte[] b, Section target)
        {
            int peOff = (int)Bin.U32(b, 0x3C);
            int coff = peOff + 4;
            int count = Bin.U16(b, coff + 2);
            int optSize = Bin.U16(b, coff + 16);
            int secOff = coff + 20 + optSize;
            for (int i = 0; i < count; i++)
            {
                int o = secOff + i * 40;
                if (Bin.U32(b, o + 20) == target.PointerToRawData && Bin.U32(b, o + 12) == target.VirtualAddress)
                    return o;
            }
            throw new CecilException("section header not found");
        }
    }
}
