// Estate.Cecil standalone test harness (runs under desktop Mono):
//   roundtrip <assembly>            decode + re-encode + re-decode every
//                                   method body; compare instruction
//                                   streams. Exit 1 on any mismatch.
//   patch <in> <out> <typeFullName> <methodName>
//                                   inject a call to
//                                   Estate.Plugins.Bootstrap.Run (in
//                                   Estate.Core) at the start of the
//                                   named method and save.
//   inspect <assembly>              list types that carry a .cctor.

using System;
using System.IO;
using Estate.Cecil;

internal static class CecilTest
{
    private static int Main(string[] args)
    {
        if (args.Length < 2) { Console.Error.WriteLine("usage: see header"); return 2; }
        string mode = args[0];
        if (mode == "roundtrip") return Roundtrip(args[1]);
        if (mode == "inspect") return Inspect(args[1]);
        if (mode == "dumpil" && args.Length == 4) return DumpIl(args[1], args[2], args[3]);
        if (mode == "patch" && args.Length == 5) return Patch(args[1], args[2], args[3], args[4]);
        if (mode == "appendonly" && args.Length == 3)
        {
            var def = AssemblyDefinition.ReadFile(args[1]);
            int asmRef = def.AppendAssemblyRef("Estate.Core");
            int typeRef = def.AppendTypeRef(asmRef, "Estate.Plugins", "Bootstrap");
            int memberRef = def.AppendMemberRef(typeRef, "Run", CecilPatcher.StaticVoidSignature);
            Console.WriteLine("appended asmRef=" + asmRef + " typeRef=" + typeRef + " memberRef=" + memberRef);
            File.WriteAllBytes(args[2], def.Save());
            return 0;
        }
        if (mode == "killorig" && args.Length == 3)
        {
            // Resave, then destroy the ORIGINAL metadata root signature in
            // .text: if a loader still works, it must be reading the
            // relocated root.
            var def = AssemblyDefinition.ReadFile(args[1]);
            int origMetaOff = def.MetadataFileOffset;
            byte[] saved = def.Save();
            saved[origMetaOff] = (byte)'X'; saved[origMetaOff + 1] = (byte)'X';
            saved[origMetaOff + 2] = (byte)'X'; saved[origMetaOff + 3] = (byte)'X';
            File.WriteAllBytes(args[2], saved);
            Console.WriteLine("killorig: original root at file offset " + origMetaOff + " destroyed");
            return 0;
        }
        if (mode == "resave" && args.Length == 3)
        {
            var def = AssemblyDefinition.ReadFile(args[1]);
            File.WriteAllBytes(args[2], def.Save());
            Console.WriteLine("resaved " + args[1] + " -> " + args[2]);
            return 0;
        }
        Console.Error.WriteLine("bad args");
        return 2;
    }

    private static int Roundtrip(string path)
    {
        var def = AssemblyDefinition.ReadFile(path);
        int ok = 0, failed = 0, skipped = 0;
        foreach (var type in def.GetTypes())
        {
            foreach (var m in def.GetMethods(type))
            {
                if (m.Rva == 0) { skipped++; continue; }
                try
                {
                    int off = def.RvaToOffset(m.Rva);
                    var body = IlCodec.Decode(def.RawBytes, off);
                    byte[] encoded = IlCodec.Encode(body);
                    // decode the re-encoded body (fat header = 12 bytes)
                    var body2 = IlCodec.Decode(encoded, 0);
                    if (!SameStream(body, body2))
                    {
                        failed++;
                        Console.WriteLine("MISMATCH " + type.Name + "::" + m.Name);
                    }
                    else ok++;
                }
                catch (Exception ex)
                {
                    failed++;
                    Console.WriteLine("FAIL " + type.Name + "::" + m.Name + ": " + ex.Message);
                }
            }
        }
        Console.WriteLine("roundtrip " + Path.GetFileName(path) + ": ok=" + ok +
            " failed=" + failed + " skipped(no body)=" + skipped);
        return failed == 0 ? 0 : 1;
    }

    private static bool SameStream(MethodBody a, MethodBody b)
    {
        if (a.Instructions.Count != b.Instructions.Count) return false;
        for (int i = 0; i < a.Instructions.Count; i++)
        {
            var x = a.Instructions[i];
            var y = b.Instructions[i];
            // short branches were normalized to long form in encode
            int xop = x.OpCode;
            if (x.OperandKind == Opnd.BrS) { /* opcode already normalized in y */ }
            if (xop != y.OpCode)
            {
                // allow short->long normalization pairs
                if (!(x.OpCode >= 0x2B && x.OpCode <= 0x37 && y.OpCode == x.OpCode + 0x0D) &&
                    !(x.OpCode == 0xDE && y.OpCode == 0xDD)) return false;
            }
            if (x.NumValue != y.NumValue) return false;
            if (x.BranchTarget != y.BranchTarget) return false;
            if ((x.SwitchTargets == null) != (y.SwitchTargets == null)) return false;
            if (x.SwitchTargets != null)
            {
                if (x.SwitchTargets.Length != y.SwitchTargets.Length) return false;
                for (int j = 0; j < x.SwitchTargets.Length; j++)
                    if (x.SwitchTargets[j] != y.SwitchTargets[j]) return false;
            }
        }
        if (a.EhClauses.Count != b.EhClauses.Count) return false;
        var ea = IlCodec.EhBoundariesAsIndices(a);
        var eb = IlCodec.EhBoundariesAsIndices(b);
        if (ea.Length != eb.Length) return false;
        for (int i = 0; i < ea.Length; i++)
            if (ea[i] != eb[i]) return false;
        return true;
    }

    private static int DumpIl(string path, string typeName, string methodName)
    {
        var def = AssemblyDefinition.ReadFile(path);
        foreach (var type in def.GetTypes())
        {
            if (type.Name != typeName) continue;
            foreach (var m in def.GetMethods(type))
            {
                if (m.Name != methodName || m.Rva == 0) continue;
                int off = def.RvaToOffset(m.Rva);
                try
                {
                    var body = IlCodec.Decode(def.RawBytes, off);
                    int pos = 0;
                    foreach (var ins in body.Instructions)
                    {
                        Console.WriteLine("IL_{0:x4}: op=0x{1:x2}/{2} num=0x{3:x} br={4}",
                            pos, ins.OpCode, ins.OperandKind, ins.NumValue, ins.BranchTarget);
                        pos += IlCodec.InstructionSize(ins);
                    }
                    Console.WriteLine("total=" + pos);
                    return 0;
                }
                catch (Exception ex)
                {
                    Console.WriteLine("DECODE FAIL: " + ex.Message);
                    // hex dump of the code region for eyeball comparison
                    int hdr = (def.RawBytes[off] & 0x3) == 0x3 ? 12 : 1;
                    int size = (def.RawBytes[off] & 0x3) == 0x3
                        ? BitConverter.ToInt32(def.RawBytes, off + 4) : (def.RawBytes[off] >> 2);
                    for (int i = 0; i < size && i < 80; i++)
                        Console.Write("{0:x2} ", def.RawBytes[off + hdr + i]);
                    Console.WriteLine();
                    return 1;
                }
            }
        }
        Console.WriteLine("method not found");
        return 1;
    }

    private static int Inspect(string path)
    {
        var def = AssemblyDefinition.ReadFile(path);
        foreach (var type in def.GetTypes())
            foreach (var m in def.GetMethods(type))
                if (m.Name == ".cctor")
                    Console.WriteLine("cctor: " + type.Namespace + "." + type.Name);
        return 0;
    }

    private static int Patch(string input, string output, string typeFullName, string methodName)
    {
        var def = AssemblyDefinition.ReadFile(input);
        string ns = "", name = typeFullName;
        int dot = typeFullName.LastIndexOf('.');
        if (dot >= 0) { ns = typeFullName.Substring(0, dot); name = typeFullName.Substring(dot + 1); }
        var type = def.FindType(ns, name);
        if (type == null) { Console.Error.WriteLine("type not found"); return 1; }
        MethodDefInfo method = null;
        foreach (var m in def.GetMethods(type)) if (m.Name == methodName) method = m;
        if (method == null) { Console.Error.WriteLine("method not found"); return 1; }
        int asmRef = def.AppendAssemblyRef("Estate.Core");
        int typeRef = def.AppendTypeRef(asmRef, "Estate.Plugins", "Bootstrap");
        int memberRef = def.AppendMemberRef(typeRef, "Run", CecilPatcher.StaticVoidSignature);
        def.InjectCallAtBodyStart(method.Row, (uint)(0x0A000000 | memberRef));
        File.WriteAllBytes(output, def.Save());
        Console.WriteLine("patched " + typeFullName + "::" + methodName + " -> " + output);
        return 0;
    }
}
