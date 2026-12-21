// Loads a (patched) Dummy.dll from bytes and touches the type: the
// expected console order is BOOTSTRAP_RAN (injected call at cctor start),
// DUMMY_CCTOR, DUMMY_TOUCH <value>.
using System;
using System.IO;
using System.Reflection;

internal static class Runner
{
    private static int Main(string[] args)
    {
        string dir = args[0];
        AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
        {
            string p = Path.Combine(dir, new AssemblyName(e.Name).Name + ".dll");
            return File.Exists(p) ? Assembly.LoadFile(p) : null;
        };
        if (args.Length > 1 && args[1] == "fakecore-first")
        {
            var fc = Assembly.LoadFile(Path.Combine(dir, "Estate.Core.dll"));
            fc.GetType("Estate.Plugins.Bootstrap").GetMethod("Run").Invoke(null, null);
            Console.WriteLine("FAKECORE_OK");
        }
        bool loadFile = args.Length > 1 && args[1] == "loadfile";
        var asm = loadFile
            ? Assembly.LoadFile(Path.Combine(dir, "Dummy.dll"))
            : Assembly.Load(File.ReadAllBytes(Path.Combine(dir, "Dummy.dll")));
        var t = asm.GetType("Dummy");
        t.GetMethod("Touch").Invoke(null, null);
        return 0;
    }
}
