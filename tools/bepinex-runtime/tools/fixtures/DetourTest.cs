// Standalone NativeDetour proof under desktop Mono. Compiled with the
// real Estate.Core/Detours.cs plus minimal test stubs for its logging /
// paths references (the real Estate.Core cannot load without Unity).
using System;
using System.Reflection;
using Estate.Detours;

namespace Estate.Logging
{
    public enum LogLevel { None = 0, Fatal = 1, Error = 2, Warning = 4, Message = 8, Info = 16, Debug = 32, All = 63 }
    public static class Logger
    {
        public static void Log(LogLevel level, string source, object data)
        {
            Console.WriteLine("[stub-log " + level + ": " + source + "] " + data);
        }
    }
}

namespace Estate.Plugins
{
    public static class Paths
    {
        public static string EstateRoot { get; set; }
    }
}

internal static class DetourTarget
{
    [System.Runtime.CompilerServices.MethodImpl(
        System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    public static int Compute() { return 41; }

    [System.Runtime.CompilerServices.MethodImpl(
        System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    public static int ComputeDetoured() { return 42; }
}

internal static class DetourTest
{
    private static int Main()
    {
        int before = DetourTarget.Compute();
        int during, after;
        var target = typeof(DetourTarget).GetMethod("Compute");
        var repl = typeof(DetourTarget).GetMethod("ComputeDetoured");
        using (NativeDetour.Replace(target, repl))
        {
            // Invoke through reflection so the call cannot be inlined or
            // bound around the patched entry point.
            during = (int)target.Invoke(null, null);
        }
        after = DetourTarget.Compute();
        Console.WriteLine("detour-test before=" + before + " during=" + during + " after=" + after);
        bool pass = before == 41 && during == 42 && after == 41;
        Console.WriteLine(pass ? "DETOUR PASS" : "DETOUR FAIL");
        return pass ? 0 : 1;
    }
}
