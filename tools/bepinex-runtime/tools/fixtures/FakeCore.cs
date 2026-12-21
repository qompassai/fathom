// Standalone-test stand-in for Estate.Core's bootstrap entry, compiled
// AS Estate.Core.dll for the patch-execution fixture only (the real
// Estate.Core needs Unity references and cannot load under desktop Mono).
using System;

namespace Estate.Plugins
{
    public static class Bootstrap
    {
        public static void Run()
        {
            Console.WriteLine("BOOTSTRAP_RAN");
        }
    }
}
