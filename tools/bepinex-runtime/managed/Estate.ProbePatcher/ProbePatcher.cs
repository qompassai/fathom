// Gate probe patcher: a patcher plugin (SPEC S2 shape) that targets the
// game's own Assembly-CSharp.dll and injects a call to
// Estate.Detours.PatcherMark.Ran() at the start of the first existing
// static constructor it finds — a static (Cecil-level) detour of game
// code, proven when the mark fires during the run.

using System;
using System.Collections.Generic;
using Estate.Cecil;
using Estate.Logging;

namespace Estate.ProbePatcher
{
    public static class FirstCctorPatcher
    {
        public static IEnumerable<string> TargetDLLs
        {
            get { return new[] { "Assembly-CSharp.dll" }; }
        }

        public static void Initialize()
        {
            Logger.Log(LogLevel.Info, "ProbePatcher", "probe patcher initialized");
        }

        public static void PatchGameAssembly(AssemblyDefinition def)
        {
            var log = Logger.CreateLogSource("ProbePatcher");
            int asmRef = def.AppendAssemblyRef("Estate.Core");
            int typeRef = def.AppendTypeRef(asmRef, "Estate.Detours", "PatcherMark");
            int memberRef = def.AppendMemberRef(typeRef, "Ran", CecilPatcher.StaticVoidSignature);
            uint token = (uint)(0x0A000000 | memberRef);
            foreach (var type in def.GetTypes())
            {
                if (type.Name == "<Module>") continue;
                foreach (var method in def.GetMethods(type))
                {
                    if (method.Name == ".cctor" && method.Rva != 0)
                    {
                        def.InjectCallAtBodyStart(method.Row, token);
                        log.LogMessage("probe patcher: injected mark into " +
                            (string.IsNullOrEmpty(type.Namespace) ? type.Name : type.Namespace + "." + type.Name) +
                            "..cctor");
                        return;
                    }
                }
            }
            log.LogWarning("probe patcher: no .cctor found in Assembly-CSharp; mark not injected");
        }

        public static void Finish()
        {
            Logger.Log(LogLevel.Info, "ProbePatcher", "probe patcher finished");
        }
    }
}
