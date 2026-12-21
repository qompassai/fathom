// AssemblyPatcher — SPEC S2. A patcher is a type (in an assembly under
// patchers/, or the built-in entrypoint patcher) exposing:
//   public static IEnumerable<string> TargetDLLs { get; }
//   public static void Initialize()
//   one or more public static patch methods taking an
//   Estate.Cecil.AssemblyDefinition (a non-null return replaces the def)
//   public static void Finish()
// PatchAndLoad runs initializers, applies every patcher whose TargetDLLs
// names a given assembly, loads the patched image into the domain before
// Unity loads the original, and runs finalizers.

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using Estate.Cecil;
using Estate.Logging;
using Estate.Plugins;

namespace Estate.Preloader
{
    internal interface IPatcher
    {
        string Name { get; }
        IEnumerable<string> TargetDLLs { get; }
        void Initialize();
        void Apply(AssemblyDefinition def, string targetFileName);
        void Finish();
    }

    internal sealed class ReflectionPatcher : IPatcher
    {
        private readonly Type _type;
        private readonly List<MethodInfo> _patchMethods = new List<MethodInfo>();
        private readonly MethodInfo _initialize, _finish;
        private readonly PropertyInfo _targets;

        public string Name { get { return _type.FullName; } }

        public ReflectionPatcher(Type type)
        {
            _type = type;
            _targets = type.GetProperty("TargetDLLs", BindingFlags.Public | BindingFlags.Static);
            _initialize = type.GetMethod("Initialize", BindingFlags.Public | BindingFlags.Static, null, Type.EmptyTypes, null);
            _finish = type.GetMethod("Finish", BindingFlags.Public | BindingFlags.Static, null, Type.EmptyTypes, null);
            foreach (var m in type.GetMethods(BindingFlags.Public | BindingFlags.Static))
            {
                var ps = m.GetParameters();
                if (ps.Length == 1 && ps[0].ParameterType == typeof(AssemblyDefinition) &&
                    (m.ReturnType == typeof(void) || m.ReturnType == typeof(AssemblyDefinition)))
                    _patchMethods.Add(m);
            }
        }

        public bool IsPatcher { get { return _targets != null && _patchMethods.Count > 0; } }

        public IEnumerable<string> TargetDLLs
        {
            get
            {
                if (_targets == null) return new string[0];
                return (IEnumerable<string>)_targets.GetValue(null, null) ?? new string[0];
            }
        }

        public void Initialize() { if (_initialize != null) _initialize.Invoke(null, null); }
        public void Finish() { if (_finish != null) _finish.Invoke(null, null); }

        public void Apply(AssemblyDefinition def, string targetFileName)
        {
            foreach (var m in _patchMethods) m.Invoke(null, new object[] { def });
        }
    }

    /// The built-in patcher (SPEC S2: registered first): rewrites the
    /// entrypoint type's static constructor so it begins with calls to
    /// the chainloader bootstrap. The estate writer appends rows only,
    /// so when the configured type has no static constructor the patcher
    /// falls back to the first candidate type (in preference order) that
    /// has one, and logs the substitution as a named deviation — it never
    /// invents a method row mid-table (cross-assembly token stability).
    internal sealed class EntrypointPatcher : IPatcher
    {
        private readonly string _assembly, _typeName, _methodName;
        public string Name { get { return "Estate.EntrypointPatcher"; } }
        public EntrypointPatcher(string assembly, string typeName, string methodName)
        {
            _assembly = assembly; _typeName = typeName; _methodName = methodName;
        }

        public IEnumerable<string> TargetDLLs { get { return new[] { _assembly }; } }
        public void Initialize() { }
        public void Finish() { }

        public void Apply(AssemblyDefinition def, string targetFileName)
        {
            var log = Logger.CreateLogSource("Preloader");
            // reference to the chainloader bootstrap:
            //   AssemblyRef Estate.Core -> TypeRef Estate.Plugins.Bootstrap
            //   -> MemberRef Run() with the static-void signature
            int asmRef = def.AppendAssemblyRef("Estate.Core");
            int typeRef = def.AppendTypeRef(asmRef, "Estate.Plugins", "Bootstrap");
            int memberRef = def.AppendMemberRef(typeRef, "Run", CecilPatcher.StaticVoidSignature);
            uint callToken = (uint)(0x0A000000 | memberRef);

            TypeDefInfo type = null;
            MethodDefInfo method = null;
            string usedType = _typeName;
            type = def.FindType(NamespaceOf(_typeName), NameOf(_typeName));
            if (type != null && _methodName == ".cctor")
                method = FindMethod(def, type, ".cctor");
            if (method == null)
            {
                // named fallback: candidate startup-touched types
                foreach (var candidate in new[]
                {
                    // Object first: its .cctor is the earliest reliably
                    // fired entrypoint on the seat title (see Entrypoint).
                    "UnityEngine.Object", "UnityEngine.Debug", "UnityEngine.Time",
                    "UnityEngine.SystemInfo", "UnityEngine.Application",
                })
                {
                    var t = def.FindType(NamespaceOf(candidate), NameOf(candidate));
                    if (t == null) continue;
                    var m = FindMethod(def, t, ".cctor");
                    if (m != null)
                    {
                        type = t; method = m; usedType = candidate;
                        log.LogWarning("Entrypoint type " + _typeName +
                            " has no .cctor in " + targetFileName +
                            "; falling back to " + candidate + "..cctor (named deviation)");
                        break;
                    }
                }
            }
            if (type == null || method == null)
                throw new CecilException("no patchable entrypoint found in " + targetFileName);
            def.InjectCallAtBodyStart(method.Row, callToken);
            PreloaderTrace.Write("entrypoint call injected into " + targetFileName +
                " at " + usedType + "..cctor");
            log.LogMessage("Patching [" + Path.GetFileNameWithoutExtension(targetFileName) +
                "] with [Estate.Chainloader] via " + usedType + "..cctor");
        }

        private static MethodDefInfo FindMethod(AssemblyDefinition def, TypeDefInfo type, string name)
        {
            foreach (var m in def.GetMethods(type))
                if (m.Name == name) return m;
            return null;
        }

        private static string NamespaceOf(string full)
        {
            int i = full.LastIndexOf('.');
            return i < 0 ? "" : full.Substring(0, i);
        }

        private static string NameOf(string full)
        {
            int i = full.LastIndexOf('.');
            return i < 0 ? full : full.Substring(i + 1);
        }
    }

    /// Unbuffered preloader trace. The SPEC S7 logging hub buffers
    /// preloader events until the chainloader goes live, which leaves a
    /// blind spot: if the patched entrypoint never fires, a successful
    /// preloader is indistinguishable from a dead one. This trace is the
    /// preloader phase's own disk record, written directly.
    internal static class PreloaderTrace
    {
        public static void Write(string line)
        {
            try
            {
                string root = Paths.GameRootPath;
                if (string.IsNullOrEmpty(root)) return;
                File.AppendAllText(Path.Combine(root, "estate-preloader-trace.log"),
                    DateTime.Now.ToString("HH:mm:ss.fff") + " " + line + Environment.NewLine);
            }
            catch { }
        }
    }

    internal sealed class AssemblyPatcher
    {
        private readonly ManualLogSource _log;
        private readonly List<IPatcher> _patchers = new List<IPatcher>();

        public AssemblyPatcher(ManualLogSource log) { _log = log; }

        public void AddPatcher(IPatcher patcher) { _patchers.Add(patcher); }

        public void LoadPatcherPlugins(string patcherDir)
        {
            if (!Directory.Exists(patcherDir)) return;
            foreach (var file in Directory.GetFiles(patcherDir, "*.dll", SearchOption.AllDirectories))
            {
                Assembly asm;
                try { asm = Assembly.LoadFile(file); }
                catch (Exception ex)
                {
                    _log.LogWarning("Patcher assembly failed to load: " + file + ": " + ex.Message);
                    continue;
                }
                foreach (var type in asm.GetTypes())
                {
                    var rp = new ReflectionPatcher(type);
                    if (rp.IsPatcher)
                    {
                        _patchers.Add(rp);
                        _log.LogMessage("Loaded patcher " + type.FullName + " from " + Path.GetFileName(file));
                    }
                }
            }
        }

        public void PatchAndLoad(string managedDir)
        {
            foreach (var p in _patchers) p.Initialize();
            var targets = new HashSet<string>();
            foreach (var p in _patchers)
                foreach (var t in p.TargetDLLs) targets.Add(t);
            PreloaderTrace.Write("PatchAndLoad: " + _patchers.Count + " patcher(s), " +
                targets.Count + " target(s): " + string.Join(", ", new List<string>(targets).ToArray()));
            _log.LogMessage("Loaded " + _patchers.Count + " patcher(s); " + targets.Count + " target(s)");
            foreach (var target in targets)
            {
                string path = Path.Combine(managedDir, target);
                if (!File.Exists(path))
                {
                    _log.LogWarning("Patch target not found: " + path);
                    continue;
                }
                var def = AssemblyDefinition.ReadFile(path);
                bool any = false;
                foreach (var p in _patchers)
                {
                    bool wants = false;
                    foreach (var t in p.TargetDLLs) if (t == target) { wants = true; break; }
                    if (!wants) continue;
                    p.Apply(def, target);
                    any = true;
                }
                if (any)
                {
                    byte[] patched = def.Save();
                    var loaded = Assembly.Load(patched);
                    PreloaderTrace.Write("loaded patched assembly " + target + " (" +
                        patched.Length + " bytes) as " + loaded.FullName +
                        " from " + (loaded.Location ?? "(memory)"));
                    _log.LogMessage("Loaded patched assembly " + target + " (" + patched.Length + " bytes)");
                    // Disk write-back (design amendment, evidence-driven):
                    // SPEC S2 assumed Unity's loader adopts the preloaded
                    // image. On this seat title (Unity 2020.3.45 embedded
                    // Mono under Wine) it does not — gate runs 6/7/9/12
                    // loaded the patched image and the engine still ran
                    // its disk copy; run 13 proved the disk image is the
                    // one executed. So the patched bytes are also written
                    // back over the Managed file (the preloader runs at
                    // mono_jit_init, before the engine reads it), keeping
                    // a pristine backup under cache/originals. In an
                    // isolated seat copy this is safe and reversible.
                    try
                    {
                        string backupDir = Path.Combine(Paths.CachePath, "originals");
                        Directory.CreateDirectory(backupDir);
                        string backup = Path.Combine(backupDir, target);
                        if (!File.Exists(backup))
                            File.WriteAllBytes(backup, File.ReadAllBytes(path));
                        File.WriteAllBytes(path, patched);
                        PreloaderTrace.Write("wrote patched " + target +
                            " back to the Managed path (original backed up under cache/originals)");
                    }
                    catch (Exception ex)
                    {
                        PreloaderTrace.Write("write-back failed for " + target + ": " + ex.Message);
                        _log.LogWarning("Patched " + target + " could not be written back: " + ex.Message);
                    }
                }
            }
            foreach (var p in _patchers) p.Finish();
        }
    }
}
