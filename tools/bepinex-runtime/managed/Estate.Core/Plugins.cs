// Plugin contract + chainloader — SPEC S4, in estate form. The identity
// attributes mirror the decompiled attribute surface (GUID/name/version,
// dependencies, incompatibilities, process filters) under estate names;
// discovery reads metadata with Estate.Cecil and never loads candidate
// assemblies; selection and ordering follow S4 exactly (highest version
// wins per GUID, present incompatibility refuses, DFS topological order
// with dependencies first, a cycle aborts startup with a named error).

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;
using Estate.Cecil;
using Estate.Configuration;
using Estate.Logging;
using UnityEngine;

namespace Estate.Plugins
{
    public static class Paths
    {
        public static string EstateRoot { get; internal set; }
        public static string CorePath { get; internal set; }
        public static string PluginPath { get; internal set; }
        public static string PatcherPath { get; internal set; }
        public static string ConfigPath { get; internal set; }
        public static string CachePath { get; internal set; }
        public static string GameRootPath { get; internal set; }
        public static string ManagedPath { get; internal set; }

        // Called by Estate.Preloader (a separate assembly) once it has
        // resolved the DOORSTOP_* environment contract.
        public static void SetFromPreloader(string estateRoot, string gameRoot, string managed)
        {
            EstateRoot = estateRoot;
            GameRootPath = gameRoot;
            ManagedPath = managed;
            CorePath = Path.Combine(estateRoot, "core");
            PluginPath = Path.Combine(estateRoot, "plugins");
            PatcherPath = Path.Combine(estateRoot, "patchers");
            ConfigPath = Path.Combine(estateRoot, "config");
            CachePath = Path.Combine(estateRoot, "cache");
        }
    }

    [AttributeUsage(AttributeTargets.Class, AllowMultiple = false)]
    public sealed class EstatePluginAttribute : Attribute
    {
        public string GUID { get; private set; }
        public string Name { get; private set; }
        public string Version { get; private set; }
        public EstatePluginAttribute(string guid, string name, string version)
        {
            GUID = guid; Name = name; Version = version;
        }
    }

    public enum DependencyFlags { HardDependency = 0, SoftDependency = 1 }

    [AttributeUsage(AttributeTargets.Class, AllowMultiple = true)]
    public sealed class EstateDependencyAttribute : Attribute
    {
        public string GUID { get; private set; }
        public DependencyFlags Flags { get; private set; }
        public string MinVersion { get; private set; }
        public EstateDependencyAttribute(string guid, DependencyFlags flags)
        {
            GUID = guid; Flags = flags;
        }
        public EstateDependencyAttribute(string guid, string minVersion)
        {
            GUID = guid; Flags = DependencyFlags.HardDependency; MinVersion = minVersion;
        }
    }

    [AttributeUsage(AttributeTargets.Class, AllowMultiple = true)]
    public sealed class EstateIncompatibilityAttribute : Attribute
    {
        public string GUID { get; private set; }
        public EstateIncompatibilityAttribute(string guid) { GUID = guid; }
    }

    [AttributeUsage(AttributeTargets.Class, AllowMultiple = true)]
    public sealed class EstateProcessAttribute : Attribute
    {
        public string ProcessName { get; private set; }
        public EstateProcessAttribute(string processName) { ProcessName = processName; }
    }

    public sealed class PluginDependency
    {
        public string GUID;
        public DependencyFlags Flags;
        public string MinVersion;
    }

    public sealed class PluginInfo
    {
        public string GUID, Name, Version, TypeName, AssemblyPath;
        public List<PluginDependency> Dependencies = new List<PluginDependency>();
        public List<string> Incompatibilities = new List<string>();
        public List<string> Processes = new List<string>();
        public object Instance;
        internal Type LoadedType;
        public override string ToString() { return Name + " " + Version + " (" + GUID + ")"; }
    }

    public abstract class BaseUnityPlugin : MonoBehaviour
    {
        public PluginInfo Info { get; private set; }
        public ManualLogSource Logger { get; private set; }
        public ConfigFile Config { get; private set; }

        protected BaseUnityPlugin()
        {
            var attr = (EstatePluginAttribute)Attribute.GetCustomAttribute(GetType(), typeof(EstatePluginAttribute));
            if (attr == null)
                throw new InvalidOperationException(GetType().FullName +
                    " is missing the EstatePlugin attribute; the chainloader cannot identify it");
            PluginInfo info;
            if (!Chainloader.PluginInfos.TryGetValue(attr.GUID, out info))
            {
                info = new PluginInfo
                {
                    GUID = attr.GUID,
                    Name = attr.Name,
                    Version = attr.Version,
                    TypeName = GetType().FullName,
                    AssemblyPath = GetType().Assembly.Location,
                };
            }
            Info = info;
            Logger = Logging.Logger.CreateLogSource(attr.Name);
            Config = new ConfigFile(Path.Combine(Paths.ConfigPath, attr.GUID + ".cfg"));
        }
    }

    public static class Chainloader
    {
        public static Dictionary<string, PluginInfo> PluginInfos = new Dictionary<string, PluginInfo>();
        public static List<string> DependencyErrors = new List<string>();
        private static bool _initialized;
        private static bool _started;
        internal static GameObject ManagerObject;
        private static ManualLogSource _log;

        public static void Initialize(string exePath, bool startConsole, object preloaderLogEvents)
        {
            if (_initialized) return;
            _initialized = true;
            _log = Estate.Logging.Logger.CreateLogSource("Chainloader");
            // Disk listener per core config; console listener omitted in
            // the estate build (Unity log listener covers the surface).
            var diskEnabled = CoreConfig.Bind("Logging.Disk", "Enabled", true).Value;
            if (diskEnabled)
            {
                var levels = CoreConfig.Bind("Logging.Disk", "LogLevels", LogLevel.All).Value;
                Estate.Logging.Logger.AddListener(new DiskLogListener(
                    Path.Combine(Paths.EstateRoot, "LogOutput.log"), levels,
                    CoreConfig.Bind("Logging.Disk", "AppendLog", false).Value));
            }
            if (CoreConfig.Bind("Logging", "UnityLogListening", true).Value)
                Estate.Logging.Logger.AddListener(new UnityLogListener(LogLevel.All));
            Estate.Logging.Logger.GoLiveAndReplay();
            _log.LogMessage("Chainloader initialized");
        }

        public static ConfigFile CoreConfigFile;
        internal static class CoreConfig
        {
            public static ConfigEntry<T> Bind<T>(string section, string key, T defaultValue)
            {
                if (CoreConfigFile == null)
                    CoreConfigFile = new ConfigFile(Path.Combine(Paths.ConfigPath, "Estate.cfg"));
                return CoreConfigFile.Bind(section, key, defaultValue);
            }
        }

        public static void Start()
        {
            if (_started) return;
            _started = true;
            if (!_initialized) Initialize(null, false, null);

            ManagerObject = new GameObject("Estate_Manager");
            UnityEngine.Object.DontDestroyOnLoad(ManagerObject);
            if (CoreConfig.Bind("Chainloader", "HideManagerGameObject", false).Value)
                ManagerObject.hideFlags = HideFlags.HideAndDontSave;

            var discovered = Discover();
            var ordered = OrderPlugins(discovered);
            int loaded = 0;
            foreach (var info in ordered)
            {
                string refusal = null;
                foreach (var dep in info.Dependencies)
                {
                    if (dep.Flags != DependencyFlags.HardDependency) continue;
                    PluginInfo depInfo;
                    if (!PluginInfos.TryGetValue(dep.GUID, out depInfo))
                        refusal = "hard dependency " + dep.GUID + " is absent";
                    else if (depInfo.Instance == null && !ordered.Contains(depInfo))
                        refusal = "hard dependency " + dep.GUID + " failed to load";
                    else if (dep.MinVersion != null && CompareVersions(depInfo.Version, dep.MinVersion) < 0)
                        refusal = "hard dependency " + dep.GUID + " is " + depInfo.Version +
                                  ", below required " + dep.MinVersion;
                    if (refusal != null) break;
                }
                if (refusal != null)
                {
                    DependencyErrors.Add(info.GUID + ": " + refusal);
                    _log.LogError("Skipping " + info + ": " + refusal);
                    continue;
                }
                try
                {
                    var asm = Assembly.LoadFile(info.AssemblyPath);
                    var type = asm.GetType(info.TypeName);
                    if (type == null) throw new TypeLoadException("type " + info.TypeName + " not found");
                    info.LoadedType = type;
                    var component = ManagerObject.AddComponent(type);
                    info.Instance = component;
                    loaded++;
                    _log.LogMessage("Loaded plugin " + info);
                }
                catch (Exception ex)
                {
                    DependencyErrors.Add(info.GUID + ": " + ex.Message);
                    _log.LogError("Failed to load " + info + ": " + ex);
                }
            }
            _log.LogMessage("Chainloader startup complete (" + loaded + " plugins loaded)");
        }

        // ------------------------------------------------------ discovery

        private static readonly Regex GuidRule = new Regex(@"^[a-zA-Z0-9\._\-]+$");

        internal static List<PluginInfo> Discover()
        {
            var result = new Dictionary<string, PluginInfo>();
            string processName = ProcessName();
            var files = new List<string>();
            if (Directory.Exists(Paths.PluginPath))
                files.AddRange(Directory.GetFiles(Paths.PluginPath, "*.dll", SearchOption.AllDirectories));
            files.Sort();
            _log.LogInfo("Discovering plugins in " + Paths.PluginPath + " (" + files.Count + " assemblies)");
            foreach (var file in files)
            {
                AssemblyDefinition def;
                try { def = AssemblyDefinition.ReadFile(file); }
                catch (Exception ex)
                {
                    _log.LogWarning("Skipping unreadable assembly " + file + ": " + ex.Message);
                    continue;
                }
                var attrs = def.GetAttributes();
                foreach (var type in def.GetTypes())
                {
                    string baseName = def.BaseTypeFullName(type);
                    if (baseName != "Estate.Plugins.BaseUnityPlugin") continue;
                    var info = new PluginInfo
                    {
                        TypeName = string.IsNullOrEmpty(type.Namespace) ? type.Name : type.Namespace + "." + type.Name,
                        AssemblyPath = file,
                    };
                    foreach (var attr in attrs)
                    {
                        if (attr.ParentTable != 2 || attr.ParentRow != type.Row) continue;
                        string full = (attr.CtorParentNamespace ?? "") + "." + (attr.CtorParentTypeName ?? "");
                        try
                        {
                            var args = attr.DecodeAttributeArgs();
                            if (full == "Estate.Plugins.EstatePluginAttribute" && args.Count >= 3)
                            {
                                info.GUID = (string)args[0];
                                info.Name = (string)args[1];
                                info.Version = (string)args[2];
                            }
                            else if (full == "Estate.Plugins.EstateDependencyAttribute" && args.Count >= 1)
                            {
                                var dep = new PluginDependency { GUID = (string)args[0] };
                                if (args.Count >= 2 && args[1] is int) dep.Flags = (DependencyFlags)(int)args[1];
                                else if (args.Count >= 2 && args[1] is string) { dep.MinVersion = (string)args[1]; dep.Flags = DependencyFlags.HardDependency; }
                                info.Dependencies.Add(dep);
                            }
                            else if (full == "Estate.Plugins.EstateIncompatibilityAttribute" && args.Count >= 1)
                                info.Incompatibilities.Add((string)args[0]);
                            else if (full == "Estate.Plugins.EstateProcessAttribute" && args.Count >= 1)
                                info.Processes.Add((string)args[0]);
                        }
                        catch (Exception ex)
                        {
                            _log.LogWarning("Undecodable attribute on " + info.TypeName + ": " + ex.Message);
                        }
                    }
                    if (info.GUID == null) continue; // not identifiable; S4: identity comes from the attribute
                    if (!GuidRule.IsMatch(info.GUID))
                    {
                        _log.LogWarning("Skipping plugin with illegal GUID: " + info.GUID);
                        continue;
                    }
                    Version parsed;
                    if (!Version.TryParse(info.Version, out parsed))
                    {
                        _log.LogWarning("Skipping plugin with unparsable version: " + info);
                        continue;
                    }
                    if (info.Processes.Count > 0 && !info.Processes.Contains(processName))
                    {
                        _log.LogInfo("Skipping " + info.GUID + ": process filter excludes " + processName);
                        continue;
                    }
                    PluginInfo existing;
                    if (result.TryGetValue(info.GUID, out existing))
                    {
                        if (CompareVersions(info.Version, existing.Version) > 0)
                        {
                            _log.LogWarning("Duplicate GUID " + info.GUID + ": keeping " + info.Version +
                                ", skipping " + existing.Version);
                            result[info.GUID] = info;
                        }
                        else
                            _log.LogWarning("Duplicate GUID " + info.GUID + ": keeping " + existing.Version +
                                ", skipping " + info.Version);
                        continue;
                    }
                    result[info.GUID] = info;
                }
            }
            // incompatibilities: a plugin naming a present incompatibility is removed
            var guids = new List<string>(result.Keys);
            foreach (var guid in guids)
            {
                foreach (var bad in result[guid].Incompatibilities)
                {
                    if (result.ContainsKey(bad))
                    {
                        DependencyErrors.Add(guid + ": incompatible with present plugin " + bad);
                        _log.LogError("Removing " + guid + ": incompatible with present plugin " + bad);
                        result.Remove(guid);
                        break;
                    }
                }
            }
            PluginInfos = result;
            _log.LogInfo(result.Count + " plugins to load");
            return new List<PluginInfo>(result.Values);
        }

        internal static List<PluginInfo> OrderPlugins(List<PluginInfo> plugins)
        {
            var byGuid = new Dictionary<string, PluginInfo>();
            foreach (var p in plugins) byGuid[p.GUID] = p;
            var ordered = new List<PluginInfo>();
            var state = new Dictionary<string, int>(); // 0=unvisited 1=in stack 2=done
            var stack = new List<string>();
            foreach (var p in plugins)
                Visit(p.GUID, byGuid, state, stack, ordered);
            return ordered;
        }

        private static void Visit(string guid, Dictionary<string, PluginInfo> byGuid,
            Dictionary<string, int> state, List<string> stack, List<PluginInfo> ordered)
        {
            int s;
            if (state.TryGetValue(guid, out s))
            {
                if (s == 2) return;
                if (s == 1)
                {
                    var cycle = stack.Skip(stack.IndexOf(guid)).Concat(new[] { guid });
                    throw new Exception("Cyclic Dependency:\n - " + string.Join("\n - ", cycle.ToArray()));
                }
            }
            state[guid] = 1;
            stack.Add(guid);
            PluginInfo info;
            if (byGuid.TryGetValue(guid, out info))
            {
                foreach (var dep in info.Dependencies)
                    if (byGuid.ContainsKey(dep.GUID))
                        Visit(dep.GUID, byGuid, state, stack, ordered);
                ordered.Add(info);
            }
            stack.RemoveAt(stack.Count - 1);
            state[guid] = 2;
        }

        internal static int CompareVersions(string a, string b)
        {
            Version va, vb;
            if (!Version.TryParse(a ?? "0", out va)) va = new Version(0, 0);
            if (!Version.TryParse(b ?? "0", out vb)) vb = new Version(0, 0);
            return va.CompareTo(vb);
        }

        private static string ProcessName()
        {
            try
            {
                var p = System.Diagnostics.Process.GetCurrentProcess();
                return p.ProcessName;
            }
            catch { return ""; }
        }
    }

    /// The parameterless bootstrap the preloader's entrypoint patch calls
    /// (SPEC S2: the patched static constructor begins with
    /// Initialize + Start).
    public static class Bootstrap
    {
        private static bool _ran;
        public static void Run()
        {
            if (_ran) return;
            _ran = true;
            Trace("Bootstrap.Run entered (patched entrypoint fired)");
            try
            {
                Chainloader.Initialize(null, false, null);
                Chainloader.Start();
                Trace("Bootstrap.Run completed");
            }
            catch (Exception ex)
            {
                // Bootstrap runs inside a game type's static constructor;
                // an escape would surface as a TypeInitializationException
                // and poison the game type. Record and contain instead.
                Trace("Bootstrap.Run failed: " + ex);
                try
                {
                    Estate.Logging.Logger.Log(Estate.Logging.LogLevel.Fatal,
                        "Chainloader", "Bootstrap failed: " + ex.Message);
                }
                catch { }
            }
        }

        private static void Trace(string line)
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
}
