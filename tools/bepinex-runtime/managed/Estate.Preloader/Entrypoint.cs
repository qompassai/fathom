// Preloader — SPEC S1/S2. Doorstop invokes Doorstop.Entrypoint.Start()
// in this assembly, inside the game's Mono runtime, before game
// assemblies load. Start() installs a temporary resolver, runs
// PreloaderPreMain (paths, force-load of the Cecil + Core assemblies,
// permanent LocalResolve), and Preloader.Run() then drives the
// AssemblyPatcher: patcher plugins plus the built-in entrypoint patch
// that rewrites the entrypoint type's static constructor to begin with
// Chainloader.Initialize + Chainloader.Start (via the estate Bootstrap).

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using Estate.Logging;

namespace Doorstop
{
    public static class Entrypoint
    {
        private static string _preloaderDir;

        public static void Start()
        {
            _preloaderDir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            AppDomain.CurrentDomain.AssemblyResolve += TempResolve;
            try
            {
                Estate.Preloader.PreloaderRunner.PreloaderPreMain(_preloaderDir);
            }
            catch (Exception ex)
            {
                // The preloader must never take the game down with it.
                try
                {
                    string root = Path.GetDirectoryName(Path.GetDirectoryName(_preloaderDir));
                    File.AppendAllText(Path.Combine(root, "LogOutput.log"),
                        "[Fatal: Preloader] Estate preloader failed: " + ex + Environment.NewLine);
                }
                catch { }
            }
            finally
            {
                AppDomain.CurrentDomain.AssemblyResolve -= TempResolve;
            }
        }

        private static Assembly TempResolve(object sender, ResolveEventArgs args)
        {
            string name = new AssemblyName(args.Name).Name + ".dll";
            string candidate = Path.Combine(_preloaderDir, name);
            if (File.Exists(candidate)) return Assembly.LoadFile(candidate);
            return null;
        }
    }
}

namespace Estate.Preloader
{
    using Estate.Plugins;

    public static class PreloaderRunner
    {
        private static ManualLogSource _log;
        private static string _coreDir, _patcherDir, _pluginDir;

        public static void PreloaderPreMain(string preloaderDir)
        {
            string estateRoot = Path.GetDirectoryName(preloaderDir);       // <Game>/Estate
            string gameRoot = Path.GetDirectoryName(estateRoot);           // <Game>
            string invokeDll = Environment.GetEnvironmentVariable("DOORSTOP_INVOKE_DLL_PATH");
            string managed = Environment.GetEnvironmentVariable("DOORSTOP_MANAGED_FOLDER_DIR");
            if (string.IsNullOrEmpty(managed))
            {
                string exe = Environment.GetEnvironmentVariable("DOORSTOP_PROCESS_PATH");
                string exeName = Path.GetFileNameWithoutExtension(exe ?? "");
                managed = Path.Combine(gameRoot, exeName + "_Data", "Managed");
            }
            Paths.SetFromPreloader(estateRoot, gameRoot, managed);
            _coreDir = Paths.CorePath;
            _patcherDir = Paths.PatcherPath;
            _pluginDir = Paths.PluginPath;
            _log = Logger.CreateLogSource("Preloader");
            _log.LogInfo("Estate preloader started");
            _log.LogInfo("Estate root: " + estateRoot);
            _log.LogInfo("Target assembly: " + (invokeDll ?? "(unknown)"));

            // Force-load the critical assemblies (SPEC S1: the preloader
            // force-loads its Cecil + runtime set before Run()).
            foreach (var name in new[] { "Estate.Cecil.dll", "Estate.Core.dll" })
            {
                string p = Path.Combine(_coreDir, name);
                if (File.Exists(p)) Assembly.LoadFile(p);
                else _log.LogWarning("critical assembly missing: " + p);
            }

            AppDomain.CurrentDomain.AssemblyResolve += LocalResolve;
            PreloaderTrace.Write("PreloaderPreMain: paths set, core assemblies force-loaded; running patchers");
            Preloader.Run(_log);
            PreloaderTrace.Write("Preloader.Run returned");
        }

        /// Permanent resolver (SPEC S1 LocalResolve): already-loaded
        /// assemblies win, then core/, patchers/, plugins/.
        private static Assembly LocalResolve(object sender, ResolveEventArgs args)
        {
            string simple = new AssemblyName(args.Name).Name;
            foreach (var loaded in AppDomain.CurrentDomain.GetAssemblies())
                if (loaded.GetName().Name == simple) return loaded;
            foreach (var dir in new[] { _coreDir, _patcherDir, _pluginDir })
            {
                if (dir == null) continue;
                string candidate = Path.Combine(dir, simple + ".dll");
                if (File.Exists(candidate)) return Assembly.LoadFile(candidate);
            }
            return null;
        }
    }

    public static class Preloader
    {
        public static void Run(ManualLogSource log)
        {
            var config = new Estate.Configuration.ConfigFile(
                Path.Combine(Paths.ConfigPath, "Estate.cfg"));
            string entryAssembly = config.Bind("Preloader.Entrypoint", "Assembly",
                "UnityEngine.CoreModule.dll").Value;
            // Default entrypoint type: UnityEngine.Object. Evidence
            // (seat gate 2026-12-20): on the seat title, Object's .cctor
            // fires during engine init (run 13), while Debug's was never
            // observed to fire across four full runs; Application has
            // no .cctor at all in this title's CoreModule.
            string entryType = config.Bind("Preloader.Entrypoint", "Type",
                "UnityEngine.Object").Value;
            string entryMethod = config.Bind("Preloader.Entrypoint", "Method", ".cctor").Value;
            PreloaderTrace.Write("entrypoint config: assembly=" + entryAssembly +
                " type=" + entryType + " method=" + entryMethod +
                " (cfg " + config.ConfigFilePath + ")");

            var patcher = new AssemblyPatcher(log);
            patcher.AddPatcher(new EntrypointPatcher(entryAssembly, entryType, entryMethod));
            patcher.LoadPatcherPlugins(Paths.PatcherPath);
            patcher.PatchAndLoad(Paths.ManagedPath);
            log.LogInfo("Preloader finished");
        }
    }
}
