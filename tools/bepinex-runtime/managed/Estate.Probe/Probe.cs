// Gate probe plugin: an estate-authored plugin that loads through the
// built runtime and produces named, observable effects:
//   1. log lines in the chainloader's LogOutput.log (via its Logger),
//   2. a behavioural change to live engine state (Time.timeScale),
//      read back and written to estate-probe-result.txt,
//   3. a per-plugin config file created through the S5 config engine,
//   4. a runtime-detour self-test against an estate-owned method.

using System;
using System.IO;
using System.Reflection;
using Estate.Configuration;
using Estate.Detours;
using Estate.Plugins;
using UnityEngine;

namespace Estate.Probe
{
    public static class ProbeTarget
    {
        [System.Runtime.CompilerServices.MethodImpl(
            System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        public static int Compute() { return 41; }

        [System.Runtime.CompilerServices.MethodImpl(
            System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        public static int ComputeDetoured() { return 42; }
    }

    [EstatePlugin("estate.probe", "Estate Probe", "1.0.0")]
    public sealed class ProbePlugin : BaseUnityPlugin
    {
        private ConfigEntry<string> _marker;

        private void Awake()
        {
            Logger.LogMessage("ESTATE_PROBE_AWAKE guid=" + Info.GUID + " version=" + Info.Version);

            string product = Application.productName;
            string unity = Application.unityVersion;
            float before = Time.timeScale;
            Time.timeScale = 0.25f;
            float after = Time.timeScale;

            _marker = Config.Bind("Probe", "Marker", "unset", "Probe marker value");
            _marker.Value = "estate-probe-was-here";
            Config.Save();

            string detourResult;
            try
            {
                var target = typeof(ProbeTarget).GetMethod("Compute");
                var repl = typeof(ProbeTarget).GetMethod("ComputeDetoured");
                int vBefore = (int)target.Invoke(null, null);
                int vDuring, vAfter;
                using (NativeDetour.Replace(target, repl))
                {
                    // Reflection invoke: the call cannot be inlined or
                    // bound around the patched entry point.
                    vDuring = (int)target.Invoke(null, null);
                }
                vAfter = (int)target.Invoke(null, null);
                detourResult = "before=" + vBefore + " during=" + vDuring + " after=" + vAfter +
                    ((vBefore == 41 && vDuring == 42 && vAfter == 41) ? " PASS" : " MISMATCH");
            }
            catch (Exception ex)
            {
                detourResult = "ERROR " + ex.GetType().Name + ": " + ex.Message;
            }
            Logger.LogMessage("ESTATE_PROBE_DETOUR " + detourResult);

            string resultPath = Path.Combine(Paths.EstateRoot, "estate-probe-result.txt");
            File.WriteAllText(resultPath,
                "estate-probe-result v1\n" +
                "product=" + product + "\n" +
                "unity=" + unity + "\n" +
                "timescale_before=" + before.ToString("R") + "\n" +
                "timescale_after=" + after.ToString("R") + "\n" +
                "detour=" + detourResult + "\n");
            Logger.LogMessage("ESTATE_PROBE_RESULT_WRITTEN " + resultPath);
        }
    }
}
