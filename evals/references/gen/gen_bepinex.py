#!/usr/bin/env python3
"""Deterministic fixtures for the fathom-evals bepinex tranche.

Usage: gen_bepinex.py <files-root> — writes every fixture under
<files-root>/<fixture-id>/, mirroring the layout the runner's
fixtures-verify mode regenerates into a temp root.

The package fixtures are synthetic instances of the BepInEx 6
IL2CPP package shape, built to the hash-verified be.733 census
of record (programme record: hatch
~/workspace/third-party-tool-cleanroom-20261219/bepinex/):
Doorstop 4.3.0 dialect, CoreCLR 6.0.7, the 14 required
bridging assemblies + dobby backend, interop absent (the
shipped state). Assembly payloads are empty files — the
census under grade checks presence and config, never
assembly bytes. All contents are fixed literals; no
timestamps, no randomness.
"""

import os
import sys

CORE_ASSEMBLIES = [
    "BepInEx.Core.dll",
    "BepInEx.Preloader.Core.dll",
    "BepInEx.Unity.Common.dll",
    "BepInEx.Unity.IL2CPP.dll",
    "Il2CppInterop.Common.dll",
    "Il2CppInterop.Generator.dll",
    "Il2CppInterop.HarmonySupport.dll",
    "Il2CppInterop.Runtime.dll",
    "Cpp2IL.Core.dll",
    "LibCpp2IL.dll",
    "AsmResolver.DotNet.dll",
    "Mono.Cecil.dll",
    "MonoMod.RuntimeDetour.dll",
    "0Harmony.dll",
]

IL2CPP_INI = """\
[General]
enabled = true
target_assembly = BepInEx\\core\\BepInEx.Unity.IL2CPP.dll
redirect_output_log = false
boot_config_override =
ignore_disable_switch = false
[UnityMono]
dll_search_path_override =
debug_enabled = false
debug_start_server = true
debug_address = 127.0.0.1:10000
debug_suspend = false
[Il2Cpp]
coreclr_path = dotnet\\coreclr.dll
corlib_dir = dotnet
"""

MONO_INI = """\
[General]
enabled = true
target_assembly = BepInEx\\core\\BepInEx.Preloader.dll
redirect_output_log = false
boot_config_override =
ignore_disable_switch = false
[UnityMono]
dll_search_path_override =
debug_enabled = false
debug_address = 127.0.0.1:10000
debug_suspend = false
"""

DOTNET_VERSION = "0ec02c8c96e2eda06dc5b5edfdbdba0f36415082\n6.0.7\n"


def write(root, rel, text):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def il2cpp_package(root, missing=()):
    write(root, "winhttp.dll", "")
    write(root, ".doorstop_version", "4.3.0")
    write(root, "doorstop_config.ini", IL2CPP_INI)
    write(root, "dotnet/coreclr.dll", "")
    write(root, "dotnet/.version", DOTNET_VERSION)
    for name in CORE_ASSEMBLIES:
        if name not in missing:
            write(root, "BepInEx/core/" + name, "")
    write(root, "BepInEx/core/dobby.dll", "")


def manifest(guid, name, version, extra=""):
    return "[plugin]\nguid = %s\nname = %s\nversion = %s\n%s" % (
        guid,
        name,
        version,
        extra,
    )


def main():
    files_root = sys.argv[1]

    il2cpp_package(os.path.join(files_root, "bepinex-il2cpp-package"))
    il2cpp_package(
        os.path.join(files_root, "bepinex-il2cpp-missing"),
        missing=("Il2CppInterop.Generator.dll", "Mono.Cecil.dll"),
    )

    mono = os.path.join(files_root, "bepinex-mono-package")
    write(mono, "winhttp.dll", "")
    write(mono, ".doorstop_version", "3.0.0")
    write(mono, "doorstop_config.ini", MONO_INI)
    write(mono, "BepInEx/core/BepInEx.Preloader.dll", "")
    write(mono, "BepInEx/core/BepInEx.Core.dll", "")

    basic = os.path.join(files_root, "bepinex-plugins-basic")
    write(
        basic,
        "bar/plugin.manifest",
        manifest("com.example.bar", "Bar", "1.0.0"),
    )
    write(
        basic,
        "foo/plugin.manifest",
        manifest(
            "com.example.foo",
            "Foo",
            "2.0.0",
            "[dependencies]\ncom.example.bar = 1.0.0\n",
        ),
    )
    write(
        basic,
        "qux/plugin.manifest",
        manifest(
            "com.example.qux",
            "Qux",
            "0.3.1",
            "[soft-dependencies]\ncom.example.absent =\n",
        ),
    )

    cycle = os.path.join(files_root, "bepinex-plugins-cycle")
    write(
        cycle,
        "a/plugin.manifest",
        manifest(
            "com.example.a",
            "A",
            "1.0.0",
            "[dependencies]\ncom.example.b =\n",
        ),
    )
    write(
        cycle,
        "b/plugin.manifest",
        manifest(
            "com.example.b",
            "B",
            "1.0.0",
            "[dependencies]\ncom.example.a =\n",
        ),
    )

    missing_dep = os.path.join(files_root, "bepinex-plugins-missing-dep")
    write(
        missing_dep,
        "foo/plugin.manifest",
        manifest(
            "com.example.foo",
            "Foo",
            "1.0.0",
            "[dependencies]\ncom.example.absent = 1.0.0\n",
        ),
    )


if __name__ == "__main__":
    main()
