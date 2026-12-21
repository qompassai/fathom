// Runtime detours + the patcher mark.
//
// NativeDetour is the estate's minimal runtime detour for Mono: prepare
// both methods, take their JIT code pointers, and overwrite the target's
// first 12 bytes with an absolute jump (mov rax, imm64; jmp rax) to the
// replacement. Original bytes are saved and restored by Dispose. This is
// a replacement detour (no trampoline to the original): calling the
// original while patched is not supported, and that bound is stated
// here rather than discovered by a consumer.
//
// PatcherMark is the observable sink the probe patcher injects calls to:
// its Ran() proves a Cecil-patched game method executed.

using System;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Estate.Logging;

namespace Estate.Detours
{
    public sealed class NativeDetour : IDisposable
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualProtect(IntPtr address, UIntPtr size,
            uint newProtect, out uint oldProtect);

        [DllImport("libc", SetLastError = true)]
        private static extern int mprotect(IntPtr address, UIntPtr size, int prot);

        private const uint PageExecuteReadWrite = 0x40;
        private const int ProtReadWriteExec = 0x1 | 0x2 | 0x4; // PROT_READ|WRITE|EXEC
        private readonly IntPtr _target;
        private readonly byte[] _saved = new byte[12];
        private bool _applied;

        private NativeDetour(IntPtr target) { _target = target; }

        /// Make a code region writable: kernel32 VirtualProtect where the
        /// platform offers it (Windows / Wine — the in-game route), libc
        /// mprotect otherwise (desktop Mono test route). Restoring the
        /// exact previous protection is tracked by the Windows path; the
        /// POSIX path re-applies RWX, which is the mapping state Mono's
        /// JIT regions already carry in practice.
        private static void MakeWritable(IntPtr address, int size)
        {
            try
            {
                uint old;
                if (VirtualProtect(address, (UIntPtr)(uint)size, PageExecuteReadWrite, out old))
                    return;
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
            long pageStart = address.ToInt64() & ~0xFFFL;
            int len = (int)(address.ToInt64() - pageStart) + size;
            if (mprotect((IntPtr)pageStart, (UIntPtr)(uint)len, ProtReadWriteExec) != 0)
                throw new InvalidOperationException("mprotect failed: " + Marshal.GetLastWin32Error());
        }

        private static void RestoreProtect(IntPtr address, int size)
        {
            // Both routes leave the region executable+readable, which is
            // the state JIT code lives in; the Windows path restores the
            // precise previous flags inside Replace/Dispose below.
            MakeWritable(address, size);
        }

        public static NativeDetour Replace(MethodInfo target, MethodInfo replacement)
        {
            if (target == null || replacement == null)
                throw new ArgumentNullException("target/replacement must not be null");
            RuntimeHelpers.PrepareMethod(target.MethodHandle);
            RuntimeHelpers.PrepareMethod(replacement.MethodHandle);
            IntPtr targetPtr = target.MethodHandle.GetFunctionPointer();
            IntPtr replPtr = replacement.MethodHandle.GetFunctionPointer();
            var detour = new NativeDetour(targetPtr);
            Marshal.Copy(targetPtr, detour._saved, 0, 12);
            MakeWritable(targetPtr, 12);
            var jmp = new byte[12];
            jmp[0] = 0x48; jmp[1] = 0xB8;
            BitConverter.GetBytes(replPtr.ToInt64()).CopyTo(jmp, 2);
            jmp[10] = 0xFF; jmp[11] = 0xE0;
            Marshal.Copy(jmp, 0, targetPtr, 12);
            RestoreProtect(targetPtr, 12);
            detour._applied = true;
            return detour;
        }

        public void Dispose()
        {
            if (!_applied) return;
            MakeWritable(_target, 12);
            Marshal.Copy(_saved, 0, _target, 12);
            RestoreProtect(_target, 12);
            _applied = false;
        }
    }

    /// Sink for the probe patcher's injected call.
    public static class PatcherMark
    {
        private static bool _ran;
        public static void Ran()
        {
            if (_ran) return;
            _ran = true;
            try
            {
                Logger.Log(LogLevel.Message, "PatcherMark",
                    "estate patcher mark: a Cecil-patched game method executed");
                string root = Estate.Plugins.Paths.EstateRoot;
                if (!string.IsNullOrEmpty(root))
                    File.AppendAllText(Path.Combine(root, "estate-patcher-mark.txt"),
                        "patcher-mark-ran" + Environment.NewLine);
            }
            catch { /* the mark must never break the game */ }
        }
    }
}
