// Conversion-opcode probe: each method forces one of the native-int
// conversion opcodes so the estate table can be pinned against the
// compiler's own emission (ikdasm mnemonic at the offset where the
// estate decoder reports the raw byte).
using System;

public static unsafe class ConvProbe
{
    public static int M1(byte* p, int i) { return (int)(p + i); }              // conv.i (0xD3, proven)
    public static uint M2(int i) { return (uint)(IntPtr)i; }                   // conv.u (0xE0, proven)
    public static IntPtr M3(long l) { return checked((IntPtr)l); }             // conv.ovf.i
    public static UIntPtr M4(long l) { return checked((UIntPtr)l); }          // conv.ovf.u
    public static IntPtr M5(ulong l) { return checked((IntPtr)l); }            // conv.ovf.i.un
    public static UIntPtr M6(ulong l) { return checked((UIntPtr)l); }          // conv.ovf.u.un
    public static byte M7(float f) { return (byte)f; }                          // conv.u1
    public static sbyte M8(float f) { return (sbyte)f; }                       // conv.i1
    public static IntPtr M9(uint u) { return (IntPtr)u; }                      // conv.i8/conv.i path
    public static long M10(UIntPtr p) { return (long)p; }                      // conv.i8/conv.u8 path
}
