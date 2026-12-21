// Opcode probe in raw IL: one method per candidate opcode, so the
// estate decoder's "unsupported opcode 0xXX at offset N" names the byte
// for the mnemonic at that exact position.
.assembly extern mscorlib {}
.assembly Probe {}
.module Probe.dll

.class public abstract sealed OpcodeProbe
{
  .method public static int32 ConvU1(float32 f) cil managed
  {
    ldarg.0
    conv.u1
    ret
  }
  .method public static int32 ConvU2(float32 f) cil managed
  {
    ldarg.0
    conv.u2
    ret
  }
  .method public static native int ConvOvfI(int64 l) cil managed
  {
    ldarg.0
    conv.ovf.i
    ret
  }
  .method public static native uint ConvOvfU(int64 l) cil managed
  {
    ldarg.0
    conv.ovf.u
    ret
  }
  .method public static native int ConvOvfIUn(uint64 l) cil managed
  {
    ldarg.0
    conv.ovf.i.un
    ret
  }
  .method public static native uint ConvOvfUUn(uint64 l) cil managed
  {
    ldarg.0
    conv.ovf.u.un
    ret
  }
  .method public static int32 Ldlen(int32[] a) cil managed
  {
    ldarg.0
    ldlen
    ret
  }
}
