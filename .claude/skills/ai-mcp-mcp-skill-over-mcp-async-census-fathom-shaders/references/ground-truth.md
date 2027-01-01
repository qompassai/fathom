# Ground truth — fathom shader rungs (measured 2026-12-20)

All figures from live runs of the worktree build at fathom main
`da84dcf` against primo `/mnt/bulk2/originals/Maji_Iki/data-0551`
(Unity 6000.2.8f1), seat primo
`~/.local/share/pax/shader-capability-20261220/proof/`.

## census_unity_shaders over Maji_Iki 0.551 *_Data

- Totals: 66 shaders, 391 properties, 0 unresolved walks.
- program_formats: 66 × `unity_wrapped`.
- Per file: `Resources/unity default resources` 6 shaders (file
  version 6000.2.0b3), `Resources/unity_builtin_extra` 42,
  `globalgamemanagers.assets` 8, `resources.assets` 3,
  `sharedassets0.assets` 7; `globalgamemanagers` and `level0`
  carry 0.
- Reference shader — sharedassets0.assets path_id 475
  (`UI/Unlit/DetailAdd`): 22 properties; markers DXBC ×1, SHDR ×1,
  ISGN ×1, OSGN ×1; defaults include _StencilComp 8,
  _StencilWriteMask 255, _ColorMask 15, _SectorClip w=360,
  _Strength Range (0.2, 0, 1); 14 bound Materials (BackgroundSet,
  EroSurv, EroSurv2, EroSurv19, EroSurv20, …).
- resources.assets path_id 879: 36 properties, RDEF fourcc ×24.

## extract_unity_shaders over the same target

- 66/66 entries `extracted`; 132 files (66 `.bin` + 66 `.json`);
  1,028,984 bytes written; 0 notes. No `.dxbc` carved — correct:
  no payload region validates as a standalone container.

## resolve_unity_shaders (decompile: false) over the same target

- 66 shaders resolved; 459 D3D11 programs carved. (The sibling
  lane's decompile sweep over the same build wrote carved
  `.bin` + `.spv` pairs per program to its seat,
  primo `~/.local/share/pax/shader-resolve-20261220/out-0551`,
  1,588 files.)

## disassemble_shader_bytecode

- Carved program `Custom_OverlapControl__pid7__p0s0.bin` (784 B):
  chunks ISGN/OSGN/SHDR; vertex, model 4.0, 21 tokens walked to
  chunk end; input signature POSITION(r0, mask 15),
  TEXCOORD(r1, mask 3), COLOR(r2, mask 15); output signature
  TEXCOORD(r0, mask 3), SV_POSITION(r1, mask 15, system value 1),
  COLOR(r2, mask 15).
- Its `.spv` conversion: SPIR-V 1.0, 168 instructions, entry
  point `main` (vertex), debug names incl. `cb0_0`, `cb3_struct`.
- Raw payload `sharedassets0.assets__shader_475.bin`: refused by
  name — DXBC magic at offset 6231 inside a wrapper.

## Unit gates at landing

- fathom-native 1,419 passed / 0 failed (incl. 3 census tests, 3
  bytecode tests, the resolve rung's tests); fathom-cli 150
  (composition pin 328); fathom-mcp-server 30 (task-capable pin
  40); fathom-core 40. Clippy clean in the three shader modules.
