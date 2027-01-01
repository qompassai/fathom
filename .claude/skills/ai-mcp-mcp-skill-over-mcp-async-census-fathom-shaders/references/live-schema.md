# Live schema notes — shader tools (fathom main da84dcf)

Re-derive against the live server before relying on any field;
`session_info` + tools/list govern.

- `census_unity_shaders` — Observe, provider `unity`.
  Args: `target` (string, required). Output: `{target, files:
  [{file, unity_version, object_count, shader_count, shaders:
  [record]}], failed_sources, totals: {shaders, properties,
  program_formats}}`. Shader record: `{path_id, payload_bytes,
  sha256, program_format, program_markers: {dxbc_magics,
  spirv_magics, fourcc_counts, validated_containers},
  bound_materials, outer_name?, parsed_form}`.
- `extract_unity_shaders` — Observe, provider `unity`,
  task-capable. Args: `target`, `output_dir` (both required).
  Output: `{target, output_dir, entries, notes, written_bytes}`;
  entry kinds carry `payload_file` / `document_file` /
  `carved_containers` / `record` / `status`.
- `resolve_unity_shaders` — Observe, provider `unity`. Args:
  `target` (required), `output_dir` (optional), `decompile`
  (boolean, default true). Output envelope carries `coverage`
  (per-shader resolution + program census) and `findings`.
- `disassemble_shader_bytecode` — Observe, provider `unity`,
  task-capable. Args: `target` (file or directory). Output:
  `{target, files_examined, analysed, refused, results:
  [{file, status, document | reason}]}`. DXBC document:
  `{format: "dxbc", total_bytes, sha256, chunks: [{fourcc,
  offset, bytes, rdef? | signatures? | program?}],
  input_signature?, output_signature?, program?}`. SPIR-V
  document: `{format: "spirv", version, generator, id_bound,
  total_bytes, sha256, instructions_walked, entry_points,
  names, opcode_histogram}`.
