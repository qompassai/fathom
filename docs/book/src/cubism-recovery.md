# Recover Cubism models

Use `recover_cubism_models` to extract model sets from a Unity player data
directory, a loose Cubism model directory, or a ZIP archive. Set `target` to
an allowed input path and `output_dir` to an empty, permitted directory.
The tool must be enabled by the server's profile and tool allowlist.

```sh
fathom --config fathom.toml --profile full tool recover_cubism_models \
  '{"target":"/library/title/Title_Data","output_dir":"/state/cubism-output"}'
```

Loose and ZIP recovery follows each model3 document's relative references
and copies the referenced bytes. Unity recovery follows serialized object
references and reads Managed DLL layout metadata. It copies the moc3 bytes
as an opaque payload and reconstructs PNG textures and companion JSON from
fields that are available. A Unity Resources index can identify and resolve
shipped model3 TextAssets using their full resource paths. These sets keep
the shipped JSON bytes and have their own manifest entries.

Read `manifest.json` for output SHA-256 values, reference closure, companion
schema results, the title-level census and reasons for review or decline.
A null serialized moc reference cannot establish a model's runtime moc.
Recovered motions preserve supported curves with conversion losses recorded
in the evidence. Expression and pose round trips use a synthetic fixture.
Their coverage is limited to the supported decoded fields. Original
expression names and pose fade-in can be unavailable.

Inputs are read statically. The tool does not start Unity, run game code,
or load the Cubism runtime.
