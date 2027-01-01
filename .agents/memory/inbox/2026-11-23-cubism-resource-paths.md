# Cubism recovery uses Unity Resources paths for shipped model sets

The Owner accepted a clean-room synthetic expression/pose fixture on
2026-11-23. Its round trip checks the rung's conversion of decoded Unity-side
fields. Unity exporter behavior and unsupported serialized encodings remain
unverified.

NTRaholic's ResourceManager distinguishes shipped model3 TextAssets and mocs
that share object names. The Spring_CG6 variants resolve to separate moc
objects through full resource keys and expected object classes. Preserve the
shipped JSON bytes and report source file plus path ID. Twenty recovered
moc objects contain nineteen unique payloads. All twelve model declines
had null serialized moc pointers, and the ten physics controllers outside
recovered hierarchies sit on ten of those declined model owners.

Hypnotic Eyes' Texture2D objects in Unity 2022.3.62f3 have a 15-word
settings tail. The pin is exact because that generator version was measured.
