# fathom MPAB rung: test protected-bundle claims against the bytes, not the metadata

origin_lane: qompassai/fathom
content_label: sfw

Lessons from the MPAB1/MPSC1 reader rung (2026-11-17,
`inspect_protected_bundle`, docs/mpab-format.md). Filed here because
bloch returned `repo_not_found: fathom` for memory_propose.

1. A "protected" wrapper can be half-real. MPSC1 is a 14-byte LE header
   (magic, version u8, header_len u32, tag_len u32) plus a 64-byte opaque
   tag over a PLAINTEXT UnityFS bundle. Probe for the UnityFS signature at
   header_len before assuming encryption.
2. UnityFS 16-byte header alignment is relative to the bundle start, not
   the wrapper file — embedded bundles need rebased offsets
   (`unity::unityfs_directory` takes a bundle-relative read closure).
3. Key-free mode indicators: body length mod 16 across many files (all 0
   ⇒ padded block cipher), repeated aligned 16-byte blocks (0 vs hundreds
   in plaintext from the same producer ⇒ not ECB), byte-histogram
   entropy/chi-square. None derives a key; they bound the hypothesis space.
4. Shipped crypto-metadata JSON can be a decoy. Test each claim: stream
   mode vs padded lengths, per-chunk tag period vs file sizes, KDF cost vs
   load-time feasibility, presence of any key material. A KDF with salt
   and iterations but no password is not a recoverable scheme.
5. Sidecars are hostile: typed fields only; never echo free text or
   key-shaped values; whitelist identifier characters before echoing.
6. theodolite planted-error control: after a filesystem restore (cp), the
   rust-analyzer push (flycheck) channel kept the planted diagnostic while
   pull cleared at once; session_restart gave the authoritative 0.
