# SLREC2 conformance vectors

The vectors of `../slrec-v2.md` Section 16: `slrec2-vectors.json` (the manifest)
and `objects/<name>.slrec` (objects over 64 KiB, referenced by `object_file`).

They are **generated, never hand-edited**. The Gateway's writer produces every
object that has `inputs`, with `G` injected, and the generator applies the
mutations and key-holder re-encryptions of Section 16.5 afterwards. All keys and
randomness come from fixed seeds, so a rerun reproduces the files byte for byte:

```
cargo run -p gateway-core --example slrec2_vectors -- <out-dir>
```

(in `SessionLayer/Gateway`; the generator runs the Gateway reader over every vector
and fails on any outcome that differs from `expected`).

Every vector was also read by an independent reader before it was committed, and
every vector with `inputs` was reproduced byte for byte by an independent writer
(Section 16.3).

Published vectors are never edited. A corrected or additional case gets a new name.

Consumers vendor this directory pinned to a bundle tag, like the protos, and run
it in their own CI: the Gateway (writer and reader), the Dashboard player and the
export decryptor.
