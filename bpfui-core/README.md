# bpfui-core

`bpfui-core` is the typed snapshot and decoding layer behind [`bpfui`](https://crates.io/crates/bpfui). It exposes the data model, snapshot loading, relationship resolution, BTF helpers, map-entry readers, and runtime-stats helpers that the terminal UI builds on top of.

This crate exists first to support `bpfui`. It can be useful when you want the same typed inventory and decoding primitives in your own code, but it is not intended to be a general-purpose BPF framework or a stable abstraction over every kernel feature.

## What It Offers

- `Snapshot::load()` for collecting a relationship-resolved view of discovered BPF objects
- Stable IDs and typed models for programs, maps, links, BTF objects, and inferred attachments
- Deterministic top-level collections and related-entity traversal
- Native BTF parsing, summaries, and C-style declaration rendering
- Read-only map entry loading plus BTF-aware decoded map entry trees
- Program runtime-stat snapshots and derived metrics helpers

## Example

```rust
use bpfui_core::{Collection, Snapshot};

fn main() -> bpfui_core::Result<()> {
    let snapshot = Snapshot::load()?;

    for program in snapshot.programs() {
        println!("program #{}: {}", program.id.0, program.name);
    }

    let map_count = snapshot.collection(Collection::Maps).len();
    println!("maps discovered: {map_count}");

    Ok(())
}
```

## Linux Notes

`bpfui-core` is Linux-only. Snapshot collection and runtime inspection use `libbpf-rs` and kernel BPF APIs, so unsupported platforms fail at compile time instead of exposing partial behavior.
