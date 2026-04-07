# bpfui

A terminal explorer for BPF programs, maps, links, BTF objects, and attachment contexts.

The project is structured as a reusable inventory crate plus a ratatui application on top of it. The current milestone focuses on navigating the same general object space as `bpftool`, with direct relationship traversal such as program -> maps and map -> owning programs.

## Workspace

- `bpfui-core`: documented domain model, snapshot API, and Linux collector
- `bpfui-tui`: ratatui/crossterm application shell and navigation state

All public Rust modules are built with `#![deny(missing_docs)]`.

## Current behavior

The TUI currently supports:

- top-level collections for programs, maps, links, BTF, and attachments
- master-detail browsing with a related-objects pane
- drill-in navigation from the selected object into related objects
- inline filtering of the active collection
- periodic refresh of the snapshot

Map key/value browsing is intentionally deferred. The current UI focuses on inventory, metadata, and relationship traversal.

## Controls

- `q`: quit
- `Tab`: cycle focus between collections, items, and related objects
- `Enter`: open the focused selection
- `b`: navigate back to the previous entity
- `/`: edit the active filter
- `Esc`: leave filter mode
- `j` / `Down`: move down
- `k` / `Up`: move up
- `r`: refresh immediately

## Linux collector

`bpfui-core` uses `libbpf-rs` 0.26 for Linux inventory collection. The collector currently builds a relationship-resolved snapshot from:

- `ProgInfoIter`
- `MapInfoIter`
- `LinkInfoIter`
- `BtfInfoIter`

Attachments are modeled as navigable abstractions inferred from link types so the UI can expose cgroup and network-oriented views without shelling out to `bpftool`.

## macOS development workflow

The real collector is Linux-only. On macOS:

- the workspace builds and tests
- the TUI starts, but snapshot loading reports an unsupported-platform status
- Linux build and runtime validation should happen in the provided container workflow

Use the provided container-based commands:

```bash
make image
make shell
make test
make run
make fmt
```

You can also open the repo in a devcontainer-compatible editor using `.devcontainer/devcontainer.json`.

## Local checks

The expected validation flow for changes is:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

On macOS, Linux-targeted `libbpf-sys` compilation still requires a Linux build environment or cross C toolchain, so final collector validation should be done inside the container.
