# bpfui

A terminal explorer for BPF programs, maps, links, BTF objects, and attachment contexts.

The project is structured as a reusable inventory crate plus a ratatui application on top of it. The current milestone focuses on navigating the same general object space as `bpftool`, with direct relationship traversal such as program -> maps and map -> owning programs.

## Workspace

- `bpfui-core`: documented domain model, snapshot API, and Linux collector
- `bpfui-tui`: ratatui/crossterm application shell and navigation state

All public Rust modules are built with `#![deny(missing_docs)]`.

The project is explicitly Linux-only for build, test, and runtime.

## Current behavior

The TUI currently supports:

- top-level collections for programs, maps, links, BTF, and attachments
- master-detail browsing with a related-objects pane
- drill-in navigation from the selected object into related objects
- inline filtering of the active collection
- periodic refresh of the snapshot
- session-level runtime stats sampling for programs
- BTF ownership labeling, summary details, a raw type viewer, and a C declaration viewer
- a raw/decoded map entry viewer for BTF-annotated maps

Map key/value browsing and stats are read-only. The current UI focuses on inventory, metadata, relationship traversal, and live runtime inspection.

## Controls

- `q`: quit
- `Tab`: cycle focus between collections, items, and related objects
- `Shift-Tab`: cycle focus backward
- `Enter`: open the focused selection
- `b`: navigate back to the previous entity
- `v`: open the selected map's entry viewer
- `d`: toggle the map entry viewer between raw bytes and decoded BTF output
- `t` / `D`: open the selected BTF object's type viewer
- `c`: open the selected BTF object's C declaration viewer
- `s`: toggle runtime stats sampling
- `/`: edit the active filter
- `Esc`: leave filter mode
- `j` / `Down`: move down
- `k` / `Up`: move up
- `r`: refresh immediately
- `?`: show the help overlay

## Map browsing

The map overlay now has two modes:

- raw view shows the original key/value bytes with numeric and ASCII hints
- decoded view uses map BTF key/value type IDs to turn entries into typed trees when the map has usable BTF metadata

Press `v` on a selected map to open the overlay, then press `d` to switch between modes.

The first decoded milestone supports:

- scalar integers, typedefs, enums, pointers, arrays, structs, and unions
- global-data sections such as `.rodata`, `.data`, and `.bss` with named variables
- per-CPU values grouped by CPU
- `lpm_trie` keys with the `prefixlen` header broken out explicitly
- friendly `program_id` / `map_id` display for `prog_array` and map-in-map values

If a map has no usable BTF metadata, the overlay stays in raw mode and shows a clear decoded-view status instead of failing.

For datasec-backed maps, decoded view now renders section-oriented output closer to `bpftool map dump`:

- section names such as `.rodata`
- ordered named variables decoded from BTF `VAR` records
- expanded arrays for config-style globals such as port lists or subnet fields

The list pane also summarizes datasec-backed entries using the section name plus the first few decoded variables so single-entry config maps are easier to recognize at a glance.

## Runtime stats

Runtime stats use the Linux `BPF_ENABLE_STATS` API and are off by default.

- press `s` to enable per-program runtime accounting for the current TUI session
- the first sample establishes a baseline; average runtime, events/sec, and CPU% appear after the next refresh
- press `s` again to disable stats and drop the kernel stats file descriptor

The detail pane for programs shows both the cumulative kernel counters and the derived per-interval metrics:

- average runtime per invocation
- events per second
- CPU usage as a percentage of one CPU
- cumulative run time, run count, and recursion misses

## BTF browsing

BTF objects are now labeled using a best-effort ownership model instead of only raw kernel names.

- kernel BTF stays labeled as `vmlinux`
- anonymous program-owned BTF objects are labeled from the owning program when possible
- anonymous map-owned BTF objects are labeled from the owning map when possible
- mixed or shared BTF objects fall back to object counts

The BTF detail pane shows:

- owner classification and synthetic owner label
- total parsed type count
- a kind breakdown for important BTF kinds
- short previews of named functions, structs/unions, variables, and datasecs

For deeper inspection, there are now two BTF overlays backed by the native parser instead of shelling out to `bpftool`:

- press `t` or `D` to open the raw type viewer with compact one-line summaries for each parsed BTF type
- press `c` to open the C declaration viewer, which walks the dependency closure of the most useful named root and renders typedefs, structs/unions, vars, datasecs, and synthesized function declarations

The C declaration viewer prefers named functions first, then datasecs, vars, structs/unions, and typedefs. This keeps `vmlinux` and other large BTF objects readable by choosing a focused declaration root instead of attempting to dump the entire graph at once.

## Linux collector

`bpfui-core` uses `libbpf-rs` 0.26 for Linux inventory collection. The collector currently builds a relationship-resolved snapshot from:

- `ProgInfoIter`
- `MapInfoIter`
- `LinkInfoIter`
- `BtfInfoIter`

Attachments are modeled as navigable abstractions inferred from link types so the UI can expose cgroup and network-oriented views without shelling out to `bpftool`.

## Development workflow

Build, test, and runtime validation should happen in the provided Linux container workflow.

Use the provided container-based commands:

```bash
make image
make shell
make test
make run
make fmt
make clippy
```

You can edit from macOS, but all meaningful `bpfui` commands should run through the Linux container. You can also open the repo in a devcontainer-compatible editor using `.devcontainer/devcontainer.json`.

## Local checks

The expected validation flow for changes is:

```bash
make fmt
make clippy
make test
```
