# bpfui

`bpfui` is a terminal explorer for live BPF state on Linux. It gives you a navigable view of programs, maps, links, BTF objects, and inferred attachments so you can inspect relationships and metadata without juggling multiple `bpftool` commands.

![bpfui screenshot](https://raw.githubusercontent.com/chantra/bpfui/main/bpfui/assets/readme-screenshot.png)

## What You Can Inspect

- Programs, maps, links, BTF objects, and attachment-oriented views from one UI
- Relationship drill-ins such as program -> maps, map -> programs, and link -> attachment
- Program runtime counters and derived metrics when runtime stats are enabled
- Read-only map entry browsing, including decoded output for BTF-annotated maps
- BTF summaries, raw type listings, and generated C-style declarations

The UI is focused on discovery and inspection. It does not try to mutate kernel state or replace low-level administration tools.

## How To Use It

Install from crates.io:

```bash
cargo install bpfui
sudo bpfui
```

You can also start in a specific collection or pre-seed a filter:

```bash
sudo bpfui --initial-view maps --filter xdp
```

Useful controls:

- `Tab` / `Shift-Tab`: move focus between collections, items, and related objects
- `Enter`: open the focused selection or drill into related objects
- `b`: go back to the previous entity
- `/`: filter the active collection
- `v`: open the map entry viewer
- `d`: toggle raw vs decoded map entry output
- `t` or `D`: open the BTF type viewer
- `c`: open the BTF C declaration viewer
- `s`: toggle runtime stats sampling
- `r`: refresh immediately
- `?`: show the help overlay
- `q`: quit

## Linux Notes

`bpfui` is Linux-only. The binary depends on the kernel BPF interfaces exposed through `libbpf-rs`, so meaningful runtime use should happen on a Linux host or inside the project's Linux devcontainer workflow.
