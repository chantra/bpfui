# TODO

## Workspace And Tooling

- [x] Create a Cargo workspace with `bpfui-core` and `bpfui-tui`
- [x] Add Linux container and devcontainer workflow for macOS development
- [x] Add a `Makefile` for common containerized commands

## Core Domain Model

- [x] Add documented entity types for programs, maps, links, BTF, and attachments
- [x] Add a snapshot API with relationship queries
- [x] Add tests for relationship resolution and empty-state handling

## Linux Collector

- [x] Add Linux-only libbpf-rs inventory collection
- [x] Add unsupported-platform behavior for non-Linux builds
- [x] Add tests for collector error handling

## TUI

- [x] Add a documented ratatui application shell
- [x] Add collection browsing and detail rendering
- [x] Add drill-in navigation for related objects
- [x] Add filter/search and refresh controls
- [x] Add UI state tests

## Documentation

- [x] Expand `README.md` with usage and architecture notes

## Map Content And Pin Paths

- [x] Add a core read-only map entry loading API
- [x] Add a TUI map entry viewer
- [x] Add best-effort pin path discovery for pinned BPF objects
- [x] Surface pin paths in the TUI when available

## Program Stats

- [x] Make the workspace explicitly Linux-only
- [x] Add cumulative runtime fields to the program model
- [x] Add pure runtime stats derivation helpers
- [x] Add a Linux runtime stats guard around `BPF_ENABLE_STATS`
- [x] Add a TUI runtime stats toggle and program metrics view
- [x] Document Linux-only stats workflow and controls

## BTF Browsing

- [x] Add richer BTF ownership labels and detail metadata
- [ ] Add a native raw-BTF parser and summary model
- [ ] Surface parsed BTF summaries in the detail pane
- [ ] Add a read-only BTF type dump overlay
- [ ] Document BTF browsing controls and behavior
