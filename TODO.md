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

- [ ] Add Linux-only libbpf-rs inventory collection
- [ ] Add unsupported-platform behavior for non-Linux builds
- [ ] Add tests for collector error handling

## TUI

- [ ] Add a documented ratatui application shell
- [ ] Add collection browsing and detail rendering
- [ ] Add drill-in navigation for related objects
- [ ] Add filter/search and refresh controls
- [ ] Add UI state tests

## Documentation

- [ ] Expand `README.md` with usage and architecture notes
