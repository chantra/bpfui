# bpfui

A terminal explorer for BPF programs, maps, links, BTF objects, and attachment contexts.

## Workspace

- `bpfui-core`: snapshot-oriented inventory and relationship resolution
- `bpfui-tui`: ratatui-based terminal UI

## Development

The real libbpf-backed collector is Linux-only. On macOS, the workspace still builds, but runtime collection returns an explicit unsupported-platform error.

Use the provided container workflow for build, test, and run:

```bash
make shell
make test
make run
```

Or open the repo in a devcontainer-compatible editor.

## Current scope

- Browse programs, maps, links, BTF, and attachment-oriented views
- Navigate from a program to associated maps, links, and attachments
- Inspect map metadata and reverse relationships

Map key/value browsing is intentionally deferred.
