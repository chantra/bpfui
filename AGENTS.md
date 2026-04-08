# AGENTS.md

This file describes repository-specific best practices for coding agents working in `bpfui`.

## Repository purpose

`bpfui` is a Rust workspace for exploring BPF objects in a terminal UI.

- `bpfui-core`: domain model, snapshot API, and Linux-specific inventory collection via `libbpf-rs`
- `bpfui-tui`: ratatui/crossterm application layer

The codebase is intentionally split so that low-level BPF collection logic stays isolated from UI state and rendering.

## Platform expectations

The real BPF collector is Linux-only.

- macOS is supported for editing, basic workspace checks, and non-Linux code paths
- final collector validation must happen in a Linux container or other Linux environment
- do not try to make `libbpf-rs` runtime collection work natively on macOS

When adding Linux-only functionality, keep unsupported-platform behavior explicit and testable.

## Build, format, lint, and test

Run these Rust quality gates from the devcontainer environment before considering a change complete:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### Running commands in the devcontainer

Use the repository's devcontainer workflow whenever you run `cargo` commands for validation or Linux-specific checks.

- If you are already attached to the devcontainer, run commands directly from `/workspace`.
- If you are on the host, use the container helpers in `Makefile` to enter or run commands in the Linux environment.
- The container environment is defined by `Dockerfile.dev` and `docker-compose.yml`, and mounts the repository at `/workspace`.

Common entry points:

```bash
make shell
make test
make run
make fmt
make clippy
```

Guidance:

- use `make shell` for an interactive devcontainer shell, then run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, or `cargo test --workspace` manually from `/workspace`
- use `make test` for a quick containerized `cargo test`
- use `make fmt` only for formatting; it runs `cargo fmt --all` and is not a replacement for the `--check` quality gate
- use `make clippy` for a quick containerized `cargo clippy --workspace --all-targets -- -D warnings`
- use `make run` for Linux runtime validation of the TUI and BPF collector paths

Useful repository commands:

```bash
make image
make shell
make test
make run
make fmt
make clippy
```

Recommended workflow:

- run `cargo fmt`, `cargo clippy`, and `cargo test` inside the devcontainer for normal Rust validation
- use the container workflow for Linux-specific validation and runtime checks
- if a change touches `bpfui-core/src/linux.rs` or other Linux-only collector paths, validate in the container before declaring the work done

## Commit discipline

Create small, self-contained commits.

Each commit should:

- do one logical thing
- leave the workspace in a passing state for `fmt`, `clippy`, and tests
- avoid mixing refactors, behavior changes, and docs unless they are inseparable
- include any required tests in the same commit as the behavior they verify

Prefer a sequence like:

1. scaffold or introduce a type/interface
2. add implementation
3. add UI integration
4. update docs

Do not accumulate a large unreviewable patch when the work can be split into smaller, valid steps.

## Commit message format

Write commit messages in a consistent reviewable format.

A good commit message should contain:

- a single-line subject following Conventional Commits
- a `Summary:` section
- a `Test Plan:` section

Expected structure:

```text
feat: add map relationship drill-in

Summary:
- explain why this change is needed
- explain the main implementation approach
- explain the user-visible or architectural outcome

Test Plan:
- cargo fmt --all -- --check
- cargo clippy --workspace --all-targets -- -D warnings
- cargo test --workspace
```

Commit subject guidance:

- use Conventional Commits style such as `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, or `chore:`
- keep the subject to one line
- describe the actual change, not the ticket process

`Summary:` guidance:

- explain why the change exists
- explain what changed
- explain how it was implemented when that context helps a reviewer

`Test Plan:` guidance:

- list the commands or validation steps actually performed
- when reporting `cargo` validation, note that it was run in the devcontainer environment
- if no tests were run, say so explicitly
- if Linux-specific validation is still pending, call that out directly

## TODO tracking

Maintain `TODO.md` as implementation work evolves.

- add items before or while introducing new work categories
- check items off in the same change that completes them
- keep categories meaningful and high signal
- do not leave stale completed or obsolete items behind

If a feature spans multiple commits, update `TODO.md` incrementally rather than only at the end.

## Documentation expectations

Public Rust code should remain documented.

- preserve `#![deny(missing_docs)]`
- document public structs, enums, functions, and important behavior boundaries
- prefer concise, practical docs over boilerplate comments
- document Linux-only behavior and unsupported-platform behavior clearly

If you add a new public module or significant user-facing workflow, update `README.md` when appropriate.

## Code design principles

Write code so it is easy to test without a live BPF environment.

Prefer:

- pure functions for mapping, formatting, normalization, and relationship resolution
- small state machines for UI behavior
- explicit data models instead of passing low-level library handles through the app
- narrow interfaces between collection, domain logic, and rendering

Avoid:

- baking kernel or terminal I/O directly into business logic
- coupling ratatui rendering code to collector internals
- long functions that do data loading, transformation, and presentation all at once

## Testability guidelines

Structure new code to make unit tests straightforward.

Preferred techniques:

- dependency injection for time, refresh, or external loading behavior when logic depends on it
- traits or thin adapter interfaces when external dependencies need to be substituted in tests
- pure constructors or `from_parts`-style builders for domain snapshots and derived state
- deterministic ordering for lists and relationships so tests do not rely on unstable iteration

Testing guidance:

- add unit tests for new domain transformations and navigation logic
- add UI state tests for selection, focus, filtering, and backstack behavior
- keep Linux-specific collector parsing small enough that non-Linux tests can still cover helper logic
- when platform-specific behavior cannot be fully exercised locally, test the pure helper logic directly and note the Linux validation requirement

## Preferred implementation style

When adding features:

- extend `bpfui-core` first if the feature changes the domain model or inventory graph
- keep `bpfui-tui` dependent on stable typed snapshots and IDs, not raw `libbpf-rs` objects
- model relationships explicitly so navigation stays simple in the UI
- preserve deterministic ordering of collections and entities for both UX and tests

When changing UI behavior:

- keep state transitions in application state code, not inline in the event loop
- keep rendering code mostly presentational
- test navigation behavior without requiring terminal integration

## Agent checklist

Before finishing work, verify:

- the change is split into small logical commits when appropriate
- `TODO.md` reflects the current implementation state
- `cargo fmt --all -- --check` passes in the devcontainer environment
- `cargo clippy --workspace --all-targets -- -D warnings` passes in the devcontainer environment
- `cargo test --workspace` passes in the devcontainer environment
- Linux-specific changes are validated in the container workflow, or the limitation is explicitly called out
