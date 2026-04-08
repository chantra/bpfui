IMAGE ?= bpfui-dev
CARGO_HOME ?= /cargo
CARGO_REGISTRY_VOLUME ?= bpfui-cargo-registry
CARGO_GIT_VOLUME ?= bpfui-cargo-git
DOCKER_RUN_COMMON = docker run --rm \
	-v $(PWD):/workspace \
	-v $(CARGO_REGISTRY_VOLUME):$(CARGO_HOME)/registry \
	-v $(CARGO_GIT_VOLUME):$(CARGO_HOME)/git \
	-e CARGO_HOME=$(CARGO_HOME) \
	-w /workspace

.PHONY: image shell test run fmt clippy

image:
	docker build -f Dockerfile.dev -t $(IMAGE) .

shell: image
	$(DOCKER_RUN_COMMON) -it \
		--cap-add SYS_ADMIN \
		--cap-add BPF \
		--cap-add PERFMON \
		$(IMAGE) bash

test: image
	$(DOCKER_RUN_COMMON) \
		$(IMAGE) cargo test

run: image
	$(DOCKER_RUN_COMMON) -it \
		--pid host \
		--network host \
		--cap-add SYS_ADMIN \
		--cap-add BPF \
		--cap-add PERFMON \
		$(IMAGE) cargo run -p bpfui-tui -- --refresh-secs 5

fmt: image
	$(DOCKER_RUN_COMMON) \
		$(IMAGE) cargo fmt --all

clippy: image
	$(DOCKER_RUN_COMMON) \
		$(IMAGE) cargo clippy --workspace --all-targets -- -D warnings
