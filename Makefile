.PHONY: vet lint build test proto-lint proto-breaking proto-gen tla check

TLA_DIR := specs/tla
TLA_SPEC := $(TLA_DIR)/FactoryControlPlane.tla

vet:
	go vet ./...

lint:
	golangci-lint run

build:
	go build ./...

test:
	go test -race -v ./...

proto-lint:
	buf lint

proto-breaking:
	buf breaking --against '.git#branch=origin/main'

proto-gen:
	buf generate

tla:
	@tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	for cfg in \
		$(TLA_DIR)/FactoryControlPlane_retry.cfg \
		$(TLA_DIR)/FactoryControlPlane_multi_safety.cfg \
		$(TLA_DIR)/FactoryControlPlane_train_liveness.cfg; do \
		echo "=== TLC: $$cfg ==="; \
		tlc -workers auto -metadir "$$tmpdir" -config "$$cfg" $(TLA_SPEC); \
	done

check: vet lint build test proto-lint tla
