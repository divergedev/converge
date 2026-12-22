.PHONY: vet lint build test proto-lint proto-breaking proto-gen tla check app-gen app-typecheck app-test app-test-properties app-build-web app-build-ios app-build-android app-embed-web app-web-e2e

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
	@set -eu; \
	tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	for cfg in \
		$(TLA_DIR)/FactoryControlPlane_retry.cfg \
		$(TLA_DIR)/FactoryControlPlane_pause_steer.cfg \
		$(TLA_DIR)/FactoryControlPlane_multi_safety.cfg \
		$(TLA_DIR)/FactoryControlPlane_train_liveness.cfg \
		$(TLA_DIR)/FactoryControlPlane_external_adopt.cfg; do \
		echo "=== TLC: $$cfg ==="; \
		tlc -workers auto -metadir "$$tmpdir" -config "$$cfg" $(TLA_SPEC); \
	done; \
	echo "=== TLC: $(TLA_DIR)/MissionGovernance.cfg ==="; \
	tlc -workers auto -metadir "$$tmpdir" -config $(TLA_DIR)/MissionGovernance.cfg $(TLA_DIR)/MissionGovernance.tla; \
	echo "=== TLC: $(TLA_DIR)/FactoryControlPlaneArchive.cfg ==="; \
	tlc -workers auto -metadir "$$tmpdir" -config $(TLA_DIR)/FactoryControlPlaneArchive.cfg $(TLA_DIR)/FactoryControlPlaneArchive.tla; \
	echo "=== TLC: $(TLA_DIR)/DiagnosticEnclave.cfg ==="; \
	tlc -workers auto -metadir "$$tmpdir" -config $(TLA_DIR)/DiagnosticEnclave.cfg $(TLA_DIR)/DiagnosticEnclave.tla; \
	echo "=== TLC: $(TLA_DIR)/DiagnosticEnclave_dev.cfg ==="; \
	tlc -workers auto -metadir "$$tmpdir" -config $(TLA_DIR)/DiagnosticEnclave_dev.cfg $(TLA_DIR)/DiagnosticEnclave.tla

check: vet lint build test proto-lint tla

app-gen:
	buf generate --template buf.gen.app.yaml

app-typecheck:
	npm --prefix app run typecheck

app-test:
	npm --prefix app test

app-test-properties:
	npm --prefix app run test:properties

app-build-web:
	npm --prefix app run build:web

app-build-ios:
	npm --prefix app run build:ios

app-build-android:
	npm --prefix app run build:android

app-embed-web:
	npm --prefix app run build:web
	rm -rf pkg/api/ui/dist
	cp -R app/dist-web pkg/api/ui/dist

app-web-e2e:
	node app/scripts/verify-web-e2e.mjs pkg/api/ui/dist chromium
	node app/scripts/verify-web-e2e.mjs pkg/api/ui/dist webkit
