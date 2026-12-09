SHELL=/bin/bash
.DEFAULT_GOAL=_default

LAKE ?= lake
CARGO ?= cargo
PYTHON ?= python3
PREFIX ?= $(HOME)/.local
LIBDIR ?= $(PREFIX)/lib
DYLIB_EXT ?= $(if $(filter Darwin,$(shell uname -s)),dylib,so)
INCLUDEDIR ?= $(PREFIX)/include
TEST_FEATURES ?= logging
CARGO_FEATURE_ARGS ?= $(if $(TEST_FEATURES),--features $(TEST_FEATURES),)

LINT_LOCS_PY = $$(git ls-files '*.py')
LINT_LOCS_SH = $$(git ls-files '*.sh')

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Formatting & linting (shared)
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.PHONY: _default
_default: format lint ##H Default: format + lint (bare `make`)

.PHONY: format
format: ##H Format codebase (Rust + Lean + scripts)
	-prettier --prose-wrap always --print-width 80 --write $$(git ls-files '*.md' '*.y*ml' '*.json' .prettierrc)
	-markdownlint $$(git ls-files '*.md' -- ':!docs/chats/')
	-pre-commit run --all-files
	$(CARGO) sort --workspace --grouped
	-black $(LINT_LOCS_PY)
	-isort $(LINT_LOCS_PY)
	-shfmt -w $(LINT_LOCS_SH)
	-clang-format -i $$(git ls-files '*.h')
	-gofmt -w $$(git ls-files '*.go')

.PHONY: check
check:	##H Cargo check and code dupe
	$(CARGO) check --all-targets --all-features --workspace
	cd benches/ && direnv exec . sh -c '$$CARGO check --all-targets --all-features'
	-jscpd $$(git ls-files '*.rs')
	# $(CARGO) fix --all-targets --allow-dirty

.PHONY: macro
macro: ##H See macro expansion costs
	set -o pipefail; \
	$(CARGO) +nightly rustc -- -Zmacro-stats 2>&1 | awk -f scripts/macro_totals.awk


.PHONY: lint
lint: ##H Run all linters
	sh scripts/check-unstable-boundary.sh
	-shellcheck $(LINT_LOCS_SH)
	$(CARGO) clippy --all-targets --all-features --workspace $(filter --locked,$(CARGO_FEATURE_ARGS))
	-cppcheck $$(git ls-files '*.h')

.PHONY: fix
fix:	##H Clippy auto-fix (per-package; workspace-wide --fix silently drops fixes)
	@for pkg in $$($(CARGO) metadata --no-deps --format-version 1 | $(PYTHON) -c 'import json,sys; print(" ".join(p["name"] for p in json.load(sys.stdin)["packages"]))'); do \
		echo "fix: $$pkg"; \
		$(CARGO) clippy --allow-dirty --allow-staged --fix --lib --bins --tests -p $$pkg; \
	done


.PHONY: doc
doc: ##H Build docs
	$(CARGO) doc --no-deps
	echo '<meta http-equiv="refresh" content="0;url=rezzy/index.html">' > target/doc/index.html

.PHONY: all
all: format lint check doc test
	@echo "all: done"

# `all` sequences format before the rest; lint/check/doc/install must not
# mutate source files as a side effect of running.

# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Lean targets
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

#.PHONY: lean/build
#	$(LAKE) build
#	@printf "\n$${STYLE_GREEN}--- Verification Complete ---$${STYLE_RESET}\n"
#	@printf "$${STYLE_CYAN}Mapped Theorems & Definitions:$${STYLE_RESET}\n"
#	@grep -E '^(theorem|def|class|instance|structure) ' RumaLean/*.lean RumaLean.lean || true
#	@printf "$${STYLE_GREEN}--------------------------------$${STYLE_RESET}\n"
#
#.PHONY: lean/clean
#lean/clean: ##H Remove Lean build artifacts (preserves packages)
#	rm -rf .lake/build/
#
#.PHONY: lean/cache
#lean/cache: ##H Fetch Lean/Mathlib oleans from cache
#	$(LAKE) exe cache get
#
#.PHONY: lean/docs
#lean/docs: ##H Generate Lean docs
#	DOCGEN_SKIP_LEAN=1 DOCGEN_SKIP_STD=1 DOCGEN_SKIP_LAKE=1 DOCGEN_SKIP_DEPS=1 $(LAKE) build RumaLean:docs
#
#.PHONY: lean/nuke
#lean/nuke: ##H Full Lean reset (removes packages too — will re-clone)
#	rm -rf .lake/
#
## Convenience alias
#.PHONY: lean
#lean: lean/build ##H Alias for lean/build


# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Rust targets
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.PHONY: rust/build
rust/build: ##H Compile Rust binary and the C ABI library (release)
	$(CARGO) build --locked --release --timings -p rezzy-cli -p rezzy-ffi
	@echo "Built: target/release/librezzy.$(DYLIB_EXT) and target/release/librezzy.a (header: rezzy-ffi/include/rezzy.h)"

.PHONY: rust/so
rust/so: ##H Compile the C ABI shared library (librezzy.so)
	$(CARGO) build --locked --release -p rezzy-ffi
	@echo "Built: target/release/librezzy.$(DYLIB_EXT)"

.PHONY: rust/test
rust/test: ##H Run Rust tests (set "p" for a specific integration-test target, and "a" for test binary args)
ifdef p
	$(CARGO) test --timings --workspace --test $(p) $(CARGO_FEATURE_ARGS) $(if $(a),-- $(a))
else
	$(CARGO) test --timings --workspace --lib --tests $(CARGO_FEATURE_ARGS) $(if $(a),-- $(a))
endif

.PHONY: rust/bench
rust/bench: ##H Run benchmarks
	@set -o pipefail; \
	output=$$(mktemp); \
	trap 'rm -f "$$output"' EXIT; \
	(cd benches/ && direnv exec . sh -c '$$CARGO bench --profile release --benches') 2>&1 | tee "$$output"; \
	status=$$?; \
	if [ "$$status" -ne 0 ]; then exit "$$status"; fi; \
	python3 scripts/record_bench.py --current "$$output" --out benches/bench-results.csv


export LLVM_COV_FLAGS = -show-region-summary=false -show-branch-summary=false

.PHONY: rust/coverage
rust/coverage: ##H Run code coverage and print per-file summary
	# TODO: include `src/bin/` in coverage
	$(CARGO) llvm-cov --workspace --lib --tests \
		--text --output-dir .coverage \
		--ignore-filename-regex 'src/bin/.*|scripts/.*|build\.rs$$'
	@cat .coverage/text/index.txt
	@echo

.PHONY: rust/coverage-html
rust/coverage-html: ##H Run code coverage and generate HTML report
	$(CARGO) llvm-cov --workspace --lib --tests \
		--html --output-dir .coverage \
		--ignore-filename-regex 'src/bin/.*|scripts/.*|build\.rs$$'
	@echo 'firefox .coverage/html/index.html'

.PHONY: rust/clean
rust/clean: ##H Remove Rust build artifacts
	-$(CARGO) clean
	-cd benches/ && $(CARGO) clean
	rm -rf .coverage/

.PHONY: rust/install
rust/install: ##H Install rezzy binary to cargo bin, and the C ABI lib + header + rezzy-ffi.pc under PREFIX
	$(CARGO) install --timings --locked --path rezzy-cli --bin rezzy --features tls,logging
	$(CARGO) build --locked --release -p rezzy-ffi
	install -d $(DESTDIR)$(LIBDIR)/pkgconfig $(DESTDIR)$(INCLUDEDIR)
	install -m755 target/release/librezzy.$(DYLIB_EXT) $(DESTDIR)$(LIBDIR)/librezzy.$(DYLIB_EXT)
	install -m644 target/release/librezzy.a $(DESTDIR)$(LIBDIR)/librezzy.a
	install -m644 rezzy-ffi/include/rezzy.h $(DESTDIR)$(INCLUDEDIR)/
	# One module, named rezzy-ffi, describing the static archive that cgo links.
	# The version comes from the crate so it cannot drift from the release.
	printf 'prefix=$(PREFIX)\nlibdir=$(LIBDIR)\nincludedir=$(INCLUDEDIR)\n\nName: rezzy-ffi\nDescription: Rezzy static C ABI for cgo\nVersion: %s\nLibs: $${libdir}/librezzy.a -lpthread -ldl -lm\nCflags: -I$${includedir}\n' \
		"$$($(CARGO) metadata --no-deps --format-version 1 | $(PYTHON) -c 'import json,sys; print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"]=="rezzy-ffi"))')" \
		> $(DESTDIR)$(LIBDIR)/pkgconfig/rezzy-ffi.pc
	@echo "Installed to $(PREFIX); for pkg-config: export PKG_CONFIG_PATH=$(LIBDIR)/pkgconfig:\$$PKG_CONFIG_PATH"

.PHONY: rust/uninstall
rust/uninstall: ##H Uninstall rezzy binary and the C ABI files
	-$(CARGO) uninstall rezzy-cli
	rm -f $(DESTDIR)$(LIBDIR)/librezzy.$(DYLIB_EXT) $(DESTDIR)$(LIBDIR)/librezzy.a \
		$(DESTDIR)$(LIBDIR)/pkgconfig/rezzy-ffi.pc \
		$(DESTDIR)$(INCLUDEDIR)/rezzy.h

.PHONY: rust/e2e
rust/e2e: ##H Run e2e integration test on real JSON
	for f in res/*.json res/*jsonl; do \
		[ -f "$$f" ] || continue; \
		ARGS=""; \
		if [ "$$f" = "res/real_dag_52k_room.json" -o "$$f" = "res/real_dag_nheko.json" ]; then ARGS="--state-res v2"; fi; \
		if [ "$$f" = "res/remote-dag-sM2LwqNHGQOgLf35gqxPMy9D7oYde2q9ADg8HPBM3kE-v12-unredacted.org-PARTIAL.jsonl" ]; then ARGS="--state-res v2-1"; fi; \
		$(CARGO) run --release -p rezzy-cli -- $$ARGS -i "$$f" || exit 1; \
	done

.PHONY: rust/publish
rust/publish: ##H Preview package and simulate dry-run publish
	@echo "Previewing packaged files..."
	@echo "-----------------------------------"
	$(CARGO) +nightly package --workspace --list
	@echo ""
	@echo "Simulating publish (--dry-run)"
	@echo "-----------------------------------"
	$(CARGO) +nightly publish --workspace --dry-run

# Convenience aliases
.PHONY: build test bench install clean uninstall so
build:   rust/build   ##H Alias for rust/build
test:    rust/test           ##H Alias for rust/test
bench:   rust/bench   ##H Alias for rust/bench
cov:     rust/coverage      ##H Alias for rust/coverage
install: rust/install ##H Alias for rust/install
uninstall: rust/uninstall   ##H Alias for rust/uninstall
so:      rust/so      ##H Alias for rust/so

.PHONY: clean
clean:   rust/clean	##H Remove all build artifacts
	find . -name __pycache__ | xargs -r rm -rf


# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Data generation
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# .PHONY: fetch-stateres-vectors
# fetch-stateres-vectors: ##H Fetch Ruma state resolution test vectors
# 	@mkdir -p res/ruma_upstream/MSC4297-problem-A res/ruma_upstream/MSC4297-problem-B
# 	@echo "Fetching MSC4297-problem-A vectors..."
# 	@test -f res/ruma_upstream/MSC4297-problem-A/pdus-v11.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-A/pdus-v11.json -o res/ruma_upstream/MSC4297-problem-A/pdus-v11.json
# 	@test -f res/ruma_upstream/MSC4297-problem-A/pdus-v12.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-A/pdus-v12.json -o res/ruma_upstream/MSC4297-problem-A/pdus-v12.json
# 	@test -f res/ruma_upstream/MSC4297-problem-A/state-bob.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-A/state-bob.json -o res/ruma_upstream/MSC4297-problem-A/state-bob.json
# 	@test -f res/ruma_upstream/MSC4297-problem-A/state-charlie.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-A/state-charlie.json -o res/ruma_upstream/MSC4297-problem-A/state-charlie.json
# 	@echo "Fetching MSC4297-problem-B vectors..."
# 	@test -f res/ruma_upstream/MSC4297-problem-B/pdus-v11.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-B/pdus-v11.json -o res/ruma_upstream/MSC4297-problem-B/pdus-v11.json
# 	@test -f res/ruma_upstream/MSC4297-problem-B/pdus-v12.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-B/pdus-v12.json -o res/ruma_upstream/MSC4297-problem-B/pdus-v12.json
# 	@test -f res/ruma_upstream/MSC4297-problem-B/state-eve.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-B/state-eve.json -o res/ruma_upstream/MSC4297-problem-B/state-eve.json
# 	@test -f res/ruma_upstream/MSC4297-problem-B/state-zara.json || curl -sL https://raw.githubusercontent.com/ruma/ruma/main/crates/ruma-state-res/tests/it/resolve/fixtures/MSC4297-problem-B/state-zara.json -o res/ruma_upstream/MSC4297-problem-B/state-zara.json

# .PHONY: fixtures
# fixtures: fetch-stateres-vectors ##H Generate synthetic data and fetch real DAGs if MATRIX_TOKEN is set
# 	@mkdir -p res res/expected
# 	@test -f res/benchmark_1k.json || python3 scripts/generate_benchmark_1k.py
# 	@test -f res/realistic_large_room.json || python3 scripts/gen_large_room.py
# 	@if [ -f .env ]; then set -a && source .env; fi; \
# 	if [ -f ../.env ]; then set -a && source ../.env; fi; \
# 	if [ -n "$$MATRIX_TOKEN" ]; then \
# 		test -f res/real_dag_52k_room.json || \
# 			python3 scripts/export_from_db.py '!da26JtAjE6APGLnX8ncWsvc-skF2KQZ9Nw_MbNpYD2k' \
# 				--limit 10000 -o res/real_dag_52k_room.json; \
# 		test -f res/real_dag_nheko.json || \
# 			python3 scripts/export_from_db.py '!UbCmIlGTHNIgIRZcpt:nheko.im' \
# 				--limit 6000 -o res/real_dag_nheko.json; \
# 		test -f res/real_matrix_state_v2_1.json || \
# 			python3 scripts/fetch_matrix_state.py || echo "Warning: v2.1 fetch failed"; \
# 		test -f res/real_matrix_state.json || \
# 			python3 scripts/fetch_matrix_state.py || echo "Warning: state fetch failed"; \
# 	else \
# 		echo "No MATRIX_TOKEN found, skipping live fetch."; \
# 		echo "  Set MATRIX_TOKEN and MATRIX_SERVER in .env to generate real DAG fixtures."; \
# 	fi


# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Execute command for reach submodule
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

PROJECT_CRATES ?= rezzy-cli/ benches/ tests/ examples/

.PHONY: sub
sub:	##H Run a command for each crate (set c)
	@test -n "${c}" || (echo "error: set c=<command>"; exit 1)
	@for d in $(PROJECT_CRATES); do echo "--- $$d ---"; (cd $$d && ${c}) || exit 1; done



# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
# Help / extras
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

# [ENUM] Styling / Colors
STYLE_CYAN := $(shell tput setaf 6 2>/dev/null || echo '\033[36m')
STYLE_GREEN := $(shell tput setaf 2 2>/dev/null || echo '\033[32m')
STYLE_RESET := $(shell tput sgr0 2>/dev/null || echo '\033[0m')
export STYLE_CYAN STYLE_GREEN STYLE_RESET

.PHONY: extras/cloc
extras/cloc:
	cloc HEAD --fmt=2

.PHONY: help
help:
	@grep -hE '^[a-zA-Z0-9_\/-]+:[[:space:]]*##H .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":[[:space:]]*##H "}; {printf "$(STYLE_CYAN)%-18s$(STYLE_RESET) %s\n", $$1, $$2}'
