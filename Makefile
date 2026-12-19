.PHONY: build release test lint check bench hygiene clean

build:
	cargo build

release:
	cargo build --release

test:
	cargo test --all-targets

lint:
	cargo fmt --all -- --check
	cargo clippy --all-targets -- -D warnings

hygiene:
	python3 scripts/bump_version.py --check

check: lint hygiene test

bench: release
	python3 benchmarks/run_benchmarks.py

clean:
	cargo clean
