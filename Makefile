.PHONY: test release

test:
	cargo test --manifest-path core/Cargo.toml -- --test-threads=1

release:
	cargo build --release --manifest-path core/Cargo.toml
