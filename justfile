all: check build clippy embedded test check-fmt docs coverage

# The fuzz crate is its own workspace, so it needs its own calls.
clippy:
  cargo clippy -- -D warnings
  cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings

fmt:
  cargo fmt --all

check-fmt:
  cargo fmt --all -- --check

check:
  cargo check --all-features
  cargo check --manifest-path fuzz/Cargo.toml --all-targets

embedded:
  cargo build --target thumbv7em-none-eabihf --no-default-features
  cargo build --target thumbv6m-none-eabi --no-default-features

test:
  cargo nextest r --all-features
  cargo test --doc

build:
  cargo build --all-features

docs:
  RUSTDOCFLAGS="--cfg docsrs -Z unstable-options --generate-link-to-definition" cargo +nightly doc --all-features --no-deps

docs-html:
  RUSTDOCFLAGS="--cfg docsrs -Z unstable-options --generate-link-to-definition" cargo +nightly doc --all-features --open

coverage:
  cargo llvm-cov nextest

coverage-html:
  cargo llvm-cov nextest --html --open

# The crate forbids unsafe code, so the fuzzers run without a sanitizer. That works on stable.
# Runs one fuzz target until the first failure. Extra arguments go to cargo fuzz.
fuzz target *args:
  cargo fuzz run --sanitizer none {{target}} {{args}}

# Runs every fuzz target for the given number of seconds.
fuzz-all seconds="60":
  for target in fuzz/fuzz_targets/*.rs; do \
    cargo fuzz run --sanitizer none "$(basename "$target" .rs)" -- -max_total_time={{seconds}} || exit 1; \
  done

# Throughput benchmarks (`bench/`); `just bench cfdp` runs those whose names contain `cfdp`.
bench filter="" features="":
  cargo bench --manifest-path bench/Cargo.toml --features "{{features}}" -- {{filter}}

# Keep this run as baseline `name`, for `bench-compare`.
bench-save name="main" filter="" features="":
  cargo bench --manifest-path bench/Cargo.toml --features "{{features}}" -- --save-baseline {{name}} {{filter}}

# Compare with baseline `name`: criterion marks each change beyond the noise.
# `just bench-save table1 && just bench-compare table1 "" crc-slicing` shows what the feature does.
bench-compare name="main" filter="" features="":
  cargo bench --manifest-path bench/Cargo.toml --features "{{features}}" -- --baseline {{name}} {{filter}}

# Where the time goes: `perf` over the benchmarks of `filter`, without criterion's analysis.
bench-profile filter features="":
  cargo bench --manifest-path bench/Cargo.toml --features "{{features}}" --no-run
  perf record --call-graph dwarf -o bench/target/perf.data -- cargo bench --manifest-path bench/Cargo.toml --features "{{features}}" -- --profile-time 5 {{filter}}
  perf report -i bench/target/perf.data
